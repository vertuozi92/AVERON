import 'dotenv/config';
import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { Pool } from 'pg';

const MIGRATIONS_DIR = new URL('../../migrations/', import.meta.url);
const MIGRATION_LOCK_CLASS = 1096172882;
const MIGRATION_LOCK_ID = 1;

export async function assertFreshMigrationTarget(client) {
  const existing = await client.query(`
    SELECT
      EXISTS (
        SELECT 1 FROM pg_namespace
        WHERE nspname NOT IN ('pg_catalog', 'information_schema', 'public')
          AND left(nspname, 3) <> 'pg_'
      ) AS has_user_schemas,
      EXISTS (
        SELECT 1
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND left(n.nspname, 3) <> 'pg_'
          AND c.oid <> COALESCE(to_regclass('public.averon_schema_migrations')::oid, 0)
          AND NOT EXISTS (
            SELECT 1
            FROM pg_index i
            WHERE i.indexrelid = c.oid
              AND i.indrelid = to_regclass('public.averon_schema_migrations')
          )
      ) AS has_user_relations,
      EXISTS (
        SELECT 1
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND left(n.nspname, 3) <> 'pg_'
      ) AS has_user_functions,
      EXISTS (
        SELECT 1 FROM pg_extension WHERE extname <> 'plpgsql'
      ) AS has_non_default_extensions
  `);
  const flags = existing.rows[0] ?? {};
  if (
    flags.has_user_schemas ||
    flags.has_user_relations ||
    flags.has_user_functions ||
    flags.has_non_default_extensions
  ) {
    const relations = flags.has_user_relations
      ? await client.query(`
          SELECT n.nspname AS schema_name, c.relname AS relation_name, c.relkind
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
            AND left(n.nspname, 3) <> 'pg_'
            AND c.oid <> COALESCE(to_regclass('public.averon_schema_migrations')::oid, 0)
          AND NOT EXISTS (
            SELECT 1
            FROM pg_index i
            WHERE i.indexrelid = c.oid
              AND i.indrelid = to_regclass('public.averon_schema_migrations')
          )
          ORDER BY n.nspname, c.relname
          LIMIT 10
        `)
      : { rows: [] };
    throw new Error(
      `Database is not empty and has no AVERON migration history. Refusing to apply migrations to an existing schema: ${JSON.stringify({ ...flags, relations: relations.rows })}`
    );
  }
}

export function sortMigrationNames(names) {
  return [...names].sort();
}

export function migrationChecksum(sql) {
  return createHash('sha256').update(sql, 'utf8').digest('hex');
}

async function loadMigrations() {
  const names = sortMigrationNames(
    (await readdir(MIGRATIONS_DIR)).filter(name => /^\d+_.+\.sql$/.test(name))
  );
  if (names.length === 0) throw new Error('No SQL migrations were found');
  return Promise.all(names.map(async name => {
    const sql = await readFile(new URL(name, MIGRATIONS_DIR), 'utf8');
    return { name, sql, checksum: migrationChecksum(sql) };
  }));
}

export async function runMigrations(pool, migrations) {
  const migrationList = migrations ?? await loadMigrations();
  const client = await pool.connect();
  let locked = false;
  try {
    await client.query('SELECT pg_advisory_lock($1, $2)', [MIGRATION_LOCK_CLASS, MIGRATION_LOCK_ID]);
    locked = true;
    const history = await client.query(
      "SELECT to_regclass('public.averon_schema_migrations') IS NOT NULL AS exists"
    );
    if (!history.rows[0]?.exists) await assertFreshMigrationTarget(client);
    await client.query(`
      CREATE TABLE IF NOT EXISTS averon_schema_migrations (
        migration_name TEXT PRIMARY KEY,
        checksum CHAR(64) NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )
    `);

    const applied = await client.query(
      'SELECT migration_name, checksum FROM averon_schema_migrations ORDER BY migration_name'
    );
    const appliedByName = new Map(applied.rows.map(row => [row.migration_name, row.checksum.trim()]));
    if (appliedByName.size === 0) await assertFreshMigrationTarget(client);
    const knownNames = new Set(migrationList.map(migration => migration.name));

    for (const [name, checksum] of appliedByName) {
      if (!knownNames.has(name)) {
        throw new Error(`Database contains a migration missing from this build: ${name}`);
      }
      const current = migrationList.find(migration => migration.name === name);
      if (current.checksum !== checksum) {
        throw new Error(`Applied migration was modified: ${name}. Create a new migration instead.`);
      }
    }

    for (const migration of migrationList) {
      if (appliedByName.has(migration.name)) continue;

      await client.query('BEGIN');
      try {
        await client.query(migration.sql);
        await client.query(
          'INSERT INTO averon_schema_migrations(migration_name, checksum) VALUES($1, $2)',
          [migration.name, migration.checksum]
        );
        await client.query('COMMIT');
        console.log(`Applied migration: ${migration.name}`);
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw new Error(`Migration failed: ${migration.name}`, { cause: error });
      }
    }

  } finally {
    if (locked) {
      await client.query('SELECT pg_advisory_unlock($1, $2)', [MIGRATION_LOCK_CLASS, MIGRATION_LOCK_ID]).catch(() => undefined);
    }
    client.release();
  }
}

async function main() {
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) throw new Error('DATABASE_URL is required');
  const pool = new Pool({ connectionString, max: 1, connectionTimeoutMillis: 10000 });
  try {
    await runMigrations(pool);
    console.log('Database migrations are up to date.');
  } finally {
    await pool.end();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(error => {
    console.error(error instanceof Error ? error.message : 'Database migration failed');
    process.exitCode = 1;
  });
}
