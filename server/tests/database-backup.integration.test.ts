import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { Pool } from 'pg';

const databaseUrl = process.env.DATABASE_URL;
const backupScript = fileURLToPath(new URL('../src/scripts/database-backup.mjs', import.meta.url));

function withDatabaseName(connectionString: string, databaseName: string): string {
  const url = new URL(connectionString);
  url.pathname = `/${databaseName}`;
  return url.toString();
}

function runBackupCommand(
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv
): Promise<{ code: number | null; output: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [backupScript, command, ...args], {
      cwd: process.cwd(),
      env,
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let output = '';
    child.stdout.setEncoding('utf8').on('data', chunk => {
      output += chunk;
    });
    child.stderr.setEncoding('utf8').on('data', chunk => {
      output += chunk;
    });
    child.once('error', reject);
    child.once('close', code => resolve({ code, output }));
  });
}

test(
  'database backup restores real PostgreSQL data into an isolated empty database',
  { skip: !databaseUrl, timeout: 120_000 },
  async () => {
    const suffix = randomBytes(6).toString('hex');
    const sourceName = `averon_backup_source_${suffix}`;
    const targetName = `averon_backup_target_${suffix}`;
    const occupiedName = `averon_backup_occupied_${suffix}`;
    const adminPool = new Pool({ connectionString: databaseUrl, max: 1 });
    const workDir = await mkdtemp(path.join(tmpdir(), 'averon-backup-e2e-'));
    const createdDatabases: string[] = [];

    try {
      for (const name of [sourceName, targetName, occupiedName]) {
        await adminPool.query(`CREATE DATABASE "${name}"`);
        createdDatabases.push(name);
      }

      const sourceUrl = withDatabaseName(databaseUrl!, sourceName);
      const targetUrl = withDatabaseName(databaseUrl!, targetName);
      const occupiedUrl = withDatabaseName(databaseUrl!, occupiedName);
      const sourcePool = new Pool({ connectionString: sourceUrl, max: 1 });
      const occupiedPool = new Pool({ connectionString: occupiedUrl, max: 1 });
      try {
        await sourcePool.query('CREATE TABLE backup_probe (id integer PRIMARY KEY, payload text NOT NULL)');
        await sourcePool.query(
          'INSERT INTO backup_probe (id, payload) VALUES ($1, $2), ($3, $4)',
          [1, 'AVERON restore integration', 2, 'binary-safe encrypted archive']
        );
        await occupiedPool.query('CREATE TABLE keep_me (id integer PRIMARY KEY)');
        await occupiedPool.query('INSERT INTO keep_me (id) VALUES (77)');
      } finally {
        await sourcePool.end();
        await occupiedPool.end();
      }

      const env: NodeJS.ProcessEnv = {
        ...process.env,
        DATABASE_URL: sourceUrl,
        BACKUP_DIR: path.join(workDir, 'archives'),
        BACKUP_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
        BACKUP_RETENTION_DAYS: '14',
        NODE_ENV: 'test',
        CONFIRM_RESTORE: 'RESTORE-AVERON-DATABASE',
        RESTORE_DATABASE_URL: targetUrl
      };

      const backup = await runBackupCommand('backup', [], env);
      assert.equal(backup.code, 0, backup.output);
      const archives = (await readdir(env.BACKUP_DIR!)).filter(name => name.endsWith('.avbak'));
      assert.equal(archives.length, 1, 'backup command should create exactly one archive');
      const archivePath = path.join(env.BACKUP_DIR!, archives[0]);

      const verification = await runBackupCommand('verify', [archivePath], env);
      assert.equal(verification.code, 0, verification.output);
      assert.match(verification.output, /archive index are valid/);

      const restore = await runBackupCommand('restore', [archivePath], env);
      assert.equal(restore.code, 0, restore.output);

      const restoredPool = new Pool({ connectionString: targetUrl, max: 1 });
      try {
        const { rows } = await restoredPool.query(
          'SELECT id, payload FROM backup_probe ORDER BY id'
        );
        assert.deepEqual(rows, [
          { id: 1, payload: 'AVERON restore integration' },
          { id: 2, payload: 'binary-safe encrypted archive' }
        ]);
      } finally {
        await restoredPool.end();
      }

      const occupiedEnv = { ...env, RESTORE_DATABASE_URL: occupiedUrl };
      const rejectedRestore = await runBackupCommand('restore', [archivePath], occupiedEnv);
      assert.notEqual(rejectedRestore.code, 0, rejectedRestore.output);
      assert.match(rejectedRestore.output, /empty recovery database/);

      const preservedPool = new Pool({ connectionString: occupiedUrl, max: 1 });
      try {
        const { rows } = await preservedPool.query('SELECT id FROM keep_me');
        assert.deepEqual(rows, [{ id: 77 }]);
      } finally {
        await preservedPool.end();
      }

      const sameDatabaseRestore = await runBackupCommand(
        'restore',
        [archivePath],
        { ...env, RESTORE_DATABASE_URL: sourceUrl }
      );
      assert.notEqual(sameDatabaseRestore.code, 0, sameDatabaseRestore.output);
      assert.match(sameDatabaseRestore.output, /Refusing to restore over DATABASE_URL/);
    } finally {
      await adminPool.end();
      const cleanupPool = new Pool({ connectionString: databaseUrl, max: 1 });
      try {
        for (const name of createdDatabases.reverse()) {
          await cleanupPool.query(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
        }
      } finally {
        await cleanupPool.end();
        await rm(workDir, { recursive: true, force: true });
      }
    }
  }
);
