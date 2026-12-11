import 'dotenv/config';
import { randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';
import { spawn } from 'node:child_process';
import { constants as fsConstants, createReadStream, createWriteStream } from 'node:fs';
import { appendFile, chmod, lstat, mkdir, mkdtemp, open, readdir, rename, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';
import { Pool } from 'pg';

const MAGIC = Buffer.from('AVERONBK1');
const HEADER_SIZE = MAGIC.length + 12;
const TAG_SIZE = 16;

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
}
function keyBytes() {
  const value = required('BACKUP_ENCRYPTION_KEY');
  const key = Buffer.from(value, 'base64');
  if (key.length !== 32 || key.toString('base64') !== value) {
    throw new Error('BACKUP_ENCRYPTION_KEY must be canonical base64 for exactly 32 random bytes');
  }
  return key;
}
export function retentionDays(value = process.env.BACKUP_RETENTION_DAYS || 14) {
  const days = Number(value);
  if (!Number.isInteger(days) || days < 1 || days > 90) {
    throw new Error('BACKUP_RETENTION_DAYS must be a whole number from 1 to 90');
  }
  return days;
}
function connectionEnv(connectionString) {
  const url = new URL(connectionString);
  if (!['postgres:', 'postgresql:'].includes(url.protocol)) throw new Error('Only PostgreSQL connection URLs are supported');
  const env = { ...process.env, PGHOST: decodeURIComponent(url.hostname), PGDATABASE: decodeURIComponent(url.pathname.slice(1)), PGUSER: decodeURIComponent(url.username) };
  if (url.port) env.PGPORT = url.port;
  if (url.password) env.PGPASSWORD = decodeURIComponent(url.password);
  const sslmode = url.searchParams.get('sslmode');
  if (sslmode) env.PGSSLMODE = sslmode;
  return env;
}
function run(command, args, env, stdio = 'inherit') {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { env, stdio });
    child.once('error', reject);
    child.once('exit', (code, signal) => code === 0 ? resolve() : reject(new Error(`${command} failed (${signal ?? code})`)));
  });
}
async function backupDir() {
  const dir = path.resolve(process.env.BACKUP_DIR || './backups');
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const info = await lstat(dir);
  if (!info.isDirectory() || info.isSymbolicLink()) throw new Error('BACKUP_DIR must be a real directory, not a symlink');
  await chmod(dir, 0o700);
  return dir;
}
export async function encryptDump(dumpPath, outputPath, key) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  const output = createWriteStream(outputPath, { flags: 'wx', mode: 0o600 });
  output.write(Buffer.concat([MAGIC, nonce]));
  await pipeline(createReadStream(dumpPath), cipher, output);
  await appendFile(outputPath, cipher.getAuthTag(), { mode: 0o600 });
  await chmod(outputPath, 0o600);
}
export async function decryptArchive(archivePath, outputPath, key) {
  const info = await lstat(archivePath);
  if (!info.isFile() || info.isSymbolicLink() || info.size <= HEADER_SIZE + TAG_SIZE) {
    throw new Error('Backup archive must be a regular, non-symlink file of valid size');
  }
  const noFollow = fsConstants.O_NOFOLLOW ?? 0;
  const handle = await open(archivePath, fsConstants.O_RDONLY | noFollow);
  const header = Buffer.alloc(HEADER_SIZE);
  const tag = Buffer.alloc(TAG_SIZE);
  try {
    const openedInfo = await handle.stat();
    if (!openedInfo.isFile() || openedInfo.dev !== info.dev || openedInfo.ino !== info.ino || openedInfo.size !== info.size) {
      throw new Error('Backup archive changed while it was being opened');
    }
    let headerRead = 0;
    while (headerRead < HEADER_SIZE) {
      const result = await handle.read(header, headerRead, HEADER_SIZE - headerRead, headerRead);
      if (result.bytesRead === 0) throw new Error('Backup archive header is truncated');
      headerRead += result.bytesRead;
    }
    let tagRead = 0;
    while (tagRead < TAG_SIZE) {
      const result = await handle.read(tag, tagRead, TAG_SIZE - tagRead, openedInfo.size - TAG_SIZE + tagRead);
      if (result.bytesRead === 0) throw new Error('Backup archive authentication tag is truncated');
      tagRead += result.bytesRead;
    }
    if (!header.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error('Unknown backup format');
    const nonce = header.subarray(MAGIC.length, HEADER_SIZE);
    const decipher = createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAuthTag(tag);
    const output = createWriteStream(outputPath, { flags: 'wx', mode: 0o600 });
    let outputCreated = false;
    output.once('open', () => {
      outputCreated = true;
    });
    try {
      await pipeline(
        handle.createReadStream({ start: HEADER_SIZE, end: openedInfo.size - TAG_SIZE - 1, autoClose: false }),
        decipher,
        output
      );
      await chmod(outputPath, 0o600);
    } catch (error) {
      if (outputCreated) await rm(outputPath, { force: true });
      throw error;
    }
  } finally {
    await handle.close();
  }
}
export async function assertEmptyRestoreTarget(pool) {
  const { rows } = await pool.query(`
    SELECT
      EXISTS (
        SELECT 1 FROM pg_namespace
        WHERE nspname NOT IN ('pg_catalog', 'information_schema', 'public')
          AND nspname NOT LIKE 'pg_toast%'
      ) OR EXISTS (
        SELECT 1
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%'
      ) OR EXISTS (
        SELECT 1
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
      ) OR EXISTS (
        SELECT 1
        FROM pg_type t
        JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND t.typrelid = 0
      ) AS has_user_objects
  `);
  if (rows[0]?.has_user_objects) {
    throw new Error('RESTORE_DATABASE_URL must point to an empty recovery database with no user schemas or relations');
  }
}

async function main() {
  const [command, archiveArg] = process.argv.slice(2);
  const key = keyBytes();
  const sourceUrl = required('DATABASE_URL');
  const source = new URL(sourceUrl);
  const dbEnv = connectionEnv(sourceUrl);

  if (command === 'backup') {
    const keep = retentionDays();
    const dir = await backupDir();
    const stamp = new Date().toISOString().replaceAll(':', '-').replaceAll('.', '-');
    const suffix = randomBytes(4).toString('hex');
    const finalPath = path.join(dir, `averon-${stamp}-${suffix}.avbak`);
    const work = await mkdtemp(path.join(tmpdir(), 'averon-backup-'));
    const dumpPath = path.join(work, 'database.dump');
    const encryptedTemp = path.join(dir, `.pending-${randomBytes(8).toString('hex')}.avbak`);
    try {
      await run(process.env.PG_DUMP_PATH || 'pg_dump', ['--format=custom', '--no-owner', '--no-acl', '--file', dumpPath], dbEnv);
      await encryptDump(dumpPath, encryptedTemp, key);
      await rename(encryptedTemp, finalPath);
      const cutoff = Date.now() - keep * 86400000;
      const archives = await Promise.all(
        (await readdir(dir))
          .filter(name => /^averon-.*\.avbak$/.test(name))
          .map(async name => ({ name, info: await lstat(path.join(dir, name)) }))
      );
      const validArchives = archives
        .filter(({ info }) => info.isFile() && !info.isSymbolicLink())
        .sort((a, b) => b.info.mtimeMs - a.info.mtimeMs || b.name.localeCompare(a.name));
      const newestArchive = validArchives[0]?.name;
      for (const { name, info } of validArchives) {
        if (name !== newestArchive && info.mtimeMs < cutoff) {
          await rm(path.join(dir, name));
        }
      }
      console.log(`Encrypted backup created: ${finalPath}`);
    } finally {
      await rm(work, { recursive: true, force: true });
      await rm(encryptedTemp, { force: true });
    }
    return;
  }

  if (!archiveArg) throw new Error('Usage: backup | verify <archive.avbak> | restore <archive.avbak>');
  const archivePath = path.resolve(archiveArg);
  const work = await mkdtemp(path.join(tmpdir(), 'averon-restore-'));
  const dumpPath = path.join(work, 'database.dump');
  try {
    await decryptArchive(archivePath, dumpPath, key);
    if (command === 'verify') {
      await run(process.env.PG_RESTORE_PATH || 'pg_restore', ['--list', dumpPath], process.env);
      console.log('Backup authentication and PostgreSQL archive index are valid.');
      return;
    }
    if (command !== 'restore') throw new Error('Unknown command');
    if (process.env.NODE_ENV === 'production') throw new Error('Restore is disabled when NODE_ENV=production. Restore into an isolated recovery environment.');
    if (process.env.CONFIRM_RESTORE !== 'RESTORE-AVERON-DATABASE') throw new Error('Set CONFIRM_RESTORE=RESTORE-AVERON-DATABASE to confirm the destructive operation.');
    const targetUrl = required('RESTORE_DATABASE_URL');
    const target = new URL(targetUrl);
    if (target.host === source.host && target.pathname === source.pathname) throw new Error('Refusing to restore over DATABASE_URL');
    const targetEnv = connectionEnv(targetUrl);
    const pool = new Pool({ connectionString: targetUrl, max: 1, connectionTimeoutMillis: 5000 });
    try {
      await assertEmptyRestoreTarget(pool);
    } finally {
      await pool.end();
    }
    await run(process.env.PG_RESTORE_PATH || 'pg_restore', ['--exit-on-error', '--no-owner', '--no-acl', '--dbname', targetEnv.PGDATABASE, dumpPath], targetEnv);
    console.log('Restore completed. Review the target database before switching application traffic.');
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(error => {
    console.error(error instanceof Error ? error.message : 'Backup operation failed');
    process.exitCode = 1;
  });
}
