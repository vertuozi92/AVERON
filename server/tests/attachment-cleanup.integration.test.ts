import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile, access, utimes, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import pg from 'pg';
import { after, before, test } from 'node:test';
import { removeAttachmentBatch, removeOrphanedAttachmentFiles } from '../src/attachment-cleanup.js';
import { removeOrphanedAvatarFiles } from '../src/avatar-cleanup.js';

const { Pool } = pg;
const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) throw new Error('DATABASE_URL is required for PostgreSQL integration tests');

const pool = new Pool({ connectionString: databaseUrl, max: 5 });
const schema = `averon_cleanup_test_${randomUUID().replaceAll('-', '')}`;
const directory = await mkdtemp(join(tmpdir(), 'averon-attachments-'));
const messages = `"${schema}".direct_messages`;
const attachments = `"${schema}".direct_message_attachments`;
const communityMessages = `"${schema}".community_messages`;
const communityAttachments = `"${schema}".community_message_attachments`;
const users = `"${schema}".users`;

async function clientWithSchema() {
  const client = await pool.connect();
  await client.query(`SET search_path TO "${schema}"`);
  return client;
}

async function addAttachment(options: { messageId?: string; deletedAt?: string | null; ageHours?: number }) {
  const id = randomUUID();
  const storageKey = `${randomUUID()}.png`;
  let messageId = options.messageId ?? null;
  if (messageId) {
    await pool.query(
      `INSERT INTO ${messages}(id,deleted_at) VALUES($1,$2)`,
      [messageId,options.deletedAt ?? null]
    );
  }
  await pool.query(
    `INSERT INTO ${attachments}(id,message_id,storage_key,created_at)
     VALUES($1,$2,$3,now()-($4::text || ' hours')::interval)`,
    [id,messageId,storageKey,String(options.ageHours ?? 48)]
  );
  await writeFile(join(directory,storageKey),'test attachment');
  return { id, storageKey };
}

async function exists(path: string) {
  try { await access(path); return true; } catch { return false; }
}

async function addCommunityAttachment(options: { messageId?: string; deletedAt?: string | null; ageHours?: number }) {
  const id = randomUUID();
  const storageKey = `${randomUUID()}.png`;
  const messageId = options.messageId ?? null;
  if (messageId) {
    await pool.query(`INSERT INTO ${communityMessages}(id,deleted_at) VALUES($1,$2)`,[messageId,options.deletedAt ?? null]);
  }
  await pool.query(
    `INSERT INTO ${communityAttachments}(id,message_id,storage_key,created_at)
     VALUES($1,$2,$3,now()-($4::text || ' hours')::interval)`,
    [id,messageId,storageKey,String(options.ageHours ?? 48)]
  );
  await writeFile(join(directory,storageKey),'community test attachment');
  return {id,storageKey};
}

before(async () => {
  await pool.query(`CREATE SCHEMA "${schema}"`);
  await pool.query(`CREATE TABLE ${messages} (
    id uuid PRIMARY KEY,
    deleted_at timestamptz
  )`);
  await pool.query(`CREATE TABLE ${attachments} (
    id uuid PRIMARY KEY,
    message_id uuid REFERENCES ${messages}(id) ON DELETE CASCADE,
    storage_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
  )`);
  await pool.query(`CREATE TABLE ${users} (id uuid PRIMARY KEY, avatar_url text)`);
  await pool.query(`CREATE TABLE ${communityMessages} (
    id uuid PRIMARY KEY,
    deleted_at timestamptz
  )`);
  await pool.query(`CREATE TABLE ${communityAttachments} (
    id uuid PRIMARY KEY,
    message_id uuid REFERENCES ${communityMessages}(id) ON DELETE CASCADE,
    storage_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
  )`);
});

after(async () => {
  await pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
  await pool.end();
  await rm(directory,{recursive:true,force:true});
});

test('the cleanup advisory lock allows only one worker at a time', async () => {
  const first = await pool.connect();
  const second = await pool.connect();
  const lockKey = '4708026680282595668';
  try {
    const acquired = await first.query<{ locked: boolean }>(
      'SELECT pg_try_advisory_lock($1::bigint) AS locked',[lockKey]
    );
    assert.equal(acquired.rows[0]?.locked,true);
    const denied = await second.query<{ locked: boolean }>(
      'SELECT pg_try_advisory_lock($1::bigint) AS locked',[lockKey]
    );
    assert.equal(denied.rows[0]?.locked,false);
    await first.query('SELECT pg_advisory_unlock($1::bigint)',[lockKey]);
    const retried = await second.query<{ locked: boolean }>(
      'SELECT pg_try_advisory_lock($1::bigint) AS locked',[lockKey]
    );
    assert.equal(retried.rows[0]?.locked,true);
    await second.query('SELECT pg_advisory_unlock($1::bigint)',[lockKey]);
  } finally {
    await first.query('SELECT pg_advisory_unlock($1::bigint)',[lockKey]).catch(()=>undefined);
    await second.query('SELECT pg_advisory_unlock($1::bigint)',[lockKey]).catch(()=>undefined);
    first.release();
    second.release();
  }
});

test('cleanup removes only old pending and long-deleted attachments', async () => {
  const stalePending = await addAttachment({ageHours:48});
  const recentlyPending = await addAttachment({ageHours:2});
  const deletedOld = await addAttachment({messageId:randomUUID(),deletedAt:'2000-01-01T00:00:00Z',ageHours:48});
  const deletedRecent = await addAttachment({messageId:randomUUID(),deletedAt:new Date().toISOString(),ageHours:48});
  const activeMessage = await addAttachment({messageId:randomUUID(),deletedAt:null,ageHours:48});

  const client = await clientWithSchema();
  try {
    const removed = await removeAttachmentBatch(client,'direct_message_attachments',directory);
    assert.equal(removed,2);
  } finally { client.release(); }

  const rows = await pool.query(`SELECT id FROM ${attachments}`);
  const remaining = new Set(rows.rows.map((row) => row.id));
  assert.equal(remaining.has(stalePending.id),false);
  assert.equal(remaining.has(deletedOld.id),false);
  assert.equal(remaining.has(recentlyPending.id),true);
  assert.equal(remaining.has(deletedRecent.id),true);
  assert.equal(remaining.has(activeMessage.id),true);
  assert.equal(await exists(join(directory,stalePending.storageKey)),false);
  assert.equal(await exists(join(directory,deletedOld.storageKey)),false);
  assert.equal(await exists(join(directory,recentlyPending.storageKey)),true);
});

test('SKIP LOCKED prevents two cleanup workers from claiming the same attachment', async () => {
  const stale = await addAttachment({ageHours:48});
  const holder = await clientWithSchema();
  const worker = await clientWithSchema();
  try {
    await holder.query('BEGIN');
    await holder.query(`SELECT id FROM ${attachments} WHERE id=$1 FOR UPDATE`,[stale.id]);
    const skipped = await removeAttachmentBatch(worker,'direct_message_attachments',directory);
    assert.equal(skipped,0);
    assert.equal(await exists(join(directory,stale.storageKey)),true);
    await holder.query('COMMIT');
    const removed = await removeAttachmentBatch(worker,'direct_message_attachments',directory);
    assert.equal(removed,1);
    assert.equal(await exists(join(directory,stale.storageKey)),false);
  } finally {
    await holder.query('ROLLBACK').catch(()=>undefined);
    holder.release();
    worker.release();
  }
});

test('cleanup skips an attachment while a download holds its shared row lock', async () => {
  const stale = await addAttachment({
    messageId: randomUUID(),
    deletedAt: '2000-01-01T00:00:00Z',
    ageHours: 48
  });
  const downloader = await clientWithSchema();
  const worker = await clientWithSchema();
  try {
    await downloader.query('BEGIN');
    await downloader.query(`SELECT id FROM ${attachments} WHERE id=$1 FOR SHARE`, [stale.id]);

    const skipped = await removeAttachmentBatch(worker, 'direct_message_attachments', directory);
    assert.equal(skipped, 0);
    assert.equal(await exists(join(directory, stale.storageKey)), true);

    await downloader.query('COMMIT');
    const removed = await removeAttachmentBatch(worker, 'direct_message_attachments', directory);
    assert.equal(removed, 1);
    assert.equal(await exists(join(directory, stale.storageKey)), false);
  } finally {
    await downloader.query('ROLLBACK').catch(() => undefined);
    downloader.release();
    worker.release();
  }
});

test('a failed batch rolls back metadata and a retry safely completes after ENOENT', async () => {
  const first = await addAttachment({ageHours:48});
  const second = await addAttachment({ageHours:47});
  const client = await clientWithSchema();
  try {
    let calls = 0;
    await assert.rejects(
      removeAttachmentBatch(client,'direct_message_attachments',directory,async (path) => {
        calls += 1;
        if (calls === 2) throw Object.assign(new Error('simulated storage failure'),{code:'EIO'});
        const { unlink } = await import('node:fs/promises');
        await unlink(path);
      }),
      /simulated storage failure/
    );
    const retained = await pool.query(`SELECT id FROM ${attachments} WHERE id=ANY($1::uuid[])`,[[first.id,second.id]]);
    assert.equal(retained.rowCount,2);
    assert.equal(await exists(join(directory,first.storageKey)),false);
    assert.equal(await exists(join(directory,second.storageKey)),true);

    const retried = await removeAttachmentBatch(client,'direct_message_attachments',directory);
    assert.equal(retried,2);
    const remaining = await pool.query(`SELECT id FROM ${attachments} WHERE id=ANY($1::uuid[])`,[[first.id,second.id]]);
    assert.equal(remaining.rowCount,0);
    assert.equal(await exists(join(directory,second.storageKey)),false);
  } finally { client.release(); }
});

test('community attachment cleanup uses the same retention rules', async () => {
  const stalePending = await addCommunityAttachment({ageHours:48});
  const deletedOld = await addCommunityAttachment({messageId:randomUUID(),deletedAt:'2000-01-01T00:00:00Z',ageHours:48});
  const active = await addCommunityAttachment({messageId:randomUUID(),deletedAt:null,ageHours:48});
  const client = await clientWithSchema();
  try {
    const removed = await removeAttachmentBatch(client,'community_message_attachments',directory);
    assert.equal(removed,2);
  } finally { client.release(); }
  const rows = await pool.query(`SELECT id FROM ${communityAttachments}`);
  const remaining = new Set(rows.rows.map((row) => row.id));
  assert.equal(remaining.has(stalePending.id),false);
  assert.equal(remaining.has(deletedOld.id),false);
  assert.equal(remaining.has(active.id),true);
  assert.equal(await exists(join(directory,stalePending.storageKey)),false);
  assert.equal(await exists(join(directory,deletedOld.storageKey)),false);
  assert.equal(await exists(join(directory,active.storageKey)),true);
});

test('orphan sweep removes only old unreferenced attachment files', async () => {
  const orphanKey = `${randomUUID()}.png`;
  const referenced = await addAttachment({ ageHours: 48 });
  const communityReferenced = await addCommunityAttachment({ ageHours: 48 });
  const communityOrphan = await addCommunityAttachment({ ageHours: 48 });
  await pool.query(`DELETE FROM ${communityAttachments} WHERE id=$1`, [communityOrphan.id]);
  const recentKey = `${randomUUID()}.webp`;
  const invalidKey = 'leftover-not-a-storage-key.txt';
  await writeFile(join(directory, orphanKey), 'orphan file');
  await writeFile(join(directory, recentKey), 'recent upload');
  await writeFile(join(directory, invalidKey), 'not a managed attachment');
  const old = new Date(Date.now() - 48 * 60 * 60 * 1000);
  await utimes(join(directory, orphanKey), old, old);
  await utimes(join(directory, referenced.storageKey), old, old);
  await utimes(join(directory, communityReferenced.storageKey), old, old);
  await utimes(join(directory, communityOrphan.storageKey), old, old);
  await utimes(join(directory, invalidKey), old, old);

  const client = await clientWithSchema();
  try {
    const removed = await removeOrphanedAttachmentFiles(client, directory);
    assert.equal(removed, 2);
  } finally {
    client.release();
  }

  assert.equal(await exists(join(directory, orphanKey)), false);
  assert.equal(await exists(join(directory, referenced.storageKey)), true);
  assert.equal(await exists(join(directory, communityReferenced.storageKey)), true);
  assert.equal(await exists(join(directory, communityOrphan.storageKey)), false);
  assert.equal(await exists(join(directory, recentKey)), true);
  assert.equal(await exists(join(directory, invalidKey)), true);
});


test('avatar orphan cleanup removes only old unreferenced managed avatar files', async () => {
  const avatarDirectory = await mkdtemp(join(tmpdir(), 'averon-avatars-'));
  const orphanName = `${randomUUID()}.jpg`;
  const referencedName = `${randomUUID()}.png`;
  const recentName = `${randomUUID()}.webp`;
  const invalidName = 'avatar-leftover.txt';
  const symlinkName = `${randomUUID()}.jpg`;
  const publicApiUrl = 'https://api.example.test';
  await writeFile(join(avatarDirectory, orphanName), 'orphan avatar');
  await writeFile(join(avatarDirectory, referencedName), 'profile avatar');
  await writeFile(join(avatarDirectory, recentName), 'recent avatar');
  await writeFile(join(avatarDirectory, invalidName), 'not managed');
  await writeFile(join(avatarDirectory, 'symlink-target'), 'keep target');
  await symlink(join(avatarDirectory, 'symlink-target'), join(avatarDirectory, symlinkName));
  await pool.query(`INSERT INTO ${users}(id,avatar_url) VALUES($1,$2)`, [
    randomUUID(),
    `${publicApiUrl}/api/avatars/${referencedName}`
  ]);
  const old = new Date(Date.now() - 48 * 60 * 60 * 1000);
  await utimes(join(avatarDirectory, orphanName), old, old);
  await utimes(join(avatarDirectory, referencedName), old, old);
  await utimes(join(avatarDirectory, invalidName), old, old);
  const client = await clientWithSchema();
  try {
    const removed = await removeOrphanedAvatarFiles(client, avatarDirectory, publicApiUrl);
    assert.equal(removed, 1);
  } finally {
    client.release();
  }
  assert.equal(await exists(join(avatarDirectory, orphanName)), false);
  assert.equal(await exists(join(avatarDirectory, referencedName)), true);
  assert.equal(await exists(join(avatarDirectory, recentName)), true);
  assert.equal(await exists(join(avatarDirectory, invalidName)), true);
  assert.equal(await exists(join(avatarDirectory, symlinkName)), true);
  assert.equal(await exists(join(avatarDirectory, 'symlink-target')), true);
  await rm(avatarDirectory, { recursive: true, force: true });
});

test('unsafe storage keys abort cleanup without deleting metadata', async () => {
  const stale = await addAttachment({ageHours:48});
  await pool.query(`UPDATE ${attachments} SET storage_key=$1 WHERE id=$2`,['../../outside.png',stale.id]);
  const client = await clientWithSchema();
  try {
    await assert.rejects(
      removeAttachmentBatch(client,'direct_message_attachments',directory),
      /Refusing unsafe attachment storage key/
    );
    const retained = await pool.query(`SELECT id FROM ${attachments} WHERE id=$1`,[stale.id]);
    assert.equal(retained.rowCount,1);
  } finally { client.release(); }
});
