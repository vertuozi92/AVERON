import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { readFile, readdir, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SignJWT } from 'jose';

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET ??= 'averon-integration-test-secret-only-not-for-production';
if (!process.env.DATABASE_URL) {
  throw new Error('DATABASE_URL is required for API integration tests');
}
const databaseName = new URL(process.env.DATABASE_URL).pathname.replace(/^\//, '');
if (!databaseName.endsWith('_test')) {
  throw new Error('API integration tests refuse to run unless DATABASE_URL names a *_test database');
}

const { buildApp } = await import('../src/index.js');
const { db } = await import('../src/db.js');
const { config } = await import('../src/config.js');
const app = await buildApp();
const migrationDirectory = new URL('../migrations/', import.meta.url);
const attachmentDirectory = fileURLToPath(new URL('../uploads/attachments/', import.meta.url));
const createdUserIds: string[] = [];
const createdStorageKeys: string[] = [];

async function createUser(username: string, email: string) {
  const id = randomUUID();
  await db.query(
    `INSERT INTO users(id,username,username_normalized,email,email_normalized,password_hash)
     VALUES($1,$2,$2,$3,$3,'integration-test-hash')`,
    [id, username, email]
  );
  createdUserIds.push(id);
  return id;
}

async function createAccessToken(userId: string, email: string) {
  const sessionId = randomUUID();
  await db.query(
    'INSERT INTO refresh_sessions(id,user_id,token_hash,expires_at) VALUES($1,$2,$3,now()+interval \'10 minutes\')',
    [sessionId, userId, randomUUID()]
  );
  return new SignJWT({ email, sid: sessionId })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(userId)
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(config.jwtSecret);
}

before(async () => {
  const migrations = (await readdir(migrationDirectory))
    .filter((name) => /^\d+_.+\.sql$/.test(name))
    .sort();
  assert.ok(migrations.length >= 30, 'expected the complete server migration set');
  for (const migration of migrations) {
    await db.query(await readFile(new URL(migration, migrationDirectory), 'utf8'));
  }
  await app.ready();
  const database = await db.query<{ ok: number }>('SELECT 1 AS ok');
  assert.equal(database.rows[0]?.ok, 1);
});

after(async () => {
  await app.close();
  if (createdUserIds.length) {
    await db.query('DELETE FROM users WHERE id=ANY($1::uuid[])', [createdUserIds]);
  }
  await Promise.all(createdStorageKeys.map((key) => unlink(join(attachmentDirectory, key)).catch(() => undefined)));
  await new Promise((resolve) => setTimeout(resolve, 50));
  await db.end();
});

test('the real Fastify API boots against the complete PostgreSQL schema', async () => {
  const response = await app.inject({ method: 'GET', url: '/health/ready' });

  assert.equal(response.statusCode, 200);
  assert.deepEqual(response.json(), {
    service: 'AVERON API',
    status: 'ready',
    database: 'connected'
  });
});

test('the real attachment API uploads, downloads and rechecks DM privacy', async () => {
  const uploaderId = await createUser('upload_sender', 'upload_sender@example.test');
  const recipientId = await createUser('upload_receiver', 'upload_receiver@example.test');
  await db.query(
    'INSERT INTO friendships(user_id,friend_id) VALUES($1,$2)',
    [uploaderId, recipientId]
  );
  const token = await createAccessToken(uploaderId, 'upload_sender@example.test');
  const bytes = Buffer.from('AVERON real API attachment test', 'utf8');

  const upload = await app.inject({
    method: 'POST',
    url: `/api/messages/${recipientId}/attachments`,
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/octet-stream',
      'x-file-type': 'text/plain',
      'x-file-name': 'integration.txt'
    },
    payload: bytes
  });

  assert.equal(upload.statusCode, 201, upload.body);
  const attachmentId = upload.json().attachment.id as string;
  const stored = await db.query<{ storage_key: string }>(
    'SELECT storage_key FROM direct_message_attachments WHERE id=$1',
    [attachmentId]
  );
  assert.ok(stored.rows[0]?.storage_key);
  createdStorageKeys.push(stored.rows[0]!.storage_key);

  const message = await db.query<{ id: string }>(
    'INSERT INTO direct_messages(sender_id,recipient_id,content) VALUES($1,$2,$3) RETURNING id',
    [uploaderId, recipientId, 'Attachment integration test']
  );
  await db.query(
    'UPDATE direct_message_attachments SET message_id=$1 WHERE id=$2',
    [message.rows[0]!.id, attachmentId]
  );

  const download = await app.inject({
    method: 'GET',
    url: `/api/attachments/${attachmentId}`,
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(download.statusCode, 200);
  assert.equal(download.body, bytes.toString('utf8'));
  assert.match(download.headers['content-disposition'] ?? '', /attachment/);
  assert.equal(download.headers['x-content-type-options'], 'nosniff');

  await db.query('INSERT INTO user_blocks(blocker_id,blocked_id) VALUES($1,$2)', [recipientId, uploaderId]);
  const blockedDownload = await app.inject({
    method: 'GET',
    url: `/api/attachments/${attachmentId}`,
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(blockedDownload.statusCode, 404);

  await db.query('DELETE FROM user_blocks WHERE blocker_id=$1 AND blocked_id=$2', [recipientId, uploaderId]);
  await db.query('UPDATE users SET dm_privacy=\'nobody\' WHERE id=$1', [recipientId]);
  const privateDownload = await app.inject({
    method: 'GET',
    url: `/api/attachments/${attachmentId}`,
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(privateDownload.statusCode, 404);

  await db.query('UPDATE users SET dm_privacy=\'friends\' WHERE id=$1', [recipientId]);
  await db.query('UPDATE direct_messages SET deleted_at=now() WHERE id=$1', [message.rows[0]!.id]);
  const deletedMessageDownload = await app.inject({
    method: 'GET',
    url: `/api/attachments/${attachmentId}`,
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(deletedMessageDownload.statusCode, 404);
});

test('the attachment download route rejects unauthenticated requests', async () => {
  const response = await app.inject({
    method: 'GET',
    url: '/api/attachments/not-a-valid-id'
  });

  assert.equal(response.statusCode, 401);
  assert.equal(response.json().error, 'unauthorized');
});
