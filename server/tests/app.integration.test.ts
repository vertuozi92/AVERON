import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { readFile, readdir, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SignJWT } from 'jose';
import { io as createSocketClient } from 'socket.io-client';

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
const { attachRealtime } = await import('../src/realtime.js');
const app = await buildApp();
const migrationDirectory = new URL('../migrations/', import.meta.url);
const attachmentDirectory = fileURLToPath(new URL('../uploads/attachments/', import.meta.url));
const createdUserIds: string[] = [];
const createdStorageKeys: string[] = [];
const socketHttpServer = createServer();
let socketUrl = '';
let closeRealtime: (() => Promise<void>) | undefined;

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

async function connectSocket(token: string) {
  const socket = createSocketClient(socketUrl, {
    transports: ['websocket'],
    auth: { token },
    reconnection: false,
    timeout: 5000
  });
  await new Promise<void>((resolve, reject) => {
    socket.once('averon:ready', () => resolve());
    socket.once('connect_error', reject);
  });
  return socket;
}

function emitWithAck(socket: ReturnType<typeof createSocketClient>, event: string, payload: unknown) {
  return new Promise<{ ok: boolean; error?: string; message?: { id?: string } }>((resolve, reject) => {
    socket.timeout(5000).emit(event, payload, (error: Error | null, response: { ok: boolean; error?: string; message?: { id?: string } }) => {
      if (error) reject(error);
      else resolve(response);
    });
  });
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

  const realtime = attachRealtime(socketHttpServer);
  await new Promise<void>((resolve, reject) => {
    socketHttpServer.once('error', reject);
    socketHttpServer.listen(0, '127.0.0.1', () => {
      socketHttpServer.off('error', reject);
      resolve();
    });
  });
  const address = socketHttpServer.address();
  assert.ok(address && typeof address !== 'string');
  socketUrl = `http://127.0.0.1:${address.port}`;
  closeRealtime = () => new Promise((resolve) => realtime.close(() => resolve()));
});

after(async () => {
  await closeRealtime?.();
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

test('real HTTP upload and Socket.IO DM send bind an attachment exactly once', async () => {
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

  let messageId = '';
  const socket = await connectSocket(token);
  try {
    const sent = await emitWithAck(socket, 'averon:dm:send', {
      recipientId,
      content: 'Send this file through the real Socket.IO route',
      attachmentId
    });
    assert.equal(sent.ok, true, sent.error);
    assert.ok(sent.message?.id);

    const linked = await db.query<{ message_id: string | null }>(
      'SELECT message_id FROM direct_message_attachments WHERE id=$1',
      [attachmentId]
    );
    assert.equal(linked.rows[0]?.message_id, sent.message!.id);
    messageId = linked.rows[0]!.message_id!;

    const replay = await emitWithAck(socket, 'averon:dm:send', {
      recipientId,
      content: 'Try to reuse the same attachment',
      attachmentId
    });
    assert.equal(replay.ok, false);
    assert.equal(replay.error, 'attachment_not_found');
  } finally {
    await new Promise<void>((resolve) => {
      if (!socket.connected) return resolve();
      socket.once('disconnect', () => resolve());
      socket.disconnect();
    });
  }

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

  const privateHistory = await app.inject({
    method: 'GET',
    url: \`/api/messages/\${recipientId}\`,
    headers: { authorization: \`Bearer \${token}\` }
  });
  assert.equal(privateHistory.statusCode, 403);

  await db.query('UPDATE users SET dm_privacy=\'friends\' WHERE id=$1', [recipientId]);
  const friendHistory = await app.inject({
    method: 'GET',
    url: \`/api/messages/\${recipientId}\`,
    headers: { authorization: \`Bearer \${token}\` }
  });
  assert.equal(friendHistory.statusCode, 200);
  assert.ok(messageId);
  await db.query('UPDATE direct_messages SET deleted_at=now() WHERE id=$1', [messageId]);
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
