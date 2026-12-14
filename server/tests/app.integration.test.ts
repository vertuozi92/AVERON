import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createHash, createHmac, randomUUID } from 'node:crypto';
import argon2 from 'argon2';
import { createServer } from 'node:http';
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, unlink, writeFile, utimes } from 'node:fs/promises';
import { removeOrphanedAttachmentFiles } from '../src/attachment-cleanup.js';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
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
const { encryptSecret } = await import('../src/secret-crypto.js');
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

async function createCommunity(ownerId: string, memberId: string, bannedMemberId: string) {
  const serverId = randomUUID();
  const channelId = randomUUID();
  await db.query(
    'INSERT INTO community_servers(id,owner_id,name,description,visibility) VALUES($1,$2,$3,$4,\'private\')',
    [serverId, ownerId, `integration-${serverId.slice(0, 8)}`, 'API integration test']
  );
  await db.query(
    "INSERT INTO community_members(server_id,user_id,role) VALUES($1,$2,'owner'),($1,$3,'member'),($1,$4,'member')",
    [serverId, ownerId, memberId, bannedMemberId]
  );
  await db.query(
    "INSERT INTO community_channels(id,server_id,name,kind,position) VALUES($1,$2,'integration','text',0)",
    [channelId, serverId]
  );
  await db.query(
    "INSERT INTO community_bans(server_id,user_id,reason,banned_by) VALUES($1,$2,'integration test ban',$3)",
    [serverId, bannedMemberId, ownerId]
  );
  return { serverId, channelId };
}

async function disconnectSocket(socket: ReturnType<typeof createSocketClient>) {
  await new Promise<void>((resolve) => {
    if (!socket.connected) return resolve();
    socket.once('disconnect', () => resolve());
    socket.disconnect();
  });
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
    await db.query(
      'DELETE FROM user_reports WHERE reporter_id=ANY($1::uuid[]) OR target_user_id=ANY($1::uuid[]) OR reviewed_by=ANY($1::uuid[])',
      [createdUserIds]
    );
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

test('orphan sweep removes attachment files after user deletion cascades metadata', async () => {
  const uploaderId = await createUser('cascade_file_owner', 'cascade_file_owner@example.test');
  const recipientId = await createUser('cascade_file_recipient', 'cascade_file_recipient@example.test');
  const storageKey = randomUUID() + '.txt';
  await mkdir(attachmentDirectory, { recursive: true, mode: 0o700 });
  await writeFile(join(attachmentDirectory, storageKey), 'file left after account cascade');
  const oldTime = new Date(Date.now() - 48 * 60 * 60 * 1000);
  await utimes(join(attachmentDirectory, storageKey), oldTime, oldTime);
  createdStorageKeys.push(storageKey);
  const inserted = await db.query(
    `INSERT INTO direct_message_attachments(
       uploader_id,recipient_id,storage_key,original_name,mime_type,size_bytes
     ) VALUES($1,$2,$3,$4,$5,$6) RETURNING id`,
    [uploaderId, recipientId, storageKey, 'cascade.txt', 'text/plain', 30]
  );
  assert.equal(inserted.rowCount, 1);

  await db.query('DELETE FROM users WHERE id=$1', [uploaderId]);
  const metadata = await db.query(
    'SELECT 1 FROM direct_message_attachments WHERE storage_key=$1',
    [storageKey]
  );
  assert.equal(metadata.rowCount, 0);
  assert.equal(await readFile(join(attachmentDirectory, storageKey), 'utf8'), 'file left after account cascade');

  const client = await db.connect();
  try {
    const removed = await removeOrphanedAttachmentFiles(client, attachmentDirectory);
    assert.ok(removed >= 1);
  } finally {
    client.release();
  }
  await assert.rejects(readFile(join(attachmentDirectory, storageKey)));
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

    const notification = await db.query<{ resource_id: string }>(
      `SELECT resource_id FROM notifications
       WHERE user_id=$1 AND kind='direct_message' AND resource_id=$2`,
      [recipientId, sent.message!.id]
    );
    assert.equal(notification.rowCount, 1);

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
    url: `/api/messages/${recipientId}`,
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(privateHistory.statusCode, 403);

  await db.query('UPDATE users SET dm_privacy=\'friends\' WHERE id=$1', [recipientId]);
  const friendHistory = await app.inject({
    method: 'GET',
    url: `/api/messages/${recipientId}`,
    headers: { authorization: `Bearer ${token}` }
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



test('real upload endpoints reject malformed files, enforce the size limit and fail closed when scanning fails', {
  skip: process.platform === 'win32'
}, async () => {
  const uploaderId = await createUser('file_safety_sender', 'file_safety_sender@example.test');
  const recipientId = await createUser('file_safety_receiver', 'file_safety_receiver@example.test');
  await db.query('INSERT INTO friendships(user_id,friend_id) VALUES($1,$2)', [uploaderId, recipientId]);
  const token = await createAccessToken(uploaderId, 'file_safety_sender@example.test');
  const url = `/api/messages/${recipientId}/attachments`;
  const headers = {
    authorization: `Bearer ${token}`,
    'content-type': 'application/octet-stream',
    'x-file-type': 'text/plain',
    'x-file-name': 'payload.txt'
  };
  const upload = (payload: Buffer, overrides: Record<string, string> = {}) => app.inject({
    method: 'POST',
    url,
    headers: { ...headers, ...overrides },
    payload
  });

  const unsupportedMime = await upload(Buffer.from('plain text'), {
    'x-file-type': 'application/x-msdownload',
    'x-file-name': 'payload.exe'
  });
  assert.equal(unsupportedMime.statusCode, 400);

  const mismatchedExtension = await upload(Buffer.from('plain text'), {
    'x-file-name': 'payload.png'
  });
  assert.equal(mismatchedExtension.statusCode, 400);

  const invalidUtf8 = await upload(Buffer.from([0xff, 0xfe, 0xfd]));
  assert.equal(invalidUtf8.statusCode, 400);

  const embeddedControl = await upload(Buffer.from('safe\u0000text'));
  assert.equal(embeddedControl.statusCode, 400);

  const oversized = await upload(Buffer.alloc(10 * 1024 * 1024 + 1, 0x61));
  assert.equal(oversized.statusCode, 413);

  const before = await db.query<{ total: string }>(
    'SELECT count(*)::text AS total FROM direct_message_attachments WHERE uploader_id=$1',
    [uploaderId]
  );
  const directory = await mkdtemp(join(tmpdir(), 'averon-file-scanner-'));
  const originalScannerConfig = {
    enabled: config.AV_SCAN_ENABLED,
    path: config.CLAMSCAN_PATH,
    timeout: config.AV_SCAN_TIMEOUT_MS
  };
  const scanner = join(directory, 'fake-clamscan');
  try {
    config.AV_SCAN_ENABLED = true;
    config.AV_SCAN_TIMEOUT_MS = 1000;

    config.CLAMSCAN_PATH = join(directory, 'missing-clamscan');
    const unavailable = await upload(Buffer.from('scanner unavailable'));
    assert.equal(unavailable.statusCode, 503);
    assert.equal(unavailable.json().error, 'file_scanner_unavailable');

    await writeFile(scanner, '#!/usr/bin/env node\nprocess.stdin.resume(); process.stdin.on("end", () => process.exit(1));\n');
    await chmod(scanner, 0o700);
    config.CLAMSCAN_PATH = scanner;
    const infected = await upload(Buffer.from('scanner detects malware'));
    assert.equal(infected.statusCode, 422);
    assert.equal(infected.json().error, 'malware_detected');

    await writeFile(scanner, '#!/usr/bin/env node\nprocess.stdin.resume(); process.stdin.on("end", () => process.exit(0));\n');
    config.CLAMSCAN_PATH = scanner;
    const clean = await upload(Buffer.from('scanner approved this file'), {
      'x-file-name': '..%2f..%2fscanner-approved.txt'
    });
    assert.equal(clean.statusCode, 201, clean.body);
    assert.equal(clean.json().attachment.originalName, 'scanner-approved.txt');
    const stored = await db.query<{ storage_key: string }>(
      'SELECT storage_key FROM direct_message_attachments WHERE id=$1',
      [clean.json().attachment.id]
    );
    assert.ok(stored.rows[0]?.storage_key);
    createdStorageKeys.push(stored.rows[0]!.storage_key);

    await writeFile(scanner, '#!/usr/bin/env node\nprocess.stdin.resume(); setTimeout(() => process.exit(0), 5000);\n');
    config.CLAMSCAN_PATH = scanner;
    const timedOut = await upload(Buffer.from('scanner timeout'));
    assert.equal(timedOut.statusCode, 503);
    assert.equal(timedOut.json().error, 'file_scanner_unavailable');

    const after = await db.query<{ total: string }>(
      'SELECT count(*)::text AS total FROM direct_message_attachments WHERE uploader_id=$1',
      [uploaderId]
    );
    assert.equal(Number(after.rows[0]?.total), Number(before.rows[0]?.total) + 1);
  } finally {
    config.AV_SCAN_ENABLED = originalScannerConfig.enabled;
    config.CLAMSCAN_PATH = originalScannerConfig.path;
    config.AV_SCAN_TIMEOUT_MS = originalScannerConfig.timeout;
    await rm(directory, { recursive: true, force: true });
  }
});

test('community channel mutations recheck role permissions inside the write transaction', async () => {
  const ownerId = await createUser('channel_policy_owner', 'channel_policy_owner@example.test');
  const moderatorId = await createUser('channel_policy_moderator', 'channel_policy_moderator@example.test');
  const bannedId = await createUser('channel_policy_banned', 'channel_policy_banned@example.test');
  const { serverId } = await createCommunity(ownerId, moderatorId, bannedId);
  await db.query("UPDATE community_members SET role='moderator' WHERE server_id=$1 AND user_id=$2", [serverId, moderatorId]);
  await db.query(
    'INSERT INTO community_role_permissions(server_id,role,permissions) VALUES($1,$2,$3::jsonb)',
    [serverId, 'moderator', JSON.stringify({ manage_channels: true })]
  );
  const token = await createAccessToken(moderatorId, 'channel_policy_moderator@example.test');
  const headers = { authorization: `Bearer ${token}` };

  const allowed = await app.inject({
    method: 'POST',
    url: `/api/servers/${serverId}/channels`,
    headers,
    payload: { name: 'Allowed channel', kind: 'text' }
  });
  assert.equal(allowed.statusCode, 201, allowed.body);
  const createdChannelId = allowed.json().channel.id as string;
  assert.equal((await db.query('SELECT 1 FROM moderation_audit_log WHERE server_id=$1 AND action=$2 AND details->>\'channelId\'=$3',
    [serverId, 'channel_created', createdChannelId])).rowCount, 1);

  await db.query(
    'UPDATE community_role_permissions SET permissions=$3::jsonb WHERE server_id=$1 AND role=$2',
    [serverId, 'moderator', JSON.stringify({ manage_channels: false })]
  );
  const denied = await app.inject({
    method: 'POST',
    url: `/api/servers/${serverId}/channels`,
    headers,
    payload: { name: 'Must not exist', kind: 'text' }
  });
  assert.equal(denied.statusCode, 403, denied.body);
  assert.equal(denied.json().error, 'manage_permission_required');
  assert.equal((await db.query('SELECT 1 FROM community_channels WHERE server_id=$1 AND name=$2',
    [serverId, 'Must not exist'])).rowCount, 0);
});

test('community join and invite acceptance reject active bans and leave protects the actual owner', async () => {
  const ownerId = await createUser('community_join_owner', 'community_join_owner@example.test');
  const visitorId = await createUser('community_join_visitor', 'community_join_visitor@example.test');
  const ownerToken = await createAccessToken(ownerId, 'community_join_owner@example.test');
  const visitorToken = await createAccessToken(visitorId, 'community_join_visitor@example.test');
  const serverId = randomUUID();
  await db.query(
    "INSERT INTO community_servers(id,owner_id,name,description,visibility) VALUES($1,$2,$3,'Join race integration test','public')",
    [serverId, ownerId, `join-test-${serverId.slice(0, 8)}`]
  );
  await db.query("INSERT INTO community_members(server_id,user_id,role) VALUES($1,$2,'owner')", [serverId, ownerId]);
  await db.query(
    'INSERT INTO community_bans(server_id,user_id,reason,banned_by) VALUES($1,$2,$3,$4)',
    [serverId, visitorId, 'Active ban test', ownerId]
  );

  const deniedJoin = await app.inject({
    method: 'POST',
    url: `/api/servers/${serverId}/join`,
    headers: { authorization: `Bearer ${visitorToken}` }
  });
  assert.equal(deniedJoin.statusCode, 403);
  assert.equal(deniedJoin.json().error, 'banned_from_server');

  const createdInvite = await app.inject({
    method: 'POST',
    url: `/api/servers/${serverId}/invites`,
    headers: { authorization: `Bearer ${ownerToken}` },
    payload: { expiresInHours: 24, maxUses: 5 }
  });
  assert.equal(createdInvite.statusCode, 201, createdInvite.body);
  const inviteToken = createdInvite.json().invite.token as string;

  const deniedInvite = await app.inject({
    method: 'POST',
    url: `/api/invites/${inviteToken}/accept`,
    headers: { authorization: `Bearer ${visitorToken}` }
  });
  assert.equal(deniedInvite.statusCode, 403);
  assert.equal(deniedInvite.json().error, 'banned_from_server');

  const noMembership = await db.query(
    'SELECT 1 FROM community_members WHERE server_id=$1 AND user_id=$2',
    [serverId, visitorId]
  );
  assert.equal(noMembership.rowCount, 0);

  await db.query('DELETE FROM community_bans WHERE server_id=$1 AND user_id=$2', [serverId, visitorId]);
  const joined = await app.inject({
    method: 'POST',
    url: `/api/servers/${serverId}/join`,
    headers: { authorization: `Bearer ${visitorToken}` }
  });
  assert.equal(joined.statusCode, 200, joined.body);
  assert.equal(joined.json().joined, true);

  const left = await app.inject({
    method: 'DELETE',
    url: `/api/servers/${serverId}/leave`,
    headers: { authorization: `Bearer ${visitorToken}` }
  });
  assert.equal(left.statusCode, 200, left.body);
  assert.equal(left.json().left, true);

  const ownerLeave = await app.inject({
    method: 'DELETE',
    url: `/api/servers/${serverId}/leave`,
    headers: { authorization: `Bearer ${ownerToken}` }
  });
  assert.equal(ownerLeave.statusCode, 409);
  assert.equal(ownerLeave.json().error, 'owner_cannot_leave_transfer_or_delete_server');
});

test('community message edits and deletes require current non-banned membership over HTTP and Socket.IO', async () => {
  const ownerId = await createUser('community_message_owner', 'community_message_owner@example.test');
  const memberId = await createUser('community_message_member', 'community_message_member@example.test');
  const bannedId = await createUser('community_message_banned', 'community_message_banned@example.test');
  const { serverId, channelId } = await createCommunity(ownerId, memberId, bannedId);
  const token = await createAccessToken(memberId, 'community_message_member@example.test');
  const message = await db.query<{ id: string }>(
    'INSERT INTO community_messages(channel_id,server_id,sender_id,content) VALUES($1,$2,$3,$4) RETURNING id',
    [channelId, serverId, memberId, 'Message before membership removal']
  );
  await db.query('DELETE FROM community_members WHERE server_id=$1 AND user_id=$2', [serverId, memberId]);

  for (const method of ['PATCH', 'DELETE'] as const) {
    const response = await app.inject({
      method,
      url: `/api/servers/${serverId}/channels/${channelId}/messages/${message.rows[0]!.id}`,
      headers: { authorization: `Bearer ${token}` },
      ...(method === 'PATCH' ? { payload: { content: 'Unauthorized edit' } } : {})
    });
    assert.equal(response.statusCode, 403, response.body);
    assert.equal(response.json().error, 'membership_required');
  }
  const history = await app.inject({
    method: 'GET',
    url: `/api/servers/${serverId}/channels/${channelId}/messages`,
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(history.statusCode, 403);
  assert.equal(history.json().error, 'membership_required');
  const channels = await app.inject({
    method: 'GET',
    url: `/api/servers/${serverId}/channels`,
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(channels.statusCode, 403);
  assert.equal(channels.json().error, 'membership_required');

  const socket = await connectSocket(token);
  try {
    const edit = await emitWithAck(socket, 'averon:message:edit', {
      messageId: message.rows[0]!.id, serverId, channelId, content: 'Unauthorized realtime edit'
    });
    assert.equal(edit.ok, false);
    assert.equal(edit.error, 'membership_required');
    const remove = await emitWithAck(socket, 'averon:message:delete', {
      messageId: message.rows[0]!.id, serverId, channelId
    });
    assert.equal(remove.ok, false);
    assert.equal(remove.error, 'membership_required');
  } finally {
    await disconnectSocket(socket);
  }

  const unchanged = await db.query<{ content: string; deleted_at: Date | null }>(
    'SELECT content,deleted_at FROM community_messages WHERE id=$1', [message.rows[0]!.id]
  );
  assert.equal(unchanged.rows[0]?.content, 'Message before membership removal');
  assert.equal(unchanged.rows[0]?.deleted_at, null);
});

test('real community HTTP upload, Socket.IO delivery and download enforce membership and bans', async () => {
  const ownerId = await createUser('community_owner', 'community_owner@example.test');
  const uploaderId = await createUser('community_uploader', 'community_uploader@example.test');
  const outsiderId = await createUser('community_outsider', 'community_outsider@example.test');
  const bannedId = await createUser('community_banned', 'community_banned@example.test');
  const { serverId, channelId } = await createCommunity(ownerId, uploaderId, bannedId);
  const uploaderToken = await createAccessToken(uploaderId, 'community_uploader@example.test');
  const outsiderToken = await createAccessToken(outsiderId, 'community_outsider@example.test');
  const bannedToken = await createAccessToken(bannedId, 'community_banned@example.test');
  const bytes = Buffer.from('AVERON community attachment integration', 'utf8');
  const uploadUrl = `/api/servers/${serverId}/channels/${channelId}/attachments`;
  const uploadHeaders = {
    'content-type': 'application/octet-stream',
    'x-file-type': 'text/plain',
    'x-file-name': 'community-integration.txt'
  };

  const outsiderUpload = await app.inject({
    method: 'POST',
    url: uploadUrl,
    headers: { ...uploadHeaders, authorization: `Bearer ${outsiderToken}` },
    payload: bytes
  });
  assert.equal(outsiderUpload.statusCode, 403);

  const bannedUpload = await app.inject({
    method: 'POST',
    url: uploadUrl,
    headers: { ...uploadHeaders, authorization: `Bearer ${bannedToken}` },
    payload: bytes
  });
  assert.equal(bannedUpload.statusCode, 403);

  const wrongChannelUpload = await app.inject({
    method: 'POST',
    url: `/api/servers/${serverId}/channels/${randomUUID()}/attachments`,
    headers: { ...uploadHeaders, authorization: `Bearer ${uploaderToken}` },
    payload: bytes
  });
  assert.equal(wrongChannelUpload.statusCode, 403);

  const upload = await app.inject({
    method: 'POST',
    url: uploadUrl,
    headers: { ...uploadHeaders, authorization: `Bearer ${uploaderToken}` },
    payload: bytes
  });
  assert.equal(upload.statusCode, 201, upload.body);
  const attachmentId = upload.json().attachment.id as string;
  const stored = await db.query<{ storage_key: string }>(
    'SELECT storage_key FROM community_message_attachments WHERE id=$1',
    [attachmentId]
  );
  assert.ok(stored.rows[0]?.storage_key);
  createdStorageKeys.push(stored.rows[0]!.storage_key);

  let messageId = '';
  const uploaderSocket = await connectSocket(uploaderToken);
  try {
    const joined = await emitWithAck(uploaderSocket, 'averon:channel:join', { serverId, channelId });
    assert.equal(joined.ok, true, joined.error);

    const crossChannelReplay = await emitWithAck(uploaderSocket, 'averon:message:send', {
      serverId,
      channelId: randomUUID(),
      content: 'Attachment must not cross channels',
      attachmentId
    });
    assert.equal(crossChannelReplay.ok, false);
    assert.equal(crossChannelReplay.error, 'text_channel_not_found');

    const sent = await emitWithAck(uploaderSocket, 'averon:message:send', {
      serverId,
      channelId,
      content: 'Community attachment via Socket.IO',
      attachmentId
    });
    assert.equal(sent.ok, true, sent.error);
    assert.ok(sent.message?.id);
    messageId = sent.message!.id!;

    const linked = await db.query<{ message_id: string | null }>(
      'SELECT message_id FROM community_message_attachments WHERE id=$1',
      [attachmentId]
    );
    assert.equal(linked.rows[0]?.message_id, messageId);

    const replay = await emitWithAck(uploaderSocket, 'averon:message:send', {
      serverId,
      channelId,
      content: 'Attempt to reuse community attachment',
      attachmentId
    });
    assert.equal(replay.ok, false);
    assert.equal(replay.error, 'attachment_not_found');
  } finally {
    await disconnectSocket(uploaderSocket);
  }

  const bannedSocket = await connectSocket(bannedToken);
  try {
    const bannedJoin = await emitWithAck(bannedSocket, 'averon:channel:join', { serverId, channelId });
    assert.equal(bannedJoin.ok, false);
    assert.equal(bannedJoin.error, 'membership_required');
    const bannedSend = await emitWithAck(bannedSocket, 'averon:message:send', {
      serverId,
      channelId,
      content: 'Banned users must not send'
    });
    assert.equal(bannedSend.ok, false);
    assert.equal(bannedSend.error, 'membership_required');
  } finally {
    await disconnectSocket(bannedSocket);
  }

  const download = await app.inject({
    method: 'GET',
    url: `/api/attachments/${attachmentId}`,
    headers: { authorization: `Bearer ${uploaderToken}` }
  });
  assert.equal(download.statusCode, 200);
  assert.equal(download.body, bytes.toString('utf8'));
  assert.equal(download.headers['x-content-type-options'], 'nosniff');

  const outsiderDownload = await app.inject({
    method: 'GET',
    url: `/api/attachments/${attachmentId}`,
    headers: { authorization: `Bearer ${outsiderToken}` }
  });
  assert.equal(outsiderDownload.statusCode, 404);

  const bannedDownload = await app.inject({
    method: 'GET',
    url: `/api/attachments/${attachmentId}`,
    headers: { authorization: `Bearer ${bannedToken}` }
  });
  assert.equal(bannedDownload.statusCode, 404);

  assert.ok(messageId);
  await db.query('UPDATE community_messages SET deleted_at=now() WHERE id=$1', [messageId]);
  const deletedDownload = await app.inject({
    method: 'GET',
    url: `/api/attachments/${attachmentId}`,
    headers: { authorization: `Bearer ${uploaderToken}` }
  });
  assert.equal(deletedDownload.statusCode, 404);

  await db.query('UPDATE community_messages SET deleted_at=NULL WHERE id=$1', [messageId]);
  await db.query('DELETE FROM community_members WHERE server_id=$1 AND user_id=$2', [serverId, uploaderId]);
  const removedMemberDownload = await app.inject({
    method: 'GET',
    url: `/api/attachments/${attachmentId}`,
    headers: { authorization: `Bearer ${uploaderToken}` }
  });
  assert.equal(removedMemberDownload.statusCode, 404);
});




test('active messaging restrictions reject DM and community attachment uploads before writing files', async () => {
  const ownerId = await createUser('restricted_upload_owner', 'restricted_upload_owner@example.test');
  const memberId = await createUser('restricted_upload_member', 'restricted_upload_member@example.test');
  const otherId = await createUser('restricted_upload_other', 'restricted_upload_other@example.test');
  const recipientId = await createUser('restricted_upload_recipient', 'restricted_upload_recipient@example.test');
  const { serverId, channelId } = await createCommunity(ownerId, memberId, otherId);
  await db.query("UPDATE users SET dm_privacy='everyone' WHERE id=$1", [recipientId]);
  await db.query(
    `INSERT INTO account_moderation_restrictions(user_id,restriction_type,reason,expires_at)
     VALUES($1,'messaging','integration test restriction',now()+interval '1 hour')`,
    [memberId]
  );

  const token = await createAccessToken(memberId, 'restricted_upload_member@example.test');
  const headers = {
    authorization: `Bearer ${token}`,
    'content-type': 'application/octet-stream',
    'x-file-type': 'text/plain',
    'x-file-name': 'restricted-upload.txt'
  };
  const bytes = Buffer.from('restricted accounts must not stage attachments');
  const filesBefore = await readdir(attachmentDirectory).catch((error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });

  const dmUpload = await app.inject({
    method: 'POST',
    url: `/api/messages/${recipientId}/attachments`,
    headers,
    payload: bytes
  });
  assert.equal(dmUpload.statusCode, 403);
  assert.equal(dmUpload.json().error, 'messaging_restricted');

  const communityUpload = await app.inject({
    method: 'POST',
    url: `/api/servers/${serverId}/channels/${channelId}/attachments`,
    headers,
    payload: bytes
  });
  assert.equal(communityUpload.statusCode, 403);
  assert.equal(communityUpload.json().error, 'messaging_restricted');

  const dmRows = await db.query(
    'SELECT 1 FROM direct_message_attachments WHERE uploader_id=$1',
    [memberId]
  );
  const communityRows = await db.query(
    'SELECT 1 FROM community_message_attachments WHERE uploader_id=$1',
    [memberId]
  );
  assert.equal(dmRows.rowCount, 0);
  assert.equal(communityRows.rowCount, 0);
  const filesAfter = await readdir(attachmentDirectory).catch((error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  assert.deepEqual(filesAfter.sort(), filesBefore.sort());
});


test('database insert failures roll back metadata and remove newly-written DM and community files', async () => {
  const ownerId = await createUser('storage_failure_owner', 'storage_failure_owner@example.test');
  const uploaderId = await createUser('storage_failure_uploader', 'storage_failure_uploader@example.test');
  const recipientId = await createUser('storage_failure_recipient', 'storage_failure_recipient@example.test');
  const bannedId = await createUser('storage_failure_banned', 'storage_failure_banned@example.test');
  const { serverId, channelId } = await createCommunity(ownerId, uploaderId, bannedId);
  await db.query('INSERT INTO friendships(user_id,friend_id) VALUES($1,$2)', [uploaderId, recipientId]);
  const token = await createAccessToken(uploaderId, 'storage_failure_uploader@example.test');
  const suffix = randomUUID().replaceAll('-', '');
  const functionName = `averon_fail_attachment_insert_${suffix}`;
  const dmTrigger = `averon_fail_dm_insert_${suffix}`;
  const communityTrigger = `averon_fail_community_insert_${suffix}`;
  const headers = {
    authorization: `Bearer ${token}`,
    'content-type': 'application/octet-stream',
    'x-file-type': 'text/plain',
    'x-file-name': 'database-failure.txt'
  };
  const bytes = Buffer.from('metadata insert must fail');
  const filesBefore = await readdir(attachmentDirectory).catch((error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  const dmRowsBefore = await db.query<{ total: string }>(
    'SELECT count(*)::text AS total FROM direct_message_attachments WHERE uploader_id=$1',
    [uploaderId]
  );
  const communityRowsBefore = await db.query<{ total: string }>(
    'SELECT count(*)::text AS total FROM community_message_attachments WHERE uploader_id=$1',
    [uploaderId]
  );

  try {
    await db.query(`CREATE FUNCTION ${functionName}() RETURNS trigger LANGUAGE plpgsql AS $fn$
      BEGIN RAISE EXCEPTION 'forced attachment metadata insert failure'; END;
    $fn$`);
    await db.query(`CREATE TRIGGER ${dmTrigger} BEFORE INSERT ON direct_message_attachments
      FOR EACH ROW EXECUTE FUNCTION ${functionName}()`);
    await db.query(`CREATE TRIGGER ${communityTrigger} BEFORE INSERT ON community_message_attachments
      FOR EACH ROW EXECUTE FUNCTION ${functionName}()`);

    const dmUpload = await app.inject({
      method: 'POST',
      url: `/api/messages/${recipientId}/attachments`,
      headers,
      payload: bytes
    });
    assert.equal(dmUpload.statusCode, 500);

    const communityUpload = await app.inject({
      method: 'POST',
      url: `/api/servers/${serverId}/channels/${channelId}/attachments`,
      headers,
      payload: bytes
    });
    assert.equal(communityUpload.statusCode, 500);

    const dmRowsAfter = await db.query<{ total: string }>(
      'SELECT count(*)::text AS total FROM direct_message_attachments WHERE uploader_id=$1',
      [uploaderId]
    );
    const communityRowsAfter = await db.query<{ total: string }>(
      'SELECT count(*)::text AS total FROM community_message_attachments WHERE uploader_id=$1',
      [uploaderId]
    );
    assert.equal(dmRowsAfter.rows[0]?.total, dmRowsBefore.rows[0]?.total);
    assert.equal(communityRowsAfter.rows[0]?.total, communityRowsBefore.rows[0]?.total);

    const filesAfter = await readdir(attachmentDirectory);
    assert.deepEqual(filesAfter.sort(), filesBefore.sort());
  } finally {
    await db.query(`DROP TRIGGER IF EXISTS ${dmTrigger} ON direct_message_attachments`).catch(() => undefined);
    await db.query(`DROP TRIGGER IF EXISTS ${communityTrigger} ON community_message_attachments`).catch(() => undefined);
    await db.query(`DROP FUNCTION IF EXISTS ${functionName}()`).catch(() => undefined);
  }
});

test('attachment downloads reject database storage keys that escape the private upload directory', async () => {
  const uploaderId = await createUser('path_guard_sender', 'path_guard_sender@example.test');
  const recipientId = await createUser('path_guard_receiver', 'path_guard_receiver@example.test');
  await db.query("UPDATE users SET dm_privacy='everyone' WHERE id=$1", [recipientId]);
  const message = await db.query<{ id: string }>(
    'INSERT INTO direct_messages(sender_id,recipient_id,content) VALUES($1,$2,$3) RETURNING id',
    [uploaderId, recipientId, 'Storage path validation test']
  );
  const attachment = await db.query<{ id: string }>(
    `INSERT INTO direct_message_attachments(
       uploader_id,recipient_id,storage_key,original_name,mime_type,size_bytes,message_id
     ) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
    [uploaderId, recipientId, '../../../../etc/passwd', 'secret.txt', 'text/plain', 12, message.rows[0]!.id]
  );
  const token = await createAccessToken(uploaderId, 'path_guard_sender@example.test');
  const response = await app.inject({
    method: 'GET',
    url: `/api/attachments/${attachment.rows[0]!.id}`,
    headers: { authorization: `Bearer ${token}` }
  });

  assert.equal(response.statusCode, 404);
  assert.equal(response.json().error, 'not_found');
});

test('attachment download and message deletion serialize without returning a partial file', async () => {
  const uploaderId = await createUser('download_race_sender', 'download_race_sender@example.test');
  const recipientId = await createUser('download_race_receiver', 'download_race_receiver@example.test');
  await db.query("UPDATE users SET dm_privacy='everyone' WHERE id=$1", [recipientId]);
  const message = await db.query<{ id: string }>(
    'INSERT INTO direct_messages(sender_id,recipient_id,content) VALUES($1,$2,$3) RETURNING id',
    [uploaderId, recipientId, 'Concurrent deletion must wait for an in-flight download to open']
  );
  const storageKey = randomUUID() + '.txt';
  const attachment = await db.query<{ id: string }>(
    `INSERT INTO direct_message_attachments(
       uploader_id,recipient_id,storage_key,original_name,mime_type,size_bytes,message_id
     ) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
    [uploaderId, recipientId, storageKey, 'race-test.txt', 'text/plain', 18, message.rows[0]!.id]
  );
  createdStorageKeys.push(storageKey);
  await writeFile(join(attachmentDirectory, storageKey), 'race test file body');
  const token = await createAccessToken(uploaderId, 'download_race_sender@example.test');
  const holder = await db.connect();
  let responsePromise: ReturnType<typeof app.inject>;
  try {
    await holder.query('BEGIN');
    await holder.query('SELECT id FROM direct_messages WHERE id=$1 FOR UPDATE', [message.rows[0]!.id]);
    responsePromise = app.inject({
      method: 'GET',
      url: `/api/attachments/${attachment.rows[0]!.id}`,
      headers: { authorization: `Bearer ${token}` }
    });
    const deletePromise = app.inject({
      method: 'DELETE',
      url: `/api/messages/${message.rows[0]!.id}`,
      headers: { authorization: `Bearer ${token}` }
    });

    let waiting = false;
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      const activity = await db.query<{ downloadWaiting: boolean; deleteWaiting: boolean }>(
        `SELECT
           EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'
             AND query LIKE '%FROM direct_message_attachments a%') AS "downloadWaiting",
           EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'
             AND query LIKE '%UPDATE direct_messages SET deleted_at%') AS "deleteWaiting"`
      );
      if (activity.rows[0]?.downloadWaiting && activity.rows[0]?.deleteWaiting) {
        waiting = true;
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    assert.equal(waiting, true, 'download and delete should both wait for the held message row lock');

    await holder.query('COMMIT');
    const [response, deleted] = await Promise.all([responsePromise, deletePromise]);
    assert.equal(deleted.statusCode, 200, deleted.body);
    assert.ok(response.statusCode === 200 || response.statusCode === 404);
    if (response.statusCode === 200) {
      assert.equal(response.body, 'race test file body');
    } else {
      assert.equal(response.json().error, 'not_found');
    }
  } finally {
    await holder.query('ROLLBACK').catch(() => undefined);
    holder.release();
  }
});

test('the attachment download route rejects unauthenticated requests', async () => {
  const response = await app.inject({
    method: 'GET',
    url: '/api/attachments/not-a-valid-id'
  });

  assert.equal(response.statusCode, 401);
  assert.equal(response.json().error, 'unauthorized');
});

test('account deletion cannot remove the last platform administrator', async () => {
  const email = 'delete_last_platform_admin@example.test';
  const userId = await createUser('delete_last_platform_admin', email);
  const password = 'Integration-Last-Admin-Password-2026!';
  await db.query(
    'UPDATE users SET is_platform_admin=true,password_hash=$2 WHERE id=$1',
    [userId, await argon2.hash(password)]
  );
  const token = await createAccessToken(userId, email);
  const response = await app.inject({
    method: 'DELETE',
    url: '/auth/account',
    headers: { authorization: `Bearer ${token}` },
    payload: { password },
    remoteAddress: '127.0.0.19'
  });
  assert.equal(response.statusCode, 409, response.body);
  assert.deepEqual(response.json(), { error: 'last_platform_admin' });
  assert.equal((await db.query('SELECT 1 FROM users WHERE id=$1', [userId])).rowCount, 1);
});

test('account deletion requires the current password and revokes the active session', async () => {
  const userId = await createUser('delete_account_user', 'delete_account_user@example.test');
  const password = 'Integration-Delete-Password-2026!';
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [userId, await argon2.hash(password)]);
  const token = await createAccessToken(userId, 'delete_account_user@example.test');

  const rejected = await app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${token}` },
    payload: { password: 'wrong-password' },
    remoteAddress: '127.0.0.11'
  });
  assert.equal(rejected.statusCode, 401);
  assert.equal((await db.query('SELECT 1 FROM users WHERE id=$1', [userId])).rowCount, 1);

  const deleted = await app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${token}` },
    payload: { password },
    remoteAddress: '127.0.0.11'
  });
  assert.equal(deleted.statusCode, 200, deleted.body);
  assert.deepEqual(deleted.json(), { deleted: true });
  assert.equal((await db.query('SELECT 1 FROM users WHERE id=$1', [userId])).rowCount, 0);

  const staleToken = await app.inject({
    method: 'GET', url: '/api/me',
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(staleToken.statusCode, 401);
});

test('authenticated password change invalidates outstanding password reset links', async () => {
  const email = 'password_change_reset_invalidation@example.test';
  const userId = await createUser('pwd_reset_invalidate', email);
  const currentPassword = 'Current-Password-For-AVERON-2026!';
  const passwordHash = await argon2.hash(currentPassword);
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [userId,passwordHash]);

  const resetToken = randomUUID();
  const tokenHash = createHash('sha256').update(resetToken).digest('hex');
  await db.query(
    'INSERT INTO password_reset_tokens(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval \'30 minutes\')',
    [userId,tokenHash]
  );
  const accessToken = await createAccessToken(userId,email);
  const response = await app.inject({
    method: 'POST',
    url: '/auth/password/change',
    headers: { authorization: `Bearer ${accessToken}` },
    payload: {
      currentPassword,
      newPassword: 'Brand-New-Unique-Password-AVERON-2026!'
    }
  });
  assert.equal(response.statusCode,200,response.body);
  assert.equal(response.json().changed,true);

  const reset = await db.query<{ consumed_at: Date | null }>(
    'SELECT consumed_at FROM password_reset_tokens WHERE token_hash=$1',
    [tokenHash]
  );
  assert.ok(reset.rows[0]?.consumed_at);

  const reuse = await app.inject({
    method: 'POST',
    url: '/auth/password/reset',
    payload: {
      token: resetToken,
      password: 'Another-Unique-Password-AVERON-2026!'
    }
  });
  assert.equal(reuse.statusCode,400,reuse.body);
  assert.equal(reuse.json().error,'invalid_or_expired_reset_token');
});

test('password reset locks its token after five invalid 2FA attempts', async () => {
  const userId = await createUser('reset_2fa_lock', 'reset_2fa_lock@example.test');
  const currentPasswordHash = await argon2.hash('Current-Password-For-Reset-2026!');
  await db.query(
    'UPDATE users SET password_hash=$2,two_factor_enabled=true,two_factor_secret=$3 WHERE id=$1',
    [userId,currentPasswordHash,'invalid-encrypted-secret']
  );
  const resetToken = randomUUID();
  const tokenHash = createHash('sha256').update(resetToken).digest('hex');
  await db.query(
    'INSERT INTO password_reset_tokens(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval \'30 minutes\')',
    [userId,tokenHash]
  );

  for (let attempt = 1; attempt <= 5; attempt += 1) {
    const response = await app.inject({
      method: 'POST',
      url: '/auth/password/reset',
      payload: {
        token: resetToken,
        password: 'New-Unique-Password-For-AVERON-2026!',
        code: '000000'
      },
      remoteAddress: '127.0.0.31'
    });
    assert.equal(response.statusCode, 401, response.body);
    assert.equal(
      response.json().error,
      attempt === 5 ? 'two_factor_challenge_locked' : 'two_factor_verification_required'
    );
  }

  const stored = await db.query<{ two_factor_attempts: number; consumed_at: Date | null }>(
    'SELECT two_factor_attempts,consumed_at FROM password_reset_tokens WHERE token_hash=$1',
    [tokenHash]
  );
  assert.equal(stored.rows[0]?.two_factor_attempts, 5);
  assert.ok(stored.rows[0]?.consumed_at);
  const account = await db.query<{ password_hash: string }>(
    'SELECT password_hash FROM users WHERE id=$1',
    [userId]
  );
  assert.equal(account.rows[0]?.password_hash, currentPasswordHash);
});

test('account deletion requires a valid second factor', async () => {
  const userId = await createUser('delete_account_2fa', 'delete_account_2fa@example.test');
  const password = 'Integration-Delete-Password-2026!';
  await db.query(
    'UPDATE users SET password_hash=$2,two_factor_enabled=true,two_factor_secret=$3 WHERE id=$1',
    [userId, await argon2.hash(password), 'invalid-encrypted-secret']
  );
  const token = await createAccessToken(userId, 'delete_account_2fa@example.test');

  const noCode = await app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${token}` },
    payload: { password },
    remoteAddress: '127.0.0.12'
  });
  assert.equal(noCode.statusCode, 401);
  assert.equal(noCode.json().error, 'invalid_two_factor_code');

  const invalidCode = await app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${token}` },
    payload: { password, code: '000000' },
    remoteAddress: '127.0.0.12'
  });
  assert.equal(invalidCode.statusCode, 401);
  assert.equal((await db.query('SELECT 1 FROM users WHERE id=$1', [userId])).rowCount, 1);
});

test('account deletion is blocked while the user owns a community', async () => {
  const ownerId = await createUser('delete_account_owner', 'delete_account_owner@example.test');
  const memberId = await createUser('delete_account_owner_member', 'delete_account_owner_member@example.test');
  const bannedMemberId = await createUser('delete_account_owner_banned', 'delete_account_owner_banned@example.test');
  const password = 'Integration-Delete-Password-2026!';
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [ownerId, await argon2.hash(password)]);
  const token = await createAccessToken(ownerId, 'delete_account_owner@example.test');
  const { serverId } = await createCommunity(ownerId, memberId, bannedMemberId);

  const response = await app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${token}` },
    payload: { password },
    remoteAddress: '127.0.0.13'
  });
  assert.equal(response.statusCode, 409);
  assert.equal(response.json().error, 'community_ownership_transfer_required');
  assert.equal((await db.query('SELECT owner_id FROM community_servers WHERE id=$1', [serverId])).rows[0]?.owner_id, ownerId);
  assert.equal((await db.query('SELECT 1 FROM users WHERE id=$1', [ownerId])).rowCount, 1);
});

test('account deletion preserves suspicious activity audit events while anonymizing user references', async () => {
  const userId = await createUser('delete_account_audit', 'delete_account_audit@example.test');
  const password = 'Integration-Delete-Password-2026!';
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [userId, await argon2.hash(password)]);
  const token = await createAccessToken(userId, 'delete_account_audit@example.test');
  const event = await db.query<{id:string}>(
    "INSERT INTO suspicious_activity_events(actor_id,signal_type,risk_points,details) VALUES($1,'login_attack_target',35,'{}'::jsonb) RETURNING id",
    [userId]
  );

  const response = await app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${token}` },
    payload: { password },
    remoteAddress: '127.0.0.15'
  });

  assert.equal(response.statusCode, 200, response.body);
  const preserved = await db.query<{actor_id:string|null;actor_deleted:boolean;subject_user_deleted:boolean}>(
    'SELECT actor_id,actor_deleted,subject_user_deleted FROM suspicious_activity_events WHERE id=$1',
    [event.rows[0]!.id]
  );
  assert.equal(preserved.rowCount, 1);
  assert.equal(preserved.rows[0]?.actor_id, null);
  assert.equal(preserved.rows[0]?.actor_deleted, true);
  assert.equal(preserved.rows[0]?.subject_user_deleted, false);
});

test('account deletion preserves moderation reports and anonymizes reporter and target identities', async () => {
  const reporterId = await createUser('delete_report_reporter', 'delete_report_reporter@example.test');
  const firstTargetId = await createUser('delete_report_first_target', 'delete_report_first_target@example.test');
  const secondReporterId = await createUser('delete_report_second_reporter', 'delete_report_second_reporter@example.test');
  const deletedTargetId = await createUser('delete_report_deleted_target', 'delete_report_deleted_target@example.test');
  const adminId = await createUser('delete_report_admin', 'delete_report_admin@example.test');
  const password = 'Integration-Delete-Password-2026!';
  for (const id of [reporterId, deletedTargetId]) {
    await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [id, await argon2.hash(password)]);
  }
  await db.query('UPDATE users SET is_platform_admin=true WHERE id=$1', [adminId]);

  const reporterToken = await createAccessToken(reporterId, 'delete_report_reporter@example.test');
  const targetToken = await createAccessToken(deletedTargetId, 'delete_report_deleted_target@example.test');
  const adminToken = await createAccessToken(adminId, 'delete_report_admin@example.test');

  const reporterReport = await db.query<{id:string}>(
    "INSERT INTO user_reports(reporter_id,target_user_id,category,description) VALUES($1,$2,'spam','report from deleted reporter') RETURNING id",
    [reporterId, firstTargetId]
  );
  const targetReport = await db.query<{id:string}>(
    "INSERT INTO user_reports(reporter_id,target_user_id,category,description) VALUES($1,$2,'harassment','report about deleted target') RETURNING id",
    [secondReporterId, deletedTargetId]
  );

  const deletedReporterResponse = await app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${reporterToken}` },
    payload: { password },
    remoteAddress: '127.0.0.16'
  });
  assert.equal(deletedReporterResponse.statusCode, 200, deletedReporterResponse.body);

  const deletedTargetResponse = await app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${targetToken}` },
    payload: { password },
    remoteAddress: '127.0.0.17'
  });
  assert.equal(deletedTargetResponse.statusCode, 200, deletedTargetResponse.body);

  const rows = await db.query<{
    id:string;reporter_id:string|null;target_user_id:string|null;reporter_deleted:boolean;target_deleted:boolean;
  }>(
    'SELECT id,reporter_id,target_user_id,reporter_deleted,target_deleted FROM user_reports WHERE id=ANY($1::uuid[])',
    [[reporterReport.rows[0]!.id,targetReport.rows[0]!.id]]
  );
  assert.equal(rows.rowCount, 2);
  const fromDeletedReporter = rows.rows.find(row => row.id === reporterReport.rows[0]!.id);
  assert.equal(fromDeletedReporter?.reporter_id, null);
  assert.equal(fromDeletedReporter?.reporter_deleted, true);
  assert.equal(fromDeletedReporter?.target_user_id, firstTargetId);
  const aboutDeletedTarget = rows.rows.find(row => row.id === targetReport.rows[0]!.id);
  assert.equal(aboutDeletedTarget?.target_user_id, null);
  assert.equal(aboutDeletedTarget?.target_deleted, true);
  assert.equal(aboutDeletedTarget?.reporter_id, secondReporterId);

  const listing = await app.inject({
    method: 'GET', url: '/api/admin/reports',
    headers: { authorization: `Bearer ${adminToken}` }
  });
  assert.equal(listing.statusCode, 200, listing.body);
  const reports = listing.json().reports as Array<{id:string;reporterUsername:string;targetUsername:string}>;
  assert.equal(reports.length, 2);
  assert.ok(reports.every(report => report.reporterUsername === 'Удалённый пользователь' || report.targetUsername === 'Удалённый пользователь'));

  const finding = await app.inject({
    method: 'PATCH', url: `/api/admin/reports/${targetReport.rows[0]!.id}`,
    headers: { authorization: `Bearer ${adminToken}` },
    payload: { status: 'resolved', resolutionNote: 'Target account was deleted', finding: 'substantiated' }
  });
  assert.equal(finding.statusCode, 409);
  assert.equal(finding.json().error, 'reported_account_deleted');
  assert.equal((await db.query('SELECT status FROM user_reports WHERE id=$1',[targetReport.rows[0]!.id])).rows[0]?.status, 'open');
});

test('account deletion preserves community bans issued by the deleted moderator', async () => {
  const ownerId = await createUser('delete_ban_owner', 'delete_ban_owner@example.test');
  const moderatorId = await createUser('delete_ban_moderator', 'delete_ban_moderator@example.test');
  const bannedUserId = await createUser('delete_ban_target', 'delete_ban_target@example.test');
  const password = 'Integration-Delete-Password-2026!';
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [moderatorId, await argon2.hash(password)]);
  const token = await createAccessToken(moderatorId, 'delete_ban_moderator@example.test');
  const { serverId } = await createCommunity(ownerId, moderatorId, bannedUserId);
  const createdBan = await db.query(
    'UPDATE community_bans SET reason=$3,banned_by=$4 WHERE server_id=$1 AND user_id=$2 RETURNING user_id',
    [serverId,bannedUserId,'integration ban',moderatorId]
  );
  assert.equal(createdBan.rowCount, 1);

  const deleted = await app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${token}` },
    payload: { password },
    remoteAddress: '127.0.0.18'
  });
  assert.equal(deleted.statusCode, 200, deleted.body);

  const ban = await db.query<{user_id:string;banned_by:string|null;reason:string}>(
    'SELECT user_id,banned_by,reason FROM community_bans WHERE server_id=$1 AND user_id=$2',
    [serverId,bannedUserId]
  );
  assert.equal(ban.rowCount, 1);
  assert.equal(ban.rows[0]?.user_id, bannedUserId);
  assert.equal(ban.rows[0]?.banned_by, null);
  assert.equal(ban.rows[0]?.reason, 'integration ban');
});

test('account deletion preserves and anonymizes account security and reputation audit events', async () => {
  const targetId = await createUser('delete_account_full_audit', 'delete_account_full_audit@example.test');
  const reporterId = await createUser('del_audit_reporter', 'delete_account_full_audit_reporter@example.test');
  const reviewerId = await createUser('del_audit_reviewer', 'delete_account_full_audit_reviewer@example.test');
  const password = 'Integration-Delete-Password-2026!';
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [targetId, await argon2.hash(password)]);
  const token = await createAccessToken(targetId, 'delete_account_full_audit@example.test');

  const report = await db.query<{id:string}>(
    "INSERT INTO user_reports(reporter_id,target_user_id,category,description) VALUES($1,$2,'harassment','reputation audit retention') RETURNING id",
    [reporterId,targetId]
  );
  const reputationEvent = await db.query<{id:string}>(
    "INSERT INTO account_reputation_events(user_id,source_report_id,actor_id,finding,delta) VALUES($1,$2,$3,'substantiated',-12) RETURNING id",
    [targetId,report.rows[0]!.id,reviewerId]
  );
  const securityEvent = await db.query<{id:string}>(
    "INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'session_anomaly_revoked','192.0.2.45','Integration Browser', $2::jsonb) RETURNING id",
    [targetId,JSON.stringify({reason:'test',sessionId:'session-secret',previousIp:'192.0.2.10',currentIp:'192.0.2.45',previousClient:'old-client',currentClient:'new-client',attempts:3})]
  );

  const deleted = await app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${token}` },
    payload: { password },
    remoteAddress: '127.0.0.19'
  });
  assert.equal(deleted.statusCode, 200, deleted.body);

  const security = await db.query<{
    user_id:string|null;user_deleted:boolean;ip_address:string|null;user_agent:string|null;details:Record<string,unknown>;
  }>(
    'SELECT user_id,user_deleted,ip_address,user_agent,details FROM account_security_events WHERE id=$1',
    [securityEvent.rows[0]!.id]
  );
  assert.equal(security.rowCount,1);
  assert.equal(security.rows[0]?.user_id,null);
  assert.equal(security.rows[0]?.user_deleted,true);
  assert.equal(security.rows[0]?.ip_address,null);
  assert.equal(security.rows[0]?.user_agent,null);
  assert.deepEqual(security.rows[0]?.details,{reason:'test',attempts:3});

  const reputation = await db.query<{
    user_id:string|null;user_deleted:boolean;source_report_id:string|null;source_report_deleted:boolean;
    actor_id:string|null;finding:string;delta:number;
  }>(
    'SELECT user_id,user_deleted,source_report_id,source_report_deleted,actor_id,finding,delta FROM account_reputation_events WHERE id=$1',
    [reputationEvent.rows[0]!.id]
  );
  assert.equal(reputation.rowCount,1);
  assert.equal(reputation.rows[0]?.user_id,null);
  assert.equal(reputation.rows[0]?.user_deleted,true);
  assert.equal(reputation.rows[0]?.source_report_id,report.rows[0]!.id);
  assert.equal(reputation.rows[0]?.source_report_deleted,false);
  assert.equal(reputation.rows[0]?.actor_id,reviewerId);
  assert.equal(reputation.rows[0]?.finding,'substantiated');
  assert.equal(reputation.rows[0]?.delta,-12);
});

test('account deletion preserves moderation restrictions and appeals with anonymized identities', async () => {
  const userId = await createUser('delete_appeal_target', 'delete_appeal_target@example.test');
  const moderatorId = await createUser('delete_appeal_moderator', 'delete_appeal_moderator@example.test');
  const password = 'Integration-Delete-Password-2026!';
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [userId, await argon2.hash(password)]);
  const token = await createAccessToken(userId, 'delete_appeal_target@example.test');

  const restriction = await db.query<{id:string}>(
    "INSERT INTO account_moderation_restrictions(user_id,restriction_type,reason,created_by,expires_at) VALUES($1,'messaging','integration restriction',$2,now()+interval '1 day') RETURNING id",
    [userId,moderatorId]
  );
  const appeal = await db.query<{id:string}>(
    "INSERT INTO moderation_appeals(restriction_id,appellant_id,reason) VALUES($1,$2,'integration appeal') RETURNING id",
    [restriction.rows[0]!.id,userId]
  );

  const deleted = await app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${token}` },
    payload: { password },
    remoteAddress: '127.0.0.20'
  });
  assert.equal(deleted.statusCode, 200, deleted.body);

  const preservedRestriction = await db.query<{
    user_id:string|null;user_deleted:boolean;reason:string;created_by:string|null;
  }>(
    'SELECT user_id,user_deleted,reason,created_by FROM account_moderation_restrictions WHERE id=$1',
    [restriction.rows[0]!.id]
  );
  assert.equal(preservedRestriction.rowCount,1);
  assert.equal(preservedRestriction.rows[0]?.user_id,null);
  assert.equal(preservedRestriction.rows[0]?.user_deleted,true);
  assert.equal(preservedRestriction.rows[0]?.reason,'integration restriction');
  assert.equal(preservedRestriction.rows[0]?.created_by,moderatorId);

  const preservedAppeal = await db.query<{
    appellant_id:string|null;appellant_deleted:boolean;restriction_id:string|null;restriction_deleted:boolean;reason:string;
  }>(
    'SELECT appellant_id,appellant_deleted,restriction_id,restriction_deleted,reason FROM moderation_appeals WHERE id=$1',
    [appeal.rows[0]!.id]
  );
  assert.equal(preservedAppeal.rowCount,1);
  assert.equal(preservedAppeal.rows[0]?.appellant_id,null);
  assert.equal(preservedAppeal.rows[0]?.appellant_deleted,true);
  assert.equal(preservedAppeal.rows[0]?.restriction_id,restriction.rows[0]!.id);
  assert.equal(preservedAppeal.rows[0]?.restriction_deleted,false);
  assert.equal(preservedAppeal.rows[0]?.reason,'integration appeal');
});

test('account deletion rolls back when the database rejects user removal', async () => {
  const userId = await createUser('delete_account_rollback', 'delete_account_rollback@example.test');
  const password = 'Integration-Delete-Password-2026!';
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [userId, await argon2.hash(password)]);
  const token = await createAccessToken(userId, 'delete_account_rollback@example.test');
  const suffix = randomUUID().replace(/-/g, '');
  const functionName = 'reject_account_delete_' + suffix;
  const triggerName = 'reject_account_delete_' + suffix;
  await db.query(`CREATE FUNCTION ${functionName}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'integration delete blocked'; END $$`);
  await db.query(`CREATE TRIGGER ${triggerName} BEFORE DELETE ON users FOR EACH ROW EXECUTE FUNCTION ${functionName}()`);
  try {
    const response = await app.inject({
      method: 'DELETE', url: '/auth/account',
      headers: { authorization: `Bearer ${token}` },
      payload: { password },
      remoteAddress: '127.0.0.14'
    });
    assert.equal(response.statusCode, 500);
    assert.equal((await db.query('SELECT 1 FROM users WHERE id=$1', [userId])).rowCount, 1);
    assert.equal((await db.query('SELECT revoked_at FROM refresh_sessions WHERE user_id=$1', [userId])).rows[0]?.revoked_at, null);
  } finally {
    await db.query(`DROP TRIGGER IF EXISTS ${triggerName} ON users`);
    await db.query(`DROP FUNCTION IF EXISTS ${functionName}()`);
  }
});


test('Socket.IO disconnects a socket immediately after its backing session is revoked', async () => {
  const userId = await createUser('socket_revoked_session', 'socket_revoked_session@example.test');
  const token = await createAccessToken(userId, 'socket_revoked_session@example.test');
  const session = await db.query<{ id: string }>(
    'SELECT id FROM refresh_sessions WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1',
    [userId]
  );
  assert.ok(session.rows[0]?.id);
  const socket = await connectSocket(token);
  try {
    await db.query('UPDATE refresh_sessions SET revoked_at=now() WHERE id=$1', [session.rows[0].id]);
    const disconnected = new Promise<void>((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error('revoked socket remained connected')), 3000);
      socket.once('disconnect', () => {
        clearTimeout(timeout);
        resolve();
      });
    });
    socket.emit('averon:ping', () => undefined);
    await disconnected;
  } finally {
    await disconnectSocket(socket);
  }
});

test('Socket.IO community message edit and delete reject members after an active ban', async () => {
  const ownerId = await createUser('socket_ban_owner', 'socket_ban_owner@example.test');
  const memberId = await createUser('socket_ban_member', 'socket_ban_member@example.test');
  const otherId = await createUser('socket_ban_other', 'socket_ban_other@example.test');
  const { serverId, channelId } = await createCommunity(ownerId, memberId, otherId);
  const message = await db.query<{ id: string }>(
    `INSERT INTO community_messages(channel_id,server_id,sender_id,content)
     VALUES($1,$2,$3,'message created before ban') RETURNING id`,
    [channelId, serverId, memberId]
  );
  await db.query(
    'INSERT INTO community_bans(server_id,user_id,reason,banned_by) VALUES($1,$2,$3,$4)',
    [serverId, memberId, 'integration test ban', ownerId]
  );
  const token = await createAccessToken(memberId, 'socket_ban_member@example.test');
  const socket = await connectSocket(token);
  try {
    const edited = await emitWithAck(socket, 'averon:message:edit', {
      messageId: message.rows[0].id,
      serverId,
      channelId,
      content: 'must not be edited after ban'
    });
    assert.deepEqual(edited, { ok: false, error: 'membership_required' });

    const deleted = await emitWithAck(socket, 'averon:message:delete', {
      messageId: message.rows[0].id,
      serverId,
      channelId
    });
    assert.deepEqual(deleted, { ok: false, error: 'membership_required' });
  } finally {
    await disconnectSocket(socket);
  }
});


test('Socket.IO community message send respects active messaging restrictions', async () => {
  const ownerId = await createUser('socket_restricted_owner', 'socket_restricted_owner@example.test');
  const memberId = await createUser('socket_restricted_member', 'socket_restricted_member@example.test');
  const otherId = await createUser('socket_restricted_other', 'socket_restricted_other@example.test');
  const { serverId, channelId } = await createCommunity(ownerId, memberId, otherId);
  await db.query(
    `INSERT INTO account_moderation_restrictions(user_id,restriction_type,reason,expires_at)
     VALUES($1,'messaging','integration test restriction',now()+interval '1 hour')`,
    [memberId]
  );
  const token = await createAccessToken(memberId, 'socket_restricted_member@example.test');
  const socket = await connectSocket(token);
  try {
    const sent = await emitWithAck(socket, 'averon:message:send', {
      serverId,
      channelId,
      content: 'must be blocked by the active messaging restriction'
    });
    assert.deepEqual(sent, { ok: false, error: 'messaging_restricted' });
    const persisted = await db.query(
      'SELECT 1 FROM community_messages WHERE server_id=$1 AND sender_id=$2',
      [serverId, memberId]
    );
    assert.equal(persisted.rowCount, 0);
  } finally {
    await disconnectSocket(socket);
  }
});


test('Socket.IO user blocks suppress presence and prevent direct-message edits', async () => {
  const senderId = await createUser('socket_block_sender', 'socket_block_sender@example.test');
  const recipientId = await createUser('socket_block_recipient', 'socket_block_recipient@example.test');
  await db.query('INSERT INTO friendships(user_id,friend_id) VALUES($1,$2)', [senderId, recipientId]);
  const message = await db.query<{ id: string }>(
    `INSERT INTO direct_messages(sender_id,recipient_id,content)
     VALUES($1,$2,'original message') RETURNING id`,
    [senderId, recipientId]
  );
  await db.query(
    'INSERT INTO user_blocks(blocker_id,blocked_id) VALUES($1,$2)',
    [recipientId, senderId]
  );

  const recipientToken = await createAccessToken(recipientId, 'socket_block_recipient@example.test');
  const senderToken = await createAccessToken(senderId, 'socket_block_sender@example.test');
  const recipientSocket = await connectSocket(recipientToken);
  const presenceEvents: Array<{ userId: string }> = [];
  recipientSocket.on('averon:presence', (event: { userId: string }) => presenceEvents.push(event));
  const senderSocket = await connectSocket(senderToken);
  try {
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(presenceEvents.some((event) => event.userId === senderId), false);

    const edited = await emitWithAck(senderSocket, 'averon:dm:edit', {
      messageId: message.rows[0].id,
      content: 'must not pass through a block'
    });
    assert.deepEqual(edited, { ok: false, error: 'message_not_found' });
    const persisted = await db.query<{ content: string }>(
      'SELECT content FROM direct_messages WHERE id=$1',
      [message.rows[0].id]
    );
    assert.equal(persisted.rows[0]?.content, 'original message');
  } finally {
    await disconnectSocket(senderSocket);
    await disconnectSocket(recipientSocket);
  }
});


test('concurrent two-factor disable requests serialize and record one audit event', async () => {
  const email = 'two_factor_disable_race@example.test';
  const userId = await createUser('two_factor_disable_race', email);
  const password = 'Two-Factor-Disable-Password-2026!';
  const secret = 'JBSWY3DPEHPK3PXP';
  await db.query(
    'UPDATE users SET password_hash=$2,two_factor_enabled=true,two_factor_secret=$3,two_factor_recovery_hashes=$4 WHERE id=$1',
    [userId, await argon2.hash(password), encryptSecret(secret), ['unused-recovery-hash']]
  );
  const token = await createAccessToken(userId, email);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  const secretBytes: number[] = [];
  for (const character of secret) {
    value = (value << 5) | alphabet.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      secretBytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  const counter = BigInt(Math.floor(Date.now() / 30000));
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(counter);
  const digest = createHmac('sha1', Buffer.from(secretBytes)).update(message).digest();
  const offset = digest[digest.length - 1]! & 15;
  const binary = ((digest[offset]! & 127) << 24) | ((digest[offset + 1]! & 255) << 16)
    | ((digest[offset + 2]! & 255) << 8) | (digest[offset + 3]! & 255);
  const code = String(binary % 1_000_000).padStart(6, '0');

  const sendDisable = () => app.inject({
    method: 'POST',
    url: '/auth/2fa/disable',
    headers: { authorization: `Bearer ${token}` },
    payload: { password, code },
    remoteAddress: '127.0.0.44'
  });
  const responses = await Promise.all([sendDisable(), sendDisable()]);
  assert.deepEqual(responses.map((response) => response.statusCode).sort(), [200, 409]);
  const account = await db.query<{ two_factor_enabled: boolean; two_factor_secret: string | null; two_factor_recovery_hashes: string[] }>(
    'SELECT two_factor_enabled,two_factor_secret,two_factor_recovery_hashes FROM users WHERE id=$1',
    [userId]
  );
  assert.equal(account.rows[0]?.two_factor_enabled, false);
  assert.equal(account.rows[0]?.two_factor_secret, null);
  assert.deepEqual(account.rows[0]?.two_factor_recovery_hashes, []);
  const audit = await db.query(
    "SELECT 1 FROM account_security_events WHERE user_id=$1 AND event_type='two_factor_disabled'",
    [userId]
  );
  assert.equal(audit.rowCount, 1);
});

test('passkey removal records its audit event atomically', async () => {
  const email = 'passkey_remove_audit@example.test';
  const userId = await createUser('passkey_remove_audit', email);
  const accessToken = await createAccessToken(userId, email);
  const passkey = await db.query<{ id: string }>(
    `INSERT INTO passkeys(user_id,credential_id,public_key,counter,label)
     VALUES($1,$2,$3,0,'integration passkey') RETURNING id`,
    [userId, `integration-${randomUUID()}`, Buffer.from([1, 2, 3])]
  );
  const response = await app.inject({
    method: 'DELETE',
    url: `/auth/passkeys/${passkey.rows[0]!.id}`,
    headers: { authorization: `Bearer ${accessToken}` }
  });
  assert.equal(response.statusCode, 200);
  assert.deepEqual(response.json(), { removed: true });
  const removed = await db.query('SELECT 1 FROM passkeys WHERE id=$1', [passkey.rows[0]!.id]);
  assert.equal(removed.rowCount, 0);
  const audit = await db.query(
    "SELECT 1 FROM account_security_events WHERE user_id=$1 AND event_type='passkey_removed'",
    [userId]
  );
  assert.equal(audit.rowCount, 1);
});

test('trusted device endpoints reject sessions under a security hold', async () => {
  const email = 'trusted_device_security_hold@example.test';
  const userId = await createUser('trusted_device_hold', email);
  const accessToken = await createAccessToken(userId, email);
  await db.query('UPDATE users SET security_hold_at=now() WHERE id=$1', [userId]);
  const response = await app.inject({
    method: 'GET',
    url: '/auth/trusted-devices',
    headers: { authorization: `Bearer ${accessToken}` }
  });
  assert.equal(response.statusCode, 401);
  assert.equal(response.json().error, 'session_revoked');
});

test('security holds block every route module using session authentication', async () => {
  const email = 'security_hold_route_matrix@example.test';
  const userId = await createUser('security_hold_route_matrix', email);
  const accessToken = await createAccessToken(userId, email);
  await db.query('UPDATE users SET security_hold_at=now() WHERE id=$1', [userId]);
  const routes = [
    '/api/attachments/' + randomUUID(),
    '/api/servers',
    '/auth/email/status',
    '/api/servers/' + randomUUID() + '/members',
    '/api/me/restrictions',
    '/api/admin/access',
    '/api/me',
    '/api/me/reputation',
    '/api/privacy',
    '/api/admin/security-alerts'
  ];
  for (const url of routes) {
    const response = await app.inject({
      method: 'GET',
      url,
      headers: { authorization: `Bearer ${accessToken}` }
    });
    assert.equal(response.statusCode, 401, `${url}: ${response.body}`);
    assert.equal(response.json().error, 'session_revoked', url);
  }
});

test('email change confirmation is single-use under concurrent GET and POST requests', async () => {
  const email = 'email_change_race@example.test';
  const userId = await createUser('email_change_race', email);
  const token = randomUUID() + randomUUID();
  const tokenHash = createHash('sha256').update(token).digest('hex');
  const pendingEmail = 'email_change_race_new@example.test';
  await db.query(
    `INSERT INTO email_change_requests(user_id,pending_email,pending_email_normalized,token_hash,expires_at)
     VALUES($1,$2,$2,$3,now()+interval '30 minutes')`,
    [userId, pendingEmail, tokenHash]
  );
  const accessToken = await createAccessToken(userId, email);
  const headers = { authorization: `Bearer ${accessToken}` };
  const responses = await Promise.all([
    app.inject({ method: 'GET', url: `/auth/email/change/confirm?token=${encodeURIComponent(token)}` }),
    app.inject({ method: 'POST', url: '/auth/email/change/confirm', headers, payload: { token } })
  ]);
  assert.deepEqual(responses.map((response) => response.statusCode).sort(), [200, 400]);
  const account = await db.query<{ email: string; email_verified_at: Date | null }>(
    'SELECT email,email_verified_at FROM users WHERE id=$1',
    [userId]
  );
  assert.equal(account.rows[0]?.email, pendingEmail);
  assert.ok(account.rows[0]?.email_verified_at);
  const audit = await db.query(
    "SELECT 1 FROM account_security_events WHERE user_id=$1 AND event_type='email_changed'",
    [userId]
  );
  assert.equal(audit.rowCount, 1);
  const sessions = await db.query<{ revoked_at: Date | null }>(
    'SELECT revoked_at FROM refresh_sessions WHERE user_id=$1',
    [userId]
  );
  assert.ok(sessions.rows.every((session) => session.revoked_at));
});

test('two-factor activation is rate limited after repeated attempts', async () => {
  const email = 'two_factor_enable_limit@example.test';
  const userId = await createUser('two_factor_enable_limit', email);
  await db.query(
    'UPDATE users SET two_factor_pending_secret=$2 WHERE id=$1',
    [userId, 'invalid-encrypted-pending-secret']
  );
  const token = await createAccessToken(userId, email);

  for (let attempt = 0; attempt < 5; attempt++) {
    const response = await app.inject({
      method: 'POST',
      url: '/auth/2fa/enable',
      headers: { authorization: `Bearer ${token}` },
      payload: { code: '000000' }
    });
    assert.equal(response.statusCode, 400, response.body);
    assert.deepEqual(response.json(), { error: 'invalid_pending_secret' });
  }

  const limited = await app.inject({
    method: 'POST',
    url: '/auth/2fa/enable',
    headers: { authorization: `Bearer ${token}` },
    payload: { code: '000000' }
  });
  assert.equal(limited.statusCode, 429, limited.body);
});

test('notification API rejects a JWT after its backing session is revoked', async () => {
  const userId = await createUser('notifications_revoked', 'notifications_revoked@example.test');
  const token = await createAccessToken(userId, 'notifications_revoked@example.test');
  const session = await db.query<{ id: string }>(
    'SELECT id FROM refresh_sessions WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1',
    [userId]
  );
  assert.ok(session.rows[0]?.id);
  await db.query('UPDATE refresh_sessions SET revoked_at=now() WHERE id=$1', [session.rows[0].id]);
  const response = await app.inject({
    method: 'GET',
    url: '/api/notifications',
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(response.statusCode, 401);
  assert.deepEqual(response.json(), { error: 'session_revoked' });
});

test('HTTP conversations and message edits respect blocks in either direction', async () => {
  const senderId = await createUser('http_block_sender', 'http_block_sender@example.test');
  const recipientId = await createUser('http_block_recipient', 'http_block_recipient@example.test');
  await db.query(
    'INSERT INTO friendships(user_id,friend_id) VALUES($1,$2),($2,$1)',
    [senderId, recipientId]
  );
  const message = await db.query<{ id: string }>(
    `INSERT INTO direct_messages(sender_id,recipient_id,content)
     VALUES($1,$2,'message before block') RETURNING id`,
    [senderId, recipientId]
  );
  await db.query('INSERT INTO user_blocks(blocker_id,blocked_id) VALUES($1,$2)', [recipientId, senderId]);
  const token = await createAccessToken(senderId, 'http_block_sender@example.test');

  const blockedSend = await app.inject({
    method: 'POST',
    url: `/api/messages/${recipientId}`,
    headers: { authorization: `Bearer ${token}` },
    payload: { content: 'must not send after block' }
  });
  assert.equal(blockedSend.statusCode, 403, blockedSend.body);
  assert.deepEqual(blockedSend.json(), { error: 'direct_messages_not_allowed' });

  const blockedFriendRequest = await app.inject({
    method: 'POST',
    url: `/api/friend-requests/${recipientId}`,
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(blockedFriendRequest.statusCode, 403, blockedFriendRequest.body);
  assert.deepEqual(blockedFriendRequest.json(), { error: 'user_blocked' });

  const socket = await connectSocket(token);
  try {
    const realtimeSend = await emitWithAck(socket, 'averon:dm:send', {
      recipientId,
      content: 'must not send over realtime after block'
    });
    assert.equal(realtimeSend.ok, false);
    assert.equal(realtimeSend.error, 'direct_messages_not_allowed');
  } finally {
    await disconnectSocket(socket);
  }

  const conversations = await app.inject({
    method: 'GET',
    url: '/api/conversations',
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(conversations.statusCode, 200);
  assert.equal(conversations.json().conversations.some((item: { userId: string }) => item.userId === recipientId), false);

  const edited = await app.inject({
    method: 'PATCH',
    url: `/api/messages/${message.rows[0].id}`,
    headers: { authorization: `Bearer ${token}` },
    payload: { content: 'must not be editable after block' }
  });
  assert.equal(edited.statusCode, 404);
  assert.deepEqual(edited.json(), { error: 'message_not_found' });
  const persisted = await db.query<{ content: string }>(
    'SELECT content FROM direct_messages WHERE id=$1',
    [message.rows[0].id]
  );
  assert.equal(persisted.rows[0]?.content, 'message before block');
});


test('community moderators cannot promote themselves or others to admin', async () => {
  const ownerId = await createUser('role_guard_owner', 'role_guard_owner@example.test');
  const moderatorId = await createUser('role_guard_moderator', 'role_guard_moderator@example.test');
  const memberId = await createUser('role_guard_member', 'role_guard_member@example.test');
  const { serverId } = await createCommunity(ownerId, moderatorId, memberId);
  await db.query("UPDATE community_members SET role='moderator' WHERE server_id=$1 AND user_id=$2", [serverId, moderatorId]);
  await db.query(
    `INSERT INTO community_role_permissions(server_id,role,permissions)
     VALUES($1,'moderator',$2::jsonb)`,
    [serverId, JSON.stringify({
      manage_server: false, manage_channels: false, manage_roles: true,
      create_invite: false, kick_members: false, ban_members: false,
      moderate_voice: false, manage_reports: false
    })]
  );
  const token = await createAccessToken(moderatorId, 'role_guard_moderator@example.test');
  const selfPromotion = await app.inject({
    method: 'PATCH',
    url: `/api/servers/${serverId}/members/${moderatorId}/role`,
    headers: { authorization: `Bearer ${token}` },
    payload: { role: 'admin' }
  });
  assert.equal(selfPromotion.statusCode, 403, selfPromotion.body);
  assert.equal(selfPromotion.json().error, 'only_owner_can_manage_admins');
  const otherPromotion = await app.inject({
    method: 'PATCH',
    url: `/api/servers/${serverId}/members/${memberId}/role`,
    headers: { authorization: `Bearer ${token}` },
    payload: { role: 'admin' }
  });
  assert.equal(otherPromotion.statusCode, 403, otherPromotion.body);
  const roles = await db.query<{ user_id: string; role: string }>(
    'SELECT user_id,role FROM community_members WHERE server_id=$1 AND user_id=ANY($2::uuid[])',
    [serverId, [moderatorId, memberId]]
  );
  assert.equal(roles.rows.find((row) => row.user_id === moderatorId)?.role, 'moderator');
  assert.equal(roles.rows.find((row) => row.user_id === memberId)?.role, 'member');
});


test('only the community owner can change role permission policies', async () => {
  const ownerId = await createUser('permission_policy_owner', 'permission_policy_owner@example.test');
  const moderatorId = await createUser('permission_policy_moderator', 'permission_policy_moderator@example.test');
  const memberId = await createUser('permission_policy_member', 'permission_policy_member@example.test');
  const { serverId } = await createCommunity(ownerId, moderatorId, memberId);
  await db.query("UPDATE community_members SET role='moderator' WHERE server_id=$1 AND user_id=$2", [serverId, moderatorId]);
  await db.query(
    `INSERT INTO community_role_permissions(server_id,role,permissions)
     VALUES($1,'moderator',$2::jsonb)`,
    [serverId, JSON.stringify({
      manage_server: false, manage_channels: false, manage_roles: true,
      create_invite: false, kick_members: false, ban_members: false,
      moderate_voice: false, manage_reports: false
    })]
  );
  const token = await createAccessToken(moderatorId, 'permission_policy_moderator@example.test');
  const response = await app.inject({
    method: 'PATCH',
    url: `/api/servers/${serverId}/role-permissions/admin`,
    headers: { authorization: `Bearer ${token}` },
    payload: {
      manage_server: true, manage_channels: true, manage_roles: true,
      create_invite: true, kick_members: true, ban_members: true,
      moderate_voice: true, manage_reports: true
    }
  });
  assert.equal(response.statusCode, 403, response.body);
  assert.equal(response.json().error, 'owner_only');
  const policy = await db.query(
    "SELECT 1 FROM community_role_permissions WHERE server_id=$1 AND role='admin'",
    [serverId]
  );
  assert.equal(policy.rowCount, 0);
});

test('platform admin review actions recheck privileges inside the write transaction', async () => {
  const adminEmail = 'platform_admin_review@example.test';
  const adminId = await createUser('platform_admin_review', adminEmail);
  const targetId = await createUser('platform_admin_review_target', 'platform_admin_review_target@example.test');
  await db.query('UPDATE users SET is_platform_admin=true WHERE id=$1', [adminId]);
  const token = await createAccessToken(adminId, adminEmail);
  const firstEvent = await db.query<{ id: string }>(
    `INSERT INTO suspicious_activity_events(actor_id,signal_type,risk_points,details)
     VALUES($1,'login_attack_target',10,'{}'::jsonb) RETURNING id`,
    [targetId]
  );

  const reviewed = await app.inject({
    method: 'PATCH',
    url: `/api/admin/suspicious-activity/${firstEvent.rows[0]!.id}/review`,
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(reviewed.statusCode, 200, reviewed.body);
  const firstState = await db.query<{ reviewed_by: string | null }>(
    'SELECT reviewed_by FROM suspicious_activity_events WHERE id=$1',
    [firstEvent.rows[0]!.id]
  );
  assert.equal(firstState.rows[0]?.reviewed_by, adminId);

  await db.query('UPDATE users SET is_platform_admin=false WHERE id=$1', [adminId]);
  for (const url of [
    '/api/admin/access',
    '/api/admin/restrictions',
    '/api/admin/appeals',
    '/api/admin/security-alerts',
    '/api/admin/suspicious-accounts',
    '/api/admin/reports'
  ]) {
    const read = await app.inject({
      method: 'GET',
      url,
      headers: { authorization: `Bearer ${token}` }
    });
    assert.equal(read.statusCode, 403, `${url}: ${read.body}`);
    assert.deepEqual(read.json(), { error: 'platform_admin_required' });
  }
  const secondEvent = await db.query<{ id: string }>(
    `INSERT INTO suspicious_activity_events(actor_id,signal_type,risk_points,details)
     VALUES($1,'login_attack_target',10,'{}'::jsonb) RETURNING id`,
    [targetId]
  );
  const rejected = await app.inject({
    method: 'PATCH',
    url: `/api/admin/suspicious-activity/${secondEvent.rows[0]!.id}/review`,
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(rejected.statusCode, 403, rejected.body);
  assert.deepEqual(rejected.json(), { error: 'platform_admin_required' });
  const secondState = await db.query<{ reviewed_at: Date | null; reviewed_by: string | null }>(
    'SELECT reviewed_at,reviewed_by FROM suspicious_activity_events WHERE id=$1',
    [secondEvent.rows[0]!.id]
  );
  assert.equal(secondState.rows[0]?.reviewed_at, null);
  assert.equal(secondState.rows[0]?.reviewed_by, null);
});


test('platform report review commits reputation finding and audit atomically', async () => {
  const adminEmail = 'platform_report_finding_admin@example.test';
  const adminId = await createUser('platform_report_finding_admin', adminEmail);
  const reporterId = await createUser('platform_report_finding_reporter', 'platform_report_finding_reporter@example.test');
  const targetId = await createUser('platform_report_finding_target', 'platform_report_finding_target@example.test');
  await db.query('UPDATE users SET is_platform_admin=true WHERE id=$1', [adminId]);
  const report = await db.query<{ id: string }>(
    `INSERT INTO user_reports(reporter_id,target_user_id,category,description)
     VALUES($1,$2,'harassment','Integration test report') RETURNING id`,
    [reporterId, targetId]
  );
  const token = await createAccessToken(adminId, adminEmail);
  const response = await app.inject({
    method: 'PATCH',
    url: `/api/admin/reports/${report.rows[0]!.id}`,
    headers: { authorization: `Bearer ${token}` },
    payload: { status: 'resolved', resolutionNote: 'Reviewed', finding: 'substantiated' }
  });
  assert.equal(response.statusCode, 200, response.body);
  const state = await db.query<{ status: string; reputation_score: number; delta: number; audit_count: number }>(
    `SELECT r.status,u.reputation_score,e.delta,
            (SELECT count(*)::int FROM moderation_audit_log l
             WHERE l.actor_id=$2::uuid AND l.action='dm_report_reviewed'
               AND l.details->>'reportId'=$1::text) AS audit_count
     FROM user_reports r
     JOIN users u ON u.id=r.target_user_id
     JOIN account_reputation_events e ON e.source_report_id=r.id
     WHERE r.id=$1::uuid`,
    [report.rows[0]!.id, adminId]
  );
  assert.equal(state.rows[0]?.status, 'resolved');
  assert.equal(state.rows[0]?.reputation_score, 38);
  assert.equal(state.rows[0]?.delta, -12);
  assert.equal(state.rows[0]?.audit_count, 1);
});

