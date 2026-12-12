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


function integrationTotp(secret: string, timestamp = Date.now()) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of secret) {
    const index = alphabet.indexOf(char);
    if (index < 0) throw new Error('Invalid test TOTP secret');
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(Math.floor(timestamp / 30000)));
  const digest = createHmac('sha1', Buffer.from(bytes)).update(message).digest();
  const offset = digest[digest.length - 1]! & 15;
  const binary = ((digest[offset]! & 127) << 24) | ((digest[offset + 1]! & 255) << 16) | ((digest[offset + 2]! & 255) << 8) | (digest[offset + 3]! & 255);
  return String(binary % 1_000_000).padStart(6, '0');
}

async function createSessionCredentials(userId: string, email: string) {
  const sessionId = randomUUID();
  const refreshToken = randomUUID() + randomUUID();
  const tokenHash = createHash('sha256').update(refreshToken).digest('hex');
  await db.query(
    'INSERT INTO refresh_sessions(id,user_id,token_hash,expires_at) VALUES($1,$2,$3,now()+interval \'10 minutes\')',
    [sessionId, userId, tokenHash]
  );
  const accessToken = await new SignJWT({ email, sid: sessionId })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(userId)
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(config.jwtSecret);
  return { accessToken, refreshToken, sessionId };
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
  const blockedConversations = await app.inject({
    method: 'GET',
    url: '/api/conversations',
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(blockedConversations.statusCode, 200, blockedConversations.body);
  assert.deepEqual(blockedConversations.json().conversations, [], 'blocked users and their message previews must not appear in conversations');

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

  await db.query("UPDATE community_members SET role='admin' WHERE server_id=$1 AND user_id=$2", [serverId, bannedId]);

  const bannedServerList = await app.inject({
    method: 'GET',
    url: '/api/servers',
    headers: { authorization: `Bearer ${bannedToken}` }
  });
  assert.equal(bannedServerList.statusCode, 200);
  assert.deepEqual(bannedServerList.json().servers, [], 'banned communities must not remain visible in the member server list');

  const memberRoster = await app.inject({
    method: 'GET',
    url: `/api/servers/${serverId}/members`,
    headers: { authorization: `Bearer ${uploaderToken}` }
  });
  assert.equal(memberRoster.statusCode, 200, memberRoster.body);
  assert.equal(memberRoster.json().members.some((member: { userId: string }) => member.userId === bannedId), false, 'banned accounts must not appear in the community roster');

  const bannedChannels = await app.inject({
    method: 'GET',
    url: `/api/servers/${serverId}/channels`,
    headers: { authorization: `Bearer ${bannedToken}` }
  });
  assert.equal(bannedChannels.statusCode, 403, 'banned members must not list private community channels');

  const bannedMessages = await app.inject({
    method: 'GET',
    url: `/api/servers/${serverId}/channels/${channelId}/messages`,
    headers: { authorization: `Bearer ${bannedToken}` }
  });
  assert.equal(bannedMessages.statusCode, 403, 'banned members must not read community message history');

  const bannedMembers = await app.inject({
    method: 'GET',
    url: `/api/servers/${serverId}/members`,
    headers: { authorization: `Bearer ${bannedToken}` }
  });
  assert.equal(bannedMembers.statusCode, 403, 'banned members must not list private community membership');

  const ownerToken = await createAccessToken(ownerId, 'community_owner@example.test');
  const bannedRoleChange = await app.inject({
    method: 'PATCH',
    url: `/api/servers/${serverId}/members/${bannedId}/role`,
    headers: { authorization: `Bearer ${ownerToken}` },
    payload: { role: 'admin' }
  });
  assert.equal(bannedRoleChange.statusCode, 404, 'banned accounts must not be eligible for community role changes');

  const bannedOwnershipTransfer = await app.inject({
    method: 'POST',
    url: `/api/servers/${serverId}/transfer-ownership`,
    headers: { authorization: `Bearer ${ownerToken}` },
    payload: { userId: bannedId }
  });
  assert.equal(bannedOwnershipTransfer.statusCode, 404, 'ownership must not be transferred to a banned account');

  const bannedManage = await app.inject({
    method: 'PATCH',
    url: `/api/servers/${serverId}`,
    headers: { authorization: `Bearer ${bannedToken}` },
    payload: { name: 'Unauthorized community takeover' }
  });
  assert.equal(bannedManage.statusCode, 403, 'a banned admin must not retain community management permissions');

  const bannedReport = await app.inject({
    method: 'POST',
    url: '/api/reports',
    headers: { authorization: `Bearer ${bannedToken}` },
    payload: {
      targetUserId: uploaderId,
      category: 'spam',
      description: 'A banned account must not use a stale membership to report messages',
      serverId,
      channelId,
      communityMessageId: messageId
    }
  });
  assert.equal(bannedReport.statusCode, 403, 'banned members must not submit community message reports');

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

test('an established Socket.IO connection is closed on its first packet after account deletion', async () => {
  const userId = await createUser('delete_live_socket', 'delete_live_socket@example.test');
  const password = 'Integration-Delete-Password-2026!';
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [userId, await argon2.hash(password)]);
  const credentials = await createSessionCredentials(userId, 'delete_live_socket@example.test');
  const socket = await connectSocket(credentials.accessToken);

  try {
    const deleted = await app.inject({
      method: 'DELETE', url: '/auth/account',
      headers: { authorization: `Bearer ${credentials.accessToken}` },
      payload: { password },
      remoteAddress: '127.0.0.22'
    });
    assert.equal(deleted.statusCode, 200, deleted.body);

    const disconnected = new Promise<void>((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error('revoked socket remained connected')), 3000);
      socket.once('disconnect', () => { clearTimeout(timeout); resolve(); });
    });
    socket.emit('heartbeat', { seq: 1 });
    await disconnected;
    assert.equal(socket.connected, false);
  } finally {
    await disconnectSocket(socket);
  }
});

test('deleted accounts cannot reuse old access or refresh tokens', async () => {
  const userId = await createUser('delete_stale_tokens', 'delete_stale_tokens@example.test');
  const password = 'Integration-Delete-Password-2026!';
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [userId, await argon2.hash(password)]);
  const credentials = await createSessionCredentials(userId, 'delete_stale_tokens@example.test');

  const deleted = await app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${credentials.accessToken}` },
    payload: { password }
  });
  assert.equal(deleted.statusCode, 200, deleted.body);

  const staleAccess = await app.inject({
    method: 'GET', url: '/auth/sessions',
    headers: { authorization: `Bearer ${credentials.accessToken}` }
  });
  assert.equal(staleAccess.statusCode, 401, staleAccess.body);

  const staleRefresh = await app.inject({
    method: 'POST', url: '/auth/refresh',
    payload: { refreshToken: credentials.refreshToken }
  });
  assert.equal(staleRefresh.statusCode, 401, staleRefresh.body);
  assert.equal((await db.query('SELECT 1 FROM users WHERE id=$1', [userId])).rowCount, 0);
  assert.equal((await db.query('SELECT 1 FROM refresh_sessions WHERE user_id=$1', [userId])).rowCount, 0);
});

test('account deletion serializes against a concurrent refresh-token rotation', async () => {
  const userId = await createUser('delete_refresh_race', 'delete_refresh_race@example.test');
  const password = 'Integration-Delete-Password-2026!';
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [userId, await argon2.hash(password)]);
  const credentials = await createSessionCredentials(userId, 'delete_refresh_race@example.test');

  const [deleted, refreshed] = await Promise.all([
    app.inject({
      method: 'DELETE', url: '/auth/account',
      headers: { authorization: `Bearer ${credentials.accessToken}` },
      payload: { password }
    }),
    app.inject({
      method: 'POST', url: '/auth/refresh',
      payload: { refreshToken: credentials.refreshToken }
    })
  ]);

  assert.equal(deleted.statusCode, 200, deleted.body);
  assert.ok([200, 401].includes(refreshed.statusCode), refreshed.body);
  if (refreshed.statusCode === 200) {
    const rotated = await app.inject({
      method: 'POST', url: '/auth/refresh',
      payload: { refreshToken: refreshed.json().refreshToken }
    });
    assert.equal(rotated.statusCode, 401, rotated.body);
    const accessAfterDelete = await app.inject({
      method: 'GET', url: '/auth/sessions',
      headers: { authorization: `Bearer ${refreshed.json().accessToken}` }
    });
    assert.equal(accessAfterDelete.statusCode, 401, accessAfterDelete.body);
  }

  assert.equal((await db.query('SELECT 1 FROM users WHERE id=$1', [userId])).rowCount, 0);
  assert.equal((await db.query('SELECT 1 FROM refresh_sessions WHERE user_id=$1', [userId])).rowCount, 0);
  assert.equal((await db.query('SELECT 1 FROM refresh_token_history WHERE session_id=$1', [credentials.sessionId])).rowCount, 0);
});

test('parallel account-deletion requests remove the account only once', async () => {
  const userId = await createUser('delete_parallel_requests', 'delete_parallel_requests@example.test');
  const password = 'Integration-Delete-Password-2026!';
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [userId, await argon2.hash(password)]);
  const credentials = await createSessionCredentials(userId, 'delete_parallel_requests@example.test');
  const request = () => app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${credentials.accessToken}` },
    payload: { password },
    remoteAddress: '127.0.0.21'
  });

  const responses = await Promise.all([request(), request()]);
  const statuses = responses.map(response => response.statusCode);
  assert.equal(statuses.filter(status => status === 200).length, 1, JSON.stringify(statuses));
  assert.ok(statuses.every(status => status === 200 || status === 401 || status === 404), JSON.stringify(statuses));
  assert.equal((await db.query('SELECT 1 FROM users WHERE id=$1', [userId])).rowCount, 0);
  assert.equal((await db.query('SELECT 1 FROM refresh_sessions WHERE user_id=$1', [userId])).rowCount, 0);
});

test('account deletion removes community attachment files linked to the deleted user messages', async () => {
  const ownerId = await createUser('delete_attachment_owner', 'delete_attachment_owner@example.test');
  const targetId = await createUser('delete_attachment_target', 'delete_attachment_target@example.test');
  const uploaderId = await createUser('delete_attachment_uploader', 'delete_attachment_uploader@example.test');
  const password = 'Integration-Delete-Password-2026!';
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [targetId, await argon2.hash(password)]);

  const server = await db.query<{ id: string }>(
    'INSERT INTO community_servers(owner_id,name) VALUES($1,$2) RETURNING id',
    [ownerId, 'Deletion attachment test']
  );
  const serverId = server.rows[0]!.id;
  const channel = await db.query<{ id: string }>(
    "INSERT INTO community_channels(server_id,name,kind) VALUES($1,$2,'text') RETURNING id",
    [serverId, 'general']
  );
  const channelId = channel.rows[0]!.id;
  await db.query(
    'INSERT INTO community_members(server_id,user_id,role) VALUES($1,$2,$3),($1,$4,$5)',
    [serverId, targetId, 'member', uploaderId, 'member']
  );
  const message = await db.query<{ id: string }>(
    'INSERT INTO community_messages(channel_id,server_id,sender_id,content) VALUES($1,$2,$3,$4) RETURNING id',
    [channelId, serverId, targetId, 'Message owned by account being deleted']
  );
  const storageKey = randomUUID() + '.txt';
  const attachment = await db.query<{ id: string }>(
    `INSERT INTO community_message_attachments(
       message_id,server_id,channel_id,uploader_id,storage_key,original_name,mime_type,size_bytes
     ) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
    [message.rows[0]!.id, serverId, channelId, uploaderId, storageKey, 'community-note.txt', 'text/plain', 18]
  );
  createdStorageKeys.push(storageKey);
  await mkdir(attachmentDirectory, { recursive: true });
  await writeFile(join(attachmentDirectory, storageKey), 'community file body');
  const token = await createAccessToken(targetId, 'delete_attachment_target@example.test');

  const deleted = await app.inject({
    method: 'DELETE', url: '/auth/account',
    headers: { authorization: `Bearer ${token}` },
    payload: { password },
    remoteAddress: '127.0.0.31'
  });

  assert.equal(deleted.statusCode, 200, deleted.body);
  assert.equal((await db.query('SELECT 1 FROM community_message_attachments WHERE id=$1', [attachment.rows[0]!.id])).rowCount, 0);
  await assert.rejects(readFile(join(attachmentDirectory, storageKey)));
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


test('password reset requests enforce a shared per-email quota without revealing account state', async () => {
  const email = `reset_quota_${randomUUID()}@example.test`;
  const userId = await createUser('reset_quota_' + randomUUID().slice(0, 8), email);
  await db.query('UPDATE users SET email_verified_at=now() WHERE id=$1', [userId]);

  const originalFetch = globalThis.fetch;
  const originalApiKey = config.RESEND_API_KEY;
  const originalEmailFrom = config.EMAIL_FROM;
  let sentEmails = 0;
  config.RESEND_API_KEY = 're_integration_test_key';
  config.EMAIL_FROM = 'AVERON <test@example.test>';
  globalThis.fetch = async () => {
    sentEmails += 1;
    return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } });
  };

  try {
    const responses = [];
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const response = await app.inject({
        method: 'POST',
        url: '/auth/password/forgot',
        payload: { email },
        remoteAddress: `192.0.2.${40 + attempt}`
      });
      assert.equal(response.statusCode, 200, response.body);
      responses.push(response.json());
    }

    assert.deepEqual(responses, [
      { accepted: true },
      { accepted: true },
      { accepted: true },
      { accepted: true }
    ]);
    assert.equal(sentEmails, 3, 'fourth request must be suppressed by the shared email quota');
    assert.equal(
      (await db.query('SELECT count(*)::int AS count FROM password_reset_tokens WHERE user_id=$1 AND consumed_at IS NULL AND expires_at>now()', [userId])).rows[0]?.count,
      1
    );
  } finally {
    globalThis.fetch = originalFetch;
    config.RESEND_API_KEY = originalApiKey;
    config.EMAIL_FROM = originalEmailFrom;
  }
});


test('sensitive account security actions enforce shared account quotas across IP addresses', async () => {
  const userId = await createUser('sensitive_quota_' + randomUUID().slice(0, 8), 'sensitive_quota_' + randomUUID().slice(0, 8) + '@example.test');
  const passwordHash = await argon2.hash('Integration-Only-Password-123!', { type: argon2.argon2id });
  await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [userId, passwordHash]);
  const token = await createAccessToken(userId, 'sensitive_quota@example.test');
  const headers = { authorization: `Bearer ${token}` };

  const runAttempts = async (url: string, payload: Record<string, string>, allowedAttempts: number, action: string) => {
    for (let attempt = 0; attempt < allowedAttempts; attempt += 1) {
      const response = await app.inject({
        method: 'POST',
        url,
        headers,
        payload,
        remoteAddress: `198.51.100.${attempt + 1}`
      });
      assert.equal(response.statusCode, 401, `${action} attempt ${attempt + 1}: ${response.body}`);
    }
    const blocked = await app.inject({
      method: 'POST',
      url,
      headers,
      payload,
      remoteAddress: '198.51.100.99'
    });
    assert.equal(blocked.statusCode, 429, blocked.body);
    assert.equal(blocked.json().error, 'action_rate_limited');
    assert.equal(blocked.headers['retry-after'], String(blocked.json().retryAfterSeconds));
    assert.ok(blocked.json().retryAfterSeconds > 0);
  };

  await runAttempts('/auth/password/change', {
    currentPassword: 'Definitely-Wrong-Password!',
    newPassword: 'New-Integration-Password-2026!'
  }, 5, 'password change');

  await runAttempts('/auth/2fa/disable', {
    password: 'Definitely-Wrong-Password!',
    code: '123456'
  }, 5, '2FA disable');

  await runAttempts('/auth/2fa/recovery-codes/regenerate', {
    password: 'Definitely-Wrong-Password!',
    code: '123456'
  }, 3, 'recovery-code regeneration');
});


test('session revocation endpoints enforce shared account quotas across IP addresses', async () => {
  const userId = await createUser('session_quota_' + randomUUID().slice(0, 8), 'session_quota_' + randomUUID().slice(0, 8) + '@example.test');
  const token = await createAccessToken(userId, 'session_quota@example.test');
  const headers = { authorization: `Bearer ${token}` };

  for (let attempt = 0; attempt < 5; attempt += 1) {
    const response = await app.inject({
      method: 'DELETE',
      url: '/auth/sessions/others',
      headers,
      remoteAddress: `203.0.113.${attempt + 1}`
    });
    assert.equal(response.statusCode, 200, response.body);
    assert.deepEqual(response.json(), { revoked: 0 });
  }
  const revokeOthersBlocked = await app.inject({
    method: 'DELETE',
    url: '/auth/sessions/others',
    headers,
    remoteAddress: '203.0.113.99'
  });
  assert.equal(revokeOthersBlocked.statusCode, 429, revokeOthersBlocked.body);
  assert.equal(revokeOthersBlocked.json().error, 'action_rate_limited');

  for (let attempt = 0; attempt < 20; attempt += 1) {
    const response = await app.inject({
      method: 'DELETE',
      url: `/auth/sessions/${randomUUID()}`,
      headers,
      remoteAddress: `192.0.2.${attempt + 1}`
    });
    assert.equal(response.statusCode, 404, response.body);
  }
  const revokeOneBlocked = await app.inject({
    method: 'DELETE',
    url: `/auth/sessions/${randomUUID()}`,
    headers,
    remoteAddress: '192.0.2.99'
  });
  assert.equal(revokeOneBlocked.statusCode, 429, revokeOneBlocked.body);
  assert.equal(revokeOneBlocked.json().error, 'action_rate_limited');
});


test('password login applies a shared email quota across source IP addresses', async () => {
  const email = 'login_quota_' + randomUUID().slice(0, 8) + '@example.test';
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const response = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email, password: 'Definitely-Wrong-Password!' },
      remoteAddress: `198.18.0.${attempt + 1}`
    });
    assert.equal(response.statusCode, 401, response.body);
    assert.deepEqual(response.json(), { error: 'invalid_credentials' });
  }
  const blocked = await app.inject({
    method: 'POST',
    url: '/auth/login',
    payload: { email, password: 'Definitely-Wrong-Password!' },
    remoteAddress: '198.18.0.99'
  });
  assert.equal(blocked.statusCode, 429, blocked.body);
  assert.equal(blocked.json().error, 'login_rate_limited');
  assert.equal(blocked.headers['retry-after'], String(blocked.json().retryAfterSeconds));
});

test('email verification resend uses shared account and IP quotas', async () => {
  const userId = await createUser('verification_quota_' + randomUUID().slice(0, 8), 'verification_quota_' + randomUUID().slice(0, 8) + '@example.test');
  const email = (await db.query<{ email: string }>('SELECT email FROM users WHERE id=$1', [userId])).rows[0]!.email;
  const token = await createAccessToken(userId, email);
  const originalFetch = globalThis.fetch;
  const originalApiKey = config.RESEND_API_KEY;
  const originalEmailFrom = config.EMAIL_FROM;
  let sentEmails = 0;
  config.RESEND_API_KEY = 're_integration_test_key';
  config.EMAIL_FROM = 'AVERON <test@example.test>';
  globalThis.fetch = async () => {
    sentEmails += 1;
    return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } });
  };

  try {
    const responses = [];
    for (let attempt = 0; attempt < 4; attempt += 1) {
      responses.push(await app.inject({
        method: 'POST',
        url: '/auth/email/verification/send',
        headers: { authorization: `Bearer ${token}` },
        remoteAddress: `198.51.100.${80 + attempt}`
      }));
    }
    assert.deepEqual(responses.map((response) => response.statusCode), [200, 200, 200, 429]);
    assert.equal(sentEmails, 3, 'fourth resend must be blocked before contacting the email provider');
    assert.equal(responses[3]?.headers['retry-after'] !== undefined, true);
  } finally {
    globalThis.fetch = originalFetch;
    config.RESEND_API_KEY = originalApiKey;
    config.EMAIL_FROM = originalEmailFrom;
  }
});

test('email change requests share a destination-email quota across different accounts', async () => {
  const password = 'Integration-Email-Change-Password-2026!';
  const passwordHash = await argon2.hash(password, { type: argon2.argon2id });
  const destination = 'shared-email-change-destination@example.test';
  const accounts = [];
  for (let attempt = 0; attempt < 4; attempt += 1) {
    const username = 'email_change_quota_' + randomUUID().slice(0, 8);
    const email = username + '@example.test';
    const userId = await createUser(username, email);
    await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [userId, passwordHash]);
    accounts.push({ userId, email, token: await createAccessToken(userId, email) });
  }

  const originalFetch = globalThis.fetch;
  const originalApiKey = config.RESEND_API_KEY;
  const originalEmailFrom = config.EMAIL_FROM;
  let sentEmails = 0;
  config.RESEND_API_KEY = 're_integration_test_key';
  config.EMAIL_FROM = 'AVERON <test@example.test>';
  globalThis.fetch = async () => {
    sentEmails += 1;
    return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } });
  };

  try {
    const responses = [];
    for (let attempt = 0; attempt < accounts.length; attempt += 1) {
      const account = accounts[attempt]!;
      responses.push(await app.inject({
        method: 'POST',
        url: '/auth/email/change/request',
        headers: { authorization: `Bearer ${account.token}` },
        payload: { newEmail: destination, password },
        remoteAddress: `203.0.113.${100 + attempt}`
      }));
    }
    assert.deepEqual(responses.map((response) => response.statusCode), [200, 200, 200, 429]);
    assert.equal(sentEmails, 6, 'only the first three destination requests should send new- and old-address notifications');
  } finally {
    globalThis.fetch = originalFetch;
    config.RESEND_API_KEY = originalApiKey;
    config.EMAIL_FROM = originalEmailFrom;
  }
});

test('email verification confirmation quota is shared between GET and POST methods', async () => {
  const token = 'invalid-verification-token-' + randomUUID();
  const responses = [];
  for (let attempt = 0; attempt < 11; attempt += 1) {
    const method = attempt % 2 === 0 ? 'GET' : 'POST';
    responses.push(await app.inject({
      method,
      url: method === 'GET' ? '/auth/email/verification/confirm?token=' + encodeURIComponent(token) : '/auth/email/verification/confirm',
      payload: method === 'POST' ? { token } : undefined,
      remoteAddress: `192.0.2.${130 + attempt}`
    }));
  }
  assert.deepEqual(responses.slice(0, 10).map((response) => response.statusCode), Array(10).fill(400));
  assert.equal(responses[10]?.statusCode, 429);
  assert.equal(responses[10]?.headers['retry-after'] !== undefined, true);
});

test('concurrent email verification resends leave exactly one active token', async () => {
  const username = 'verification_race_' + randomUUID().slice(0, 8);
  const email = username + '@example.test';
  const userId = await createUser(username, email);
  const token = await createAccessToken(userId, email);
  const originalFetch = globalThis.fetch;
  const originalApiKey = config.RESEND_API_KEY;
  const originalEmailFrom = config.EMAIL_FROM;
  config.RESEND_API_KEY = 're_integration_test_key';
  config.EMAIL_FROM = 'AVERON <test@example.test>';
  globalThis.fetch = async () => new Response('{}', { status: 200 });
  try {
    const responses = await Promise.all([0, 1].map((attempt) => app.inject({
      method: 'POST',
      url: '/auth/email/verification/send',
      headers: { authorization: `Bearer ${token}` },
      remoteAddress: `198.51.100.${180 + attempt}`
    })));
    assert.deepEqual(responses.map((response) => response.statusCode), [200, 200]);
    const active = await db.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM email_verification_tokens WHERE user_id=$1 AND consumed_at IS NULL AND expires_at>now()',
      [userId]
    );
    assert.equal(active.rows[0]?.count, 1);
  } finally {
    globalThis.fetch = originalFetch;
    config.RESEND_API_KEY = originalApiKey;
    config.EMAIL_FROM = originalEmailFrom;
  }
});

test('concurrent password reset requests leave only one active recovery token', async () => {
  const username = 'password_reset_race_' + randomUUID().slice(0, 8);
  const email = username + '@example.test';
  const userId = await createUser(username, email);
  await db.query('UPDATE users SET email_verified_at=now() WHERE id=$1', [userId]);
  const originalFetch = globalThis.fetch;
  const originalApiKey = config.RESEND_API_KEY;
  const originalEmailFrom = config.EMAIL_FROM;
  let sent = 0;
  config.RESEND_API_KEY = 're_integration_test_key';
  config.EMAIL_FROM = 'AVERON <test@example.test>';
  globalThis.fetch = async () => {
    sent += 1;
    return new Response('{}', { status: 200 });
  };
  try {
    const responses = await Promise.all([0, 1].map((attempt) => app.inject({
      method: 'POST',
      url: '/auth/password/forgot',
      payload: { email },
      remoteAddress: `203.0.113.${180 + attempt}`
    })));
    assert.deepEqual(responses.map((response) => response.statusCode), [200, 200]);
    assert.equal(sent, 2);
    const active = await db.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM password_reset_tokens WHERE user_id=$1 AND consumed_at IS NULL AND expires_at>now()',
      [userId]
    );
    assert.equal(active.rows[0]?.count, 1);
  } finally {
    globalThis.fetch = originalFetch;
    config.RESEND_API_KEY = originalApiKey;
    config.EMAIL_FROM = originalEmailFrom;
  }
});

test('email verification rolls back token consumption when the audit event cannot be written', async () => {
  const username = 'verification_atomic_' + randomUUID().slice(0, 8);
  const email = username + '@example.test';
  const userId = await createUser(username, email);
  const accessToken = await createAccessToken(userId, email);
  const originalFetch = globalThis.fetch;
  const originalApiKey = config.RESEND_API_KEY;
  const originalEmailFrom = config.EMAIL_FROM;
  let emailHtml = '';
  config.RESEND_API_KEY = 're_integration_test_key';
  config.EMAIL_FROM = 'AVERON <test@example.test>';
  globalThis.fetch = async (_url, init) => {
    const payload = JSON.parse(String(init?.body ?? '{}')) as { html?: string };
    emailHtml = payload.html ?? '';
    return new Response('{}', { status: 200 });
  };

  const suffix = randomUUID().replace(/-/g, '');
  const functionName = 'reject_email_verified_' + suffix;
  const triggerName = 'reject_email_verified_' + suffix;
  try {
    const sent = await app.inject({
      method: 'POST',
      url: '/auth/email/verification/send',
      headers: { authorization: `Bearer ${accessToken}` },
      remoteAddress: '198.51.100.220'
    });
    assert.equal(sent.statusCode, 200, sent.body);
    const tokenMatch = emailHtml.match(/\/email\/verification\/confirm\?token=([^"&]+)/);
    assert.ok(tokenMatch, 'verification email must contain a confirmation token');
    const verificationToken = decodeURIComponent(tokenMatch[1]!);

    await db.query(`CREATE FUNCTION ${functionName}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='email_verified' THEN RAISE EXCEPTION 'integration audit insert blocked'; END IF; RETURN NEW; END $$`);
    await db.query(`CREATE TRIGGER ${triggerName} BEFORE INSERT ON account_security_events FOR EACH ROW EXECUTE FUNCTION ${functionName}()`);
    const failed = await app.inject({
      method: 'POST',
      url: '/auth/email/verification/confirm',
      payload: { token: verificationToken },
      remoteAddress: '198.51.100.221'
    });
    assert.equal(failed.statusCode, 500, failed.body);
    assert.equal(
      (await db.query('SELECT 1 FROM email_verification_tokens WHERE token_hash=$1 AND consumed_at IS NULL', [createHash('sha256').update(verificationToken).digest('hex')])).rowCount,
      1,
      'failed audit write must roll back token consumption'
    );
    assert.equal((await db.query('SELECT email_verified_at FROM users WHERE id=$1', [userId])).rows[0]?.email_verified_at, null);

    await db.query(`DROP TRIGGER IF EXISTS ${triggerName} ON account_security_events`);
    await db.query(`DROP FUNCTION IF EXISTS ${functionName}()`);
    const retried = await app.inject({
      method: 'POST',
      url: '/auth/email/verification/confirm',
      payload: { token: verificationToken },
      remoteAddress: '198.51.100.222'
    });
    assert.equal(retried.statusCode, 200, retried.body);
    assert.ok((await db.query('SELECT email_verified_at FROM users WHERE id=$1', [userId])).rows[0]?.email_verified_at);
  } finally {
    await db.query(`DROP TRIGGER IF EXISTS ${triggerName} ON account_security_events`).catch(() => undefined);
    await db.query(`DROP FUNCTION IF EXISTS ${functionName}()`).catch(() => undefined);
    globalThis.fetch = originalFetch;
    config.RESEND_API_KEY = originalApiKey;
    config.EMAIL_FROM = originalEmailFrom;
  }
});


test('concurrent email change confirmations consume the token and revoke sessions only once', async () => {
  const username = 'ec_race_' + randomUUID().slice(0, 8);
  const email = username + '@example.test';
  const newEmail = 'changed_' + randomUUID().slice(0, 8) + '@example.test';
  const userId = await createUser(username, email);
  const session = await createSessionCredentials(userId, email);
  await db.query('INSERT INTO trusted_devices(user_id,session_id,label) VALUES($1,$2,$3)', [userId, session.sessionId, 'email-change test device']);
  const rawToken = randomUUID() + randomUUID();
  const tokenHash = createHash('sha256').update(rawToken).digest('hex');
  await db.query(
    `INSERT INTO email_change_requests(user_id,pending_email,pending_email_normalized,token_hash,expires_at)
     VALUES($1,$2,$2,$3,now()+interval '30 minutes')`,
    [userId, newEmail, tokenHash]
  );

  const responses = await Promise.all([
    app.inject({
      method: 'POST',
      url: '/auth/email/change/confirm',
      payload: { token: rawToken },
      remoteAddress: '198.51.100.230'
    }),
    app.inject({
      method: 'GET',
      url: '/auth/email/change/confirm?token=' + encodeURIComponent(rawToken),
      remoteAddress: '198.51.100.231'
    })
  ]);

  assert.deepEqual(responses.map((response) => response.statusCode).sort(), [200, 400]);
  assert.equal((await db.query('SELECT email FROM users WHERE id=$1', [userId])).rows[0]?.email, newEmail);
  assert.equal(
    (await db.query('SELECT count(*)::int AS count FROM email_change_requests WHERE user_id=$1 AND consumed_at IS NOT NULL', [userId])).rows[0]?.count,
    1
  );
  assert.ok((await db.query('SELECT revoked_at FROM refresh_sessions WHERE id=$1', [session.sessionId])).rows[0]?.revoked_at);
  assert.equal((await db.query('SELECT 1 FROM trusted_devices WHERE session_id=$1', [session.sessionId])).rowCount, 0, 'email change must remove trusted devices for revoked sessions');
  assert.equal(
    (await db.query("SELECT count(*)::int AS count FROM account_security_events WHERE user_id=$1 AND event_type='email_changed'", [userId])).rows[0]?.count,
    1
  );
});


test('concurrent password reset confirmations consume the recovery token and revoke sessions only once', async () => {
  const username = 'pr_confirm_' + randomUUID().slice(0, 8);
  const email = username + '@example.test';
  const userId = await createUser(username, email);
  await db.query('UPDATE users SET email_verified_at=now() WHERE id=$1', [userId]);
  const session = await createSessionCredentials(userId, email);
  await db.query('INSERT INTO trusted_devices(user_id,session_id,label) VALUES($1,$2,$3)', [userId, session.sessionId, 'password-reset test device']);
  const originalFetch = globalThis.fetch;
  const originalApiKey = config.RESEND_API_KEY;
  const originalEmailFrom = config.EMAIL_FROM;
  let resetEmailHtml = '';
  config.RESEND_API_KEY = 're_integration_test_key';
  config.EMAIL_FROM = 'AVERON <test@example.test>';
  globalThis.fetch = async (url, init) => {
    if (String(url).includes('/emails')) {
      const payload = JSON.parse(String(init?.body ?? '{}')) as { html?: string };
      resetEmailHtml = payload.html ?? '';
    }
    return new Response('{}', { status: 200 });
  };

  try {
    const requested = await app.inject({
      method: 'POST',
      url: '/auth/password/forgot',
      payload: { email },
      remoteAddress: '203.0.113.220'
    });
    assert.equal(requested.statusCode, 200, requested.body);
    const tokenMatch = resetEmailHtml.match(/token=([A-Za-z0-9_-]{32,})/);
    assert.ok(tokenMatch, 'recovery email must contain a password reset token');
    const resetToken = decodeURIComponent(tokenMatch[1]!);

    const passwordA = 'Concurrent-Reset-Password-A-2026!';
    const passwordB = 'Concurrent-Reset-Password-B-2026!';
    const responses = await Promise.all([
      app.inject({
        method: 'POST',
        url: '/auth/password/reset',
        payload: { token: resetToken, password: passwordA },
        remoteAddress: '203.0.113.221'
      }),
      app.inject({
        method: 'POST',
        url: '/auth/password/reset',
        payload: { token: resetToken, password: passwordB },
        remoteAddress: '203.0.113.222'
      })
    ]);

    assert.deepEqual(responses.map((response) => response.statusCode).sort(), [200, 400]);
    const user = await db.query<{ password_hash: string }>('SELECT password_hash FROM users WHERE id=$1', [userId]);
    const storedHash = user.rows[0]?.password_hash;
    assert.ok(storedHash);
    const passwordAActive = await argon2.verify(storedHash, passwordA);
    const passwordBActive = await argon2.verify(storedHash, passwordB);
    assert.equal(Number(passwordAActive) + Number(passwordBActive), 1, 'exactly one of the concurrent new passwords must become active');
    assert.ok((await db.query('SELECT revoked_at FROM refresh_sessions WHERE id=$1', [session.sessionId])).rows[0]?.revoked_at);
    assert.equal((await db.query('SELECT 1 FROM trusted_devices WHERE session_id=$1', [session.sessionId])).rowCount, 0, 'password reset must remove trusted devices for revoked sessions');
    assert.equal(
      (await db.query('SELECT consumed_at FROM password_reset_tokens WHERE user_id=$1', [userId])).rows.filter((row) => row.consumed_at).length,
      1
    );
    assert.equal(
      (await db.query("SELECT count(*)::int AS count FROM account_security_events WHERE user_id=$1 AND event_type='password_reset'", [userId])).rows[0]?.count,
      1
    );
  } finally {
    globalThis.fetch = originalFetch;
    config.RESEND_API_KEY = originalApiKey;
    config.EMAIL_FROM = originalEmailFrom;
  }
});


test('concurrent 2FA enable requests can activate the pending secret only once', async () => {
  const username = 'twofa_enable_' + randomUUID().slice(0, 8);
  const email = username + '@example.test';
  const userId = await createUser(username, email);
  const secret = 'JBSWY3DPEHPK3PXP';
  await db.query(
    'UPDATE users SET two_factor_pending_secret=$2 WHERE id=$1',
    [userId, encryptSecret(secret)]
  );
  const accessToken = await createAccessToken(userId, email);
  const code = integrationTotp(secret);

  const responses = await Promise.all([0, 1].map(() => app.inject({
    method: 'POST',
    url: '/auth/2fa/enable',
    headers: { authorization: `Bearer ${accessToken}` },
    payload: { code }
  })));

  assert.deepEqual(responses.map((response) => response.statusCode).sort(), [200, 409]);
  const account = (await db.query(
    'SELECT two_factor_enabled,two_factor_pending_secret,cardinality(two_factor_recovery_hashes)::int AS recovery_count FROM users WHERE id=$1',
    [userId]
  )).rows[0];
  assert.equal(account?.two_factor_enabled, true);
  assert.equal(account?.two_factor_pending_secret, null);
  assert.equal(account?.recovery_count, 10);
});

test('the same TOTP time step can complete only one concurrent login challenge', async () => {
  const username = 'twofa_totp_replay_' + randomUUID().slice(0, 8);
  const email = username + '@example.test';
  const userId = await createUser(username, email);
  const secret = 'JBSWY3DPEHPK3PXP';
  await db.query(
    'UPDATE users SET two_factor_enabled=true,two_factor_secret=$2 WHERE id=$1',
    [userId, encryptSecret(secret)]
  );
  const code = integrationTotp(secret);
  const challengeTokens = await Promise.all([0, 1].map(async () => {
    const token = await new SignJWT({ purpose: 'averon-2fa-login' })
      .setProtectedHeader({ alg: 'HS256' })
      .setSubject(userId)
      .setJti(randomUUID())
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(config.jwtSecret);
    await db.query(
      'INSERT INTO two_factor_login_challenges(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval \'5 minutes\')',
      [createHash('sha256').update(token).digest('hex'), userId]
    );
    return token;
  }));

  const responses = await Promise.all(challengeTokens.map((challengeToken, index) => app.inject({
    method: 'POST',
    url: '/auth/2fa/verify-login',
    payload: { challengeToken, code },
    remoteAddress: `203.0.113.${230 + index}`
  })));

  assert.deepEqual(responses.map((response) => response.statusCode).sort(), [200, 401]);
  const account = (await db.query(
    'SELECT two_factor_last_used_step FROM users WHERE id=$1',
    [userId]
  )).rows[0];
  assert.notEqual(account?.two_factor_last_used_step, null, 'the accepted TOTP time step must be recorded');
  assert.equal(
    (await db.query('SELECT count(*)::int AS count FROM refresh_sessions WHERE user_id=$1 AND revoked_at IS NULL', [userId])).rows[0]?.count,
    1,
    'only one concurrent request may create a session from the same TOTP code'
  );
});

test('a 2FA recovery code can complete only one of two concurrent login challenges', async () => {
  const username = 'twofa_recovery_' + randomUUID().slice(0, 8);
  const email = username + '@example.test';
  const userId = await createUser(username, email);
  const recoveryCode = 'ABCDE12345';
  const recoveryHash = createHash('sha256').update(recoveryCode).digest('hex');
  await db.query(
    'UPDATE users SET two_factor_enabled=true,two_factor_secret=$2,two_factor_recovery_hashes=$3 WHERE id=$1',
    [userId, encryptSecret('JBSWY3DPEHPK3PXP'), [recoveryHash]]
  );

  const challengeTokens = await Promise.all([0, 1].map(async () => {
    const token = await new SignJWT({ purpose: 'averon-2fa-login' })
      .setProtectedHeader({ alg: 'HS256' })
      .setSubject(userId)
      .setJti(randomUUID())
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(config.jwtSecret);
    await db.query(
      'INSERT INTO two_factor_login_challenges(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval \'5 minutes\')',
      [createHash('sha256').update(token).digest('hex'), userId]
    );
    return token;
  }));

  const responses = await Promise.all(challengeTokens.map((challengeToken, index) => app.inject({
    method: 'POST',
    url: '/auth/2fa/verify-login',
    payload: { challengeToken, code: recoveryCode },
    remoteAddress: `198.51.100.${240 + index}`
  })));

  assert.deepEqual(responses.map((response) => response.statusCode).sort(), [200, 401]);
  assert.equal(
    (await db.query('SELECT cardinality(two_factor_recovery_hashes)::int AS count FROM users WHERE id=$1', [userId])).rows[0]?.count,
    0,
    'the recovery code must be consumed exactly once'
  );
  assert.equal(
    (await db.query('SELECT count(*)::int AS count FROM refresh_sessions WHERE user_id=$1 AND revoked_at IS NULL', [userId])).rows[0]?.count,
    1,
    'only the successful challenge may create a session'
  );
});


test('authenticated password change invalidates every outstanding password reset link', async () => {
  const username = 'password_change_reset_' + randomUUID().slice(0, 8);
  const email = username + '@example.test';
  const userId = await createUser(username, email);
  const currentPassword = 'Current-Integration-Password-2026!';
  await db.query('UPDATE users SET password_hash=$2,email_verified_at=now() WHERE id=$1', [userId, await argon2.hash(currentPassword)]);
  const session = await createSessionCredentials(userId, email);
  await db.query('INSERT INTO trusted_devices(user_id,session_id,label) VALUES($1,$2,$3)', [userId, session.sessionId, 'password-change test device']);
  const originalFetch = globalThis.fetch;
  const originalApiKey = config.RESEND_API_KEY;
  const originalEmailFrom = config.EMAIL_FROM;
  let resetEmailHtml = '';
  config.RESEND_API_KEY = 're_integration_test_key';
  config.EMAIL_FROM = 'AVERON <test@example.test>';
  globalThis.fetch = async (url, init) => {
    if (String(url).includes('/emails')) {
      const payload = JSON.parse(String(init?.body ?? '{}')) as { html?: string };
      resetEmailHtml = payload.html ?? '';
    }
    return new Response('{}', { status: 200 });
  };

  try {
    const requested = await app.inject({
      method: 'POST', url: '/auth/password/forgot', payload: { email }, remoteAddress: '203.0.113.240'
    });
    assert.equal(requested.statusCode, 200, requested.body);
    const tokenMatch = resetEmailHtml.match(/token=([A-Za-z0-9_-]{32,})/);
    assert.ok(tokenMatch, 'recovery email must contain a password reset token');
    const resetToken = decodeURIComponent(tokenMatch[1]!);

    const changed = await app.inject({
      method: 'POST', url: '/auth/password/change',
      headers: { authorization: `Bearer ${session.accessToken}` },
      payload: { currentPassword, newPassword: 'Changed-Integration-Password-2026!' },
      remoteAddress: '203.0.113.241'
    });
    assert.equal(changed.statusCode, 200, changed.body);
    assert.deepEqual(changed.json(), { changed: true, sessionsRevoked: true });
    assert.equal((await db.query('SELECT 1 FROM trusted_devices WHERE user_id=$1', [userId])).rowCount, 0, 'password change must remove trusted devices for revoked sessions');
    assert.equal((await db.query('SELECT 1 FROM password_reset_tokens WHERE user_id=$1 AND consumed_at IS NULL', [userId])).rowCount, 0);

    const staleReset = await app.inject({
      method: 'POST', url: '/auth/password/reset',
      payload: { token: resetToken, password: 'Attacker-Reset-Password-2026!' },
      remoteAddress: '203.0.113.242'
    });
    assert.equal(staleReset.statusCode, 400, staleReset.body);
    assert.equal(staleReset.json().error, 'invalid_or_expired_reset_token');
    const user = await db.query<{ password_hash: string }>('SELECT password_hash FROM users WHERE id=$1', [userId]);
    assert.ok(await argon2.verify(user.rows[0]!.password_hash, 'Changed-Integration-Password-2026!'));
  } finally {
    globalThis.fetch = originalFetch;
    config.RESEND_API_KEY = originalApiKey;
    config.EMAIL_FROM = originalEmailFrom;
  }
});


test('logout and manual session revocation remove trusted-device records', async () => {
  const username = 'session_device_cleanup_' + randomUUID().slice(0, 8);
  const email = username + '@example.test';
  const userId = await createUser(username, email);
  const current = await createSessionCredentials(userId, email);
  const logoutSession = await createSessionCredentials(userId, email);
  const revokeSession = await createSessionCredentials(userId, email);
  const otherSession = await createSessionCredentials(userId, email);
  for (const session of [current, logoutSession, revokeSession, otherSession]) {
    await db.query(
      'INSERT INTO trusted_devices(user_id,session_id,label) VALUES($1,$2,$3)',
      [userId, session.sessionId, 'integration device']
    );
  }

  const loggedOut = await app.inject({
    method: 'POST', url: '/auth/logout',
    payload: { refreshToken: logoutSession.refreshToken },
    remoteAddress: '203.0.113.251'
  });
  assert.equal(loggedOut.statusCode, 204, loggedOut.body);
  assert.equal((await db.query('SELECT 1 FROM trusted_devices WHERE session_id=$1', [logoutSession.sessionId])).rowCount, 0);

  const revokedOne = await app.inject({
    method: 'DELETE', url: '/auth/sessions/' + revokeSession.sessionId,
    headers: { authorization: `Bearer ${current.accessToken}` },
    remoteAddress: '203.0.113.252'
  });
  assert.equal(revokedOne.statusCode, 200, revokedOne.body);
  assert.equal((await db.query('SELECT 1 FROM trusted_devices WHERE session_id=$1', [revokeSession.sessionId])).rowCount, 0);

  const revokedOthers = await app.inject({
    method: 'DELETE', url: '/auth/sessions/others',
    headers: { authorization: `Bearer ${current.accessToken}` },
    remoteAddress: '203.0.113.253'
  });
  assert.equal(revokedOthers.statusCode, 200, revokedOthers.body);
  const remainingDevices = await db.query<{session_id:string}>('SELECT session_id FROM trusted_devices WHERE user_id=$1', [userId]);
  assert.deepEqual(remainingDevices.rows.map((row) => row.session_id), [current.sessionId], 'only the current session trusted device should remain');
});

test('concurrent refresh requests using the same token detect replay and revoke the session', async () => {
  const username = 'refresh_replay_race_' + randomUUID().slice(0, 8);
  const email = username + '@example.test';
  const userId = await createUser(username, email);
  const credentials = await createSessionCredentials(userId, email);
  const refresh = () => app.inject({
    method: 'POST',
    url: '/auth/refresh',
    payload: { refreshToken: credentials.refreshToken },
    remoteAddress: '203.0.113.250',
    headers: { 'user-agent': 'AVERON Integration Test Chrome Windows' }
  });

  const responses = await Promise.all([refresh(), refresh()]);
  assert.equal(responses.filter((response) => response.statusCode === 200).length, 1, JSON.stringify(responses.map((response) => response.body)));
  assert.equal(responses.filter((response) => response.statusCode === 401 && response.json().error === 'refresh_token_reuse_detected').length, 1, JSON.stringify(responses.map((response) => response.body)));

  const session = await db.query<{ revoked_at: Date | null; token_hash: string }>(
    'SELECT revoked_at,token_hash FROM refresh_sessions WHERE id=$1',
    [credentials.sessionId]
  );
  assert.ok(session.rows[0]?.revoked_at, 'the session must be revoked after concurrent token replay');
  const history = await db.query<{ reuse_detected_at: Date | null }>(
    'SELECT reuse_detected_at FROM refresh_token_history WHERE session_id=$1 AND token_hash=$2',
    [credentials.sessionId, createHash('sha256').update(credentials.refreshToken).digest('hex')]
  );
  assert.ok(history.rows[0]?.reuse_detected_at, 'the old refresh token must be marked as reused');
  assert.equal(
    (await db.query("SELECT count(*)::int AS count FROM account_security_events WHERE user_id=$1 AND event_type='refresh_token_reuse'", [userId])).rows[0]?.count,
    1
  );
});


test('notification routes reject access tokens after their session is revoked', async () => {
  const username = 'notification_revoked_' + randomUUID().slice(0, 8);
  const email = username + '@example.test';
  const userId = await createUser(username, email);
  const session = await createSessionCredentials(userId, email);

  const before = await app.inject({
    method: 'GET',
    url: '/api/notifications',
    headers: { authorization: `Bearer ${session.accessToken}` }
  });
  assert.equal(before.statusCode, 200, before.body);

  await db.query('UPDATE refresh_sessions SET revoked_at=now() WHERE id=$1', [session.sessionId]);

  const after = await app.inject({
    method: 'GET',
    url: '/api/notifications',
    headers: { authorization: `Bearer ${session.accessToken}` }
  });
  assert.equal(after.statusCode, 401, after.body);
  assert.equal(after.json().error, 'session_revoked');
});


test('blocked users cannot view each other profiles through the profile API', async () => {
  const viewerName = 'profile_block_viewer_' + randomUUID().slice(0, 8);
  const targetName = 'profile_block_target_' + randomUUID().slice(0, 8);
  const viewerId = await createUser(viewerName, viewerName + '@example.test');
  const targetId = await createUser(targetName, targetName + '@example.test');
  const token = await createAccessToken(viewerId, viewerName + '@example.test');

  const visible = await app.inject({
    method: 'GET',
    url: `/api/users/${targetId}`,
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(visible.statusCode, 200, visible.body);

  await db.query('INSERT INTO user_blocks(blocker_id,blocked_id) VALUES($1,$2)', [viewerId, targetId]);

  const hidden = await app.inject({
    method: 'GET',
    url: `/api/users/${targetId}`,
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(hidden.statusCode, 404, hidden.body);
  assert.equal(hidden.json().error, 'user_not_found');
});
