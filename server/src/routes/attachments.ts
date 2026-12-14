import type { FastifyInstance, FastifyRequest } from 'fastify';
import { jwtVerify } from 'jose';
import { open, unlink } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';
import { rejectRestrictedMessaging } from '../account-restrictions.js';
import { checkApiActionLimit } from '../api-abuse-guard.js';
import { scanUploadedFile } from '../file-safety.js';
import { persistAttachmentFile } from '../attachment-storage.js';
import { getAllowedExtension, hasMatchingExtension, isSafeAttachmentStorageKey, validSignature } from '../attachment-policy.js';

type AuthUser = { id: string; email: string };
declare module 'fastify' { interface FastifyRequest { authUser?: AuthUser } }
async function requireAuth(request: FastifyRequest, reply: any) {
  const header = request.headers.authorization;
  const token = header?.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return reply.code(401).send({ error: 'unauthorized' });
  try {
    const { payload } = await jwtVerify(token, config.jwtSecret, { algorithms: ['HS256'] });
    if (typeof payload.sub !== 'string' || typeof payload.email !== 'string' || typeof payload.sid !== 'string') return reply.code(401).send({ error: 'unauthorized' });
    const active = await db.query(
      'SELECT 1 FROM refresh_sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.security_hold_at IS NULL',
      [payload.sid, payload.sub]
    );
    if (!active.rowCount) return reply.code(401).send({ error: 'session_revoked' });
    request.authUser = { id: payload.sub, email: payload.email };
  } catch { return reply.code(401).send({ error: 'unauthorized' }); }
}

export async function registerAttachmentRoutes(app: FastifyInstance) {
  const directory = fileURLToPath(new URL('../../uploads/attachments/', import.meta.url));
  app.addContentTypeParser('application/octet-stream', { parseAs: 'buffer', bodyLimit: 10 * 1024 * 1024 },
    (_request, body, done) => done(null, body));

  app.post('/messages/:userId/attachments', { preHandler: requireAuth, bodyLimit: 10 * 1024 * 1024 }, async (request, reply) => {
    const params = z.object({ userId: z.string().uuid() }).safeParse(request.params);
    const bytes = request.body;
    const type = String(request.headers['x-file-type'] || '').toLowerCase();
    const extension = getAllowedExtension(type);
    let rawName = 'file';
    try { rawName = decodeURIComponent(String(request.headers['x-file-name'] || 'file')).slice(0,255); }
    catch { return reply.code(400).send({ error: 'invalid_filename' }); }
    if (!params.success || !extension || !hasMatchingExtension(type, rawName) || !Buffer.isBuffer(bytes) || bytes.length < 1 || bytes.length > 10 * 1024 * 1024 || !validSignature(type,bytes)) {
      return reply.code(400).send({ error: 'invalid_attachment', message: 'Разрешены изображения, PDF и TXT размером до 10 МБ.' });
    }
    const recipientId = params.data.userId, uploaderId = request.authUser!.id;
    const limit = await checkApiActionLimit(uploaderId, request.ip, 'dm_attachment_upload', { userLimit: 20, userWindowSeconds: 3600, ipLimit: 80, ipWindowSeconds: 3600 });
    if (!limit.allowed) { reply.header('Retry-After', String(limit.retryAfterSeconds)); return reply.code(429).send({ error: 'api_action_rate_limited', retryAfterSeconds: limit.retryAfterSeconds }); }
    const restriction = await rejectRestrictedMessaging(uploaderId);
    if (restriction) return reply.code(403).send(restriction);
    const access = await db.query(`SELECT u.dm_privacy AS privacy,
      EXISTS(SELECT 1 FROM friendships WHERE user_id=$1 AND friend_id=$2) AS friends,
      EXISTS(SELECT 1 FROM user_blocks WHERE (blocker_id=$1 AND blocked_id=$2) OR (blocker_id=$2 AND blocked_id=$1)) AS blocked
      FROM users u WHERE u.id=$2`, [uploaderId,recipientId]);
    const policy = access.rows[0];
    if (!policy || policy.blocked || !(policy.privacy === 'everyone' || (policy.privacy === 'friends' && policy.friends))) return reply.code(403).send({ error: 'direct_messages_not_allowed' });
    const scan = await scanUploadedFile(bytes);
    if (!scan.clean) {
      if (scan.reason === 'infected') return reply.code(422).send({ error: 'malware_detected', message: 'Файл не прошёл антивирусную проверку.' });
      reply.header('Retry-After', '10');
      return reply.code(503).send({ error: 'file_scanner_unavailable', message: 'Проверка файла временно недоступна.', retryAfterSeconds: 10 });
    }
    const storageKey = randomUUID() + extension;
    const originalName = basename(rawName).replace(/[\\/\u0000-\u001f]/g,'_').slice(0,255) || 'file' + extension;
    await persistAttachmentFile(directory, storageKey, bytes);
    try {
      const result = await db.query(
        `INSERT INTO direct_message_attachments(uploader_id,recipient_id,storage_key,original_name,mime_type,size_bytes)
         VALUES($1,$2,$3,$4,$5,$6)
         RETURNING id,original_name AS "originalName",mime_type AS "mimeType",size_bytes AS "sizeBytes"`,
        [uploaderId,recipientId,storageKey,originalName,type,bytes.length]);
      return reply.code(201).send({attachment:result.rows[0]});
    } catch (error) {
      await unlink(join(directory,storageKey)).catch(()=>undefined);
      throw error;
    }
  });

  app.post('/servers/:serverId/channels/:channelId/attachments', { preHandler: requireAuth, bodyLimit: 10 * 1024 * 1024 }, async (request,reply) => {
    const params = z.object({serverId:z.string().uuid(),channelId:z.string().uuid()}).safeParse(request.params);
    const bytes = request.body;
    const type = String(request.headers['x-file-type'] || '').toLowerCase();
    const extension = getAllowedExtension(type);
    let rawName = 'file';
    try { rawName = decodeURIComponent(String(request.headers['x-file-name'] || 'file')).slice(0,255); } catch { return reply.code(400).send({error:'invalid_filename'}); }
    if (!params.success || !extension || !hasMatchingExtension(type, rawName) || !Buffer.isBuffer(bytes) || bytes.length < 1 || bytes.length > 10 * 1024 * 1024 || !validSignature(type,bytes)) {
      return reply.code(400).send({error:'invalid_attachment',message:'Разрешены изображения, PDF и TXT размером до 10 МБ.'});
    }
    const limit = await checkApiActionLimit(request.authUser!.id, request.ip, 'community_attachment_upload', { userLimit: 20, userWindowSeconds: 3600, ipLimit: 80, ipWindowSeconds: 3600 });
    if (!limit.allowed) { reply.header('Retry-After', String(limit.retryAfterSeconds)); return reply.code(429).send({ error: 'api_action_rate_limited', retryAfterSeconds: limit.retryAfterSeconds }); }
    const restriction = await rejectRestrictedMessaging(request.authUser!.id);
    if (restriction) return reply.code(403).send(restriction);
    const membership = await db.query(
      `SELECT 1 FROM community_members m JOIN community_channels c ON c.server_id=m.server_id
       WHERE m.server_id=$1 AND m.user_id=$2 AND c.id=$3 AND c.kind='text'
         AND NOT EXISTS (SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
           AND (b.expires_at IS NULL OR b.expires_at>now()))`,
      [params.data.serverId,request.authUser!.id,params.data.channelId]);
    if (!membership.rowCount) return reply.code(403).send({error:'membership_or_channel_required'});
    const scan = await scanUploadedFile(bytes);
    if (!scan.clean) {
      if (scan.reason === 'infected') return reply.code(422).send({ error: 'malware_detected', message: 'Файл не прошёл антивирусную проверку.' });
      reply.header('Retry-After', '10');
      return reply.code(503).send({ error: 'file_scanner_unavailable', message: 'Проверка файла временно недоступна.', retryAfterSeconds: 10 });
    }
    const storageKey = randomUUID() + extension;
    const originalName = basename(rawName).replace(/[\\/\u0000-\u001f]/g,'_').slice(0,255) || 'file' + extension;
    await persistAttachmentFile(directory, storageKey, bytes);
    const client = await db.connect().catch(async (error) => {
      await unlink(join(directory,storageKey)).catch(()=>undefined);
      throw error;
    });
    let committed = false;
    try {
      await client.query('BEGIN');
      const authorized = await client.query(
        `SELECT 1 FROM community_members m JOIN community_channels c ON c.server_id=m.server_id
         WHERE m.server_id=$1 AND m.user_id=$2 AND c.id=$3 AND c.kind='text'
           AND NOT EXISTS (SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
             AND (b.expires_at IS NULL OR b.expires_at>now()))
         FOR SHARE OF m,c`,
        [params.data.serverId,request.authUser!.id,params.data.channelId]);
      if (!authorized.rowCount) {
        await client.query('ROLLBACK');
        await unlink(join(directory,storageKey)).catch(()=>undefined);
        return reply.code(403).send({error:'membership_or_channel_required'});
      }
      const result = await client.query(
        `INSERT INTO community_message_attachments(server_id,channel_id,uploader_id,storage_key,original_name,mime_type,size_bytes)
         VALUES($1,$2,$3,$4,$5,$6,$7)
         RETURNING id,original_name AS "originalName",mime_type AS "mimeType",size_bytes AS "sizeBytes"`,
        [params.data.serverId,params.data.channelId,request.authUser!.id,storageKey,originalName,type,bytes.length]);
      await client.query('COMMIT');
      committed = true;
      return reply.code(201).send({attachment:result.rows[0]});
    } catch (error) {
      await client.query('ROLLBACK').catch(()=>undefined);
      if (!committed) await unlink(join(directory,storageKey)).catch(()=>undefined);
      throw error;
    } finally {
      client.release();
    }
  });

  app.get('/attachments/:attachmentId', { preHandler: requireAuth }, async (request,reply) => {
    const params = z.object({attachmentId:z.string().uuid()}).safeParse(request.params);
    if (!params.success) return reply.code(404).send({error:'not_found'});

    const client = await db.connect();
    let fileHandle: Awaited<ReturnType<typeof open>> | undefined;
    let committed = false;
    try {
      await client.query('BEGIN');
      const values = [params.data.attachmentId,request.authUser!.id];
      const directMessage = await client.query<{ storageKey: string; originalName: string; mimeType: string }>(
        `SELECT a.storage_key AS "storageKey",a.original_name AS "originalName",a.mime_type AS "mimeType"
         FROM direct_message_attachments a
         JOIN direct_messages m ON m.id=a.message_id AND m.deleted_at IS NULL
         WHERE a.id=$1 AND (a.uploader_id=$2 OR a.recipient_id=$2)
           AND NOT EXISTS (SELECT 1 FROM user_blocks b WHERE (b.blocker_id=$2 AND b.blocked_id=CASE WHEN a.uploader_id=$2 THEN a.recipient_id ELSE a.uploader_id END) OR (b.blocker_id=CASE WHEN a.uploader_id=$2 THEN a.recipient_id ELSE a.uploader_id END AND b.blocked_id=$2))
           AND EXISTS (
             SELECT 1 FROM users u
             WHERE u.id=CASE WHEN a.uploader_id=$2 THEN a.recipient_id ELSE a.uploader_id END
               AND (
                 u.dm_privacy='everyone'
                 OR (
                   u.dm_privacy='friends'
                   AND EXISTS (
                     SELECT 1 FROM friendships f
                     WHERE (f.user_id=$2 AND f.friend_id=u.id)
                        OR (f.user_id=u.id AND f.friend_id=$2)
                   )
                 )
               )
           )
         FOR SHARE OF a,m`,
        values
      );
      const attachment = directMessage.rows[0] ?? (await client.query<{ storageKey: string; originalName: string; mimeType: string }>(
        `SELECT a.storage_key AS "storageKey",a.original_name AS "originalName",a.mime_type AS "mimeType"
         FROM community_message_attachments a
         JOIN community_messages m ON m.id=a.message_id AND m.deleted_at IS NULL
         JOIN community_members cm ON cm.server_id=a.server_id AND cm.user_id=$2
         WHERE a.id=$1
           AND NOT EXISTS (
             SELECT 1 FROM community_bans b
             WHERE b.server_id=a.server_id AND b.user_id=$2
               AND (b.expires_at IS NULL OR b.expires_at>now())
           )
         FOR SHARE OF a,m,cm`,
        values
      )).rows[0];

      if (!attachment || !isSafeAttachmentStorageKey(attachment.storageKey, directory)) {
        await client.query('ROLLBACK');
        return reply.code(404).send({error:'not_found'});
      }

      const filePath = join(directory,attachment.storageKey);
      let fileSize = 0;
      try {
        fileHandle = await open(filePath,'r');
        const info = await fileHandle.stat();
        fileSize = info.size;
        if (!info.isFile()) {
          await fileHandle.close();
          fileHandle = undefined;
          await client.query('ROLLBACK');
          return reply.code(404).send({error:'not_found'});
        }
      } catch {
        await fileHandle?.close().catch(()=>undefined);
        fileHandle = undefined;
        await client.query('ROLLBACK');
        return reply.code(404).send({error:'not_found'});
      }

      // Open the inode while the attachment and message rows are locked.
      // Cleanup skips the locked attachment; later unlinks cannot invalidate this fd.
      await client.query('COMMIT');
      committed = true;
      const stream = fileHandle.createReadStream({autoClose:true});
      fileHandle = undefined;
      const filename = encodeURIComponent(attachment.originalName);
      return reply.type(attachment.mimeType).header('Content-Length',String(fileSize))
        .header('Content-Disposition',`attachment; filename*=UTF-8''${filename}`)
        .header('X-Content-Type-Options','nosniff').header('Cache-Control','private, no-store')
        .send(stream);
    } catch (error) {
      if (!committed) await client.query('ROLLBACK').catch(()=>undefined);
      await fileHandle?.close().catch(()=>undefined);
      throw error;
    } finally {
      client.release();
    }
  });
}
