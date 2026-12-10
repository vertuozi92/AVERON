import type { FastifyInstance, FastifyRequest } from 'fastify';
import { jwtVerify } from 'jose';
import { createReadStream } from 'node:fs';
import { mkdir, writeFile, stat, unlink } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { basename, extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';
import { checkApiActionLimit } from '../api-abuse-guard.js';
import { scanUploadedFile, isSafePlainText } from '../file-safety.js';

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
      'SELECT 1 FROM refresh_sessions WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>now()',
      [payload.sid, payload.sub]
    );
    if (!active.rowCount) return reply.code(401).send({ error: 'session_revoked' });
    request.authUser = { id: payload.sub, email: payload.email };
  } catch { return reply.code(401).send({ error: 'unauthorized' }); }
}

const allowed = new Map([
  ['image/jpeg', '.jpg'], ['image/png', '.png'], ['image/webp', '.webp'],
  ['image/gif', '.gif'], ['application/pdf', '.pdf'], ['text/plain', '.txt'],
  ['audio/webm', '.webm'], ['audio/ogg', '.ogg'], ['audio/mp4', '.m4a']
]);
const extensionAliases = new Map<string, Set<string>>([
  ['image/jpeg', new Set(['.jpg', '.jpeg'])],
  ['image/png', new Set(['.png'])],
  ['image/webp', new Set(['.webp'])],
  ['image/gif', new Set(['.gif'])],
  ['application/pdf', new Set(['.pdf'])],
  ['text/plain', new Set(['.txt'])],
  ['audio/webm', new Set(['.webm'])],
  ['audio/ogg', new Set(['.ogg'])],
  ['audio/mp4', new Set(['.m4a', '.mp4'])]
]);

function hasMatchingExtension(type: string, filename: string): boolean {
  const suppliedExtension = extname(basename(filename)).toLowerCase();
  // Extensionless files are allowed; the server always chooses the stored extension from verified content type.
  return suppliedExtension.length === 0 || extensionAliases.get(type)?.has(suppliedExtension) === true;
}

function validSignature(type: string, bytes: Buffer) {
  if (type === 'image/jpeg') return bytes.length >= 3 && bytes[0] === 255 && bytes[1] === 216 && bytes[2] === 255;
  if (type === 'image/png') return bytes.length >= 8 && bytes.subarray(0, 8).equals(Buffer.from([137,80,78,71,13,10,26,10]));
  if (type === 'image/webp') return bytes.length >= 12 && bytes.toString('ascii',0,4) === 'RIFF' && bytes.toString('ascii',8,12) === 'WEBP';
  if (type === 'image/gif') return bytes.length >= 6 && ['GIF87a','GIF89a'].includes(bytes.toString('ascii',0,6));
  if (type === 'application/pdf') return bytes.length >= 5 && bytes.toString('ascii',0,5) === '%PDF-';
  if (type === 'audio/webm') return bytes.length >= 4 && bytes.subarray(0,4).equals(Buffer.from([0x1a,0x45,0xdf,0xa3]));
  if (type === 'audio/ogg') return bytes.length >= 4 && bytes.toString('ascii',0,4) === 'OggS';
  if (type === 'audio/mp4') return bytes.length >= 12 && bytes.toString('ascii',4,8) === 'ftyp';
  return type === 'text/plain' && isSafePlainText(bytes);
}

export async function registerAttachmentRoutes(app: FastifyInstance) {
  const directory = fileURLToPath(new URL('../../uploads/attachments/', import.meta.url));
  app.addContentTypeParser('application/octet-stream', { parseAs: 'buffer', bodyLimit: 10 * 1024 * 1024 },
    (_request, body, done) => done(null, body));

  app.post('/messages/:userId/attachments', { preHandler: requireAuth, bodyLimit: 10 * 1024 * 1024 }, async (request, reply) => {
    const params = z.object({ userId: z.string().uuid() }).safeParse(request.params);
    const bytes = request.body;
    const type = String(request.headers['x-file-type'] || '').toLowerCase();
    const extension = allowed.get(type);
    let rawName = 'file';
    try { rawName = decodeURIComponent(String(request.headers['x-file-name'] || 'file')).slice(0,255); }
    catch { return reply.code(400).send({ error: 'invalid_filename' }); }
    if (!params.success || !extension || !hasMatchingExtension(type, rawName) || !Buffer.isBuffer(bytes) || bytes.length < 1 || bytes.length > 10 * 1024 * 1024 || !validSignature(type,bytes)) {
      return reply.code(400).send({ error: 'invalid_attachment', message: 'Разрешены изображения, PDF и TXT размером до 10 МБ.' });
    }
    const recipientId = params.data.userId, uploaderId = request.authUser!.id;
    const limit = await checkApiActionLimit(uploaderId, request.ip, 'dm_attachment_upload', { userLimit: 20, userWindowSeconds: 3600, ipLimit: 80, ipWindowSeconds: 3600 });
    if (!limit.allowed) { reply.header('Retry-After', String(limit.retryAfterSeconds)); return reply.code(429).send({ error: 'api_action_rate_limited', retryAfterSeconds: limit.retryAfterSeconds }); }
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
    await mkdir(directory,{recursive:true,mode:0o700});
    await writeFile(join(directory,storageKey),bytes,{flag:'wx',mode:0o600});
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
    const extension = allowed.get(type);
    let rawName = 'file';
    try { rawName = decodeURIComponent(String(request.headers['x-file-name'] || 'file')).slice(0,255); } catch { return reply.code(400).send({error:'invalid_filename'}); }
    if (!params.success || !extension || !hasMatchingExtension(type, rawName) || !Buffer.isBuffer(bytes) || bytes.length < 1 || bytes.length > 10 * 1024 * 1024 || !validSignature(type,bytes)) {
      return reply.code(400).send({error:'invalid_attachment',message:'Разрешены изображения, PDF и TXT размером до 10 МБ.'});
    }
    const limit = await checkApiActionLimit(request.authUser!.id, request.ip, 'community_attachment_upload', { userLimit: 20, userWindowSeconds: 3600, ipLimit: 80, ipWindowSeconds: 3600 });
    if (!limit.allowed) { reply.header('Retry-After', String(limit.retryAfterSeconds)); return reply.code(429).send({ error: 'api_action_rate_limited', retryAfterSeconds: limit.retryAfterSeconds }); }
    const membership = await db.query(
      `SELECT 1 FROM community_members m JOIN community_channels c ON c.server_id=m.server_id
       WHERE m.server_id=$1 AND m.user_id=$2 AND c.id=$3 AND c.kind='text'`,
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
    await mkdir(directory,{recursive:true,mode:0o700});
    await writeFile(join(directory,storageKey),bytes,{flag:'wx',mode:0o600});
    try {
      const result = await db.query(
        `INSERT INTO community_message_attachments(server_id,channel_id,uploader_id,storage_key,original_name,mime_type,size_bytes)
         VALUES($1,$2,$3,$4,$5,$6,$7)
         RETURNING id,original_name AS "originalName",mime_type AS "mimeType",size_bytes AS "sizeBytes"`,
        [params.data.serverId,params.data.channelId,request.authUser!.id,storageKey,originalName,type,bytes.length]);
      return reply.code(201).send({attachment:result.rows[0]});
    } catch (error) {
      await unlink(join(directory,storageKey)).catch(()=>undefined);
      throw error;
    }
  });

  app.get('/attachments/:attachmentId', { preHandler: requireAuth }, async (request,reply) => {
    const params = z.object({attachmentId:z.string().uuid()}).safeParse(request.params);
    if (!params.success) return reply.code(404).send({error:'not_found'});
    const result = await db.query(
      `SELECT a.storage_key AS "storageKey",a.original_name AS "originalName",a.mime_type AS "mimeType"
       FROM direct_message_attachments a JOIN direct_messages m ON m.id=a.message_id AND m.deleted_at IS NULL
       WHERE a.id=$1 AND (a.uploader_id=$2 OR a.recipient_id=$2)
         AND NOT EXISTS (SELECT 1 FROM user_blocks b WHERE (b.blocker_id=$2 AND b.blocked_id=CASE WHEN a.uploader_id=$2 THEN a.recipient_id ELSE a.uploader_id END) OR (b.blocker_id=CASE WHEN a.uploader_id=$2 THEN a.recipient_id ELSE a.uploader_id END AND b.blocked_id=$2))
         AND (
           EXISTS (
             SELECT 1 FROM friendships f
             WHERE (f.user_id=$2 AND f.friend_id=CASE WHEN a.uploader_id=$2 THEN a.recipient_id ELSE a.uploader_id END)
                OR (f.user_id=CASE WHEN a.uploader_id=$2 THEN a.recipient_id ELSE a.uploader_id END AND f.friend_id=$2)
           )
           OR EXISTS (
             SELECT 1 FROM users u
             WHERE u.id IN (a.uploader_id, a.recipient_id) AND u.dm_privacy='everyone'
           )
         )
       UNION ALL
       SELECT a.storage_key,a.original_name,a.mime_type
       FROM community_message_attachments a JOIN community_messages m ON m.id=a.message_id AND m.deleted_at IS NULL
       JOIN community_members cm ON cm.server_id=a.server_id AND cm.user_id=$2
       WHERE a.id=$1
         AND NOT EXISTS (
           SELECT 1 FROM community_bans b
           WHERE b.server_id=a.server_id AND b.user_id=$2
             AND (b.expires_at IS NULL OR b.expires_at>now())
         )
       LIMIT 1`,
      [params.data.attachmentId,request.authUser!.id]);
    if (!result.rows[0]) return reply.code(404).send({error:'not_found'});
    const filePath = join(directory,result.rows[0].storageKey);
    try {
      const info = await stat(filePath);
      if (!info.isFile()) return reply.code(404).send({error:'not_found'});
      const filename = encodeURIComponent(result.rows[0].originalName);
      return reply.type(result.rows[0].mimeType).header('Content-Length',info.size)
        .header('Content-Disposition',`attachment; filename*=UTF-8''${filename}`)
        .header('X-Content-Type-Options','nosniff').header('Cache-Control','private, no-store')
        .send(createReadStream(filePath));
    } catch { return reply.code(404).send({error:'not_found'}); }
  });
}
