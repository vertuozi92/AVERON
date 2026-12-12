import type { FastifyInstance, FastifyRequest } from 'fastify';
import { jwtVerify } from 'jose';
import { createReadStream } from 'node:fs';
import { mkdir, writeFile, unlink } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';
import { checkApiActionLimit } from '../api-abuse-guard.js';
import { scanUploadedFile } from '../file-safety.js';

type AuthUser = { id: string; email: string };
declare module 'fastify' {
  interface FastifyRequest { authUser?: AuthUser }
}

async function requireAuth(request: FastifyRequest, reply: { code: (status: number) => { send: (body: unknown) => unknown } }) {
  const header = request.headers.authorization;
  const token = header?.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return reply.code(401).send({ error: 'unauthorized' });
  try {
    const { payload } = await jwtVerify(token, config.jwtSecret, { algorithms: ['HS256'] });
    if (typeof payload.sub !== 'string' || typeof payload.email !== 'string' || typeof payload.sid !== 'string') {
      return reply.code(401).send({ error: 'unauthorized' });
    }
    const active = await db.query(
      'SELECT 1 FROM refresh_sessions WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>now()',
      [payload.sid, payload.sub]
    );
    if (!active.rowCount) return reply.code(401).send({ error: 'session_revoked' });
    request.authUser = { id: payload.sub, email: payload.email };
  } catch {
    return reply.code(401).send({ error: 'unauthorized' });
  }
}

const updateSchema = z.object({
  username: z.string().trim().min(3).max(32).regex(/^[\p{L}\p{N}_-]+$/u).optional(),
  bio: z.string().trim().max(160).optional(),
  avatarUrl: z.string().url().max(2048).refine((value) => ['http:', 'https:'].includes(new URL(value).protocol), 'Avatar URL must use HTTP or HTTPS').nullable().optional(),
  status: z.enum(['online', 'away', 'busy']).optional()
}).strict().refine((value) => Object.keys(value).length > 0);

export async function registerProfileRoutes(app: FastifyInstance) {
  const avatarDirectory = fileURLToPath(new URL('../../uploads/avatars/', import.meta.url));
  const avatarTypes = new Map([
    ['image/jpeg', '.jpg'],
    ['image/png', '.png'],
    ['image/webp', '.webp']
  ]);
  app.addContentTypeParser(['image/jpeg', 'image/png', 'image/webp'], {
    parseAs: 'buffer',
    bodyLimit: 5 * 1024 * 1024
  }, (_request, body, done) => done(null, body));

  app.post('/me/avatar', { preHandler: requireAuth, bodyLimit: 5 * 1024 * 1024 }, async (request, reply) => {
    const limit = await checkApiActionLimit(request.authUser!.id, request.ip, 'avatar_upload', { userLimit: 5, userWindowSeconds: 3600, ipLimit: 25, ipWindowSeconds: 3600 });
    if (!limit.allowed) { reply.header('Retry-After', String(limit.retryAfterSeconds)); return reply.code(429).send({ error: 'api_action_rate_limited', retryAfterSeconds: limit.retryAfterSeconds }); }
    const contentType = (request.headers['content-type'] || '').split(';')[0]?.trim() ?? ''.toLowerCase();
    const extension = avatarTypes.get(contentType);
    if (!extension || !Buffer.isBuffer(request.body) || request.body.length === 0) {
      return reply.code(400).send({ error: 'invalid_avatar', message: 'Поддерживаются JPEG, PNG и WebP размером до 5 МБ.' });
    }
    const bytes = request.body;
    const validSignature = contentType === 'image/jpeg'
      ? bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff
      : contentType === 'image/png'
        ? bytes.length >= 8 && bytes.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))
        : bytes.length >= 12 && bytes.toString('ascii', 0, 4) === 'RIFF' && bytes.toString('ascii', 8, 12) === 'WEBP';
    if (!validSignature) return reply.code(400).send({ error: 'invalid_avatar', message: 'Содержимое файла не соответствует формату изображения.' });
    const scan = await scanUploadedFile(bytes);
    if (!scan.clean) {
      if (scan.reason === 'infected') return reply.code(422).send({ error: 'malware_detected', message: 'Изображение не прошло антивирусную проверку.' });
      reply.header('Retry-After', '10');
      return reply.code(503).send({ error: 'file_scanner_unavailable', message: 'Проверка файла временно недоступна.', retryAfterSeconds: 10 });
    }
        const filename = randomUUID() + extension;
    await mkdir(avatarDirectory, { recursive: true, mode: 0o700 });
    await writeFile(join(avatarDirectory, filename), bytes, { flag: 'wx', mode: 0o600 });
    try {
      const avatarUrl = (config.PUBLIC_API_URL.endsWith('/') ? config.PUBLIC_API_URL.slice(0, -1) : config.PUBLIC_API_URL) + '/api/avatars/' + filename;
      const result = await db.query(
        `UPDATE users SET avatar_url = $2, updated_at = now()
         WHERE id = $1
         RETURNING id, username, email, bio, avatar_url AS "avatarUrl", status,
                   created_at AS "createdAt", last_seen_at AS "lastSeenAt"`,
        [request.authUser!.id, avatarUrl]
      );
      if (!result.rows[0]) {
        await unlink(join(avatarDirectory, filename)).catch(() => undefined);
        return reply.code(404).send({ error: 'user_not_found' });
      }
      return { user: result.rows[0] };
    } catch (error) {
      await unlink(join(avatarDirectory, filename)).catch(() => undefined);
      throw error;
    }
  });

  app.get('/avatars/:filename', async (request, reply) => {
    const params = z.object({ filename: z.string().regex(/^[0-9a-f-]{36}[.](jpg|png|webp)$/i) }).safeParse(request.params);
    if (!params.success) return reply.code(404).send({ error: 'not_found' });
    const filename = params.data.filename;
    const filePath = join(avatarDirectory, filename);
    try {
      const file = await import('node:fs/promises').then(({ stat }) => stat(filePath));
      if (!file.isFile()) return reply.code(404).send({ error: 'not_found' });
      const extension = extname(filename).toLowerCase();
      const contentType = extension === '.jpg' ? 'image/jpeg' : extension === '.png' ? 'image/png' : 'image/webp';
      return reply.type(contentType).header('Cache-Control', 'public, max-age=31536000, immutable')
        .header('X-Content-Type-Options', 'nosniff').send(createReadStream(filePath));
    } catch {
      return reply.code(404).send({ error: 'not_found' });
    }
  });

  app.get('/me', { preHandler: requireAuth }, async (request, reply) => {
    const userId = request.authUser!.id;
    const result = await db.query(
      `SELECT id, username, email, bio, avatar_url AS "avatarUrl", status,
              created_at AS "createdAt", last_seen_at AS "lastSeenAt"
       FROM users
       WHERE id = $1
         AND NOT EXISTS (
           SELECT 1 FROM user_blocks b
           WHERE (b.blocker_id=$2 AND b.blocked_id=users.id)
              OR (b.blocker_id=users.id AND b.blocked_id=$2)
         )
       LIMIT 1`,
      [userId]
    );
    if (!result.rows[0]) return reply.code(404).send({ error: 'user_not_found' });
    return { user: result.rows[0] };
  });

  app.patch('/me', { preHandler: requireAuth }, async (request, reply) => {
    const parsed = updateSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'invalid_input', details: parsed.error.flatten() });

    const userId = request.authUser!.id;
    const { username, bio, avatarUrl, status } = parsed.data;
    try {
      const result = await db.query(
        `UPDATE users SET
           username = COALESCE($2, username),
           username_normalized = COALESCE($3, username_normalized),
           bio = COALESCE($4, bio),
           avatar_url = CASE WHEN $5::boolean THEN $6 ELSE avatar_url END,
           status = COALESCE($7, status),
           updated_at = now()
         WHERE id = $1
         RETURNING id, username, email, bio, avatar_url AS "avatarUrl", status,
                   created_at AS "createdAt", last_seen_at AS "lastSeenAt"`,
        [userId, username ?? null, username?.toLowerCase() ?? null, bio ?? null,
          avatarUrl !== undefined, avatarUrl ?? null, status ?? null]
      );
      if (!result.rows[0]) return reply.code(404).send({ error: 'user_not_found' });
      return { user: result.rows[0] };
    } catch (error) {
      if (typeof error === 'object' && error !== null && 'code' in error && error.code === '23505') {
        return reply.code(409).send({ error: 'username_already_taken' });
      }
      throw error;
    }
  });

  app.get('/users/:userId', { preHandler: requireAuth }, async (request, reply) => {
    const params = z.object({ userId: z.string().uuid() }).safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_user_id' });
    const result = await db.query(
      `SELECT id, username, bio, avatar_url AS "avatarUrl", status,
              created_at AS "createdAt", last_seen_at AS "lastSeenAt"
       FROM users WHERE id = $1 LIMIT 1`,
      [params.data.userId, request.authUser!.id]
    );
    if (!result.rows[0]) return reply.code(404).send({ error: 'user_not_found' });
    return { user: result.rows[0] };
  });
}
