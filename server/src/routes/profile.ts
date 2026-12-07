import type { FastifyInstance, FastifyRequest } from 'fastify';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';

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
    if (typeof payload.sub !== 'string' || typeof payload.email !== 'string') {
      return reply.code(401).send({ error: 'unauthorized' });
    }
    request.authUser = { id: payload.sub, email: payload.email };
  } catch {
    return reply.code(401).send({ error: 'unauthorized' });
  }
}

const updateSchema = z.object({
  username: z.string().trim().min(3).max(32).regex(/^[\p{L}\p{N}_-]+$/u).optional(),
  bio: z.string().trim().max(160).optional(),
  avatarUrl: z.string().url().max(2048).nullable().optional(),
  status: z.enum(['online', 'away', 'busy']).optional()
}).strict().refine((value) => Object.keys(value).length > 0);

export async function registerProfileRoutes(app: FastifyInstance) {
  app.get('/me', { preHandler: requireAuth }, async (request, reply) => {
    const userId = request.authUser!.id;
    const result = await db.query(
      `SELECT id, username, email, bio, avatar_url AS "avatarUrl", status,
              created_at AS "createdAt", last_seen_at AS "lastSeenAt"
       FROM users WHERE id = $1 LIMIT 1`,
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
      [params.data.userId]
    );
    if (!result.rows[0]) return reply.code(404).send({ error: 'user_not_found' });
    return { user: result.rows[0] };
  });
}
