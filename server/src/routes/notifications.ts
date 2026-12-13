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
    if (typeof payload.sub !== 'string' || typeof payload.email !== 'string' || typeof payload.sid !== 'string') return reply.code(401).send({ error: 'unauthorized' });
    const active = await db.query(
      `SELECT 1 FROM refresh_sessions s JOIN users u ON u.id=s.user_id
       WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now()
         AND u.security_hold_at IS NULL`,
      [payload.sid, payload.sub]
    );
    if (!active.rowCount) return reply.code(401).send({ error: 'session_revoked' });
    request.authUser = { id: payload.sub, email: payload.email };
  } catch {
    return reply.code(401).send({ error: 'unauthorized' });
  }
}

export async function registerNotificationRoutes(app: FastifyInstance) {
  app.get('/notifications', { preHandler: requireAuth }, async (request, reply) => {
    const query = z.object({
      limit: z.coerce.number().int().min(1).max(100).default(30),
      before: z.string().datetime().optional()
    }).safeParse(request.query);
    if (!query.success) return reply.code(400).send({ error: 'invalid_query' });
    const userId = request.authUser!.id;
    const result = await db.query(
      `SELECT n.id, n.kind, n.title, n.body, n.resource_id AS "resourceId",
              n.created_at AS "createdAt", n.read_at AS "readAt",
              n.actor_id AS "actorId", u.username AS "actorUsername", u.avatar_url AS "actorAvatarUrl"
       FROM notifications n LEFT JOIN users u ON u.id = n.actor_id
       WHERE n.user_id = $1 AND ($2::timestamptz IS NULL OR n.created_at < $2)
       ORDER BY n.created_at DESC LIMIT $3`,
      [userId, query.data.before ?? null, query.data.limit]
    );
    const count = await db.query('SELECT count(*)::int AS count FROM notifications WHERE user_id = $1 AND read_at IS NULL', [userId]);
    return { notifications: result.rows, unreadCount: count.rows[0]?.count ?? 0 };
  });

  app.patch('/notifications/read-all', { preHandler: requireAuth }, async (request) => {
    const result = await db.query(
      'UPDATE notifications SET read_at = now() WHERE user_id = $1 AND read_at IS NULL',
      [request.authUser!.id]
    );
    return { markedRead: result.rowCount ?? 0 };
  });

  app.patch('/notifications/:notificationId/read', { preHandler: requireAuth }, async (request, reply) => {
    const params = z.object({ notificationId: z.string().uuid() }).safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_notification_id' });
    const result = await db.query(
      `UPDATE notifications SET read_at = COALESCE(read_at, now())
       WHERE id = $1 AND user_id = $2 RETURNING id, read_at AS "readAt"`,
      [params.data.notificationId, request.authUser!.id]
    );
    if (!result.rowCount) return reply.code(404).send({ error: 'notification_not_found' });
    return { notification: result.rows[0] };
  });
}
