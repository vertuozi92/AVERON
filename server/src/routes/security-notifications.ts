import type { FastifyInstance, FastifyRequest } from 'fastify';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';

declare module 'fastify' {
  interface FastifyRequest { authUser?: { id: string; email: string } }
}

async function requireAuth(request: FastifyRequest, reply: any) {
  const token = request.headers.authorization?.startsWith('Bearer ')
    ? request.headers.authorization.slice(7) : '';
  if (!token) return reply.code(401).send({ error: 'unauthorized' });
  try {
    const { payload } = await jwtVerify(token, config.jwtSecret, { algorithms: ['HS256'] });
    if (typeof payload.sub !== 'string' || typeof payload.sid !== 'string' || typeof payload.email !== 'string') {
      return reply.code(401).send({ error: 'unauthorized' });
    }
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

const preferencesSchema = z.object({
  emailEnabled: z.boolean(),
  newDevice: z.boolean(),
  passwordChanges: z.boolean(),
  emailChanges: z.boolean(),
  suspiciousActivity: z.boolean()
});

export async function registerSecurityNotificationRoutes(app: FastifyInstance) {
  app.get('/security/notifications', { preHandler: requireAuth }, async (request, reply) => {
    const query = z.object({ limit: z.coerce.number().int().min(1).max(100).default(50) }).safeParse(request.query);
    if (!query.success) return reply.code(400).send({ error: 'invalid_query' });
    const userId = request.authUser!.id;
    const [events, count] = await Promise.all([
      db.query(
        `SELECT id, event_type AS "eventType", ip_address AS "ipAddress",
                user_agent AS "userAgent", details, created_at AS "createdAt",
                read_at AS "readAt"
         FROM account_security_events
         WHERE user_id=$1
         ORDER BY created_at DESC LIMIT $2`,
        [userId, query.data.limit]
      ),
      db.query('SELECT count(*)::int AS count FROM account_security_events WHERE user_id=$1 AND read_at IS NULL', [userId])
    ]);
    return { events: events.rows, unreadCount: count.rows[0]?.count ?? 0 };
  });

  app.patch('/security/notifications/read-all', { preHandler: requireAuth }, async (request) => {
    const result = await db.query(
      'UPDATE account_security_events SET read_at=now() WHERE user_id=$1 AND read_at IS NULL',
      [request.authUser!.id]
    );
    return { markedRead: result.rowCount ?? 0 };
  });

  app.patch('/security/notifications/:eventId/read', { preHandler: requireAuth }, async (request, reply) => {
    const params = z.object({ eventId: z.string().uuid() }).safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_event_id' });
    const result = await db.query(
      `UPDATE account_security_events SET read_at=COALESCE(read_at,now())
       WHERE id=$1 AND user_id=$2 RETURNING id,read_at AS "readAt"`,
      [params.data.eventId, request.authUser!.id]
    );
    if (!result.rowCount) return reply.code(404).send({ error: 'event_not_found' });
    return { event: result.rows[0] };
  });

  app.get('/security/notification-preferences', { preHandler: requireAuth }, async (request) => {
    const result = await db.query(
      `INSERT INTO security_notification_preferences(user_id) VALUES($1)
       ON CONFLICT(user_id) DO UPDATE SET user_id=EXCLUDED.user_id
       RETURNING email_enabled AS "emailEnabled", new_device AS "newDevice",
       password_changes AS "passwordChanges", email_changes AS "emailChanges",
       suspicious_activity AS "suspiciousActivity"`,
      [request.authUser!.id]
    );
    return { preferences: result.rows[0] };
  });

  app.patch('/security/notification-preferences', {
    preHandler: requireAuth,
    config: { rateLimit: { max: 10, timeWindow: '15 minutes' } }
  }, async (request, reply) => {
    const parsed = preferencesSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'invalid_preferences' });
    const p = parsed.data;
    const result = await db.query(
      `INSERT INTO security_notification_preferences
       (user_id,email_enabled,new_device,password_changes,email_changes,suspicious_activity)
       VALUES($1,$2,$3,$4,$5,$6)
       ON CONFLICT(user_id) DO UPDATE SET email_enabled=EXCLUDED.email_enabled,
       new_device=EXCLUDED.new_device,password_changes=EXCLUDED.password_changes,
       email_changes=EXCLUDED.email_changes,suspicious_activity=EXCLUDED.suspicious_activity,
       updated_at=now()
       RETURNING email_enabled AS "emailEnabled",new_device AS "newDevice",
       password_changes AS "passwordChanges",email_changes AS "emailChanges",
       suspicious_activity AS "suspiciousActivity"`,
      [request.authUser!.id,p.emailEnabled,p.newDevice,p.passwordChanges,p.emailChanges,p.suspiciousActivity]
    );
    return { preferences: result.rows[0] };
  });
}
