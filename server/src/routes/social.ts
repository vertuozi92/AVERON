import type { FastifyInstance, FastifyRequest } from 'fastify';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';
import { withMessageRateLimit } from '../message-rate-limit.js';
import { rejectRestrictedMessaging } from '../account-restrictions.js';
import { recordRiskSignal } from '../account-risk.js';
import { checkApiActionLimit } from '../api-abuse-guard.js';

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
  } catch {
    return reply.code(401).send({ error: 'unauthorized' });
  }
}

const userIdSchema = z.object({ userId: z.string().uuid() });
const requestIdSchema = z.object({ requestId: z.string().uuid() });
const messageSchema = z.object({ content: z.string().trim().min(1).max(4000) });

export async function registerSocialRoutes(app: FastifyInstance) {
  app.get('/privacy', { preHandler: requireAuth }, async (request) => {
    const me = request.authUser!.id;
    const [settings, blocked] = await Promise.all([
      db.query('SELECT dm_privacy AS "dmPrivacy" FROM users WHERE id=$1', [me]),
      db.query(`SELECT u.id, u.username, u.avatar_url AS "avatarUrl", b.created_at AS "blockedAt"
                FROM user_blocks b JOIN users u ON u.id=b.blocked_id
                WHERE b.blocker_id=$1 ORDER BY b.created_at DESC`, [me])
    ]);
    return { dmPrivacy: settings.rows[0]?.dmPrivacy ?? 'friends', blockedUsers: blocked.rows };
  });

  app.patch('/privacy', { preHandler: requireAuth }, async (request, reply) => {
    const body = z.object({ dmPrivacy: z.enum(['everyone', 'friends', 'nobody']) }).strict().safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_privacy_settings' });
    await db.query('UPDATE users SET dm_privacy=$2 WHERE id=$1', [request.authUser!.id, body.data.dmPrivacy]);
    return { dmPrivacy: body.data.dmPrivacy };
  });

  app.post('/users/:userId/block', { preHandler: requireAuth }, async (request, reply) => {
    const params = userIdSchema.safeParse(request.params);
    if (!params.success || params.data.userId === request.authUser!.id) return reply.code(400).send({ error: 'invalid_user_id' });
    const me = request.authUser!.id, other = params.data.userId;
    const exists = await db.query('SELECT 1 FROM users WHERE id=$1', [other]);
    if (!exists.rowCount) return reply.code(404).send({ error: 'user_not_found' });
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const lockedUsers = await client.query(
        'SELECT id FROM users WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE',
        [[me, other]]
      );
      if (lockedUsers.rowCount !== 2) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'user_not_found' });
      }
      await client.query('INSERT INTO user_blocks(blocker_id,blocked_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [me, other]);
      await client.query('DELETE FROM friendships WHERE (user_id=$1 AND friend_id=$2) OR (user_id=$2 AND friend_id=$1)', [me, other]);
      await client.query(`UPDATE friend_requests SET status='cancelled',updated_at=now()
                          WHERE status='pending' AND ((sender_id=$1 AND receiver_id=$2) OR (sender_id=$2 AND receiver_id=$1))`, [me, other]);
      await client.query('COMMIT');
    } catch (error) { await client.query('ROLLBACK'); throw error; }
    finally { client.release(); }
    return { blocked: true };
  });

  app.delete('/users/:userId/block', { preHandler: requireAuth }, async (request, reply) => {
    const params = userIdSchema.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_user_id' });
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const lockedUsers = await client.query(
        'SELECT id FROM users WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE',
        [[request.authUser!.id, params.data.userId]]
      );
      if (lockedUsers.rowCount !== 2) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'user_not_found' });
      }
      const result = await client.query(
        'DELETE FROM user_blocks WHERE blocker_id=$1 AND blocked_id=$2 RETURNING blocked_id',
        [request.authUser!.id, params.data.userId]
      );
      if (!result.rowCount) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'block_not_found' });
      }
      await client.query('COMMIT');
      return { unblocked: true };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  });
  app.get('/users/search', { preHandler: requireAuth }, async (request, reply) => {
    const query = z.object({ q: z.string().trim().min(2).max(32) }).safeParse(request.query);
    if (!query.success) return reply.code(400).send({ error: 'invalid_search' });
    const limit = await checkApiActionLimit(request.authUser!.id, request.ip, 'user_search', { userLimit: 30, userWindowSeconds: 60, ipLimit: 120, ipWindowSeconds: 60 });
    if (!limit.allowed) { reply.header('Retry-After', String(limit.retryAfterSeconds)); return reply.code(429).send({ error: 'api_action_rate_limited', retryAfterSeconds: limit.retryAfterSeconds }); }
    const result = await db.query(
      `SELECT id, username, bio, avatar_url AS "avatarUrl", status
       FROM users WHERE username_normalized LIKE $1 AND id <> $2
         AND NOT EXISTS (SELECT 1 FROM user_blocks b WHERE (b.blocker_id=$2 AND b.blocked_id=users.id) OR (b.blocker_id=users.id AND b.blocked_id=$2))
       ORDER BY username_normalized LIMIT 20`,
      [`${query.data.q.toLowerCase().replace(/[\\%_]/g, '\\$&')}%`, request.authUser!.id]
    );
    return { users: result.rows };
  });

  app.get('/friends', { preHandler: requireAuth }, async (request) => {
    const result = await db.query(
      `SELECT u.id, u.username, u.bio, u.avatar_url AS "avatarUrl", u.status, u.last_seen_at AS "lastSeenAt"
       FROM friendships f JOIN users u ON u.id = f.friend_id
       WHERE f.user_id = $1 AND NOT EXISTS (SELECT 1 FROM user_blocks b WHERE (b.blocker_id=$1 AND b.blocked_id=u.id) OR (b.blocker_id=u.id AND b.blocked_id=$1)) ORDER BY u.username_normalized`,
      [request.authUser!.id]
    );
    return { friends: result.rows };
  });

  app.get('/friend-requests', { preHandler: requireAuth }, async (request) => {
    const result = await db.query(
      `SELECT fr.id, fr.sender_id AS "senderId", fr.receiver_id AS "receiverId",
              fr.created_at AS "createdAt", u.username AS "senderUsername"
       FROM friend_requests fr JOIN users u ON u.id = fr.sender_id
       WHERE fr.receiver_id = $1 AND fr.status = 'pending'
       ORDER BY fr.created_at DESC`,
      [request.authUser!.id]
    );
    return { requests: result.rows };
  });

  app.post('/friend-requests/:userId', { preHandler: requireAuth }, async (request, reply) => {
    const params = userIdSchema.safeParse(request.params);
    if (!params.success || params.data.userId === request.authUser!.id) return reply.code(400).send({ error: 'invalid_user_id' });
    const targetId = params.data.userId;
    const senderId = request.authUser!.id;
    const limit = await checkApiActionLimit(senderId, request.ip, 'friend_request_create', { userLimit: 10, userWindowSeconds: 3600, ipLimit: 40, ipWindowSeconds: 3600 });
    if (!limit.allowed) { reply.header('Retry-After', String(limit.retryAfterSeconds)); return reply.code(429).send({ error: 'api_action_rate_limited', retryAfterSeconds: limit.retryAfterSeconds }); }

    const client = await db.connect();
    let createdRequestId: string;
    try {
      await client.query('BEGIN');
      const lockedUsers = await client.query(
        'SELECT id FROM users WHERE id=ANY($1::uuid[]) ORDER BY id FOR SHARE',
        [[senderId, targetId]]
      );
      if (lockedUsers.rowCount !== 2) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'user_not_found' });
      }
      const blocked = await client.query(
        'SELECT 1 FROM user_blocks WHERE (blocker_id=$1 AND blocked_id=$2) OR (blocker_id=$2 AND blocked_id=$1)',
        [senderId, targetId]
      );
      if (blocked.rowCount) {
        await client.query('ROLLBACK');
        return reply.code(403).send({ error: 'user_blocked' });
      }
      const friends = await client.query(
        'SELECT 1 FROM friendships WHERE user_id=$1 AND friend_id=$2',
        [senderId, targetId]
      );
      if (friends.rowCount) {
        await client.query('ROLLBACK');
        return reply.code(409).send({ error: 'already_friends' });
      }
      const pending = await client.query(
        `SELECT id FROM friend_requests WHERE status='pending'
         AND ((sender_id=$1 AND receiver_id=$2) OR (sender_id=$2 AND receiver_id=$1))
         LIMIT 1 FOR UPDATE`,
        [senderId, targetId]
      );
      if (pending.rowCount) {
        await client.query('ROLLBACK');
        return reply.code(409).send({ error: 'request_already_pending' });
      }
      const result = await client.query<{ id: string }>(
        'INSERT INTO friend_requests (sender_id, receiver_id) VALUES ($1, $2) RETURNING id',
        [senderId, targetId]
      );
      createdRequestId = result.rows[0]!.id;
      const actor = await client.query<{ username: string }>(
        'SELECT username FROM users WHERE id=$1',
        [senderId]
      );
      await client.query(
        `INSERT INTO notifications(user_id,actor_id,kind,title,body,resource_id)
         VALUES($1,$2,'friend_request','Новая заявка в друзья',$3,$4)`,
        [targetId, senderId, actor.rows[0]?.username || 'Пользователь', createdRequestId]
      );
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }

    try {
      const burst = await db.query<{ count: number }>(
        "SELECT count(*)::int AS count FROM friend_requests WHERE sender_id=$1 AND created_at>now()-interval '1 hour'",
        [senderId]
      );
      if ((burst.rows[0]?.count ?? 0) >= 8) {
        await recordRiskSignal(senderId, 'friend_request_burst', 8, {
          requestsInLastHour: burst.rows[0]?.count ?? 0
        });
      }
    } catch { /* Risk telemetry must never prevent a valid friend request. */ }

    const created = await db.query(
      'SELECT id, sender_id AS "senderId", receiver_id AS "receiverId", created_at AS "createdAt" FROM friend_requests WHERE id=$1',
      [createdRequestId]
    );
    return reply.code(201).send({ request: created.rows[0] });
  });

  app.post('/friend-requests/:requestId/accept', { preHandler: requireAuth }, async (request, reply) => {
    const params = requestIdSchema.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_request_id' });
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const candidate = await client.query<{ sender_id: string; receiver_id: string }>(
        `SELECT sender_id, receiver_id FROM friend_requests
         WHERE id = $1 AND receiver_id = $2 AND status = 'pending'`,
        [params.data.requestId, request.authUser!.id]
      );
      const candidateRow = candidate.rows[0];
      if (!candidateRow) { await client.query('ROLLBACK'); return reply.code(404).send({ error: 'request_not_found' }); }
      const lockedUsers = await client.query(
        'SELECT id FROM users WHERE id=ANY($1::uuid[]) ORDER BY id FOR SHARE',
        [[candidateRow.sender_id, candidateRow.receiver_id]]
      );
      if (lockedUsers.rowCount !== 2) { await client.query('ROLLBACK'); return reply.code(404).send({ error: 'request_not_found' }); }
      const found = await client.query<{ sender_id: string; receiver_id: string }>(
        `SELECT sender_id, receiver_id FROM friend_requests
         WHERE id = $1 AND receiver_id = $2 AND status = 'pending' FOR UPDATE`,
        [params.data.requestId, request.authUser!.id]
      );
      const row = found.rows[0];
      if (!row || row.sender_id !== candidateRow.sender_id || row.receiver_id !== candidateRow.receiver_id) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'request_not_found' });
      }
      const blocked = await client.query('SELECT 1 FROM user_blocks WHERE (blocker_id=$1 AND blocked_id=$2) OR (blocker_id=$2 AND blocked_id=$1)', [row.sender_id, row.receiver_id]);
      if (blocked.rowCount) { await client.query('ROLLBACK'); return reply.code(403).send({ error: 'user_blocked' }); }
      await client.query("UPDATE friend_requests SET status = 'accepted', updated_at = now() WHERE id = $1", [params.data.requestId]);
      await client.query('INSERT INTO friendships (user_id, friend_id) VALUES ($1, $2), ($2, $1) ON CONFLICT DO NOTHING', [row.sender_id, row.receiver_id]);
      await client.query('COMMIT');
      return { accepted: true };
    } catch (error) { await client.query('ROLLBACK'); throw error; }
    finally { client.release(); }
  });

  app.post('/friend-requests/:requestId/reject', { preHandler: requireAuth }, async (request, reply) => {
    const params = requestIdSchema.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_request_id' });
    const result = await db.query(
      `UPDATE friend_requests SET status = 'rejected', updated_at = now()
       WHERE id = $1 AND receiver_id = $2 AND status = 'pending' RETURNING id`,
      [params.data.requestId, request.authUser!.id]
    );
    if (!result.rowCount) return reply.code(404).send({ error: 'request_not_found' });
    return { rejected: true };
  });

  app.delete('/friends/:userId', { preHandler: requireAuth }, async (request, reply) => {
    const params = userIdSchema.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_user_id' });
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const lockedUsers = await client.query(
        'SELECT id FROM users WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE',
        [[request.authUser!.id, params.data.userId]]
      );
      if (lockedUsers.rowCount !== 2) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'friend_not_found' });
      }
      const result = await client.query(
        'DELETE FROM friendships WHERE (user_id=$1 AND friend_id=$2) OR (user_id=$2 AND friend_id=$1) RETURNING user_id',
        [request.authUser!.id, params.data.userId]
      );
      if (!result.rowCount) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'friend_not_found' });
      }
      await client.query('COMMIT');
      return { removed: true };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  });

  app.get('/conversations', { preHandler: requireAuth }, async (request) => {
    const me = request.authUser!.id;
    const result = await db.query(
      `SELECT u.id AS "userId", u.username, u.avatar_url AS "avatarUrl", u.status,
              latest.content AS "lastMessage", latest.created_at AS "lastMessageAt",
              latest.sender_id AS "lastMessageSenderId",
              COALESCE(unread.count, 0)::int AS "unreadCount"
       FROM friendships f JOIN users u ON u.id = f.friend_id
       LEFT JOIN LATERAL (
         SELECT CASE WHEN dm.deleted_at IS NULL THEN dm.content ELSE '' END AS content,
                dm.created_at, dm.sender_id
         FROM direct_messages dm
         WHERE (dm.sender_id = $1 AND dm.recipient_id = u.id)
            OR (dm.sender_id = u.id AND dm.recipient_id = $1)
         ORDER BY dm.created_at DESC LIMIT 1
       ) latest ON true
       LEFT JOIN LATERAL (
         SELECT count(*) AS count FROM direct_messages dm
         WHERE dm.sender_id = u.id AND dm.recipient_id = $1
           AND dm.read_at IS NULL AND dm.deleted_at IS NULL
       ) unread ON true
       WHERE f.user_id = $1
         AND NOT EXISTS (
           SELECT 1 FROM user_blocks b
           WHERE (b.blocker_id=$1 AND b.blocked_id=u.id)
              OR (b.blocker_id=u.id AND b.blocked_id=$1)
         )
       ORDER BY latest.created_at DESC NULLS LAST, u.username_normalized`,
      [me]
    );
    return { conversations: result.rows };
  });

  app.get('/messages/:userId', { preHandler: requireAuth }, async (request, reply) => {
    const params = userIdSchema.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_user_id' });
    const limitQuery = z.object({
      limit: z.coerce.number().int().min(1).max(100).default(50),
      before: z.string().datetime().optional(),
      q: z.string().trim().min(1).max(200).optional()
    }).safeParse(request.query);
    if (!limitQuery.success) return reply.code(400).send({ error: 'invalid_pagination' });
    const me = request.authUser!.id, other = params.data.userId;
    const restriction = await rejectRestrictedMessaging(me);
    if (restriction) return reply.code(403).send(restriction);
    const access = await db.query(`SELECT
      EXISTS(
        SELECT 1 FROM friendships f
        JOIN users participant ON participant.id=$2
        WHERE f.user_id=$1 AND f.friend_id=$2 AND participant.dm_privacy='friends'
      ) AS friends,
      EXISTS(SELECT 1 FROM users participant WHERE participant.id=$2 AND participant.dm_privacy='everyone') AS public_conversation,
      EXISTS(SELECT 1 FROM user_blocks WHERE (blocker_id=$1 AND blocked_id=$2) OR (blocker_id=$2 AND blocked_id=$1)) AS blocked`, [me, other]);
    const policy = access.rows[0];
    if (!policy || policy.blocked || !(policy.friends || policy.public_conversation)) return reply.code(403).send({ error: 'direct_messages_not_allowed' });

    const result = await db.query(
      `SELECT id, sender_id AS "senderId", recipient_id AS "recipientId",
              CASE WHEN deleted_at IS NULL THEN content ELSE '' END AS content,
              created_at AS "createdAt", read_at AS "readAt",
              edited_at AS "editedAt", (deleted_at IS NOT NULL) AS "deleted",
              (SELECT json_build_object('id',a.id,'originalName',a.original_name,'mimeType',a.mime_type,'sizeBytes',a.size_bytes)
               FROM direct_message_attachments a WHERE a.message_id=direct_messages.id AND direct_messages.deleted_at IS NULL LIMIT 1) AS attachment
       FROM direct_messages
       WHERE ((sender_id = $1 AND recipient_id = $2) OR (sender_id = $2 AND recipient_id = $1))
         AND ($4::timestamptz IS NULL OR created_at < $4::timestamptz)
         AND ($5::text IS NULL OR content ILIKE '%' || $5 || '%')
       ORDER BY created_at DESC LIMIT $3`,
      [me, other, limitQuery.data.limit, limitQuery.data.before ?? null, limitQuery.data.q ?? null]
    );
    return { messages: result.rows.reverse(), hasMore: result.rowCount === limitQuery.data.limit };
  });

  app.post('/messages/:userId', { preHandler: requireAuth }, async (request, reply) => {
    const params = userIdSchema.safeParse(request.params);
    const body = messageSchema.safeParse(request.body);
    if (!params.success) return reply.code(400).send({ error: 'invalid_user_id' });
    if (!body.success) return reply.code(400).send({ error: 'invalid_message', details: body.error.flatten() });
    const me = request.authUser!.id, other = params.data.userId;
    const restriction = await rejectRestrictedMessaging(me);
    if (restriction) return reply.code(403).send(restriction);
    const access = await db.query(`SELECT u.dm_privacy AS privacy,
      EXISTS(SELECT 1 FROM friendships WHERE user_id=$1 AND friend_id=$2) AS friends,
      EXISTS(SELECT 1 FROM user_blocks WHERE (blocker_id=$1 AND blocked_id=$2) OR (blocker_id=$2 AND blocked_id=$1)) AS blocked
      FROM users u WHERE u.id=$2`, [me, other]);
    const policy = access.rows[0];
    if (!policy || policy.blocked || !(policy.privacy === 'everyone' || (policy.privacy === 'friends' && policy.friends))) return reply.code(403).send({ error: 'direct_messages_not_allowed' });

    let limited;
    try {
      limited = await withMessageRateLimit(me, 'dm', body.data.content, async (client) => {
        const lockedUsers = await client.query(
          'SELECT id FROM users WHERE id=ANY($1::uuid[]) ORDER BY id FOR SHARE',
          [[me, other]]
        );
        if (lockedUsers.rowCount !== 2) throw new Error('direct_messages_not_allowed');
        const currentAccess = await client.query(
          `SELECT u.dm_privacy AS privacy,
             EXISTS(SELECT 1 FROM friendships WHERE user_id=$1 AND friend_id=$2) AS friends,
             EXISTS(SELECT 1 FROM user_blocks WHERE (blocker_id=$1 AND blocked_id=$2) OR (blocker_id=$2 AND blocked_id=$1)) AS blocked
           FROM users u WHERE u.id=$2`,
          [me, other]
        );
        const currentPolicy = currentAccess.rows[0];
        if (!currentPolicy || currentPolicy.blocked ||
          !(currentPolicy.privacy === 'everyone' || (currentPolicy.privacy === 'friends' && currentPolicy.friends))) {
          throw new Error('direct_messages_not_allowed');
        }
        const result = await client.query(
          `INSERT INTO direct_messages (sender_id, recipient_id, content)
           VALUES ($1, $2, $3)
           RETURNING id, sender_id AS "senderId", recipient_id AS "recipientId", content, created_at AS "createdAt"`,
          [me, other, body.data.content]
        );
        return result.rows[0];
      });
    } catch (error) {
      if (error instanceof Error && error.message === 'direct_messages_not_allowed') {
        return reply.code(403).send({ error: 'direct_messages_not_allowed' });
      }
      throw error;
    }
    if (!limited.ok) {
      reply.header('Retry-After', String(limited.retryAfterSeconds));
      return reply.code(429).send({ error: limited.reason, retryAfterSeconds: limited.retryAfterSeconds });
    }
    return reply.code(201).send({ message: limited.value });
  });
 
  app.patch('/messages/:messageId', { preHandler: requireAuth }, async (request, reply) => {
    const params=z.object({messageId:z.string().uuid()}).safeParse(request.params);
    const body=z.object({content:z.string().trim().min(1).max(4000)}).strict().safeParse(request.body);
    if(!params.success || !body.success) return reply.code(400).send({error:'invalid_message_update'});
    const result=await db.query(
      `UPDATE direct_messages SET content=$3,edited_at=now()
       WHERE id=$1 AND sender_id=$2 AND deleted_at IS NULL
         AND NOT EXISTS (
           SELECT 1 FROM user_blocks b
           WHERE (b.blocker_id=direct_messages.sender_id AND b.blocked_id=direct_messages.recipient_id)
              OR (b.blocker_id=direct_messages.recipient_id AND b.blocked_id=direct_messages.sender_id)
         )
       RETURNING id,sender_id AS "senderId",recipient_id AS "recipientId",content,
                 created_at AS "createdAt",read_at AS "readAt",edited_at AS "editedAt"`,
      [params.data.messageId,request.authUser!.id,body.data.content]
    );
    if(!result.rowCount) return reply.code(404).send({error:'message_not_found'});
    const message=result.rows[0];
    return {message};
  });

  app.delete('/messages/:messageId', { preHandler: requireAuth }, async (request, reply) => {
    const params=z.object({messageId:z.string().uuid()}).safeParse(request.params);
    if(!params.success) return reply.code(400).send({error:'invalid_message_id'});
    const result=await db.query(
      `UPDATE direct_messages SET deleted_at=now(),content=''
       WHERE id=$1 AND sender_id=$2 AND deleted_at IS NULL
       RETURNING id,sender_id AS "senderId",recipient_id AS "recipientId",created_at AS "createdAt",deleted_at AS "deletedAt"`,
      [params.data.messageId,request.authUser!.id]
    );
    if(!result.rowCount) return reply.code(404).send({error:'message_not_found'});
    return {message:result.rows[0]};
  });

}
