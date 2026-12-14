import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { PoolClient } from 'pg';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';
import { withMessageRateLimit } from '../message-rate-limit.js';
import { rejectRestrictedMessaging } from '../account-restrictions.js';
import { recordCommunityJoinSignal } from '../account-risk.js';
import { hasPermission } from '../permissions.js';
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
  } catch { return reply.code(401).send({ error: 'unauthorized' }); }
}
const idParams = z.object({ serverId: z.string().uuid() });
const channelParams = z.object({ serverId: z.string().uuid(), channelId: z.string().uuid() });
const createServerSchema = z.object({
  name: z.string().trim().min(2).max(64),
  description: z.string().trim().max(500).default(''),
  visibility: z.enum(['public','private']).default('public')
}).strict();
const createChannelSchema = z.object({
  name: z.string().trim().min(1).max(64),
  description: z.string().trim().max(240).default(''),
  kind: z.enum(['text','voice','category']).default('text'),
  position: z.number().int().min(0).max(10000).default(0)
}).strict();
const messageSchema = z.object({ content: z.string().trim().min(1).max(4000) }).strict();

async function memberRole(serverId: string, userId: string) {
  const result = await db.query<{ role: string }>(
    'SELECT role FROM community_members WHERE server_id = $1 AND user_id = $2', [serverId, userId]
  );
  return result.rows[0]?.role ?? null;
}
async function canManage(serverId: string, userId: string, permission: 'manage_server'|'manage_channels' = 'manage_server') {
  return hasPermission(serverId,userId,permission);
}

async function withCommunityPermissionTransaction<T>(
  serverId: string, userId: string, permission: 'manage_server' | 'manage_channels',
  operation: (client: PoolClient) => Promise<T>
): Promise<{ authorized: false; reason: 'server_not_found' | 'permission_denied' } | { authorized: true; value: T }> {
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const server = await client.query('SELECT id,owner_id FROM community_servers WHERE id=$1 FOR UPDATE', [serverId]);
    if (!server.rowCount) { await client.query('ROLLBACK'); return { authorized: false, reason: 'server_not_found' }; }
    const membership = await client.query('SELECT role FROM community_members WHERE server_id=$1 AND user_id=$2 FOR UPDATE', [serverId, userId]);
    const role = membership.rows[0]?.role as string | undefined;
    if (!role) { await client.query('ROLLBACK'); return { authorized: false, reason: 'permission_denied' }; }
    let allowed = server.rows[0].owner_id === userId;
    if (!allowed) {
      const policy = await client.query('SELECT permissions FROM community_role_permissions WHERE server_id=$1 AND role=$2', [serverId, role]);
      const configured = policy.rows[0]?.permissions as Record<string, boolean> | undefined;
      allowed = configured?.[permission] ?? role === 'admin';
    }
    if (!allowed) { await client.query('ROLLBACK'); return { authorized: false, reason: 'permission_denied' }; }
    const value = await operation(client);
    await client.query('COMMIT');
    return { authorized: true, value };
  } catch (error) { await client.query('ROLLBACK'); throw error; }
  finally { client.release(); }
}
async function writeCommunityAudit(serverId:string,actorId:string,action:string,details:Record<string,unknown>={}){
  await db.query(
    'INSERT INTO moderation_audit_log(server_id,actor_id,action,details) VALUES($1,$2,$3,$4::jsonb)',
    [serverId,actorId,action,JSON.stringify(details)]
  );
}

export async function registerCommunityRoutes(app: FastifyInstance) {
  app.post('/servers', { preHandler: requireAuth }, async (request, reply) => {
    const body = createServerSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_server', details: body.error.flatten() });
    const limit = await checkApiActionLimit(request.authUser!.id, request.ip, 'community_create', { userLimit: 3, userWindowSeconds: 3600, ipLimit: 15, ipWindowSeconds: 3600 });
    if (!limit.allowed) { reply.header('Retry-After', String(limit.retryAfterSeconds)); return reply.code(429).send({ error: 'api_action_rate_limited', retryAfterSeconds: limit.retryAfterSeconds }); }
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const created = await client.query(
        `INSERT INTO community_servers (owner_id,name,description,visibility)
         VALUES ($1,$2,$3,$4) RETURNING id, owner_id AS "ownerId", name, description, visibility, created_at AS "createdAt"`,
        [request.authUser!.id,body.data.name,body.data.description,body.data.visibility]
      );
      const server = created.rows[0];
      await client.query("INSERT INTO community_members (server_id,user_id,role) VALUES ($1,$2,'owner')",[server.id,request.authUser!.id]);
      await client.query(
        "INSERT INTO community_channels (server_id,name,kind,position) VALUES ($1,'Общий','text',0),($1,'Голосовой','voice',1)",
        [server.id]
      );
      await client.query('COMMIT');
      return reply.code(201).send({ server });
    } catch (error) { await client.query('ROLLBACK'); throw error; }
    finally { client.release(); }
  });

  app.patch('/servers/:serverId', { preHandler: requireAuth }, async (request, reply) => {
    const params = idParams.safeParse(request.params);
    const body = z.object({
      name: z.string().trim().min(2).max(64).optional(),
      description: z.string().trim().max(500).optional(),
      visibility: z.enum(['public','private']).optional()
    }).strict().refine((value) => Object.keys(value).length > 0).safeParse(request.body);
    if (!params.success) return reply.code(400).send({ error: 'invalid_server_id' });
    if (!body.success) return reply.code(400).send({ error: 'invalid_server_update', details: body.error.flatten() });
    const outcome = await withCommunityPermissionTransaction(params.data.serverId, request.authUser!.id, 'manage_server', async (client) => {
      const result = await client.query(
        `UPDATE community_servers SET name=COALESCE($2,name), description=COALESCE($3,description),
         visibility=COALESCE($4,visibility), updated_at=now()
         WHERE id=$1 RETURNING id, owner_id AS "ownerId", name, description, visibility, updated_at AS "updatedAt"`,
        [params.data.serverId, body.data.name ?? null, body.data.description ?? null, body.data.visibility ?? null]
      );
      await client.query('INSERT INTO moderation_audit_log(server_id,actor_id,action,details) VALUES($1,$2,$3,$4::jsonb)',
        [params.data.serverId, request.authUser!.id, 'server_settings_changed', JSON.stringify({ changes: body.data })]);
      return result.rows[0];
    });
    if (!outcome.authorized) return reply.code(outcome.reason === 'server_not_found' ? 404 : 403).send({ error: outcome.reason === 'server_not_found' ? 'server_not_found' : 'manage_permission_required' });
    return { server: outcome.value };
  });

  app.get('/servers', { preHandler: requireAuth }, async (request) => {
    const result = await db.query(
      `SELECT s.id, s.owner_id AS "ownerId", s.name, s.description, s.visibility,
              s.created_at AS "createdAt", m.role, m.joined_at AS "joinedAt"
       FROM community_members m JOIN community_servers s ON s.id=m.server_id
       WHERE m.user_id=$1 ORDER BY m.joined_at DESC`, [request.authUser!.id]
    );
    return { servers: result.rows };
  });

  app.get('/servers/discover', { preHandler: requireAuth }, async (request, reply) => {
    const query = z.object({ q: z.string().trim().max(64).optional() }).safeParse(request.query);
    if (!query.success) return reply.code(400).send({ error: 'invalid_query' });
    const limit = await checkApiActionLimit(request.authUser!.id, request.ip, 'community_discover', { userLimit: 30, userWindowSeconds: 60, ipLimit: 120, ipWindowSeconds: 60 });
    if (!limit.allowed) { reply.header('Retry-After', String(limit.retryAfterSeconds)); return reply.code(429).send({ error: 'api_action_rate_limited', retryAfterSeconds: limit.retryAfterSeconds }); }
    const result = await db.query(
      `SELECT s.id, s.name, s.description, s.owner_id AS "ownerId",
              (SELECT count(*)::int FROM community_members m WHERE m.server_id=s.id) AS "memberCount"
       FROM community_servers s
       WHERE s.visibility='public' AND s.name ILIKE $1
         AND NOT EXISTS (SELECT 1 FROM community_members m WHERE m.server_id=s.id AND m.user_id=$2)
       ORDER BY s.created_at DESC LIMIT 50`,
      [query.data.q ? `%${query.data.q}%` : '%',request.authUser!.id]
    );
    return { servers: result.rows };
  });

  app.post('/servers/:serverId/join', { preHandler: requireAuth }, async (request, reply) => {
    const params=idParams.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_server_id' });
    const limit = await checkApiActionLimit(request.authUser!.id, request.ip, 'community_join', { userLimit: 20, userWindowSeconds: 3600, ipLimit: 80, ipWindowSeconds: 3600 });
    if (!limit.allowed) { reply.header('Retry-After', String(limit.retryAfterSeconds)); return reply.code(429).send({ error: 'api_action_rate_limited', retryAfterSeconds: limit.retryAfterSeconds }); }
    const client=await db.connect();
    let joined;
    try {
      await client.query('BEGIN');
      const server=await client.query("SELECT id FROM community_servers WHERE id=$1 AND visibility='public' FOR UPDATE",[params.data.serverId]);
      if (!server.rowCount) { await client.query('ROLLBACK'); return reply.code(404).send({ error: 'public_server_not_found' }); }
      const banned=await client.query("SELECT 1 FROM community_bans WHERE server_id=$1 AND user_id=$2 AND (expires_at IS NULL OR expires_at>now())",[params.data.serverId,request.authUser!.id]);
      if (banned.rowCount) { await client.query('ROLLBACK'); return reply.code(403).send({ error: 'banned_from_server' }); }
      joined = await client.query("INSERT INTO community_members (server_id,user_id,role) VALUES ($1,$2,'member') ON CONFLICT DO NOTHING RETURNING user_id",[params.data.serverId,request.authUser!.id]);
      await client.query('COMMIT');
    } catch (error) { await client.query('ROLLBACK'); throw error; }
    finally { client.release(); }
    if (joined.rowCount) {
      try {
        const burst = await db.query<{ count: number }>(
          "SELECT count(*)::int AS count FROM community_members WHERE server_id=$1 AND joined_at>now()-interval '10 minutes'",
          [params.data.serverId]
        );
        await recordCommunityJoinSignal(params.data.serverId, burst.rows[0]?.count ?? 0);
      } catch { /* Community joining must not fail if risk telemetry is unavailable. */ }
    }
    return { joined: true };
  });

  app.delete('/servers/:serverId/leave', { preHandler: requireAuth }, async (request, reply) => {
    const params=idParams.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_server_id' });
    const client=await db.connect();
    try {
      await client.query('BEGIN');
      const server=await client.query('SELECT owner_id FROM community_servers WHERE id=$1 FOR UPDATE',[params.data.serverId]);
      if (!server.rowCount) { await client.query('ROLLBACK'); return reply.code(404).send({ error: 'server_not_found' }); }
      if (server.rows[0].owner_id===request.authUser!.id) {
        await client.query('ROLLBACK');
        return reply.code(409).send({ error: 'owner_cannot_leave_transfer_or_delete_server' });
      }
      const membership=await client.query('DELETE FROM community_members WHERE server_id=$1 AND user_id=$2 RETURNING user_id',[params.data.serverId,request.authUser!.id]);
      if (!membership.rowCount) { await client.query('ROLLBACK'); return reply.code(404).send({ error: 'membership_not_found' }); }
      await client.query('COMMIT');
      return { left: true };
    } catch (error) { await client.query('ROLLBACK'); throw error; }
    finally { client.release(); }
  });

  app.get('/servers/:serverId/channels', { preHandler: requireAuth }, async (request, reply) => {
    const params=idParams.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_server_id' });
    const client=await db.connect();
    try {
      await client.query('BEGIN');
      const membership=await client.query(
        `SELECT 1 FROM community_members m WHERE m.server_id=$1 AND m.user_id=$2
         AND NOT EXISTS (SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
           AND (b.expires_at IS NULL OR b.expires_at>now())) FOR SHARE OF m`,
        [params.data.serverId,request.authUser!.id]
      );
      if (!membership.rowCount) { await client.query('ROLLBACK'); return reply.code(403).send({ error: 'membership_required' }); }
      const result=await client.query(
        `SELECT id,server_id AS "serverId",name,description,kind,position,created_at AS "createdAt"
         FROM community_channels WHERE server_id=$1 ORDER BY position,created_at`,[params.data.serverId]
      );
      await client.query('COMMIT');
      return { channels: result.rows };
    } catch (error) { await client.query('ROLLBACK'); throw error; }
    finally { client.release(); }
  });

  app.post('/servers/:serverId/channels', { preHandler: requireAuth }, async (request, reply) => {
    const params=idParams.safeParse(request.params), body=createChannelSchema.safeParse(request.body);
    if (!params.success) return reply.code(400).send({ error: 'invalid_server_id' });
    if (!body.success) return reply.code(400).send({ error: 'invalid_channel',details:body.error.flatten() });
    const outcome = await withCommunityPermissionTransaction(params.data.serverId, request.authUser!.id, 'manage_channels', async (client) => {
      const result = await client.query(
        `INSERT INTO community_channels (server_id,name,description,kind,position)
         VALUES ($1,$2,$3,$4,$5)
         RETURNING id,server_id AS "serverId",name,description,kind,position,created_at AS "createdAt"`,
        [params.data.serverId,body.data.name,body.data.description,body.data.kind,body.data.position]
      );
      await client.query('INSERT INTO moderation_audit_log(server_id,actor_id,action,details) VALUES($1,$2,$3,$4::jsonb)',
        [params.data.serverId, request.authUser!.id, 'channel_created', JSON.stringify({ channelId: result.rows[0].id, name: body.data.name, kind: body.data.kind })]);
      return result.rows[0];
    });
    if (!outcome.authorized) return reply.code(outcome.reason === 'server_not_found' ? 404 : 403).send({ error: outcome.reason === 'server_not_found' ? 'server_not_found' : 'manage_permission_required' });
    return reply.code(201).send({ channel: outcome.value });
  });

  app.patch('/servers/:serverId/channels/:channelId', { preHandler: requireAuth }, async (request, reply) => {
    const params=channelParams.safeParse(request.params);
    const body=z.object({name:z.string().trim().min(1).max(64).optional(),description:z.string().trim().max(240).optional(),position:z.number().int().min(0).max(10000).optional()}).strict().refine(v=>Object.keys(v).length>0).safeParse(request.body);
    if (!params.success) return reply.code(400).send({ error: 'invalid_channel_id' });
    if (!body.success) return reply.code(400).send({ error: 'invalid_channel_update' });
    const outcome = await withCommunityPermissionTransaction(params.data.serverId, request.authUser!.id, 'manage_channels', async (client) => {
      const result = await client.query(
        `UPDATE community_channels SET name=COALESCE($3,name),description=COALESCE($4,description),
         position=COALESCE($5,position),updated_at=now() WHERE server_id=$1 AND id=$2
         RETURNING id,server_id AS "serverId",name,description,kind,position`,
        [params.data.serverId,params.data.channelId,body.data.name??null,body.data.description??null,body.data.position??null]
      );
      if (!result.rowCount) return null;
      await client.query('INSERT INTO moderation_audit_log(server_id,actor_id,action,details) VALUES($1,$2,$3,$4::jsonb)',
        [params.data.serverId, request.authUser!.id, 'channel_updated', JSON.stringify({ channelId: params.data.channelId, changes: body.data })]);
      return result.rows[0];
    });
    if (!outcome.authorized) return reply.code(outcome.reason === 'server_not_found' ? 404 : 403).send({ error: outcome.reason === 'server_not_found' ? 'server_not_found' : 'manage_permission_required' });
    if (!outcome.value) return reply.code(404).send({ error: 'channel_not_found' });
    return { channel: outcome.value };
  });

  app.delete('/servers/:serverId/channels/:channelId', { preHandler: requireAuth }, async (request, reply) => {
    const params=channelParams.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_channel_id' });
    const outcome = await withCommunityPermissionTransaction(params.data.serverId, request.authUser!.id, 'manage_channels', async (client) => {
      const result = await client.query('DELETE FROM community_channels WHERE server_id=$1 AND id=$2 RETURNING id', [params.data.serverId, params.data.channelId]);
      if (!result.rowCount) return false;
      await client.query('INSERT INTO moderation_audit_log(server_id,actor_id,action,details) VALUES($1,$2,$3,$4::jsonb)',
        [params.data.serverId, request.authUser!.id, 'channel_deleted', JSON.stringify({ channelId: params.data.channelId })]);
      return true;
    });
    if (!outcome.authorized) return reply.code(outcome.reason === 'server_not_found' ? 404 : 403).send({ error: outcome.reason === 'server_not_found' ? 'server_not_found' : 'manage_permission_required' });
    if (!outcome.value) return reply.code(404).send({ error: 'channel_not_found' });
    return { deleted: true };
  });

  app.get('/servers/:serverId/channels/:channelId/messages', { preHandler: requireAuth }, async (request, reply) => {
    const params = channelParams.safeParse(request.params);
    const query = z.object({
      limit: z.coerce.number().int().min(1).max(100).default(50),
      page: z.coerce.number().int().min(1).default(1),
      before: z.string().datetime().optional(),
      since: z.string().datetime().optional(),
      q: z.string().trim().max(200).default(''),
    }).safeParse(request.query);
    if (!params.success) return reply.code(400).send({ error: 'invalid_channel_id' });
    if (!query.success) return reply.code(400).send({ error: 'invalid_pagination' });
    const client=await db.connect();
    try {
      await client.query('BEGIN');
      const membership=await client.query(
        `SELECT 1 FROM community_members m WHERE m.server_id=$1 AND m.user_id=$2
         AND NOT EXISTS (SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
           AND (b.expires_at IS NULL OR b.expires_at>now())) FOR SHARE OF m`,
        [params.data.serverId,request.authUser!.id]
      );
      if (!membership.rowCount) { await client.query('ROLLBACK'); return reply.code(403).send({ error: 'membership_required' }); }
      const channel=await client.query(`SELECT 1 FROM community_channels WHERE id=$1 AND server_id=$2 AND kind='text' FOR SHARE`,
        [params.data.channelId,params.data.serverId]);
      if (!channel.rowCount) { await client.query('ROLLBACK'); return reply.code(404).send({ error: 'text_channel_not_found' }); }
      const values = [params.data.serverId, params.data.channelId, query.data.before ?? null, query.data.since ?? null, query.data.q];
      const filter = `m.server_id = $1 AND m.channel_id = $2
        AND ($3::timestamptz IS NULL OR m.created_at < $3::timestamptz)
        AND ($4::timestamptz IS NULL OR m.created_at >= $4::timestamptz)
        AND ($5 = '' OR m.content ILIKE '%' || $5 || '%')`;
      const count = await client.query<{ total: string }>(`SELECT count(*)::text AS total FROM community_messages m WHERE ${filter}`, values);
      const offset = query.data.before ? 0 : (query.data.page - 1) * query.data.limit;
      const result = await client.query(
        `SELECT m.id, m.sender_id AS "senderId", u.username AS "senderUsername",
                u.avatar_url AS "senderAvatarUrl",
                CASE WHEN m.deleted_at IS NULL THEN m.content ELSE '' END AS content,
                m.created_at AS "createdAt", m.edited_at AS "editedAt",
                (m.deleted_at IS NOT NULL) AS "deleted",
                (SELECT json_build_object('id', a.id, 'originalName', a.original_name, 'mimeType', a.mime_type, 'sizeBytes', a.size_bytes)
                 FROM community_message_attachments a WHERE a.message_id = m.id AND m.deleted_at IS NULL LIMIT 1) AS attachment
         FROM community_messages m JOIN users u ON u.id = m.sender_id
         WHERE ${filter}
         ORDER BY m.created_at DESC LIMIT $6 OFFSET $7`,
        [...values, query.data.limit, offset]
      );
      await client.query('COMMIT');
      const total = Number(count.rows[0]?.total ?? 0);
      return {
        messages: result.rows.reverse(),
        total,
        page: query.data.page,
        pageSize: query.data.limit,
        hasMore: query.data.before ? result.rowCount === query.data.limit : query.data.page * query.data.limit < total,
      };
    } catch (error) { await client.query('ROLLBACK'); throw error; }
    finally { client.release(); }
  });

  app.post('/servers/:serverId/channels/:channelId/messages', { preHandler: requireAuth }, async (request, reply) => {
    const params=channelParams.safeParse(request.params), body=messageSchema.safeParse(request.body);
    if (!params.success) return reply.code(400).send({ error: 'invalid_channel_id' });
    if (!body.success) return reply.code(400).send({ error: 'invalid_message' });
    if (!await memberRole(params.data.serverId,request.authUser!.id)) return reply.code(403).send({ error: 'membership_required' });
    const restriction = await rejectRestrictedMessaging(request.authUser!.id);
    if (restriction) return reply.code(403).send(restriction);
    const channel=await db.query("SELECT id FROM community_channels WHERE id=$1 AND server_id=$2 AND kind='text'",[params.data.channelId,params.data.serverId]);
    if (!channel.rowCount) return reply.code(404).send({ error: 'text_channel_not_found' });
    const limited = await withMessageRateLimit(request.authUser!.id, 'community', body.data.content, async (client) => {
      const membership = await client.query(
        `SELECT 1 FROM community_members m WHERE m.server_id=$1 AND m.user_id=$2
         AND NOT EXISTS (SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
           AND (b.expires_at IS NULL OR b.expires_at>now())) FOR SHARE OF m`,
        [params.data.serverId, request.authUser!.id]
      );
      if (!membership.rowCount) return { writeError: 'membership_required' as const };
      const currentChannel = await client.query("SELECT 1 FROM community_channels WHERE id=$1 AND server_id=$2 AND kind='text' FOR SHARE",
        [params.data.channelId, params.data.serverId]);
      if (!currentChannel.rowCount) return { writeError: 'text_channel_not_found' as const };
      const result = await client.query(
        `INSERT INTO community_messages (channel_id,server_id,sender_id,content) VALUES ($1,$2,$3,$4)
         RETURNING id,channel_id AS "channelId",server_id AS "serverId",sender_id AS "senderId",content,created_at AS "createdAt"`,
        [params.data.channelId,params.data.serverId,request.authUser!.id,body.data.content]
      );
      return result.rows[0];
    });
    if (!limited.ok) {
      reply.header('Retry-After', String(limited.retryAfterSeconds));
      return reply.code(429).send({ error: limited.reason, retryAfterSeconds: limited.retryAfterSeconds });
    }
    if ('writeError' in limited.value) {
      return reply.code(limited.value.writeError === 'membership_required' ? 403 : 404).send({ error: limited.value.writeError });
    }
    return reply.code(201).send({ message: limited.value });
  });

  app.patch('/servers/:serverId/channels/:channelId/messages/:messageId', { preHandler: requireAuth }, async (request, reply) => {
    const params=z.object({serverId:z.string().uuid(),channelId:z.string().uuid(),messageId:z.string().uuid()}).safeParse(request.params);
    const body=z.object({content:z.string().trim().min(1).max(4000)}).strict().safeParse(request.body);
    if(!params.success || !body.success) return reply.code(400).send({error:'invalid_message_update'});
    const client = await db.connect();
    let updated;
    try {
      await client.query('BEGIN');
      const membership = await client.query(
        `SELECT 1 FROM community_members m WHERE m.server_id=$1 AND m.user_id=$2
         AND NOT EXISTS (SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
           AND (b.expires_at IS NULL OR b.expires_at>now())) FOR SHARE OF m`,
        [params.data.serverId, request.authUser!.id]
      );
      if (!membership.rowCount) { await client.query('ROLLBACK'); return reply.code(403).send({ error: 'membership_required' }); }
      updated = await client.query(
        `UPDATE community_messages SET content=$5,edited_at=now()
         WHERE id=$1 AND server_id=$2 AND channel_id=$3 AND sender_id=$4 AND deleted_at IS NULL
         RETURNING id,channel_id AS "channelId",server_id AS "serverId",sender_id AS "senderId",content,
                   created_at AS "createdAt",edited_at AS "editedAt"`,
        [params.data.messageId,params.data.serverId,params.data.channelId,request.authUser!.id,body.data.content]
      );
      await client.query('COMMIT');
    } catch (error) { await client.query('ROLLBACK'); throw error; }
    finally { client.release(); }
    if(!updated.rowCount) return reply.code(404).send({error:'message_not_found'});
    return {message:updated.rows[0]};
  });

  app.delete('/servers/:serverId/channels/:channelId/messages/:messageId', { preHandler: requireAuth }, async (request, reply) => {
    const params=z.object({serverId:z.string().uuid(),channelId:z.string().uuid(),messageId:z.string().uuid()}).safeParse(request.params);
    if(!params.success) return reply.code(400).send({error:'invalid_message_id'});
    const client = await db.connect();
    let removed;
    try {
      await client.query('BEGIN');
      const membership = await client.query(
        `SELECT 1 FROM community_members m WHERE m.server_id=$1 AND m.user_id=$2
         AND NOT EXISTS (SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
           AND (b.expires_at IS NULL OR b.expires_at>now())) FOR SHARE OF m`,
        [params.data.serverId, request.authUser!.id]
      );
      if (!membership.rowCount) { await client.query('ROLLBACK'); return reply.code(403).send({ error: 'membership_required' }); }
      removed = await client.query(
        `UPDATE community_messages SET content='',deleted_at=now()
         WHERE id=$1 AND server_id=$2 AND channel_id=$3 AND sender_id=$4 AND deleted_at IS NULL
         RETURNING id,channel_id AS "channelId",server_id AS "serverId",sender_id AS "senderId",deleted_at AS "deletedAt"`,
        [params.data.messageId,params.data.serverId,params.data.channelId,request.authUser!.id]
      );
      await client.query('COMMIT');
    } catch (error) { await client.query('ROLLBACK'); throw error; }
    finally { client.release(); }
    if(!removed.rowCount) return reply.code(404).send({error:'message_not_found'});
    return {message:removed.rows[0]};
  });

}
