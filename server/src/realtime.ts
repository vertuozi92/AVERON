import type { Server as HttpServer } from 'node:http';
import { Server } from 'socket.io';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from './config.js';
import { db } from './db.js';
import { withMessageRateLimit } from './message-rate-limit.js';
import { rejectRestrictedMessaging } from './account-restrictions.js';
import { attachVoice } from './voice.js';

type AuthenticatedUser = { id: string; email: string; sessionId: string };
type SocketData = { user: AuthenticatedUser };
type Ack = (result: { ok: boolean; error?: string; message?: unknown; retryAfterSeconds?: number; seq?: number; t?: number }) => void;

const channelJoinSchema=z.object({serverId:z.string().uuid(),channelId:z.string().uuid()});
const channelMessageSchema=z.object({serverId:z.string().uuid(),channelId:z.string().uuid(),content:z.string().trim().max(4000).default(''),attachmentId:z.string().uuid().optional()}).refine((value)=>value.content.length>0 || Boolean(value.attachmentId));
const directMessageSchema=z.object({recipientId:z.string().uuid(),content:z.string().trim().max(4000).default(''),attachmentId:z.string().uuid().optional()}).refine((value)=>value.content.length>0 || Boolean(value.attachmentId));

export function attachRealtime(httpServer: HttpServer) {
  const io = new Server(httpServer, {
    cors: { origin: config.corsOrigins, credentials: false },
    transports: ['websocket'],
    pingInterval: 25_000,
    pingTimeout: 20_000,
    connectTimeout: 10_000,
    maxHttpBufferSize: 256_000
  });

  attachVoice(io);

  const onlineCounts = new Map<string, number>();
  const handshakeWindows = new Map<string, { startedAt: number; count: number }>();
  const broadcastPresence = async (userId: string, online: boolean) => {
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const candidates = await client.query<{ friend_id: string }>(
        'SELECT friend_id FROM friendships WHERE user_id=$1',
        [userId]
      );
      const userIds = [...new Set([userId, ...candidates.rows.map((row) => row.friend_id)])];
      await client.query(
        'SELECT id FROM users WHERE id=ANY($1::uuid[]) ORDER BY id FOR SHARE',
        [userIds]
      );
      const friends = await client.query<{ friend_id: string }>(
        `SELECT f.friend_id FROM friendships f
         WHERE f.user_id=$1
           AND NOT EXISTS (
             SELECT 1 FROM user_blocks b
             WHERE (b.blocker_id=$1 AND b.blocked_id=f.friend_id)
                OR (b.blocker_id=f.friend_id AND b.blocked_id=$1)
           )`,
        [userId]
      );
      const event = { userId, status: online ? 'online' : 'offline', timestamp: new Date().toISOString() };
      for (const friend of friends.rows) io.to(`user:${friend.friend_id}`).emit('averon:presence', event);
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  };

  // Deliver channel events only to sockets that belong to current, non-banned members.
  // Row locks serialize the broadcast with the ban transaction: a ban either waits
  // for an already-authorized delivery or commits before this query and excludes the user.
  const emitToCommunityMembers = async (serverId: string, channelId: string, event: string, payload: unknown) => {
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const members = await client.query<{ user_id: string }>(
        `SELECT m.user_id FROM community_members m
         WHERE m.server_id=$1
           AND NOT EXISTS (SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
             AND (b.expires_at IS NULL OR b.expires_at>now()))
         FOR SHARE OF m`,
        [serverId]
      );
      for (const member of members.rows) {
        io.to(`channel:${channelId}:user:${member.user_id}`).emit(event, payload);
      }
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  };

  io.use(async (socket, next) => {
    const address = socket.handshake.address || 'unknown';
    const now = Date.now();
    const window = handshakeWindows.get(address);
    if (!window || now - window.startedAt >= 60_000) handshakeWindows.set(address, { startedAt: now, count: 1 });
    else {
      window.count += 1;
      if (window.count > 60) return next(new Error('connection_rate_limited'));
    }
    if (handshakeWindows.size > 10_000) {
      for (const [key, value] of handshakeWindows) if (now - value.startedAt >= 60_000) handshakeWindows.delete(key);
    }
    try {
      // Never accept bearer tokens in the URL: query strings commonly leak into proxy logs.
      const token = typeof socket.handshake.auth?.token === 'string' ? socket.handshake.auth.token : '';
      if (!token) return next(new Error('unauthorized'));
      const { payload } = await jwtVerify(token, config.jwtSecret, { algorithms: ['HS256'] });
      if (typeof payload.sub !== 'string' || typeof payload.email !== 'string' || typeof payload.sid !== 'string') return next(new Error('unauthorized'));
      const activeSession = await db.query(
        `SELECT 1 FROM refresh_sessions s JOIN users u ON u.id=s.user_id
         WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now()
           AND u.security_hold_at IS NULL`,
        [payload.sid, payload.sub]
      );
      if (!activeSession.rowCount) return next(new Error('session_revoked'));
      const user = await db.query<{ id: string; email: string }>(
        'SELECT id, email FROM users WHERE id = $1 LIMIT 1', [payload.sub]
      );
      if (!user.rows[0]) return next(new Error('unauthorized'));
      (socket.data as SocketData).user = { id: user.rows[0].id, email: user.rows[0].email, sessionId: payload.sid };
      next();
    } catch { next(new Error('unauthorized')); }
  });

  io.on('connection', async (socket) => {
    const { user } = socket.data as SocketData;
    const currentCount = onlineCounts.get(user.id) ?? 0;
    if (currentCount >= 5) {
      socket.emit('averon:connection:limit', { maxConnections: 5 });
      socket.disconnect(true);
      return;
    }

    // Per-socket packet flood guard. Message content has an additional shared PostgreSQL limiter.
    const packetWindows = new Map<string, { startedAt: number; count: number }>();
    socket.use(async ([event], next) => {
      if (typeof event !== 'string') return next(new Error('invalid_event'));
      const group = event.startsWith('averon:voice:') ? 'voice' : event === 'heartbeat' || event === 'averon:ping' ? 'heartbeat' : 'general';
      const limit = group === 'voice' ? 50 : group === 'heartbeat' ? 30 : 120;
      const now = Date.now();
      const window = packetWindows.get(group);
      if (!window || now - window.startedAt >= 10_000) {
        packetWindows.set(group, { startedAt: now, count: 1 });
      } else {
        window.count += 1;
        if (window.count > limit) {
          socket.emit('averon:rate-limited', { event, retryAfterSeconds: Math.max(1, Math.ceil((window.startedAt + 10_000 - now) / 1000)) });
          return next(new Error('rate_limited'));
        }
      }

      // Validate the backing session before every accepted packet, not only on
      // the 15-second timer. A revoked JWT must not work between timer ticks.
      try {
        const active = await db.query(
          `SELECT 1 FROM refresh_sessions s JOIN users u ON u.id=s.user_id
           WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now()
             AND u.security_hold_at IS NULL`,
          [user.sessionId, user.id]
        );
        if (!active.rowCount) {
          socket.emit('averon:session:revoked');
          socket.disconnect(true);
          return next(new Error('session_revoked'));
        }
      } catch {
        // Fail closed: without PostgreSQL we cannot prove this socket is authorized.
        socket.emit('averon:session:validation-failed');
        socket.disconnect(true);
        return next(new Error('session_validation_unavailable'));
      }
      return next();
    });

    const userRoom = `user:${user.id}`;
    const sessionCheck = setInterval(async () => {
      try {
        const active = await db.query(
          `SELECT 1 FROM refresh_sessions s JOIN users u ON u.id=s.user_id
           WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now()
             AND u.security_hold_at IS NULL`,
          [user.sessionId, user.id]
        );
        if (!active.rowCount) {
          socket.emit('averon:session:revoked');
          socket.disconnect(true);
        }
      } catch {
        // Session status is unknown, so keep the socket closed until it reconnects.
        socket.emit('averon:session:validation-failed');
        socket.disconnect(true);
      }
    }, 15_000);
    sessionCheck.unref?.();
    const count = onlineCounts.get(user.id) ?? 0;
    onlineCounts.set(user.id, count + 1);
    socket.join(userRoom);

    if (count === 0) {
      await db.query("UPDATE users SET last_seen_at = now() WHERE id = $1", [user.id]);
      await broadcastPresence(user.id, true);
    }

    socket.emit('averon:ready', { userId: user.id, serverTime: new Date().toISOString() });

    socket.on('heartbeat', (payload: { seq?: number } | undefined, ack?: (result: { seq: number; t: number }) => void) => {
      if (typeof ack === 'function') ack({ seq: Number.isInteger(payload?.seq) ? Number(payload?.seq) : 0, t: Date.now() });
    });
    socket.on('averon:ping', (ack?: (result: { ok: true; time: number }) => void) => {
      if (typeof ack === 'function') ack({ ok: true, time: Date.now() });
    });
    socket.on('disconnectUser', () => socket.disconnect(true));

    socket.on('averon:channel:join', async (payload: unknown, ack?: Ack) => {
      const parsed=channelJoinSchema.safeParse(payload);
      if(!parsed.success){ack?.({ok:false,error:'invalid_payload'});return;}
      try{
        if(await rejectRestrictedMessaging(user.id)){ack?.({ok:false,error:'messaging_restricted'});return;}
        const membership=await db.query(`SELECT 1 FROM community_members m WHERE m.server_id=$1 AND m.user_id=$2
          AND NOT EXISTS (SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
            AND (b.expires_at IS NULL OR b.expires_at>now()))`,[parsed.data.serverId,user.id]);
        if(!membership.rowCount){ack?.({ok:false,error:'membership_required'});return;}
        const channel=await db.query("SELECT id FROM community_channels WHERE id=$1 AND server_id=$2 AND kind='text'",[parsed.data.channelId,parsed.data.serverId]);
        if(!channel.rowCount){ack?.({ok:false,error:'text_channel_not_found'});return;}
        const room=`channel:${parsed.data.channelId}:user:${user.id}`;
        await socket.join(room);
        ack?.({ok:true});
      }catch{ack?.({ok:false,error:'internal_error'});}
    });

    socket.on('averon:channel:leave', async (payload: unknown, ack?: Ack) => {
      const parsed=channelJoinSchema.safeParse(payload);
      if(!parsed.success){ack?.({ok:false,error:'invalid_payload'});return;}
      await socket.leave(`channel:${parsed.data.channelId}:user:${user.id}`);
      ack?.({ok:true});
    });

    socket.on('averon:message:send', async (payload: unknown, ack?: Ack) => {
      const parsed=channelMessageSchema.safeParse(payload);
      if(!parsed.success){ack?.({ok:false,error:'invalid_payload'});return;}
      try{
        if(await rejectRestrictedMessaging(user.id)){ack?.({ok:false,error:'messaging_restricted'});return;}
        const membership=await db.query(`SELECT 1 FROM community_members m WHERE m.server_id=$1 AND m.user_id=$2
          AND NOT EXISTS (SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
            AND (b.expires_at IS NULL OR b.expires_at>now()))`,[parsed.data.serverId,user.id]);
        if(!membership.rowCount){ack?.({ok:false,error:'membership_required'});return;}
        const channel=await db.query("SELECT id FROM community_channels WHERE id=$1 AND server_id=$2 AND kind='text'",[parsed.data.channelId,parsed.data.serverId]);
        if(!channel.rowCount){ack?.({ok:false,error:'text_channel_not_found'});return;}
        if(parsed.data.attachmentId){
          const pending=await db.query('SELECT 1 FROM community_message_attachments WHERE id=$1 AND server_id=$2 AND channel_id=$3 AND uploader_id=$4 AND message_id IS NULL',
            [parsed.data.attachmentId,parsed.data.serverId,parsed.data.channelId,user.id]);
          if(!pending.rowCount){ack?.({ok:false,error:'attachment_not_found'});return;}
        }
        const limited=await withMessageRateLimit(user.id,'community',parsed.data.content,async(client)=>{
          const authorized=await client.query(
            `SELECT 1 FROM community_members m WHERE m.server_id=$1 AND m.user_id=$2
             AND NOT EXISTS (SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
               AND (b.expires_at IS NULL OR b.expires_at>now()))
             FOR SHARE OF m`,
            [parsed.data.serverId,user.id]);
          if(!authorized.rowCount) throw new Error('community_membership_required');
          const currentChannel=await client.query(
            "SELECT id FROM community_channels WHERE id=$1 AND server_id=$2 AND kind='text' FOR SHARE",
            [parsed.data.channelId,parsed.data.serverId]);
          if(!currentChannel.rowCount) throw new Error('text_channel_not_found');
          const inserted=await client.query(
            `INSERT INTO community_messages(channel_id,server_id,sender_id,content) VALUES($1,$2,$3,$4)
             RETURNING id,channel_id AS "channelId",server_id AS "serverId",sender_id AS "senderId",content,created_at AS "createdAt"`,
            [parsed.data.channelId,parsed.data.serverId,user.id,parsed.data.content]);
          const message=inserted.rows[0];
          let attachment=null;
          if(parsed.data.attachmentId){
            const linked=await client.query(
              `UPDATE community_message_attachments SET message_id=$1
               WHERE id=$2 AND server_id=$3 AND channel_id=$4 AND uploader_id=$5 AND message_id IS NULL
               RETURNING id,original_name AS "originalName",mime_type AS "mimeType",size_bytes AS "sizeBytes"`,
              [message.id,parsed.data.attachmentId,parsed.data.serverId,parsed.data.channelId,user.id]);
            attachment=linked.rows[0] ?? null;
            if(!attachment) throw new Error('attachment_not_found');
          }
          return {...message,attachment};
        });
        if(!limited.ok){ack?.({ok:false,error:limited.reason,retryAfterSeconds:limited.retryAfterSeconds});return;}
        await emitToCommunityMembers(parsed.data.serverId,parsed.data.channelId,'averon:message:new',{message:limited.value});
        ack?.({ok:true,message:limited.value});
      }catch(error){
        const reason=error instanceof Error?error.message:'';
        ack?.({ok:false,error:reason==='attachment_not_found'?'attachment_not_found':reason==='community_membership_required'?'membership_required':'internal_error'});
      }
    });


    socket.on('averon:dm:send', async (payload: unknown, ack?: Ack) => {
      const parsed=directMessageSchema.safeParse(payload);
      if(!parsed.success){ack?.({ok:false,error:'invalid_payload'});return;}
      try{
        if(await rejectRestrictedMessaging(user.id)){ack?.({ok:false,error:'messaging_restricted'});return;}
        const access=await db.query(`SELECT u.dm_privacy AS privacy,
          EXISTS(SELECT 1 FROM friendships WHERE user_id=$1 AND friend_id=$2) AS friends,
          EXISTS(SELECT 1 FROM user_blocks WHERE (blocker_id=$1 AND blocked_id=$2) OR (blocker_id=$2 AND blocked_id=$1)) AS blocked
          FROM users u WHERE u.id=$2`,[user.id,parsed.data.recipientId]);
        const policy=access.rows[0];
        if(!policy || policy.blocked || !(policy.privacy === 'everyone' || (policy.privacy === 'friends' && policy.friends))){
          ack?.({ok:false,error:'direct_messages_not_allowed'});return;
        }
        if(parsed.data.attachmentId){
          const pending=await db.query('SELECT 1 FROM direct_message_attachments WHERE id=$1 AND uploader_id=$2 AND recipient_id=$3 AND message_id IS NULL',[parsed.data.attachmentId,user.id,parsed.data.recipientId]);
          if(!pending.rowCount){ack?.({ok:false,error:'attachment_not_found'});return;}
        }
        const limited=await withMessageRateLimit(user.id,'dm',parsed.data.content,async(client)=>{
          const lockedUsers=await client.query(
            'SELECT id FROM users WHERE id=ANY($1::uuid[]) ORDER BY id FOR SHARE',
            [[user.id,parsed.data.recipientId]]
          );
          if(lockedUsers.rowCount!==2) throw new Error('direct_messages_not_allowed');
          const currentAccess=await client.query(
            `SELECT u.dm_privacy AS privacy,
              EXISTS(SELECT 1 FROM friendships WHERE user_id=$1 AND friend_id=$2) AS friends,
              EXISTS(SELECT 1 FROM user_blocks WHERE (blocker_id=$1 AND blocked_id=$2) OR (blocker_id=$2 AND blocked_id=$1)) AS blocked
             FROM users u WHERE u.id=$2`,
            [user.id,parsed.data.recipientId]
          );
          const currentPolicy=currentAccess.rows[0];
          if(!currentPolicy || currentPolicy.blocked ||
            !(currentPolicy.privacy==='everyone' || (currentPolicy.privacy==='friends' && currentPolicy.friends))) {
            throw new Error('direct_messages_not_allowed');
          }
          const inserted=await client.query(
            `INSERT INTO direct_messages(sender_id,recipient_id,content) VALUES($1,$2,$3)
             RETURNING id,sender_id AS "senderId",recipient_id AS "recipientId",content,created_at AS "createdAt",read_at AS "readAt"`,
            [user.id,parsed.data.recipientId,parsed.data.content]);
          const message=inserted.rows[0];
          let attachment=null;
          if(parsed.data.attachmentId){
            const linked=await client.query(
              `UPDATE direct_message_attachments SET message_id=$1 WHERE id=$2 AND uploader_id=$3 AND recipient_id=$4 AND message_id IS NULL
               RETURNING id,original_name AS "originalName",mime_type AS "mimeType",size_bytes AS "sizeBytes"`,
              [message.id,parsed.data.attachmentId,user.id,parsed.data.recipientId]);
            attachment=linked.rows[0] ?? null;
            if(!attachment) throw new Error('attachment_not_found');
          }
          const actor=await client.query('SELECT username FROM users WHERE id=$1',[user.id]);
          const notification=await client.query(
            `INSERT INTO notifications(user_id,actor_id,kind,title,body,resource_id)
             VALUES($1,$2,'direct_message','Новое сообщение',$3,$4)
             RETURNING id,kind,title,body,resource_id AS "resourceId",created_at AS "createdAt",read_at AS "readAt",actor_id AS "actorId"`,
            [parsed.data.recipientId,user.id,actor.rows[0]?.username || 'Пользователь',message.id]);
          return {message:{...message,attachment},notification:notification.rows[0]};
        });
        if(!limited.ok){ack?.({ok:false,error:limited.reason,retryAfterSeconds:limited.retryAfterSeconds});return;}
        const {message,notification}=limited.value;
        io.to(`user:${parsed.data.recipientId}`).emit('averon:notification:new',{notification});
        io.to(`user:${user.id}`).to(`user:${parsed.data.recipientId}`).emit('averon:dm:new',{message});
        ack?.({ok:true,message});
      }catch(error){
        const reason=error instanceof Error?error.message:'';
        ack?.({ok:false,error:reason==='attachment_not_found'?'attachment_not_found':reason==='direct_messages_not_allowed'?'direct_messages_not_allowed':'internal_error'});
      }
    });


    socket.on('averon:message:edit', async (payload: unknown, ack?: Ack) => {
      const parsed=z.object({messageId:z.string().uuid(),serverId:z.string().uuid(),channelId:z.string().uuid(),content:z.string().trim().min(1).max(4000)}).safeParse(payload);
      if(!parsed.success){ack?.({ok:false,error:'invalid_payload'});return;}
      try{
        const client=await db.connect();
        let updated;
        try{
          await client.query('BEGIN');
          const member=await client.query(`SELECT 1 FROM community_members m WHERE m.server_id=$1 AND m.user_id=$2
            AND NOT EXISTS (SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
              AND (b.expires_at IS NULL OR b.expires_at>now())) FOR SHARE OF m`,[parsed.data.serverId,user.id]);
          if(!member.rowCount){await client.query('ROLLBACK');ack?.({ok:false,error:'membership_required'});return;}
          updated=await client.query(
            `UPDATE community_messages SET content=$5,edited_at=now()
             WHERE id=$1 AND server_id=$2 AND channel_id=$3 AND sender_id=$4 AND deleted_at IS NULL
             RETURNING id,channel_id AS "channelId",server_id AS "serverId",sender_id AS "senderId",content,created_at AS "createdAt",edited_at AS "editedAt"`,
            [parsed.data.messageId,parsed.data.serverId,parsed.data.channelId,user.id,parsed.data.content]);
          await client.query('COMMIT');
        }catch(error){await client.query('ROLLBACK');throw error;}
        finally{client.release();}
        if(!updated.rowCount){ack?.({ok:false,error:'message_not_found'});return;}
        await emitToCommunityMembers(parsed.data.serverId,parsed.data.channelId,'averon:message:updated',{message:updated.rows[0]});
        ack?.({ok:true,message:updated.rows[0]});
      }catch{ack?.({ok:false,error:'internal_error'});}
    });

    socket.on('averon:message:delete', async (payload: unknown, ack?: Ack) => {
      const parsed=z.object({messageId:z.string().uuid(),serverId:z.string().uuid(),channelId:z.string().uuid()}).safeParse(payload);
      if(!parsed.success){ack?.({ok:false,error:'invalid_payload'});return;}
      try{
        const client=await db.connect();
        let removed;
        try{
          await client.query('BEGIN');
          const member=await client.query(`SELECT 1 FROM community_members m WHERE m.server_id=$1 AND m.user_id=$2
            AND NOT EXISTS (SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
              AND (b.expires_at IS NULL OR b.expires_at>now())) FOR SHARE OF m`,[parsed.data.serverId,user.id]);
          if(!member.rowCount){await client.query('ROLLBACK');ack?.({ok:false,error:'membership_required'});return;}
          removed=await client.query(
            `UPDATE community_messages SET content='',deleted_at=now()
             WHERE id=$1 AND server_id=$2 AND channel_id=$3 AND sender_id=$4 AND deleted_at IS NULL
             RETURNING id,channel_id AS "channelId",server_id AS "serverId",sender_id AS "senderId",deleted_at AS "deletedAt"`,
            [parsed.data.messageId,parsed.data.serverId,parsed.data.channelId,user.id]);
          await client.query('COMMIT');
        }catch(error){await client.query('ROLLBACK');throw error;}
        finally{client.release();}
        if(!removed.rowCount){ack?.({ok:false,error:'message_not_found'});return;}
        await emitToCommunityMembers(parsed.data.serverId,parsed.data.channelId,'averon:message:deleted',{message:removed.rows[0]});
        ack?.({ok:true,message:removed.rows[0]});
      }catch{ack?.({ok:false,error:'internal_error'});}
    });

    socket.on('averon:dm:edit', async (payload: unknown, ack?: Ack) => {
      const parsed = z.object({ messageId: z.string().uuid(), content: z.string().trim().min(1).max(4000) }).safeParse(payload);
      if (!parsed.success) { ack?.({ ok: false, error: 'invalid_payload' }); return; }
      try {
        const updated = await db.query(
          `UPDATE direct_messages SET content=$3, edited_at=now()
           WHERE id=$1 AND sender_id=$2 AND deleted_at IS NULL
             AND NOT EXISTS (
               SELECT 1 FROM user_blocks b
               WHERE (b.blocker_id=direct_messages.sender_id AND b.blocked_id=direct_messages.recipient_id)
                  OR (b.blocker_id=direct_messages.recipient_id AND b.blocked_id=direct_messages.sender_id)
             )
           RETURNING id,sender_id AS "senderId",recipient_id AS "recipientId",content,
                     created_at AS "createdAt",read_at AS "readAt",edited_at AS "editedAt"`,
          [parsed.data.messageId, user.id, parsed.data.content]
        );
        const message = updated.rows[0];
        if (!message) { ack?.({ ok: false, error: 'message_not_found' }); return; }
        io.to(`user:${message.senderId}`).to(`user:${message.recipientId}`).emit('averon:dm:updated', { message });
        ack?.({ ok: true, message });
      } catch { ack?.({ ok: false, error: 'internal_error' }); }
    });

    socket.on('averon:dm:delete', async (payload: unknown, ack?: Ack) => {
      const parsed = z.object({ messageId: z.string().uuid() }).safeParse(payload);
      if (!parsed.success) { ack?.({ ok: false, error: 'invalid_payload' }); return; }
      try {
        const removed = await db.query(
          `UPDATE direct_messages SET deleted_at=now(),content=''
           WHERE id=$1 AND sender_id=$2 AND deleted_at IS NULL
           RETURNING id,sender_id AS "senderId",recipient_id AS "recipientId",created_at AS "createdAt",deleted_at AS "deletedAt"`,
          [parsed.data.messageId, user.id]
        );
        const message = removed.rows[0];
        if (!message) { ack?.({ ok: false, error: 'message_not_found' }); return; }
        io.to(`user:${message.senderId}`).to(`user:${message.recipientId}`).emit('averon:dm:deleted', { message });
        ack?.({ ok: true, message });
      } catch { ack?.({ ok: false, error: 'internal_error' }); }
    });

    socket.on('averon:dm:read', async (payload: unknown, ack?: Ack) => {
      const parsed=z.object({senderId:z.string().uuid()}).safeParse(payload);
      if(!parsed.success){ack?.({ok:false,error:'invalid_payload'});return;}
      try{
        const access=await db.query(`SELECT
          EXISTS(SELECT 1 FROM direct_messages WHERE sender_id=$1 AND recipient_id=$2) AS has_messages,
          EXISTS(SELECT 1 FROM user_blocks WHERE (blocker_id=$1 AND blocked_id=$2) OR (blocker_id=$2 AND blocked_id=$1)) AS blocked`,[parsed.data.senderId,user.id]);
        if(!access.rows[0]?.has_messages || access.rows[0]?.blocked){ack?.({ok:false,error:'conversation_not_available'});return;}
        const result=await db.query(
          `UPDATE direct_messages SET read_at=now() WHERE sender_id=$1 AND recipient_id=$2 AND read_at IS NULL
           RETURNING id,read_at AS "readAt"`,[parsed.data.senderId,user.id]);
        io.to(`user:${parsed.data.senderId}`).emit('averon:dm:read',{readerId:user.id,messageIds:result.rows.map(row=>row.id),readAt:result.rows[0]?.readAt??null});
        ack?.({ok:true,message:{count:result.rowCount}});
      }catch{ack?.({ok:false,error:'internal_error'});}
    });

    socket.on('disconnect', async () => {
      clearInterval(sessionCheck);
      const current = onlineCounts.get(user.id) ?? 1;
      if (current <= 1) {
        onlineCounts.delete(user.id);
        await db.query("UPDATE users SET last_seen_at = now() WHERE id = $1", [user.id]);
        await broadcastPresence(user.id, false);
      } else onlineCounts.set(user.id, current - 1);
    });
  });
  return io;
}
