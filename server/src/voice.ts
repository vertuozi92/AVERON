import { createWorker, types as mediasoupTypes } from 'mediasoup';
type Worker = mediasoupTypes.Worker;
type Router = mediasoupTypes.Router;
type WebRtcTransport = mediasoupTypes.WebRtcTransport;
type Producer = mediasoupTypes.Producer;
type Consumer = mediasoupTypes.Consumer;
type DtlsParameters = mediasoupTypes.DtlsParameters;
type RtpParameters = mediasoupTypes.RtpParameters;
type RtpCapabilities = mediasoupTypes.RtpCapabilities;
type MediaKind = mediasoupTypes.MediaKind;
import type { Server, Socket } from 'socket.io';
import { z } from 'zod';
import { config } from './config.js';
import { db } from './db.js';

type Ack = (result: Record<string, unknown> & { ok: boolean; error?: string }) => void;
type Peer = {
  socket: Socket;
  userId: string;
  serverId: string;
  channelId: string;
  username: string;
  transports: Map<string, WebRtcTransport>;
  producers: Map<string, Producer>;
  consumers: Map<string, Consumer>;
  moderatedMuted: boolean;
};
type VoiceRoom = { router: Router; peers: Map<string, Peer> };

let worker: Worker | null = null;
const rooms = new Map<string, VoiceRoom>();

const codecs = [
  { kind: 'audio' as const, mimeType: 'audio/opus', clockRate: 48000, channels: 2, parameters: { useinbandfec: 1, usedtx: 1 } },
  { kind: 'video' as const, mimeType: 'video/VP8', clockRate: 90000, parameters: {} }
];

async function getWorker(): Promise<Worker> {
  if (worker && !worker.closed) return worker;
  worker = await createWorker({
    logLevel: 'warn',
    rtcMinPort: config.MEDIASOUP_RTC_MIN_PORT,
    rtcMaxPort: config.MEDIASOUP_RTC_MAX_PORT
  });
  worker.on('died', () => {
    worker = null;
    for (const room of rooms.values()) room.router.close();
    rooms.clear();
  });
  return worker;
}

async function getRoom(channelId: string): Promise<VoiceRoom> {
  const existing = rooms.get(channelId);
  if (existing && !existing.router.closed) return existing;
  const mediasoupWorker = await getWorker();
  const router = await mediasoupWorker.createRouter({ mediaCodecs: codecs });
  const room = { router, peers: new Map<string, Peer>() };
  rooms.set(channelId, room);
  router.on('workerclose', () => rooms.delete(channelId));
  return room;
}

async function canJoinVoice(serverId: string, channelId: string, userId: string): Promise<boolean> {
  const result = await db.query(
    `SELECT 1 FROM community_members m
     JOIN community_channels c ON c.server_id=m.server_id
     WHERE m.server_id=$1 AND m.user_id=$2 AND c.id=$3 AND c.kind='voice'
       AND NOT EXISTS (
         SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
           AND (b.expires_at IS NULL OR b.expires_at>now())
       )`,
    [serverId, userId, channelId]
  );
  return Boolean(result.rowCount);
}

function transportOptions() {
  const announcedAddress = config.MEDIASOUP_ANNOUNCED_IP.trim();
  const listenInfo = {
    protocol: 'udp' as const,
    ip: config.MEDIASOUP_LISTEN_IP,
    ...(announcedAddress ? { announcedAddress } : {})
  };
  const tcpInfo = {
    protocol: 'tcp' as const,
    ip: config.MEDIASOUP_LISTEN_IP,
    ...(announcedAddress ? { announcedAddress } : {})
  };
  return [listenInfo, tcpInfo];
}

function findPeer(room: VoiceRoom, socket: Socket): Peer | undefined {
  return room.peers.get(socket.id);
}

async function leaveVoice(io: Server, socket: Socket, userId: string, channelId?: string) {
  const targets = channelId ? [[channelId, rooms.get(channelId)] as const] : [...rooms.entries()];
  for (const [id, room] of targets) {
    if (!room) continue;
    const peer = room.peers.get(socket.id);
    if (!peer) continue;
    room.peers.delete(socket.id);
    for (const consumer of peer.consumers.values()) consumer.close();
    for (const producer of peer.producers.values()) producer.close();
    for (const transport of peer.transports.values()) transport.close();
    socket.leave(`voice:${id}`);
    socket.to(`voice:${id}`).emit('averon:voice:peer-left', { userId });
    if (room.peers.size === 0) {
      room.router.close();
      rooms.delete(id);
    }
  }
}

let accessCheckTimer: NodeJS.Timeout | null = null;
let accessCheckRunning = false;

async function enforceVoiceRoomAccess(io: Server): Promise<void> {
  if (accessCheckRunning) return;
  accessCheckRunning = true;
  try {
    for (const [channelId, room] of rooms) {
      const samplePeer = room.peers.values().next().value as Peer | undefined;
      if (!samplePeer) continue;
      try {
        const allowed = await db.query<{ user_id: string }>(
          `SELECT m.user_id FROM community_members m
           JOIN community_channels c ON c.server_id=m.server_id
           WHERE c.id=$1 AND c.server_id=$2 AND c.kind='voice'
             AND NOT EXISTS (
               SELECT 1 FROM community_bans b WHERE b.server_id=m.server_id AND b.user_id=m.user_id
                 AND (b.expires_at IS NULL OR b.expires_at>now())
             )`,
          [channelId, samplePeer.serverId]
        );
        const allowedUsers = new Set(allowed.rows.map((row) => row.user_id));
        for (const peer of [...room.peers.values()]) {
          if (!allowedUsers.has(peer.userId)) {
            peer.socket.emit('averon:voice:kicked', { channelId, reason: 'access_revoked' });
            await leaveVoice(io, peer.socket, peer.userId, channelId);
          }
        }
      } catch {
        // Access cannot be verified during a database outage. Close this room
        // rather than leave potentially banned participants broadcasting.
        for (const peer of [...room.peers.values()]) {
          peer.socket.emit('averon:voice:kicked', { channelId, reason: 'access_validation_unavailable' });
          await leaveVoice(io, peer.socket, peer.userId, channelId);
        }
      }
    }
  } finally {
    accessCheckRunning = false;
  }
}

export function attachVoice(io: Server) {
  if (!accessCheckTimer) {
    accessCheckTimer = setInterval(() => { void enforceVoiceRoomAccess(io); }, 5_000);
    accessCheckTimer.unref?.();
  }
  io.on('connection', (socket) => {
    const userId = (socket.data as { user: { id: string } }).user.id;

    socket.on('averon:voice:join', async (payload: unknown, ack?: Ack) => {
      const parsed = z.object({ serverId: z.string().uuid(), channelId: z.string().uuid() }).safeParse(payload);
      if (!parsed.success) { ack?.({ ok: false, error: 'invalid_payload' }); return; }
      try {
        if (!await canJoinVoice(parsed.data.serverId, parsed.data.channelId, userId)) {
          ack?.({ ok: false, error: 'voice_channel_access_denied' }); return;
        }
        await leaveVoice(io, socket, userId);
        const existingRoom = rooms.get(parsed.data.channelId);
        if (existingRoom) {
          for (const existing of [...existingRoom.peers.values()]) {
            if (existing.userId === userId) await leaveVoice(io, existing.socket, userId, parsed.data.channelId);
          }
        }
        const room = await getRoom(parsed.data.channelId);
        if (room.peers.size >= 50) { ack?.({ ok: false, error: 'voice_room_full' }); return; }
        const profile = await db.query<{ username: string }>('SELECT username FROM users WHERE id=$1', [userId]);
        const username = profile.rows[0]?.username ?? 'Участник';
        const peer: Peer = { socket, userId, serverId: parsed.data.serverId, channelId: parsed.data.channelId, username, transports: new Map(), producers: new Map(), consumers: new Map(), moderatedMuted: false };
        room.peers.set(socket.id, peer);
        await socket.join(`voice:${parsed.data.channelId}`);
        const existingProducers = [...room.peers.values()]
          .filter((item) => item.socket.id !== socket.id)
          .flatMap((item) => [...item.producers.values()].map((producer) => ({
            producerId: producer.id, userId: item.userId, username: item.username, kind: producer.kind
          })));
        ack?.({ ok: true, routerRtpCapabilities: room.router.rtpCapabilities, peers: existingProducers });
        socket.to(`voice:${parsed.data.channelId}`).emit('averon:voice:peer-joined', {
          userId, username, socketId: socket.id, count: room.peers.size
        });
      } catch {
        ack?.({ ok: false, error: 'voice_join_failed' });
      }
    });

    socket.on('averon:voice:transport:create', async (payload: unknown, ack?: Ack) => {
      const parsed = z.object({ channelId: z.string().uuid(), direction: z.enum(['send', 'recv']) }).safeParse(payload);
      if (!parsed.success) { ack?.({ ok: false, error: 'invalid_payload' }); return; }
      try {
        const room = rooms.get(parsed.data.channelId);
        const peer = room && findPeer(room, socket);
        if (!room || !peer || peer.channelId !== parsed.data.channelId) { ack?.({ ok: false, error: 'not_in_voice_channel' }); return; }
        if (!await canJoinVoice(peer.serverId, peer.channelId, userId)) { await leaveVoice(io, socket, userId, peer.channelId); ack?.({ ok: false, error: 'voice_channel_access_denied' }); return; }
        if (peer.transports.size >= 2 || [...peer.transports.values()].some((item) => item.appData.direction === parsed.data.direction)) { ack?.({ ok: false, error: 'transport_limit_reached' }); return; }
        const transport = await room.router.createWebRtcTransport({
          listenInfos: transportOptions(),
          enableUdp: true,
          enableTcp: true,
          preferUdp: true,
          initialAvailableOutgoingBitrate: 1_000_000,
          appData: { userId, direction: parsed.data.direction }
        });
        peer.transports.set(transport.id, transport);
        transport.on('dtlsstatechange', (state) => { if (state === 'closed') transport.close(); });
        ack?.({
          ok: true,
          transport: {
            id: transport.id,
            iceParameters: transport.iceParameters,
            iceCandidates: transport.iceCandidates,
            dtlsParameters: transport.dtlsParameters,
            sctpParameters: transport.sctpParameters
          }
        });
      } catch {
        ack?.({ ok: false, error: 'transport_create_failed' });
      }
    });

    socket.on('averon:voice:transport:connect', async (payload: unknown, ack?: Ack) => {
      const parsed = z.object({ channelId: z.string().uuid(), transportId: z.string().min(1), dtlsParameters: z.unknown() }).safeParse(payload);
      if (!parsed.success) { ack?.({ ok: false, error: 'invalid_payload' }); return; }
      const room = rooms.get(parsed.data.channelId);
      const peer = room && findPeer(room, socket);
      const transport = peer?.transports.get(parsed.data.transportId);
      if (!peer || peer.channelId !== parsed.data.channelId || !transport || (transport.appData.direction !== 'send' && transport.appData.direction !== 'recv')) { ack?.({ ok: false, error: 'transport_not_found' }); return; }
      if (!await canJoinVoice(peer.serverId, peer.channelId, userId)) { await leaveVoice(io, socket, userId, peer.channelId); ack?.({ ok: false, error: 'voice_channel_access_denied' }); return; }
      try {
        await transport.connect({ dtlsParameters: parsed.data.dtlsParameters as DtlsParameters });
        ack?.({ ok: true });
      } catch { ack?.({ ok: false, error: 'transport_connect_failed' }); }
    });

    socket.on('averon:voice:produce', async (payload: unknown, ack?: Ack) => {
      const parsed = z.object({
        channelId: z.string().uuid(), transportId: z.string().min(1),
        kind: z.enum(['audio', 'video']), rtpParameters: z.unknown()
      }).safeParse(payload);
      if (!parsed.success) { ack?.({ ok: false, error: 'invalid_payload' }); return; }
      const room = rooms.get(parsed.data.channelId);
      const peer = room && findPeer(room, socket);
      const transport = peer?.transports.get(parsed.data.transportId);
      if (!room || !peer || !transport || transport.appData.direction !== 'send') { ack?.({ ok: false, error: 'send_transport_required' }); return; }
      if (!await canJoinVoice(peer.serverId, peer.channelId, userId)) { await leaveVoice(io, socket, userId, peer.channelId); ack?.({ ok: false, error: 'voice_channel_access_denied' }); return; }
      if (peer.producers.size >= 3 || (parsed.data.kind === 'video' && [...peer.producers.values()].some((item) => item.kind === 'video')) || (parsed.data.kind === 'audio' && [...peer.producers.values()].filter((item) => item.kind === 'audio').length >= 2)) { ack?.({ ok: false, error: 'producer_limit_reached' }); return; }
      try {
        const producer = await transport.produce({
          kind: parsed.data.kind as MediaKind,
          rtpParameters: parsed.data.rtpParameters as RtpParameters
        });
        peer.producers.set(producer.id, producer);
        if (producer.kind === 'audio' && peer.moderatedMuted) await producer.pause();
        producer.on('transportclose', () => peer.producers.delete(producer.id));
        socket.to(`voice:${parsed.data.channelId}`).emit('averon:voice:new-producer', {
          producerId: producer.id, userId, username: peer.username, kind: producer.kind
        });
        ack?.({ ok: true, producerId: producer.id });
      } catch { ack?.({ ok: false, error: 'produce_failed' }); }
    });

    socket.on('averon:voice:producer:close', (payload: unknown, ack?: Ack) => {
      const parsed = z.object({ channelId: z.string().uuid(), producerId: z.string().min(1) }).safeParse(payload);
      if (!parsed.success) { ack?.({ ok: false, error: 'invalid_payload' }); return; }
      const room = rooms.get(parsed.data.channelId);
      const peer = room && findPeer(room, socket);
      const producer = peer?.producers.get(parsed.data.producerId);
      if (!peer || !producer) { ack?.({ ok: false, error: 'producer_not_found' }); return; }
      peer.producers.delete(producer.id);
      producer.close();
      socket.to(`voice:${parsed.data.channelId}`).emit('averon:voice:producer-ended', { producerId: producer.id, userId });
      ack?.({ ok: true });
    });

    socket.on('averon:voice:moderate', async (payload: unknown, ack?: Ack) => {
      const parsed = z.object({
        channelId: z.string().uuid(),
        targetUserId: z.string().uuid(),
        action: z.enum(['mute', 'unmute', 'kick'])
      }).strict().safeParse(payload);
      if (!parsed.success) { ack?.({ ok: false, error: 'invalid_payload' }); return; }
      try {
        const room = rooms.get(parsed.data.channelId);
        const actorPeer = room && findPeer(room, socket);
        const targetPeer = room && [...room.peers.values()].find((item) => item.userId === parsed.data.targetUserId);
        if (!room || !actorPeer || !targetPeer || actorPeer.channelId !== parsed.data.channelId || targetPeer.channelId !== parsed.data.channelId) { ack?.({ ok: false, error: 'participant_not_found' }); return; }
        if (!await canJoinVoice(actorPeer.serverId, actorPeer.channelId, userId)) { await leaveVoice(io, socket, userId, actorPeer.channelId); ack?.({ ok: false, error: 'voice_channel_access_denied' }); return; }
        if (actorPeer.userId === targetPeer.userId) { ack?.({ ok: false, error: 'cannot_moderate_self' }); return; }
        const client = await db.connect();
        let authorized = false;
        try {
          await client.query('BEGIN');
          const channel = await client.query<{ server_id: string }>(
            "SELECT server_id FROM community_channels WHERE id=$1 AND kind='voice' FOR SHARE",
            [parsed.data.channelId]
          );
          const serverId = channel.rows[0]?.server_id;
          if (!serverId || serverId !== actorPeer.serverId || serverId !== targetPeer.serverId) {
            await client.query('ROLLBACK');
            ack?.({ ok: false, error: 'participant_not_found' });
            return;
          }
          await client.query('SELECT id FROM community_servers WHERE id=$1 FOR SHARE', [serverId]);
          const memberships = await client.query<{ user_id: string; role: string }>(
            `SELECT user_id,role FROM community_members
             WHERE server_id=$1 AND user_id=ANY($2::uuid[])
             ORDER BY user_id FOR UPDATE`,
            [serverId, [actorPeer.userId, targetPeer.userId]]
          );
          const actorMembership = memberships.rows.find((row) => row.user_id === actorPeer.userId);
          const targetMembership = memberships.rows.find((row) => row.user_id === targetPeer.userId);
          if (!actorMembership || !targetMembership) {
            await client.query('ROLLBACK');
            ack?.({ ok: false, error: 'moderation_permission_required' });
            return;
          }
          const permission = parsed.data.action === 'kick' ? 'kick_members' : 'moderate_voice';
          const policy = await client.query<{ permissions: Record<string, boolean> | null }>(
            'SELECT permissions FROM community_role_permissions WHERE server_id=$1 AND role=$2',
            [serverId, actorMembership.role]
          );
          const defaults: Record<string, Record<string, boolean>> = {
            owner: { kick_members: true, moderate_voice: true },
            admin: { kick_members: true, moderate_voice: true },
            moderator: { kick_members: true, moderate_voice: true },
            member: { kick_members: false, moderate_voice: false }
          };
          const allowed = policy.rows[0]?.permissions?.[permission] ?? defaults[actorMembership.role]?.[permission] ?? false;
          if (!allowed) {
            await client.query('ROLLBACK');
            ack?.({ ok: false, error: 'moderation_permission_required' });
            return;
          }
          const roleRank: Record<string, number> = { owner: 4, admin: 3, moderator: 2, member: 1 };
          if (targetMembership.role === 'owner' || (actorMembership.role !== 'owner' &&
            (roleRank[targetMembership.role] ?? 99) >= (roleRank[actorMembership.role] ?? 0))) {
            await client.query('ROLLBACK');
            ack?.({ ok: false, error: 'insufficient_role' });
            return;
          }
          authorized = true;
          if (parsed.data.action === 'kick') {
            targetPeer.socket.emit('averon:voice:kicked', { channelId: parsed.data.channelId, reason: 'moderator_action' });
            await leaveVoice(io, targetPeer.socket, targetPeer.userId, parsed.data.channelId);
          } else {
            targetPeer.moderatedMuted = parsed.data.action === 'mute';
            for (const producer of targetPeer.producers.values()) {
              if (producer.kind !== 'audio') continue;
              if (targetPeer.moderatedMuted) await producer.pause();
              else await producer.resume();
            }
            targetPeer.socket.emit('averon:voice:moderated-mute', { muted: targetPeer.moderatedMuted });
            socket.to(`voice:${parsed.data.channelId}`).emit('averon:voice:participant-muted', {
              userId: targetPeer.userId, muted: targetPeer.moderatedMuted
            });
          }
          await client.query('COMMIT');
        } catch (error) {
          await client.query('ROLLBACK');
          throw error;
        } finally {
          client.release();
        }
        if (!authorized) {
          ack?.({ ok: false, error: 'moderation_permission_required' });
          return;
        }
        ack?.({ ok: true });
      } catch {
        ack?.({ ok: false, error: 'voice_moderation_failed' });
      }
    });

    socket.on('averon:voice:consume', async (payload: unknown, ack?: Ack) => {
      const parsed = z.object({
        channelId: z.string().uuid(), transportId: z.string().min(1),
        producerId: z.string().min(1), rtpCapabilities: z.unknown()
      }).safeParse(payload);
      if (!parsed.success) { ack?.({ ok: false, error: 'invalid_payload' }); return; }
      const room = rooms.get(parsed.data.channelId);
      const peer = room && findPeer(room, socket);
      const transport = peer?.transports.get(parsed.data.transportId);
      const producerPeer = room && [...room.peers.values()].find((item) => item.producers.has(parsed.data.producerId));
      const producer = producerPeer?.producers.get(parsed.data.producerId);
      if (!room || !peer || peer.channelId !== parsed.data.channelId || !transport || transport.appData.direction !== 'recv' || !producer || !producerPeer) { ack?.({ ok: false, error: 'producer_or_transport_not_found' }); return; }
      if (!await canJoinVoice(peer.serverId, peer.channelId, userId)) { await leaveVoice(io, socket, userId, peer.channelId); ack?.({ ok: false, error: 'voice_channel_access_denied' }); return; }
      // A room participant may have been banned after publishing. Do not allow
      // new consumers to subscribe to media from a participant without access.
      if (!await canJoinVoice(producerPeer.serverId, producerPeer.channelId, producerPeer.userId)) {
        await leaveVoice(io, producerPeer.socket, producerPeer.userId, producerPeer.channelId);
        ack?.({ ok: false, error: 'producer_or_transport_not_found' });
        return;
      }
      if (peer.consumers.size >= 32) { ack?.({ ok: false, error: 'consumer_limit_reached' }); return; }
      try {
        const rtpCapabilities = parsed.data.rtpCapabilities as RtpCapabilities;
        if (!room.router.canConsume({ producerId: producer.id, rtpCapabilities })) {
          ack?.({ ok: false, error: 'cannot_consume' }); return;
        }
        const consumer = await transport.consume({ producerId: producer.id, rtpCapabilities, paused: true });
        peer.consumers.set(consumer.id, consumer);
        consumer.on('transportclose', () => peer.consumers.delete(consumer.id));
        consumer.on('producerclose', () => {
          peer.consumers.delete(consumer.id);
          socket.emit('averon:voice:producer-closed', { consumerId: consumer.id, producerId: producer.id });
        });
        ack?.({
          ok: true,
          consumer: {
            id: consumer.id, producerId: producer.id, kind: consumer.kind,
            rtpParameters: consumer.rtpParameters, type: consumer.type,
            producerPaused: consumer.producerPaused
          }
        });
      } catch { ack?.({ ok: false, error: 'consume_failed' }); }
    });

    socket.on('averon:voice:consumer:resume', async (payload: unknown, ack?: Ack) => {
      const parsed = z.object({ channelId: z.string().uuid(), consumerId: z.string().min(1) }).safeParse(payload);
      if (!parsed.success) { ack?.({ ok: false, error: 'invalid_payload' }); return; }
      const peer = rooms.get(parsed.data.channelId) && findPeer(rooms.get(parsed.data.channelId)!, socket);
      const consumer = peer?.consumers.get(parsed.data.consumerId);
      if (!peer || peer.channelId !== parsed.data.channelId || !consumer) { ack?.({ ok: false, error: 'consumer_not_found' }); return; }
      if (!await canJoinVoice(peer.serverId, peer.channelId, userId)) { await leaveVoice(io, socket, userId, peer.channelId); ack?.({ ok: false, error: 'voice_channel_access_denied' }); return; }
      try { await consumer.resume(); ack?.({ ok: true }); }
      catch { ack?.({ ok: false, error: 'consumer_resume_failed' }); }
    });

    socket.on('averon:voice:speaking', (payload: unknown) => {
      const parsed = z.object({ channelId: z.string().uuid(), speaking: z.boolean() }).safeParse(payload);
      if (!parsed.success) return;
      const room = rooms.get(parsed.data.channelId);
      const peer = room && findPeer(room, socket);
      if (!peer || peer.channelId !== parsed.data.channelId) return;
      socket.to(`voice:${parsed.data.channelId}`).emit('averon:voice:speaking', {
        userId, speaking: parsed.data.speaking
      });
    });

    socket.on('averon:voice:leave', async (payload: unknown, ack?: Ack) => {
      const parsed = z.object({ channelId: z.string().uuid() }).safeParse(payload);
      if (!parsed.success) { ack?.({ ok: false, error: 'invalid_payload' }); return; }
      await leaveVoice(io, socket, userId, parsed.data.channelId);
      ack?.({ ok: true });
    });

    socket.on('disconnect', () => { void leaveVoice(io, socket, userId); });
  });
}

export async function closeVoiceWorker() {
  if (accessCheckTimer) clearInterval(accessCheckTimer);
  accessCheckTimer = null;
  for (const room of rooms.values()) room.router.close();
  rooms.clear();
  worker?.close();
  worker = null;
}
