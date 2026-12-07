import type { Server as HttpServer } from 'node:http';
import { Server } from 'socket.io';
import { jwtVerify } from 'jose';
import { config } from './config.js';
import { db } from './db.js';

type AuthenticatedUser = { id: string; email: string };
type SocketData = { user: AuthenticatedUser };

export function attachRealtime(httpServer: HttpServer) {
  const io = new Server(httpServer, {
    cors: { origin: config.corsOrigins, credentials: false },
    transports: ['websocket'],
    pingInterval: 25_000,
    pingTimeout: 20_000,
    maxHttpBufferSize: 1_000_000
  });

  const onlineCounts = new Map<string, number>();
  const broadcastPresence = (userId: string, online: boolean) => {
    io.emit('averon:presence', { userId, status: online ? 'online' : 'offline', timestamp: new Date().toISOString() });
  };

  io.use(async (socket, next) => {
    try {
      const token = typeof socket.handshake.auth?.token === 'string'
        ? socket.handshake.auth.token
        : typeof socket.handshake.query.token === 'string'
          ? socket.handshake.query.token
          : '';
      if (!token) return next(new Error('unauthorized'));

      const { payload } = await jwtVerify(token, config.jwtSecret, { algorithms: ['HS256'] });
      if (typeof payload.sub !== 'string' || typeof payload.email !== 'string') return next(new Error('unauthorized'));

      const user = await db.query<{ id: string; email: string }>(
        'SELECT id, email FROM users WHERE id = $1 LIMIT 1', [payload.sub]
      );
      if (!user.rows[0]) return next(new Error('unauthorized'));

      (socket.data as SocketData).user = { id: user.rows[0].id, email: user.rows[0].email };
      next();
    } catch {
      next(new Error('unauthorized'));
    }
  });

  io.on('connection', async (socket) => {
    const { user } = socket.data as SocketData;
    const userRoom = `user:${user.id}`;
    const count = onlineCounts.get(user.id) ?? 0;
    onlineCounts.set(user.id, count + 1);
    socket.join(userRoom);

    if (count === 0) {
      await db.query("UPDATE users SET last_seen_at = now() WHERE id = $1", [user.id]);
      broadcastPresence(user.id, true);
    }

    socket.emit('averon:ready', {
      userId: user.id,
      serverTime: new Date().toISOString()
    });

    socket.on('heartbeat', (payload: { seq?: number } | undefined, ack?: (result: { seq: number; t: number }) => void) => {
      if (typeof ack === 'function') ack({
        seq: Number.isInteger(payload?.seq) ? Number(payload?.seq) : 0,
        t: Date.now()
      });
    });

    socket.on('disconnectUser', () => socket.disconnect(true));
    socket.on('averon:ping', (ack?: (result: { ok: true; time: number }) => void) => {
      if (typeof ack === 'function') ack({ ok: true, time: Date.now() });
    });

    socket.on('disconnect', async () => {
      const current = onlineCounts.get(user.id) ?? 1;
      if (current <= 1) {
        onlineCounts.delete(user.id);
        await db.query("UPDATE users SET last_seen_at = now() WHERE id = $1", [user.id]);
        broadcastPresence(user.id, false);
      } else {
        onlineCounts.set(user.id, current - 1);
      }
    });
  });

  return io;
}
