import type { FastifyInstance, FastifyRequest } from 'fastify';
import { createHash, randomBytes } from 'node:crypto';
import argon2 from 'argon2';
import { SignJWT, jwtVerify } from 'jose';
import { z } from 'zod';
import { db } from '../db.js';
import { config } from '../config.js';

type AuthUser = { id: string; email: string };
declare module 'fastify' {
  interface FastifyRequest { authUser?: AuthUser }
}

const registerSchema = z.object({
  username: z.string().trim().min(3).max(32).regex(/^[\\p{L}\\p{N}_-]+$/u),
  email: z.string().trim().email().max(254),
  password: z.string().min(12).max(128)
});
const loginSchema = z.object({ email: z.string().trim().email().max(254), password: z.string().min(1).max(128) });
const refreshSchema = z.object({ refreshToken: z.string().min(32).max(256) });
const sessionParams = z.object({ sessionId: z.string().uuid() });
const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');

async function issueAccessToken(user: { id: string; email: string }, sessionId: string) {
  return await new SignJWT({ email: user.email, sid: sessionId })
    .setProtectedHeader({ alg: 'HS256' }).setSubject(user.id).setIssuedAt()
    .setExpirationTime(`${config.ACCESS_TOKEN_TTL_SECONDS}s`).sign(config.jwtSecret);
}

async function createRefreshSession(userId: string, request: FastifyRequest) {
  const refreshToken = randomBytes(48).toString('base64url');
  const expiresAt = new Date(Date.now() + config.REFRESH_TOKEN_TTL_DAYS * 86_400_000);
  const userAgent = (request.headers['user-agent'] || '').slice(0, 500);
  const ipAddress = request.ip;
  const result = await db.query<{ id: string }>(
    `INSERT INTO refresh_sessions (user_id, token_hash, expires_at, user_agent, ip_address, last_used_at)
     VALUES ($1, $2, $3, $4, $5, now()) RETURNING id`,
    [userId, sha256(refreshToken), expiresAt, userAgent, ipAddress]
  );
  return { refreshToken, sessionId: result.rows[0]!.id };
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
      'SELECT 1 FROM refresh_sessions WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now()',
      [payload.sid, payload.sub]
    );
    if (!active.rowCount) return reply.code(401).send({ error: 'session_revoked' });
    request.authUser = { id: payload.sub, email: payload.email, sessionId: payload.sid } as AuthUser;
  } catch {
    return reply.code(401).send({ error: 'unauthorized' });
  }
}

export async function registerAuthRoutes(app: FastifyInstance) {
  app.post('/register', { config: { rateLimit: { max: 5, timeWindow: '1 hour' } } }, async (request, reply) => {
    const parsed = registerSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'invalid_input', details: parsed.error.flatten() });
    const username = parsed.data.username;
    const email = parsed.data.email.toLowerCase();
    const passwordHash = await argon2.hash(parsed.data.password, { type: argon2.argon2id });
    try {
      const result = await db.query<{ id: string; email: string }>(
        `INSERT INTO users (username, username_normalized, email, email_normalized, password_hash)
         VALUES ($1, $2, $3, $4, $5) RETURNING id, email`,
        [username, username.toLowerCase(), email, email, passwordHash]
      );
      const user = result.rows[0]!;
      const session = await createRefreshSession(user.id, request);
      const accessToken = await issueAccessToken(user, session.sessionId);
      return reply.code(201).send({ user: { id: user.id, username }, accessToken, refreshToken: session.refreshToken, tokenType: 'Bearer' });
    } catch (error) {
      if (typeof error === 'object' && error !== null && 'code' in error && error.code === '23505') return reply.code(409).send({ error: 'account_already_exists' });
      throw error;
    }
  });

  app.post('/login', { config: { rateLimit: { max: 10, timeWindow: '15 minutes' } } }, async (request, reply) => {
    const parsed = loginSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'invalid_input', details: parsed.error.flatten() });
    const email = parsed.data.email.toLowerCase();
    const result = await db.query<{ id: string; username: string; email: string; password_hash: string }>(
      'SELECT id, username, email, password_hash FROM users WHERE email_normalized = $1 LIMIT 1', [email]
    );
    const user = result.rows[0];
    if (!user || !(await argon2.verify(user.password_hash, parsed.data.password))) return reply.code(401).send({ error: 'invalid_credentials' });
    await db.query('UPDATE users SET last_seen_at = now() WHERE id = $1', [user.id]);
    const session = await createRefreshSession(user.id, request);
    const accessToken = await issueAccessToken(user, session.sessionId);
    return { user: { id: user.id, username: user.username, email: user.email }, accessToken, refreshToken: session.refreshToken, tokenType: 'Bearer' };
  });

  app.post('/refresh', async (request, reply) => {
    const parsed = refreshSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'invalid_input' });
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const current = await client.query<{ id: string; user_id: string; expires_at: Date; revoked_at: Date | null }>(
        'SELECT id, user_id, expires_at, revoked_at FROM refresh_sessions WHERE token_hash = $1 FOR UPDATE', [sha256(parsed.data.refreshToken)]
      );
      const session = current.rows[0];
      if (!session || session.revoked_at || new Date(session.expires_at).getTime() <= Date.now()) {
        await client.query('ROLLBACK');
        return reply.code(401).send({ error: 'invalid_refresh_token' });
      }
      const userResult = await client.query<{ id: string; email: string; username: string }>(
        'SELECT id, email, username FROM users WHERE id = $1', [session.user_id]
      );
      const user = userResult.rows[0];
      if (!user) {
        await client.query('ROLLBACK');
        return reply.code(401).send({ error: 'invalid_refresh_token' });
      }
      const newRefreshToken = randomBytes(48).toString('base64url');
      const expiresAt = new Date(Date.now() + config.REFRESH_TOKEN_TTL_DAYS * 86_400_000);
      await client.query(
        'UPDATE refresh_sessions SET token_hash = $2, expires_at = $3, last_used_at = now() WHERE id = $1',
        [session.id, sha256(newRefreshToken), expiresAt]
      );
      await client.query('COMMIT');
      const accessToken = await issueAccessToken(user, session.id);
      return { user: { id: user.id, username: user.username, email: user.email }, accessToken, refreshToken: newRefreshToken, tokenType: 'Bearer' };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  });

  app.post('/logout', async (request, reply) => {
    const parsed = refreshSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'invalid_input' });
    await db.query('UPDATE refresh_sessions SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL', [sha256(parsed.data.refreshToken)]);
    return reply.code(204).send();
  });

  app.get('/sessions', { preHandler: requireAuth }, async (request) => {
    const result = await db.query(
      `SELECT id, user_agent AS "userAgent", ip_address AS "ipAddress",
              created_at AS "createdAt", last_used_at AS "lastUsedAt", expires_at AS "expiresAt"
       FROM refresh_sessions WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
       ORDER BY last_used_at DESC NULLS LAST, created_at DESC`,
      [request.authUser!.id]
    );
    return { sessions: result.rows.map((row: any) => ({ ...row, current: row.id === (request.authUser as (AuthUser & { sessionId: string }))!.sessionId })) };
  });

  app.delete('/sessions/others', { preHandler: requireAuth }, async (request) => {
    const result = await db.query(
      'UPDATE refresh_sessions SET revoked_at = now() WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL',
      [request.authUser!.id, request.authUser!.sessionId]
    );
    return { revoked: result.rowCount ?? 0 };
  });

  app.delete('/sessions/:sessionId', { preHandler: requireAuth }, async (request, reply) => {
    const params = sessionParams.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_session_id' });
    const result = await db.query(
      'UPDATE refresh_sessions SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL',
      [params.data.sessionId, request.authUser!.id]
    );
    if (!result.rowCount) return reply.code(404).send({ error: 'session_not_found' });
    return { revoked: true, current: params.data.sessionId === request.authUser!.sessionId };
  });
}
