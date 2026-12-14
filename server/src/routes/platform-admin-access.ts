import type { FastifyInstance, FastifyRequest } from 'fastify';
import { createHmac, timingSafeEqual } from 'node:crypto';
import argon2 from 'argon2';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';
import { decryptSecret } from '../secret-crypto.js';
import { withPlatformAdminTransaction } from '../platform-admin-transaction.js';

type AuthUser = { id: string; email: string };
declare module 'fastify' { interface FastifyRequest { authUser?: AuthUser } }

async function requireAuth(request: FastifyRequest, reply: any) {
  const header = request.headers.authorization;
  const token = header?.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return reply.code(401).send({ error: 'unauthorized' });
  try {
    const { payload } = await jwtVerify(token, config.jwtSecret, { algorithms: ['HS256'] });
    if (typeof payload.sub !== 'string' || typeof payload.email !== 'string' || typeof payload.sid !== 'string') {
      return reply.code(401).send({ error: 'unauthorized' });
    }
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

function verifyTotp(secret: string, code: string): boolean {
  if (!/^\d{6}$/.test(code)) return false;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0;
  const bytes: number[] = [];
  for (const char of secret.replace(/=+$/g, '').toUpperCase()) {
    const n = alphabet.indexOf(char);
    if (n < 0) return false;
    value = (value << 5) | n;
    bits += 5;
    if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  const key = Buffer.from(bytes);
  for (const drift of [-1, 0, 1]) {
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + drift));
    const digest = createHmac('sha1', key).update(counter).digest();
    const offset = digest[digest.length - 1]! & 15;
    const binary = ((digest[offset]! & 127) << 24) | ((digest[offset + 1]! & 255) << 16)
      | ((digest[offset + 2]! & 255) << 8) | (digest[offset + 3]! & 255);
    const expected = Buffer.from(String(binary % 1_000_000).padStart(6, '0'));
    const supplied = Buffer.from(code);
    if (expected.length === supplied.length && timingSafeEqual(expected, supplied)) return true;
  }
  return false;
}

async function verifyAdminStepUp(
  user: { password_hash: string; two_factor_enabled: boolean; two_factor_secret: string | null },
  password: string,
  code?: string
): Promise<boolean> {
  if (!(await argon2.verify(user.password_hash, password))) return false;
  if (!user.two_factor_enabled) return !code;
  if (!code || !user.two_factor_secret) return false;
  try { return verifyTotp(decryptSecret(user.two_factor_secret), code); }
  catch { return false; }
}

const targetParams = z.object({ userId: z.string().uuid() });
const stepUpBody = z.object({
  password: z.string().min(1).max(128),
  code: z.string().length(6).regex(/^\d{6}$/).optional(),
  reason: z.string().trim().min(10).max(500)
}).strict();

export async function registerPlatformAdminAccessRoutes(app: FastifyInstance) {
  app.get('/admin/access', { preHandler: requireAuth }, async (request, reply) => {
    const outcome = await withPlatformAdminTransaction(request.authUser!.id, async client => {
      const [admins, audit] = await Promise.all([
        client.query(
          `SELECT id,username,email,created_at AS "createdAt"
           FROM users WHERE is_platform_admin=true ORDER BY username_normalized`
        ),
        client.query(
          `SELECT a.id,a.actor_id AS "actorId",actor.username AS "actorUsername",
                  a.target_user_id AS "targetUserId",target.username AS "targetUsername",
                  a.action,a.reason,a.created_at AS "createdAt"
           FROM platform_admin_audit_log a
           LEFT JOIN users actor ON actor.id=a.actor_id
           LEFT JOIN users target ON target.id=a.target_user_id
           ORDER BY a.created_at DESC LIMIT 100`
        )
      ]);
      return { administrators: admins.rows, audit: audit.rows };
    });
    if (!outcome.authorized) return reply.code(403).send({ error: 'platform_admin_required' });
    return outcome.value;
  });

  app.post('/admin/access/:userId/grant', { preHandler: requireAuth, config: { rateLimit: { max: 5, timeWindow: '1 hour' } } }, async (request, reply) => {
    const p = targetParams.safeParse(request.params);
    const b = stepUpBody.safeParse(request.body);
    if (!p.success || !b.success) return reply.code(400).send({ error: 'invalid_admin_grant' });
    const actorId = request.authUser!.id;
    if (p.data.userId === actorId) return reply.code(409).send({ error: 'self_promotion_forbidden' });
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(74192031)');
      const actor = await client.query<{
        is_platform_admin: boolean; password_hash: string;
        two_factor_enabled: boolean; two_factor_secret: string | null;
      }>(
        'SELECT is_platform_admin,password_hash,two_factor_enabled,two_factor_secret FROM users WHERE id=$1 FOR UPDATE',
        [actorId]
      );
      if (!actor.rows[0]?.is_platform_admin) {
        await client.query('ROLLBACK');
        return reply.code(403).send({ error: 'platform_admin_required' });
      }
      if (!await verifyAdminStepUp(actor.rows[0], b.data.password, b.data.code)) {
        await client.query('ROLLBACK');
        return reply.code(401).send({ error: 'step_up_authentication_failed' });
      }
      const target = await client.query('SELECT id,is_platform_admin FROM users WHERE id=$1 FOR UPDATE', [p.data.userId]);
      if (!target.rowCount) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'user_not_found' });
      }
      if (target.rows[0].is_platform_admin) {
        await client.query('ROLLBACK');
        return reply.code(409).send({ error: 'already_platform_admin' });
      }
      await client.query('UPDATE users SET is_platform_admin=true,updated_at=now() WHERE id=$1', [p.data.userId]);
      await client.query(
        "INSERT INTO platform_admin_audit_log(actor_id,target_user_id,action,reason) VALUES($1,$2,'granted',$3)",
        [actorId, p.data.userId, b.data.reason]
      );
      await client.query('COMMIT');
      return reply.code(201).send({ granted: true, userId: p.data.userId });
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  });

  app.delete('/admin/access/:userId', { preHandler: requireAuth, config: { rateLimit: { max: 5, timeWindow: '1 hour' } } }, async (request, reply) => {
    const p = targetParams.safeParse(request.params);
    const b = stepUpBody.safeParse(request.body);
    if (!p.success || !b.success) return reply.code(400).send({ error: 'invalid_admin_revocation' });
    const actorId = request.authUser!.id;
    if (p.data.userId === actorId) return reply.code(409).send({ error: 'self_revocation_forbidden' });
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(74192031)');
      const actor = await client.query<{
        is_platform_admin: boolean; password_hash: string;
        two_factor_enabled: boolean; two_factor_secret: string | null;
      }>(
        'SELECT is_platform_admin,password_hash,two_factor_enabled,two_factor_secret FROM users WHERE id=$1 FOR UPDATE',
        [actorId]
      );
      if (!actor.rows[0]?.is_platform_admin) {
        await client.query('ROLLBACK');
        return reply.code(403).send({ error: 'platform_admin_required' });
      }
      if (!await verifyAdminStepUp(actor.rows[0], b.data.password, b.data.code)) {
        await client.query('ROLLBACK');
        return reply.code(401).send({ error: 'step_up_authentication_failed' });
      }
      const target = await client.query('SELECT id,is_platform_admin FROM users WHERE id=$1 FOR UPDATE', [p.data.userId]);
      if (!target.rows[0]?.is_platform_admin) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'platform_admin_not_found' });
      }
      const count = await client.query('SELECT count(*)::int AS total FROM users WHERE is_platform_admin=true');
      if (count.rows[0].total <= 1) {
        await client.query('ROLLBACK');
        return reply.code(409).send({ error: 'cannot_revoke_last_platform_admin' });
      }
      await client.query('UPDATE users SET is_platform_admin=false,updated_at=now() WHERE id=$1', [p.data.userId]);
      await client.query(
        "INSERT INTO platform_admin_audit_log(actor_id,target_user_id,action,reason) VALUES($1,$2,'revoked',$3)",
        [actorId, p.data.userId, b.data.reason]
      );
      await client.query('COMMIT');
      return { revoked: true, userId: p.data.userId };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  });
}
