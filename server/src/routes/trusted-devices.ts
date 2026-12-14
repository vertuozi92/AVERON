import type { FastifyInstance, FastifyRequest } from 'fastify';
import { createHash, createDecipheriv, createHmac, timingSafeEqual } from 'node:crypto';
import argon2 from 'argon2';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';
type AuthUser = { id: string; email: string; sessionId: string };
declare module 'fastify' { interface FastifyRequest { trustedDeviceUser?: AuthUser } }
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function decryptSecret(value: string) {
  const [iv, tag, data] = value.split('.');
  if (!iv || !tag || !data) throw new Error('Invalid encrypted secret');
  const key = createHash('sha256').update(config.jwtSecret).digest();
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'));
  decipher.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(data, 'base64url')), decipher.final()]).toString('utf8');
}
function verifyTotp(secret: string, code: string) {
  if (!/^\d{6}$/.test(code)) return false;
  let bits = 0, value = 0; const bytes: number[] = [];
  for (const char of secret.replace(/=+$/g, '').toUpperCase()) {
    const n = alphabet.indexOf(char); if (n < 0) return false;
    value = (value << 5) | n; bits += 5;
    if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  const key = Buffer.from(bytes);
  for (const drift of [-1, 0, 1]) {
    const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + drift));
    const digest = createHmac('sha1', key).update(msg).digest(), offset = digest[digest.length - 1]! & 15;
    const binary = ((digest[offset]! & 127) << 24) | ((digest[offset + 1]! & 255) << 16) | ((digest[offset + 2]! & 255) << 8) | (digest[offset + 3]! & 255);
    const expected = Buffer.from(String(binary % 1000000).padStart(6, '0')), supplied = Buffer.from(code);
    if (expected.length === supplied.length && timingSafeEqual(expected, supplied)) return true;
  }
  return false;
}
async function requireTrustedDeviceAuth(request: FastifyRequest, reply: any) {
  const header = request.headers.authorization, token = header?.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return reply.code(401).send({ error: 'unauthorized' });
  try {
    const { payload } = await jwtVerify(token, config.jwtSecret, { algorithms: ['HS256'] });
    if (typeof payload.sub !== 'string' || typeof payload.email !== 'string' || typeof payload.sid !== 'string') return reply.code(401).send({ error: 'unauthorized' });
    const active = await db.query('SELECT 1 FROM refresh_sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.security_hold_at IS NULL', [payload.sid, payload.sub]);
    if (!active.rowCount) return reply.code(401).send({ error: 'session_revoked' });
    request.trustedDeviceUser = { id: payload.sub, email: payload.email, sessionId: payload.sid };
  } catch { return reply.code(401).send({ error: 'unauthorized' }); }
}
async function verifyOwner(userId: string, password: string, code?: string) {
  const result = await db.query<{ password_hash: string; two_factor_enabled: boolean; two_factor_secret: string | null }>('SELECT password_hash,two_factor_enabled,two_factor_secret FROM users WHERE id=$1', [userId]);
  const user = result.rows[0];
  if (!user || !(await argon2.verify(user.password_hash, password))) return 'invalid_credentials';
  if (user.two_factor_enabled) {
    let valid = false;
    try { valid = !!code && !!user.two_factor_secret && verifyTotp(decryptSecret(user.two_factor_secret), code); } catch { valid = false; }
    if (!valid) return 'invalid_two_factor_code';
  }
  return null;
}
export async function registerTrustedDeviceRoutes(app: FastifyInstance) {
  app.get('/trusted-devices', { preHandler: requireTrustedDeviceAuth }, async (request) => {
    const result = await db.query(
      `SELECT d.id, d.label AS "label", d.created_at AS "trustedAt", d.last_seen_at AS "lastSeenAt",
              s.id AS "sessionId", s.user_agent AS "userAgent", s.ip_address AS "ipAddress",
              s.created_at AS "sessionCreatedAt", s.last_used_at AS "sessionLastUsedAt",
              (s.id = $2) AS "current"
       FROM trusted_devices d JOIN refresh_sessions s ON s.id=d.session_id
       WHERE d.user_id=$1 AND s.revoked_at IS NULL AND s.expires_at>now()
       ORDER BY d.last_seen_at DESC NULLS LAST, d.created_at DESC`,
      [request.trustedDeviceUser!.id, request.trustedDeviceUser!.sessionId]
    );
    return { devices: result.rows };
  });
  app.post('/trusted-devices/current', { preHandler: requireTrustedDeviceAuth, config: { rateLimit: { max: 5, timeWindow: '15 minutes' } } }, async (request, reply) => {
    const parsed = z.object({ label: z.string().trim().min(1).max(80), password: z.string().min(1).max(128), code: z.string().max(32).optional() }).safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'invalid_input' });
    const invalid = await verifyOwner(request.trustedDeviceUser!.id, parsed.data.password, parsed.data.code);
    if (invalid) return reply.code(401).send({ error: invalid });
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const session = await client.query(
        'SELECT s.id FROM refresh_sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.security_hold_at IS NULL FOR UPDATE OF s',
        [request.trustedDeviceUser!.sessionId, request.trustedDeviceUser!.id]
      );
      if (!session.rowCount) {
        await client.query('ROLLBACK');
        return reply.code(401).send({ error: 'session_revoked' });
      }
      const result = await client.query(
        `INSERT INTO trusted_devices(user_id, session_id, label, last_seen_at)
         VALUES($1,$2,$3,now())
         ON CONFLICT (session_id) DO UPDATE SET label=EXCLUDED.label, last_seen_at=now()
         RETURNING id, label AS "label", created_at AS "trustedAt", last_seen_at AS "lastSeenAt"`,
        [request.trustedDeviceUser!.id, request.trustedDeviceUser!.sessionId, parsed.data.label]
      );
      await client.query(
        "INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'device_trusted',$2,$3,$4::jsonb)",
        [request.trustedDeviceUser!.id, request.ip, (request.headers['user-agent'] || '').slice(0, 500), JSON.stringify({ label: parsed.data.label })]
      );
      await client.query('COMMIT');
      return { device: result.rows[0] };
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  });
  app.delete('/trusted-devices/:deviceId', { preHandler: requireTrustedDeviceAuth }, async (request, reply) => {
    const params = z.object({ deviceId: z.string().uuid() }).safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_device_id' });
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const result = await client.query<{ label: string }>(
        'DELETE FROM trusted_devices WHERE id=$1 AND user_id=$2 RETURNING label',
        [params.data.deviceId, request.trustedDeviceUser!.id]
      );
      if (!result.rowCount) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'trusted_device_not_found' });
      }
      await client.query(
        "INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'device_trust_revoked',$2,$3,$4::jsonb)",
        [request.trustedDeviceUser!.id, request.ip, (request.headers['user-agent'] || '').slice(0, 500), JSON.stringify({ label: result.rows[0]?.label ?? null })]
      );
      await client.query('COMMIT');
      return { revoked: true };
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  });
}