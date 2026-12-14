import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import argon2 from 'argon2';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';
import { decryptSecret } from '../secret-crypto.js';

type AuthUser = { id: string; email: string };
declare module 'fastify' {
  interface FastifyRequest { authUser?: AuthUser }
}

const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');

async function requireAuth(request: FastifyRequest, reply: { code: (status: number) => { send: (body: unknown) => unknown } }) {
  const header = request.headers.authorization;
  const token = header?.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return reply.code(401).send({ error: 'unauthorized' });
  try {
    const { payload } = await jwtVerify(token, config.jwtSecret, { algorithms: ['HS256'] });
    if (typeof payload.sub !== 'string' || typeof payload.sid !== 'string' || typeof payload.email !== 'string') return reply.code(401).send({ error: 'unauthorized' });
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


const base32Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function decryptTotpSecret(value: string) {
  return decryptSecret(value);
}
function decodeBase32(input: string) {
  let bits = 0, value = 0;
  const output: number[] = [];
  for (const char of input.replace(/=+$/g, '').toUpperCase()) {
    const index = base32Alphabet.indexOf(char);
    if (index < 0) throw new Error('Invalid base32 secret');
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) { output.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(output);
}
function verifyTotp(secret: string, code: string) {
  if (!/^\\d{6}$/.test(code)) return false;
  const key = decodeBase32(secret);
  for (const drift of [-1, 0, 1]) {
    const counter = Math.floor(Date.now() / 30000) + drift;
    const message = Buffer.alloc(8);
    message.writeBigUInt64BE(BigInt(counter));
    const digest = createHmac('sha1', key).update(message).digest();
    const offset = digest[digest.length - 1]! & 15;
    const binary = ((digest[offset]! & 127) << 24) | ((digest[offset + 1]! & 255) << 16) | ((digest[offset + 2]! & 255) << 8) | (digest[offset + 3]! & 255);
    const expected = Buffer.from(String(binary % 1_000_000).padStart(6, '0'));
    const supplied = Buffer.from(code);
    if (expected.length === supplied.length && timingSafeEqual(expected, supplied)) return true;
  }
  return false;
}

async function sendEmail(to: string, subject: string, html: string) {
  if (!config.RESEND_API_KEY) throw new Error('Email provider is not configured');
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + config.RESEND_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: config.EMAIL_FROM, to: [to], subject, html })
  });
  if (!response.ok) throw new Error('Email provider returned HTTP ' + response.status);
}

function actionUrl(path: string, token: string) {
  return config.PUBLIC_API_URL.replace(/\/+$/, '') + '/auth' + path + '?token=' + encodeURIComponent(token);
}

async function confirmEmailChange(token: string, request: FastifyRequest, reply: FastifyReply) {
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const pending = await client.query<{ id: string; user_id: string; pending_email: string; pending_email_normalized: string }>(
      `SELECT id,user_id,pending_email,pending_email_normalized FROM email_change_requests
       WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>now()`,
      [sha256(token)]
    );
    const change = pending.rows[0];
    if (!change) {
      await client.query('ROLLBACK');
      return reply.code(400).send({ error: 'invalid_or_expired_email_change_token' });
    }
    const account = await client.query('SELECT id FROM users WHERE id=$1 FOR UPDATE', [change.user_id]);
    if (!account.rowCount) {
      await client.query('ROLLBACK');
      return reply.code(400).send({ error: 'invalid_or_expired_email_change_token' });
    }
    const lockedToken = await client.query(
      `SELECT id FROM email_change_requests
       WHERE id=$1 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE`,
      [change.id]
    );
    if (!lockedToken.rowCount) {
      await client.query('ROLLBACK');
      return reply.code(400).send({ error: 'invalid_or_expired_email_change_token' });
    }
    const updated = await client.query(
      `UPDATE users SET email=$2,email_normalized=$3,email_verified_at=now(),updated_at=now()
       WHERE id=$1 AND NOT EXISTS (SELECT 1 FROM users other WHERE other.email_normalized=$3 AND other.id<>$1)
       RETURNING id`,
      [change.user_id, change.pending_email, change.pending_email_normalized]
    );
    if (!updated.rowCount) {
      await client.query('ROLLBACK');
      return reply.code(409).send({ error: 'email_already_in_use' });
    }
    await client.query('UPDATE email_change_requests SET consumed_at=now() WHERE user_id=$1 AND consumed_at IS NULL', [change.user_id]);
    await client.query('UPDATE refresh_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL', [change.user_id]);
    await client.query(
      'INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,$2,$3,$4,$5::jsonb)',
      [change.user_id, 'email_changed', request.ip, (request.headers['user-agent'] || '').slice(0, 500), JSON.stringify({ newEmail: change.pending_email })]
    );
    await client.query('COMMIT');
    return { changed: true, sessionsRevoked: true, message: 'Адрес электронной почты AVERON изменён. Войдите снова.' };
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    if (typeof error === 'object' && error !== null && 'code' in error && error.code === '23505') {
      return reply.code(409).send({ error: 'email_already_in_use' });
    }
    throw error;
  } finally {
    client.release();
  }
}

export async function registerEmailRoutes(app: FastifyInstance) {
  app.get('/security/events', { preHandler: requireAuth }, async (request) => {
    const query = z.object({ limit: z.coerce.number().int().min(1).max(100).default(30) }).safeParse(request.query);
    const limit = query.success ? query.data.limit : 30;
    const result = await db.query(
      `SELECT id,event_type AS "eventType",ip_address AS "ipAddress",
              user_agent AS "userAgent",details,created_at AS "createdAt"
       FROM account_security_events
       WHERE user_id=$1
       ORDER BY created_at DESC
       LIMIT $2`,
      [request.authUser!.id, limit]
    );
    return { events: result.rows };
  });

  app.get('/email/status', { preHandler: requireAuth }, async (request, reply) => {
    const result = await db.query<{ email: string; email_verified_at: Date | null }>(
      'SELECT email,email_verified_at FROM users WHERE id=$1', [request.authUser!.id]
    );
    const user = result.rows[0];
    if (!user) return reply.code(404).send({ error: 'user_not_found' });
    return { email: user.email, verified: !!user.email_verified_at, verifiedAt: user.email_verified_at };
  });

  app.post('/email/verification/send', {
    preHandler: requireAuth,
    config: { rateLimit: { max: 3, timeWindow: '1 hour' } }
  }, async (request, reply) => {
    const result = await db.query<{ id: string; email: string; email_verified_at: Date | null }>(
      'SELECT id,email,email_verified_at FROM users WHERE id=$1', [request.authUser!.id]
    );
    const user = result.rows[0];
    if (!user) return reply.code(404).send({ error: 'user_not_found' });
    if (user.email_verified_at) return { accepted: true, alreadyVerified: true };
    const token = randomBytes(32).toString('base64url');
    await db.query('DELETE FROM email_verification_tokens WHERE user_id=$1 OR expires_at<now() OR consumed_at IS NOT NULL', [user.id]);
    await db.query(
      'INSERT INTO email_verification_tokens(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval \'30 minutes\')',
      [user.id, sha256(token)]
    );
    try {
      await sendEmail(user.email, 'Подтверждение электронной почты AVERON',
        '<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#20232b"><h2>Подтвердите почту AVERON</h2><p>Чтобы подтвердить адрес электронной почты, перейдите по ссылке. Она действует 30 минут и используется один раз.</p><p><a href="' + actionUrl('/email/verification/confirm', token) + '">Подтвердить адрес</a></p><p>Если вы не запрашивали письмо, проигнорируйте его.</p></div>');
    } catch (error) {
      app.log.error({ err: error }, 'Failed to send email verification');
      return reply.code(503).send({ error: 'email_delivery_unavailable' });
    }
    return { accepted: true };
  });

  app.get('/email/verification/confirm', {
    config: { rateLimit: { max: 10, timeWindow: '15 minutes' } }
  }, async (request, reply) => {
    const query = z.object({ token: z.string().min(32).max(256) }).safeParse(request.query);
    if (!query.success) return reply.code(400).send({ error: 'invalid_input' });
    const result = await db.query(
      `UPDATE email_verification_tokens SET consumed_at=now()
       WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>now() RETURNING user_id`,
      [sha256(query.data.token)]
    );
    const userId = result.rows[0]?.user_id as string | undefined;
    if (!userId) return reply.code(400).send({ error: 'invalid_or_expired_verification_token' });
    await db.query('UPDATE users SET email_verified_at=COALESCE(email_verified_at,now()),updated_at=now() WHERE id=$1', [userId]);
    await db.query('INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent) VALUES($1,$2,$3,$4)', [userId, 'email_verified', request.ip, (request.headers['user-agent'] || '').slice(0, 500)]);
    return { verified: true, message: 'Электронная почта AVERON подтверждена.' };
  });

  app.post('/email/verification/confirm', {
    config: { rateLimit: { max: 10, timeWindow: '15 minutes' } }
  }, async (request, reply) => {
    const body = z.object({ token: z.string().min(32).max(256) }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_input' });
    const result = await db.query(
      `UPDATE email_verification_tokens
       SET consumed_at=now()
       WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>now()
       RETURNING user_id`,
      [sha256(body.data.token)]
    );
    const userId = result.rows[0]?.user_id as string | undefined;
    if (!userId) return reply.code(400).send({ error: 'invalid_or_expired_verification_token' });
    await db.query('UPDATE users SET email_verified_at=COALESCE(email_verified_at,now()),updated_at=now() WHERE id=$1', [userId]);
    return { verified: true };
  });

  app.post('/email/change/request', {
    preHandler: requireAuth,
    config: { rateLimit: { max: 3, timeWindow: '1 hour' } }
  }, async (request, reply) => {
    const body = z.object({
      newEmail: z.string().trim().email().max(254),
      password: z.string().min(1).max(128),
      code: z.string().max(32).optional()
    }).strict().safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_input', details: body.error.flatten() });
    const newEmail = body.data.newEmail.toLowerCase();
    const token = randomBytes(32).toString('base64url');
    const client = await db.connect();
    let account: { id: string; email: string };
    try {
      await client.query('BEGIN');
      const accountResult = await client.query<{
        id: string; email: string; password_hash: string; two_factor_enabled: boolean;
        two_factor_secret: string | null;
      }>('SELECT id,email,password_hash,two_factor_enabled,two_factor_secret FROM users WHERE id=$1 FOR UPDATE', [request.authUser!.id]);
      const lockedAccount = accountResult.rows[0];
      if (!lockedAccount) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'user_not_found' });
      }
      if (!(await argon2.verify(lockedAccount.password_hash, body.data.password))) {
        await client.query('ROLLBACK');
        return reply.code(401).send({ error: 'invalid_credentials' });
      }
      if (newEmail === lockedAccount.email.toLowerCase()) {
        await client.query('ROLLBACK');
        return reply.code(400).send({ error: 'email_unchanged' });
      }
      if (lockedAccount.two_factor_enabled) {
        let valid = false;
        try {
          if (body.data.code && lockedAccount.two_factor_secret) {
            valid = verifyTotp(decryptTotpSecret(lockedAccount.two_factor_secret), body.data.code);
          }
        } catch { valid = false; }
        if (!valid) {
          await client.query('ROLLBACK');
          return reply.code(401).send({ error: 'invalid_two_factor_code' });
        }
      }
      const exists = await client.query('SELECT 1 FROM users WHERE email_normalized=$1 AND id<>$2 LIMIT 1', [newEmail, lockedAccount.id]);
      if (exists.rowCount) {
        await client.query('ROLLBACK');
        return reply.code(409).send({ error: 'email_already_in_use' });
      }
      await client.query('DELETE FROM email_change_requests WHERE user_id=$1 OR expires_at<now() OR consumed_at IS NOT NULL', [lockedAccount.id]);
      await client.query(
        `INSERT INTO email_change_requests(user_id,pending_email,pending_email_normalized,token_hash,expires_at)
         VALUES($1,$2,$2,$3,now()+interval '30 minutes')`,
        [lockedAccount.id, newEmail, sha256(token)]
      );
      await client.query('COMMIT');
      account = { id: lockedAccount.id, email: lockedAccount.email };
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      if (typeof error === 'object' && error !== null && 'code' in error && error.code === '23505') {
        return reply.code(409).send({ error: 'email_already_in_use' });
      }
      throw error;
    } finally {
      client.release();
    }
    try {
      await sendEmail(newEmail, 'Подтверждение нового адреса AVERON',
        '<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#20232b"><h2>Изменение почты AVERON</h2><p>Подтвердите новый адрес, чтобы завершить его привязку к аккаунту. Ссылка действует 30 минут и используется один раз.</p><p><a href="' + actionUrl('/email/change/confirm', token) + '">Подтвердить новый адрес</a></p><p>Если вы не запрашивали изменение, проигнорируйте письмо.</p></div>');
    } catch (error) {
      app.log.error({ err: error }, 'Failed to send email change confirmation');
      return reply.code(503).send({ error: 'email_delivery_unavailable' });
    }
    const emailPreference = await db.query<{ enabled: boolean }>(
      `SELECT COALESCE(p.email_enabled,true) AND COALESCE(p.email_changes,true) AS enabled
       FROM users u LEFT JOIN security_notification_preferences p ON p.user_id=u.id WHERE u.id=$1`,
      [request.authUser!.id]
    );
    if (emailPreference.rows[0]?.enabled !== false) {
      try {
        await sendEmail(account.email, 'Запрошено изменение почты AVERON',
          '<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#20232b"><h2>Изменение адреса электронной почты</h2><p>Для аккаунта AVERON запрошена смена адреса на ' + newEmail.replace(/[&<>"']/g, '') + '.</p><p>Адрес не изменится, пока новый ящик не будет подтверждён. Если это были не вы, смените пароль и завершите остальные сеансы.</p></div>');
      } catch (error) {
        app.log.warn({ err: error }, 'Could not send old-address email change notification');
      }
    }
    return { accepted: true };
  });

  app.get('/email/change/confirm', {
    config: { rateLimit: { max: 10, timeWindow: '15 minutes' } }
  }, async (request, reply) => {
    const query = z.object({ token: z.string().min(32).max(256) }).safeParse(request.query);
    if (!query.success) return reply.code(400).send({ error: 'invalid_input' });
    return confirmEmailChange(query.data.token, request, reply);
  });

  app.post('/email/change/confirm', {
    config: { rateLimit: { max: 10, timeWindow: '15 minutes' } }
  }, async (request, reply) => {
    const body = z.object({ token: z.string().min(32).max(256) }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_input' });
    return confirmEmailChange(body.data.token, request, reply);
  });
}
