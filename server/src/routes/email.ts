import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import argon2 from 'argon2';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';
import { checkApiActionLimit } from '../api-abuse-guard.js';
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
      'SELECT 1 FROM refresh_sessions WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>now()',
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
function matchingTotpStep(secret: string, code: string, timestamp = Date.now()) {
  if (!/^\d{6}$/.test(code)) return null;
  const key = decodeBase32(secret);
  const currentStep = Math.floor(timestamp / 30000);
  for (const drift of [-1, 0, 1]) {
    const step = currentStep + drift;
    const message = Buffer.alloc(8);
    message.writeBigUInt64BE(BigInt(step));
    const digest = createHmac('sha1', key).update(message).digest();
    const offset = digest[digest.length - 1]! & 15;
    const binary = ((digest[offset]! & 127) << 24) | ((digest[offset + 1]! & 255) << 16) | ((digest[offset + 2]! & 255) << 8) | (digest[offset + 3]! & 255);
    const expected = Buffer.from(String(binary % 1_000_000).padStart(6, '0'));
    const supplied = Buffer.from(code);
    if (expected.length === supplied.length && timingSafeEqual(expected, supplied)) return step;
  }
  return null;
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

async function enforceEmailActionLimit(
  app: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  identity: string,
  action: string,
  policy: { userLimit: number; userWindowSeconds: number; ipLimit: number; ipWindowSeconds: number }
) {
  try {
    const limit = await checkApiActionLimit(identity, request.ip, action, policy);
    if (limit.allowed) return null;
    reply.header('Retry-After', String(limit.retryAfterSeconds));
    return reply.code(429).send({
      error: 'email_action_rate_limited',
      scope: limit.scope,
      retryAfterSeconds: limit.retryAfterSeconds
    });
  } catch (error) {
    app.log.error({ err: error, action }, 'Shared email action rate-limit guard unavailable');
    return reply.code(503).send({ error: 'security_rate_limit_unavailable' });
  }
}

function actionUrl(path: string, token: string) {
  return config.PUBLIC_API_URL.replace(/\/+$/, '') + '/auth' + path + '?token=' + encodeURIComponent(token);
}

async function confirmEmailVerificationToken(token: string, request: FastifyRequest) {
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const candidate = await client.query<{ user_id: string }>(
      'SELECT user_id FROM email_verification_tokens WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>now()',
      [sha256(token)]
    );
    const userId = candidate.rows[0]?.user_id;
    if (!userId) {
      await client.query('ROLLBACK');
      return false;
    }
    // Account-first lock ordering serializes confirmations and avoids deadlocks
    // while all outstanding tokens for the account are invalidated.
    const account = await client.query('SELECT id FROM users WHERE id=$1 FOR UPDATE', [userId]);
    if (!account.rowCount) {
      await client.query('ROLLBACK');
      return false;
    }
    const tokenResult = await client.query(
      'SELECT id FROM email_verification_tokens WHERE token_hash=$1 AND user_id=$2 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE',
      [sha256(token), userId]
    );
    if (!tokenResult.rowCount) {
      await client.query('ROLLBACK');
      return false;
    }
    const verified = await client.query(
      'UPDATE users SET email_verified_at=COALESCE(email_verified_at,now()),updated_at=now() WHERE id=$1 AND email_verified_at IS NULL RETURNING id',
      [userId]
    );
    await client.query(
      'UPDATE email_verification_tokens SET consumed_at=now() WHERE user_id=$1 AND consumed_at IS NULL',
      [userId]
    );
    if (verified.rowCount) {
      await client.query(
        'INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent) VALUES($1,$2,$3,$4)',
        [userId, 'email_verified', request.ip, (request.headers['user-agent'] || '').slice(0, 500)]
      );
    }
    await client.query('COMMIT');
    return true;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

async function confirmEmailChangeToken(token: string, request: FastifyRequest) {
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const candidate = await client.query<{ user_id: string }>(
      'SELECT user_id FROM email_change_requests WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>now()',
      [sha256(token)]
    );
    const userId = candidate.rows[0]?.user_id;
    if (!userId) {
      await client.query('ROLLBACK');
      return { status: 'invalid' as const };
    }
    // Issuance locks the account before replacing pending rows. Confirmation
    // follows the same order to avoid token/account lock inversion.
    const account = await client.query('SELECT id FROM users WHERE id=$1 FOR UPDATE', [userId]);
    if (!account.rowCount) {
      await client.query('ROLLBACK');
      return { status: 'invalid' as const };
    }
    const pending = await client.query<{ id: string; user_id: string; pending_email: string; pending_email_normalized: string }>(
      'SELECT id,user_id,pending_email,pending_email_normalized FROM email_change_requests WHERE token_hash=$1 AND user_id=$2 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE',
      [sha256(token), userId]
    );
    const change = pending.rows[0];
    if (!change) {
      await client.query('ROLLBACK');
      return { status: 'invalid' as const };
    }
    const updated = await client.query(
      `UPDATE users SET email=$2,email_normalized=$3,email_verified_at=now(),updated_at=now()
       WHERE id=$1 AND NOT EXISTS (SELECT 1 FROM users other WHERE other.email_normalized=$3 AND other.id<>$1)
       RETURNING id`,
      [change.user_id, change.pending_email, change.pending_email_normalized]
    );
    if (!updated.rowCount) {
      await client.query('ROLLBACK');
      return { status: 'email_in_use' as const };
    }
    await client.query('UPDATE email_change_requests SET consumed_at=now() WHERE user_id=$1 AND consumed_at IS NULL', [change.user_id]);
    await client.query(`WITH revoked AS (
      UPDATE refresh_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL RETURNING id
    ) DELETE FROM trusted_devices d USING revoked r WHERE d.session_id=r.id`, [change.user_id]);
    await client.query('UPDATE password_reset_tokens SET consumed_at=now() WHERE user_id=$1 AND consumed_at IS NULL', [change.user_id]);
    await client.query(
      'INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,$2,$3,$4,$5::jsonb)',
      [change.user_id, 'email_changed', request.ip, (request.headers['user-agent'] || '').slice(0, 500), JSON.stringify({ newEmail: change.pending_email })]
    );
    await client.query('COMMIT');
    return { status: 'changed' as const };
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    if (typeof error === 'object' && error !== null && 'code' in error && error.code === '23505') {
      return { status: 'email_in_use' as const };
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
    const limited = await enforceEmailActionLimit(app, request, reply, request.authUser!.id, 'email-verification-send', {
      userLimit: 3, userWindowSeconds: 3600, ipLimit: 10, ipWindowSeconds: 3600
    });
    if (limited) return limited;
    const token = randomBytes(32).toString('base64url');
    const client = await db.connect();
    let user: { id: string; email: string; email_verified_at: Date | null } | undefined;
    try {
      await client.query('BEGIN');
      const result = await client.query<{ id: string; email: string; email_verified_at: Date | null }>(
        'SELECT id,email,email_verified_at FROM users WHERE id=$1 FOR UPDATE', [request.authUser!.id]
      );
      user = result.rows[0];
      if (!user) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'user_not_found' });
      }
      if (user.email_verified_at) {
        await client.query('COMMIT');
        return { accepted: true, alreadyVerified: true };
      }
      await client.query(
        'DELETE FROM email_verification_tokens WHERE user_id=$1 OR expires_at<now() OR consumed_at IS NOT NULL',
        [user.id]
      );
      await client.query(
        'INSERT INTO email_verification_tokens(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval \'30 minutes\')',
        [user.id, sha256(token)]
      );
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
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
    const limited = await enforceEmailActionLimit(app, request, reply, sha256(query.data.token), 'email-verification-confirm', {
      userLimit: 10, userWindowSeconds: 900, ipLimit: 40, ipWindowSeconds: 900
    });
    if (limited) return limited;
    const verified = await confirmEmailVerificationToken(query.data.token, request);
    if (!verified) return reply.code(400).send({ error: 'invalid_or_expired_verification_token' });
    return { verified: true, message: 'Электронная почта AVERON подтверждена.' };
  });

  app.post('/email/verification/confirm', {
    config: { rateLimit: { max: 10, timeWindow: '15 minutes' } }
  }, async (request, reply) => {
    const body = z.object({ token: z.string().min(32).max(256) }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_input' });
    const limited = await enforceEmailActionLimit(app, request, reply, sha256(body.data.token), 'email-verification-confirm', {
      userLimit: 10, userWindowSeconds: 900, ipLimit: 40, ipWindowSeconds: 900
    });
    if (limited) return limited;
    const verified = await confirmEmailVerificationToken(body.data.token, request);
    if (!verified) return reply.code(400).send({ error: 'invalid_or_expired_verification_token' });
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
    const accountResult = await db.query<{
      id: string; email: string; password_hash: string; two_factor_enabled: boolean;
      two_factor_secret: string | null;
    }>('SELECT id,email,password_hash,two_factor_enabled,two_factor_secret FROM users WHERE id=$1', [request.authUser!.id]);
    const account = accountResult.rows[0];
    if (!account) return reply.code(404).send({ error: 'user_not_found' });
    if (!(await argon2.verify(account.password_hash, body.data.password))) return reply.code(401).send({ error: 'invalid_credentials' });
    if (newEmail === account.email.toLowerCase()) return reply.code(400).send({ error: 'email_unchanged' });
    const accountLimit = await enforceEmailActionLimit(app, request, reply, account.id, 'email-change-request-account', {
      userLimit: 3, userWindowSeconds: 3600, ipLimit: 10, ipWindowSeconds: 3600
    });
    if (accountLimit) return accountLimit;
    const destinationLimit = await enforceEmailActionLimit(app, request, reply, newEmail, 'email-change-request-destination', {
      userLimit: 3, userWindowSeconds: 3600, ipLimit: 10, ipWindowSeconds: 3600
    });
    if (destinationLimit) return destinationLimit;
    const token = randomBytes(32).toString('base64url');
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const lockedAccount = await client.query<{
        id:string; email:string; password_hash:string; two_factor_enabled:boolean; two_factor_secret:string|null;
      }>('SELECT id,email,password_hash,two_factor_enabled,two_factor_secret FROM users WHERE id=$1 FOR UPDATE', [account.id]);
      const lockedUser = lockedAccount.rows[0];
      if (!lockedUser) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'user_not_found' });
      }
      if (!(await argon2.verify(lockedUser.password_hash, body.data.password))) {
        await client.query('ROLLBACK');
        return reply.code(401).send({ error: 'invalid_credentials' });
      }
      if (newEmail === lockedUser.email.toLowerCase()) {
        await client.query('ROLLBACK');
        return reply.code(400).send({ error: 'email_unchanged' });
      }
      if (lockedUser.two_factor_enabled) {
        let step:number|null = null;
        try {
          if (body.data.code && lockedUser.two_factor_secret) {
            step = matchingTotpStep(decryptTotpSecret(lockedUser.two_factor_secret), body.data.code);
          }
        } catch { step = null; }
        if (step === null) {
          await client.query('ROLLBACK');
          return reply.code(401).send({ error: 'invalid_two_factor_code' });
        }
        const consumed = await client.query(
          'UPDATE users SET two_factor_last_used_step=$2 WHERE id=$1 AND (two_factor_last_used_step IS NULL OR two_factor_last_used_step<$2) RETURNING id',
          [lockedUser.id, step]
        );
        if (!consumed.rowCount) {
          await client.query('ROLLBACK');
          return reply.code(401).send({ error: 'invalid_two_factor_code' });
        }
      }
      const exists = await client.query('SELECT 1 FROM users WHERE email_normalized=$1 AND id<>$2 LIMIT 1', [newEmail, account.id]);
      if (exists.rowCount) {
        await client.query('ROLLBACK');
        return reply.code(409).send({ error: 'email_already_in_use' });
      }
      await client.query('DELETE FROM email_change_requests WHERE user_id=$1 OR expires_at<now() OR consumed_at IS NOT NULL', [account.id]);
      await client.query(
        `INSERT INTO email_change_requests(user_id,pending_email,pending_email_normalized,token_hash,expires_at)
         VALUES($1,$2,$2,$3,now()+interval '30 minutes')`,
        [account.id, newEmail, sha256(token)]
      );
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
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
    const limited = await enforceEmailActionLimit(app, request, reply, sha256(query.data.token), 'email-change-confirm', {
      userLimit: 10, userWindowSeconds: 900, ipLimit: 40, ipWindowSeconds: 900
    });
    if (limited) return limited;
    const result = await confirmEmailChangeToken(query.data.token, request);
    if (result.status === 'invalid') return reply.code(400).send({ error: 'invalid_or_expired_email_change_token' });
    if (result.status === 'email_in_use') return reply.code(409).send({ error: 'email_already_in_use' });
    return { changed: true, sessionsRevoked: true, message: 'Адрес электронной почты AVERON изменён. Войдите снова.' };
  });

  app.post('/email/change/confirm', {
    config: { rateLimit: { max: 10, timeWindow: '15 minutes' } }
  }, async (request, reply) => {
    const body = z.object({ token: z.string().min(32).max(256) }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_input' });
    const limited = await enforceEmailActionLimit(app, request, reply, sha256(body.data.token), 'email-change-confirm', {
      userLimit: 10, userWindowSeconds: 900, ipLimit: 40, ipWindowSeconds: 900
    });
    if (limited) return limited;
    const result = await confirmEmailChangeToken(body.data.token, request);
    if (result.status === 'invalid') return reply.code(400).send({ error: 'invalid_or_expired_email_change_token' });
    if (result.status === 'email_in_use') return reply.code(409).send({ error: 'email_already_in_use' });
    return { changed: true, sessionsRevoked: true };
  });
}
