import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import argon2 from 'argon2';
import { SignJWT, jwtVerify } from 'jose';
import { z } from 'zod';
import { db } from '../db.js';
import { config } from '../config.js';
import { checkRegistrationAttempt } from '../registration-guard.js';
import { recordAuthLoginAttempt } from '../login-risk.js';
import { checkPasswordSafety } from '../password-policy.js';
import { checkApiActionLimit } from '../api-abuse-guard.js';
import { decryptSecret, encryptSecret } from '../secret-crypto.js';

type AuthUser = { id: string; email: string };
declare module 'fastify' {
  interface FastifyRequest { authUser?: AuthUser }
}

const registerSchema = z.object({
  username: z.string().trim().min(3).max(32).regex(/^[\\p{L}\\p{N}_-]+$/u),
  email: z.string().trim().email().max(254),
  password: z.string().min(12).max(128),
  website: z.string().max(200).optional().default('')
});
const loginSchema = z.object({ email: z.string().trim().email().max(254), password: z.string().min(1).max(128) });
const refreshSchema = z.object({ refreshToken: z.string().min(32).max(256) });
const sessionParams = z.object({ sessionId: z.string().uuid() });
const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
const base32Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(bytes: Buffer) {
  let bits = 0, value = 0, output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { output += base32Alphabet[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits) output += base32Alphabet[(value << (5 - bits)) & 31];
  return output;
}
function base32Decode(input: string) {
  let bits = 0, value = 0; const output: number[] = [];
  for (const char of input.replace(/=+$/g, '').toUpperCase()) {
    const index = base32Alphabet.indexOf(char);
    if (index < 0) throw new Error('Invalid base32 secret');
    value = (value << 5) | index; bits += 5;
    if (bits >= 8) { output.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(output);
}
function totp(secret: string, timestamp = Date.now()) {
  const counter = Math.floor(timestamp / 30000);
  const message = Buffer.alloc(8); message.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', base32Decode(secret)).update(message).digest();
  const offset = digest[digest.length - 1]! & 15;
  const binary = ((digest[offset]! & 127) << 24) | ((digest[offset + 1]! & 255) << 16) | ((digest[offset + 2]! & 255) << 8) | (digest[offset + 3]! & 255);
  return String(binary % 1_000_000).padStart(6, '0');
}
function matchingTotpStep(secret: string, code: string, timestamp = Date.now()) {
  if (!/^\d{6}$/.test(code)) return null;
  const currentStep = Math.floor(timestamp / 30000);
  for (const drift of [-1, 0, 1]) {
    const step = currentStep + drift;
    const expected = Buffer.from(totp(secret, step * 30000));
    const supplied = Buffer.from(code);
    if (expected.length === supplied.length && timingSafeEqual(expected, supplied)) return step;
  }
  return null;
}
function makeRecoveryCodes() {
  return Array.from({ length: 10 }, () => randomBytes(5).toString('hex').toUpperCase().match(/.{1,5}/g)!.join('-'));
}
async function issueLoginSession(user: { id: string; email: string; username: string }, request: FastifyRequest) {
  const session = await createRefreshSession(user.id, request);
  if (!session) return null;
  const accessToken = await issueAccessToken(user, session.sessionId);
  return { user: { id: user.id, username: user.username, email: user.email }, accessToken, refreshToken: session.refreshToken, tokenType: 'Bearer' };
}

async function issueAccessToken(user: { id: string; email: string }, sessionId: string) {
  return await new SignJWT({ email: user.email, sid: sessionId })
    .setProtectedHeader({ alg: 'HS256' }).setSubject(user.id).setIssuedAt()
    .setExpirationTime(`${config.ACCESS_TOKEN_TTL_SECONDS}s`).sign(config.jwtSecret);
}

async function createRefreshSession(userId: string, request: FastifyRequest): Promise<{ refreshToken: string; sessionId: string } | null> {
  const refreshToken = randomBytes(48).toString('base64url');
  const expiresAt = new Date(Date.now() + config.REFRESH_TOKEN_TTL_DAYS * 86_400_000);
  const userAgent = (request.headers['user-agent'] || '').slice(0, 500);
  const ipAddress = request.ip;
  const result = await db.query<{ id: string }>(
    `INSERT INTO refresh_sessions (user_id, token_hash, expires_at, user_agent, ip_address, last_used_at)
     SELECT $1, $2, $3, $4, $5, now() FROM users WHERE id=$1 AND security_hold_at IS NULL FOR SHARE RETURNING id`,
    [userId, sha256(refreshToken), expiresAt, userAgent, ipAddress]
  );
  const sessionId = result.rows[0]?.id;
  return sessionId ? { refreshToken, sessionId } : null;
}


function clientFingerprint(userAgent: string | null | undefined) {
  const value = userAgent || '';
  const browser = /Edg\//.test(value) ? 'edge'
    : /OPR\//.test(value) ? 'opera'
    : /Firefox\//.test(value) ? 'firefox'
    : /Chrome\//.test(value) ? 'chrome'
    : /Safari\//.test(value) ? 'safari' : 'unknown';
  const os = /Windows/.test(value) ? 'windows'
    : /Android/.test(value) ? 'android'
    : /iPhone|iPad/.test(value) ? 'ios'
    : /Mac OS/.test(value) ? 'macos'
    : /Linux/.test(value) ? 'linux' : 'unknown';
  return browser + ':' + os;
}

function escapeHtml(value: string) {
  const entities: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  return value.replace(/[&<>"']/g, (char) => entities[char] || char);
}

async function notifySessionSecurity(app: FastifyInstance, user: { id?: string; email: string; email_verified_at: Date | null }, subject: string, title: string, details: string, category: 'newDevice' | 'passwordChanges' | 'emailChanges' | 'suspiciousActivity' = 'suspiciousActivity') {
  if (!user.email_verified_at || !config.RESEND_API_KEY) return;
  if (user.id) {
    const preference = await db.query<{ enabled: boolean }>(
      `SELECT COALESCE(p.email_enabled, true) AND COALESCE(p.${category === 'newDevice' ? 'new_device' : category === 'passwordChanges' ? 'password_changes' : category === 'emailChanges' ? 'email_changes' : 'suspicious_activity'}, true) AS enabled
       FROM users u LEFT JOIN security_notification_preferences p ON p.user_id=u.id WHERE u.id=$1`,
      [user.id]
    );
    if (preference.rows[0]?.enabled === false) return;
  }
  try {
    const response = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + config.RESEND_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        from: config.EMAIL_FROM,
        to: [user.email],
        subject,
        html: '<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#20232b"><h2>' + escapeHtml(title) + '</h2><p>' + escapeHtml(details) + '</p><p>Если это были не вы, смените пароль AVERON и завершите остальные сеансы. Не передавайте никому коды подтверждения.</p></div>'
      })
    });
    if (!response.ok) throw new Error('Email provider returned HTTP ' + response.status);
  } catch (error) {
    app.log.warn({ err: error }, 'Failed to send session security notification');
  }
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
      'SELECT 1 FROM refresh_sessions s JOIN users u ON u.id=s.user_id WHERE s.id = $1 AND s.user_id = $2 AND s.revoked_at IS NULL AND s.expires_at > now() AND u.security_hold_at IS NULL',
      [payload.sid, payload.sub]
    );
    if (!active.rowCount) return reply.code(401).send({ error: 'session_revoked' });
    request.authUser = { id: payload.sub, email: payload.email, sessionId: payload.sid } as AuthUser;
  } catch {
    return reply.code(401).send({ error: 'unauthorized' });
  }
}


async function enforceSensitiveActionLimit(
  app: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  action: string,
  policy: { userLimit: number; userWindowSeconds: number; ipLimit: number; ipWindowSeconds: number }
) {
  try {
    const limit = await checkApiActionLimit(request.authUser!.id, request.ip, action, policy);
    if (limit.allowed) return null;
    reply.header('Retry-After', String(limit.retryAfterSeconds));
    return reply.code(429).send({
      error: 'action_rate_limited',
      scope: limit.scope,
      retryAfterSeconds: limit.retryAfterSeconds
    });
  } catch (error) {
    app.log.error({ err: error, action }, 'Sensitive action rate-limit guard unavailable');
    return reply.code(503).send({ error: 'security_rate_limit_unavailable' });
  }
}

export async function registerAuthRoutes(app: FastifyInstance) {
  app.post('/register', async (request, reply) => {
    const parsed = registerSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'invalid_input', details: parsed.error.flatten() });
    if (parsed.data.website) return reply.code(400).send({ error: 'invalid_input' });
    const username = parsed.data.username;
    const email = parsed.data.email.toLowerCase();
    let guard: Awaited<ReturnType<typeof checkRegistrationAttempt>>;
    try {
      guard = await checkRegistrationAttempt(request.ip, email);
    } catch (error) {
      app.log.error({ err: error }, 'Shared registration rate-limit guard unavailable');
      return reply.code(503).send({ error: 'registration_rate_limit_unavailable' });
    }
    if (!guard.allowed) {
      reply.header('Retry-After', String(guard.retryAfterSeconds));
      return reply.code(429).send({ error: guard.reason, retryAfterSeconds: guard.retryAfterSeconds });
    }
    const passwordSafety = await checkPasswordSafety(parsed.data.password);
    if (!passwordSafety.allowed) return reply.code(400).send({ error: 'password_compromised', message: 'Этот пароль найден в известных утечках или входит в список слишком простых паролей. Выбери другой.' });
    const passwordHash = await argon2.hash(parsed.data.password, { type: argon2.argon2id });
    try {
      const result = await db.query<{ id: string; email: string }>(
        `INSERT INTO users (username, username_normalized, email, email_normalized, password_hash)
         VALUES ($1, $2, $3, $4, $5) RETURNING id, email`,
        [username, username.toLowerCase(), email, email, passwordHash]
      );
      const user = result.rows[0]!;
      const session = await createRefreshSession(user.id, request);
      if (!session) return reply.code(401).send({ error: 'invalid_credentials' });
      const accessToken = await issueAccessToken(user, session.sessionId);
      let verificationEmailSent = false;
      if (config.RESEND_API_KEY) {
        const verificationToken = randomBytes(32).toString('base64url');
        await db.query(
          'INSERT INTO email_verification_tokens(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval \'30 minutes\')',
          [user.id, sha256(verificationToken)]
        );
        const verificationUrl = config.PUBLIC_API_URL.replace(/\/+$/, '') +
          '/auth/email/verification/confirm?token=' + encodeURIComponent(verificationToken);
        try {
          const response = await fetch('https://api.resend.com/emails', {
            method: 'POST',
            headers: { Authorization: 'Bearer ' + config.RESEND_API_KEY, 'Content-Type': 'application/json' },
            body: JSON.stringify({
              from: config.EMAIL_FROM,
              to: [email],
              subject: 'Подтверждение электронной почты AVERON',
              html: '<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#20232b"><h2>Добро пожаловать в AVERON</h2><p>Подтвердите адрес электронной почты, чтобы завершить настройку аккаунта. Ссылка действует 30 минут и используется один раз.</p><p><a href="' + verificationUrl + '">Подтвердить почту</a></p><p>Если вы не создавали аккаунт, проигнорируйте это письмо.</p></div>'
            })
          });
          if (!response.ok) throw new Error('Email provider returned HTTP ' + response.status);
          verificationEmailSent = true;
        } catch (error) {
          app.log.error({ err: error }, 'Failed to send registration verification email');
        }
      }
      return reply.code(201).send({
        user: { id: user.id, username, email },
        accessToken,
        refreshToken: session.refreshToken,
        tokenType: 'Bearer',
        emailVerified: false,
        verificationEmailSent
      });
    } catch (error) {
      if (typeof error === 'object' && error !== null && 'code' in error && error.code === '23505') return reply.code(409).send({ error: 'account_already_exists' });
      throw error;
    }
  });

  app.post('/login', { config: { rateLimit: { max: 10, timeWindow: '15 minutes' } } }, async (request, reply) => {
    const parsed = loginSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'invalid_input', details: parsed.error.flatten() });
    const email = parsed.data.email.toLowerCase();
    // Shared account and network quotas apply before account lookup, preventing
    // distributed password guessing without exposing whether an email exists.
    try {
      const limit = await checkApiActionLimit(email, request.ip, 'login-password', {
        userLimit: 10,
        userWindowSeconds: 900,
        ipLimit: 40,
        ipWindowSeconds: 900
      });
      if (!limit.allowed) {
        reply.header('Retry-After', String(limit.retryAfterSeconds));
        return reply.code(429).send({ error: 'login_rate_limited', retryAfterSeconds: limit.retryAfterSeconds });
      }
    } catch (error) {
      app.log.error({ err: error }, 'Shared login rate-limit guard unavailable');
      return reply.code(503).send({ error: 'login_rate_limit_unavailable' });
    }
    const result = await db.query<{
      id: string; username: string; email: string; password_hash: string;
      two_factor_enabled: boolean; failed_login_attempts: number; login_locked_until: Date | null; security_hold_at: Date | null; email_verified_at: Date | null;
    }>(
      'SELECT id, username, email, password_hash, two_factor_enabled, failed_login_attempts, login_locked_until, security_hold_at, email_verified_at FROM users WHERE email_normalized = $1 LIMIT 1',
      [email]
    );
    const user = result.rows[0];
    const ipAddress = request.ip;
    const userAgent = (request.headers['user-agent'] || '').slice(0, 500);
    if (!user) {
      let loginRisk: Awaited<ReturnType<typeof recordAuthLoginAttempt>> | null = null;
      try { loginRisk = await recordAuthLoginAttempt(email, ipAddress, null, false); } catch (error) {
        app.log.warn({ err: error }, 'Failed to record privacy-preserving login telemetry');
      }
      await db.query(
        'INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES(NULL,$1,$2,$3,$4::jsonb)',
        ['login_failed', ipAddress, userAgent, JSON.stringify({ reason: 'unknown_account' })]
      );
      if (loginRisk?.ipSpray) {
        if (loginRisk.ipSprayNewEvent) await db.query("INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES(NULL,'login_ip_rate_limited',$1,$2,$3::jsonb)",[ipAddress,userAgent,JSON.stringify({attempts:loginRisk.ipAttempts,distinctAccountIdentifiers:loginRisk.ipDistinctEmails})]);
        reply.header('Retry-After','900');
        return reply.code(429).send({error:'login_rate_limited',retryAfterSeconds:900});
      }
      return reply.code(401).send({ error: 'invalid_credentials' });
    }
    if (user.login_locked_until && new Date(user.login_locked_until).getTime() > Date.now()) {
      await db.query(
        'INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent) VALUES($1,$2,$3,$4)',
        [user.id, 'login_blocked', ipAddress, userAgent]
      );
      return reply.code(401).send({ error: 'invalid_credentials' });
    }
    const passwordValid = await argon2.verify(user.password_hash, parsed.data.password);
    if (!passwordValid) {
      let loginRisk: Awaited<ReturnType<typeof recordAuthLoginAttempt>> | null = null;
      try { loginRisk = await recordAuthLoginAttempt(email, ipAddress, user.id, false); } catch (error) {
        app.log.warn({ err: error }, 'Failed to record privacy-preserving login telemetry');
      }
      const failed = await db.query<{ failed_login_attempts: number }>(
        `UPDATE users SET failed_login_attempts = CASE WHEN login_locked_until IS NOT NULL AND login_locked_until <= now() THEN 1 ELSE failed_login_attempts + 1 END, login_locked_until = CASE WHEN (CASE WHEN login_locked_until IS NOT NULL AND login_locked_until <= now() THEN 1 ELSE failed_login_attempts + 1 END) >= 8 THEN now() + interval '15 minutes' ELSE login_locked_until END WHERE id=$1 RETURNING failed_login_attempts`,
        [user.id]
      );
      await db.query(
        'INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,$2,$3,$4,$5::jsonb)',
        [user.id, 'login_failed', ipAddress, userAgent, JSON.stringify({ attempts: failed.rows[0]?.failed_login_attempts ?? 1 })]
      );
      if (loginRisk?.accountAttackNewEvent && user.email_verified_at) {
        void notifySessionSecurity(app,user,'AVERON: серия подозрительных попыток входа','Обнаружена атака на вход в аккаунт AVERON','За последние 15 минут было несколько неверных попыток входа с разных сетей. Пароль не был принят. Если это не вы, проверьте настройки безопасности и включите двухфакторную защиту.');
      }
      if (loginRisk?.ipSpray) {
        if (loginRisk.ipSprayNewEvent) await db.query("INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'login_ip_rate_limited',$2,$3,$4::jsonb)",[user.id,ipAddress,userAgent,JSON.stringify({attempts:loginRisk.ipAttempts,distinctAccountIdentifiers:loginRisk.ipDistinctEmails})]);
        reply.header('Retry-After','900');
        return reply.code(429).send({error:'login_rate_limited',retryAfterSeconds:900});
      }
      return reply.code(401).send({ error: 'invalid_credentials' });
    }
    if (!user.two_factor_enabled) {
      try { await recordAuthLoginAttempt(email, ipAddress, user.id, true); } catch (error) {
        app.log.warn({ err: error }, 'Failed to record successful login telemetry');
      }
    }
    await db.query('UPDATE users SET failed_login_attempts=0, login_locked_until=NULL WHERE id=$1', [user.id]);
    if (user.security_hold_at) {
      await db.query("INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'login_blocked',$2,$3,$4::jsonb)", [user.id, ipAddress, userAgent, JSON.stringify({ reason: 'security_hold' })]);
      return reply.code(401).send({ error: 'invalid_credentials' });
    }
    if (user.two_factor_enabled) {
      const challengeToken = await new SignJWT({ purpose: 'averon-2fa-login' })
        .setProtectedHeader({ alg: 'HS256' }).setSubject(user.id).setIssuedAt()
        .setExpirationTime('5m').sign(config.jwtSecret);
      await db.query(
        `INSERT INTO two_factor_login_challenges (token_hash,user_id,expires_at) VALUES ($1,$2,now()+interval '5 minutes')`,
        [sha256(challengeToken), user.id]
      );
      await db.query(`DELETE FROM two_factor_login_challenges WHERE expires_at < now() - interval '1 day' OR consumed_at < now() - interval '1 day'`);
      return { requiresTwoFactor: true, challengeToken };
    }
    const previousDevice = await db.query(
      `SELECT 1 FROM refresh_sessions WHERE user_id=$1 AND ip_address IS NOT DISTINCT FROM $2::inet AND COALESCE(user_agent,'')=$3 LIMIT 1`,
      [user.id, ipAddress, userAgent]
    );
    await db.query('UPDATE users SET last_seen_at = now() WHERE id = $1', [user.id]);
    const session = await issueLoginSession(user, request);
    if (!session) return reply.code(401).send({ error: 'invalid_credentials' });
    const eventType = previousDevice.rowCount ? 'login_success' : 'new_device_login';
    await db.query(
      'INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent) VALUES($1,$2,$3,$4)',
      [user.id, eventType, ipAddress, userAgent]
    );
    if (!previousDevice.rowCount && config.RESEND_API_KEY) {
      const emailPreference = await db.query<{ enabled: boolean }>(`SELECT COALESCE(p.email_enabled,true) AND COALESCE(p.new_device,true) AS enabled FROM users u LEFT JOIN security_notification_preferences p ON p.user_id=u.id WHERE u.id=$1`, [user.id]);
      if (emailPreference.rows[0]?.enabled === false) return session;
      try {
        const response = await fetch('https://api.resend.com/emails', {
          method: 'POST',
          headers: { Authorization: 'Bearer ' + config.RESEND_API_KEY, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            from: config.EMAIL_FROM,
            to: [user.email],
            subject: 'Новый вход в AVERON',
            html: '<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#20232b"><h2>Новый вход в AVERON</h2><p>В аккаунт выполнен вход с нового устройства.</p><p><b>IP:</b> ' + ipAddress + '</p><p><b>Браузер:</b> ' + userAgent.replace(/[&<>"']/g, '') + '</p><p>Если это были не вы, смените пароль и завершите неизвестные сеансы в настройках безопасности.</p></div>'
          })
        });
        if (!response.ok) throw new Error('Email provider returned HTTP ' + response.status);
      } catch (error) {
        app.log.warn({ err: error }, 'Failed to send new device login notification');
      }
    }
    return session;
  });

  app.post('/refresh', { config: { rateLimit: { max: 30, timeWindow: '15 minutes' } } }, async (request, reply) => {
    const parsed = refreshSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'invalid_input' });
    const presentedHash = sha256(parsed.data.refreshToken);
    const currentUserAgent = (request.headers['user-agent'] || '').slice(0, 500);
    const currentIp = request.ip;
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      // Read the owner first, then lock user -> session. This matches the security-hold lock order.
      const candidate = await client.query<{ id: string; user_id: string }>(
        'SELECT id,user_id FROM refresh_sessions WHERE token_hash=$1 LIMIT 1', [presentedHash]
      );

      if (!candidate.rowCount) {
        const oldToken = await client.query<{ history_id: string; session_id: string; user_id: string }>(
          'SELECT h.id AS history_id,s.id AS session_id,s.user_id FROM refresh_token_history h JOIN refresh_sessions s ON s.id=h.session_id WHERE h.token_hash=$1 AND h.reuse_detected_at IS NULL LIMIT 1',
          [presentedHash]
        );
        const replay = oldToken.rows[0];
        if (!replay) {
          await client.query('ROLLBACK');
          return reply.code(401).send({ error: 'invalid_refresh_token' });
        }
        const userResult = await client.query<{ id: string; email: string; email_verified_at: Date | null; security_hold_at: Date | null }>(
          'SELECT id,email,email_verified_at,security_hold_at FROM users WHERE id=$1 FOR SHARE', [replay.user_id]
        );
        const user = userResult.rows[0];
        const historyLock = await client.query(
          'SELECT id FROM refresh_token_history WHERE id=$1 AND reuse_detected_at IS NULL FOR UPDATE', [replay.history_id]
        );
        const sessionLock = await client.query<{ revoked_at: Date | null; expires_at: Date }>(
          'SELECT revoked_at,expires_at FROM refresh_sessions WHERE id=$1 FOR UPDATE', [replay.session_id]
        );
        const lockedSession = sessionLock.rows[0];
        if (!user || user.security_hold_at || !historyLock.rowCount || !lockedSession || lockedSession.revoked_at || new Date(lockedSession.expires_at).getTime() <= Date.now()) {
          await client.query('ROLLBACK');
          return reply.code(401).send({ error: 'invalid_refresh_token' });
        }
        await client.query('UPDATE refresh_token_history SET reuse_detected_at=now() WHERE id=$1', [replay.history_id]);
        await client.query('UPDATE refresh_sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL', [replay.session_id]);
        await client.query('DELETE FROM trusted_devices WHERE session_id=$1', [replay.session_id]);
        await client.query(
          "INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'refresh_token_reuse',$2,$3,$4::jsonb)",
          [replay.user_id,currentIp,currentUserAgent,JSON.stringify({ sessionId: replay.session_id, action: 'session_revoked' })]
        );
        await client.query('COMMIT');
        if (user.email_verified_at) void notifySessionSecurity(app,user,'AVERON: обнаружено повторное использование токена','Подозрительная активность в AVERON','Обнаружено повторное использование уже заменённого токена. Подозрительный сеанс автоматически завершён.');
        return reply.code(401).send({ error: 'refresh_token_reuse_detected' });
      }

      const ownerResult = await client.query<{ id: string; email: string; username: string; email_verified_at: Date | null; security_hold_at: Date | null }>(
        'SELECT id,email,username,email_verified_at,security_hold_at FROM users WHERE id=$1 FOR SHARE', [candidate.rows[0]!.user_id]
      );
      const owner = ownerResult.rows[0];
      const current = await client.query<{
        id: string; user_id: string; expires_at: Date; revoked_at: Date | null;
        ip_address: string | null; user_agent: string | null; ip_changed: boolean;
      }>(
        'SELECT id,user_id,expires_at,revoked_at,ip_address::text AS ip_address,user_agent,(ip_address IS NOT NULL AND ip_address <> $3::inet) AS ip_changed FROM refresh_sessions WHERE id=$1 AND token_hash=$2 FOR UPDATE',
        [candidate.rows[0]!.id,presentedHash,currentIp]
      );
      const session = current.rows[0];
      if (!session) {
        // A concurrent refresh may have rotated this token while this request
        // waited for the session row lock. Detect that replay here instead of
        // treating it as an unrelated invalid token.
        const rotated = await client.query<{ id: string }>(
          'SELECT id FROM refresh_token_history WHERE session_id=$1 AND token_hash=$2 AND reuse_detected_at IS NULL LIMIT 1',
          [candidate.rows[0]!.id, presentedHash]
        );
        const history = rotated.rows[0];
        if (!history || !owner || owner.security_hold_at) {
          await client.query('ROLLBACK');
          return reply.code(401).send({ error: 'invalid_refresh_token' });
        }
        const historyLock = await client.query(
          'SELECT id FROM refresh_token_history WHERE id=$1 AND reuse_detected_at IS NULL FOR UPDATE',
          [history.id]
        );
        const sessionLock = await client.query<{ revoked_at: Date | null; expires_at: Date }>(
          'SELECT revoked_at,expires_at FROM refresh_sessions WHERE id=$1 FOR UPDATE',
          [candidate.rows[0]!.id]
        );
        const lockedSession = sessionLock.rows[0];
        if (!historyLock.rowCount || !lockedSession || lockedSession.revoked_at || new Date(lockedSession.expires_at).getTime() <= Date.now()) {
          await client.query('ROLLBACK');
          return reply.code(401).send({ error: 'invalid_refresh_token' });
        }
        await client.query('UPDATE refresh_token_history SET reuse_detected_at=now() WHERE id=$1', [history.id]);
        await client.query('UPDATE refresh_sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL', [candidate.rows[0]!.id]);
        await client.query('DELETE FROM trusted_devices WHERE session_id=$1', [candidate.rows[0]!.id]);
        await client.query(
          "INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'refresh_token_reuse',$2,$3,$4::jsonb)",
          [candidate.rows[0]!.user_id,currentIp,currentUserAgent,JSON.stringify({ sessionId: candidate.rows[0]!.id, action: 'session_revoked', race: true })]
        );
        await client.query('COMMIT');
        if (owner.email_verified_at) void notifySessionSecurity(app,owner,'AVERON: обнаружено повторное использование токена','Подозрительная активность в AVERON','Обнаружено повторное использование уже заменённого токена. Подозрительный сеанс автоматически завершён.');
        return reply.code(401).send({ error: 'refresh_token_reuse_detected' });
      }
      if (!owner || owner.security_hold_at || session.revoked_at || new Date(session.expires_at).getTime() <= Date.now()) {
        await client.query('ROLLBACK');
        return reply.code(401).send({ error: 'invalid_refresh_token' });
      }

      const uaChanged = !!session.user_agent && clientFingerprint(session.user_agent) !== clientFingerprint(currentUserAgent)
        && !clientFingerprint(session.user_agent).startsWith('unknown:')
        && !clientFingerprint(currentUserAgent).startsWith('unknown:');
      const ipChanged = session.ip_changed;
      const suspiciousPair = ipChanged && uaChanged;

      await client.query(
        'INSERT INTO refresh_token_history(session_id,token_hash,rotated_at) VALUES($1,$2,now())',
        [session.id,presentedHash]
      );

      if (suspiciousPair) {
        await client.query('UPDATE refresh_sessions SET revoked_at=now() WHERE id=$1',[session.id]);
        await client.query('DELETE FROM trusted_devices WHERE session_id=$1',[session.id]);
        await client.query(
          "INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'session_anomaly_revoked',$2,$3,$4::jsonb)",
          [session.user_id,currentIp,currentUserAgent,JSON.stringify({sessionId:session.id,previousIp:session.ip_address,currentIp,previousClient:clientFingerprint(session.user_agent),currentClient:clientFingerprint(currentUserAgent),action:'session_revoked'})]
        );
        await client.query('COMMIT');
        if (owner.email_verified_at) void notifySessionSecurity(app,owner,'AVERON: подозрительный сеанс завершён','Подозрительное изменение сеанса AVERON','IP-адрес и тип браузера/устройства изменились одновременно. Для защиты аккаунта этот сеанс автоматически завершён.');
        return reply.code(401).send({error:'suspicious_session_revoked'});
      }

      const changeEvents: Array<{type:'session_ip_changed'|'session_user_agent_changed';detail:string}> = [];
      if (ipChanged) changeEvents.push({type:'session_ip_changed',detail:'IP-адрес изменился'});
      if (uaChanged) changeEvents.push({type:'session_user_agent_changed',detail:'Тип браузера или операционной системы изменился'});
      for (const event of changeEvents) {
        await client.query(
          'INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,$2,$3,$4,$5::jsonb)',
          [session.user_id,event.type,currentIp,currentUserAgent,JSON.stringify({sessionId:session.id,previousIp:session.ip_address,currentIp,previousClient:clientFingerprint(session.user_agent),currentClient:clientFingerprint(currentUserAgent)})]
        );
      }

      const newRefreshToken = randomBytes(48).toString('base64url');
      const expiresAt = new Date(Date.now() + config.REFRESH_TOKEN_TTL_DAYS * 86_400_000);
      await client.query(
        'UPDATE refresh_sessions SET token_hash=$2,expires_at=$3,last_used_at=now(),ip_address=$4,user_agent=$5 WHERE id=$1',
        [session.id,sha256(newRefreshToken),expiresAt,currentIp,currentUserAgent]
      );
      await client.query('DELETE FROM refresh_token_history WHERE rotated_at < now() - interval \'90 days\'');
      await client.query('COMMIT');
      if (changeEvents.length && owner.email_verified_at) {
        void notifySessionSecurity(app,owner,'AVERON: изменение параметров сеанса','Изменились параметры активного сеанса AVERON',changeEvents.map((event)=>event.detail).join('. ')+'. Если это были не вы, смените пароль и завершите неизвестные сеансы.');
      }
      const accessToken = await issueAccessToken({id:session.user_id,email:owner.email},session.id);
      return { user: { id: session.user_id, username: owner.username, email: owner.email }, accessToken, refreshToken: newRefreshToken, tokenType: 'Bearer' };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  });
  app.post('/logout', async (request, reply) => {
    const parsed = refreshSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'invalid_input' });
    await db.query(`WITH revoked AS (
      UPDATE refresh_sessions SET revoked_at=now() WHERE token_hash=$1 AND revoked_at IS NULL RETURNING id
    ) DELETE FROM trusted_devices d USING revoked r WHERE d.session_id=r.id`, [sha256(parsed.data.refreshToken)]);
    return reply.code(204).send();
  });

  app.post('/2fa/verify-login', { config: { rateLimit: { max: 8, timeWindow: '15 minutes' } } }, async (request, reply) => {
    const body = z.object({ challengeToken: z.string().min(20).max(2048), code: z.string().min(6).max(32) }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_input' });
    let user: { id:string; username:string; email:string } | undefined;
    const client = await db.connect();
    try {
      const { payload } = await jwtVerify(body.data.challengeToken, config.jwtSecret, { algorithms: ['HS256'] });
      if (payload.purpose !== 'averon-2fa-login' || typeof payload.sub !== 'string') {
        client.release();
        return reply.code(401).send({ error: 'invalid_challenge' });
      }
      try {
        const limit = await checkApiActionLimit(payload.sub, request.ip, 'login-two-factor', {
          userLimit: 5,
          userWindowSeconds: 900,
          ipLimit: 20,
          ipWindowSeconds: 900
        });
        if (!limit.allowed) {
          client.release();
          reply.header('Retry-After', String(limit.retryAfterSeconds));
          return reply.code(429).send({ error: 'two_factor_rate_limited', retryAfterSeconds: limit.retryAfterSeconds });
        }
      } catch (error) {
        client.release();
        app.log.error({ err: error }, 'Shared 2FA login rate-limit guard unavailable');
        return reply.code(503).send({ error: 'two_factor_rate_limit_unavailable' });
      }
      await client.query('BEGIN');
      // Read the challenge without locking, then acquire locks in the global
      // account -> challenge order. Password reset uses the same order before
      // deleting outstanding 2FA challenges, avoiding a challenge/account deadlock.
      const candidateChallenge = await client.query(
        'SELECT token_hash FROM two_factor_login_challenges WHERE token_hash=$1 AND user_id=$2 AND consumed_at IS NULL AND expires_at>now()',
        [sha256(body.data.challengeToken), payload.sub]
      );
      if (!candidateChallenge.rowCount) {
        await client.query('ROLLBACK');
        client.release();
        return reply.code(401).send({ error: 'invalid_challenge' });
      }
      const result = await client.query<{ id:string; username:string; email:string; two_factor_secret:string; two_factor_recovery_hashes:string[]; security_hold_at: Date | null; email_verified_at: Date | null }>(
        'SELECT id, username, email, two_factor_secret, two_factor_recovery_hashes, security_hold_at, email_verified_at FROM users WHERE id=$1 AND two_factor_enabled=true FOR UPDATE',
        [payload.sub]
      );
      const account = result.rows[0];
      if (!account || !account.two_factor_secret || account.security_hold_at) {
        await client.query('ROLLBACK');
        client.release();
        return reply.code(401).send({ error: 'invalid_challenge' });
      }
      const challenge = await client.query(
        'SELECT token_hash FROM two_factor_login_challenges WHERE token_hash=$1 AND user_id=$2 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE',
        [sha256(body.data.challengeToken), account.id]
      );
      if (!challenge.rowCount) {
        await client.query('ROLLBACK');
        client.release();
        return reply.code(401).send({ error: 'invalid_challenge' });
      }
      let valid = false;
      try {
        const step = matchingTotpStep(decryptSecret(account.two_factor_secret), body.data.code);
        if (step !== null) {
          const consumed = await client.query(
            'UPDATE users SET two_factor_last_used_step=$2 WHERE id=$1 AND (two_factor_last_used_step IS NULL OR two_factor_last_used_step<$2) RETURNING id',
            [account.id, step]
          );
          valid = !!consumed.rowCount;
        }
      } catch { valid = false; }
      if (!valid) {
        const recoveryHash = sha256(body.data.code.replace(/-/g, '').toUpperCase());
        const consumed = await client.query(
          'UPDATE users SET two_factor_recovery_hashes=array_remove(two_factor_recovery_hashes,$2) WHERE id=$1 AND $2=ANY(two_factor_recovery_hashes) RETURNING id',
          [account.id, recoveryHash]
        );
        if (!consumed.rowCount) {
          const failedChallenge = await client.query<{ attempt_count:number }>(
            "UPDATE two_factor_login_challenges SET attempt_count=LEAST(attempt_count+1,5), consumed_at=CASE WHEN attempt_count+1>=5 THEN now() ELSE consumed_at END WHERE token_hash=$1 AND consumed_at IS NULL RETURNING attempt_count",
            [sha256(body.data.challengeToken)]
          );
          const attempts = failedChallenge.rows[0]?.attempt_count ?? 5;
          const locked = attempts >= 5;
          await client.query(
            'INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,$2,$3,$4,$5::jsonb)',
            [account.id,locked?'login_2fa_challenge_locked':'login_2fa_failed',request.ip,(request.headers['user-agent']||'').slice(0,500),JSON.stringify({attempts,maximumAttempts:5})]
          );
          await client.query('COMMIT');
          client.release();
          if (locked && account.email_verified_at) {
            void notifySessionSecurity(app,{id:account.id,email:account.email,email_verified_at:account.email_verified_at},'AVERON: проверка 2FA заблокирована','Слишком много неверных кодов двухфакторной защиты','Одна попытка входа была завершена после пяти неверных кодов 2FA. Если это были не вы, смените пароль и завершите остальные сеансы.');
          }
          return reply.code(401).send({ error: locked?'two_factor_challenge_locked':'invalid_two_factor_code' });
        }
      }
      await client.query('UPDATE two_factor_login_challenges SET consumed_at=now() WHERE token_hash=$1', [sha256(body.data.challengeToken)]);
      await client.query('UPDATE users SET last_seen_at=now() WHERE id=$1', [account.id]);
      await client.query('COMMIT');
      user = { id: account.id, username: account.username, email: account.email };
    } catch {
      await client.query('ROLLBACK').catch(() => undefined);
      client.release();
      return reply.code(401).send({ error: 'invalid_challenge' });
    }
    client.release();
    const previousDevice = await db.query(
      "SELECT 1 FROM refresh_sessions WHERE user_id=$1 AND ip_address IS NOT DISTINCT FROM $2::inet AND COALESCE(user_agent,'')=$3 LIMIT 1",
      [user!.id, request.ip, (request.headers['user-agent'] || '').slice(0, 500)]
    );
    const session = await issueLoginSession(user!, request);
    if (!session) return reply.code(401).send({ error: 'invalid_credentials' });
    try { await recordAuthLoginAttempt(user!.email, request.ip, user!.id, true); } catch (error) {
      app.log.warn({ err: error }, 'Failed to record successful two-factor login telemetry');
    }
    const eventType = previousDevice.rowCount ? 'login_success' : 'new_device_login';
    await db.query(
      'INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent) VALUES($1,$2,$3,$4)',
      [user!.id, eventType, request.ip, (request.headers['user-agent'] || '').slice(0, 500)]
    );
    if (!previousDevice.rowCount) {
      const verified = await db.query<{email_verified_at:Date|null}>('SELECT email_verified_at FROM users WHERE id=$1',[user!.id]);
      if (verified.rows[0]?.email_verified_at) {
        void notifySessionSecurity(app,{id:user!.id,email:user!.email,email_verified_at:verified.rows[0].email_verified_at},'Новый вход в AVERON','Выполнен вход с нового устройства','Вход с нового устройства завершён после успешной двухфакторной проверки. Если это были не вы, смените пароль и завершите неизвестные сеансы.','newDevice');
      }
    }
    return session;
  });

  app.get('/2fa/status', { preHandler: requireAuth }, async (request) => {
    const result = await db.query<{ two_factor_enabled:boolean; recovery_count:number }>(
      'SELECT two_factor_enabled,cardinality(COALESCE(two_factor_recovery_hashes,ARRAY[]::text[]))::int AS recovery_count FROM users WHERE id=$1',
      [request.authUser!.id]
    );
    return { enabled: result.rows[0]?.two_factor_enabled ?? false, remainingRecoveryCodes: result.rows[0]?.recovery_count ?? 0 };
  });

  app.post('/2fa/recovery-codes/regenerate', { preHandler: requireAuth, config: { rateLimit: { max: 3, timeWindow: '15 minutes' } } }, async (request, reply) => {
    const body = z.object({ password:z.string().min(1).max(128), code:z.string().regex(/^\d{6}$/) }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error:'invalid_input' });
    const limited = await enforceSensitiveActionLimit(app, request, reply, '2fa-recovery-codes-regenerate', { userLimit: 3, userWindowSeconds: 900, ipLimit: 10, ipWindowSeconds: 900 });
    if (limited) return limited;
    const client = await db.connect();
    let user: { id:string; email:string; email_verified_at:Date|null; password_hash:string; two_factor_secret:string|null; two_factor_enabled:boolean } | undefined;
    let codes:string[] = [];
    try {
      await client.query('BEGIN');
      const result = await client.query<{ id:string; email:string; email_verified_at:Date|null; password_hash:string; two_factor_secret:string|null; two_factor_enabled:boolean }>(
        'SELECT id,email,email_verified_at,password_hash,two_factor_secret,two_factor_enabled FROM users WHERE id=$1 AND security_hold_at IS NULL FOR UPDATE',
        [request.authUser!.id]
      );
      user = result.rows[0];
      if (!user || !await argon2.verify(user.password_hash,body.data.password)) {
        await client.query('ROLLBACK');
        return reply.code(401).send({error:'invalid_credentials'});
      }
      if (!user.two_factor_enabled || !user.two_factor_secret) {
        await client.query('ROLLBACK');
        return reply.code(409).send({error:'two_factor_not_enabled'});
      }
      let valid=false;
      try {
        const step = matchingTotpStep(decryptSecret(user.two_factor_secret), body.data.code);
        if (step !== null) {
          const consumed = await client.query(
            'UPDATE users SET two_factor_last_used_step=$2 WHERE id=$1 AND (two_factor_last_used_step IS NULL OR two_factor_last_used_step<$2) RETURNING id',
            [user.id, step]
          );
          valid = !!consumed.rowCount;
        }
      } catch { valid=false; }
      if (!valid) {
        await client.query('ROLLBACK');
        return reply.code(401).send({error:'invalid_two_factor_code'});
      }
      codes=makeRecoveryCodes();
      await client.query(
        'UPDATE users SET two_factor_recovery_hashes=$2 WHERE id=$1',
        [user.id,codes.map((code)=>sha256(code.replace(/-/g,'')))]
      );
      await client.query(
        "INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'recovery_codes_regenerated',$2,$3,$4::jsonb)",
        [user.id,request.ip,(request.headers['user-agent']||'').slice(0,500),JSON.stringify({count:codes.length})]
      );
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(()=>undefined);
      throw error;
    } finally { client.release(); }
    if (user) await notifySessionSecurity(app,user,'Резервные коды AVERON обновлены','Резервные коды обновлены','Для аккаунта создан новый набор резервных кодов. Все предыдущие резервные коды больше не действуют.');
    return { recoveryCodes:codes, remainingRecoveryCodes:codes.length };
  });

  app.post('/2fa/setup', { preHandler: requireAuth }, async (request, reply) => {
    const client = await db.connect();
    let email = '';
    let secret = '';
    try {
      await client.query('BEGIN');
      const result = await client.query<{ email:string; two_factor_enabled:boolean }>(
        'SELECT email,two_factor_enabled FROM users WHERE id=$1 AND security_hold_at IS NULL FOR UPDATE',
        [request.authUser!.id]
      );
      const user = result.rows[0];
      if (!user) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'user_not_found' });
      }
      if (user.two_factor_enabled) {
        await client.query('ROLLBACK');
        return reply.code(409).send({ error: 'two_factor_already_enabled' });
      }
      email = user.email;
      secret = base32Encode(randomBytes(20));
      await client.query('UPDATE users SET two_factor_pending_secret=$2 WHERE id=$1', [request.authUser!.id, encryptSecret(secret)]);
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(()=>undefined);
      throw error;
    } finally {
      client.release();
    }
    const label = encodeURIComponent('AVERON:' + email);
    const issuer = encodeURIComponent('AVERON');
    return { secret, otpauthUri: `otpauth://totp/${label}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30` };
  });

  app.post('/2fa/enable', { preHandler: requireAuth }, async (request, reply) => {
    const body = z.object({ code:z.string().regex(/^\d{6}$/) }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error:'invalid_input' });
    const client = await db.connect();
    let codes:string[] = [];
    try {
      await client.query('BEGIN');
      const result = await client.query<{ two_factor_pending_secret:string|null; two_factor_enabled:boolean }>(
        'SELECT two_factor_pending_secret,two_factor_enabled FROM users WHERE id=$1 AND security_hold_at IS NULL FOR UPDATE',
        [request.authUser!.id]
      );
      const user = result.rows[0];
      if (!user?.two_factor_pending_secret || user.two_factor_enabled) {
        await client.query('ROLLBACK');
        return reply.code(409).send({ error:'two_factor_setup_not_started' });
      }
      let secret = '';
      try {
        secret = decryptSecret(user.two_factor_pending_secret);
      } catch {
        await client.query('ROLLBACK');
        return reply.code(400).send({ error:'invalid_pending_secret' });
      }
        const step = matchingTotpStep(secret, body.data.code);
      if (step === null) {
        await client.query('ROLLBACK');
        return reply.code(400).send({ error:'invalid_two_factor_code' });
      }
      codes = makeRecoveryCodes();
      await client.query(
        'UPDATE users SET two_factor_enabled=true,two_factor_secret=two_factor_pending_secret,two_factor_pending_secret=NULL,two_factor_recovery_hashes=$2,two_factor_last_used_step=$3 WHERE id=$1',
        [request.authUser!.id, codes.map((code) => sha256(code.replace(/-/g,''))), step]
      );
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(()=>undefined);
      throw error;
    } finally {
      client.release();
    }
    return { enabled:true, recoveryCodes:codes };
  });

  app.post('/2fa/disable', { preHandler: requireAuth, config: { rateLimit: { max: 5, timeWindow: '15 minutes' } } }, async (request, reply) => {
    const body = z.object({ password:z.string().min(1).max(128), code:z.string().min(6).max(32) }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error:'invalid_input' });
    const limited = await enforceSensitiveActionLimit(app, request, reply, '2fa-disable', { userLimit: 5, userWindowSeconds: 900, ipLimit: 15, ipWindowSeconds: 900 });
    if (limited) return limited;
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const result = await client.query<{ password_hash:string; two_factor_secret:string|null; two_factor_enabled:boolean }>(
        'SELECT password_hash,two_factor_secret,two_factor_enabled FROM users WHERE id=$1 AND security_hold_at IS NULL FOR UPDATE',
        [request.authUser!.id]
      );
      const user = result.rows[0];
      if (!user || !(await argon2.verify(user.password_hash, body.data.password))) {
        await client.query('ROLLBACK');
        return reply.code(401).send({ error:'invalid_credentials' });
      }
      if (!user.two_factor_enabled || !user.two_factor_secret) {
        await client.query('ROLLBACK');
        return reply.code(409).send({ error:'two_factor_not_enabled' });
      }
      let valid = false;
      try {
        const step = matchingTotpStep(decryptSecret(user.two_factor_secret), body.data.code);
        if (step !== null) {
          const consumed = await client.query(
            'UPDATE users SET two_factor_last_used_step=$2 WHERE id=$1 AND (two_factor_last_used_step IS NULL OR two_factor_last_used_step<$2) RETURNING id',
            [request.authUser!.id, step]
          );
          valid = !!consumed.rowCount;
        }
      } catch {
        valid = false;
      }
      if (!valid) {
        await client.query('ROLLBACK');
        return reply.code(401).send({ error:'invalid_two_factor_code' });
      }
      await client.query(
        'UPDATE users SET two_factor_enabled=false,two_factor_secret=NULL,two_factor_pending_secret=NULL,two_factor_recovery_hashes=ARRAY[]::text[] WHERE id=$1',
        [request.authUser!.id]
      );
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(()=>undefined);
      throw error;
    } finally {
      client.release();
    }
    return { disabled:true };
  });

  app.post('/password/change', { preHandler: requireAuth, config: { rateLimit: { max: 5, timeWindow: '15 minutes' } } }, async (request, reply) => {
    const body = z.object({ currentPassword: z.string().min(1).max(128), newPassword: z.string().min(12).max(128), code: z.string().max(32).optional() }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_input', details: body.error.flatten() });
    const limited = await enforceSensitiveActionLimit(app, request, reply, 'password-change', { userLimit: 5, userWindowSeconds: 900, ipLimit: 15, ipWindowSeconds: 900 });
    if (limited) return limited;
    if (body.data.currentPassword === body.data.newPassword) return reply.code(400).send({ error: 'password_unchanged' });
    const result = await db.query<{ password_hash: string; two_factor_enabled: boolean; two_factor_secret: string | null }>(
      'SELECT password_hash,two_factor_enabled,two_factor_secret FROM users WHERE id=$1', [request.authUser!.id]
    );
    const user = result.rows[0];
    if (!user || !(await argon2.verify(user.password_hash, body.data.currentPassword))) return reply.code(401).send({ error: 'invalid_credentials' });
    const passwordSafety = await checkPasswordSafety(body.data.newPassword);
    if (!passwordSafety.allowed) return reply.code(400).send({ error: 'password_compromised', message: 'Этот пароль найден в известных утечках или входит в список слишком простых паролей. Выбери другой.' });
    const passwordHash = await argon2.hash(body.data.newPassword, { type: argon2.argon2id });
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const lockedUser = await client.query<{ password_hash:string; two_factor_enabled:boolean; two_factor_secret:string|null }>(
        'SELECT password_hash,two_factor_enabled,two_factor_secret FROM users WHERE id=$1 AND security_hold_at IS NULL FOR UPDATE',
        [request.authUser!.id]
      );
      const currentUser = lockedUser.rows[0];
      if (!currentUser || !(await argon2.verify(currentUser.password_hash, body.data.currentPassword))) {
        await client.query('ROLLBACK');
        return reply.code(401).send({ error:'invalid_credentials' });
      }
      if (currentUser.two_factor_enabled) {
        let step:number|null = null;
        try {
          if (body.data.code && currentUser.two_factor_secret) {
            step = matchingTotpStep(decryptSecret(currentUser.two_factor_secret), body.data.code);
          }
        } catch { step = null; }
        if (step === null) {
          await client.query('ROLLBACK');
          return reply.code(401).send({ error:'invalid_two_factor_code' });
        }
        const consumed = await client.query(
          'UPDATE users SET two_factor_last_used_step=$2 WHERE id=$1 AND (two_factor_last_used_step IS NULL OR two_factor_last_used_step<$2) RETURNING id',
          [request.authUser!.id, step]
        );
        if (!consumed.rowCount) {
          await client.query('ROLLBACK');
          return reply.code(401).send({ error:'invalid_two_factor_code' });
        }
      }
      await client.query('UPDATE users SET password_hash=$2 WHERE id=$1', [request.authUser!.id, passwordHash]);
      // A previously issued recovery link must not remain usable after an authenticated password change.
      await client.query('DELETE FROM password_reset_tokens WHERE user_id=$1 AND consumed_at IS NULL', [request.authUser!.id]);
      await client.query(`WITH revoked AS (
        UPDATE refresh_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL RETURNING id
      ) DELETE FROM trusted_devices d USING revoked r WHERE d.session_id=r.id`, [request.authUser!.id]);
      await client.query('DELETE FROM two_factor_login_challenges WHERE user_id=$1', [request.authUser!.id]);
      await client.query('INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent) VALUES($1,$2,$3,$4)', [request.authUser!.id, 'password_changed', request.ip, (request.headers['user-agent'] || '').slice(0, 500)]);
      await client.query('COMMIT');
      const notificationUser = await db.query<{ id: string; email: string; email_verified_at: Date | null }>(
        'SELECT id,email,email_verified_at FROM users WHERE id=$1', [request.authUser!.id]
      );
      if (notificationUser.rows[0]) {
        void notifySessionSecurity(app, notificationUser.rows[0], 'AVERON: пароль изменён', 'Пароль аккаунта изменён', 'Пароль AVERON был успешно изменён. Все активные сеансы завершены.', 'passwordChanges');
      }
      return { changed: true, sessionsRevoked: true };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  });

  app.post('/password/forgot', { config: { rateLimit: { max: 20, timeWindow: '1 hour' } } }, async (request) => {
    const body = z.object({ email: z.string().trim().email().max(254) }).safeParse(request.body);
    if (!body.success) return { accepted: true };
    const email = body.data.email.toLowerCase();
    // Enforce a shared quota across API instances. The helper stores only HMAC digests,
    // so raw email addresses and IP addresses never enter the abuse-limits table.
    try {
      const limit = await checkApiActionLimit(email, request.ip, 'password-reset-request', {
        userLimit: 3,
        userWindowSeconds: 3600,
        ipLimit: 20,
        ipWindowSeconds: 3600
      });
      if (!limit.allowed) return { accepted: true };
    } catch (error) {
      // Fail closed: never send a recovery email when the shared abuse guard is unavailable.
      app.log.warn({ err: error }, 'Password reset request guard unavailable; suppressing email');
      return { accepted: true };
    }
    const found = await db.query<{ id: string }>(
      'SELECT id FROM users WHERE email_normalized=$1 LIMIT 1', [email]
    );
    const userId = found.rows[0]?.id;
    if (userId && config.RESEND_API_KEY) {
      const token = randomBytes(32).toString('base64url');
      const client = await db.connect();
      let user: { id: string; username: string; email: string; email_verified_at: Date | null } | undefined;
      try {
        await client.query('BEGIN');
        const locked = await client.query<{ id: string; username: string; email: string; email_verified_at: Date | null }>(
          'SELECT id,username,email,email_verified_at FROM users WHERE id=$1 FOR UPDATE', [userId]
        );
        user = locked.rows[0];
        if (!user || !user.email_verified_at) {
          await client.query('COMMIT');
          return { accepted: true };
        }
        // Keep only one active recovery link for the account. The account lock
        // serializes concurrent requests across every API instance.
        await client.query('DELETE FROM password_reset_tokens WHERE user_id=$1 OR expires_at<now() OR consumed_at IS NOT NULL', [user.id]);
        await client.query(
          'INSERT INTO password_reset_tokens (user_id,token_hash,expires_at) VALUES ($1,$2,now()+interval \'30 minutes\')',
          [user.id, sha256(token)]
        );
        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
      const resetUrl = config.PUBLIC_APP_URL.replace(/\/+$/, '') + '/password/reset?token=' + encodeURIComponent(token);
      try {
        const response = await fetch('https://api.resend.com/emails', {
          method: 'POST',
          headers: { Authorization: 'Bearer ' + config.RESEND_API_KEY, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            from: config.EMAIL_FROM,
            to: [user.email],
            subject: 'Сброс пароля AVERON',
            html: '<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#20232b"><h2>Сброс пароля AVERON</h2><p>Здравствуйте, ' + user.username.replace(/[&<>"]/g, '') + '.</p><p>Для создания нового пароля перейдите по ссылке. Она действует 30 минут и используется один раз.</p><p><a href="' + resetUrl + '">Сбросить пароль</a></p><p>Если вы не запрашивали сброс, просто проигнорируйте это письмо.</p></div>'
          })
        });
        if (!response.ok) throw new Error('Email provider returned HTTP ' + response.status);
      } catch (error) {
        await db.query(
          'UPDATE password_reset_tokens SET consumed_at=now() WHERE token_hash=$1 AND consumed_at IS NULL',
          [sha256(token)]
        ).catch((cleanupError) => app.log.error({ err: cleanupError }, 'Failed to invalidate undelivered password reset token'));
        app.log.error({ err: error }, 'Failed to send password reset email');
      }
    } else if (userId) {
      app.log.warn('Password reset requested but RESEND_API_KEY is not configured');
    }
    return { accepted: true };
  });

  app.post('/password/reset', { config: { rateLimit: { max: 8, timeWindow: '15 minutes' } } }, async (request, reply) => {
    const body = z.object({ token: z.string().min(32).max(256), password: z.string().min(12).max(128), code: z.string().max(32).optional() }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_input', details: body.error.flatten() });
    try {
      const limit = await checkApiActionLimit(sha256(body.data.token), request.ip, 'password-reset-confirm', {
        userLimit: 8, userWindowSeconds: 900, ipLimit: 30, ipWindowSeconds: 900
      });
      if (!limit.allowed) {
        reply.header('Retry-After', String(limit.retryAfterSeconds));
        return reply.code(429).send({ error: 'password_reset_rate_limited', retryAfterSeconds: limit.retryAfterSeconds });
      }
    } catch (error) {
      app.log.error({ err: error }, 'Password reset confirmation guard unavailable');
      return reply.code(503).send({ error: 'password_reset_rate_limit_unavailable' });
    }
    const passwordSafety = await checkPasswordSafety(body.data.password);
    if (!passwordSafety.allowed) return reply.code(400).send({ error: 'password_compromised', message: 'Этот пароль найден в известных утечках или входит в список слишком простых паролей. Выбери другой.' });
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const candidate = await client.query<{ id: string; user_id: string }>(
        'SELECT id,user_id FROM password_reset_tokens WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>now()',
        [sha256(body.data.token)]
      );
      const candidateReset = candidate.rows[0];
      if (!candidateReset) {
        await client.query('ROLLBACK');
        return reply.code(400).send({ error: 'invalid_or_expired_reset_token' });
      }
      // Lock account first, then re-check and lock its token. Issuance uses
      // the same account-first order before replacing older recovery links.
      const accountResult = await client.query<{ two_factor_enabled: boolean; two_factor_secret: string | null; two_factor_recovery_hashes: string[]; security_hold_at: Date | null }>(
        'SELECT two_factor_enabled,two_factor_secret,two_factor_recovery_hashes,security_hold_at FROM users WHERE id=$1 FOR UPDATE', [candidateReset.user_id]
      );
      const account = accountResult.rows[0];
      if (!account) { await client.query('ROLLBACK'); return reply.code(400).send({ error: 'invalid_or_expired_reset_token' }); }
      const tokenResult = await client.query<{ id: string; user_id: string }>(
        'SELECT id,user_id FROM password_reset_tokens WHERE id=$1 AND token_hash=$2 AND user_id=$3 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE',
        [candidateReset.id, sha256(body.data.token), candidateReset.user_id]
      );
      const reset = tokenResult.rows[0];
      if (!reset) {
        await client.query('ROLLBACK');
        return reply.code(400).send({ error: 'invalid_or_expired_reset_token' });
      }
      if (account.two_factor_enabled) {
        let valid = false;
        try {
          if (body.data.code && account.two_factor_secret) {
            const step = matchingTotpStep(decryptSecret(account.two_factor_secret), body.data.code);
            if (step !== null) {
              const consumed = await client.query(
                'UPDATE users SET two_factor_last_used_step=$2 WHERE id=$1 AND (two_factor_last_used_step IS NULL OR two_factor_last_used_step<$2) RETURNING id',
                [reset.user_id, step]
              );
              valid = !!consumed.rowCount;
            }
          }
        } catch { valid = false; }
        if (!valid && body.data.code) {
          const recoveryHash = sha256(body.data.code.replace(/-/g, '').toUpperCase());
          const consumed = await client.query('UPDATE users SET two_factor_recovery_hashes=array_remove(two_factor_recovery_hashes,$2) WHERE id=$1 AND $2=ANY(two_factor_recovery_hashes) RETURNING id', [reset.user_id, recoveryHash]);
          valid = !!consumed.rowCount;
        }
        if (!valid) { await client.query('ROLLBACK'); return reply.code(401).send({ error: 'two_factor_verification_required' }); }
      }
      const passwordHash = await argon2.hash(body.data.password, { type: argon2.argon2id });
      await client.query('UPDATE users SET password_hash=$2,security_hold_at=NULL,security_hold_reason=NULL WHERE id=$1', [reset.user_id, passwordHash]);
      await client.query(`WITH revoked AS (
        UPDATE refresh_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL RETURNING id
      ) DELETE FROM trusted_devices d USING revoked r WHERE d.session_id=r.id`, [reset.user_id]);
      await client.query('UPDATE password_reset_tokens SET consumed_at=now() WHERE id=$1', [reset.id]);
      await client.query('DELETE FROM two_factor_login_challenges WHERE user_id=$1', [reset.user_id]);
      await client.query('INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent) VALUES($1,$2,$3,$4)', [reset.user_id, 'password_reset', request.ip, (request.headers['user-agent'] || '').slice(0, 500)]);
      if (account.security_hold_at) await client.query("INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent) VALUES($1,'security_hold_released',$2,$3)", [reset.user_id, request.ip, (request.headers['user-agent'] || '').slice(0, 500)]);
      await client.query('COMMIT');
      const notificationUser = await db.query<{ id: string; email: string; email_verified_at: Date | null }>(
        'SELECT id,email,email_verified_at FROM users WHERE id=$1', [reset.user_id]
      );
      if (notificationUser.rows[0]) {
        void notifySessionSecurity(app, notificationUser.rows[0], 'AVERON: пароль восстановлен', 'Пароль аккаунта восстановлен', 'Пароль AVERON был изменён через процедуру восстановления. Все прежние сеансы завершены. Если это были не вы, немедленно активируйте режим повышенной защиты.', 'passwordChanges');
      }
      return { reset: true };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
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

  app.delete('/sessions/others', { preHandler: requireAuth, config: { rateLimit: { max: 10, timeWindow: '15 minutes' } } }, async (request, reply) => {
    const limited = await enforceSensitiveActionLimit(app, request, reply, 'sessions-revoke-others', { userLimit: 5, userWindowSeconds: 900, ipLimit: 15, ipWindowSeconds: 900 });
    if (limited) return limited;
    const result = await db.query(
      `WITH revoked AS (
         UPDATE refresh_sessions SET revoked_at=now()
         WHERE user_id=$1 AND id<>$2 AND revoked_at IS NULL RETURNING id
       ), removed_devices AS (
         DELETE FROM trusted_devices d USING revoked r WHERE d.session_id=r.id RETURNING d.id
       ) SELECT id FROM revoked`,
      [request.authUser!.id, (request.authUser as (AuthUser & { sessionId: string }))!.sessionId]
    );
    return { revoked: result.rowCount ?? 0 };
  });

  app.delete('/sessions/:sessionId', { preHandler: requireAuth, config: { rateLimit: { max: 30, timeWindow: '1 hour' } } }, async (request, reply) => {
    const params = sessionParams.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: 'invalid_session_id' });
    const limited = await enforceSensitiveActionLimit(app, request, reply, 'sessions-revoke-one', { userLimit: 20, userWindowSeconds: 3600, ipLimit: 60, ipWindowSeconds: 3600 });
    if (limited) return limited;
    const result = await db.query(
      `WITH revoked AS (
         UPDATE refresh_sessions SET revoked_at=now()
         WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL RETURNING id
       ), removed_devices AS (
         DELETE FROM trusted_devices d USING revoked r WHERE d.session_id=r.id RETURNING d.id
       ) SELECT id FROM revoked`,
      [params.data.sessionId, request.authUser!.id]
    );
    if (!result.rowCount) return reply.code(404).send({ error: 'session_not_found' });
    return { revoked: true, current: params.data.sessionId === (request.authUser as (AuthUser & { sessionId: string }))!.sessionId };
  });
}
