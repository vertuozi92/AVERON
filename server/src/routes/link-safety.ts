import type { FastifyInstance, FastifyRequest } from 'fastify';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';

declare module 'fastify' {
  interface FastifyRequest { authUser?: { id: string; email: string } }
}

async function requireAuth(request: FastifyRequest, reply: any) {
  const token = request.headers.authorization?.startsWith('Bearer ')
    ? request.headers.authorization.slice(7) : '';
  if (!token) return reply.code(401).send({ error: 'unauthorized' });
  try {
    const { payload } = await jwtVerify(token, config.jwtSecret, { algorithms: ['HS256'] });
    if (typeof payload.sub !== 'string' || typeof payload.sid !== 'string' || typeof payload.email !== 'string') {
      return reply.code(401).send({ error: 'unauthorized' });
    }
    const active = await db.query(
      `SELECT 1 FROM refresh_sessions s JOIN users u ON u.id=s.user_id
       WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now()
       AND u.security_hold_at IS NULL`,
      [payload.sid, payload.sub]
    );
    if (!active.rowCount) return reply.code(401).send({ error: 'session_revoked' });
    request.authUser = { id: payload.sub, email: payload.email };
  } catch {
    return reply.code(401).send({ error: 'unauthorized' });
  }
}

const shorteners = new Set(['bit.ly','tinyurl.com','t.co','is.gd','cutt.ly','rb.gy','rebrand.ly','shorturl.at']);
const suspiciousWords = /(?:login|verify|account|secure|wallet|password|billing|gift|claim|support)/i;

function inspectUrl(raw: string) {
  const reasons: string[] = [];
  let parsed: URL;
  try { parsed = new URL(raw); }
  catch { return { allowed: false, warning: true, normalizedUrl: null, hostname: null, reasons: ['Некорректная ссылка'] }; }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return { allowed: false, warning: true, normalizedUrl: null, hostname: parsed.hostname || null, reasons: ['Разрешены только ссылки HTTP и HTTPS'] };
  }
  if (parsed.username || parsed.password) reasons.push('В ссылке присутствуют скрытые данные для входа');
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname || hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.local')) {
    reasons.push('Ссылка ведёт на локальный адрес');
  }
  if (hostname.startsWith('xn--') || hostname.split('.').some((part) => part.startsWith('xn--')) || /[^\x00-\x7F]/.test(hostname)) {
    reasons.push('Домен содержит символы Unicode или Punycode, которые могут маскировать настоящий адрес');
  }
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.includes(':')) {
    reasons.push('Вместо обычного домена используется IP-адрес');
  }
  if (shorteners.has(hostname)) reasons.push('Сокращённая ссылка скрывает конечный адрес');
  if (suspiciousWords.test(parsed.hostname) || suspiciousWords.test(parsed.pathname)) {
    reasons.push('Адрес содержит слова, часто используемые в поддельных страницах входа и подтверждения');
  }
  if (parsed.protocol === 'http:') reasons.push('Соединение не защищено HTTPS');
  return {
    allowed: true,
    warning: reasons.length > 0,
    normalizedUrl: parsed.toString(),
    hostname,
    reasons
  };
}

export async function registerLinkSafetyRoutes(app: FastifyInstance) {
  app.post('/link-safety/check', {
    preHandler: requireAuth,
    config: { rateLimit: { max: 30, timeWindow: '1 minute' } }
  }, async (request, reply) => {
    const body = z.object({ url: z.string().trim().min(1).max(2048) }).strict().safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_url' });
    return inspectUrl(body.data.url);
  });
}
