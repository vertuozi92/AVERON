import type { FastifyRequest } from 'fastify';
import { config } from './config.js';

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function normalizeOrigin(value: string): string | null {
  try {
    const url = new URL(value);
    if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.username || url.password) return null;
    if (url.origin === 'null' || url.pathname !== '/' || url.search || url.hash) return null;
    return url.origin;
  } catch {
    return null;
  }
}

const allowedOrigins = new Set(
  [...config.corsOrigins, config.PUBLIC_APP_URL, config.PUBLIC_API_URL]
    .map(normalizeOrigin)
    .filter((origin): origin is string => Boolean(origin))
);

export type CsrfDecision = { allowed: true } | { allowed: false; reason: 'cross_site' | 'origin_missing_or_invalid' | 'origin_not_allowed' };

export function checkCsrfRequest(request: Pick<FastifyRequest, 'method' | 'headers'>): CsrfDecision {
  if (!MUTATING_METHODS.has(request.method.toUpperCase())) return { allowed: true };

  const fetchSite = request.headers['sec-fetch-site'];
  if (typeof fetchSite === 'string' && fetchSite.toLowerCase() === 'cross-site') {
    return { allowed: false, reason: 'cross_site' };
  }

  const rawOrigin = request.headers.origin;
  if (rawOrigin === undefined) {
    // Native/desktop clients may not send Origin. The API does not authenticate with cookies.
    return { allowed: true };
  }
  if (typeof rawOrigin !== 'string') return { allowed: false, reason: 'origin_missing_or_invalid' };

  const origin = normalizeOrigin(rawOrigin);
  if (!origin) return { allowed: false, reason: 'origin_missing_or_invalid' };
  if (!allowedOrigins.has(origin)) return { allowed: false, reason: 'origin_not_allowed' };
  return { allowed: true };
}
