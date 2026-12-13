import 'dotenv/config';
import { z } from 'zod';

const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  HOST: z.string().default('127.0.0.1'),
  PORT: z.coerce.number().int().min(1).max(65535).default(4500),
  DATABASE_URL: z.string().min(1),
  JWT_SECRET: z.string().min(32, 'JWT_SECRET must contain at least 32 characters').max(4096).regex(/^\S+$/, 'JWT_SECRET must not contain whitespace'),
  ENCRYPTION_KEY: z.string().default(''),
  ENCRYPTION_KEY_ID: z.string().regex(/^[A-Za-z0-9_-]{1,32}$/).default('key-2026-01'),
  ENCRYPTION_KEY_PREVIOUS: z.string().default(''),
  ENCRYPTION_KEY_PREVIOUS_ID: z.string().regex(/^[A-Za-z0-9_-]{1,32}$/).default(''),
  ACCESS_TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).default(900),
  REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().min(1).max(365).default(30),
  CORS_ORIGINS: z.string().default('http://localhost:3000'),
  PUBLIC_API_URL: z.string().url().default('http://localhost:4500'),
  PUBLIC_APP_URL: z.string().url().default('http://localhost:3000'),
  RESEND_API_KEY: z.string().max(256).default(''),
  EMAIL_FROM: z.string().min(3).max(254).default('AVERON <noreply@averon.local>'),
  AV_SCAN_ENABLED: z.enum(['true', 'false']).default('false').transform((value) => value === 'true'),
  CLAMSCAN_PATH: z.string().min(1).default('clamscan'),
  AV_SCAN_TIMEOUT_MS: z.coerce.number().int().min(1000).max(60000).default(15000),
  MEDIASOUP_LISTEN_IP: z.string().default('0.0.0.0'),
  MEDIASOUP_ANNOUNCED_IP: z.string().optional().default(''),
  MEDIASOUP_RTC_MIN_PORT: z.coerce.number().int().min(1024).max(65535).default(40000),
  MEDIASOUP_RTC_MAX_PORT: z.coerce.number().int().min(1024).max(65535).default(49999)
}).superRefine((value, context) => {
  const production = value.NODE_ENV === 'production';
  const reject = (path: string, message: string) => context.addIssue({ code: z.ZodIssueCode.custom, path: [path], message });
  if (/^(change_me|replace_me|replace_with|password|secret|example)/i.test(value.JWT_SECRET)) reject('JWT_SECRET', 'A placeholder JWT_SECRET is not allowed');
  for (const [field, encoded] of [['ENCRYPTION_KEY', value.ENCRYPTION_KEY], ['ENCRYPTION_KEY_PREVIOUS', value.ENCRYPTION_KEY_PREVIOUS]] as const) {
    if (!encoded) continue;
    const key = Buffer.from(encoded, 'base64');
    if (key.length !== 32 || key.toString('base64').replace(/=+$/, '') !== encoded.replace(/=+$/, '')) reject(field, field + ' must be base64 for exactly 32 random bytes');
  }
  if (Boolean(value.ENCRYPTION_KEY_PREVIOUS) !== Boolean(value.ENCRYPTION_KEY_PREVIOUS_ID)) reject('ENCRYPTION_KEY_PREVIOUS_ID', 'Previous encryption key and ID must be configured together');
  if (value.ENCRYPTION_KEY_PREVIOUS_ID && value.ENCRYPTION_KEY_PREVIOUS_ID === value.ENCRYPTION_KEY_ID) reject('ENCRYPTION_KEY_PREVIOUS_ID', 'Current and previous encryption key IDs must be different');
  if (value.RESEND_API_KEY && !/^re_[A-Za-z0-9_-]+$/.test(value.RESEND_API_KEY)) reject('RESEND_API_KEY', 'RESEND_API_KEY has an invalid format');
  if (production) {
    if (!value.AV_SCAN_ENABLED) reject('AV_SCAN_ENABLED', 'AV_SCAN_ENABLED=true is required in production so attachment uploads fail closed');
    if (!value.ENCRYPTION_KEY) reject('ENCRYPTION_KEY', 'ENCRYPTION_KEY is required in production');
    if (!value.RESEND_API_KEY) reject('RESEND_API_KEY', 'RESEND_API_KEY is required in production for account recovery and security email');
    if (/\.local(?:>|$)/i.test(value.EMAIL_FROM)) reject('EMAIL_FROM', 'Production sender must use a real verified domain');
    for (const field of ['PUBLIC_API_URL', 'PUBLIC_APP_URL'] as const) if (new URL(value[field]).protocol !== 'https:') reject(field, 'Production public URLs must use HTTPS');
    const configuredOrigins = value.CORS_ORIGINS.split(',').map((item) => item.trim()).filter(Boolean);
    if (configuredOrigins.length === 0) reject('CORS_ORIGINS', 'At least one exact production HTTPS origin is required');
    for (const origin of configuredOrigins) {
      try { const parsedOrigin = new URL(origin); if (parsedOrigin.protocol !== 'https:' || parsedOrigin.origin !== origin) reject('CORS_ORIGINS', 'Production CORS origins must be exact HTTPS origins without paths or wildcards'); }
      catch { reject('CORS_ORIGINS', 'Every CORS origin must be a valid exact origin'); }
    }
    try {
      const database = new URL(value.DATABASE_URL);
      if (!['postgres:', 'postgresql:'].includes(database.protocol)) reject('DATABASE_URL', 'Production database URL must use PostgreSQL');
      if (!database.username || !database.password) reject('DATABASE_URL', 'Production database URL must include a dedicated username and password');
      if (/^(change_me|password|postgres)$/i.test(decodeURIComponent(database.password))) reject('DATABASE_URL', 'A default database password is not allowed in production');
    } catch { reject('DATABASE_URL', 'DATABASE_URL must be a valid PostgreSQL URL'); }
  }
});

const parsed = schema.safeParse(process.env);
if (!parsed.success) {
  // Report variable names and validation rules only. Never print environment values.
  console.error('Invalid server environment:', parsed.error.issues.map(({ path, message }) => ({ variable: path.join('.'), message })));
  throw new Error('Invalid AVERON server configuration');
}

export const config = {
  ...parsed.data,
  corsOrigins: parsed.data.CORS_ORIGINS.split(',').map((value) => value.trim()).filter(Boolean),
  jwtSecret: new TextEncoder().encode(parsed.data.JWT_SECRET)
};
