import 'dotenv/config';
import { z } from 'zod';

const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  HOST: z.string().default('127.0.0.1'),
  PORT: z.coerce.number().int().min(1).max(65535).default(4500),
  DATABASE_URL: z.string().min(1),
  JWT_SECRET: z.string().min(32, 'JWT_SECRET must contain at least 32 characters'),
  ENCRYPTION_KEY: z.string().default(''),
  ENCRYPTION_KEY_ID: z.string().regex(/^[A-Za-z0-9_-]{1,32}$/).default('key-2026-01'),
  ENCRYPTION_KEY_PREVIOUS: z.string().default(''),
  ENCRYPTION_KEY_PREVIOUS_ID: z.string().regex(/^[A-Za-z0-9_-]{1,32}$/).default(''),
  ACCESS_TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).default(900),
  REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().min(1).max(365).default(30),
  CORS_ORIGINS: z.string().default('http://localhost:3000'),
  PUBLIC_API_URL: z.string().url().default('http://localhost:4500'),
  PUBLIC_APP_URL: z.string().url().default('http://localhost:3000'),
  RESEND_API_KEY: z.string().default(''),
  EMAIL_FROM: z.string().default('AVERON <noreply@averon.local>'),
  AV_SCAN_ENABLED: z.enum(['true', 'false']).default('false').transform((value) => value === 'true'),
  CLAMSCAN_PATH: z.string().min(1).default('clamscan'),
  AV_SCAN_TIMEOUT_MS: z.coerce.number().int().min(1000).max(60000).default(15000),
  MEDIASOUP_LISTEN_IP: z.string().default('0.0.0.0'),
  MEDIASOUP_ANNOUNCED_IP: z.string().optional().default(''),
  MEDIASOUP_RTC_MIN_PORT: z.coerce.number().int().min(1024).max(65535).default(40000),
  MEDIASOUP_RTC_MAX_PORT: z.coerce.number().int().min(1024).max(65535).default(49999)
});

const parsed = schema.safeParse(process.env);
if (!parsed.success) {
  console.error('Invalid server environment:', parsed.error.flatten().fieldErrors);
  throw new Error('Invalid AVERON server configuration');
}

if (parsed.data.NODE_ENV === 'production' && !parsed.data.ENCRYPTION_KEY) {
  throw new Error('ENCRYPTION_KEY is required in production; use a separate base64-encoded 32-byte key');
}
if (Boolean(parsed.data.ENCRYPTION_KEY_PREVIOUS) !== Boolean(parsed.data.ENCRYPTION_KEY_PREVIOUS_ID)) {
  throw new Error('ENCRYPTION_KEY_PREVIOUS and ENCRYPTION_KEY_PREVIOUS_ID must be configured together');
}
if (parsed.data.ENCRYPTION_KEY_PREVIOUS_ID && parsed.data.ENCRYPTION_KEY_PREVIOUS_ID === parsed.data.ENCRYPTION_KEY_ID) {
  throw new Error('Current and previous encryption key IDs must be different');
}

export const config = {
  ...parsed.data,
  corsOrigins: parsed.data.CORS_ORIGINS.split(',').map((value) => value.trim()).filter(Boolean),
  jwtSecret: new TextEncoder().encode(parsed.data.JWT_SECRET)
};
