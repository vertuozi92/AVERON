import { createHmac } from 'node:crypto';
import { db } from './db.js';
import { config } from './config.js';

export type RegistrationGuardResult =
  | { allowed: true }
  | { allowed: false; retryAfterSeconds: number; reason: 'ip_rate_limited' | 'email_rate_limited' };

function keyedDigest(value: string) {
  return createHmac('sha256', config.jwtSecret)
    .update(value, 'utf8')
    .digest('hex');
}

/**
 * Shared registration throttle. IP and email identifiers are stored only as
 * keyed digests. PostgreSQL advisory locks serialize attempts across instances.
 */
export async function checkRegistrationAttempt(ipAddress: string, normalizedEmail: string): Promise<RegistrationGuardResult> {
  const ipHash = keyedDigest('ip:' + ipAddress);
  const emailHash = keyedDigest('email:' + normalizedEmail);
  const lockKeys = [ipHash, emailHash].sort();
  const client = await db.connect();

  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', ['registration:ip:' + ipHash]);
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', ['registration:email:' + emailHash]);

    await client.query(
      'DELETE FROM registration_attempts WHERE created_at < now() - interval \'31 days\''
    );
    await client.query(
      'INSERT INTO registration_attempts(ip_hash,email_hash) VALUES($1,$2)',
      [ipHash, emailHash]
    );

    const result = await client.query<{
      ip_hour_count: number;
      ip_day_count: number;
      email_hour_count: number;
      ip_hour_oldest: Date | null;
      ip_day_oldest: Date | null;
      email_hour_oldest: Date | null;
    }>(
      `SELECT
         count(*) FILTER (WHERE ip_hash=$1 AND created_at > now() - interval '1 hour')::int AS ip_hour_count,
         count(*) FILTER (WHERE ip_hash=$1 AND created_at > now() - interval '1 day')::int AS ip_day_count,
         count(*) FILTER (WHERE email_hash=$2 AND created_at > now() - interval '1 hour')::int AS email_hour_count,
         min(created_at) FILTER (WHERE ip_hash=$1 AND created_at > now() - interval '1 hour') AS ip_hour_oldest,
         min(created_at) FILTER (WHERE ip_hash=$1 AND created_at > now() - interval '1 day') AS ip_day_oldest,
         min(created_at) FILTER (WHERE email_hash=$2 AND created_at > now() - interval '1 hour') AS email_hour_oldest
       FROM registration_attempts WHERE ip_hash=$1 OR email_hash=$2`,
      [ipHash, emailHash]
    );
    const row = result.rows[0];
    const waits: number[] = [];
    let reason: 'ip_rate_limited' | 'email_rate_limited' = 'ip_rate_limited';

    if (row && row.ip_hour_count > 10 && row.ip_hour_oldest) {
      waits.push(Math.ceil((row.ip_hour_oldest.getTime() + 3_600_000 - Date.now()) / 1000));
      reason = 'ip_rate_limited';
    }
    if (row && row.ip_day_count > 25 && row.ip_day_oldest) {
      waits.push(Math.ceil((row.ip_day_oldest.getTime() + 86_400_000 - Date.now()) / 1000));
      reason = 'ip_rate_limited';
    }
    if (row && row.email_hour_count > 3 && row.email_hour_oldest) {
      waits.push(Math.ceil((row.email_hour_oldest.getTime() + 3_600_000 - Date.now()) / 1000));
      reason = 'email_rate_limited';
    }

    await client.query('COMMIT');
    return waits.length
      ? { allowed: false, retryAfterSeconds: Math.max(1, ...waits), reason }
      : { allowed: true };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}
