import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';
import { db } from './db.js';
import { recordRiskSignal } from './account-risk.js';

type Scope = 'dm' | 'community';
type LimitResult<T> =
  | { ok: true; value: T }
  | { ok: false; retryAfterSeconds: number; reason: 'rate_limited' | 'duplicate_message' };

const limits: Record<Scope, { burst: number; minute: number }> = {
  dm: { burst: 8, minute: 40 },
  community: { burst: 5, minute: 25 }
};

/**
 * Shared PostgreSQL-backed limiter. The advisory transaction lock makes
 * quota checks atomic across API instances and REST/Socket.IO transports.
 * Only a SHA-256 digest of message text is retained; raw content is never stored.
 */
export async function withMessageRateLimit<T>(
  userId: string,
  scope: Scope,
  content: string,
  work: (client: PoolClient) => Promise<T>
): Promise<LimitResult<T>> {
  const client = await db.connect();
  const normalized = content.trim().replace(/\s+/g, ' ').toLowerCase();
  const contentHash = normalized
    ? createHash('sha256').update(normalized, 'utf8').digest('hex')
    : null;
  const policy = limits[scope];

  try {
    await client.query('BEGIN');
    await client.query(
      'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
      [`${userId}:${scope}`]
    );
    await client.query(
      'DELETE FROM message_send_events WHERE user_id=$1 AND scope=$2 AND created_at < now() - interval \'2 minutes\'',
      [userId, scope]
    );

    const counts = await client.query<{
      burst_count: number;
      minute_count: number;
      duplicate_count: number;
      burst_oldest: Date | null;
      minute_oldest: Date | null;
      duplicate_oldest: Date | null;
    }>(
      `SELECT
         count(*) FILTER (WHERE created_at > now() - interval '10 seconds')::int AS burst_count,
         count(*) FILTER (WHERE created_at > now() - interval '60 seconds')::int AS minute_count,
         count(*) FILTER (WHERE $3::text IS NOT NULL AND content_hash::text=$3 AND created_at > now() - interval '60 seconds')::int AS duplicate_count,
         min(created_at) FILTER (WHERE created_at > now() - interval '10 seconds') AS burst_oldest,
         min(created_at) FILTER (WHERE created_at > now() - interval '60 seconds') AS minute_oldest,
         min(created_at) FILTER (WHERE $3::text IS NOT NULL AND content_hash=$3 AND created_at > now() - interval '60 seconds') AS duplicate_oldest
       FROM message_send_events WHERE user_id=$1 AND scope=$2`,
      [userId, scope, contentHash]
    );
    const row = counts.rows[0];
    const waits: number[] = [];
    let reason: 'rate_limited' | 'duplicate_message' = 'rate_limited';
    if (row && row.burst_count >= policy.burst && row.burst_oldest) {
      waits.push(Math.ceil((row.burst_oldest.getTime() + 10_000 - Date.now()) / 1000));
    }
    if (row && row.minute_count >= policy.minute && row.minute_oldest) {
      waits.push(Math.ceil((row.minute_oldest.getTime() + 60_000 - Date.now()) / 1000));
    }
    if (row && contentHash && row.duplicate_count >= 3 && row.duplicate_oldest) {
      waits.push(Math.ceil((row.duplicate_oldest.getTime() + 60_000 - Date.now()) / 1000));
      reason = 'duplicate_message';
    }
    if (waits.length) {
      await client.query('ROLLBACK');
      try {
        await recordRiskSignal(userId, 'message_rate_limit_hit', 6, {
          scope,
          reason,
          retryAfterSeconds: Math.max(1, ...waits)
        });
      } catch { /* Telemetry failure must not change rate-limit enforcement. */ }
      return { ok: false, retryAfterSeconds: Math.max(1, ...waits), reason };
    }

    await client.query(
      'INSERT INTO message_send_events(user_id,scope,content_hash) VALUES($1,$2,$3)',
      [userId, scope, contentHash]
    );
    const value = await work(client);
    await client.query('COMMIT');
    return { ok: true, value };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}
