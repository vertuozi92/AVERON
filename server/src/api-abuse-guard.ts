import { createHmac } from 'node:crypto';
import { db } from './db.js';
import { config } from './config.js';

export type ApiActionPolicy = {
  userLimit: number;
  userWindowSeconds: number;
  ipLimit: number;
  ipWindowSeconds: number;
};

export type ApiActionLimitResult =
  | { allowed: true }
  | { allowed: false; retryAfterSeconds: number; scope: 'account' | 'ip' };

function digest(value: string) {
  return createHmac('sha256', config.jwtSecret).update(value, 'utf8').digest('hex');
}

/**
 * Shared action limiter for expensive or abuse-prone API operations.
 * Identifiers are HMACed; advisory locks make checks atomic across API instances.
 * Lock order is always account then IP to avoid deadlocks.
 */
export async function checkApiActionLimit(
  userId: string,
  ipAddress: string,
  action: string,
  policy: ApiActionPolicy
): Promise<ApiActionLimitResult> {
  const userHash = digest('user:' + userId);
  const ipHash = digest('ip:' + ipAddress);
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [action + ':user:' + userHash]);
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [action + ':ip:' + ipHash]);
    await client.query("DELETE FROM api_action_attempts WHERE created_at < now() - interval '8 days'");
    await client.query(
      'INSERT INTO api_action_attempts(action,user_hash,ip_hash) VALUES($1,$2,$3)',
      [action, userHash, ipHash]
    );

    const result = await client.query<{
      user_count: number;
      ip_count: number;
      user_oldest: Date | null;
      ip_oldest: Date | null;
    }>(
      `SELECT
         count(*) FILTER (WHERE user_hash=$2 AND created_at > now() - ($4::int * interval '1 second'))::int AS user_count,
         count(*) FILTER (WHERE ip_hash=$3 AND created_at > now() - ($5::int * interval '1 second'))::int AS ip_count,
         min(created_at) FILTER (WHERE user_hash=$2 AND created_at > now() - ($4::int * interval '1 second')) AS user_oldest,
         min(created_at) FILTER (WHERE ip_hash=$3 AND created_at > now() - ($5::int * interval '1 second')) AS ip_oldest
       FROM api_action_attempts WHERE action=$1 AND (user_hash=$2 OR ip_hash=$3)`,
      [action, userHash, ipHash, policy.userWindowSeconds, policy.ipWindowSeconds]
    );
    const row = result.rows[0];
    const waits: Array<{ seconds: number; scope: 'account' | 'ip' }> = [];
    if (row && row.user_count > policy.userLimit && row.user_oldest) {
      waits.push({
        seconds: Math.ceil((row.user_oldest.getTime() + policy.userWindowSeconds * 1000 - Date.now()) / 1000),
        scope: 'account'
      });
    }
    if (row && row.ip_count > policy.ipLimit && row.ip_oldest) {
      waits.push({
        seconds: Math.ceil((row.ip_oldest.getTime() + policy.ipWindowSeconds * 1000 - Date.now()) / 1000),
        scope: 'ip'
      });
    }
    await client.query('COMMIT');
    if (!waits.length) return { allowed: true };
    const selected = waits.sort((a, b) => b.seconds - a.seconds)[0]!;
    return { allowed: false, retryAfterSeconds: Math.max(1, selected.seconds), scope: selected.scope };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}
