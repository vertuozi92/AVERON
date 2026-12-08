import { createHmac } from 'node:crypto';
import { db } from './db.js';
import { config } from './config.js';

function digest(value: string) {
  return createHmac('sha256', config.jwtSecret).update(value, 'utf8').digest('hex');
}

/**
 * Record only failed HTTP responses. Raw IPs and paths are never persisted:
 * both are keyed HMACs. This is best-effort telemetry and never changes the
 * response that the client receives.
 */
export async function recordApiRequestAnomaly(
  ipAddress: string,
  routePath: string,
  statusCode: number
): Promise<void> {
  if (statusCode < 400 || statusCode === 401 || statusCode === 403) return;
  if (routePath === '/health' || routePath === '/health/ready') return;

  const ipHash = digest('api-ip:' + ipAddress);
  const routeHash = digest('api-route:' + routePath.slice(0, 300));
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      `INSERT INTO api_request_observations(ip_hash,route_hash,status_code,bucket_start,request_count)
       VALUES($1,$2,$3,date_trunc('minute',now()),1)
       ON CONFLICT(ip_hash,route_hash,status_code,bucket_start)
       DO UPDATE SET request_count=api_request_observations.request_count+1,last_seen_at=now()`,
      [ipHash, routeHash, statusCode]
    );
    await client.query("DELETE FROM api_request_observations WHERE bucket_start < now() - interval '2 hours'");

    const aggregate = await client.query<{
      total_count: number;
      probe_count: number;
      route_count: number;
      probe_route_count: number;
    }>(
      `SELECT
         COALESCE(SUM(request_count),0)::int AS total_count,
         COALESCE(SUM(request_count) FILTER (WHERE status_code IN (404,405)),0)::int AS probe_count,
         COUNT(DISTINCT route_hash)::int AS route_count,
         COUNT(DISTINCT route_hash) FILTER (WHERE status_code IN (404,405))::int AS probe_route_count
       FROM api_request_observations
       WHERE ip_hash=$1 AND bucket_start >= date_trunc('minute',now()) - interval '4 minutes'`,
      [ipHash]
    );
    const row = aggregate.rows[0];
    const signalType =
      row && row.probe_count >= 15 && row.probe_route_count >= 8
        ? 'api_route_probe'
        : row && row.total_count >= 40 && row.route_count >= 8
          ? 'api_error_burst'
          : null;
    if (signalType && row) {
      await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', [
        'api-anomaly:' + ipHash + ':' + signalType + ':' + Math.floor(Date.now() / 300000)
      ]);
      const bucket = Math.floor(Date.now() / 300000);
      const exists = await client.query(
        `SELECT 1 FROM suspicious_activity_events
         WHERE source_ip_hash=$1 AND signal_type=$2 AND details->>'bucket'=$3
         LIMIT 1`,
        [ipHash, signalType, String(bucket)]
      );
      if (!exists.rowCount) {
        await client.query(
          `INSERT INTO suspicious_activity_events(source_ip_hash,signal_type,risk_points,details)
           VALUES($1,$2,0,$3::jsonb)`,
          [ipHash, signalType, JSON.stringify({
            bucket,
            failedResponses5m: row.total_count,
            notFoundOrMethodErrors5m: row.probe_count,
            distinctRoutes5m: row.route_count,
            distinctProbeRoutes5m: row.probe_route_count,
            windowMinutes: 5,
            purpose: 'manual_api_abuse_review'
          })]
        );
      }
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}
