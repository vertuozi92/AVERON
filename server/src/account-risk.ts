import { db } from './db.js';

export type RiskSignalDetails = Record<string, string | number | boolean | null>;

/** Records a throttled, explainable signal. Risk points prioritize review; they never punish automatically. */
export async function recordRiskSignal(
  actorId: string,
  signalType: string,
  riskPoints: number,
  details: RiskSignalDetails = {}
): Promise<void> {
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
      [`account-risk:${actorId}:${signalType}`]
    );
    const recent = await client.query(
      `SELECT 1 FROM suspicious_activity_events
       WHERE actor_id=$1 AND signal_type=$2 AND created_at > now()-interval '1 hour'
       LIMIT 1`,
      [actorId, signalType]
    );
    if (!recent.rowCount) {
      await client.query(
        `INSERT INTO suspicious_activity_events(actor_id,signal_type,risk_points,details)
         VALUES($1,$2,$3,$4::jsonb)`,
        [actorId, signalType, Math.max(0, Math.min(100, riskPoints)), JSON.stringify(details)]
      );
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

/** A report burst against one person is recorded as a protective review signal, not target guilt. */
export async function recordCoordinatedReportSignal(targetUserId: string, distinctReporters: number): Promise<void> {
  if (distinctReporters < 5) return;
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', ['report-target-risk:' + targetUserId]);
    const recent = await client.query("SELECT 1 FROM suspicious_activity_events WHERE subject_user_id=$1 AND signal_type='coordinated_reports_target' AND created_at > now()-interval '1 hour' LIMIT 1", [targetUserId]);
    if (!recent.rowCount) {
      await client.query("INSERT INTO suspicious_activity_events(subject_user_id,signal_type,risk_points,details) VALUES($1,'coordinated_reports_target',0,$2::jsonb)", [targetUserId, JSON.stringify({ distinctReporters, windowMinutes: 15, purpose: 'protective_review' })]);
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

/** Detects a join raid against a community without penalizing members or the community. */
export async function recordCommunityJoinSignal(serverId: string, recentJoins: number): Promise<void> {
  if (recentJoins < 10) return;
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
      [`community-risk:${serverId}:join-burst`]
    );
    const recent = await client.query(
      `SELECT 1 FROM suspicious_activity_events
       WHERE community_id=$1 AND signal_type='community_join_burst'
         AND created_at>now()-interval '30 minutes' LIMIT 1`,
      [serverId]
    );
    if (!recent.rowCount) {
      await client.query(
        `INSERT INTO suspicious_activity_events(community_id,signal_type,risk_points,details)
         VALUES($1,'community_join_burst',0,$2::jsonb)`,
        [serverId, JSON.stringify({ joinsInLastTenMinutes: recentJoins, purpose: 'protective_review' })]
      );
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}
