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
  await db.query(
    `INSERT INTO suspicious_activity_events(subject_user_id,signal_type,risk_points,details)
     SELECT $1,'coordinated_reports_target',0,$2::jsonb
     WHERE NOT EXISTS (
       SELECT 1 FROM suspicious_activity_events
       WHERE subject_user_id=$1 AND signal_type='coordinated_reports_target'
         AND created_at > now()-interval '1 hour'
     )`,
    [targetUserId, JSON.stringify({ distinctReporters, windowMinutes: 15, purpose: 'protective_review' })]
  );
}
