import { createHmac } from 'node:crypto';
import { db } from './db.js';
import { config } from './config.js';

function digest(value: string) {
  return createHmac('sha256', config.jwtSecret).update(value).digest('hex');
}

export type LoginAttemptResult = {
  accountFailures: number;
  accountSourceIps: number;
  ipAttempts: number;
  ipDistinctEmails: number;
  accountAttack: boolean;
  accountAttackNewEvent: boolean;
  ipSpray: boolean;
  ipSprayNewEvent: boolean;
};

/** Shared login telemetry. Raw email and IP are never stored. */
export async function recordAuthLoginAttempt(
  email: string,
  ipAddress: string,
  userId: string | null,
  succeeded: boolean
): Promise<LoginAttemptResult> {
  const emailHash = digest(email.trim().toLowerCase());
  const ipHash = digest(ipAddress || 'unknown');
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    // All login requests acquire locks in the same order: account key, then network key.
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', ['login-email:' + emailHash]);
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', ['login-ip:' + ipHash]);
    await client.query(
      'INSERT INTO auth_login_attempts(user_id,email_hash,ip_hash,succeeded) VALUES($1,$2,$3,$4)',
      [userId,emailHash,ipHash,succeeded]
    );
    await client.query("DELETE FROM auth_login_attempts WHERE created_at < now()-interval '8 days'");
    const account = await client.query<{ failures:number; source_ips:number }>(
      "SELECT count(*) FILTER (WHERE NOT succeeded)::int AS failures,count(DISTINCT ip_hash) FILTER (WHERE NOT succeeded)::int AS source_ips FROM auth_login_attempts WHERE email_hash=$1 AND created_at>now()-interval '15 minutes'",
      [emailHash]
    );
    const network = await client.query<{ attempts:number; distinct_emails:number }>(
      "SELECT count(*) FILTER (WHERE NOT succeeded)::int AS attempts,count(DISTINCT email_hash) FILTER (WHERE NOT succeeded)::int AS distinct_emails FROM auth_login_attempts WHERE ip_hash=$1 AND created_at>now()-interval '15 minutes'",
      [ipHash]
    );
    const accountFailures=account.rows[0]?.failures ?? 0;
    const accountSourceIps=account.rows[0]?.source_ips ?? 0;
    const ipAttempts=network.rows[0]?.attempts ?? 0;
    const ipDistinctEmails=network.rows[0]?.distinct_emails ?? 0;
    const accountAttack=!succeeded && accountFailures>=5 && accountSourceIps>=3;
    const ipSpray=!succeeded && ipAttempts>=10 && ipDistinctEmails>=5;
    let accountAttackNewEvent=false;
    let ipSprayNewEvent=false;
    if(accountAttack && userId){
      await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',['login-target-event:'+userId]);
      const exists=await client.query(
        "SELECT 1 FROM suspicious_activity_events WHERE subject_user_id=$1 AND signal_type='login_attack_target' AND created_at>now()-interval '1 hour' LIMIT 1",
        [userId]
      );
      if(!exists.rowCount) {
        await client.query(
          "INSERT INTO suspicious_activity_events(subject_user_id,signal_type,risk_points,details) VALUES($1,'login_attack_target',0,$2::jsonb)",
          [userId,JSON.stringify({failedAttempts:accountFailures,distinctSourceNetworks:accountSourceIps,windowMinutes:15,purpose:'protective_review'})]
        );
        await client.query(
          "INSERT INTO account_security_events(user_id,event_type,details) VALUES($1,'login_spray_detected',$2::jsonb)",
          [userId,JSON.stringify({failedAttempts:accountFailures,distinctSourceNetworks:accountSourceIps,windowMinutes:15})]
        );
        accountAttackNewEvent=true;
      }
    }
    if(ipSpray){
      await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',['login-ip-event:'+ipHash]);
      const exists=await client.query(
        "SELECT 1 FROM suspicious_activity_events WHERE source_ip_hash=$1 AND signal_type='login_ip_spray' AND created_at>now()-interval '1 hour' LIMIT 1",
        [ipHash]
      );
      if(!exists.rowCount) {
        await client.query(
          "INSERT INTO suspicious_activity_events(source_ip_hash,signal_type,risk_points,details) VALUES($1,'login_ip_spray',0,$2::jsonb)",
          [ipHash,JSON.stringify({attempts:ipAttempts,distinctAccountIdentifiers:ipDistinctEmails,windowMinutes:15,purpose:'network_abuse_review'})]
        );
        ipSprayNewEvent=true;
      }
    }
    await client.query('COMMIT');
    return {accountFailures,accountSourceIps,ipAttempts,ipDistinctEmails,accountAttack,accountAttackNewEvent,ipSpray,ipSprayNewEvent};
  } catch(error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}
