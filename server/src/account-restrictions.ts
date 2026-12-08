import { db } from './db.js';

export async function getActiveMessagingRestriction(userId: string) {
  const result = await db.query(
    `SELECT id,reason,expires_at AS "expiresAt" FROM account_moderation_restrictions
     WHERE user_id=$1 AND restriction_type='messaging' AND revoked_at IS NULL
       AND starts_at<=now() AND expires_at>now()
     ORDER BY expires_at DESC LIMIT 1`,
    [userId]
  );
  return result.rows[0] ?? null;
}

export async function rejectRestrictedMessaging(userId: string) {
  const restriction = await getActiveMessagingRestriction(userId);
  return restriction
    ? { error: 'messaging_restricted', restrictionExpiresAt: restriction.expiresAt, reason: restriction.reason }
    : null;
}
