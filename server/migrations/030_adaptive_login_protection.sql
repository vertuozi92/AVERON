CREATE TABLE IF NOT EXISTS auth_login_attempts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,
  email_hash TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  succeeded BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS auth_login_attempts_email_created_idx ON auth_login_attempts(email_hash,created_at DESC);
CREATE INDEX IF NOT EXISTS auth_login_attempts_ip_created_idx ON auth_login_attempts(ip_hash,created_at DESC);
CREATE INDEX IF NOT EXISTS auth_login_attempts_user_created_idx ON auth_login_attempts(user_id,created_at DESC) WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS auth_login_attempts_created_idx ON auth_login_attempts(created_at);

ALTER TABLE two_factor_login_challenges
  ADD COLUMN IF NOT EXISTS attempt_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE two_factor_login_challenges DROP CONSTRAINT IF EXISTS two_factor_login_challenges_attempt_count_check;
ALTER TABLE two_factor_login_challenges ADD CONSTRAINT two_factor_login_challenges_attempt_count_check CHECK (attempt_count BETWEEN 0 AND 5);

ALTER TABLE account_security_events DROP CONSTRAINT IF EXISTS account_security_events_event_type_check;
ALTER TABLE account_security_events ADD CONSTRAINT account_security_events_event_type_check CHECK (event_type IN (
  'login_success','login_failed','login_blocked','new_device_login','password_changed','password_reset',
  'email_changed','email_verification_sent','email_verified','session_revoked','sessions_revoked_all',
  'device_trusted','device_trust_revoked','security_hold_activated','security_hold_released',
  'refresh_token_reuse','session_ip_changed','session_user_agent_changed','session_anomaly_revoked',
  'passkey_added','passkey_removed','passkey_login','recovery_codes_regenerated',
  'login_spray_detected','login_ip_rate_limited','login_2fa_failed','login_2fa_challenge_locked'
));

ALTER TABLE suspicious_activity_events DROP CONSTRAINT IF EXISTS suspicious_activity_events_signal_type_check;
ALTER TABLE suspicious_activity_events ADD CONSTRAINT suspicious_activity_events_signal_type_check CHECK (signal_type IN (
  'friend_request_burst','message_rate_limit_hit','report_submission_burst',
  'coordinated_reports_target','community_join_burst','login_attack_target','login_ip_spray'
));
ALTER TABLE suspicious_activity_events
  ADD COLUMN IF NOT EXISTS source_ip_hash TEXT;
ALTER TABLE suspicious_activity_events DROP CONSTRAINT IF EXISTS suspicious_activity_events_check;
ALTER TABLE suspicious_activity_events ADD CONSTRAINT suspicious_activity_events_check
  CHECK (actor_id IS NOT NULL OR subject_user_id IS NOT NULL OR community_id IS NOT NULL OR source_ip_hash IS NOT NULL);
CREATE INDEX IF NOT EXISTS suspicious_activity_ip_hash_idx
  ON suspicious_activity_events(source_ip_hash,created_at DESC) WHERE source_ip_hash IS NOT NULL;

