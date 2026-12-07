CREATE TABLE IF NOT EXISTS refresh_token_history (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id UUID NOT NULL REFERENCES refresh_sessions(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  rotated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  reuse_detected_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS refresh_token_history_session_idx
  ON refresh_token_history(session_id, rotated_at DESC);
CREATE INDEX IF NOT EXISTS refresh_token_history_rotated_idx
  ON refresh_token_history(rotated_at);

ALTER TABLE account_security_events DROP CONSTRAINT IF EXISTS account_security_events_event_type_check;
ALTER TABLE account_security_events ADD CONSTRAINT account_security_events_event_type_check CHECK (event_type IN (
  'login_success','login_failed','login_blocked','new_device_login','password_changed','password_reset',
  'email_changed','email_verification_sent','email_verified','session_revoked','sessions_revoked_all',
  'device_trusted','device_trust_revoked','security_hold_activated','security_hold_released',
  'refresh_token_reuse','session_ip_changed','session_user_agent_changed','session_anomaly_revoked'
));
