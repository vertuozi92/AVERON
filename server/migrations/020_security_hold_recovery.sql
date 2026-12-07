ALTER TABLE users
  ADD COLUMN IF NOT EXISTS security_hold_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS security_hold_reason TEXT;

ALTER TABLE account_security_events DROP CONSTRAINT IF EXISTS account_security_events_event_type_check;
ALTER TABLE account_security_events ADD CONSTRAINT account_security_events_event_type_check CHECK (event_type IN (
  'login_success','login_failed','login_blocked','new_device_login','password_changed','password_reset',
  'email_changed','email_verification_sent','email_verified','session_revoked','sessions_revoked_all',
  'device_trusted','device_trust_revoked','security_hold_activated','security_hold_released'
));

CREATE INDEX IF NOT EXISTS users_security_hold_idx ON users(security_hold_at) WHERE security_hold_at IS NOT NULL;
