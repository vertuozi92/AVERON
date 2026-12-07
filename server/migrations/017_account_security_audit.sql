ALTER TABLE users
  ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS login_locked_until TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS account_security_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL CHECK (event_type IN (
    'login_success','login_failed','login_blocked','new_device_login',
    'password_changed','password_reset','email_changed','email_verification_sent',
    'email_verified','session_revoked'
  )),
  ip_address INET,
  user_agent TEXT,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS account_security_events_user_created_idx
  ON account_security_events(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS account_security_events_created_idx
  ON account_security_events(created_at DESC);
CREATE INDEX IF NOT EXISTS users_login_locked_until_idx
  ON users(login_locked_until) WHERE login_locked_until IS NOT NULL;
