-- Device/session metadata for account security.
ALTER TABLE refresh_sessions
  ADD COLUMN IF NOT EXISTS user_agent TEXT,
  ADD COLUMN IF NOT EXISTS ip_address INET,
  ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;

UPDATE refresh_sessions SET last_used_at = created_at WHERE last_used_at IS NULL;

CREATE INDEX IF NOT EXISTS refresh_sessions_active_user_idx
  ON refresh_sessions(user_id, last_used_at DESC)
  WHERE revoked_at IS NULL;
