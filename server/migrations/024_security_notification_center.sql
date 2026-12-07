ALTER TABLE account_security_events
  ADD COLUMN IF NOT EXISTS read_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS account_security_events_unread_idx
  ON account_security_events(user_id, created_at DESC)
  WHERE read_at IS NULL AND user_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS security_notification_preferences (
  user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  email_enabled BOOLEAN NOT NULL DEFAULT true,
  new_device BOOLEAN NOT NULL DEFAULT true,
  password_changes BOOLEAN NOT NULL DEFAULT true,
  email_changes BOOLEAN NOT NULL DEFAULT true,
  suspicious_activity BOOLEAN NOT NULL DEFAULT true,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
