CREATE TABLE IF NOT EXISTS trusted_devices (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  session_id UUID NOT NULL UNIQUE REFERENCES refresh_sessions(id) ON DELETE CASCADE,
  label TEXT NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS trusted_devices_user_last_seen_idx ON trusted_devices(user_id, last_seen_at DESC);
ALTER TABLE account_security_events DROP CONSTRAINT IF EXISTS account_security_events_event_type_check;
ALTER TABLE account_security_events ADD CONSTRAINT account_security_events_event_type_check CHECK (event_type IN (
  'login_success','login_failed','login_blocked','new_device_login','password_changed','password_reset',
  'email_changed','email_verification_sent','email_verified','session_revoked','sessions_revoked_all',
  'device_trusted','device_trust_revoked'
));
INSERT INTO trusted_devices(user_id,session_id,label)
SELECT user_id,id,COALESCE(NULLIF(left(user_agent,80),''),'Текущее устройство')
FROM refresh_sessions WHERE revoked_at IS NULL AND expires_at>now()
ON CONFLICT (session_id) DO NOTHING;