CREATE TABLE IF NOT EXISTS passkeys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id TEXT NOT NULL UNIQUE,
  public_key BYTEA NOT NULL,
  counter BIGINT NOT NULL DEFAULT 0,
  transports TEXT[] NOT NULL DEFAULT '{}',
  device_type TEXT NOT NULL DEFAULT 'singleDevice',
  backed_up BOOLEAN NOT NULL DEFAULT false,
  label TEXT NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS passkeys_user_created_idx ON passkeys(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL CHECK (purpose IN ('register','login')),
  challenge TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS webauthn_challenges_expiry_idx ON webauthn_challenges(expires_at);
ALTER TABLE account_security_events DROP CONSTRAINT IF EXISTS account_security_events_event_type_check;
ALTER TABLE account_security_events ADD CONSTRAINT account_security_events_event_type_check CHECK (event_type IN (
  'login_success','login_failed','login_blocked','new_device_login','password_changed','password_reset',
  'email_changed','email_verification_sent','email_verified','session_revoked','sessions_revoked_all',
  'device_trusted','device_trust_revoked','security_hold_activated','security_hold_released',
  'refresh_token_reuse','session_ip_changed','session_user_agent_changed','session_anomaly_revoked',
  'passkey_added','passkey_removed','passkey_login','recovery_codes_regenerated'
));
