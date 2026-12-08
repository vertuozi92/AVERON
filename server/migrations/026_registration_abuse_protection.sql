CREATE TABLE IF NOT EXISTS registration_attempts (
  id BIGSERIAL PRIMARY KEY,
  ip_hash CHAR(64) NOT NULL,
  email_hash CHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS registration_attempts_ip_time_idx
  ON registration_attempts(ip_hash, created_at DESC);

CREATE INDEX IF NOT EXISTS registration_attempts_email_time_idx
  ON registration_attempts(email_hash, created_at DESC);

CREATE INDEX IF NOT EXISTS registration_attempts_created_at_idx
  ON registration_attempts(created_at);
