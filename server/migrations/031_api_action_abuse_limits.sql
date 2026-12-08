CREATE TABLE IF NOT EXISTS api_action_attempts (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  action TEXT NOT NULL,
  user_hash TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS api_action_attempts_user_action_created_idx
  ON api_action_attempts(action,user_hash,created_at DESC);
CREATE INDEX IF NOT EXISTS api_action_attempts_ip_action_created_idx
  ON api_action_attempts(action,ip_hash,created_at DESC);
CREATE INDEX IF NOT EXISTS api_action_attempts_created_idx
  ON api_action_attempts(created_at);
