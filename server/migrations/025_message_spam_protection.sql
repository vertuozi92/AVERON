CREATE TABLE IF NOT EXISTS message_send_events (
  id BIGSERIAL PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scope TEXT NOT NULL CHECK (scope IN ('dm', 'community')),
  content_hash CHAR(64),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS message_send_events_user_scope_time_idx
  ON message_send_events(user_id, scope, created_at DESC);

CREATE INDEX IF NOT EXISTS message_send_events_duplicate_idx
  ON message_send_events(user_id, scope, content_hash, created_at DESC)
  WHERE content_hash IS NOT NULL;
