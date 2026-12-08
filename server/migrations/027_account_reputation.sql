ALTER TABLE users
  ADD COLUMN IF NOT EXISTS reputation_score INTEGER NOT NULL DEFAULT 50
    CHECK (reputation_score BETWEEN 0 AND 100);

CREATE TABLE IF NOT EXISTS account_reputation_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  source_report_id UUID NOT NULL UNIQUE REFERENCES user_reports(id) ON DELETE CASCADE,
  actor_id UUID REFERENCES users(id) ON DELETE SET NULL,
  finding TEXT NOT NULL CHECK (finding IN ('substantiated','unsubstantiated','inconclusive')),
  delta INTEGER NOT NULL CHECK (delta BETWEEN -12 AND 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS account_reputation_events_user_created_idx
  ON account_reputation_events(user_id,created_at DESC);
