CREATE TABLE IF NOT EXISTS suspicious_activity_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  actor_id UUID REFERENCES users(id) ON DELETE CASCADE,
  subject_user_id UUID REFERENCES users(id) ON DELETE CASCADE,
  community_id UUID REFERENCES community_servers(id) ON DELETE CASCADE,
  signal_type TEXT NOT NULL CHECK (signal_type IN (
    'friend_request_burst',
    'message_rate_limit_hit',
    'report_submission_burst',
    'coordinated_reports_target',
    'community_join_burst'
  )),
  risk_points INTEGER NOT NULL DEFAULT 0 CHECK (risk_points BETWEEN 0 AND 100),
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  reviewed_at TIMESTAMPTZ,
  reviewed_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (actor_id IS NOT NULL OR subject_user_id IS NOT NULL OR community_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS suspicious_activity_actor_created_idx
  ON suspicious_activity_events(actor_id, created_at DESC) WHERE actor_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS suspicious_activity_subject_created_idx
  ON suspicious_activity_events(subject_user_id, created_at DESC) WHERE subject_user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS suspicious_activity_unreviewed_idx
  ON suspicious_activity_events(created_at DESC) WHERE reviewed_at IS NULL;

CREATE INDEX IF NOT EXISTS suspicious_activity_community_created_idx
  ON suspicious_activity_events(community_id, created_at DESC) WHERE community_id IS NOT NULL;
