CREATE TABLE IF NOT EXISTS api_request_observations (
  ip_hash TEXT NOT NULL,
  route_hash TEXT NOT NULL,
  status_code INTEGER NOT NULL CHECK (status_code BETWEEN 400 AND 599),
  bucket_start TIMESTAMPTZ NOT NULL,
  request_count INTEGER NOT NULL DEFAULT 1 CHECK (request_count > 0),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (ip_hash,route_hash,status_code,bucket_start)
);

CREATE INDEX IF NOT EXISTS api_request_observations_bucket_idx
  ON api_request_observations(bucket_start);
CREATE INDEX IF NOT EXISTS api_request_observations_ip_bucket_idx
  ON api_request_observations(ip_hash,bucket_start DESC);

ALTER TABLE suspicious_activity_events
  DROP CONSTRAINT IF EXISTS suspicious_activity_events_signal_type_check;
ALTER TABLE suspicious_activity_events
  ADD CONSTRAINT suspicious_activity_events_signal_type_check CHECK (signal_type IN (
    'friend_request_burst','message_rate_limit_hit','report_submission_burst',
    'coordinated_reports_target','community_join_burst','login_attack_target',
    'login_ip_spray','api_error_burst','api_route_probe'
  ));

CREATE INDEX IF NOT EXISTS suspicious_activity_api_review_idx
  ON suspicious_activity_events(created_at DESC)
  WHERE signal_type IN ('api_error_burst','api_route_probe') AND reviewed_at IS NULL;
