ALTER TABLE users
  ADD COLUMN IF NOT EXISTS is_platform_admin BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS user_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  reporter_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  server_id UUID REFERENCES community_servers(id) ON DELETE CASCADE,
  channel_id UUID REFERENCES community_channels(id) ON DELETE SET NULL,
  community_message_id UUID REFERENCES community_messages(id) ON DELETE SET NULL,
  direct_message_id UUID REFERENCES direct_messages(id) ON DELETE SET NULL,
  category VARCHAR(32) NOT NULL CHECK (category IN ('harassment','spam','impersonation','inappropriate_content','threats','other')),
  description VARCHAR(2000) NOT NULL DEFAULT '',
  status VARCHAR(16) NOT NULL DEFAULT 'open' CHECK (status IN ('open','reviewing','resolved','dismissed')),
  reviewed_by UUID REFERENCES users(id) ON DELETE SET NULL,
  reviewed_at TIMESTAMPTZ,
  resolution_note VARCHAR(1000) NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (target_user_id <> reporter_id),
  CHECK (num_nonnulls(community_message_id,direct_message_id) <= 1)
);

CREATE INDEX IF NOT EXISTS user_reports_server_status_idx ON user_reports(server_id,status,created_at DESC);
CREATE INDEX IF NOT EXISTS user_reports_platform_status_idx ON user_reports(status,created_at DESC) WHERE server_id IS NULL;
CREATE INDEX IF NOT EXISTS user_reports_target_idx ON user_reports(target_user_id,created_at DESC);

CREATE TABLE IF NOT EXISTS moderation_audit_log (
  id BIGSERIAL PRIMARY KEY,
  server_id UUID REFERENCES community_servers(id) ON DELETE CASCADE,
  actor_id UUID REFERENCES users(id) ON DELETE SET NULL,
  target_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  action VARCHAR(64) NOT NULL,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS moderation_audit_server_idx ON moderation_audit_log(server_id,created_at DESC);
CREATE INDEX IF NOT EXISTS moderation_audit_actor_idx ON moderation_audit_log(actor_id,created_at DESC);
