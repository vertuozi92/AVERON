-- Platform administrator access is managed through an audited, least-privilege workflow.
-- Initial bootstrap remains an explicit out-of-band database operation; never ship a default admin.
CREATE TABLE IF NOT EXISTS platform_admin_audit_log (
  id BIGSERIAL PRIMARY KEY,
  actor_id UUID REFERENCES users(id) ON DELETE SET NULL,
  target_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  action VARCHAR(16) NOT NULL CHECK (action IN ('granted','revoked')),
  reason VARCHAR(500) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS platform_admin_audit_created_idx
  ON platform_admin_audit_log(created_at DESC);
CREATE INDEX IF NOT EXISTS platform_admin_audit_actor_idx
  ON platform_admin_audit_log(actor_id, created_at DESC);
CREATE INDEX IF NOT EXISTS platform_admin_audit_target_idx
  ON platform_admin_audit_log(target_user_id, created_at DESC);
