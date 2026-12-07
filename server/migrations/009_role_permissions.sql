CREATE TABLE IF NOT EXISTS community_role_permissions (
  server_id UUID NOT NULL REFERENCES community_servers(id) ON DELETE CASCADE,
  role VARCHAR(16) NOT NULL CHECK (role IN ('admin','moderator','member')),
  permissions JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (server_id, role)
);

-- Seed explicit defaults. Owner always has every permission in application logic.
INSERT INTO community_role_permissions (server_id, role, permissions)
SELECT id, 'admin', '{"manage_server":true,"manage_channels":true,"manage_roles":true,"create_invite":true,"kick_members":true,"ban_members":true,"moderate_voice":true}'::jsonb
FROM community_servers ON CONFLICT DO NOTHING;
INSERT INTO community_role_permissions (server_id, role, permissions)
SELECT id, 'moderator', '{"manage_server":false,"manage_channels":false,"manage_roles":false,"create_invite":false,"kick_members":true,"ban_members":true,"moderate_voice":true}'::jsonb
FROM community_servers ON CONFLICT DO NOTHING;
INSERT INTO community_role_permissions (server_id, role, permissions)
SELECT id, 'member', '{"manage_server":false,"manage_channels":false,"manage_roles":false,"create_invite":false,"kick_members":false,"ban_members":false,"moderate_voice":false}'::jsonb
FROM community_servers ON CONFLICT DO NOTHING;
