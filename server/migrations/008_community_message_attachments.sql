CREATE TABLE IF NOT EXISTS community_message_attachments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  message_id UUID REFERENCES community_messages(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES community_servers(id) ON DELETE CASCADE,
  channel_id UUID NOT NULL REFERENCES community_channels(id) ON DELETE CASCADE,
  uploader_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  storage_key VARCHAR(80) NOT NULL UNIQUE,
  original_name VARCHAR(255) NOT NULL,
  mime_type VARCHAR(100) NOT NULL,
  size_bytes BIGINT NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 10485760),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS community_message_attachments_message_idx ON community_message_attachments(message_id);
CREATE INDEX IF NOT EXISTS community_message_attachments_pending_idx ON community_message_attachments(uploader_id, channel_id, created_at) WHERE message_id IS NULL;
