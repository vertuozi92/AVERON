ALTER TABLE users
  ADD COLUMN IF NOT EXISTS avatar_url TEXT,
  ADD COLUMN IF NOT EXISTS status VARCHAR(16) NOT NULL DEFAULT 'online'
    CHECK (status IN ('online', 'away', 'busy', 'offline')),
  ADD COLUMN IF NOT EXISTS bio VARCHAR(160) NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS users_username_search_idx ON users (username_normalized);
