ALTER TABLE community_bans
  ALTER COLUMN banned_by DROP NOT NULL;

ALTER TABLE community_bans
  DROP CONSTRAINT IF EXISTS community_bans_banned_by_fkey;

ALTER TABLE community_bans
  ADD CONSTRAINT community_bans_banned_by_fkey
    FOREIGN KEY (banned_by) REFERENCES users(id) ON DELETE SET NULL;
