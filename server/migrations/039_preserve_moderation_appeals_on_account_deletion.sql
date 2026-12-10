ALTER TABLE account_moderation_restrictions
  ADD COLUMN IF NOT EXISTS user_deleted BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE account_moderation_restrictions
  ALTER COLUMN user_id DROP NOT NULL;

ALTER TABLE account_moderation_restrictions
  DROP CONSTRAINT IF EXISTS account_moderation_restrictions_user_id_fkey;

ALTER TABLE account_moderation_restrictions
  ADD CONSTRAINT account_moderation_restrictions_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE moderation_appeals
  ADD COLUMN IF NOT EXISTS appellant_deleted BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS restriction_deleted BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE moderation_appeals
  ALTER COLUMN appellant_id DROP NOT NULL,
  ALTER COLUMN restriction_id DROP NOT NULL;

ALTER TABLE moderation_appeals
  DROP CONSTRAINT IF EXISTS moderation_appeals_appellant_id_fkey,
  DROP CONSTRAINT IF EXISTS moderation_appeals_restriction_id_fkey;

ALTER TABLE moderation_appeals
  ADD CONSTRAINT moderation_appeals_appellant_id_fkey
    FOREIGN KEY (appellant_id) REFERENCES users(id) ON DELETE SET NULL,
  ADD CONSTRAINT moderation_appeals_restriction_id_fkey
    FOREIGN KEY (restriction_id) REFERENCES account_moderation_restrictions(id) ON DELETE SET NULL;

CREATE OR REPLACE FUNCTION preserve_moderation_history_on_user_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  UPDATE account_moderation_restrictions
  SET user_deleted = true
  WHERE user_id = OLD.id;

  UPDATE moderation_appeals
  SET appellant_deleted = true
  WHERE appellant_id = OLD.id;

  RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS preserve_moderation_history_on_user_delete ON users;

CREATE TRIGGER preserve_moderation_history_on_user_delete
BEFORE DELETE ON users
FOR EACH ROW
EXECUTE FUNCTION preserve_moderation_history_on_user_delete();

CREATE OR REPLACE FUNCTION preserve_moderation_appeals_on_restriction_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  UPDATE moderation_appeals
  SET restriction_deleted = true
  WHERE restriction_id = OLD.id;

  RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS preserve_moderation_appeals_on_restriction_delete ON account_moderation_restrictions;

CREATE TRIGGER preserve_moderation_appeals_on_restriction_delete
BEFORE DELETE ON account_moderation_restrictions
FOR EACH ROW
EXECUTE FUNCTION preserve_moderation_appeals_on_restriction_delete();
