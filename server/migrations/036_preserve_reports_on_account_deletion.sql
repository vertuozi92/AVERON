ALTER TABLE user_reports
  ADD COLUMN IF NOT EXISTS reporter_deleted BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS target_deleted BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE user_reports
  ALTER COLUMN reporter_id DROP NOT NULL,
  ALTER COLUMN target_user_id DROP NOT NULL;

ALTER TABLE user_reports
  DROP CONSTRAINT IF EXISTS user_reports_reporter_id_fkey,
  DROP CONSTRAINT IF EXISTS user_reports_target_user_id_fkey;

ALTER TABLE user_reports
  ADD CONSTRAINT user_reports_reporter_id_fkey
    FOREIGN KEY (reporter_id) REFERENCES users(id) ON DELETE SET NULL,
  ADD CONSTRAINT user_reports_target_user_id_fkey
    FOREIGN KEY (target_user_id) REFERENCES users(id) ON DELETE SET NULL;

CREATE OR REPLACE FUNCTION preserve_user_reports_on_account_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  UPDATE user_reports
  SET reporter_deleted = CASE WHEN reporter_id = OLD.id THEN true ELSE COALESCE(reporter_deleted, false) END,
      target_deleted = CASE WHEN target_user_id = OLD.id THEN true ELSE COALESCE(target_deleted, false) END
  WHERE reporter_id = OLD.id OR target_user_id = OLD.id;

  RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS preserve_user_reports_on_account_delete ON users;

CREATE TRIGGER preserve_user_reports_on_account_delete
BEFORE DELETE ON users
FOR EACH ROW
EXECUTE FUNCTION preserve_user_reports_on_account_delete();
