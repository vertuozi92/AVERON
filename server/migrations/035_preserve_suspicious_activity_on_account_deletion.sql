ALTER TABLE suspicious_activity_events
  ADD COLUMN IF NOT EXISTS actor_deleted BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS subject_user_deleted BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE suspicious_activity_events
  DROP CONSTRAINT IF EXISTS suspicious_activity_events_actor_id_fkey,
  DROP CONSTRAINT IF EXISTS suspicious_activity_events_subject_user_id_fkey;

ALTER TABLE suspicious_activity_events
  ADD CONSTRAINT suspicious_activity_events_actor_id_fkey
    FOREIGN KEY (actor_id) REFERENCES users(id) ON DELETE SET NULL,
  ADD CONSTRAINT suspicious_activity_events_subject_user_id_fkey
    FOREIGN KEY (subject_user_id) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE suspicious_activity_events
  DROP CONSTRAINT IF EXISTS suspicious_activity_events_check;

ALTER TABLE suspicious_activity_events
  ADD CONSTRAINT suspicious_activity_events_check
  CHECK (
    actor_id IS NOT NULL
    OR subject_user_id IS NOT NULL
    OR community_id IS NOT NULL
    OR source_ip_hash IS NOT NULL
    OR actor_deleted
    OR subject_user_deleted
  );

CREATE OR REPLACE FUNCTION preserve_suspicious_activity_on_user_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  UPDATE suspicious_activity_events
  SET actor_deleted = CASE WHEN actor_id = OLD.id THEN true ELSE COALESCE(actor_deleted, false) END,
      subject_user_deleted = CASE WHEN subject_user_id = OLD.id THEN true ELSE COALESCE(subject_user_deleted, false) END
  WHERE actor_id = OLD.id OR subject_user_id = OLD.id;

  RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS preserve_suspicious_activity_on_user_delete ON users;

CREATE TRIGGER preserve_suspicious_activity_on_user_delete
BEFORE DELETE ON users
FOR EACH ROW
EXECUTE FUNCTION preserve_suspicious_activity_on_user_delete();
