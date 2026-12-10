ALTER TABLE account_security_events
  ADD COLUMN IF NOT EXISTS user_deleted BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE account_security_events
  DROP CONSTRAINT IF EXISTS account_security_events_user_id_fkey;

ALTER TABLE account_security_events
  ADD CONSTRAINT account_security_events_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;

CREATE OR REPLACE FUNCTION preserve_account_security_events_on_user_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  UPDATE account_security_events
  SET user_deleted = true,
      ip_address = NULL,
      user_agent = NULL,
      details = details - ARRAY[
        'sessionId',
        'previousIp',
        'currentIp',
        'previousClient',
        'currentClient'
      ]
  WHERE user_id = OLD.id;

  RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS preserve_account_security_events_on_user_delete ON users;

CREATE TRIGGER preserve_account_security_events_on_user_delete
BEFORE DELETE ON users
FOR EACH ROW
EXECUTE FUNCTION preserve_account_security_events_on_user_delete();

ALTER TABLE account_reputation_events
  ADD COLUMN IF NOT EXISTS user_deleted BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS source_report_deleted BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE account_reputation_events
  ALTER COLUMN user_id DROP NOT NULL,
  ALTER COLUMN source_report_id DROP NOT NULL;

ALTER TABLE account_reputation_events
  DROP CONSTRAINT IF EXISTS account_reputation_events_user_id_fkey,
  DROP CONSTRAINT IF EXISTS account_reputation_events_source_report_id_fkey;

ALTER TABLE account_reputation_events
  ADD CONSTRAINT account_reputation_events_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
  ADD CONSTRAINT account_reputation_events_source_report_id_fkey
    FOREIGN KEY (source_report_id) REFERENCES user_reports(id) ON DELETE SET NULL;

CREATE OR REPLACE FUNCTION preserve_account_reputation_events_on_user_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  UPDATE account_reputation_events
  SET user_deleted = true
  WHERE user_id = OLD.id;

  RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS preserve_account_reputation_events_on_user_delete ON users;

CREATE TRIGGER preserve_account_reputation_events_on_user_delete
BEFORE DELETE ON users
FOR EACH ROW
EXECUTE FUNCTION preserve_account_reputation_events_on_user_delete();

CREATE OR REPLACE FUNCTION preserve_account_reputation_events_on_report_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  UPDATE account_reputation_events
  SET source_report_deleted = true
  WHERE source_report_id = OLD.id;

  RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS preserve_account_reputation_events_on_report_delete ON user_reports;

CREATE TRIGGER preserve_account_reputation_events_on_report_delete
BEFORE DELETE ON user_reports
FOR EACH ROW
EXECUTE FUNCTION preserve_account_reputation_events_on_report_delete();
