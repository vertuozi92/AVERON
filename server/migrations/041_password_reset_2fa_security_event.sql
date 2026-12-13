ALTER TABLE account_security_events
  DROP CONSTRAINT IF EXISTS account_security_events_event_type_check;

ALTER TABLE account_security_events
  ADD CONSTRAINT account_security_events_event_type_check
  CHECK (event_type IN (
    'login_success','login_failed','login_blocked','new_device_login',
    'password_changed','password_reset','password_reset_2fa_failed',
    'email_changed','email_verification_sent','email_verified','session_revoked'
  ));
