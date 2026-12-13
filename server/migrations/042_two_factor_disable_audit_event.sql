ALTER TABLE account_security_events
  DROP CONSTRAINT IF EXISTS account_security_events_event_type_check;

ALTER TABLE account_security_events
  ADD CONSTRAINT account_security_events_event_type_check
  CHECK (event_type IN (
    'login_success','login_failed','login_blocked','new_device_login',
    'password_changed','password_reset','password_reset_2fa_failed',
    'email_changed','email_verification_sent','email_verified','session_revoked',
    'sessions_revoked_all','device_trusted','device_trust_revoked',
    'security_hold_activated','security_hold_released','refresh_token_reuse',
    'session_ip_changed','session_user_agent_changed','session_anomaly_revoked',
    'passkey_added','passkey_removed','passkey_login','recovery_codes_regenerated',
    'login_spray_detected','login_ip_rate_limited','login_2fa_failed',
    'login_2fa_challenge_locked','two_factor_disabled'
  ));
