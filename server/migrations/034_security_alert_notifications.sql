-- Fan out newly detected security signals to every active platform administrator.
-- Notifications contain no raw IP, email, user agent, or signal details.
ALTER TABLE notifications DROP CONSTRAINT IF EXISTS notifications_kind_check;
ALTER TABLE notifications ADD CONSTRAINT notifications_kind_check
  CHECK (kind IN ('direct_message','friend_request','friend_accepted','security_alert'));

CREATE UNIQUE INDEX IF NOT EXISTS notifications_security_alert_unique_idx
  ON notifications(user_id,kind,resource_id)
  WHERE kind='security_alert' AND resource_id IS NOT NULL;

CREATE OR REPLACE FUNCTION notify_platform_admin_of_security_signal()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  alert_title TEXT;
BEGIN
  alert_title := CASE NEW.signal_type
    WHEN 'login_attack_target' THEN 'Подозрительные попытки входа'
    WHEN 'login_ip_spray' THEN 'Возможная атака перебором аккаунтов'
    WHEN 'api_route_probe' THEN 'Обнаружено сканирование API'
    WHEN 'api_error_burst' THEN 'Аномальный всплеск ошибок API'
    WHEN 'community_join_burst' THEN 'Возможный рейд сообщества'
    WHEN 'coordinated_reports_target' THEN 'Подозрительная координация жалоб'
    WHEN 'friend_request_burst' THEN 'Всплеск заявок в друзья'
    WHEN 'message_rate_limit_hit' THEN 'Аномальная активность сообщений'
    WHEN 'report_submission_burst' THEN 'Всплеск пользовательских жалоб'
    ELSE 'Новое событие безопасности'
  END;

  INSERT INTO notifications(user_id,kind,title,body,resource_id)
  SELECT u.id,'security_alert',alert_title,
         'Система обнаружила подозрительную активность. Требуется ручная проверка.',
         NEW.id
  FROM users u
  WHERE u.is_platform_admin = true
  ON CONFLICT (user_id,kind,resource_id)
    WHERE kind='security_alert' AND resource_id IS NOT NULL
  DO NOTHING;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS suspicious_activity_admin_alert ON suspicious_activity_events;
CREATE TRIGGER suspicious_activity_admin_alert
AFTER INSERT ON suspicious_activity_events
FOR EACH ROW
EXECUTE FUNCTION notify_platform_admin_of_security_signal();
