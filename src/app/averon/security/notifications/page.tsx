'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { averon } from '@/services/averon';
import { averonSession } from '@/services/averon-session';

type SecurityEvent = {
  id: string;
  eventType: string;
  ipAddress: string | null;
  userAgent: string | null;
  details: Record<string, unknown>;
  createdAt: string;
  readAt: string | null;
};
type Preferences = {
  emailEnabled: boolean;
  newDevice: boolean;
  passwordChanges: boolean;
  emailChanges: boolean;
  suspiciousActivity: boolean;
};

const labels: Record<string, string> = {
  login_success: 'Успешный вход',
  login_failed: 'Неудачная попытка входа',
  login_blocked: 'Вход временно заблокирован',
  new_device_login: 'Вход с нового устройства',
  password_changed: 'Пароль изменён',
  password_reset: 'Пароль восстановлен',
  email_changed: 'Адрес почты изменён',
  email_verified: 'Почта подтверждена',
  email_verification_sent: 'Отправлено письмо подтверждения',
  session_revoked: 'Сеанс завершён',
  sessions_revoked_all: 'Завершены все сеансы',
  device_trusted: 'Устройство отмечено доверенным',
  device_trust_revoked: 'Доверие к устройству отозвано',
  security_hold_activated: 'Включён режим повышенной защиты',
  security_hold_released: 'Режим повышенной защиты снят',
  refresh_token_reuse: 'Обнаружено повторное использование токена',
  session_ip_changed: 'Изменился IP-адрес сеанса',
  session_user_agent_changed: 'Изменился браузер или устройство',
  session_anomaly_revoked: 'Подозрительный сеанс автоматически завершён',
  passkey_added: 'Добавлен Passkey',
  passkey_removed: 'Удалён Passkey',
  passkey_login: 'Вход с помощью Passkey',
  recovery_codes_regenerated: 'Резервные коды перевыпущены',
  login_spray_detected: 'Обнаружена распределённая атака на вход',
  login_ip_rate_limited: 'Входы с IP временно ограничены',
  login_2fa_failed: 'Неверный код двухфакторной защиты',
  login_2fa_challenge_locked: 'Попытка входа заблокирована после неверных кодов 2FA',
};

function date(value: string) {
  return new Date(value).toLocaleString('ru-RU');
}

export default function SecurityNotificationsPage(): React.JSX.Element {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [unread, setUnread] = useState(0);
  const [preferences, setPreferences] = useState<Preferences | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');

  async function load() {
    setError('');
    try {
      const [eventResult, preferenceResult] = await Promise.all([averon.securityNotifications(75), averon.securityNotificationPreferences()]);
      setEvents(eventResult.events);
      setUnread(eventResult.unreadCount);
      setPreferences(preferenceResult.preferences);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось загрузить уведомления');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    let active = true;
    averonSession
      .restore()
      .then((user) => {
        if (!user) throw new Error('Сессия завершена. Войдите снова.');
        return load();
      })
      .catch((reason) => {
        if (active) {
          setError(reason instanceof Error ? reason.message : 'Не удалось восстановить сессию');
          setLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, []);

  async function markRead(id: string) {
    setBusy(id);
    setError('');
    try {
      await averon.markSecurityNotificationRead(id);
      setEvents((current) => current.map((event) => (event.id === id ? { ...event, readAt: new Date().toISOString() } : event)));
      setUnread((count) => Math.max(0, count - 1));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось отметить уведомление');
    } finally {
      setBusy('');
    }
  }

  async function markAllRead() {
    setBusy('all');
    setError('');
    try {
      await averon.markAllSecurityNotificationsRead();
      const now = new Date().toISOString();
      setEvents((current) => current.map((event) => ({ ...event, readAt: event.readAt || now })));
      setUnread(0);
      setMessage('Все уведомления отмечены прочитанными.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось обновить уведомления');
    } finally {
      setBusy('');
    }
  }

  async function savePreferences(next: Preferences) {
    setBusy('preferences');
    setError('');
    setMessage('');
    try {
      const result = await averon.updateSecurityNotificationPreferences(next);
      setPreferences(result.preferences);
      setMessage('Настройки уведомлений сохранены.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось сохранить настройки');
    } finally {
      setBusy('');
    }
  }

  function toggle(key: keyof Preferences, value: boolean) {
    if (!preferences) return;
    setPreferences({ ...preferences, [key]: value });
  }

  const preferenceRows: Array<{ key: keyof Preferences; title: string; description: string }> = [
    { key: 'emailEnabled', title: 'Письма безопасности', description: 'Главный переключатель отправки писем. Журнал внутри AVERON продолжит сохранять события.' },
    { key: 'newDevice', title: 'Новые устройства', description: 'Предупреждения о входе с нового устройства.' },
    { key: 'passwordChanges', title: 'Изменение пароля', description: 'Уведомления о смене и восстановлении пароля.' },
    { key: 'emailChanges', title: 'Изменение почты', description: 'Уведомления о подтверждении и смене адреса.' },
    { key: 'suspiciousActivity', title: 'Подозрительная активность', description: 'Повторное использование токена и аномалии сеанса.' },
  ];

  return (
    <main className="min-h-screen bg-[#101218] px-4 py-8 text-white">
      <div className="mx-auto max-w-4xl">
        <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
          <div>
            <Link href="/averon/security" className="text-sm text-[#aebaff] hover:text-white">
              ← Безопасность аккаунта
            </Link>
            <h1 className="mt-3 text-2xl font-bold">Центр уведомлений безопасности</h1>
            <p className="mt-1 text-sm text-white/45">Входы, изменения аккаунта и подозрительные действия.</p>
          </div>
          <div className="rounded-full border border-white/10 px-3 py-2 text-sm text-white/70">Непрочитано: {unread}</div>
        </div>

        {error && (
          <div role="alert" className="mb-4 rounded-lg border border-red-400/30 bg-red-500/10 p-3 text-sm text-red-200">
            {error}
          </div>
        )}
        {message && <div className="mb-4 rounded-lg border border-emerald-400/20 bg-emerald-500/10 p-3 text-sm text-emerald-200">{message}</div>}

        <section className="mb-6 rounded-xl border border-white/10 bg-[#171a21] p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-semibold">История событий</h2>
              <p className="mt-1 text-xs text-white/40">События хранятся в журнале, даже если отключить письма.</p>
            </div>
            <button onClick={markAllRead} disabled={busy !== '' || unread === 0} className="rounded-lg border border-[#7186ff]/40 px-3 py-2 text-sm text-[#c5ceff] disabled:opacity-40">
              {busy === 'all' ? 'Обновляем…' : 'Отметить всё прочитанным'}
            </button>
          </div>
          {loading ? (
            <p className="mt-4 text-sm text-white/40">Загрузка…</p>
          ) : events.length === 0 ? (
            <p className="mt-4 text-sm text-white/40">Событий пока нет.</p>
          ) : (
            <div className="mt-4 space-y-2">
              {events.map((event) => (
                <article key={event.id} className={`rounded-lg border p-3 ${event.readAt ? 'border-white/5 bg-black/10' : 'border-[#7186ff]/30 bg-[#7186ff]/[0.07]'}`}>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
                        {!event.readAt && <span className="h-2 w-2 rounded-full bg-[#91a2ff]" />}
                        {labels[event.eventType] || event.eventType}
                      </div>
                      <div className="mt-1 text-xs text-white/40">
                        {date(event.createdAt)} · IP: {event.ipAddress || 'не определён'}
                      </div>
                      {event.userAgent && <div className="mt-1 break-all text-xs text-white/30">{event.userAgent}</div>}
                    </div>
                    {!event.readAt && (
                      <button
                        onClick={() => markRead(event.id)}
                        disabled={busy !== ''}
                        className="rounded-md border border-white/10 px-2.5 py-1.5 text-xs text-white/70 hover:bg-white/5 disabled:opacity-40"
                      >
                        {busy === event.id ? '…' : 'Прочитано'}
                      </button>
                    )}
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>

        <section className="rounded-xl border border-white/10 bg-[#171a21] p-4">
          <h2 className="font-semibold">Настройки email-уведомлений</h2>
          <p className="mt-1 text-xs leading-5 text-white/40">Отключение писем не удаляет журнал событий и не отключает защитные проверки аккаунта.</p>
          {preferences && (
            <div className="mt-4 space-y-3">
              {preferenceRows.map((row) => (
                <label key={row.key} className="flex cursor-pointer items-start justify-between gap-4 rounded-lg bg-black/15 p-3">
                  <span>
                    <span className="block text-sm font-medium">{row.title}</span>
                    <span className="mt-1 block text-xs text-white/40">{row.description}</span>
                  </span>
                  <input type="checkbox" checked={preferences[row.key]} disabled={busy !== ''} onChange={(e) => toggle(row.key, e.target.checked)} className="mt-1 h-4 w-4 accent-[#8192ff]" />
                </label>
              ))}
              <button onClick={() => savePreferences(preferences)} disabled={busy !== ''} className="rounded-lg bg-[#7186ff] px-4 py-2.5 text-sm font-semibold text-[#101218] disabled:opacity-40">
                {busy === 'preferences' ? 'Сохраняем…' : 'Сохранить настройки'}
              </button>
            </div>
          )}
        </section>
      </div>
    </main>
  );
}
