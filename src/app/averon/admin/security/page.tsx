'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { averon } from '@/services/averon';
import { averonSession } from '@/services/averon-session';

type SecurityAlert = {
  id: string;
  signalType: string;
  riskPoints: number;
  details: Record<string, unknown>;
  createdAt: string;
  reviewedAt: string | null;
  actorUsername: string | null;
  subjectUsername: string | null;
  communityName: string | null;
};

const labels: Record<string, string> = {
  login_attack_target: 'Подозрительные попытки входа',
  login_ip_spray: 'Возможный перебор аккаунтов',
  api_route_probe: 'Сканирование API',
  api_error_burst: 'Всплеск ошибок API',
  community_join_burst: 'Возможный рейд сообщества',
  coordinated_reports_target: 'Координированные жалобы',
  friend_request_burst: 'Всплеск заявок в друзья',
  message_rate_limit_hit: 'Аномальная активность сообщений',
  report_submission_burst: 'Всплеск жалоб',
};

export default function AdminSecurityPage(): React.JSX.Element {
  const [events, setEvents] = useState<SecurityAlert[]>([]);
  const [includeReviewed, setIncludeReviewed] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    averonSession
      .restore()
      .then(async (restored) => {
        if (!restored) throw new Error('Сессия завершена. Войдите снова.');
        const result = await averon.adminSecurityAlerts(100, includeReviewed);
        if (active) setEvents(result.events);
      })
      .catch((reason) => {
        if (active) setError(reason instanceof Error ? reason.message : 'Не удалось загрузить события');
      })
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
    };
  }, [includeReviewed]);

  async function markReviewed(id: string) {
    setBusyId(id);
    setError('');
    try {
      await averon.reviewSecurityAlert(id);
      setEvents((current) => current.map((event) => (event.id === id ? { ...event, reviewedAt: new Date().toISOString() } : event)));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось отметить событие');
    } finally {
      setBusyId('');
    }
  }

  const pending = events.filter((event) => !event.reviewedAt).length;

  return (
    <main className="min-h-screen bg-[#111318] text-[#eef0f6]">
      <header className="flex items-center justify-between border-b border-white/10 px-5 py-3">
        <Link href="/averon" className="font-bold tracking-[0.18em]">
          AVERON
        </Link>
        <Link href="/averon/notifications" className="rounded-lg border border-white/15 px-3 py-2 text-sm text-white/70 hover:bg-white/10">
          Уведомления
        </Link>
      </header>
      <section className="mx-auto max-w-4xl p-5 md:p-10">
        <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.2em] text-[#8fa0ff]">Панель администратора</p>
            <h1 className="mt-2 text-2xl font-bold">Мониторинг безопасности</h1>
            <p className="mt-1 text-sm text-white/45">{pending} событий ожидают проверки</p>
          </div>
          <label className="flex items-center gap-2 text-sm text-white/65">
            <input type="checkbox" checked={includeReviewed} onChange={(event) => setIncludeReviewed(event.target.checked)} />
            Показывать проверенные
          </label>
        </div>
        {error && <div className="mb-4 rounded-lg border border-red-400/25 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
        {loading ? (
          <p className="text-sm text-white/40">Загрузка событий…</p>
        ) : events.length === 0 ? (
          <div className="rounded-2xl border border-white/10 bg-[#171a21] p-10 text-center">
            <div className="font-semibold">Новых событий нет</div>
            <p className="mt-1 text-sm text-white/40">Когда система обнаружит подозрительную активность, она появится здесь.</p>
          </div>
        ) : (
          <div className="space-y-3">
            {events.map((event) => (
              <article key={event.id} className="rounded-xl border border-white/10 bg-[#171a21] p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="font-semibold">{labels[event.signalType] || 'Событие безопасности'}</h2>
                      <span className={event.reviewedAt ? 'rounded-full bg-white/10 px-2 py-1 text-[10px] text-white/50' : 'rounded-full bg-amber-400/10 px-2 py-1 text-[10px] text-amber-200'}>
                        {event.reviewedAt ? 'Проверено' : 'Требует проверки'}
                      </span>
                    </div>
                    <p className="mt-2 text-xs text-white/45">
                      {event.actorUsername ? 'Аккаунт: ' + event.actorUsername : ''}
                      {event.subjectUsername ? ' Цель: ' + event.subjectUsername : ''}
                      {event.communityName ? ' Сообщество: ' + event.communityName : ''}
                    </p>
                    <p className="mt-1 text-xs text-white/30">{new Date(event.createdAt).toLocaleString()}</p>
                  </div>
                  {!event.reviewedAt && (
                    <button
                      disabled={busyId === event.id}
                      onClick={() => void markReviewed(event.id)}
                      className="rounded-lg border border-white/15 px-3 py-2 text-xs text-white/70 hover:bg-white/10 disabled:opacity-40"
                    >
                      {busyId === event.id ? 'Сохраняем…' : 'Отметить проверенным'}
                    </button>
                  )}
                </div>
                <p className="mt-3 text-xs text-white/40">
                  Сигнал: {event.signalType} · Приоритет: {event.riskPoints}
                </p>
              </article>
            ))}
          </div>
        )}
        <p className="mt-6 text-xs text-white/30">
          Автоматические сигналы являются поводом для ручной проверки, а не доказательством нарушения. Система не применяет санкции только на основании этих событий.
        </p>
      </section>
    </main>
  );
}
