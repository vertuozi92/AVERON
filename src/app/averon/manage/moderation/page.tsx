'use client';

import React, { useEffect, useState } from 'react';
import { averonSession } from '@/services/averon-session';
import { averon } from '@/services/averon';

type Report = {
  id: string;
  reporterId: string;
  reporterUsername: string;
  targetUserId: string;
  targetUsername: string;
  category: string;
  description: string;
  reportedMessage: string | null;
  status: string;
  resolutionNote: string;
  createdAt: string;
  communityMessageId?: string | null;
};
type AuditEntry = {
  id: string;
  actorId: string | null;
  actorUsername: string | null;
  targetUserId: string | null;
  targetUsername: string | null;
  action: string;
  details: Record<string, unknown>;
  createdAt: string;
};
const statusLabel: Record<string, string> = { open: 'Новая', reviewing: 'На проверке', resolved: 'Решена', dismissed: 'Отклонена' };
const categoryLabel: Record<string, string> = {
  harassment: 'Домогательства / травля',
  spam: 'Спам',
  impersonation: 'Выдаёт себя за другого',
  inappropriate_content: 'Недопустимый контент',
  threats: 'Угрозы',
  other: 'Другое',
};
const actionLabel: Record<string, string> = {
  report_reviewed: 'Рассмотрена жалоба',
  member_role_changed: 'Изменена роль',
  member_kicked: 'Участник исключён',
  member_banned: 'Участник заблокирован',
  member_unbanned: 'Блокировка снята',
  ownership_transferred: 'Передано владение',
  role_permissions_changed: 'Изменены разрешения',
  server_settings_changed: 'Изменены настройки сообщества',
  channel_created: 'Создан канал',
  channel_updated: 'Изменён канал',
  channel_deleted: 'Удалён канал',
  invite_created: 'Создано приглашение',
};

export default function ModerationPage(): React.JSX.Element {
  const [serverId, setServerId] = useState('');

  useEffect(() => {
    setServerId(new URLSearchParams(window.location.search).get('serverId') || '');
  }, []);
  const [reports, setReports] = useState<Report[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [filter, setFilter] = useState<'all' | 'open' | 'reviewing' | 'resolved' | 'dismissed'>('open');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  async function load() {
    const [nextReports, nextAudit] = await Promise.all([averon.serverReports(serverId, filter === 'all' ? undefined : filter), averon.serverAuditLog(serverId, 100)]);
    setReports(nextReports);
    setAudit(nextAudit);
  }

  useEffect(() => {
    if (!serverId) return;
    let active = true;
    averonSession
      .restore()
      .then(async (restored) => {
        if (!restored) throw new Error('Сессия завершена. Войдите снова.');
        await load();
      })
      .catch((reason) => active && setError(reason instanceof Error ? reason.message : 'Не удалось загрузить модерацию'))
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
    };
  }, [serverId, filter]);

  async function review(report: Report, status: 'reviewing' | 'resolved' | 'dismissed') {
    const note = status === 'resolved' || status === 'dismissed' ? (window.prompt('Комментарий к решению (необязательно):', report.resolutionNote || '') ?? null) : '';
    if (note === null) return;
    setBusy(report.id);
    setError('');
    setNotice('');
    try {
      await averon.reviewServerReport(serverId, report.id, status, note);
      await load();
      setNotice('Статус жалобы обновлён, действие записано в журнал.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось обновить жалобу');
    } finally {
      setBusy(null);
    }
  }

  return (
    <main className="min-h-screen bg-[#111318] text-[#eef0f6]">
      <header className="flex items-center justify-between border-b border-white/10 px-5 py-3">
        <a href="/averon" className="font-bold tracking-[0.18em]">
          AVERON
        </a>
        <a href={`/averon/manage?serverId=${encodeURIComponent(serverId)}`} className="rounded-lg border border-white/10 px-3 py-2 text-sm text-white/65">
          Назад к управлению
        </a>
      </header>
      <div className="mx-auto max-w-5xl space-y-6 p-5 md:p-8">
        <div>
          <h1 className="text-2xl font-bold">Модерация и безопасность</h1>
          <p className="mt-1 text-sm text-white/40">Жалобы на участников и история действий администрации.</p>
        </div>
        {error && <div className="rounded-lg border border-red-400/25 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
        {notice && <div className="rounded-lg border border-emerald-400/20 bg-emerald-500/10 p-3 text-sm text-emerald-200">{notice}</div>}
        <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold">Жалобы</h2>
              <p className="mt-1 text-xs text-white/40">Сообщения и участники, на которых пожаловались в этом сообществе.</p>
            </div>
            <select value={filter} onChange={(e) => setFilter(e.target.value as typeof filter)} className="rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-xs">
              <option value="open">Новые</option>
              <option value="reviewing">На проверке</option>
              <option value="resolved">Решённые</option>
              <option value="dismissed">Отклонённые</option>
              <option value="all">Все</option>
            </select>
          </div>
          {loading ? (
            <p className="mt-4 text-sm text-white/40">Загрузка…</p>
          ) : reports.length === 0 ? (
            <p className="mt-4 rounded-lg bg-[#101218] p-4 text-sm text-white/35">Жалоб по этому фильтру нет.</p>
          ) : (
            <div className="mt-4 space-y-3">
              {reports.map((report) => (
                <article key={report.id} className="rounded-xl border border-white/10 bg-[#101218] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-sm font-semibold">
                      {report.targetUsername} <span className="font-normal text-white/35">· жалоба от {report.reporterUsername}</span>
                    </div>
                    <span className="rounded-full bg-white/10 px-2.5 py-1 text-[10px] text-white/65">{statusLabel[report.status] || report.status}</span>
                  </div>
                  <div className="mt-2 text-xs text-amber-200/80">{categoryLabel[report.category] || report.category}</div>
                  {report.description && <p className="mt-2 whitespace-pre-wrap text-sm text-white/75">Комментарий: {report.description}</p>}
                  {report.reportedMessage && (
                    <blockquote className="mt-3 whitespace-pre-wrap rounded-lg border-l-2 border-[#7186ff] bg-white/5 px-3 py-2 text-sm text-white/75">{report.reportedMessage}</blockquote>
                  )}
                  {report.communityMessageId && <p className="mt-2 text-[10px] text-white/35">ID сообщения: {report.communityMessageId}</p>}
                  <div className="mt-2 text-[10px] text-white/30">{new Date(report.createdAt).toLocaleString()}</div>
                  {report.resolutionNote && <p className="mt-2 text-xs text-white/45">Решение: {report.resolutionNote}</p>}
                  <div className="mt-3 flex flex-wrap gap-2">
                    {report.status !== 'reviewing' && (
                      <button
                        disabled={busy !== null}
                        onClick={() => void review(report, 'reviewing')}
                        className="rounded-lg border border-white/10 px-3 py-2 text-xs text-white/70 disabled:opacity-40"
                      >
                        Взять на проверку
                      </button>
                    )}
                    {report.status !== 'resolved' && (
                      <button disabled={busy !== null} onClick={() => void review(report, 'resolved')} className="rounded-lg bg-[#465bd0] px-3 py-2 text-xs disabled:opacity-40">
                        Решена
                      </button>
                    )}
                    {report.status !== 'dismissed' && (
                      <button
                        disabled={busy !== null}
                        onClick={() => void review(report, 'dismissed')}
                        className="rounded-lg border border-red-400/20 px-3 py-2 text-xs text-red-200/80 disabled:opacity-40"
                      >
                        Отклонить
                      </button>
                    )}
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>
        <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-lg font-semibold">Журнал действий</h2>
              <p className="mt-1 text-xs text-white/40">Последние 100 действий модераторов и администраторов.</p>
            </div>
            <button onClick={() => void load()} className="rounded-lg border border-white/10 px-3 py-2 text-xs text-white/65">
              Обновить
            </button>
          </div>
          {audit.length === 0 ? (
            <p className="mt-4 text-sm text-white/35">Записей пока нет.</p>
          ) : (
            <div className="mt-4 divide-y divide-white/5">
              {audit.map((entry) => (
                <div key={entry.id} className="py-3">
                  <div className="text-sm">
                    {entry.actorUsername || 'Системный пользователь'} <span className="text-white/45">{actionLabel[entry.action] || entry.action}</span>
                    {entry.targetUsername && <span className="text-white/65"> · {entry.targetUsername}</span>}
                  </div>
                  <div className="mt-1 text-[10px] text-white/35">{new Date(entry.createdAt).toLocaleString()}</div>
                  <pre className="mt-1 overflow-x-auto whitespace-pre-wrap text-[10px] text-white/30">{JSON.stringify(entry.details, null, 2)}</pre>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </main>
  );
}
