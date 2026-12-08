'use client';

import React, { useEffect, useState } from 'react';
import { averonSession } from '@/services/averon-session';
import { averon } from '@/services/averon';

type Report = {
  id: string;
  reporterUsername: string;
  targetUsername: string;
  directMessageId: string | null;
  reportedMessage: string | null;
  category: string;
  description: string;
  status: string;
  resolutionNote: string;
  createdAt: string;
};
const categories: Record<string, string> = {
  harassment: 'Травля',
  spam: 'Спам',
  impersonation: 'Выдаёт себя за другого',
  inappropriate_content: 'Недопустимый контент',
  threats: 'Угрозы',
  other: 'Другое',
};
const statuses: Record<string, string> = { open: 'Новая', reviewing: 'На проверке', resolved: 'Решена', dismissed: 'Отклонена' };

export default function PlatformReportsPage(): React.JSX.Element {
  const [reports, setReports] = useState<Report[]>([]);
  const [filter, setFilter] = useState<'all' | 'open' | 'reviewing' | 'resolved' | 'dismissed'>('open');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  async function load() {
    const rows = await averon.adminReports(filter === 'all' ? undefined : filter);
    setReports(rows);
  }
  useEffect(() => {
    let active = true;
    averonSession
      .restore()
      .then(async (restored) => {
        if (!restored) throw new Error('Сессия завершена. Войдите снова.');
        await load();
      })
      .catch((reason) => active && setError(reason instanceof Error ? reason.message : 'Нет доступа к панели модерации'))
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
    };
  }, [filter]);
  async function review(report: Report, status: 'reviewing' | 'resolved' | 'dismissed') {
    const note = status === 'reviewing' ? '' : (window.prompt('Комментарий к решению:', report.resolutionNote || '') ?? null);
    if (note === null) return;
    setBusy(report.id);
    setError('');
    setNotice('');
    try {
      await averon.reviewAdminReport(report.id, status, note);
      await load();
      setNotice('Жалоба обработана. Запись добавлена в аудит.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось обработать жалобу');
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
        <a href="/averon" className="text-sm text-white/55">
          Назад
        </a>
      </header>
      <div className="mx-auto max-w-4xl space-y-5 p-5 md:p-8">
        <div>
          <h1 className="text-2xl font-bold">Глобальная модерация</h1>
          <p className="mt-1 text-sm text-white/40">Жалобы на личные сообщения и пользователей вне сообществ.</p>
        </div>
        {error && <div className="rounded-lg border border-red-400/25 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
        {notice && <div className="rounded-lg border border-emerald-400/20 bg-emerald-500/10 p-3 text-sm text-emerald-200">{notice}</div>}
        <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="font-semibold">Жалобы на личные сообщения</h2>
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
            <p className="mt-4 rounded-lg bg-[#101218] p-4 text-sm text-white/35">Жалоб нет.</p>
          ) : (
            <div className="mt-4 space-y-3">
              {reports.map((report) => (
                <article key={report.id} className="rounded-xl border border-white/10 bg-[#101218] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-sm font-semibold">
                      {report.targetUsername}
                      <span className="font-normal text-white/40"> · жалоба от {report.reporterUsername}</span>
                    </div>
                    <span className="rounded-full bg-white/10 px-2 py-1 text-[10px]">{statuses[report.status] || report.status}</span>
                  </div>
                  <div className="mt-2 text-xs text-amber-200/80">{categories[report.category] || report.category}</div>
                  {report.description && <p className="mt-2 whitespace-pre-wrap text-sm text-white/75">Комментарий: {report.description}</p>}
                  {report.reportedMessage && (
                    <blockquote className="mt-3 whitespace-pre-wrap rounded-lg border-l-2 border-[#7186ff] bg-white/5 px-3 py-2 text-sm text-white/75">{report.reportedMessage}</blockquote>
                  )}
                  {report.directMessageId && <p className="mt-2 break-all text-[10px] text-white/30">ID личного сообщения: {report.directMessageId}</p>}
                  <div className="mt-2 text-[10px] text-white/30">{new Date(report.createdAt).toLocaleString()}</div>
                  {report.resolutionNote && <p className="mt-2 text-xs text-white/45">Решение: {report.resolutionNote}</p>}
                  <div className="mt-3 flex flex-wrap gap-2">
                    {report.status !== 'reviewing' && (
                      <button disabled={busy !== null} onClick={() => void review(report, 'reviewing')} className="rounded-lg border border-white/10 px-3 py-2 text-xs">
                        Взять на проверку
                      </button>
                    )}
                    {report.status !== 'resolved' && (
                      <button disabled={busy !== null} onClick={() => void review(report, 'resolved')} className="rounded-lg bg-[#465bd0] px-3 py-2 text-xs">
                        Решена
                      </button>
                    )}
                    {report.status !== 'dismissed' && (
                      <button disabled={busy !== null} onClick={() => void review(report, 'dismissed')} className="rounded-lg border border-red-400/20 px-3 py-2 text-xs text-red-200/80">
                        Отклонить
                      </button>
                    )}
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>
        <p className="text-xs text-white/35">Доступ только пользователям с флагом is_platform_admin. Назначение глобальных администраторов выполняется вручную в базе данных.</p>
      </div>
    </main>
  );
}
