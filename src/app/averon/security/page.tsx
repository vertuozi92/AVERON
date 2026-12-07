'use client';

import React, { useEffect, useState } from 'react';
import { averonSession } from '@/services/averon-session';
import { averon } from '@/services/averon';

type Session = {
  id: string;
  userAgent: string | null;
  ipAddress: string | null;
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string;
  current: boolean;
};

function deviceName(userAgent: string | null) {
  if (!userAgent) return 'Неизвестное устройство';
  const browser = /Edg\//.test(userAgent) ? 'Microsoft Edge'
    : /OPR\//.test(userAgent) ? 'Opera'
    : /Firefox\//.test(userAgent) ? 'Firefox'
    : /Chrome\//.test(userAgent) ? 'Chrome'
    : /Safari\//.test(userAgent) ? 'Safari' : 'Браузер';
  const os = /Windows/.test(userAgent) ? 'Windows'
    : /Android/.test(userAgent) ? 'Android'
    : /iPhone|iPad/.test(userAgent) ? 'iOS'
    : /Mac OS/.test(userAgent) ? 'macOS'
    : /Linux/.test(userAgent) ? 'Linux' : 'устройство';
  return browser + ' · ' + os;
}

function date(value: string | null) {
  return value ? new Date(value).toLocaleString('ru-RU') : 'Нет данных';
}

export default function SecurityPage() {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');

  async function load() {
    setError('');
    try {
      const result = await averon.sessions();
      setSessions(result);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось загрузить сеансы');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    let active = true;
    averonSession.restore().then((user) => {
      if (!user) throw new Error('Сессия завершена. Войдите снова.');
      return load();
    }).catch((reason) => active && setError(reason instanceof Error ? reason.message : 'Не удалось восстановить сессию'));
    return () => { active = false; };
  }, []);

  async function revoke(id: string) {
    setBusy(id);
    setError('');
    setMessage('');
    try {
      const result = await averon.revokeSession(id);
      if (result.current) {
        await averonSession.signOut();
        window.location.replace('/auth');
        return;
      }
      setMessage('Сеанс завершён.');
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось завершить сеанс');
    } finally {
      setBusy('');
    }
  }

  async function revokeOthers() {
    setBusy('others');
    setError('');
    setMessage('');
    try {
      const result = await averon.revokeOtherSessions();
      setMessage(`Завершено сеансов: ${result.revoked}`);
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось завершить остальные сеансы');
    } finally {
      setBusy('');
    }
  }

  return (
    <main className="min-h-screen bg-[#111318] text-[#eef0f6]">
      <header className="flex items-center justify-between border-b border-white/10 px-5 py-3">
        <a href="/averon" className="flex items-center gap-3"><span className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-[#4e70ff] to-[#9b55e8] font-black italic">AV</span><span className="font-bold tracking-[0.18em]">AVERON</span></a>
        <nav className="flex gap-2"><a href="/averon/profile" className="rounded-lg border border-white/15 px-3 py-2 text-sm text-white/70 hover:bg-white/10">Профиль</a><a href="/averon/privacy" className="rounded-lg border border-white/15 px-3 py-2 text-sm text-white/70 hover:bg-white/10">Приватность</a></nav>
      </header>
      <section className="mx-auto max-w-3xl p-5 md:p-10">
        <h1 className="text-2xl font-bold">Безопасность аккаунта</h1>
        <p className="mb-6 mt-2 text-sm text-white/45">Устройства и активные сеансы, в которых открыт твой аккаунт.</p>
        {error && <div className="mb-4 rounded-lg border border-red-400/25 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
        {message && <div className="mb-4 rounded-lg border border-emerald-400/20 bg-emerald-500/10 p-3 text-sm text-emerald-200">{message}</div>}
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/10 bg-[#171a21] p-4">
          <div><div className="font-semibold">Активные сеансы</div><div className="mt-1 text-xs text-white/40">Текущий сеанс останется открытым.</div></div>
          <button onClick={revokeOthers} disabled={loading || busy !== '' || sessions.filter((s) => !s.current).length === 0} className="rounded-lg border border-red-400/30 px-3 py-2 text-sm text-red-200 hover:bg-red-500/10 disabled:opacity-40">{busy === 'others' ? 'Завершаем…' : 'Завершить остальные'}</button>
        </div>
        {loading ? <p className="text-sm text-white/40">Загрузка сеансов…</p> : sessions.length === 0 ? <p className="text-sm text-white/40">Активных сеансов нет.</p> : (
          <div className="space-y-3">
            {sessions.map((session) => (
              <article key={session.id} className="rounded-xl border border-white/10 bg-[#171a21] p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 font-semibold">{deviceName(session.userAgent)}{session.current && <span className="rounded-full bg-[#7186ff]/15 px-2 py-0.5 text-[10px] font-semibold text-[#bdc8ff]">ЭТО УСТРОЙСТВО</span>}</div>
                    <div className="mt-2 space-y-1 text-xs text-white/45">
                      <div>IP: {session.ipAddress || 'Не определён'}</div>
                      <div>Создан: {date(session.createdAt)}</div>
                      <div>Последняя активность: {date(session.lastUsedAt)}</div>
                      <div>Истекает: {date(session.expiresAt)}</div>
                    </div>
                  </div>
                  <button onClick={() => revoke(session.id)} disabled={busy !== ''} className="rounded-lg border border-red-400/25 px-3 py-2 text-xs text-red-200 hover:bg-red-500/10 disabled:opacity-40">{busy === session.id ? 'Завершаем…' : session.current ? 'Выйти' : 'Завершить'}</button>
                </div>
              </article>
            ))}
          </div>
        )}
        <p className="mt-5 text-xs leading-5 text-white/35">После завершения сеанса обновление токена будет заблокировано сразу. Уже выданный короткоживущий токен доступа может оставаться действительным до 15 минут.</p>
      </section>
    </main>
  );
}
