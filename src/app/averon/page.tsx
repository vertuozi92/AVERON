'use client';

import React, { useEffect, useState } from 'react';
import { averonSession, type AveronSessionUser } from '@/services/averon-session';
import { averon } from '@/services/averon';

type Server = { id: string; name: string; description: string; visibility: string; role: string };

export default function AveronHomePage() {
  const [user, setUser] = useState<AveronSessionUser | null>(null);
  const [servers, setServers] = useState<Server[]>([]);
  const [loading, setLoading] = useState(true);
  const [serverName, setServerName] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    averonSession.restore().then((restored) => { if (!restored) throw new Error('Сессия завершена. Войдите снова.'); return Promise.all([averonSession.currentUser(), averon.servers()]); })
      .then(([profile, list]) => {
        if (!active) return;
        setUser(profile);
        setServers(list);
      })
      .catch((reason) => {
        if (active) setError(reason instanceof Error ? reason.message : 'Не удалось загрузить AVERON');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, []);

  async function createServer(event: React.FormEvent) {
    event.preventDefault();
    if (!serverName.trim()) return;
    try {
      const created = await averon.createServer({ name: serverName.trim(), visibility: 'public' });
      setServers((current) => [...current, { ...created, role: 'owner' }]);
      setServerName('');
      setError('');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось создать сообщество');
    }
  }

  async function logout() {
    try {
      await averonSession.signOut();
    } finally {
      window.location.replace('/auth');
    }
  }

  return (
    <main className="min-h-screen bg-[#111318] text-[#eef0f6]">
      <header className="flex items-center justify-between border-b border-white/10 px-6 py-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-[#4e70ff] to-[#9b55e8] text-lg font-black italic">AV</div>
          <div><div className="text-lg font-bold tracking-[0.18em]">AVERON</div><div className="text-xs text-white/45">Голос. Общение. Свои люди.</div></div>
        </div>
        <div className="flex items-center gap-4">
          <span className="text-sm text-white/65">{user?.username ?? 'Загрузка профиля…'}</span>
          <button onClick={logout} className="rounded-lg border border-white/15 px-4 py-2 text-sm hover:bg-white/10">Выйти</button>
        </div>
      </header>

      <div className="mx-auto grid max-w-6xl gap-6 px-6 py-10 md:grid-cols-[260px_1fr]">
        <aside className="rounded-2xl border border-white/10 bg-[#191c24] p-5">
          <div className="mb-4 text-xs font-semibold uppercase tracking-widest text-white/40">Аккаунт</div>
          <div className="mb-1 text-lg font-semibold">{user?.username ?? '—'}</div>
          <div className="break-all text-sm text-white/45">{user?.email ?? ''}</div>
          <div className="mt-5 rounded-xl bg-[#222633] p-3 text-xs text-white/55">Независимый сервер AVERON подключён. Это первая рабочая зона нового клиента.</div>
        </aside>

        <section>
          <div className="mb-6">
            <h1 className="text-2xl font-bold">Твои сообщества</h1>
            <p className="mt-1 text-sm text-white/45">Создавай свои пространства или подключайся к существующим.</p>
          </div>
          {error && <div className="mb-4 rounded-xl border border-red-400/30 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
          {loading ? <div className="text-sm text-white/45">Загружаем сообщества…</div> : (
            <div className="grid gap-3 sm:grid-cols-2">
              {servers.map((server) => (
                <article key={server.id} className="rounded-2xl border border-white/10 bg-[#191c24] p-5">
                  <div className="font-semibold">{server.name}</div>
                  <p className="mt-2 text-sm text-white/45">{server.description || 'Пока без описания'}</p>
                  <div className="mt-4 text-xs uppercase tracking-wider text-[#8d9cff]">{server.role}</div>
                </article>
              ))}
              {servers.length === 0 && <div className="rounded-2xl border border-dashed border-white/15 p-8 text-sm text-white/45">Пока здесь пусто. Создай первое сообщество.</div>}
            </div>
          )}
          <form onSubmit={createServer} className="mt-6 flex flex-col gap-3 rounded-2xl border border-white/10 bg-[#191c24] p-5 sm:flex-row">
            <input value={serverName} onChange={(event) => setServerName(event.target.value)} placeholder="Название сообщества" maxLength={64} className="min-w-0 flex-1 rounded-lg border border-white/10 bg-[#111318] px-4 py-3 outline-none focus:border-[#7186ff]" />
            <button disabled={!serverName.trim()} className="rounded-lg bg-gradient-to-r from-[#4e70ff] to-[#8659e8] px-5 py-3 font-semibold disabled:opacity-40">Создать</button>
          </form>
        </section>
      </div>
    </main>
  );
}
