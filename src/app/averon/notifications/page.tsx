'use client';

import React, { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { averonSession } from '@/services/averon-session';
import { averon } from '@/services/averon';

type Notification = {
  id: string;
  kind: 'direct_message' | 'friend_request' | 'friend_accepted' | 'security_alert';
  title: string;
  body: string;
  resourceId?: string | null;
  createdAt: string;
  readAt?: string | null;
  actorId?: string | null;
  actorUsername?: string | null;
  actorAvatarUrl?: string | null;
};

export default function NotificationsPage(): React.JSX.Element {
  const router = useRouter();
  const [items, setItems] = useState<Notification[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function loadNotifications() {
    const result = await averon.notifications(50);
    setItems(result.notifications);
    setUnreadCount(result.unreadCount);
  }

  useEffect(() => {
    let active = true;
    let socket: ReturnType<typeof averon.socket> = null;
    averonSession
      .restore()
      .then(async (restored) => {
        if (!restored) throw new Error('Сессия завершена. Войдите снова.');
        await loadNotifications();
        socket = averon.socket();
        if (socket) {
          socket.on('averon:notification:new', (payload: { notification?: Notification }) => {
            if (!active || !payload.notification) return;
            setItems((current) => [payload.notification!, ...current.filter((item) => item.id !== payload.notification!.id)]);
            setUnreadCount((count) => count + 1);
          });
        }
      })
      .catch((reason) => active && setError(reason instanceof Error ? reason.message : 'Не удалось загрузить уведомления'))
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
      socket?.off('averon:notification:new');
    };
  }, []);

  async function markOne(item: Notification) {
    if (item.readAt) return;
    try {
      await averon.markNotificationRead(item.id);
      setItems((current) => current.map((entry) => (entry.id === item.id ? { ...entry, readAt: new Date().toISOString() } : entry)));
      setUnreadCount((count) => Math.max(0, count - 1));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось отметить уведомление');
    }
  }

  async function markAll() {
    setBusy(true);
    setError('');
    try {
      await averon.markAllNotificationsRead();
      const now = new Date().toISOString();
      setItems((current) => current.map((item) => ({ ...item, readAt: item.readAt || now })));
      setUnreadCount(0);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось отметить уведомления');
    } finally {
      setBusy(false);
    }
  }

  function openNotification(item: Notification) {
    void markOne(item);
    router.push(item.kind === 'security_alert' ? '/averon/admin/security' : '/averon/friends');
  }

  return (
    <main className="min-h-screen bg-[#111318] text-[#eef0f6]">
      <header className="flex items-center justify-between border-b border-white/10 px-5 py-3">
        <a href="/averon" className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-[#4e70ff] to-[#9b55e8] font-black italic">AV</span>
          <span className="font-bold tracking-[0.18em]">AVERON</span>
        </a>
        <a href="/averon/friends" className="rounded-lg border border-white/15 px-3 py-2 text-sm text-white/70 hover:bg-white/10">
          Друзья
        </a>
      </header>
      <section className="mx-auto max-w-3xl p-5 md:p-10">
        <div className="mb-6 flex items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold">Уведомления</h1>
            <p className="mt-1 text-sm text-white/40">{unreadCount ? unreadCount + ' непрочитанных' : 'Всё просмотрено'}</p>
          </div>
          <button onClick={() => void markAll()} disabled={!unreadCount || busy} className="rounded-lg border border-white/15 px-3 py-2 text-xs text-white/65 hover:bg-white/10 disabled:opacity-30">
            {busy ? 'Обрабатываем…' : 'Прочитать все'}
          </button>
        </div>
        {error && <div className="mb-4 rounded-lg border border-red-400/25 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
        {loading ? (
          <p className="text-sm text-white/40">Загрузка…</p>
        ) : items.length === 0 ? (
          <div className="rounded-2xl border border-white/10 bg-[#171a21] p-10 text-center">
            <div className="text-3xl">♧</div>
            <div className="mt-3 font-semibold">Пока тихо</div>
            <p className="mt-1 text-sm text-white/40">Новые сообщения и заявки появятся здесь.</p>
          </div>
        ) : (
          <div className="overflow-hidden rounded-2xl border border-white/10 bg-[#171a21]">
            {items.map((item) => (
              <button
                key={item.id}
                onClick={() => openNotification(item)}
                className={`flex w-full items-start gap-3 border-b border-white/[0.06] p-4 text-left last:border-0 hover:bg-white/[0.04] ${item.readAt ? 'opacity-65' : 'bg-[#7186ff]/[0.06]'}`}
              >
                {item.actorAvatarUrl ? (
                  <img src={item.actorAvatarUrl} alt="" className="h-10 w-10 shrink-0 rounded-full object-cover" />
                ) : (
                  <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-[#4058a8] to-[#7544a1] font-bold">
                    {(item.actorUsername || 'A').slice(0, 1).toUpperCase()}
                  </span>
                )}
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-2">
                    <strong className="text-sm">{item.title}</strong>
                    {!item.readAt && <span className="h-2 w-2 rounded-full bg-[#8194ff]" />}
                  </span>
                  <span className="mt-1 block text-sm text-white/60">
                    {item.kind === 'security_alert'
                      ? item.body
                      : item.body + (item.kind === 'direct_message' ? ' отправил(а) тебе сообщение' : item.kind === 'friend_request' ? ' хочет добавить тебя в друзья' : ' теперь у тебя в друзьях')}
                  </span>
                  <span className="mt-2 block text-[11px] text-white/30">{new Date(item.createdAt).toLocaleString()}</span>
                </span>
              </button>
            ))}
          </div>
        )}
      </section>
    </main>
  );
}
