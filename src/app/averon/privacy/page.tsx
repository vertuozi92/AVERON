'use client';

import React, { useEffect, useState } from 'react';
import { averonSession } from '@/services/averon-session';
import { averon } from '@/services/averon';

type Privacy = 'everyone' | 'friends' | 'nobody';
type BlockedUser = { id: string; username: string; avatarUrl?: string | null; blockedAt: string };

const choices: Array<{ value: Privacy; title: string; description: string }> = [
  { value: 'everyone', title: 'Все пользователи', description: 'Любой пользователь AVERON может написать тебе.' },
  { value: 'friends', title: 'Только друзья', description: 'Личные сообщения доступны только взаимным друзьям.' },
  { value: 'nobody', title: 'Никто', description: 'Новые личные сообщения запрещены, даже от друзей.' },
];

export default function PrivacyPage(): React.JSX.Element {
  const [privacy, setPrivacy] = useState<Privacy>('friends');
  const [blocked, setBlocked] = useState<BlockedUser[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    let active = true;
    averonSession
      .restore()
      .then(async (restored) => {
        if (!restored) throw new Error('Сессия завершена. Войдите снова.');
        const data = await averon.privacySettings();
        if (!active) return;
        setPrivacy(data.dmPrivacy);
        setBlocked(data.blockedUsers);
      })
      .catch((reason) => active && setError(reason instanceof Error ? reason.message : 'Не удалось загрузить настройки'))
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
    };
  }, []);

  async function savePrivacy(value: Privacy) {
    setPrivacy(value);
    setSaving(true);
    setError('');
    setNotice('');
    try {
      await averon.updateDmPrivacy(value);
      setNotice('Настройки приватности сохранены.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось сохранить настройки');
    } finally {
      setSaving(false);
    }
  }

  async function unblock(user: BlockedUser) {
    setError('');
    try {
      await averon.unblockUser(user.id);
      setBlocked((items) => items.filter((item) => item.id !== user.id));
      setNotice(`Пользователь ${user.username} разблокирован.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось снять блокировку');
    }
  }

  return (
    <main className="min-h-screen bg-[#111318] text-[#eef0f6]">
      <header className="flex items-center justify-between border-b border-white/10 px-5 py-3">
        <a href="/averon" className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-[#4e70ff] to-[#9b55e8] font-black italic">AV</span>
          <span className="font-bold tracking-[0.18em]">AVERON</span>
        </a>
        <nav className="flex gap-2 text-sm">
          <a href="/averon/friends" className="rounded-lg border border-white/10 px-3 py-2 text-white/65 hover:bg-white/5">
            Друзья
          </a>
          <a href="/averon/profile" className="rounded-lg border border-white/10 px-3 py-2 text-white/65 hover:bg-white/5">
            Профиль
          </a>
        </nav>
      </header>
      <div className="mx-auto max-w-3xl p-5 md:p-10">
        <h1 className="text-2xl font-bold">Приватность</h1>
        <p className="mb-7 mt-2 text-sm text-white/40">Кто может писать тебе и кого ты заблокировал.</p>
        {error && <div className="mb-4 rounded-lg border border-red-400/25 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
        {notice && <div className="mb-4 rounded-lg border border-emerald-400/20 bg-emerald-500/10 p-3 text-sm text-emerald-200">{notice}</div>}
        {loading ? (
          <p className="text-sm text-white/40">Загрузка настроек…</p>
        ) : (
          <>
            <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
              <h2 className="mb-1 text-lg font-semibold">Кто может отправлять личные сообщения</h2>
              <p className="mb-4 text-xs text-white/40">Настройка применяется на сервере и действует для обычного чата и вложений.</p>
              <div className="space-y-2">
                {choices.map((choice) => (
                  <label
                    key={choice.value}
                    className={`flex cursor-pointer gap-3 rounded-xl border p-4 ${privacy === choice.value ? 'border-[#7186ff]/60 bg-[#7186ff]/10' : 'border-white/10 bg-[#101218]'}`}
                  >
                    <input
                      type="radio"
                      name="dmPrivacy"
                      value={choice.value}
                      checked={privacy === choice.value}
                      disabled={saving}
                      onChange={() => void savePrivacy(choice.value)}
                      className="mt-1 accent-[#8292ff]"
                    />
                    <span>
                      <span className="block text-sm font-semibold">{choice.title}</span>
                      <span className="mt-1 block text-xs text-white/45">{choice.description}</span>
                    </span>
                  </label>
                ))}
              </div>
              {saving && <p className="mt-3 text-xs text-white/40">Сохраняем…</p>}
            </section>
            <section className="mt-5 rounded-2xl border border-white/10 bg-[#171a21] p-5">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-semibold">Заблокированные пользователи</h2>
                <span className="rounded-full bg-white/10 px-2.5 py-1 text-xs">{blocked.length}</span>
              </div>
              <p className="mb-4 mt-1 text-xs text-white/40">Заблокированные не могут отправлять тебе сообщения или заявки в друзья. Блокировка также удаляет взаимную дружбу.</p>
              {blocked.length === 0 ? (
                <p className="rounded-lg bg-[#101218] p-4 text-sm text-white/35">Список пока пуст.</p>
              ) : (
                <div className="divide-y divide-white/5">
                  {blocked.map((item) => (
                    <div key={item.id} className="flex items-center justify-between gap-3 py-3">
                      <div className="flex min-w-0 items-center gap-3">
                        {item.avatarUrl ? (
                          <img src={item.avatarUrl} alt="" className="h-9 w-9 rounded-full object-cover" />
                        ) : (
                          <span className="flex h-9 w-9 items-center justify-center rounded-full bg-[#303957] text-sm font-bold">{item.username.slice(0, 1).toUpperCase()}</span>
                        )}
                        <span className="truncate text-sm">{item.username}</span>
                      </div>
                      <button onClick={() => void unblock(item)} className="shrink-0 rounded-lg border border-white/10 px-3 py-2 text-xs text-white/70 hover:bg-white/5">
                        Разблокировать
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </>
        )}
      </div>
    </main>
  );
}
