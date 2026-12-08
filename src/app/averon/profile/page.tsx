'use client';

import React, { useEffect, useState } from 'react';
import { averonSession, type AveronSessionUser } from '@/services/averon-session';
import { averon } from '@/services/averon';

export default function ProfilePage(): React.JSX.Element {
  const [user, setUser] = useState<AveronSessionUser | null>(null);
  const [username, setUsername] = useState('');
  const [bio, setBio] = useState('');
  const [avatarUrl, setAvatarUrl] = useState('');
  const [status, setStatus] = useState<'online' | 'away' | 'busy'>('online');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [uploadingAvatar, setUploadingAvatar] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    averonSession
      .restore()
      .then(async (restored) => {
        if (!restored) throw new Error('Сессия завершена. Войдите снова.');
        const profile = await averonSession.currentUser();
        if (!active) return;
        setUser(profile);
        setUsername(profile.username);
        setBio(profile.bio || '');
        setAvatarUrl(profile.avatarUrl || '');
        setStatus(profile.status === 'offline' ? 'online' : profile.status);
      })
      .catch((reason) => active && setError(reason instanceof Error ? reason.message : 'Не удалось загрузить профиль'))
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
    };
  }, []);

  async function uploadAvatar(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    if (!['image/jpeg', 'image/png', 'image/webp'].includes(file.type)) {
      setError('Выбери изображение JPEG, PNG или WebP.');
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setError('Размер аватара не должен превышать 5 МБ.');
      return;
    }
    setUploadingAvatar(true);
    setError('');
    setMessage('');
    try {
      const updated = await averon.uploadAvatar(file);
      setUser(updated);
      setAvatarUrl(updated.avatarUrl || '');
      setMessage('Аватар загружен.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось загрузить аватар');
    } finally {
      setUploadingAvatar(false);
    }
  }

  async function save(event: React.FormEvent) {
    event.preventDefault();
    setSaving(true);
    setError('');
    setMessage('');
    try {
      const updated = await averon.updateProfile({
        username: username.trim(),
        bio: bio.trim(),
        avatarUrl: avatarUrl.trim() || null,
        status,
      });
      setUser(updated);
      setUsername(updated.username);
      setMessage('Профиль сохранён.');
    } catch (reason) {
      const statusCode = reason instanceof Error ? (reason as Error & { status?: number }).status : undefined;
      setError(statusCode === 409 ? 'Это имя пользователя уже занято.' : reason instanceof Error ? reason.message : 'Не удалось сохранить профиль');
    } finally {
      setSaving(false);
    }
  }

  return (
    <main className="min-h-screen bg-[#111318] text-[#eef0f6]">
      <header className="flex items-center justify-between border-b border-white/10 px-5 py-3">
        <a href="/averon" className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-[#4e70ff] to-[#9b55e8] font-black italic">AV</span>
          <span className="font-bold tracking-[0.18em]">AVERON</span>
        </a>
        <nav className="flex gap-2">
          <a href="/averon/friends" className="rounded-lg border border-white/15 px-3 py-2 text-sm text-white/70 hover:bg-white/10">
            Друзья
          </a>
          <a href="/averon/privacy" className="rounded-lg border border-white/15 px-3 py-2 text-sm text-white/70 hover:bg-white/10">
            Приватность
          </a>
          <a href="/averon/security" className="rounded-lg border border-white/15 px-3 py-2 text-sm text-white/70 hover:bg-white/10">
            Безопасность
          </a>
        </nav>
      </header>
      <div className="mx-auto max-w-2xl p-5 md:p-10">
        <h1 className="mb-2 text-2xl font-bold">Мой профиль</h1>
        <p className="mb-7 text-sm text-white/40">Настрой имя, описание, аватар и статус присутствия.</p>
        {error && <div className="mb-4 rounded-lg border border-red-400/25 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
        {message && <div className="mb-4 rounded-lg border border-emerald-400/20 bg-emerald-500/10 p-3 text-sm text-emerald-200">{message}</div>}
        {loading ? (
          <p className="text-sm text-white/40">Загрузка профиля…</p>
        ) : (
          <form onSubmit={save} className="space-y-5 rounded-2xl border border-white/10 bg-[#171a21] p-5 md:p-7">
            <div className="flex items-center gap-4">
              {avatarUrl ? (
                <img
                  src={avatarUrl}
                  alt="Аватар профиля"
                  className="h-20 w-20 rounded-full border border-white/10 object-cover"
                  onError={(event) => {
                    event.currentTarget.style.display = 'none';
                  }}
                />
              ) : (
                <div className="flex h-20 w-20 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-[#4058a8] to-[#7544a1] text-2xl font-bold">
                  {(username || 'A').slice(0, 1).toUpperCase()}
                </div>
              )}
              <div className="min-w-0">
                <div className="font-semibold">{user?.email}</div>
                <div className="mt-1 text-xs text-white/35">ID: {user?.id}</div>
                <label className="mt-3 inline-flex cursor-pointer items-center rounded-lg border border-[#7186ff]/35 px-3 py-2 text-xs text-[#c5ceff] hover:bg-[#7186ff]/10">
                  {uploadingAvatar ? 'Загружаем…' : 'Загрузить аватар'}
                  <input type="file" accept="image/jpeg,image/png,image/webp" disabled={uploadingAvatar} onChange={uploadAvatar} className="sr-only" />
                </label>
                <div className="mt-1 text-[10px] text-white/30">JPEG, PNG или WebP · до 5 МБ</div>
              </div>
            </div>
            <label className="block space-y-2">
              <span className="text-sm text-white/65">Имя пользователя</span>
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                minLength={3}
                maxLength={32}
                pattern="[\p{L}\p{N}_-]+"
                required
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
              />
            </label>
            <label className="block space-y-2">
              <span className="text-sm text-white/65">О себе</span>
              <textarea
                value={bio}
                onChange={(e) => setBio(e.target.value)}
                maxLength={160}
                rows={3}
                placeholder="Пара слов о себе…"
                className="w-full resize-y rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
              />
              <span className="text-right text-[10px] text-white/30">{bio.length}/160</span>
            </label>
            <label className="block space-y-2">
              <span className="text-sm text-white/65">Ссылка на аватар</span>
              <input
                type="url"
                value={avatarUrl}
                onChange={(e) => setAvatarUrl(e.target.value)}
                maxLength={2048}
                placeholder="https://example.com/avatar.png"
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
              />
              <span className="text-xs text-white/30">Можно загрузить файл выше или указать внешнюю HTTPS-ссылку.</span>
            </label>
            <label className="block space-y-2">
              <span className="text-sm text-white/65">Статус</span>
              <select
                value={status}
                onChange={(e) => setStatus(e.target.value as 'online' | 'away' | 'busy')}
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
              >
                <option value="online">В сети</option>
                <option value="away">Отошёл</option>
                <option value="busy">Не беспокоить</option>
              </select>
            </label>
            <button disabled={saving} className="w-full rounded-lg bg-gradient-to-r from-[#4e70ff] to-[#8659e8] px-4 py-3 text-sm font-semibold disabled:opacity-40">
              {saving ? 'Сохраняем…' : 'Сохранить профиль'}
            </button>
          </form>
        )}
      </div>
    </main>
  );
}
