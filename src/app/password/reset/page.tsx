'use client';

import React, { useEffect, useState } from 'react';
import { averon } from '@/services/averon';

export default function ResetPasswordPage(): React.JSX.Element {
  const [token, setToken] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    setToken(new URLSearchParams(window.location.search).get('token') || '');
  }, []);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError('');
    if (password !== confirm) {
      setError('Пароли не совпадают.');
      return;
    }
    if (!token) {
      setError('Ссылка для сброса пароля отсутствует. Запроси новую.');
      return;
    }
    setBusy(true);
    try {
      await averon.resetPassword(token, password, code.trim() || undefined);
      setDone(true);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Ссылка недействительна или устарела');
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-[#111318] px-4 text-[#eef0f6]">
      <section className="w-full max-w-md rounded-2xl border border-white/10 bg-[#171a21] p-7 shadow-2xl">
        <a href="/auth" className="text-sm text-[#aebcff] hover:text-white">
          ← Ко входу
        </a>
        <div className="mt-6 text-2xl font-bold">Новый пароль</div>
        {done ? (
          <div className="mt-4 space-y-4">
            <p className="text-sm leading-6 text-emerald-200">Пароль успешно изменён. Все старые сеансы завершены.</p>
            <a href="/auth" className="inline-block rounded-lg bg-gradient-to-r from-[#4e70ff] to-[#8659e8] px-4 py-3 text-sm font-semibold">
              Перейти ко входу
            </a>
          </div>
        ) : (
          <form onSubmit={submit} className="mt-5 space-y-3">
            <p className="text-sm text-white/45">
              Придумай новый пароль длиной не менее 12 символов. Ссылка действует 30 минут. Если в аккаунте включена 2FA, введи код приложения или одноразовый резервный код.
            </p>
            <input
              type="password"
              required
              minLength={12}
              maxLength={128}
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Новый пароль"
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
            />
            <input
              type="password"
              required
              minLength={12}
              maxLength={128}
              autoComplete="new-password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              placeholder="Повтори новый пароль"
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
            />
            <input
              value={code}
              onChange={(e) => setCode(e.target.value)}
              maxLength={32}
              autoComplete="one-time-code"
              placeholder="Код 2FA или резервный код (если включена)"
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
            />
            {error && <p className="text-sm text-red-300">{error}</p>}
            <button
              type="submit"
              disabled={busy || password.length < 12 || !confirm}
              className="w-full rounded-lg bg-gradient-to-r from-[#4e70ff] to-[#8659e8] px-4 py-3 text-sm font-semibold disabled:opacity-40"
            >
              {busy ? 'Сохраняем…' : 'Сохранить новый пароль'}
            </button>
          </form>
        )}
      </section>
    </main>
  );
}
