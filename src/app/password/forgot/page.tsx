'use client';

import React, { useState } from 'react';
import { averon } from '@/services/averon';

export default function ForgotPasswordPage(): React.JSX.Element {
  const [email, setEmail] = useState('');
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState('');

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await averon.requestPasswordReset(email.trim());
      setSent(true);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось отправить запрос');
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-[#111318] px-4 text-[#eef0f6]">
      <section className="w-full max-w-md rounded-2xl border border-white/10 bg-[#171a21] p-7 shadow-2xl">
        <a href="/auth" className="text-sm text-[#aebcff] hover:text-white">
          ← Назад ко входу
        </a>
        <div className="mt-6 text-2xl font-bold">Восстановление пароля</div>
        {sent ? (
          <p className="mt-4 text-sm leading-6 text-white/65">Если аккаунт с таким адресом существует, на почту отправлена ссылка для сброса пароля. Проверь входящие и папку «Спам».</p>
        ) : (
          <>
            <p className="mt-2 text-sm leading-6 text-white/45">Укажи адрес электронной почты, привязанный к аккаунту AVERON.</p>
            <form onSubmit={submit} className="mt-5 space-y-3">
              <input
                type="email"
                required
                maxLength={254}
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="Электронная почта"
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
              />
              {error && <p className="text-sm text-red-300">{error}</p>}
              <button type="submit" disabled={busy || !email.trim()} className="w-full rounded-lg bg-gradient-to-r from-[#4e70ff] to-[#8659e8] px-4 py-3 text-sm font-semibold disabled:opacity-40">
                {busy ? 'Отправляем…' : 'Отправить ссылку'}
              </button>
            </form>
          </>
        )}
      </section>
    </main>
  );
}
