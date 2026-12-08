'use client';

import React, { useEffect, useState } from 'react';
import { averonSession } from '@/services/averon-session';
import { averon } from '@/services/averon';

export default function InvitePage(): React.JSX.Element {
  const [message, setMessage] = useState('Проверяем приглашение…');
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    const token = new URLSearchParams(window.location.search).get('token') || '';

    if (!token) {
      setError('В ссылке отсутствует токен приглашения');
      return () => {
        active = false;
      };
    }

    (async () => {
      const user = await averonSession.restore();
      if (!user) {
        const next = `${window.location.pathname}${window.location.search}`;
        window.location.assign(`/auth?next=${encodeURIComponent(next)}`);
        return;
      }
      const result = await averon.acceptInvite(token);
      if (!active) return;
      setMessage(result.joined ? 'Вы вступили в сообщество. Перенаправляем…' : 'Не удалось вступить.');
      if (result.joined) window.setTimeout(() => window.location.assign('/averon'), 900);
    })().catch((reason) => {
      if (active) setError(reason instanceof Error ? reason.message : 'Приглашение недействительно');
    });

    return () => {
      active = false;
    };
  }, []);

  return (
    <main className="flex min-h-screen items-center justify-center bg-[#111318] p-5 text-[#eef0f6]">
      <div className="w-full max-w-md rounded-2xl border border-white/10 bg-[#171a21] p-7 text-center">
        <div className="mb-4 text-3xl font-black italic text-[#8494ff]">AV</div>
        <h1 className="text-xl font-bold">Приглашение AVERON</h1>
        <p className="mt-3 text-sm text-white/55">{error || message}</p>
        {error && (
          <a href="/averon" className="mt-5 inline-block rounded-lg bg-[#586ff0] px-4 py-2 text-sm font-semibold">
            Открыть AVERON
          </a>
        )}
      </div>
    </main>
  );
}
