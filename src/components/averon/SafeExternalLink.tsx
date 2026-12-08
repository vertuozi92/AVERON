'use client';

import React, { useRef, useState } from 'react';
import { averon } from '@/services/averon';

type Props = {
  href: string;
  children: React.ReactNode;
  className?: string;
  title?: string;
};

export function SafeExternalLink({ href, children, className, title }: Props): React.JSX.Element {
  const [warning, setWarning] = useState<{ hostname: string | null; reasons: string[]; url: string } | null>(null);
  const [checking, setChecking] = useState(false);
  const pendingWindow = useRef<Window | null>(null);
  const [error, setError] = useState('');

  async function handleClick(event: React.MouseEvent<HTMLAnchorElement>) {
    event.preventDefault();
    setError('');
    const popup = window.open('about:blank', '_blank');
    if (!popup) {
      setError('Браузер заблокировал новую вкладку. Разреши всплывающие окна для AVERON.');
      return;
    }
    popup.opener = null;
    pendingWindow.current = popup;
    setChecking(true);
    try {
      const result = await averon.checkExternalLink(href);
      if (!result.allowed || !result.normalizedUrl) {
        popup.close();
        pendingWindow.current = null;
        setError(result.reasons.join('. ') || 'Эту ссылку нельзя открыть.');
        return;
      }
      if (result.warning) {
        setWarning({ hostname: result.hostname, reasons: result.reasons, url: result.normalizedUrl });
        return;
      }
      popup.location.href = result.normalizedUrl;
      pendingWindow.current = null;
    } catch (reason) {
      popup.close();
      pendingWindow.current = null;
      setError(reason instanceof Error ? reason.message : 'Не удалось проверить ссылку');
    } finally {
      setChecking(false);
    }
  }

  return (
    <>
      <a href={href} title={title} className={className} onClick={handleClick} aria-busy={checking}>
        {checking ? 'Проверяем ссылку…' : children}
      </a>
      {error && (
        <span role="alert" className="ml-2 text-xs text-red-300">
          {error}
        </span>
      )}
      {warning && (
        <div role="dialog" aria-modal="true" aria-labelledby="averon-link-warning-title" className="fixed inset-0 z-[10000] flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-md rounded-xl border border-amber-400/30 bg-[#171a21] p-5 text-white shadow-2xl">
            <h2 id="averon-link-warning-title" className="text-lg font-semibold text-amber-200">
              Проверь ссылку перед переходом
            </h2>
            <p className="mt-2 break-all text-sm text-white/65">{warning.hostname || warning.url}</p>
            <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-amber-100/80">
              {warning.reasons.map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>
            <p className="mt-3 text-xs leading-5 text-white/40">Эта проверка использует эвристики и не гарантирует обнаружение всех фишинговых сайтов.</p>
            <div className="mt-5 flex flex-wrap justify-end gap-2">
              <button
                onClick={() => {
                  pendingWindow.current?.close();
                  pendingWindow.current = null;
                  setWarning(null);
                }}
                className="rounded-lg border border-white/15 px-3 py-2 text-sm"
              >
                Отмена
              </button>
              <button
                onClick={() => {
                  const url = warning.url;
                  if (pendingWindow.current) pendingWindow.current.location.href = url;
                  pendingWindow.current = null;
                  setWarning(null);
                }}
                className="rounded-lg bg-amber-500 px-3 py-2 text-sm font-semibold text-black"
              >
                Всё равно открыть
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
