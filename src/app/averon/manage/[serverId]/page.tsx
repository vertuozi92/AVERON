'use client';

import React, { useEffect, useState } from 'react';
import { useParams } from 'next/navigation';
import { averonSession } from '@/services/averon-session';
import { averon } from '@/services/averon';

type Member = { userId: string; username: string; avatarUrl?: string | null; role: string; joinedAt: string };
type Ban = { userId: string; username: string; reason: string; expiresAt: string | null; createdAt: string };

export default function CommunityManagePage() {
  const params = useParams<{ serverId: string }>();
  const serverId = params.serverId;
  const [members, setMembers] = useState<Member[]>([]);
  const [bans, setBans] = useState<Ban[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [inviteUrl, setInviteUrl] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [inviteExpiry, setInviteExpiry] = useState('168');
  const [inviteUses, setInviteUses] = useState('0');

  async function reload() {
    const [nextMembers, nextBans] = await Promise.all([averon.serverMembers(serverId), averon.serverBans(serverId)]);
    setMembers(nextMembers);
    setBans(nextBans);
  }

  useEffect(() => {
    let active = true;
    averonSession.restore().then(async (user) => {
      if (!user) throw new Error('Сессия завершена. Войдите снова.');
      const [nextMembers, nextBans] = await Promise.all([averon.serverMembers(serverId), averon.serverBans(serverId)]);
      if (active) { setMembers(nextMembers); setBans(nextBans); }
    }).catch((reason) => active && setError(reason instanceof Error ? reason.message : 'Не удалось загрузить управление'))
      .finally(() => active && setLoading(false));
    return () => { active = false; };
  }, [serverId]);

  async function run(key: string, action: () => Promise<unknown>, success: string) {
    setBusy(key); setError(''); setNotice('');
    try { await action(); await reload(); setNotice(success); }
    catch (reason) { setError(reason instanceof Error ? reason.message : 'Операция не выполнена'); }
    finally { setBusy(null); }
  }

  async function makeInvite() {
    setBusy('invite'); setError(''); setNotice('');
    try {
      const invite = await averon.createInvite(serverId, {
        expiresInHours: inviteExpiry === 'never' ? null : Number(inviteExpiry),
        maxUses: inviteUses === '0' ? null : Number(inviteUses)
      });
      const url = `${window.location.origin}/averon/invite/${invite.token}`;
      setInviteUrl(url);
      await navigator.clipboard?.writeText(url).catch(() => undefined);
      setNotice('Приглашение создано. Ссылка скопирована в буфер обмена.');
    } catch (reason) { setError(reason instanceof Error ? reason.message : 'Не удалось создать приглашение'); }
    finally { setBusy(null); }
  }

  return <main className="min-h-screen bg-[#111318] text-[#eef0f6]">
    <header className="flex items-center justify-between border-b border-white/10 px-5 py-3">
      <a href="/averon" className="font-bold tracking-[0.18em]">AVERON</a>
      <a href="/averon" className="rounded-lg border border-white/15 px-3 py-2 text-sm text-white/70">Назад к сообществам</a>
    </header>
    <div className="mx-auto max-w-4xl space-y-6 p-5 md:p-8">
      <div><h1 className="text-2xl font-bold">Управление сообществом</h1><p className="mt-1 text-sm text-white/40">Участники, роли, приглашения и блокировки.</p></div>
      {error && <div className="rounded-lg border border-red-400/25 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
      {notice && <div className="rounded-lg border border-emerald-400/20 bg-emerald-500/10 p-3 text-sm text-emerald-200">{notice}</div>}
      <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
        <div className="flex flex-wrap items-center justify-between gap-3"><div><h2 className="font-semibold">Приглашения</h2><p className="mt-1 text-xs text-white/40">Настрой срок действия и лимит использований ссылки.</p></div><button disabled={busy !== null} onClick={() => void makeInvite()} className="rounded-lg bg-[#586ff0] px-4 py-2 text-sm font-semibold disabled:opacity-40">Создать ссылку</button></div>
        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          <label className="text-xs text-white/55">Срок действия<select value={inviteExpiry} onChange={(event) => setInviteExpiry(event.target.value)} className="mt-1 w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-sm text-white"><option value="24">24 часа</option><option value="168">7 дней</option><option value="720">30 дней</option><option value="never">Без срока</option></select></label>
          <label className="text-xs text-white/55">Максимум использований<select value={inviteUses} onChange={(event) => setInviteUses(event.target.value)} className="mt-1 w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-sm text-white"><option value="0">Без лимита</option><option value="1">1 раз</option><option value="5">5 раз</option><option value="10">10 раз</option><option value="50">50 раз</option></select></label>
        </div>
        {inviteUrl && <div className="mt-4 flex flex-wrap gap-2"><input readOnly value={inviteUrl} className="min-w-0 flex-1 rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-xs"/><button onClick={() => void navigator.clipboard?.writeText(inviteUrl)} className="rounded-lg border border-white/15 px-3 py-2 text-xs">Копировать</button></div>}
      </section>
      <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
        <h2 className="mb-4 font-semibold">Участники ({members.length})</h2>
        {loading ? <p className="text-sm text-white/40">Загрузка…</p> : <div className="divide-y divide-white/5">
          {members.map((member) => <div key={member.userId} className="flex flex-wrap items-center gap-3 py-3">
            <div className="flex h-9 w-9 items-center justify-center overflow-hidden rounded-full bg-[#303957] text-sm font-bold">{member.avatarUrl ? <img src={member.avatarUrl} alt="" className="h-full w-full object-cover"/> : member.username.slice(0,1).toUpperCase()}</div>
            <div className="min-w-0 flex-1"><div className="truncate text-sm font-medium">{member.username}</div><div className="text-[10px] text-white/35">{member.role} · с {new Date(member.joinedAt).toLocaleDateString()}</div></div>
            {member.role !== 'owner' && <><select aria-label={`Роль ${member.username}`} value={member.role} onChange={(event) => void run(`role-${member.userId}`, () => averon.updateMemberRole(serverId, member.userId, event.target.value as 'admin'|'moderator'|'member'), 'Роль обновлена.')} className="rounded-lg border border-white/10 bg-[#101218] px-2 py-2 text-xs"><option value="member">Участник</option><option value="moderator">Модератор</option><option value="admin">Администратор</option></select>
            <button disabled={busy !== null} onClick={() => { if (window.confirm(`Исключить ${member.username} из сообщества?`)) void run(`kick-${member.userId}`, () => averon.kickMember(serverId, member.userId), 'Участник исключён.'); }} className="rounded-lg border border-white/10 px-3 py-2 text-xs text-white/60 disabled:opacity-40">Исключить</button>
            <button disabled={busy !== null} onClick={() => { const reason = window.prompt('Причина блокировки (необязательно):') ?? null; if (reason !== null) { const rawHours = window.prompt('Срок в часах. Оставь пустым для бессрочной блокировки:', ''); if (rawHours !== null) { const hours = rawHours.trim() ? Number(rawHours) : null; if (hours !== null && (!Number.isInteger(hours) || hours < 1 || hours > 8760)) setError('Срок должен быть целым числом от 1 до 8760 часов.'); else void run(`ban-${member.userId}`, () => averon.banMember(serverId, member.userId, reason, hours), 'Участник заблокирован.'); } } }} className="rounded-lg border border-red-400/20 px-3 py-2 text-xs text-red-200 disabled:opacity-40">Заблокировать</button></>}
          </div>)}
        </div>}
      </section>
      <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
        <h2 className="mb-4 font-semibold">Активные блокировки ({bans.length})</h2>
        {bans.length === 0 ? <p className="text-sm text-white/35">Активных блокировок нет.</p> : <div className="divide-y divide-white/5">{bans.map((ban) => <div key={ban.userId} className="flex flex-wrap items-center gap-3 py-3"><div className="min-w-0 flex-1"><div className="text-sm">{ban.username}</div><div className="text-xs text-white/35">{ban.reason || 'Причина не указана'} · {ban.expiresAt ? `до ${new Date(ban.expiresAt).toLocaleString()}` : 'навсегда'}</div></div><button disabled={busy !== null} onClick={() => void run(`unban-${ban.userId}`, () => averon.unbanMember(serverId, ban.userId), 'Блокировка снята.')} className="rounded-lg border border-white/15 px-3 py-2 text-xs disabled:opacity-40">Разблокировать</button></div>)}</div>}
      </section>
    </div>
  </main>;
}
