'use client';

import React, { useEffect, useState } from 'react';
import { averonSession } from '@/services/averon-session';
import { averon } from '@/services/averon';

type Member = { userId: string; username: string; avatarUrl?: string | null; role: string; joinedAt: string };
type Ban = { userId: string; username: string; reason: string; expiresAt: string | null; createdAt: string };
type Community = { id: string; name: string; description: string; visibility: 'public' | 'private'; role: string };
type Channel = { id: string; serverId: string; name: string; description: string; kind: 'text' | 'voice' | 'category'; position: number };
type PermissionName = 'manage_server' | 'manage_channels' | 'manage_roles' | 'create_invite' | 'kick_members' | 'ban_members' | 'moderate_voice' | 'manage_reports';
const permissionLabels: Record<PermissionName, string> = {
  manage_server: 'Изменять настройки сообщества',
  manage_channels: 'Создавать и изменять каналы',
  manage_roles: 'Управлять ролями и разрешениями',
  create_invite: 'Создавать приглашения',
  kick_members: 'Исключать участников',
  ban_members: 'Блокировать и разблокировать участников',
  moderate_voice: 'Отключать микрофоны в голосовых каналах',
  manage_reports: 'Просматривать жалобы и журнал действий',
};

export default function CommunityManagePage(): React.JSX.Element {
  const [serverId, setServerId] = useState('');

  useEffect(() => {
    setServerId(new URLSearchParams(window.location.search).get('serverId') || '');
  }, []);
  const [server, setServer] = useState<Community | null>(null);
  const [serverName, setServerName] = useState('');
  const [serverDescription, setServerDescription] = useState('');
  const [visibility, setVisibility] = useState<'public' | 'private'>('public');
  const [channels, setChannels] = useState<Channel[]>([]);
  const [newChannelName, setNewChannelName] = useState('');
  const [newChannelKind, setNewChannelKind] = useState<'text' | 'voice'>('text');
  const [members, setMembers] = useState<Member[]>([]);
  const [bans, setBans] = useState<Ban[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [inviteUrl, setInviteUrl] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [inviteExpiry, setInviteExpiry] = useState('168');
  const [inviteUses, setInviteUses] = useState('0');
  const [permissionRole, setPermissionRole] = useState<'admin' | 'moderator' | 'member'>('moderator');
  const [rolePermissions, setRolePermissions] = useState<Record<'admin' | 'moderator' | 'member', Record<PermissionName, boolean>> | null>(null);

  async function reload() {
    const [nextMembers, nextBans, nextServers, nextChannels] = await Promise.all([averon.serverMembers(serverId), averon.serverBans(serverId), averon.servers(), averon.channels(serverId)]);
    setMembers(nextMembers);
    setBans(nextBans);
    setChannels(nextChannels.sort((a, b) => a.position - b.position));
    const current = nextServers.find((item) => item.id === serverId) as Community | undefined;
    if (current) {
      setServer(current);
      setServerName(current.name);
      setServerDescription(current.description || '');
      setVisibility(current.visibility === 'private' ? 'private' : 'public');
      if (current.role === 'owner') {
        const access = await averon.rolePermissions(serverId);
        setRolePermissions(access.permissions as NonNullable<typeof rolePermissions>);
      }
    }
  }

  useEffect(() => {
    if (!serverId) return;
    let active = true;
    averonSession
      .restore()
      .then(async (user) => {
        if (!user) throw new Error('Сессия завершена. Войдите снова.');
        const [nextMembers, nextBans, nextServers, nextChannels] = await Promise.all([averon.serverMembers(serverId), averon.serverBans(serverId), averon.servers(), averon.channels(serverId)]);
        if (!active) return;
        setMembers(nextMembers);
        setBans(nextBans);
        setChannels(nextChannels.sort((a, b) => a.position - b.position));
        const current = nextServers.find((item) => item.id === serverId) as Community | undefined;
        if (!current) throw new Error('Сообщество не найдено или нет доступа.');
        setServer(current);
        setServerName(current.name);
        setServerDescription(current.description || '');
        setVisibility(current.visibility === 'private' ? 'private' : 'public');
        if (current.role === 'owner') {
          const access = await averon.rolePermissions(serverId);
          if (active) setRolePermissions(access.permissions as NonNullable<typeof rolePermissions>);
        }
      })
      .catch((reason) => active && setError(reason instanceof Error ? reason.message : 'Не удалось загрузить управление'))
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
    };
  }, [serverId]);

  async function run(key: string, action: () => Promise<unknown>, success: string) {
    setBusy(key);
    setError('');
    setNotice('');
    try {
      await action();
      await reload();
      setNotice(success);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Операция не выполнена');
    } finally {
      setBusy(null);
    }
  }

  async function saveCommunity(event: React.FormEvent) {
    event.preventDefault();
    await run(
      'community',
      async () => {
        const updated = await averon.updateServer(serverId, { name: serverName, description: serverDescription, visibility });
        setServer((current) => (current ? { ...current, ...updated, visibility: updated.visibility === 'private' ? 'private' : 'public' } : current));
      },
      'Настройки сообщества сохранены.',
    );
  }

  async function addChannel(event: React.FormEvent) {
    event.preventDefault();
    if (!newChannelName.trim()) return;
    await run(
      'channel-create',
      async () => {
        await averon.createChannel(serverId, { name: newChannelName.trim(), kind: newChannelKind, position: channels.length });
        setNewChannelName('');
      },
      'Канал создан.',
    );
  }

  async function saveChannel(channel: Channel) {
    const name = window.prompt('Название канала:', channel.name);
    if (name === null) return;
    const description = window.prompt('Описание канала:', channel.description || '');
    if (description === null) return;
    const positionRaw = window.prompt('Позиция канала (начиная с 0):', String(channel.position));
    if (positionRaw === null) return;
    const position = Number(positionRaw);
    if (!Number.isInteger(position) || position < 0 || position > 10000) {
      setError('Позиция должна быть целым числом от 0 до 10000.');
      return;
    }
    await run(`channel-${channel.id}`, () => averon.updateChannel(serverId, channel.id, { name: name.trim(), description, position }), 'Канал обновлён.');
  }

  async function removeChannel(channel: Channel) {
    if (!window.confirm(`Удалить канал «${channel.name}»? Его сообщения и вложения тоже будут удалены.`)) return;
    await run(`delete-${channel.id}`, () => averon.deleteChannel(serverId, channel.id), 'Канал удалён.');
  }

  async function savePermissions() {
    if (!rolePermissions) return;
    await run('permissions', () => averon.updateRolePermissions(serverId, permissionRole, rolePermissions[permissionRole]), 'Разрешения роли сохранены.');
  }

  async function makeInvite() {
    setBusy('invite');
    setError('');
    setNotice('');
    try {
      const invite = await averon.createInvite(serverId, {
        expiresInHours: inviteExpiry === 'never' ? null : Number(inviteExpiry),
        maxUses: inviteUses === '0' ? null : Number(inviteUses),
      });
      const url = `${window.location.origin}/averon/invite?token=${encodeURIComponent(invite.token)}`;
      setInviteUrl(url);
      await navigator.clipboard?.writeText(url).catch(() => undefined);
      setNotice('Приглашение создано. Ссылка скопирована в буфер обмена.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось создать приглашение');
    } finally {
      setBusy(null);
    }
  }

  return (
    <main className="min-h-screen bg-[#111318] text-[#eef0f6]">
      <header className="flex items-center justify-between border-b border-white/10 px-5 py-3">
        <a href="/averon" className="font-bold tracking-[0.18em]">
          AVERON
        </a>
        <a href="/averon" className="rounded-lg border border-white/15 px-3 py-2 text-sm text-white/70">
          Назад к сообществам
        </a>
      </header>
      <div className="mx-auto max-w-4xl space-y-6 p-5 md:p-8">
        <div>
          <h1 className="text-2xl font-bold">Управление сообществом</h1>
          <p className="mt-1 text-sm text-white/40">{server?.name || 'Настройки, каналы, участники и безопасность.'}</p>
        </div>
        {error && <div className="rounded-lg border border-red-400/25 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
        {notice && <div className="rounded-lg border border-emerald-400/20 bg-emerald-500/10 p-3 text-sm text-emerald-200">{notice}</div>}
        {loading ? (
          <p className="text-sm text-white/40">Загрузка управления…</p>
        ) : (
          <>
            <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
              <h2 className="font-semibold">Основные настройки</h2>
              <form onSubmit={saveCommunity} className="mt-4 space-y-3">
                <label className="block text-xs text-white/55">
                  Название
                  <input
                    value={serverName}
                    onChange={(event) => setServerName(event.target.value)}
                    minLength={2}
                    maxLength={64}
                    required
                    className="mt-1 w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-sm text-white"
                  />
                </label>
                <label className="block text-xs text-white/55">
                  Описание
                  <textarea
                    value={serverDescription}
                    onChange={(event) => setServerDescription(event.target.value)}
                    maxLength={500}
                    rows={3}
                    className="mt-1 w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-sm text-white"
                  />
                </label>
                <label className="block text-xs text-white/55">
                  Доступ
                  <select
                    value={visibility}
                    onChange={(event) => setVisibility(event.target.value as 'public' | 'private')}
                    className="mt-1 w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-sm text-white"
                  >
                    <option value="public">Публичное</option>
                    <option value="private">Приватное</option>
                  </select>
                </label>
                <button disabled={busy !== null || serverName.trim().length < 2} className="rounded-lg bg-[#586ff0] px-4 py-2 text-sm font-semibold disabled:opacity-40">
                  {busy === 'community' ? 'Сохраняем…' : 'Сохранить настройки'}
                </button>
              </form>
            </section>

            {server?.role === 'owner' && rolePermissions && (
              <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
                <h2 className="font-semibold">Разрешения ролей</h2>
                <p className="mt-1 text-xs text-white/40">Настрой действия для каждой роли. Владелец всегда сохраняет полный доступ.</p>
                <label className="mt-4 block text-xs text-white/55">
                  Роль
                  <select
                    value={permissionRole}
                    onChange={(event) => setPermissionRole(event.target.value as typeof permissionRole)}
                    className="mt-1 w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-sm text-white"
                  >
                    <option value="admin">Администратор</option>
                    <option value="moderator">Модератор</option>
                    <option value="member">Участник</option>
                  </select>
                </label>
                <div className="mt-3 grid gap-2 sm:grid-cols-2">
                  {(Object.keys(permissionLabels) as PermissionName[]).map((permission) => (
                    <label key={permission} className="flex items-center gap-3 rounded-lg border border-white/5 bg-black/10 px-3 py-2 text-xs text-white/75">
                      <input
                        type="checkbox"
                        checked={rolePermissions[permissionRole][permission]}
                        onChange={(event) =>
                          setRolePermissions((current) => (current ? { ...current, [permissionRole]: { ...current[permissionRole], [permission]: event.target.checked } } : current))
                        }
                        className="h-4 w-4 accent-[#7186ff]"
                      />
                      {permissionLabels[permission]}
                    </label>
                  ))}
                </div>
                <button disabled={busy !== null} onClick={() => void savePermissions()} className="mt-4 rounded-lg bg-[#586ff0] px-4 py-2 text-sm font-semibold disabled:opacity-40">
                  {busy === 'permissions' ? 'Сохраняем…' : 'Сохранить разрешения'}
                </button>
              </section>
            )}
            {server && (server.role === 'owner' || server.role === 'admin' || server.role === 'moderator') && (
              <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
                <h2 className="font-semibold">Безопасность и модерация</h2>
                <p className="mt-1 text-xs text-white/40">Очередь жалоб и журнал административных действий. Доступ определяется разрешением manage_reports.</p>
                <a href={`/averon/manage/moderation?serverId=${encodeURIComponent(serverId)}`} className="mt-3 inline-flex rounded-lg bg-[#465bd0] px-4 py-2 text-sm">
                  Открыть модерацию
                </a>
              </section>
            )}
            <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
              <h2 className="font-semibold">Каналы ({channels.length})</h2>
              <p className="mt-1 text-xs text-white/40">Изменение названия, описания и порядка. Удаление канала удаляет его сообщения и вложения.</p>
              <div className="mt-3 divide-y divide-white/5">
                {channels.map((channel) => (
                  <div key={channel.id} className="flex flex-wrap items-center gap-3 py-3">
                    <div className="min-w-0 flex-1">
                      <div className="text-sm">
                        <span className="mr-2 text-[#91a0ff]">{channel.kind === 'text' ? '#' : channel.kind === 'voice' ? '◖' : '▤'}</span>
                        {channel.name}
                      </div>
                      <div className="text-[10px] text-white/35">
                        {channel.kind} · позиция {channel.position}
                        {channel.description ? ` · ${channel.description}` : ''}
                      </div>
                    </div>
                    <button disabled={busy !== null} onClick={() => void saveChannel(channel)} className="rounded-lg border border-white/10 px-3 py-2 text-xs text-white/70 disabled:opacity-40">
                      Изменить
                    </button>
                    <button disabled={busy !== null} onClick={() => void removeChannel(channel)} className="rounded-lg border border-red-400/20 px-3 py-2 text-xs text-red-200 disabled:opacity-40">
                      Удалить
                    </button>
                  </div>
                ))}
                {channels.length === 0 && <p className="py-3 text-sm text-white/35">Каналов пока нет.</p>}
              </div>
              <form onSubmit={addChannel} className="mt-4 grid gap-2 border-t border-white/10 pt-4 sm:grid-cols-[1fr_150px_auto]">
                <input
                  value={newChannelName}
                  onChange={(event) => setNewChannelName(event.target.value)}
                  placeholder="Название нового канала"
                  maxLength={64}
                  className="rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-sm"
                />
                <select
                  value={newChannelKind}
                  onChange={(event) => setNewChannelKind(event.target.value as 'text' | 'voice')}
                  className="rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-sm"
                >
                  <option value="text">Текстовый</option>
                  <option value="voice">Голосовой</option>
                </select>
                <button disabled={busy !== null || !newChannelName.trim()} className="rounded-lg bg-[#586ff0] px-4 py-2 text-sm font-semibold disabled:opacity-40">
                  Добавить
                </button>
              </form>
            </section>

            <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="font-semibold">Приглашения</h2>
                  <p className="mt-1 text-xs text-white/40">Настрой срок действия и лимит использований ссылки.</p>
                </div>
                <button disabled={busy !== null} onClick={() => void makeInvite()} className="rounded-lg bg-[#586ff0] px-4 py-2 text-sm font-semibold disabled:opacity-40">
                  Создать ссылку
                </button>
              </div>
              <div className="mt-4 grid gap-3 sm:grid-cols-2">
                <label className="text-xs text-white/55">
                  Срок действия
                  <select
                    value={inviteExpiry}
                    onChange={(event) => setInviteExpiry(event.target.value)}
                    className="mt-1 w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-sm text-white"
                  >
                    <option value="24">24 часа</option>
                    <option value="168">7 дней</option>
                    <option value="720">30 дней</option>
                    <option value="never">Без срока</option>
                  </select>
                </label>
                <label className="text-xs text-white/55">
                  Максимум использований
                  <select
                    value={inviteUses}
                    onChange={(event) => setInviteUses(event.target.value)}
                    className="mt-1 w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-sm text-white"
                  >
                    <option value="0">Без лимита</option>
                    <option value="1">1 раз</option>
                    <option value="5">5 раз</option>
                    <option value="10">10 раз</option>
                    <option value="50">50 раз</option>
                  </select>
                </label>
              </div>
              {inviteUrl && (
                <div className="mt-4 flex flex-wrap gap-2">
                  <input readOnly value={inviteUrl} className="min-w-0 flex-1 rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-xs" />
                  <button onClick={() => void navigator.clipboard?.writeText(inviteUrl)} className="rounded-lg border border-white/15 px-3 py-2 text-xs">
                    Копировать
                  </button>
                </div>
              )}
            </section>

            <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
              <h2 className="mb-4 font-semibold">Участники ({members.length})</h2>
              <div className="divide-y divide-white/5">
                {members.map((member) => (
                  <div key={member.userId} className="flex flex-wrap items-center gap-3 py-3">
                    <div className="flex h-9 w-9 items-center justify-center overflow-hidden rounded-full bg-[#303957] text-sm font-bold">
                      {member.avatarUrl ? <img src={member.avatarUrl} alt="" className="h-full w-full object-cover" /> : member.username.slice(0, 1).toUpperCase()}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium">{member.username}</div>
                      <div className="text-[10px] text-white/35">
                        {member.role} · с {new Date(member.joinedAt).toLocaleDateString()}
                      </div>
                    </div>
                    {member.role !== 'owner' && (
                      <>
                        {server?.role === 'owner' && (
                          <button
                            disabled={busy !== null}
                            onClick={() => {
                              if (window.confirm(`Передать владение сообществом пользователю ${member.username}? Ты станешь администратором.`))
                                void run(`owner-${member.userId}`, () => averon.transferOwnership(serverId, member.userId), 'Владение сообществом передано.');
                            }}
                            className="rounded-lg border border-[#7186ff]/30 px-3 py-2 text-xs text-[#b9c5ff] disabled:opacity-40"
                          >
                            Передать владельца
                          </button>
                        )}
                        <select
                          aria-label={`Роль ${member.username}`}
                          value={member.role}
                          onChange={(event) =>
                            void run(`role-${member.userId}`, () => averon.updateMemberRole(serverId, member.userId, event.target.value as 'admin' | 'moderator' | 'member'), 'Роль обновлена.')
                          }
                          className="rounded-lg border border-white/10 bg-[#101218] px-2 py-2 text-xs"
                        >
                          <option value="member">Участник</option>
                          <option value="moderator">Модератор</option>
                          <option value="admin">Администратор</option>
                        </select>
                        <button
                          disabled={busy !== null}
                          onClick={() => {
                            if (window.confirm(`Исключить ${member.username} из сообщества?`))
                              void run(`kick-${member.userId}`, () => averon.kickMember(serverId, member.userId), 'Участник исключён.');
                          }}
                          className="rounded-lg border border-white/10 px-3 py-2 text-xs text-white/60 disabled:opacity-40"
                        >
                          Исключить
                        </button>
                        <button
                          disabled={busy !== null}
                          onClick={() => {
                            const reason = window.prompt('Причина блокировки (необязательно):') ?? null;
                            if (reason !== null) {
                              const rawHours = window.prompt('Срок в часах. Оставь пустым для бессрочной блокировки:', '');
                              if (rawHours !== null) {
                                const hours = rawHours.trim() ? Number(rawHours) : null;
                                if (hours !== null && (!Number.isInteger(hours) || hours < 1 || hours > 8760)) setError('Срок должен быть целым числом от 1 до 8760 часов.');
                                else void run(`ban-${member.userId}`, () => averon.banMember(serverId, member.userId, reason, hours), 'Участник заблокирован.');
                              }
                            }
                          }}
                          className="rounded-lg border border-red-400/20 px-3 py-2 text-xs text-red-200 disabled:opacity-40"
                        >
                          Заблокировать
                        </button>
                      </>
                    )}
                  </div>
                ))}
              </div>
            </section>
            <section className="rounded-2xl border border-white/10 bg-[#171a21] p-5">
              <h2 className="mb-4 font-semibold">Активные блокировки ({bans.length})</h2>
              {bans.length === 0 ? (
                <p className="text-sm text-white/35">Активных блокировок нет.</p>
              ) : (
                <div className="divide-y divide-white/5">
                  {bans.map((ban) => (
                    <div key={ban.userId} className="flex flex-wrap items-center gap-3 py-3">
                      <div className="min-w-0 flex-1">
                        <div className="text-sm">{ban.username}</div>
                        <div className="text-xs text-white/35">
                          {ban.reason || 'Причина не указана'} · {ban.expiresAt ? `до ${new Date(ban.expiresAt).toLocaleString()}` : 'навсегда'}
                        </div>
                      </div>
                      <button
                        disabled={busy !== null}
                        onClick={() => void run(`unban-${ban.userId}`, () => averon.unbanMember(serverId, ban.userId), 'Блокировка снята.')}
                        className="rounded-lg border border-white/15 px-3 py-2 text-xs disabled:opacity-40"
                      >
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
