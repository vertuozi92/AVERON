'use client';

import React, { useEffect, useRef, useState } from 'react';
import { averonSession, type AveronSessionUser } from '@/services/averon-session';
import { averon } from '@/services/averon';

type Friend = { id: string; username: string; status: 'online' | 'away' | 'busy' | 'offline'; bio?: string };
type Request = { id: string; senderId: string; senderUsername: string; createdAt: string };
type Attachment = { id: string; originalName: string; mimeType: string; sizeBytes: number };
type Message = {
  id: string;
  senderId: string;
  recipientId?: string;
  content: string;
  createdAt: string;
  readAt?: string | null;
  editedAt?: string | null;
  deleted?: boolean;
  attachment?: Attachment | null;
};
type Conversation = {
  userId: string;
  username: string;
  status: Friend['status'];
  lastMessage?: string | null;
  lastMessageAt?: string | null;
  lastMessageSenderId?: string | null;
  unreadCount: number;
};

function PendingAudioPreview({ file }: { file: File }) {
  const [url, setUrl] = useState('');
  useEffect(() => {
    const objectUrl = URL.createObjectURL(file);
    setUrl(objectUrl);
    return () => URL.revokeObjectURL(objectUrl);
  }, [file]);
  return url ? <audio controls preload="metadata" src={url} className="mt-2 w-full" /> : null;
}

function formatAudioTime(seconds: number) {
  if (!Number.isFinite(seconds) || seconds < 0) return '0:00';
  const whole = Math.floor(seconds);
  return `${Math.floor(whole / 60)}:${String(whole % 60).padStart(2, '0')}`;
}

function AttachmentAudio({ attachment }: { attachment: Attachment }) {
  const [url, setUrl] = useState('');
  const [duration, setDuration] = useState(0);
  const [currentTime, setCurrentTime] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [rate, setRate] = useState(1);
  const [waveform, setWaveform] = useState<number[]>([]);
  const audioRef = useRef<HTMLAudioElement>(null);

  useEffect(() => {
    let active = true;
    let objectUrl = '';
    averon
      .downloadAttachment(attachment.id)
      .then(async (blob) => {
        objectUrl = URL.createObjectURL(blob);
        if (active) setUrl(objectUrl);
        else URL.revokeObjectURL(objectUrl);
        try {
          const AudioContextClass = window.AudioContext || (window as typeof window & { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
          if (!AudioContextClass) return;
          const context = new AudioContextClass();
          try {
            const decoded = await context.decodeAudioData(await blob.arrayBuffer());
            const channel = decoded.getChannelData(0);
            const bars = 56;
            const values = Array.from({ length: bars }, (_, index) => {
              const start = Math.floor((index * channel.length) / bars);
              const end = Math.max(start + 1, Math.floor(((index + 1) * channel.length) / bars));
              let sum = 0;
              for (let i = start; i < end; i += 1) sum += Math.abs(channel[i]);
              return Math.max(0.12, Math.min(1, (sum / (end - start)) * 4.5));
            });
            if (active) setWaveform(values);
          } finally {
            await context.close();
          }
        } catch {
          if (active) setWaveform(Array.from({ length: 56 }, (_, i) => 0.22 + ((i * 17) % 31) / 55));
        }
      })
      .catch(() => undefined);
    return () => {
      active = false;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [attachment.id]);

  function togglePlayback() {
    const audio = audioRef.current;
    if (!audio) return;
    if (audio.paused)
      void audio
        .play()
        .then(() => setPlaying(true))
        .catch(() => setPlaying(false));
    else {
      audio.pause();
      setPlaying(false);
    }
  }

  function changeRate() {
    const next = rate === 1 ? 1.5 : rate === 1.5 ? 2 : 1;
    setRate(next);
    if (audioRef.current) audioRef.current.playbackRate = next;
  }

  if (!url) return <div className="mt-2 text-[10px] text-white/35">Загрузка аудио…</div>;
  return (
    <div className="mt-3 rounded-lg bg-[#11151d] p-3">
      <audio
        ref={audioRef}
        src={url}
        preload="metadata"
        onLoadedMetadata={(event) => setDuration(event.currentTarget.duration || 0)}
        onTimeUpdate={(event) => setCurrentTime(event.currentTarget.currentTime)}
        onEnded={() => setPlaying(false)}
        onPause={() => setPlaying(false)}
        onPlay={() => setPlaying(true)}
      />
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={togglePlayback}
          aria-label={playing ? 'Пауза' : 'Воспроизвести'}
          className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-[#586ff0] text-sm font-bold"
        >
          {playing ? 'Ⅱ' : '▶'}
        </button>
        <div className="min-w-0 flex-1">
          <div className="mb-1 flex items-center justify-between text-[10px] tabular-nums text-white/50">
            <span>{formatAudioTime(currentTime)}</span>
            <span>{formatAudioTime(duration)}</span>
          </div>
          <input
            aria-label="Позиция воспроизведения"
            type="range"
            min={0}
            max={duration || 0}
            step={0.1}
            value={Math.min(currentTime, duration || 0)}
            onChange={(event) => {
              const next = Number(event.target.value);
              if (audioRef.current) audioRef.current.currentTime = next;
              setCurrentTime(next);
            }}
            className="h-1 w-full cursor-pointer accent-[#8292ff]"
          />
        </div>
        <button type="button" onClick={changeRate} className="rounded-md border border-white/10 px-2 py-1 text-[10px] font-semibold text-white/75">
          {rate}×
        </button>
      </div>
      <div className="mt-2 flex h-7 items-center gap-[2px]" aria-label="Волновая форма аудиозаписи">
        {waveform.map((height, index) => (
          <span
            key={index}
            className="min-w-0 flex-1 rounded-full"
            style={{ height: `${Math.round(height * 100)}%`, background: duration > 0 && index / waveform.length <= currentTime / duration ? '#91a2ff' : 'rgba(255,255,255,0.22)' }}
          />
        ))}
      </div>
    </div>
  );
}

function AttachmentImage({ attachment }: { attachment: Attachment }) {
  const [url, setUrl] = useState('');
  useEffect(() => {
    let active = true;
    let objectUrl = '';
    averon
      .downloadAttachment(attachment.id)
      .then((blob) => {
        objectUrl = URL.createObjectURL(blob);
        if (active) setUrl(objectUrl);
        else URL.revokeObjectURL(objectUrl);
      })
      .catch(() => undefined);
    return () => {
      active = false;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [attachment.id]);
  if (!url) return <div className="mt-2 text-[10px] text-white/35">Загрузка предпросмотра…</div>;
  return <img src={url} alt={attachment.originalName} className="mt-2 max-h-64 max-w-full rounded-md object-contain" />;
}

export default function FriendsPage(): React.JSX.Element {
  const [user, setUser] = useState<AveronSessionUser | null>(null);
  const [friends, setFriends] = useState<Friend[]>([]);
  const [conversations, setConversations] = useState<Conversation[]>([]);
  const [messageSearch, setMessageSearch] = useState('');
  const [requests, setRequests] = useState<Request[]>([]);
  const [results, setResults] = useState<Friend[]>([]);
  const [selected, setSelected] = useState<Friend | null>(null);
  const [messages, setMessages] = useState<Message[]>([]);
  const [query, setQuery] = useState('');
  const [draft, setDraft] = useState('');
  const [attachmentFile, setAttachmentFile] = useState<File | null>(null);
  const [sending, setSending] = useState(false);
  const [recordingVoice, setRecordingVoice] = useState(false);
  const [recordingSeconds, setRecordingSeconds] = useState(0);
  const recorderRef = useRef<MediaRecorder | null>(null);
  const recordingStreamRef = useRef<MediaStream | null>(null);
  const [replyTo, setReplyTo] = useState<Message | null>(null);
  const [editingMessageId, setEditingMessageId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const bottom = useRef<HTMLDivElement>(null);

  async function refresh() {
    const data = await Promise.all([averon.friends(), averon.friendRequests(), averon.conversations()]);
    setFriends(data[0]);
    setRequests(data[1]);
    setConversations(data[2]);
  }

  useEffect(() => {
    let active = true;
    averonSession
      .restore()
      .then(async (restored) => {
        if (!restored) throw new Error('Сессия завершена. Войдите снова.');
        const profile = await averonSession.currentUser();
        await refresh();
        if (active) setUser(profile);
      })
      .catch((e) => active && setError(e instanceof Error ? e.message : 'Ошибка загрузки'))
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
      if (recorderRef.current?.state !== 'inactive') recorderRef.current?.stop();
      recordingStreamRef.current?.getTracks().forEach((track) => track.stop());
    };
  }, []);

  useEffect(() => {
    const socket = averon.socket();
    if (!socket) return;
    const onMessage = (payload: { message: Message }) => {
      const m = payload.message;
      const peerId = m.senderId === user?.id ? m.recipientId : m.senderId;
      if (!peerId) return;
      const isOpen = selected?.id === peerId;
      if (isOpen) {
        setMessages((old) => (old.some((x) => x.id === m.id) ? old : [...old, m]));
        if (m.senderId !== user?.id) socket.emit('averon:dm:read', { senderId: peerId });
      }
      setConversations((old) =>
        old.map((item) =>
          item.userId === peerId
            ? { ...item, unreadCount: isOpen || m.senderId === user?.id ? 0 : item.unreadCount + 1, lastMessage: m.content, lastMessageAt: m.createdAt, lastMessageSenderId: m.senderId }
            : item,
        ),
      );
    };
    const onRead = (payload: { readerId: string; messageIds: string[]; readAt: string | null }) => {
      if (payload.readerId !== selected?.id) return;
      setMessages((old) => old.map((m) => (payload.messageIds.includes(m.id) ? { ...m, readAt: payload.readAt } : m)));
    };
    const onUpdated = (payload: { message: Message }) => setMessages((old) => old.map((m) => (m.id === payload.message.id ? payload.message : m)));
    const onDeleted = (payload: { message: Message }) => setMessages((old) => old.map((m) => (m.id === payload.message.id ? { ...m, content: '', deleted: true } : m)));
    socket.on('averon:dm:new', onMessage);
    socket.on('averon:dm:read', onRead);
    socket.on('averon:dm:updated', onUpdated);
    socket.on('averon:dm:deleted', onDeleted);
    return () => {
      socket.off('averon:dm:new', onMessage);
      socket.off('averon:dm:read', onRead);
      socket.off('averon:dm:updated', onUpdated);
      socket.off('averon:dm:deleted', onDeleted);
    };
  }, [selected, user]);

  useEffect(() => {
    if (!recordingVoice) return;
    const timer = window.setInterval(() => setRecordingSeconds((seconds) => seconds + 1), 1000);
    return () => window.clearInterval(timer);
  }, [recordingVoice]);

  useEffect(() => {
    bottom.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  async function findUsers(event: React.FormEvent) {
    event.preventDefault();
    if (query.trim().length < 2) {
      setError('Введи минимум два символа.');
      return;
    }
    try {
      setResults(await averon.searchUsers(query.trim()));
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Поиск не удался');
    }
  }

  async function addFriend(id: string) {
    try {
      await averon.sendFriendRequest(id);
      setResults((old) => old.filter((x) => x.id !== id));
      setError('Заявка отправлена.');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Не удалось отправить заявку');
    }
  }

  async function answerRequest(id: string, accept: boolean) {
    try {
      if (accept) await averon.acceptFriendRequest(id);
      else await averon.rejectFriendRequest(id);
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Не удалось обработать заявку');
    }
  }

  async function openChat(friend: Friend) {
    setSelected(friend);
    setMessages([]);
    try {
      const page = await averon.directHistory(friend.id);
      setMessages(page.messages);
      setConversations((old) => old.map((item) => (item.userId === friend.id ? { ...item, unreadCount: 0 } : item)));
      averon.socket()?.emit('averon:dm:read', { senderId: friend.id });
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Не удалось загрузить переписку');
    }
  }

  async function searchMessages(event: React.FormEvent) {
    event.preventDefault();
    if (!selected || !messageSearch.trim()) return;
    try {
      const page = await averon.directHistory(selected.id, { q: messageSearch.trim(), limit: 100 });
      setMessages(page.messages);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Поиск по переписке не удался');
    }
  }

  function startReply(message: Message) {
    setReplyTo(message);
    setEditingMessageId(null);
  }

  function startEdit(message: Message) {
    setEditingMessageId(message.id);
    setEditDraft(message.content);
    setReplyTo(null);
  }

  function saveEdit(event: React.FormEvent) {
    event.preventDefault();
    const socket = averon.socket();
    if (!socket?.connected || !editingMessageId || !editDraft.trim()) return;
    socket.emit('averon:dm:edit', { messageId: editingMessageId, content: editDraft.trim() }, (result: { ok: boolean; error?: string; message?: Message }) => {
      if (!result?.ok || !result.message) {
        setError(result?.error || 'Не удалось изменить сообщение');
        return;
      }
      setMessages((old) => old.map((m) => (m.id === result.message!.id ? result.message! : m)));
      setEditingMessageId(null);
      setEditDraft('');
      setError('');
    });
  }

  function deleteMessage(message: Message) {
    if (!window.confirm('Удалить это сообщение у всех участников переписки?')) return;
    const socket = averon.socket();
    if (!socket?.connected) {
      setError('Нет соединения с сервером.');
      return;
    }
    socket.emit('averon:dm:delete', { messageId: message.id }, (result: { ok: boolean; error?: string; message?: Message }) => {
      if (!result?.ok || !result.message) {
        setError(result?.error || 'Не удалось удалить сообщение');
        return;
      }
      setMessages((old) => old.map((m) => (m.id === message.id ? { ...m, content: '', deleted: true } : m)));
    });
  }

  async function startVoiceRecording() {
    try {
      if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') throw new Error('Запись аудио не поддерживается этим браузером.');
      const stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true } });
      const mimeType = ['audio/webm;codecs=opus', 'audio/ogg;codecs=opus', 'audio/mp4'].find((type) => MediaRecorder.isTypeSupported(type));
      if (!mimeType) {
        stream.getTracks().forEach((track) => track.stop());
        throw new Error('Браузер не поддерживает подходящий формат записи.');
      }
      const recorder = new MediaRecorder(stream, { mimeType });
      const chunks: BlobPart[] = [];
      recorder.ondataavailable = (event) => {
        if (event.data.size) chunks.push(event.data);
      };
      recorder.onstop = () => {
        const extension = mimeType.startsWith('audio/ogg') ? 'ogg' : mimeType.startsWith('audio/mp4') ? 'm4a' : 'webm';
        const file = new File(chunks, `voice-message-${Date.now()}.${extension}`, { type: mimeType.split(';')[0] });
        if (file.size > 10 * 1024 * 1024) setError('Голосовое сообщение больше 10 МБ. Запиши короче.');
        else if (file.size) {
          setAttachmentFile(file);
          setDraft((current) => current || '');
        }
        stream.getTracks().forEach((track) => track.stop());
        recordingStreamRef.current = null;
        recorderRef.current = null;
        setRecordingVoice(false);
      };
      recordingStreamRef.current = stream;
      recorderRef.current = recorder;
      recorder.start(250);
      setRecordingSeconds(0);
      setRecordingVoice(true);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Не удалось начать запись');
    }
  }

  function stopVoiceRecording() {
    const recorder = recorderRef.current;
    if (recorder && recorder.state !== 'inactive') recorder.stop();
  }

  async function sendMessage(event: React.FormEvent) {
    event.preventDefault();
    const text = draft.trim();
    const socket = averon.socket();
    if ((!text && !attachmentFile) || !selected || !socket?.connected || sending) {
      if (!socket?.connected) setError('Нет соединения с сервером.');
      return;
    }
    setSending(true);
    try {
      const uploaded = attachmentFile ? await averon.uploadDirectAttachment(selected.id, attachmentFile) : null;
      const content = replyTo && text ? `↪ ${replyTo.senderId === user?.id ? 'Вы' : selected.username}: ${replyTo.content.slice(0, 180)}\n${text}` : text;
      socket.emit('averon:dm:send', { recipientId: selected.id, content, ...(uploaded ? { attachmentId: uploaded.id } : {}) }, (result: { ok: boolean; error?: string; message?: Message }) => {
        if (!result?.ok || !result.message) {
          setError(result?.error || 'Сообщение не отправлено');
          setSending(false);
          return;
        }
        setMessages((old) => (old.some((x) => x.id === result.message!.id) ? old : [...old, result.message!]));
        setDraft('');
        setReplyTo(null);
        setAttachmentFile(null);
        setError('');
        setSending(false);
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Не удалось отправить файл');
      setSending(false);
    }
  }

  async function reportUser(targetUserId: string, directMessageId?: string) {
    const category = window.prompt('Причина жалобы: harassment, spam, impersonation, inappropriate_content, threats или other', 'harassment');
    if (!category) return;
    const allowed = ['harassment', 'spam', 'impersonation', 'inappropriate_content', 'threats', 'other'];
    if (!allowed.includes(category)) {
      setError('Неизвестная категория жалобы.');
      return;
    }
    const description = window.prompt('Опиши проблему (необязательно):', '') ?? '';
    try {
      await averon.submitReport({
        targetUserId,
        category: category as 'harassment' | 'spam' | 'impersonation' | 'inappropriate_content' | 'threats' | 'other',
        description,
        ...(directMessageId ? { directMessageId } : {}),
      });
      setError('');
      window.alert('Жалоба отправлена на проверку.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось отправить жалобу');
    }
  }

  async function blockUser(id: string) {
    if (!window.confirm('Заблокировать пользователя? Дружба будет удалена, а личные сообщения и заявки станут недоступны.')) return;
    try {
      await averon.blockUser(id);
      setFriends((old) => old.filter((item) => item.id !== id));
      setConversations((old) => old.filter((item) => item.userId !== id));
      if (selected?.id === id) {
        setSelected(null);
        setMessages([]);
      }
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Не удалось заблокировать пользователя');
    }
  }

  async function removeFriend(id: string) {
    try {
      await averon.removeFriend(id);
      setFriends((old) => old.filter((x) => x.id !== id));
      if (selected?.id === id) {
        setSelected(null);
        setMessages([]);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Не удалось удалить друга');
    }
  }

  return (
    <main className="min-h-screen bg-[#111318] text-[#eef0f6]">
      <header className="flex items-center justify-between border-b border-white/10 px-5 py-3">
        <a href="/averon" className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-[#4e70ff] to-[#9b55e8] font-black italic">AV</span>
          <span className="font-bold tracking-[0.18em]">AVERON</span>
        </a>
        <nav className="flex items-center gap-2">
          <a href="/averon/privacy" className="rounded-lg border border-white/10 px-3 py-2 text-xs text-white/60 hover:bg-white/5">
            Приватность
          </a>
          <a href="/averon/profile" className="rounded-lg border border-white/10 px-3 py-2 text-xs text-white/60 hover:bg-white/5">
            Профиль
          </a>
          <span className="text-sm text-white/55">{user?.username || 'Друзья'}</span>
        </nav>
      </header>
      <div className="mx-auto grid min-h-[calc(100vh-65px)] max-w-7xl grid-cols-1 md:grid-cols-[320px_minmax(0,1fr)]">
        <aside className="border-r border-white/10 bg-[#171a21] p-5">
          <h1 className="mb-4 text-xl font-bold">Друзья</h1>
          {error && <div className="mb-4 rounded-lg border border-red-400/25 bg-red-500/10 p-3 text-xs text-red-200">{error}</div>}
          {loading ? (
            <p className="text-sm text-white/40">Загрузка…</p>
          ) : (
            <>
              <div className="mb-2 text-[10px] font-semibold uppercase tracking-widest text-white/35">Мои друзья · {friends.length}</div>
              {friends.map((friend) => {
                const conversation = conversations.find((item) => item.userId === friend.id);
                return (
                  <div key={friend.id} className="mb-1 flex items-center gap-2">
                    <button
                      onClick={() => openChat(friend)}
                      className={`flex min-w-0 flex-1 items-center gap-2 rounded-lg px-3 py-2 text-left text-sm ${selected?.id === friend.id ? 'bg-[#303957]' : 'hover:bg-white/5'}`}
                    >
                      <span className={`h-2 w-2 rounded-full ${friend.status === 'online' ? 'bg-emerald-400' : 'bg-white/25'}`} />
                      <span className="flex min-w-0 flex-1 flex-col">
                        <span className="truncate">{friend.username}</span>
                        {conversation?.lastMessage && (
                          <span className="truncate text-[10px] text-white/35">
                            {conversation.lastMessageSenderId === user?.id ? 'Вы: ' : ''}
                            {conversation.lastMessage}
                          </span>
                        )}
                      </span>
                      {Boolean(conversation?.unreadCount) && <span className="rounded-full bg-[#586ff0] px-2 py-0.5 text-[10px] font-bold">{conversation?.unreadCount}</span>}
                    </button>
                    <button onClick={() => removeFriend(friend.id)} title="Удалить из друзей" className="px-2 text-xs text-white/30 hover:text-red-300">
                      ×
                    </button>
                  </div>
                );
              })}
              {friends.length === 0 && <p className="mb-4 text-xs text-white/35">Пока никого нет.</p>}
              <form onSubmit={findUsers} className="mt-5 space-y-2 border-t border-white/10 pt-4">
                <div className="text-[10px] font-semibold uppercase tracking-widest text-white/35">Найти пользователя</div>
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Имя пользователя"
                  maxLength={32}
                  className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-sm outline-none focus:border-[#7186ff]"
                />
                <button className="w-full rounded-lg border border-white/10 px-3 py-2 text-sm hover:bg-white/5">Поиск</button>
              </form>
              {results.map((item) => (
                <div key={item.id} className="mt-2 flex items-center justify-between gap-2 rounded-lg bg-[#202431] p-3">
                  <span className="min-w-0 truncate text-sm">{item.username}</span>
                  <div className="flex shrink-0 gap-2">
                    <button onClick={() => openChat(item)} className="rounded-md border border-white/10 px-3 py-1.5 text-xs text-white/70">
                      Написать
                    </button>
                    <button onClick={() => addFriend(item.id)} className="rounded-md bg-[#465bd0] px-3 py-1.5 text-xs">
                      Добавить
                    </button>
                    <button onClick={() => blockUser(item.id)} title="Заблокировать" className="rounded-md border border-red-400/20 px-2 py-1.5 text-xs text-red-200/70">
                      ×
                    </button>
                  </div>
                </div>
              ))}
              <div className="mt-5 border-t border-white/10 pt-4">
                <div className="mb-2 text-[10px] font-semibold uppercase tracking-widest text-white/35">Входящие заявки · {requests.length}</div>
                {requests.map((item) => (
                  <div key={item.id} className="mb-2 rounded-lg bg-[#202431] p-3">
                    <div className="mb-2 text-sm">{item.senderUsername}</div>
                    <div className="flex gap-2">
                      <button onClick={() => answerRequest(item.id, true)} className="flex-1 rounded-md bg-[#465bd0] px-2 py-1.5 text-xs">
                        Принять
                      </button>
                      <button onClick={() => answerRequest(item.id, false)} className="flex-1 rounded-md border border-white/10 px-2 py-1.5 text-xs">
                        Отклонить
                      </button>
                    </div>
                  </div>
                ))}
                {requests.length === 0 && <p className="text-xs text-white/35">Новых заявок нет.</p>}
              </div>
            </>
          )}
        </aside>
        <section className="flex min-h-[calc(100vh-65px)] min-w-0 flex-col bg-[#13161c]">
          {selected ? (
            <>
              <div className="flex items-center justify-between border-b border-white/10 px-6 py-4">
                <div>
                  <div className="font-semibold">{selected.username}</div>
                  <div className="mt-1 text-xs text-white/35">{selected.status === 'online' ? 'В сети' : 'Не в сети'}</div>
                </div>
                <div className="flex gap-2">
                  <button onClick={() => void reportUser(selected.id)} className="rounded-lg border border-amber-400/20 px-3 py-2 text-xs text-amber-200/80 hover:bg-amber-500/10">
                    Пожаловаться
                  </button>
                  <button onClick={() => blockUser(selected.id)} className="rounded-lg border border-red-400/25 px-3 py-2 text-xs text-red-200/80 hover:bg-red-500/10">
                    Заблокировать
                  </button>
                  <button onClick={() => removeFriend(selected.id)} className="rounded-lg border border-white/10 px-3 py-2 text-xs text-white/55">
                    Удалить из друзей
                  </button>
                </div>
              </div>
              <form onSubmit={searchMessages} className="flex gap-2 border-b border-white/10 px-6 py-3">
                <input
                  value={messageSearch}
                  onChange={(e) => setMessageSearch(e.target.value)}
                  placeholder="Поиск по этой переписке"
                  className="min-w-0 flex-1 rounded-lg border border-white/10 bg-[#1b1f28] px-3 py-2 text-xs outline-none focus:border-[#7186ff]"
                />
                <button className="rounded-lg border border-white/10 px-3 py-2 text-xs hover:bg-white/5">Найти</button>
                {messageSearch && (
                  <button
                    type="button"
                    onClick={async () => {
                      setMessageSearch('');
                      const page = await averon.directHistory(selected.id);
                      setMessages(page.messages);
                    }}
                    className="text-xs text-white/50"
                  >
                    Сбросить
                  </button>
                )}
              </form>
              <div className="flex-1 space-y-4 overflow-y-auto px-6 py-5">
                {messages.map((m) => (
                  <article key={m.id} className="group flex gap-3">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-[#4058a8] to-[#7544a1] text-xs font-bold">
                      {m.senderId === user?.id ? 'Я' : 'AV'}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-baseline gap-2">
                        <span className="text-sm font-semibold">{m.senderId === user?.id ? user?.username : selected.username}</span>
                        <time className="text-[10px] text-white/30">{new Date(m.createdAt).toLocaleString()}</time>
                        {m.editedAt && <span className="text-[10px] text-white/30">изменено</span>}
                        {m.senderId === user?.id && <span className="text-[10px] text-[#91a2ff]">{m.readAt ? 'Прочитано' : 'Отправлено'}</span>}
                      </div>
                      {editingMessageId === m.id ? (
                        <form onSubmit={saveEdit} className="mt-2 flex gap-2">
                          <input
                            value={editDraft}
                            onChange={(e) => setEditDraft(e.target.value)}
                            maxLength={4000}
                            className="min-w-0 flex-1 rounded-lg border border-white/10 bg-[#202431] px-3 py-2 text-sm outline-none"
                          />
                          <button className="rounded-lg bg-[#586ff0] px-3 py-1 text-xs">Сохранить</button>
                          <button type="button" onClick={() => setEditingMessageId(null)} className="text-xs text-white/50">
                            Отмена
                          </button>
                        </form>
                      ) : (
                        <p className="mt-1 whitespace-pre-wrap break-words text-sm text-white/80">{m.deleted ? 'Сообщение удалено' : m.content}</p>
                      )}{' '}
                      {!m.deleted && m.attachment && (
                        <div className="mt-2 max-w-sm rounded-lg border border-white/10 bg-[#1b1f28] p-3">
                          <div className="text-xs font-medium">{m.attachment.originalName}</div>
                          <div className="mt-1 text-[10px] text-white/40">
                            {(m.attachment.sizeBytes / 1024).toFixed(1)} КБ · {m.attachment.mimeType}
                          </div>
                          {m.attachment.mimeType.startsWith('image/') && <AttachmentImage attachment={m.attachment} />}
                          {m.attachment.mimeType.startsWith('audio/') && <AttachmentAudio attachment={m.attachment} />}
                          <button
                            onClick={async () => {
                              try {
                                const blob = await averon.downloadAttachment(m.attachment!.id);
                                const url = URL.createObjectURL(blob);
                                const link = document.createElement('a');
                                link.href = url;
                                link.download = m.attachment!.originalName;
                                link.click();
                                URL.revokeObjectURL(url);
                              } catch (e) {
                                setError(e instanceof Error ? e.message : 'Ошибка скачивания');
                              }
                            }}
                            className="mt-2 rounded-md bg-[#303957] px-3 py-1.5 text-xs"
                          >
                            Скачать файл
                          </button>
                        </div>
                      )}{' '}
                      {!m.deleted && editingMessageId !== m.id && (
                        <div className="mt-1 flex gap-3 opacity-60 transition group-hover:opacity-100">
                          <button onClick={() => startReply(m)} className="text-[10px] text-[#9eacff] hover:text-white">
                            Ответить
                          </button>
                          {m.senderId !== user?.id && (
                            <button onClick={() => void reportUser(selected.id, m.id)} className="text-[10px] text-amber-200/60 hover:text-amber-200">
                              Пожаловаться
                            </button>
                          )}
                          {m.senderId === user?.id && (
                            <>
                              <button onClick={() => startEdit(m)} className="text-[10px] text-white/50 hover:text-white">
                                Изменить
                              </button>
                              <button onClick={() => deleteMessage(m)} className="text-[10px] text-red-300/70 hover:text-red-200">
                                Удалить
                              </button>
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  </article>
                ))}
                {messages.length === 0 && <div className="flex h-full min-h-48 items-center justify-center text-sm text-white/35">Начни личную переписку.</div>}
                <div ref={bottom} />
              </div>
              <form onSubmit={sendMessage} className="border-t border-white/10 p-4">
                {replyTo && (
                  <div className="mb-2 flex items-center justify-between rounded-lg bg-[#242b40] px-3 py-2 text-xs text-white/70">
                    <span>Ответ на сообщение: {(replyTo.content || 'Сообщение удалено').slice(0, 120)}</span>
                    <button type="button" onClick={() => setReplyTo(null)} className="ml-3 text-white/50">
                      ×
                    </button>
                  </div>
                )}
                {attachmentFile && (
                  <div className="mb-2 flex items-center justify-between rounded-lg bg-[#202431] px-3 py-2 text-xs">
                    <span className="min-w-0 flex-1 truncate">
                      {attachmentFile.type.startsWith('audio/') ? 'Голосовое: ' : ''}
                      {attachmentFile.name}
                      {attachmentFile.type.startsWith('audio/') && <PendingAudioPreview file={attachmentFile} />}
                    </span>
                    <button
                      type="button"
                      onClick={() => setAttachmentFile(null)}
                      title={attachmentFile.type.startsWith('audio/') ? 'Удалить голосовую запись' : 'Убрать вложение'}
                      className="ml-3 text-white/50"
                    >
                      ×
                    </button>
                  </div>
                )}
                <div className="flex items-end gap-3 rounded-xl border border-white/10 bg-[#1b1f28] p-2">
                  <button
                    type="button"
                    onClick={recordingVoice ? stopVoiceRecording : startVoiceRecording}
                    disabled={sending}
                    className={recordingVoice ? 'rounded-lg bg-red-500/20 px-3 py-2 text-xs text-red-200' : 'rounded-lg border border-white/10 px-3 py-2 text-xs text-white/70'}
                  >
                    {recordingVoice ? `■ Стоп · ${formatAudioTime(recordingSeconds)}` : '🎙 Запись'}
                  </button>
                  <label className="cursor-pointer rounded-lg border border-white/10 px-3 py-2 text-xs">
                    ＋
                    <input
                      type="file"
                      accept="image/jpeg,image/png,image/webp,image/gif,application/pdf,text/plain,audio/webm,audio/ogg,audio/mp4"
                      className="hidden"
                      onChange={(e) => setAttachmentFile(e.target.files?.[0] || null)}
                    />
                  </label>
                  <textarea
                    value={draft}
                    onChange={(e) => setDraft(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && !e.shiftKey) {
                        e.preventDefault();
                        void sendMessage(e as unknown as React.FormEvent);
                      }
                    }}
                    rows={1}
                    maxLength={4000}
                    placeholder={'Сообщение для ' + selected.username}
                    className="min-h-10 flex-1 resize-y bg-transparent px-2 py-2 text-sm outline-none"
                  />
                  <button disabled={(!draft.trim() && !attachmentFile) || sending} className="rounded-lg bg-[#586ff0] px-4 py-2 text-sm font-semibold disabled:opacity-40">
                    {sending ? 'Отправка…' : 'Отправить'}
                  </button>
                </div>
              </form>
            </>
          ) : (
            <div className="flex flex-1 items-center justify-center text-sm text-white/40">Выбери друга слева или найди пользователя.</div>
          )}
        </section>
      </div>
    </main>
  );
}
