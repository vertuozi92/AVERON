'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { averonSession, type AveronSessionUser } from '@/services/averon-session';
import { averon } from '@/services/averon';
import { AveronVoiceSession, type VoiceParticipant, type VoiceScreenShare, type VoiceAudioDevice } from '@/services/averon-voice';

type Server = { id: string; name: string; description: string; visibility: string; role: string };
type Channel = { id: string; serverId: string; name: string; description: string; kind: 'text' | 'voice' | 'category'; position: number };
type Attachment = { id: string; originalName: string; mimeType: string; sizeBytes: number };
type Message = { id: string; senderId: string; channelId?: string; content: string; createdAt: string; editedAt?: string | null; deleted?: boolean; attachment?: Attachment | null };

const guestDemoServer: Server = {
  id: 'averon-guest-demo',
  name: 'AVERON · Знакомство',
  description: 'Демонстрационное сообщество',
  visibility: 'public',
  role: 'owner',
};
const guestDemoChannels: Channel[] = [
  { id: 'averon-guest-welcome', serverId: guestDemoServer.id, name: 'добро-пожаловать', description: 'Знакомство с AVERON', kind: 'text', position: 0 },
  { id: 'averon-guest-chat', serverId: guestDemoServer.id, name: 'общение', description: 'Пример текстового канала', kind: 'text', position: 1 },
];
const guestDemoMessages: Record<string, Message[]> = {
  'averon-guest-welcome': [
    { id: 'guest-welcome-1', senderId: 'guest-demo-member', channelId: 'averon-guest-welcome', content: 'Добро пожаловать в AVERON! Это демонстрационный режим, поэтому здесь можно осмотреть интерфейс без регистрации.', createdAt: new Date(Date.now() - 600000).toISOString() },
    { id: 'guest-welcome-2', senderId: 'guest-demo-member', channelId: 'averon-guest-welcome', content: 'Посмотри список каналов, переключайся между ними и оцени оформление. Для настоящего общения понадобится аккаунт.', createdAt: new Date(Date.now() - 300000).toISOString() },
  ],
  'averon-guest-chat': [
    { id: 'guest-chat-1', senderId: 'guest-demo-member', channelId: 'averon-guest-chat', content: 'Привет! Здесь будет обычный чат сообщества.', createdAt: new Date(Date.now() - 180000).toISOString() },
    { id: 'guest-chat-2', senderId: 'guest-demo-member', channelId: 'averon-guest-chat', content: 'В гостевом режиме сообщения доступны только для просмотра.', createdAt: new Date(Date.now() - 60000).toISOString() },
  ],
};

type GuestWorkspace = { servers: Server[]; channels: Channel[]; messages: Record<string, Message[]> };
const GUEST_WORKSPACE_KEY = 'averon-guest-workspace-v1';

function readGuestWorkspace(): GuestWorkspace {
  const fallback: GuestWorkspace = {
    servers: [guestDemoServer],
    channels: guestDemoChannels,
    messages: guestDemoMessages,
  };
  try {
    const raw = window.localStorage.getItem(GUEST_WORKSPACE_KEY);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw) as Partial<GuestWorkspace>;
    if (!Array.isArray(parsed.servers) || !Array.isArray(parsed.channels) || !parsed.messages || typeof parsed.messages !== 'object') return fallback;
    return { servers: parsed.servers, channels: parsed.channels, messages: parsed.messages };
  } catch {
    return fallback;
  }
}

function writeGuestWorkspace(workspace: GuestWorkspace): void {
  window.localStorage.setItem(GUEST_WORKSPACE_KEY, JSON.stringify(workspace));
}

function ChannelAttachmentImage({ attachment }: { attachment: Attachment }): React.JSX.Element {
  const [imageUrl, setImageUrl] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    let objectUrl: string | null = null;

    void averon
      .downloadAttachment(attachment.id)
      .then((blob) => {
        if (cancelled) return;
        objectUrl = URL.createObjectURL(blob);
        setImageUrl(objectUrl);
      })
      .catch(() => undefined);

    return () => {
      cancelled = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [attachment.id]);

  if (!imageUrl) {
    return <div className="mt-2 text-xs text-white/35">Загружаем изображение…</div>;
  }

  return <img src={imageUrl} alt={attachment.originalName} className="mt-2 max-h-64 max-w-full rounded-lg object-contain" />;
}

function ScreenShareTile({ share }: { share: VoiceScreenShare }) {
  const videoRef = useRef<HTMLVideoElement>(null);
  useEffect(() => {
    const video = videoRef.current;
    if (!video) return;
    video.srcObject = share.stream;
    void video.play().catch(() => undefined);
    return () => {
      video.srcObject = null;
    };
  }, [share.stream]);
  return (
    <div className="overflow-hidden rounded-xl border border-white/10 bg-[#0b0d12]">
      <div className="border-b border-white/10 px-3 py-2 text-xs text-white/65">
        {share.username} · демонстрация экрана{share.userId === '__local__' ? (share.stream.getAudioTracks().length > 0 ? ' · звук захватывается' : ' · без системного звука') : ''}
      </div>
      <video ref={videoRef} autoPlay playsInline muted className="max-h-[55vh] w-full bg-black object-contain" />
    </div>
  );
}

export default function AveronHomePage(): React.JSX.Element {
  const [user, setUser] = useState<AveronSessionUser | null>(null);
  const [unreadNotifications, setUnreadNotifications] = useState(0);
  const [servers, setServers] = useState<Server[]>([]);
  const [channels, setChannels] = useState<Channel[]>([]);
  const [selectedServer, setSelectedServer] = useState<Server | null>(null);
  const [selectedChannel, setSelectedChannel] = useState<Channel | null>(null);
  const [messages, setMessages] = useState<Message[]>([]);
  const [loading, setLoading] = useState(true);
  const [isGuest, setIsGuest] = useState(false);
  const [channelLoading, setChannelLoading] = useState(false);
  const [sending, setSending] = useState(false);
  const [serverName, setServerName] = useState('');
  const [channelName, setChannelName] = useState('');
  const [channelKind, setChannelKind] = useState<'text' | 'voice'>('text');
  const [discoverQuery, setDiscoverQuery] = useState('');
  const [discoverResults, setDiscoverResults] = useState<Array<{ id: string; name: string; description: string; memberCount: number }>>([]);
  const [discoverOpen, setDiscoverOpen] = useState(false);
  const [draft, setDraft] = useState('');
  const [attachmentFile, setAttachmentFile] = useState<File | null>(null);
  const [error, setError] = useState('');
  const [voiceChannel, setVoiceChannel] = useState<Channel | null>(null);
  const [voiceMuted, setVoiceMuted] = useState(false);
  const [voiceDeafened, setVoiceDeafened] = useState(false);
  const [voiceInputMode, setVoiceInputMode] = useState<'voice' | 'push-to-talk'>('voice');
  const [pushToTalkPressed, setPushToTalkPressed] = useState(false);
  const [microphoneLevel, setMicrophoneLevel] = useState(0);
  const [audioTestPlaying, setAudioTestPlaying] = useState(false);
  const [noiseSuppression, setNoiseSuppression] = useState(true);
  const [autoGainControl, setAutoGainControl] = useState(true);
  const [vadThreshold, setVadThreshold] = useState(0.035);
  const [audioInputs, setAudioInputs] = useState<VoiceAudioDevice[]>([]);
  const [audioOutputs, setAudioOutputs] = useState<VoiceAudioDevice[]>([]);
  const [inputDeviceId, setInputDeviceId] = useState('');
  const [outputDeviceId, setOutputDeviceId] = useState('');
  const [voiceParticipants, setVoiceParticipants] = useState<VoiceParticipant[]>([]);
  const [screenShares, setScreenShares] = useState<VoiceScreenShare[]>([]);
  const [screenSharing, setScreenSharing] = useState(false);
  const [localSpeaking, setLocalSpeaking] = useState(false);
  const [voiceConnection, setVoiceConnection] = useState<'connected' | 'reconnecting' | 'failed'>('connected');
  const voiceSession = useRef<AveronVoiceSession | null>(null);
  const voiceReconnectTarget = useRef<{ serverId: string; channel: Channel } | null>(null);
  const voiceReconnectHandlers = useRef<{ onDisconnect: () => void; onConnect: () => void } | null>(null);
  const socketReady = useRef(false);
  const activeChannel = useRef<{ serverId: string; channelId: string } | null>(null);
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const loadDevices = async () => {
      if (!navigator.mediaDevices?.enumerateDevices) return;
      try {
        const devices = await navigator.mediaDevices.enumerateDevices();
        setAudioInputs(devices.filter((item) => item.kind === 'audioinput').map((item, index) => ({ deviceId: item.deviceId, label: item.label || `Микрофон ${index + 1}` })));
        setAudioOutputs(devices.filter((item) => item.kind === 'audiooutput').map((item, index) => ({ deviceId: item.deviceId, label: item.label || `Динамик ${index + 1}` })));
      } catch {
        /* Device enumeration may be blocked until permission is granted. */
      }
    };
    setInputDeviceId(window.localStorage.getItem('averon.audio.input') || '');
    setOutputDeviceId(window.localStorage.getItem('averon.audio.output') || '');
    setNoiseSuppression(window.localStorage.getItem('averon.audio.noiseSuppression') !== 'false');
    setAutoGainControl(window.localStorage.getItem('averon.audio.autoGainControl') !== 'false');
    const savedVad = Number(window.localStorage.getItem('averon.audio.vadThreshold'));
    if (Number.isFinite(savedVad) && savedVad >= 0.005 && savedVad <= 0.12) setVadThreshold(savedVad);
    void loadDevices();
    navigator.mediaDevices?.addEventListener?.('devicechange', loadDevices);
    return () => navigator.mediaDevices?.removeEventListener?.('devicechange', loadDevices);
  }, []);

  useEffect(() => {
    let active = true;
    if (window.localStorage.getItem('averon-guest-mode') === 'true') {
      setIsGuest(true);
      setUser({ id: 'guest-local', username: 'Гость', status: 'online' });
      const workspace = readGuestWorkspace();
      setServers(workspace.servers);
      const firstServer = workspace.servers[0] ?? null;
      const firstChannels = firstServer ? workspace.channels.filter((channel) => channel.serverId === firstServer.id) : [];
      const firstChannel = firstChannels.find((channel) => channel.kind === 'text') ?? null;
      setSelectedServer(firstServer);
      setChannels(firstChannels);
      setSelectedChannel(firstChannel);
      setMessages(firstChannel ? workspace.messages[firstChannel.id] ?? [] : []);
      setLoading(false);
      return () => {
        active = false;
      };
    }
    averonSession
      .restore()
      .then((restored) => {
        if (!restored) throw new Error('Сессия завершена. Войдите снова.');
        return Promise.all([averonSession.currentUser(), averon.servers()]);
      })
      .then(([profile, list]) => {
        if (!active) return;
        setUser(profile);
        setServers(list);
        socketReady.current = true;
        void averon
          .notifications(1)
          .then((result) => active && setUnreadNotifications(result.unreadCount))
          .catch(() => undefined);
        const notificationSocket = averon.socket();
        notificationSocket?.on('averon:notification:new', () => setUnreadNotifications((count) => count + 1));
      })
      .catch((reason) => {
        if (active) setError(reason instanceof Error ? reason.message : 'Не удалось загрузить AVERON');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const loadServer = useCallback(async (server: Server) => {
    setSelectedServer(server);
    setSelectedChannel(null);
    setMessages([]);
    setChannels([]);
    setChannelLoading(true);
    setError('');
    if (isGuest) {
      const workspace = readGuestWorkspace();
      const serverChannels = workspace.channels.filter((channel) => channel.serverId === server.id);
      setChannels(serverChannels);
      const firstText = serverChannels.find((channel) => channel.kind === 'text') ?? null;
      setSelectedChannel(firstText);
      setMessages(firstText ? workspace.messages[firstText.id] ?? [] : []);
      setChannelLoading(false);
      return;
    }
    try {
      const list = await averon.channels(server.id);
      setChannels(list);
      const firstText = list.find((channel) => channel.kind === 'text');
      if (firstText) await openChannel(server, firstText);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось загрузить каналы');
    } finally {
      setChannelLoading(false);
    }
  }, [isGuest]);

  const openChannel = useCallback(async (server: Server, channel: Channel) => {
    const socket = averon.socket();
    if (activeChannel.current && socket?.connected) {
      socket.emit('averon:channel:leave', activeChannel.current);
    }
    activeChannel.current = { serverId: server.id, channelId: channel.id };
    setSelectedChannel(channel);
    setMessages([]);
    setChannelLoading(true);
    setError('');
    if (isGuest) {
      const workspace = readGuestWorkspace();
      setMessages(workspace.messages[channel.id] ?? []);
      setChannelLoading(false);
      return;
    }
    try {
      const page = await averon.channelHistory(server.id, channel.id);
      setMessages(page.messages);
      const activeSocket = averon.socket();
      if (activeSocket) {
        const join = () =>
          activeSocket.emit('averon:channel:join', { serverId: server.id, channelId: channel.id }, (result: { ok: boolean; error?: string }) => {
            if (!result?.ok) setError(result?.error || 'Не удалось подключиться к каналу');
          });
        if (activeSocket.connected) join();
        else activeSocket.once('connect', join);
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось загрузить сообщения');
    } finally {
      setChannelLoading(false);
    }
  }, [isGuest]);

  useEffect(() => {
    const socket = averon.socket();
    if (!socket || !socketReady.current) return;
    const onNew = (payload: { message: Message }) => {
      if (payload.message.channelId && payload.message.channelId !== selectedChannel?.id) return;
      setMessages((current) => (current.some((item) => item.id === payload.message.id) ? current : [...current, payload.message]));
    };
    const onUpdated = (payload: { message: Message }) => {
      setMessages((current) => current.map((item) => (item.id === payload.message.id ? payload.message : item)));
    };
    const onDeleted = (payload: { message: Message }) => {
      setMessages((current) => current.map((item) => (item.id === payload.message.id ? { ...item, content: '', deleted: true } : item)));
    };
    socket.on('averon:message:new', onNew);
    socket.on('averon:message:updated', onUpdated);
    socket.on('averon:message:deleted', onDeleted);
    return () => {
      socket.off('averon:message:new', onNew);
      socket.off('averon:message:updated', onUpdated);
      socket.off('averon:message:deleted', onDeleted);
    };
  }, [selectedChannel]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  async function createServer(event: React.FormEvent) {
    event.preventDefault();
    if (!serverName.trim()) return;
    try {
      if (isGuest) {
        const workspace = readGuestWorkspace();
        const created: Server = { id: `guest-server-${crypto.randomUUID()}`, name: serverName.trim(), description: 'Локальное гостевое сообщество', visibility: 'public', role: 'owner' };
        const nextWorkspace = { ...workspace, servers: [...workspace.servers, created] };
        writeGuestWorkspace(nextWorkspace);
        setServers(nextWorkspace.servers);
        setServerName('');
        await loadServer(created);
        return;
      }
      const created = await averon.createServer({ name: serverName.trim(), visibility: 'public' });
      const next = { ...created, role: 'owner' };
      setServers((current) => [...current, next]);
      setServerName('');
      await loadServer(next);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось создать сообщество');
    }
  }

  async function leaveCommunity() {
    if (!selectedServer || selectedServer.role === 'owner') return;
    try {
      await averon.leaveServer(selectedServer.id);
      setServers((current) => current.filter((item) => item.id !== selectedServer.id));
      setSelectedServer(null);
      setSelectedChannel(null);
      setChannels([]);
      setMessages([]);
      activeChannel.current = null;
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось покинуть сообщество');
    }
  }

  async function searchCommunities(event: React.FormEvent) {
    event.preventDefault();
    try {
      if (isGuest) {
        const workspace = readGuestWorkspace();
        const query = discoverQuery.trim().toLocaleLowerCase();
        const results = workspace.servers
          .filter((server) => server.name.toLocaleLowerCase().includes(query))
          .map((server) => ({ id: server.id, name: server.name, description: server.description, memberCount: 1 }));
        setDiscoverResults(results);
        setDiscoverOpen(true);
        setError('');
        return;
      }
      const results = await averon.discoverServers(discoverQuery.trim());
      setDiscoverResults(results);
      setDiscoverOpen(true);
      setError('');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось найти сообщества');
    }
  }

  async function joinCommunity(serverId: string) {
    try {
      if (isGuest) {
        const joined = readGuestWorkspace().servers.find((server) => server.id === serverId);
        setDiscoverResults((current) => current.filter((item) => item.id !== serverId));
        if (joined) await loadServer(joined);
        return;
      }
      await averon.joinServer(serverId);
      const refreshed = await averon.servers();
      setServers(refreshed);
      const joined = refreshed.find((item) => item.id === serverId);
      setDiscoverResults((current) => current.filter((item) => item.id !== serverId));
      if (joined) await loadServer(joined);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось вступить в сообщество');
    }
  }

  async function createChannel(event: React.FormEvent) {
    event.preventDefault();
    if (!selectedServer || !channelName.trim()) return;
    try {
      if (isGuest) {
        const workspace = readGuestWorkspace();
        const channel: Channel = { id: `guest-channel-${crypto.randomUUID()}`, serverId: selectedServer.id, name: channelName.trim(), description: channelKind === 'voice' ? 'Локальная голосовая комната для предпросмотра' : 'Локальный тестовый канал', kind: channelKind, position: channels.length };
        const nextWorkspace = { ...workspace, channels: [...workspace.channels, channel], messages: { ...workspace.messages, [channel.id]: [] } };
        writeGuestWorkspace(nextWorkspace);
        setChannels((current) => [...current, channel]);
        setChannelName('');
        setChannelKind('text');
        if (channel.kind === 'text') await openChannel(selectedServer, channel);
        return;
      }
      const channel = await averon.createChannel(selectedServer.id, { name: channelName.trim(), kind: channelKind, position: channels.length });
      setChannels((current) => [...current, channel]);
      setChannelName('');
      setChannelKind('text');
      if (channel.kind === 'text') await openChannel(selectedServer, channel);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось создать канал');
    }
  }

  async function sendMessage(event: React.FormEvent) {
    event.preventDefault();
    const content = draft.trim();
    if ((!content && !attachmentFile) || !selectedServer || !selectedChannel || sending) return;
    if (isGuest) {
      if (attachmentFile) {
        setError('В локальном гостевом режиме пока доступны текстовые сообщения. Вложения требуют API-сервера.');
        return;
      }
      const message: Message = {
        id: `guest-message-${crypto.randomUUID()}`,
        senderId: 'guest-local',
        channelId: selectedChannel.id,
        content,
        createdAt: new Date().toISOString(),
      };
      const workspace = readGuestWorkspace();
      const nextMessages = [...(workspace.messages[selectedChannel.id] ?? []), message];
      writeGuestWorkspace({ ...workspace, messages: { ...workspace.messages, [selectedChannel.id]: nextMessages } });
      setMessages(nextMessages);
      setDraft('');
      setSending(false);
      return;
    }
    const socket = averon.socket();
    if (!socket?.connected) {
      setError('Нет соединения с сервером. Переподключаемся…');
      return;
    }
    setSending(true);
    setError('');
    try {
      const uploaded = attachmentFile ? await averon.uploadChannelAttachment(selectedServer.id, selectedChannel.id, attachmentFile) : null;
      socket.emit(
        'averon:message:send',
        { serverId: selectedServer.id, channelId: selectedChannel.id, content, ...(uploaded ? { attachmentId: uploaded.id } : {}) },
        (result: { ok: boolean; error?: string; message?: Message }) => {
          setSending(false);
          if (!result?.ok || !result.message) {
            setError(result?.error || 'Сообщение не отправлено');
            return;
          }
          setMessages((current) => (current.some((item) => item.id === result.message!.id) ? current : [...current, result.message!]));
          setDraft('');
          setAttachmentFile(null);
        },
      );
    } catch (e) {
      setSending(false);
      setError(e instanceof Error ? e.message : 'Не удалось загрузить файл');
    }
  }

  async function joinVoice(channel: Channel) {
    if (isGuest) {
      setError('Голосовая связь требует аккаунт и подключение к серверу AVERON. В гостевом режиме можно создать и просмотреть голосовые каналы, но подключение к микрофону недоступно.');
      return;
    }
    if (!selectedServer) return;
    try {
      setError('');
      if (!voiceSession.current) voiceSession.current = new AveronVoiceSession();
      voiceSession.current.configureAudioDevices(inputDeviceId, outputDeviceId);
      voiceSession.current.configureAudioProcessing({ noiseSuppression, autoGainControl, vadThreshold });
      voiceSession.current.setMuted(voiceInputMode === 'push-to-talk');
      setVoiceMuted(voiceInputMode === 'push-to-talk');
      voiceSession.current.onParticipantsChange = setVoiceParticipants;
      voiceSession.current.onLocalSpeakingChange = setLocalSpeaking;
      voiceSession.current.onInputLevelChange = setMicrophoneLevel;
      voiceSession.current.onScreenSharesChange = (shares) => {
        setScreenShares(shares);
        setScreenSharing(shares.some((share) => share.userId === '__local__'));
      };
      voiceSession.current.onModeratedMute = (muted) => {
        if (muted) setVoiceMuted(true);
      };
      voiceSession.current.onKicked = () => {
        setVoiceChannel(null);
        setVoiceParticipants([]);
        setScreenShares([]);
        setScreenSharing(false);
        setVoiceMuted(false);
        setError('Вас отключил модератор голосового канала.');
      };
      const socket = averon.socket();
      if (socket && !voiceReconnectHandlers.current) {
        const onDisconnect = () => {
          if (voiceReconnectTarget.current) setVoiceConnection('reconnecting');
        };
        const onConnect = () => {
          const target = voiceReconnectTarget.current;
          if (!target) return;
          setVoiceConnection('reconnecting');
          void voiceSession.current
            ?.join(target.serverId, target.channel.id)
            .then(() => {
              voiceSession.current?.setMuted(voiceInputMode === 'push-to-talk');
              setVoiceMuted(voiceInputMode === 'push-to-talk');
              setVoiceConnection('connected');
            })
            .catch(() => setVoiceConnection('failed'));
        };
        socket.on('disconnect', onDisconnect);
        socket.on('connect', onConnect);
        voiceReconnectHandlers.current = { onDisconnect, onConnect };
      }
      voiceReconnectTarget.current = { serverId: selectedServer.id, channel };
      setVoiceConnection('connected');
      await voiceSession.current.join(selectedServer.id, channel.id);
      voiceSession.current.setMuted(voiceInputMode === 'push-to-talk');
      setVoiceMuted(voiceInputMode === 'push-to-talk');
      const devices = await navigator.mediaDevices.enumerateDevices().catch(() => []);
      setAudioInputs(devices.filter((item) => item.kind === 'audioinput').map((item, index) => ({ deviceId: item.deviceId, label: item.label || `Микрофон ${index + 1}` })));
      setAudioOutputs(devices.filter((item) => item.kind === 'audiooutput').map((item, index) => ({ deviceId: item.deviceId, label: item.label || `Динамик ${index + 1}` })));
      setVoiceChannel(channel);
      setVoiceMuted(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось подключиться к голосовому каналу');
      setVoiceChannel(null);
    }
  }

  function toggleDeafen() {
    const next = !voiceDeafened;
    voiceSession.current?.setDeafened(next);
    setVoiceDeafened(next);
  }

  async function moderateVoiceParticipant(userId: string, action: 'mute' | 'unmute' | 'kick') {
    try {
      if (action === 'kick' && !window.confirm('Отключить участника от голосового канала?')) return;
      await voiceSession.current?.moderatePeer(userId, action);
      setError('');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось выполнить действие модератора');
    }
  }

  async function changeInputDevice(deviceId: string) {
    try {
      await voiceSession.current?.setInputDevice(deviceId);
      setInputDeviceId(deviceId);
      window.localStorage.setItem('averon.audio.input', deviceId);
      setError('');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось переключить микрофон');
    }
  }

  async function changeAudioProcessing(next: { noiseSuppression: boolean; autoGainControl: boolean }) {
    try {
      await voiceSession.current?.setAudioProcessing(next);
      setNoiseSuppression(next.noiseSuppression);
      setAutoGainControl(next.autoGainControl);
      window.localStorage.setItem('averon.audio.noiseSuppression', String(next.noiseSuppression));
      window.localStorage.setItem('averon.audio.autoGainControl', String(next.autoGainControl));
      setError('');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось изменить обработку микрофона');
    }
  }

  function changeVadThreshold(value: number) {
    setVadThreshold(value);
    voiceSession.current?.setVadThreshold(value);
    window.localStorage.setItem('averon.audio.vadThreshold', String(value));
  }

  async function changeOutputDevice(deviceId: string) {
    try {
      await voiceSession.current?.setOutputDevice(deviceId);
      setOutputDeviceId(deviceId);
      window.localStorage.setItem('averon.audio.output', deviceId);
      setError('');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось переключить устройство вывода');
    }
  }

  async function testAudioOutput() {
    if (audioTestPlaying) return;
    setAudioTestPlaying(true);
    let context: AudioContext | null = null;
    let element: HTMLAudioElement | null = null;
    let stream: MediaStream | null = null;
    try {
      context = new AudioContext();
      await context.resume();
      const oscillator = context.createOscillator();
      const gain = context.createGain();
      const destination = context.createMediaStreamDestination();
      element = document.createElement('audio');
      stream = destination.stream;
      element.srcObject = stream;
      element.autoplay = true;
      const media = element as HTMLAudioElement & { setSinkId?: (deviceId: string) => Promise<void> };
      if (outputDeviceId) {
        if (!media.setSinkId) throw new Error('Этот браузер не поддерживает выбор устройства вывода');
        await media.setSinkId(outputDeviceId);
      }
      oscillator.frequency.value = 440;
      gain.gain.value = 0.12;
      oscillator.connect(gain);
      gain.connect(destination);
      document.body.appendChild(element);
      await element.play();
      oscillator.start();
      await new Promise((resolve) => window.setTimeout(resolve, 700));
      oscillator.stop();
      setError('');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось проверить устройство вывода');
    } finally {
      element?.pause();
      if (element) {
        element.srcObject = null;
        element.remove();
      }
      stream?.getTracks().forEach((track) => track.stop());
      await context?.close().catch(() => undefined);
      setAudioTestPlaying(false);
    }
  }

  async function leaveVoice() {
    voiceReconnectTarget.current = null;
    const socket = averon.socket();
    if (socket && voiceReconnectHandlers.current) {
      socket.off('disconnect', voiceReconnectHandlers.current.onDisconnect);
      socket.off('connect', voiceReconnectHandlers.current.onConnect);
      voiceReconnectHandlers.current = null;
    }
    await voiceSession.current?.leave();
    setVoiceChannel(null);
    setVoiceMuted(false);
    setPushToTalkPressed(false);
    setVoiceParticipants([]);
    setScreenShares([]);
    setScreenSharing(false);
    setLocalSpeaking(false);
    setMicrophoneLevel(0);
    setVoiceConnection('connected');
  }

  function toggleMute() {
    const next = !voiceMuted;
    voiceSession.current?.setMuted(next);
    setVoiceMuted(next);
  }

  function changeVoiceInputMode(mode: 'voice' | 'push-to-talk') {
    setVoiceInputMode(mode);
    window.localStorage.setItem('averon.audio.inputMode', mode);
    setPushToTalkPressed(false);
    const muted = mode === 'push-to-talk';
    voiceSession.current?.setMuted(muted);
    setVoiceMuted(muted);
  }

  function setPushToTalk(active: boolean) {
    if (voiceInputMode !== 'push-to-talk' || !voiceChannel) return;
    setPushToTalkPressed(active);
    voiceSession.current?.setMuted(!active);
    setVoiceMuted(!active);
  }

  useEffect(() => {
    const savedMode = window.localStorage.getItem('averon.audio.inputMode');
    if (savedMode === 'voice' || savedMode === 'push-to-talk') setVoiceInputMode(savedMode);
  }, []);

  useEffect(() => {
    if (!voiceChannel || voiceInputMode !== 'push-to-talk') return;
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (event.code !== 'Space' || event.repeat || target?.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT', 'BUTTON'].includes(target?.tagName || '')) return;
      event.preventDefault();
      setPushToTalk(true);
    };
    const onKeyUp = (event: KeyboardEvent) => {
      if (event.code === 'Space') setPushToTalk(false);
    };
    const onBlur = () => setPushToTalk(false);
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('keyup', onKeyUp);
    window.addEventListener('blur', onBlur);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('keyup', onKeyUp);
      window.removeEventListener('blur', onBlur);
    };
  }, [voiceChannel, voiceInputMode]);

  useEffect(
    () => () => {
      void voiceSession.current?.leave();
    },
    [],
  );

  async function logout() {
    if (isGuest) {
      window.localStorage.removeItem('averon-guest-mode');
      window.location.replace('/auth');
      return;
    }
    try {
      await averonSession.signOut();
    } finally {
      window.location.replace('/auth');
    }
  }

  return (
    <main className="h-screen min-h-[680px] overflow-hidden bg-[#090b12] text-[#eef0f6]">
      <header className="flex h-[68px] items-center justify-between border-b border-white/[0.08] bg-[#10121a] px-5 shadow-[0_8px_30px_rgba(0,0,0,0.22)]">
        <div className="flex items-center gap-3">
          <img src="/averon-icon.svg" alt="AVERON" className="h-11 w-11 rounded-xl object-cover shadow-[0_0_24px_rgba(119,91,255,0.22)]" />
          <div>
            <div className="text-lg font-bold tracking-[0.18em]">AVERON</div>
            <div className="text-[11px] tracking-wide text-white/40">Голос · Общение · Свои люди</div>
          </div>
        </div>
        <nav className="hidden items-center gap-1 md:flex"><a href="/averon" className="rounded-lg bg-[#7657e8]/15 px-4 py-2 text-sm font-semibold text-[#c7b9ff]">Главная</a><a href="/averon/friends" className="rounded-lg px-4 py-2 text-sm text-white/60 transition hover:bg-white/[0.06] hover:text-white">Друзья</a><a href="/averon/messages" className="rounded-lg px-4 py-2 text-sm text-white/60 transition hover:bg-white/[0.06] hover:text-white">Сообщения</a><a href="/averon" className="rounded-lg px-4 py-2 text-sm text-white/60 transition hover:bg-white/[0.06] hover:text-white">Серверы</a></nav><div className="flex items-center gap-3">
          {!isGuest && <>
          <a href="/averon/friends" className="rounded-lg border border-white/15 px-3 py-2 text-sm text-white/75 hover:bg-white/10">
            Друзья
          </a>
          <a href="/averon/notifications" className="relative rounded-lg border border-white/15 px-3 py-2 text-sm text-white/75 hover:bg-white/10">
            Уведомления
            {unreadNotifications > 0 && <span className="ml-2 rounded-full bg-[#7186ff] px-1.5 py-0.5 text-[10px] font-bold text-white">{unreadNotifications > 99 ? '99+' : unreadNotifications}</span>}
          </a>
          <a href="/averon/profile" className="rounded-lg border border-white/15 px-3 py-2 text-sm text-white/75 hover:bg-white/10">
            Профиль
          </a>
          </>}
          <span className="text-sm text-white/65">{user?.username ?? 'Загрузка профиля…'}</span>
          <button onClick={logout} className="rounded-lg border border-white/15 px-3 py-2 text-sm hover:bg-white/10">
            Выйти
          </button>
        </div>
      </header>
      {isGuest && (
        <div className="border-b border-amber-300/20 bg-amber-300/10 px-5 py-3 text-sm text-amber-100/90">
          <strong>Гостевой режим · локальная песочница.</strong> Создавай сообщества и каналы, отправляй тестовые сообщения. Данные сохраняются только в этом браузере и не попадают на сервер.
        </div>
      )}

      <div className={`grid ${isGuest ? 'h-[calc(100vh-112px)]' : 'h-[calc(100vh-68px)]'} min-h-0 grid-cols-[58px_210px_190px_minmax(0,1fr)] xl:grid-cols-[68px_250px_230px_minmax(0,1fr)_220px]`}>
        <aside className="flex min-h-0 flex-col items-center gap-3 border-r border-white/[0.07] bg-[#0e1018] py-4"><a href="/averon" title="AVERON" className="mb-3 flex h-11 w-11 items-center justify-center rounded-2xl bg-[#171b29] ring-1 ring-white/10"><img src="/averon-icon.svg" alt="AV" className="h-9 w-9 rounded-xl" /></a><a href="/averon" title="Главная" className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#7657e8]/20 text-lg text-[#c9baff] ring-1 ring-[#8c70ff]/30">⌂</a><a href="/averon/friends" title="Друзья" className="flex h-10 w-10 items-center justify-center rounded-xl text-lg text-white/55 hover:bg-white/10">♧</a><a href="/averon/messages" title="Сообщения" className="flex h-10 w-10 items-center justify-center rounded-xl text-lg text-white/55 hover:bg-white/10">✉</a><div className="my-1 h-px w-8 bg-white/10" /><button title="Добавить сообщество" onClick={() => document.getElementById("averon-new-server")?.focus()} className="flex h-10 w-10 items-center justify-center rounded-xl border border-dashed border-white/20 text-xl text-white/60 hover:border-[#8c70ff] hover:text-white">+</button><div className="mt-auto flex h-10 w-10 items-center justify-center rounded-full bg-gradient-to-br from-[#536cff] to-[#9b55e8] text-xs font-bold">{(user?.username || "AV").slice(0,2).toUpperCase()}</div></aside>
        <aside className="min-h-0 overflow-y-auto border-r border-white/[0.07] bg-[#131620] p-4">
          <div className="mb-4 text-[10px] font-bold uppercase tracking-[0.2em] text-white/35">Рабочее пространство</div>
          <div className="mb-1 font-semibold">{user?.username ?? '—'}</div>
          <div className="mb-6 break-all text-xs text-white/35">{isGuest ? "Демонстрационный режим" : user?.email ?? "На связи"}</div>
          <div className="mb-3 flex items-center justify-between">
            <span className="text-[10px] font-bold uppercase tracking-[0.18em] text-white/40">Мои серверы</span>
            <span className="text-xs text-white/35">{servers.length}</span>
          </div>
          {loading ? (
            <p className="text-sm text-white/40">Загрузка…</p>
          ) : (
            <div className="space-y-1">
              {servers.map((server) => (
                <button
                  key={server.id}
                  onClick={() => loadServer(server)}
                  className={`w-full rounded-xl px-3 py-3 text-left text-[12px] transition ${selectedServer?.id === server.id ? 'bg-gradient-to-r from-[#7054d8]/25 to-[#3f4b83]/15 text-white ring-1 ring-[#8c70ff]/25 shadow-[inset_3px_0_0_#9b7cff]' : 'text-white/60 hover:bg-white/[0.06] hover:text-white'}`}
                >
                  <span className="mr-2 inline-flex h-6 w-6 items-center justify-center rounded-lg bg-[#262b3c] text-[11px] text-[#b8a5ff]">◆</span>
                  {server.name}
                </button>
              ))}
              {servers.length === 0 && <p className="rounded-lg border border-dashed border-white/10 p-3 text-xs text-white/35">Пока пусто. Создай первое сообщество.</p>}
            </div>
          )}
          <form onSubmit={createServer} className="mt-4 space-y-2 border-t border-white/10 pt-4">
            <input
              id="averon-new-server"
              value={serverName}
              onChange={(event) => setServerName(event.target.value)}
              placeholder="Новое сообщество"
              maxLength={64}
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-sm outline-none focus:border-[#7186ff]"
            />
            <button disabled={!serverName.trim()} className="w-full rounded-lg bg-gradient-to-r from-[#4e70ff] to-[#8659e8] px-3 py-2 text-sm font-semibold disabled:opacity-40">
              Создать
            </button>
          </form>
          <form onSubmit={searchCommunities} className="mt-5 space-y-2 border-t border-white/10 pt-4">
            <div className="text-[10px] font-semibold uppercase tracking-widest text-white/35">Найти сообщество</div>
            <input
              value={discoverQuery}
              onChange={(event) => setDiscoverQuery(event.target.value)}
              placeholder="Поиск по названию"
              maxLength={64}
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-2 text-xs outline-none focus:border-[#7186ff]"
            />
            <button className="w-full rounded-lg border border-white/10 px-3 py-2 text-xs text-white/70 hover:bg-white/5">Искать</button>
          </form>
          {discoverOpen && (
            <div className="mt-3 space-y-2">
              <div className="text-[10px] uppercase tracking-widest text-white/35">Публичные сообщества</div>
              {discoverResults.map((item) => (
                <div key={item.id} className="rounded-lg bg-[#202431] p-2">
                  <div className="text-xs font-medium">{item.name}</div>
                  <div className="mt-1 text-[10px] text-white/35">{item.memberCount} участников</div>
                  <button onClick={() => joinCommunity(item.id)} className="mt-2 w-full rounded-md bg-[#465bd0] px-2 py-1.5 text-[11px] font-semibold">
                    Вступить
                  </button>
                </div>
              ))}
              {discoverResults.length === 0 && <p className="text-xs text-white/35">Ничего не найдено.</p>}
            </div>
          )}
        </aside>

        <aside className="min-h-0 overflow-y-auto border-r border-white/[0.07] bg-[#191b27] p-4">
          <div className="mb-4 flex items-center justify-between gap-2 border-b border-white/[0.07] pb-4">
            <div className="truncate text-[12px] font-bold tracking-wide">{selectedServer?.name ?? "КАНАЛЫ"}</div>
            {selectedServer && ['owner', 'admin'].includes(selectedServer.role) && (
              <a href={'/averon/manage?serverId=' + encodeURIComponent(selectedServer.id)} className="shrink-0 rounded-md border border-white/10 px-2 py-1 text-[10px] text-white/60 hover:bg-white/5">
                Управление
              </a>
            )}
          </div>
          {!selectedServer && <p className="text-xs text-white/35">Выбери сообщество слева.</p>}
          {channelLoading && <p className="text-xs text-white/40">Загрузка каналов…</p>}
          {selectedServer && selectedServer.role !== 'owner' && (
            <button onClick={leaveCommunity} className="mb-3 w-full rounded-lg border border-red-400/20 px-3 py-2 text-xs text-red-200/70 hover:bg-red-500/10">
              Покинуть сообщество
            </button>
          )}
          {channels
            .filter((channel) => channel.kind === 'text')
            .map((channel) => (
              <button
                key={channel.id}
                onClick={() => selectedServer && openChannel(selectedServer, channel)}
                className={`mb-1 flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm ${selectedChannel?.id === channel.id ? 'bg-[#303957] text-white' : 'text-white/55 hover:bg-white/5 hover:text-white'}`}
              >
                <span className="text-[#8f9cff]">#</span>
                {channel.name}
              </button>
            ))}
          {(selectedServer?.role === 'owner' || selectedServer?.role === 'admin') && (
            <form onSubmit={createChannel} className="mt-4 border-t border-white/10 pt-4">
              <input
                value={channelName}
                onChange={(event) => setChannelName(event.target.value)}
                placeholder="Название канала"
                maxLength={64}
                className="w-full rounded-lg border border-white/10 bg-[#11141b] px-3 py-2 text-xs text-white outline-none focus:border-[#7186ff]"
              />
              <select
                value={channelKind}
                onChange={(event) => setChannelKind(event.target.value as 'text' | 'voice')}
                className="mt-2 w-full rounded-lg border border-white/10 bg-[#11141b] px-3 py-2 text-xs text-white outline-none focus:border-[#7186ff]"
              >
                <option value="text">Текстовый канал</option>
                <option value="voice">Голосовой канал</option>
              </select>
              <button disabled={!channelName.trim()} className="mt-2 w-full rounded-lg border border-white/10 px-3 py-2 text-xs text-white/80 hover:bg-white/5 disabled:opacity-40">
                + Создать {channelKind === 'voice' ? 'голосовой' : 'текстовый'} канал
              </button>
            </form>
          )}
          {channels.some((channel) => channel.kind === 'voice') && (
            <div className="mt-5 border-t border-white/10 pt-4">
              <div className="mb-2 text-[10px] font-semibold uppercase tracking-widest text-white/35">Голосовые каналы</div>
              {channels
                .filter((channel) => channel.kind === 'voice')
                .map((channel) => (
                  <button
                    key={channel.id}
                    onClick={() => (voiceChannel?.id === channel.id ? void leaveVoice() : void joinVoice(channel))}
                    className={`mb-1 flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm ${voiceChannel?.id === channel.id ? 'bg-[#263c36] text-emerald-200' : 'text-white/55 hover:bg-white/5 hover:text-white'}`}
                  >
                    <span>◖</span>
                    {channel.name}
                    <span className="ml-auto text-[10px]">{voiceChannel?.id === channel.id ? 'Подключён' : 'Войти'}</span>
                  </button>
                ))}
            </div>
          )}
        </aside>

        <section className="flex min-h-0 min-w-0 flex-col overflow-hidden bg-[radial-gradient(ellipse_at_55%_0%,rgba(104,77,190,0.10),transparent_42%),#10121a]">
          {voiceChannel && (
            <div className="border-b border-emerald-400/20 bg-[#17241f] px-5 py-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className={`text-sm font-semibold ${voiceConnection === 'connected' ? 'text-emerald-200' : voiceConnection === 'reconnecting' ? 'text-amber-200' : 'text-red-200'}`}>
                    {voiceConnection === 'connected'
                      ? 'Голосовое подключение активно'
                      : voiceConnection === 'reconnecting'
                        ? 'Восстанавливаем голосовое соединение…'
                        : 'Не удалось восстановить голосовую связь'}
                  </div>
                  <div className="text-xs text-white/45">
                    ◖ {voiceChannel.name} · микрофон {voiceMuted ? 'выключен' : 'включён'} · участников: {voiceParticipants.length + 1}
                  </div>
                </div>
                <div className="flex gap-2">
                  {voiceInputMode === 'voice' ? (
                    <button onClick={toggleMute} className="rounded-lg border border-white/15 px-3 py-2 text-xs">
                      {voiceMuted ? 'Включить микрофон' : 'Выключить микрофон'}
                    </button>
                  ) : (
                    <button
                      onPointerDown={() => setPushToTalk(true)}
                      onPointerUp={() => setPushToTalk(false)}
                      onPointerLeave={() => setPushToTalk(false)}
                      onPointerCancel={() => setPushToTalk(false)}
                      onContextMenu={(event) => event.preventDefault()}
                      className={`rounded-lg border px-3 py-2 text-xs select-none touch-none ${pushToTalkPressed ? 'border-emerald-400/50 bg-emerald-400/15 text-emerald-200' : 'border-white/15 text-white/75'}`}
                    >
                      Зажми, чтобы говорить
                    </button>
                  )}
                  <button
                    onClick={toggleDeafen}
                    className={`rounded-lg border px-3 py-2 text-xs ${voiceDeafened ? 'border-amber-400/40 bg-amber-400/10 text-amber-200' : 'border-white/15 text-white/75'}`}
                  >
                    {voiceDeafened ? 'Включить звук' : 'Оглушить'}
                  </button>
                  <button
                    onClick={() => {
                      const task = screenSharing ? voiceSession.current?.stopScreenShare() : voiceSession.current?.startScreenShare();
                      void task?.catch((reason) => setError(reason instanceof Error ? reason.message : 'Не удалось запустить демонстрацию экрана'));
                    }}
                    className="rounded-lg border border-[#7186ff]/40 px-3 py-2 text-xs text-[#b8c3ff]"
                  >
                    {screenSharing ? 'Остановить показ' : 'Показать экран'}
                  </button>
                  <button onClick={() => void leaveVoice()} className="rounded-lg bg-red-500/15 px-3 py-2 text-xs text-red-200">
                    Отключиться
                  </button>
                </div>
              </div>
              <div className="mt-3 flex flex-wrap gap-3">
                <div className={`flex min-w-40 items-center gap-2 rounded-lg border px-3 py-2 ${localSpeaking ? 'border-emerald-400/50 bg-emerald-400/10' : 'border-white/10 bg-black/10'}`}>
                  <span className={`h-2 w-2 rounded-full ${localSpeaking ? 'bg-emerald-400 shadow-[0_0_8px_#34d399]' : 'bg-white/25'}`} />
                  <span className="max-w-28 truncate text-xs text-white/80">{user?.username ?? 'Вы'} · вы</span>
                </div>
                {voiceParticipants.map((participant) => (
                  <div
                    key={participant.userId}
                    className={`flex min-w-40 flex-wrap items-center gap-2 rounded-lg border px-3 py-2 ${participant.speaking ? 'border-emerald-400/50 bg-emerald-400/10' : 'border-white/10 bg-black/10'}`}
                  >
                    <span className={`h-2 w-2 rounded-full ${participant.speaking ? 'bg-emerald-400 shadow-[0_0_8px_#34d399]' : 'bg-white/25'}`} />
                    <span className="max-w-28 truncate text-xs text-white/80">
                      {participant.username}
                      {participant.muted ? ' · микрофон отключён' : ''}
                    </span>
                    <input
                      aria-label={`Громкость участника ${participant.userId}`}
                      type="range"
                      min="0"
                      max="1"
                      step="0.05"
                      defaultValue="1"
                      onChange={(event) => voiceSession.current?.setPeerVolume(participant.userId, Number(event.target.value))}
                      className="w-16 accent-[#7186ff]"
                    />
                    {['owner', 'admin', 'moderator'].includes(selectedServer?.role || '') && (
                      <>
                        <button
                          onClick={() => void moderateVoiceParticipant(participant.userId, participant.muted ? 'unmute' : 'mute')}
                          className="rounded border border-white/10 px-2 py-1 text-[10px] text-white/65"
                        >
                          {participant.muted ? 'Включить микрофон' : 'Отключить микрофон'}
                        </button>
                        <button onClick={() => void moderateVoiceParticipant(participant.userId, 'kick')} className="rounded border border-red-400/20 px-2 py-1 text-[10px] text-red-200/75">
                          Отключить
                        </button>
                      </>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
          {voiceChannel && (
            <div className="border-b border-white/10 bg-[#151922] px-5 py-3">
              <div className="mb-2 flex items-center justify-between gap-3">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-white/45">Проверка микрофона</span>
                <span className="text-[11px] tabular-nums text-white/45">{Math.round(microphoneLevel * 100)}%</span>
              </div>
              <div
                role="meter"
                aria-label="Уровень сигнала микрофона"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={Math.round(microphoneLevel * 100)}
                className="h-2 overflow-hidden rounded-full bg-white/10"
              >
                <div
                  className="h-full rounded-full bg-gradient-to-r from-emerald-500 via-lime-400 to-amber-400 transition-[width] duration-75"
                  style={{ width: `${Math.round(microphoneLevel * 100)}%` }}
                />
              </div>
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                <span className="text-[10px] text-white/35">Говори в микрофон, чтобы увидеть уровень сигнала</span>
                <button
                  onClick={() => void testAudioOutput()}
                  disabled={audioTestPlaying}
                  className="rounded-lg border border-[#7186ff]/35 px-3 py-2 text-xs text-[#bdc7ff] hover:bg-[#7186ff]/10 disabled:opacity-50"
                >
                  {audioTestPlaying ? 'Воспроизводим тест…' : 'Проверить динамики'}
                </button>
              </div>
              <div className="mt-4 border-t border-white/10 pt-3">
                <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-white/45">Режим микрофона</div>
                <div className="flex flex-wrap gap-2">
                  <button
                    onClick={() => changeVoiceInputMode('voice')}
                    className={`rounded-lg border px-3 py-2 text-xs ${voiceInputMode === 'voice' ? 'border-[#7186ff]/50 bg-[#7186ff]/15 text-[#c5ceff]' : 'border-white/10 text-white/55'}`}
                  >
                    Открытый микрофон
                  </button>
                  <button
                    onClick={() => changeVoiceInputMode('push-to-talk')}
                    className={`rounded-lg border px-3 py-2 text-xs ${voiceInputMode === 'push-to-talk' ? 'border-[#7186ff]/50 bg-[#7186ff]/15 text-[#c5ceff]' : 'border-white/10 text-white/55'}`}
                  >
                    Push-to-Talk · Space
                  </button>
                </div>
                <p className="mt-2 text-[10px] text-white/35">
                  {voiceInputMode === 'push-to-talk'
                    ? 'Микрофон включается только пока удерживаешь Space или кнопку «Зажми, чтобы говорить».'
                    : 'Микрофон включён постоянно; индикатор показывает, когда обнаружена речь.'}
                </p>
              </div>
              <div className="mt-4 grid gap-3 border-t border-white/10 pt-3 sm:grid-cols-2">
                <label className="flex items-center justify-between gap-3 text-xs text-white/70">
                  <span>Шумоподавление</span>
                  <input
                    type="checkbox"
                    checked={noiseSuppression}
                    onChange={(event) => void changeAudioProcessing({ noiseSuppression: event.target.checked, autoGainControl })}
                    className="h-4 w-4 accent-[#7186ff]"
                  />
                </label>
                <label className="flex items-center justify-between gap-3 text-xs text-white/70">
                  <span>Автоусиление микрофона</span>
                  <input
                    type="checkbox"
                    checked={autoGainControl}
                    onChange={(event) => void changeAudioProcessing({ noiseSuppression, autoGainControl: event.target.checked })}
                    className="h-4 w-4 accent-[#7186ff]"
                  />
                </label>
              </div>
              <div className="mt-3">
                <div className="mb-1 flex items-center justify-between text-[11px] text-white/45">
                  <span>Чувствительность активации голоса</span>
                  <span className="tabular-nums">{Math.round(vadThreshold * 1000) / 10}%</span>
                </div>
                <input
                  aria-label="Порог активации голоса"
                  type="range"
                  min="0.005"
                  max="0.12"
                  step="0.005"
                  value={vadThreshold}
                  onChange={(event) => changeVadThreshold(Number(event.target.value))}
                  className="w-full accent-[#7186ff]"
                />
                <div className="flex justify-between text-[10px] text-white/30">
                  <span>Высокая чувствительность</span>
                  <span>Меньше фонового шума</span>
                </div>
              </div>
            </div>
          )}
          {voiceChannel && (
            <div className="flex flex-wrap gap-3 border-b border-white/10 bg-[#151922] px-5 py-3">
              <label className="flex min-w-56 flex-1 flex-col gap-1 text-[11px] text-white/45">
                Микрофон
                <select
                  value={inputDeviceId}
                  onChange={(event) => void changeInputDevice(event.target.value)}
                  className="rounded-lg border border-white/10 bg-[#10141c] px-3 py-2 text-xs text-white/80"
                >
                  <option value="">Устройство по умолчанию</option>
                  {audioInputs.map((device) => (
                    <option key={device.deviceId} value={device.deviceId}>
                      {device.label}
                    </option>
                  ))}
                </select>
              </label>
              <label className="flex min-w-56 flex-1 flex-col gap-1 text-[11px] text-white/45">
                Вывод звука
                <select
                  value={outputDeviceId}
                  onChange={(event) => void changeOutputDevice(event.target.value)}
                  className="rounded-lg border border-white/10 bg-[#10141c] px-3 py-2 text-xs text-white/80"
                >
                  <option value="">Устройство по умолчанию</option>
                  {audioOutputs.map((device) => (
                    <option key={device.deviceId} value={device.deviceId}>
                      {device.label}
                    </option>
                  ))}
                </select>
              </label>
            </div>
          )}
          {voiceChannel && screenShares.length > 0 && (
            <div className="grid grid-cols-1 gap-3 border-b border-white/10 px-5 py-4 lg:grid-cols-2">
              {screenShares.map((share) => (
                <ScreenShareTile key={share.userId} share={share} />
              ))}
            </div>
          )}
          {error && <div className="m-4 rounded-lg border border-red-400/25 bg-red-500/10 px-4 py-3 text-sm text-red-200">{error}</div>}
          {selectedChannel ? (
            <>
              <div className="border-b border-white/10 px-6 py-4">
                <div className="font-semibold">
                  <span className="mr-2 text-[#8f9cff]">#</span>
                  {selectedChannel.name}
                </div>
                <div className="mt-1 text-xs text-white/35">{selectedChannel.description || 'Текстовый канал сообщества'}</div>
              </div>
              <div className="flex-1 space-y-4 overflow-y-auto px-6 py-5">
                {channelLoading && messages.length === 0 && <p className="text-sm text-white/40">Загружаем историю…</p>}
                {!channelLoading && messages.length === 0 && <div className="flex h-full min-h-48 items-center justify-center text-sm text-white/35">Здесь пока тихо. Напиши первое сообщение.</div>}
                {messages.map((message) => (
                  <article key={message.id} className="group flex gap-3">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-[#4058a8] to-[#7544a1] text-xs font-bold">
                      {message.senderId === user?.id ? 'Я' : 'AV'}
                    </div>
                    <div className="min-w-0">
                      <div className="flex items-baseline gap-2">
                        <span className="text-sm font-semibold">{message.senderId === user?.id ? user?.username : 'Участник'}</span>
                        <time className="text-[10px] text-white/30">{new Date(message.createdAt).toLocaleString()}</time>
                        {message.editedAt && <span className="text-[10px] text-white/30">изменено</span>}
                      </div>
                      <p className="mt-1 whitespace-pre-wrap break-words text-sm text-white/80">{message.deleted ? <i className="text-white/30">Сообщение удалено</i> : message.content}</p>
                      {!message.deleted && message.attachment && (
                        <div className="mt-2 max-w-sm rounded-lg border border-white/10 bg-[#1b1f28] p-3">
                          <div className="text-xs font-medium">{message.attachment.originalName}</div>
                          <div className="mt-1 text-[10px] text-white/40">
                            {(message.attachment.sizeBytes / 1024).toFixed(1)} КБ · {message.attachment.mimeType}
                          </div>
                          {message.attachment.mimeType.startsWith('image/') && <ChannelAttachmentImage attachment={message.attachment} />}
                          <button
                            onClick={async () => {
                              try {
                                const blob = await averon.downloadAttachment(message.attachment!.id);
                                const url = URL.createObjectURL(blob);
                                const link = document.createElement('a');
                                link.href = url;
                                link.download = message.attachment!.originalName;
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
                      )}
                    </div>
                  </article>
                ))}
                <div ref={bottomRef} />
              </div>
              <form onSubmit={sendMessage} className="border-t border-white/10 p-4">
                {attachmentFile && (
                  <div className="mb-2 flex items-center justify-between rounded-lg bg-[#202431] px-3 py-2 text-xs">
                    <span className="truncate">{attachmentFile.name}</span>
                    <button type="button" onClick={() => setAttachmentFile(null)} className="ml-3 text-white/50">
                      ×
                    </button>
                  </div>
                )}
                <div className="flex items-end gap-3 rounded-xl border border-white/10 bg-[#1b1f28] p-2 focus-within:border-[#7186ff]/60">
                  {!isGuest && <label className="cursor-pointer rounded-lg border border-white/10 px-3 py-2 text-xs">
                    ＋
                    <input
                      type="file"
                      accept="image/jpeg,image/png,image/webp,image/gif,application/pdf,text/plain"
                      className="hidden"
                      onChange={(e) => setAttachmentFile(e.target.files?.[0] || null)}
                    />
                  </label>}
                  <textarea
                    value={draft}
                    onChange={(event) => setDraft(event.target.value)}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter' && !event.shiftKey) {
                        event.preventDefault();
                        void sendMessage(event as unknown as React.FormEvent);
                      }
                    }}
                    rows={1}
                    maxLength={4000}
                    placeholder={`Написать в #${selectedChannel.name}`}
                    className="max-h-32 min-h-10 flex-1 resize-y bg-transparent px-2 py-2 text-sm outline-none placeholder:text-white/30"
                  />
                  <button disabled={(!draft.trim() && !attachmentFile) || sending} className="rounded-lg bg-[#586ff0] px-4 py-2 text-sm font-semibold hover:bg-[#6c80ff] disabled:opacity-40">
                    {sending ? '…' : 'Отправить'}
                  </button>
                </div>
                <p className="mt-2 px-2 text-[10px] text-white/25">Enter отправляет · Shift+Enter переносит строку</p>
              </form>
            </>
          ) : (
            <div className="flex flex-1 items-center justify-center p-8 text-center">
              <div>
                <div className="mb-3 text-4xl text-[#687df4]">AV</div>
                <h1 className="text-xl font-semibold">{selectedServer ? 'Выбери текстовый канал' : 'Добро пожаловать в AVERON'}</h1>
                <p className="mt-2 max-w-md text-sm text-white/40">
                  {selectedServer ? 'Каналы сообщества появятся в соседней панели.' : 'Выбери сообщество слева или создай новое, чтобы начать общение.'}
                </p>
              </div>
            </div>
          )}
        </section>
        <aside className="hidden min-h-0 flex-col border-l border-white/[0.07] bg-[#141620] p-4 xl:flex"><div className="mb-5 flex items-center justify-between"><span className="text-[10px] font-bold uppercase tracking-[0.18em] text-white/40">Участники</span><span className="rounded-full bg-white/[0.06] px-2 py-1 text-[10px] text-white/45">{voiceParticipants.length + (voiceChannel ? 1 : 0)}</span></div>{voiceChannel ? <><div className="mb-3 text-[10px] font-semibold uppercase tracking-wider text-emerald-300/70">В голосовом · {voiceChannel.name}</div><div className="mb-3 flex items-center gap-3 rounded-xl bg-[#202538] p-3"><span className="flex h-9 w-9 items-center justify-center rounded-full bg-gradient-to-br from-[#536cff] to-[#9b55e8] text-xs font-bold">AV</span><div className="min-w-0"><div className="truncate text-xs font-semibold">{user?.username || "Вы"}</div><div className="text-[10px] text-emerald-300/70">Вы · {voiceMuted ? "микрофон выключен" : "на связи"}</div></div></div>{voiceParticipants.map((participant)=><div key={participant.userId} className="mb-2 flex items-center gap-3 rounded-xl px-2 py-2 hover:bg-white/[0.04]"><span className="flex h-9 w-9 items-center justify-center rounded-full bg-gradient-to-br from-[#34446f] to-[#7652a6] text-xs font-bold">{participant.username.slice(0,1).toUpperCase()}</span><div className="min-w-0"><div className="truncate text-xs font-medium">{participant.username}</div><div className="text-[10px] text-white/35">{participant.speaking ? "Говорит сейчас" : participant.muted ? "Микрофон выключен" : "В сети"}</div></div><span className={`ml-auto h-2 w-2 rounded-full ${participant.speaking ? "bg-emerald-400 shadow-[0_0_8px_#34d399]" : "bg-white/20"}`} /></div>)}</> : <div className="rounded-xl border border-dashed border-white/10 p-4 text-xs leading-5 text-white/35">Список участников появится здесь после подключения к голосовому каналу.</div>}<div className="mt-auto border-t border-white/[0.07] pt-4"><div className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-white/35">Статус</div><div className="flex items-center gap-2 text-xs text-white/55"><span className="h-2 w-2 rounded-full bg-emerald-400" />{isGuest ? "Гостевой просмотр" : "Аккаунт подключён"}</div></div></aside>
      </div>
    </main>
  );
}
