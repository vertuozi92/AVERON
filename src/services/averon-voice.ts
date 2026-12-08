import { Device, type types as MediasoupTypes } from 'mediasoup-client';
import { averon } from '@/services/averon';

type VoicePeer = { producerId: string; userId: string; username?: string; kind: 'audio' | 'video' };
export type VoiceParticipant = { userId: string; username: string; speaking: boolean; muted?: boolean };
export type VoiceScreenShare = { userId: string; username: string; stream: MediaStream };
export type VoiceAudioDevice = { deviceId: string; label: string };
type VoiceAck = { ok: boolean; error?: string; routerRtpCapabilities?: MediasoupTypes.RtpCapabilities; peers?: VoicePeer[] };
type TransportAck = {
  ok: boolean;
  error?: string;
  transport?: {
    id: string;
    iceParameters: MediasoupTypes.IceParameters;
    iceCandidates: MediasoupTypes.IceCandidate[];
    dtlsParameters: MediasoupTypes.DtlsParameters;
    sctpParameters?: MediasoupTypes.SctpParameters;
  };
};
type ConsumerAck = {
  ok: boolean;
  error?: string;
  consumer?: {
    id: string;
    producerId: string;
    kind: 'audio' | 'video';
    rtpParameters: MediasoupTypes.RtpParameters;
    type: MediasoupTypes.Consumer['type'];
    producerPaused: boolean;
  };
};

function emitAck<T>(event: string, payload: unknown): Promise<T> {
  const socket = averon.socket();
  if (!socket?.connected) return Promise.reject(new Error('Нет соединения с AVERON'));
  return new Promise((resolve, reject) => {
    const timeout = window.setTimeout(() => {
      reject(new Error('Сервер не ответил на запрос голосовой связи. Проверьте соединение и попробуйте ещё раз.'));
    }, 15000);
    socket.emit(event, payload, (result: T & { ok?: boolean; error?: string }) => {
      window.clearTimeout(timeout);
      if (!result?.ok) reject(new Error(result?.error || 'Ошибка голосового соединения'));
      else resolve(result);
    });
  });
}

export class AveronVoiceSession {
  private device: Device | null = null;
  private sendTransport: MediasoupTypes.Transport | null = null;
  private recvTransport: MediasoupTypes.Transport | null = null;
  private stream: MediaStream | null = null;
  private microphoneProducer: MediasoupTypes.Producer | null = null;
  private inputDeviceId = '';
  private outputDeviceId = '';
  private noiseSuppression = true;
  private autoGainControl = true;
  private vadThreshold = 0.035;
  private screenStream: MediaStream | null = null;
  private screenProducer: MediasoupTypes.Producer | null = null;
  private screenAudioProducer: MediasoupTypes.Producer | null = null;
  private readonly remoteScreens = new Map<string, VoiceScreenShare>();
  private readonly videoConsumerUsers = new Map<string, string>();
  private channelId: string | null = null;
  private pendingProducers: VoicePeer[] = [];
  private readonly consumed = new Set<string>();
  private readonly audioElements = new Map<string, { element: HTMLAudioElement; userId: string }>();
  private readonly peerVolumes = new Map<string, number>();
  private deafened = false;
  private moderatedMuted = false;
  private participants = new Map<string, VoiceParticipant>();
  private audioContext: AudioContext | null = null;
  private analyser: AnalyserNode | null = null;
  private speakingFrame: number | null = null;
  private localSpeaking = false;
  private quietSince = 0;
  onParticipantsChange?: (participants: VoiceParticipant[]) => void;
  onLocalSpeakingChange?: (speaking: boolean) => void;
  onInputLevelChange?: (level: number) => void;
  onScreenSharesChange?: (shares: VoiceScreenShare[]) => void;
  onModeratedMute?: (muted: boolean) => void;
  onKicked?: () => void;
  configureAudioDevices(inputDeviceId: string, outputDeviceId: string): void {
    this.inputDeviceId = inputDeviceId;
    this.outputDeviceId = outputDeviceId;
    for (const { element } of this.audioElements.values()) void this.applyOutputDevice(element);
  }
  configureAudioProcessing(options: { noiseSuppression: boolean; autoGainControl: boolean; vadThreshold: number }): void {
    this.noiseSuppression = options.noiseSuppression;
    this.autoGainControl = options.autoGainControl;
    this.vadThreshold = Math.max(0.005, Math.min(0.12, options.vadThreshold));
  }
  async setAudioProcessing(options: { noiseSuppression: boolean; autoGainControl: boolean }): Promise<void> {
    if (!this.channelId || !this.sendTransport || !this.microphoneProducer) {
      this.noiseSuppression = options.noiseSuppression;
      this.autoGainControl = options.autoGainControl;
      return;
    }
    const nextStream = await navigator.mediaDevices.getUserMedia({
      audio: {
        ...(this.inputDeviceId ? { deviceId: { exact: this.inputDeviceId } } : {}),
        echoCancellation: true,
        noiseSuppression: options.noiseSuppression,
        autoGainControl: options.autoGainControl,
      },
      video: false,
    });
    const nextTrack = nextStream.getAudioTracks()[0];
    if (!nextTrack) {
      nextStream.getTracks().forEach((track) => track.stop());
      throw new Error('Микрофон не предоставил аудиопоток');
    }
    try {
      await this.microphoneProducer.replaceTrack({ track: nextTrack });
      const previous = this.stream;
      this.stream = nextStream;
      this.noiseSuppression = options.noiseSuppression;
      this.autoGainControl = options.autoGainControl;
      previous?.getTracks().forEach((track) => track.stop());
      this.stopSpeakingDetection();
      this.startSpeakingDetection();
    } catch (error) {
      nextStream.getTracks().forEach((track) => track.stop());
      throw error;
    }
  }
  setVadThreshold(value: number): void {
    this.vadThreshold = Math.max(0.005, Math.min(0.12, value));
  }
  private async applyOutputDevice(element: HTMLAudioElement): Promise<void> {
    if (!this.outputDeviceId) return;
    const media = element as HTMLAudioElement & { setSinkId?: (deviceId: string) => Promise<void> };
    if (media.setSinkId) {
      try {
        await media.setSinkId(this.outputDeviceId);
      } catch {
        /* Device may have disappeared. */
      }
    }
  }
  async setInputDevice(deviceId: string): Promise<void> {
    if (!this.channelId || !this.sendTransport || !this.microphoneProducer) {
      this.inputDeviceId = deviceId;
      return;
    }
    const nextStream = await navigator.mediaDevices.getUserMedia({
      audio: {
        ...(deviceId ? { deviceId: { exact: deviceId } } : {}),
        echoCancellation: true,
        noiseSuppression: this.noiseSuppression,
        autoGainControl: this.autoGainControl,
      },
      video: false,
    });
    const nextTrack = nextStream.getAudioTracks()[0];
    if (!nextTrack) {
      nextStream.getTracks().forEach((track) => track.stop());
      throw new Error('Выбранный микрофон не предоставил аудиопоток');
    }
    try {
      await this.microphoneProducer.replaceTrack({ track: nextTrack });
      this.inputDeviceId = deviceId;
      const previous = this.stream;
      this.stream = nextStream;
      previous?.getTracks().forEach((track) => track.stop());
      this.stopSpeakingDetection();
      this.startSpeakingDetection();
    } catch (error) {
      nextStream.getTracks().forEach((track) => track.stop());
      throw error;
    }
  }
  async setOutputDevice(deviceId: string): Promise<void> {
    this.outputDeviceId = deviceId;
    for (const { element } of this.audioElements.values()) {
      const media = element as HTMLAudioElement & { setSinkId?: (deviceId: string) => Promise<void> };
      if (!media.setSinkId) throw new Error('Выбор устройства вывода не поддерживается этим браузером');
      await media.setSinkId(deviceId);
    }
  }

  private publishScreenShares() {
    this.onScreenSharesChange?.([...this.remoteScreens.values(), ...(this.screenStream ? [{ userId: '__local__', username: 'Вы', stream: this.screenStream }] : [])]);
  }
  private onPeerJoined = (peer: { userId: string; username?: string }) => {
    if (!peer?.userId) return;
    this.participants.set(peer.userId, { userId: peer.userId, username: peer.username || 'Участник', speaking: false });
    this.publishParticipants();
  };
  private onPeerSpeaking = (peer: { userId: string; speaking: boolean }) => {
    if (!peer?.userId) return;
    const participant = this.participants.get(peer.userId);
    if (!participant) return;
    this.participants.set(peer.userId, { ...participant, speaking: peer.speaking });
    this.publishParticipants();
  };
  private onParticipantMuted = (peer: { userId: string; muted: boolean }) => {
    if (!peer?.userId || typeof peer.muted !== 'boolean') return;
    const participant = this.participants.get(peer.userId);
    if (!participant) return;
    this.participants.set(peer.userId, { ...participant, muted: peer.muted, speaking: peer.muted ? false : participant.speaking });
    this.publishParticipants();
  };
  private onPeerLeft = (peer: { userId: string }) => {
    if (!peer?.userId) return;
    this.participants.delete(peer.userId);
    this.publishParticipants();
  };
  private publishParticipants() {
    this.onParticipantsChange?.([...this.participants.values()]);
  }
  private onProducerClosed = (payload: { consumerId?: string }) => {
    if (payload?.consumerId) this.removeMedia(payload.consumerId);
  };
  private handleModeratedMute = (payload: { muted?: boolean }) => {
    if (typeof payload?.muted !== 'boolean') return;
    this.moderatedMuted = payload.muted;
    if (payload.muted) this.setMuted(true);
    this.onModeratedMute?.(payload.muted);
  };
  private handleKicked = () => {
    this.onKicked?.();
    void this.leave();
  };
  private onNewProducer = (peer: VoicePeer) => {
    if (!this.device || !this.recvTransport || !this.channelId) {
      this.pendingProducers.push(peer);
      return;
    }
    void this.consume(peer).catch(() => undefined);
  };

  async join(serverId: string, channelId: string): Promise<void> {
    if (this.channelId) await this.leave();
    const socket = averon.socket();
    if (!socket?.connected) throw new Error('Нет соединения с сервером');
    this.channelId = channelId;
    this.pendingProducers = [];
    socket.on('averon:voice:new-producer', this.onNewProducer);
    socket.on('averon:voice:peer-joined', this.onPeerJoined);
    socket.on('averon:voice:peer-left', this.onPeerLeft);
    socket.on('averon:voice:speaking', this.onPeerSpeaking);
    socket.on('averon:voice:participant-muted', this.onParticipantMuted);
    socket.on('averon:voice:producer-closed', this.onProducerClosed);
    socket.on('averon:voice:moderated-mute', this.handleModeratedMute);
    socket.on('averon:voice:kicked', this.handleKicked);
    try {
      this.stream = await navigator.mediaDevices.getUserMedia({
        audio: {
          ...(this.inputDeviceId ? { deviceId: { exact: this.inputDeviceId } } : {}),
          echoCancellation: true,
          noiseSuppression: this.noiseSuppression,
          autoGainControl: this.autoGainControl,
        },
        video: false,
      });
      const joined = await emitAck<VoiceAck>('averon:voice:join', { serverId, channelId });
      if (!joined.routerRtpCapabilities) throw new Error('Сервер не передал RTP-возможности');
      this.participants.clear();
      for (const peer of joined.peers ?? []) this.participants.set(peer.userId, { userId: peer.userId, username: peer.username || 'Участник', speaking: false });
      this.publishParticipants();
      this.device = new Device();
      await this.device.load({ routerRtpCapabilities: joined.routerRtpCapabilities });
      const [sendInfo, recvInfo] = await Promise.all([
        emitAck<TransportAck>('averon:voice:transport:create', { channelId, direction: 'send' }),
        emitAck<TransportAck>('averon:voice:transport:create', { channelId, direction: 'recv' }),
      ]);
      if (!sendInfo.transport || !recvInfo.transport) throw new Error('Сервер не создал WebRTC-транспорты');
      this.sendTransport = this.device.createSendTransport(sendInfo.transport);
      this.recvTransport = this.device.createRecvTransport(recvInfo.transport);
      this.sendTransport.on('connect', ({ dtlsParameters }, callback, errback) => {
        emitAck('averon:voice:transport:connect', { channelId, transportId: this.sendTransport?.id, dtlsParameters })
          .then(() => callback())
          .catch(errback);
      });
      this.recvTransport.on('connect', ({ dtlsParameters }, callback, errback) => {
        emitAck('averon:voice:transport:connect', { channelId, transportId: this.recvTransport?.id, dtlsParameters })
          .then(() => callback())
          .catch(errback);
      });
      this.sendTransport.on('produce', ({ kind, rtpParameters }, callback, errback) => {
        emitAck<{ producerId: string }>('averon:voice:produce', {
          channelId,
          transportId: this.sendTransport?.id,
          kind,
          rtpParameters,
        })
          .then(({ producerId }) => callback({ id: producerId }))
          .catch(errback);
      });
      const audioTrack = this.stream.getAudioTracks()[0];
      if (!audioTrack) throw new Error('Микрофон не найден');
      this.startSpeakingDetection();
      this.microphoneProducer = await this.sendTransport.produce({ track: audioTrack });
      for (const peer of [...(joined.peers ?? []), ...this.pendingProducers]) await this.consume(peer);
      this.pendingProducers = [];
    } catch (error) {
      await this.leave();
      throw error;
    }
  }

  private stopSpeakingDetection(): void {
    if (this.speakingFrame !== null) window.cancelAnimationFrame(this.speakingFrame);
    this.speakingFrame = null;
    this.audioContext?.close().catch(() => undefined);
    this.audioContext = null;
    this.analyser = null;
  }

  private startSpeakingDetection(): void {
    const Context = window.AudioContext;
    if (!Context || !this.stream) return;
    try {
      this.audioContext = new Context();
      const source = this.audioContext.createMediaStreamSource(this.stream);
      this.analyser = this.audioContext.createAnalyser();
      this.analyser.fftSize = 512;
      source.connect(this.analyser);
      const samples = new Uint8Array(this.analyser.fftSize);
      const tick = () => {
        if (!this.analyser || !this.channelId) return;
        this.analyser.getByteTimeDomainData(samples);
        let sum = 0;
        for (const sample of samples) {
          const normalized = (sample - 128) / 128;
          sum += normalized * normalized;
        }
        const rms = Math.sqrt(sum / samples.length);
        this.onInputLevelChange?.(Math.min(1, rms * 4));
        const now = performance.now();
        if (rms > this.vadThreshold) this.quietSince = 0;
        else if (this.localSpeaking && this.quietSince === 0) this.quietSince = now;
        const nextSpeaking = rms > this.vadThreshold || (this.localSpeaking && this.quietSince > 0 && now - this.quietSince < 450);
        if (nextSpeaking !== this.localSpeaking) {
          this.localSpeaking = nextSpeaking;
          this.onLocalSpeakingChange?.(nextSpeaking);
          const socket = averon.socket();
          if (socket?.connected) socket.emit('averon:voice:speaking', { channelId: this.channelId, speaking: nextSpeaking });
        }
        this.speakingFrame = window.requestAnimationFrame(tick);
      };
      void this.audioContext
        .resume()
        .then(tick)
        .catch(() => undefined);
    } catch {
      this.audioContext?.close().catch(() => undefined);
      this.audioContext = null;
      this.analyser = null;
    }
  }

  private async consume(peer: VoicePeer): Promise<void> {
    if (!this.device || !this.recvTransport || !this.channelId || this.consumed.has(peer.producerId)) return;
    this.consumed.add(peer.producerId);
    try {
      const result = await emitAck<ConsumerAck>('averon:voice:consume', {
        channelId: this.channelId,
        transportId: this.recvTransport.id,
        producerId: peer.producerId,
        rtpCapabilities: this.device.rtpCapabilities,
      });
      if (!result.consumer) throw new Error('Сервер не создал входящий медиапоток');
      const consumer = await this.recvTransport.consume(result.consumer);
      const stream = new MediaStream([consumer.track]);
      if (consumer.kind === 'audio') {
        const element = document.createElement('audio');
        element.autoplay = true;
        element.srcObject = stream;
        element.volume = this.peerVolumes.get(peer.userId) ?? 1;
        element.muted = this.deafened;
        void this.applyOutputDevice(element);
        this.audioElements.set(consumer.id, { element, userId: peer.userId });
        document.body.appendChild(element);
      } else {
        this.remoteScreens.set(peer.userId, { userId: peer.userId, username: peer.username || 'Участник', stream });
        this.videoConsumerUsers.set(consumer.id, peer.userId);
        this.publishScreenShares();
      }
      await emitAck('averon:voice:consumer:resume', { channelId: this.channelId, consumerId: consumer.id });
      consumer.on('transportclose', () => this.removeMedia(consumer.id));
      consumer.on('trackended', () => this.removeMedia(consumer.id));
    } catch (error) {
      this.consumed.delete(peer.producerId);
      throw error;
    }
  }

  private removeMedia(consumerId: string) {
    const videoUserId = this.videoConsumerUsers.get(consumerId);
    if (videoUserId) {
      this.videoConsumerUsers.delete(consumerId);
      this.remoteScreens.delete(videoUserId);
      this.publishScreenShares();
    }
    const entry = this.audioElements.get(consumerId);
    if (entry) {
      entry.element.pause();
      entry.element.srcObject = null;
      entry.element.remove();
      this.audioElements.delete(consumerId);
    }
  }

  async startScreenShare(): Promise<void> {
    if (!this.channelId || !this.sendTransport) throw new Error('Сначала подключитесь к голосовому каналу');
    if (this.screenProducer) return;
    if (!navigator.mediaDevices?.getDisplayMedia) throw new Error('Демонстрация экрана не поддерживается этим браузером');
    const capture = await navigator.mediaDevices.getDisplayMedia({ video: { frameRate: 15 }, audio: true });
    const track = capture.getVideoTracks()[0];
    if (!track) {
      capture.getTracks().forEach((item) => item.stop());
      throw new Error('Не удалось получить изображение экрана');
    }
    this.screenStream = capture;
    this.publishScreenShares();
    track.onended = () => {
      void this.stopScreenShare();
    };
    try {
      this.screenProducer = await this.sendTransport.produce({ track, appData: { source: 'screen' } });
      const systemAudioTrack = capture.getAudioTracks()[0];
      if (systemAudioTrack) {
        try {
          this.screenAudioProducer = await this.sendTransport.produce({ track: systemAudioTrack, appData: { source: 'screen-audio' } });
        } catch {
          systemAudioTrack.stop();
        }
      }
    } catch (error) {
      capture.getTracks().forEach((item) => item.stop());
      this.screenStream = null;
      this.publishScreenShares();
      throw error;
    }
  }

  async stopScreenShare(): Promise<void> {
    const socket = averon.socket();
    for (const producerId of [this.screenProducer?.id, this.screenAudioProducer?.id]) {
      if (producerId && this.channelId && socket?.connected) {
        socket.emit('averon:voice:producer:close', { channelId: this.channelId, producerId });
      }
    }
    this.screenProducer?.close();
    this.screenProducer = null;
    this.screenAudioProducer?.close();
    this.screenAudioProducer = null;
    this.screenStream?.getTracks().forEach((track) => track.stop());
    this.screenStream = null;
    this.publishScreenShares();
  }

  setPeerVolume(userId: string, volume: number): void {
    const normalized = Math.max(0, Math.min(1, volume));
    this.peerVolumes.set(userId, normalized);
    for (const entry of this.audioElements.values()) if (entry.userId === userId) entry.element.volume = normalized;
  }

  setDeafened(deafened: boolean): void {
    this.deafened = deafened;
    for (const entry of this.audioElements.values()) entry.element.muted = deafened;
  }

  async moderatePeer(targetUserId: string, action: 'mute' | 'unmute' | 'kick'): Promise<void> {
    if (!this.channelId) throw new Error('Вы не подключены к голосовому каналу');
    await emitAck('averon:voice:moderate', { channelId: this.channelId, targetUserId, action });
  }

  isDeafened(): boolean {
    return this.deafened;
  }

  setMuted(muted: boolean): void {
    if (!muted && this.moderatedMuted) return;
    for (const track of this.stream?.getAudioTracks() ?? []) track.enabled = !muted;
  }

  async leave(): Promise<void> {
    const socket = averon.socket();
    if (this.channelId && socket?.connected) {
      socket.off('averon:voice:new-producer', this.onNewProducer);
      socket.off('averon:voice:peer-joined', this.onPeerJoined);
      socket.off('averon:voice:peer-left', this.onPeerLeft);
      socket.off('averon:voice:speaking', this.onPeerSpeaking);
      socket.off('averon:voice:participant-muted', this.onParticipantMuted);
      socket.off('averon:voice:producer-closed', this.onProducerClosed);
      socket.off('averon:voice:moderated-mute', this.handleModeratedMute);
      socket.off('averon:voice:kicked', this.handleKicked);
      if (this.localSpeaking) socket.emit('averon:voice:speaking', { channelId: this.channelId, speaking: false });
      socket.emit('averon:voice:leave', { channelId: this.channelId });
    }
    this.stopSpeakingDetection();
    this.localSpeaking = false;
    this.quietSince = 0;
    this.onLocalSpeakingChange?.(false);
    this.onInputLevelChange?.(0);
    await this.stopScreenShare();
    this.remoteScreens.clear();
    this.videoConsumerUsers.clear();
    this.publishScreenShares();
    this.microphoneProducer?.close();
    this.microphoneProducer = null;
    this.sendTransport?.close();
    this.recvTransport?.close();
    this.sendTransport = null;
    this.recvTransport = null;
    this.device = null;
    this.stream?.getTracks().forEach((track) => track.stop());
    this.stream = null;
    for (const id of this.audioElements.keys()) this.removeMedia(id);
    this.consumed.clear();
    this.participants.clear();
    this.publishParticipants();
    this.pendingProducers = [];
    this.channelId = null;
  }
}
