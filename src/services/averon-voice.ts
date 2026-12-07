import { Device, type types as MediasoupTypes } from 'mediasoup-client';
import { averon } from '@/services/averon';

type VoicePeer = { producerId: string; userId: string; kind: 'audio' | 'video' };
type VoiceAck = { ok: boolean; error?: string; routerRtpCapabilities?: MediasoupTypes.RtpCapabilities; peers?: VoicePeer[] };
type TransportAck = { ok: boolean; error?: string; transport?: {
  id: string; iceParameters: MediasoupTypes.IceParameters;
  iceCandidates: MediasoupTypes.IceCandidate[]; dtlsParameters: MediasoupTypes.DtlsParameters;
  sctpParameters?: MediasoupTypes.SctpParameters;
} };
type ConsumerAck = { ok: boolean; error?: string; consumer?: {
  id: string; producerId: string; kind: 'audio' | 'video';
  rtpParameters: MediasoupTypes.RtpParameters; type: MediasoupTypes.ConsumerType;
  producerPaused: boolean;
} };

function emitAck<T>(event: string, payload: unknown): Promise<T> {
  const socket = averon.socket();
  if (!socket?.connected) return Promise.reject(new Error('Нет соединения с AVERON'));
  return new Promise((resolve, reject) => {
    socket.emit(event, payload, (result: T & { ok?: boolean; error?: string }) => {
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
  private channelId: string | null = null;
  private pendingProducers: VoicePeer[] = [];
  private readonly consumed = new Set<string>();
  private readonly audioElements = new Map<string, HTMLAudioElement>();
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
    try {
      this.stream = await navigator.mediaDevices.getUserMedia({ audio: {
        echoCancellation: true, noiseSuppression: true, autoGainControl: true
      }, video: false });
      const joined = await emitAck<VoiceAck>('averon:voice:join', { serverId, channelId });
      if (!joined.routerRtpCapabilities) throw new Error('Сервер не передал RTP-возможности');
      this.device = new Device();
      await this.device.load({ routerRtpCapabilities: joined.routerRtpCapabilities });
      const [sendInfo, recvInfo] = await Promise.all([
        emitAck<TransportAck>('averon:voice:transport:create', { channelId, direction: 'send' }),
        emitAck<TransportAck>('averon:voice:transport:create', { channelId, direction: 'recv' })
      ]);
      if (!sendInfo.transport || !recvInfo.transport) throw new Error('Сервер не создал WebRTC-транспорты');
      this.sendTransport = this.device.createSendTransport(sendInfo.transport);
      this.recvTransport = this.device.createRecvTransport(recvInfo.transport);
      this.sendTransport.on('connect', ({ dtlsParameters }, callback, errback) => {
        emitAck('averon:voice:transport:connect', { channelId, transportId: this.sendTransport?.id, dtlsParameters })
          .then(() => callback()).catch(errback);
      });
      this.recvTransport.on('connect', ({ dtlsParameters }, callback, errback) => {
        emitAck('averon:voice:transport:connect', { channelId, transportId: this.recvTransport?.id, dtlsParameters })
          .then(() => callback()).catch(errback);
      });
      this.sendTransport.on('produce', ({ kind, rtpParameters }, callback, errback) => {
        emitAck<{ producerId: string }>('averon:voice:produce', {
          channelId, transportId: this.sendTransport?.id, kind, rtpParameters
        }).then(({ producerId }) => callback({ id: producerId })).catch(errback);
      });
      const audioTrack = this.stream.getAudioTracks()[0];
      if (!audioTrack) throw new Error('Микрофон не найден');
      await this.sendTransport.produce({ track: audioTrack });
      for (const peer of [...(joined.peers ?? []), ...this.pendingProducers]) await this.consume(peer);
      this.pendingProducers = [];
    } catch (error) {
      await this.leave();
      throw error;
    }
  }

  private async consume(peer: VoicePeer): Promise<void> {
    if (!this.device || !this.recvTransport || !this.channelId || this.consumed.has(peer.producerId)) return;
    this.consumed.add(peer.producerId);
    try {
      const result = await emitAck<ConsumerAck>('averon:voice:consume', {
        channelId: this.channelId, transportId: this.recvTransport.id,
        producerId: peer.producerId, rtpCapabilities: this.device.rtpCapabilities
      });
      if (!result.consumer) throw new Error('Сервер не создал входящий медиапоток');
      const consumer = await this.recvTransport.consume(result.consumer);
      const stream = new MediaStream([consumer.track]);
      const element = document.createElement(consumer.kind === 'audio' ? 'audio' : 'video');
      element.autoplay = true;
      element.playsInline = true;
      element.srcObject = stream;
      if (element instanceof HTMLAudioElement) {
        element.controls = false;
        this.audioElements.set(consumer.id, element);
      } else {
        element.className = 'averon-remote-video';
      }
      document.body.appendChild(element);
      await emitAck('averon:voice:consumer:resume', { channelId: this.channelId, consumerId: consumer.id });
      consumer.on('transportclose', () => this.removeMedia(consumer.id));
      consumer.on('trackended', () => this.removeMedia(consumer.id));
    } catch (error) {
      this.consumed.delete(peer.producerId);
      throw error;
    }
  }

  private removeMedia(consumerId: string) {
    const element = this.audioElements.get(consumerId);
    if (element) {
      element.pause();
      element.srcObject = null;
      element.remove();
      this.audioElements.delete(consumerId);
    }
  }

  setMuted(muted: boolean): void {
    for (const track of this.stream?.getAudioTracks() ?? []) track.enabled = !muted;
  }

  async leave(): Promise<void> {
    const socket = averon.socket();
    if (this.channelId && socket?.connected) {
      socket.off('averon:voice:new-producer', this.onNewProducer);
      socket.emit('averon:voice:leave', { channelId: this.channelId });
    }
    this.sendTransport?.close();
    this.recvTransport?.close();
    this.sendTransport = null;
    this.recvTransport = null;
    this.device = null;
    this.stream?.getTracks().forEach((track) => track.stop());
    this.stream = null;
    for (const id of this.audioElements.keys()) this.removeMedia(id);
    this.consumed.clear();
    this.pendingProducers = [];
    this.channelId = null;
  }
}
