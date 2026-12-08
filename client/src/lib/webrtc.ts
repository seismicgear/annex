/**
 * Native WebRTC session manager.
 *
 * Connects to the Annex native Rust SFU via WebSocket signaling
 * using direct RTCPeerConnection for voice, video, and screen sharing.
 *
 * The SFU forwards each participant's audio, camera and screen separately.
 * Camera and screen slots are negotiated before either capture is enabled.
 */

import type { VoiceMediaState, VoiceMediaStateEvent } from '@/types';
import { getE2eControls } from './e2e-store';
import { NativeIceCarrier } from './native-ice-carrier';
import { NATIVE_VOICE_LABEL } from './native-voice-authority';
import { NativeVoiceClient } from './native-voice-client';
import { NativeVoiceMedia, type NativeCaptureSender } from './native-voice-media';
import type { DeviceCertificate } from './device-certificate';
import type { NativeVoiceContext, NativeMediaOffer, NativeMediaAnswer } from './native-voice-authority';

// ── Track source enum ──

export const TrackSource = {
  Microphone: 'microphone',
  Camera: 'camera',
  ScreenShare: 'screen_share',
} as const;
export type TrackSource = (typeof TrackSource)[keyof typeof TrackSource];

// ── Connection state ──

export const ConnectionState = {
  Connected: 'connected',
  Connecting: 'connecting',
  Reconnecting: 'reconnecting',
  Disconnected: 'disconnected',
} as const;
export type NativeConnectionState = (typeof ConnectionState)[keyof typeof ConnectionState];

// ── Track publication (compatible with Tauri media restore hook) ──

export interface TrackPublication {
  source: TrackSource;
  track: { mediaStreamTrack: MediaStreamTrack } | null;
  isMuted: boolean;
}

// ── Remote audio track info ──

/**
 * Pull the sender's pseudonym out of a track id.
 *
 * The SFU names each outbound track `audio-<pseudonym>` / `video-<pseudonym>`
 * for the peer whose media it carries, and that reaches the browser as the
 * MSID. It is the only per-track attribution available: before it existed the
 * client had a bag of anonymous tracks and every remote tile rendered the
 * literal string "Participant".
 *
 * Returns null for the agent (TTS) track and anything else not matching, so an
 * unrecognised track degrades to an unnamed tile rather than a wrong name.
 */
export function senderFromTrackId(trackId: string): string | null {
  const m = /^(?:audio|video|screen)-(.+)$/.exec(trackId);
  return m ? m[1] : null;
}

export interface RemoteAudioTrack {
  id: string;
  /** Pseudonym of the peer whose media this carries, if attributable. */
  sender: string | null;
  track: MediaStreamTrack;
  stream: MediaStream;
}

export interface RemoteVideoTrack {
  id: string;
  /** Pseudonym of the peer whose media this carries, if attributable. */
  sender: string | null;
  track: MediaStreamTrack;
  stream: MediaStream;
  /** Explicit source intent; RTP tracks can remain live after capture stops. */
  isPublished?: boolean;
}

// ── Signaling callbacks injected by the consumer ──

export interface SignalingCallbacks {
  sendOffer?(channelId: string, sdp: string): void;
  prepareNative?(channelId: string, certificate: DeviceCertificate): void;
  /** Use server-initiated negotiation for the entire call. */
  connect?(channelId: string, offer: NativeMediaOffer): void;
  sendMediaState?(channelId: string, generation: number, state: VoiceMediaState): void;
  /** Answer an offer the SERVER initiated — see `handleRemoteOffer`. */
  sendAnswer(channelId: string, sdp: string): void;
  sendIceCandidate(
    channelId: string,
    candidate: string,
    sdpMid: string | null,
    sdpMLineIndex: number | null,
  ): void;
}

// ── WebRtcSession ──

/**
 * Manages a single RTCPeerConnection to the Annex SFU for one voice call.
 *
 * Provides a localParticipant-compatible interface so VoicePanel inner
 * components can use it with minimal changes.
 */
export class WebRtcSession {
  // ── Public state ──

  connectionState: NativeConnectionState = ConnectionState.Disconnected;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  remoteAudioTracks: RemoteAudioTrack[] = [];
  /** Remote camera/video tracks forwarded by the SFU (one per remote sender). */
  remoteVideoTracks: RemoteVideoTrack[] = [];
  isSpeaking = false;
  /** Capture failures can occur after getUserMedia has already succeeded. */
  localMediaError: string | null = null;

  // ── Callbacks ──

  onConnectionStateChange?: (state: NativeConnectionState) => void;
  /** Fires when a remote audio track is added or removed. */
  onRemoteTracksChanged?: () => void;
  /** Fires when local publication state changes (mic/camera/screen). */
  onLocalTrackChanged?: () => void;
  onCaption?: (speaker: string, text: string) => void;

  // ── Private ──

  private pc: RTCPeerConnection | NativeIceCarrier | null = null;
  private native: NativeVoiceClient | null = null;
  private media: NativeVoiceMedia | null = null;
  private nativeSetup: AbortController | null = null;
  private connectionRequest = 0;
  private renewing = false;
  private initialMicrophoneEnabled = true;
  private answered = false;
  private handshakeTimer: ReturnType<typeof setTimeout> | null = null;
  private retiring: { pc: RTCPeerConnection | NativeIceCarrier | null; native: NativeVoiceClient | null; media: NativeVoiceMedia | null } | null = null;
  private channelId: string;
  private _identity: string;
  private signaling: SignalingCallbacks;
  private iceServers: RTCIceServer[];

  // Local tracks
  private micTrack: MediaStreamTrack | null = null;
  private micSender: NativeCaptureSender | null = null;
  private cameraTrack: MediaStreamTrack | null = null;
  private cameraSender: NativeCaptureSender | null = null;
  private screenTrack: MediaStreamTrack | null = null;
  private screenSender: NativeCaptureSender | null = null;
  /** Newer user intent supersedes pending permission/device requests. */
  private mediaRequests: Record<TrackSource, number> = {
    microphone: 0, camera: 0, screen_share: 0,
  };
  /** Serialize sender changes while allowing captures to resolve independently. */
  private mediaUpdates: Record<TrackSource, Promise<void>> = {
    microphone: Promise.resolve(), camera: Promise.resolve(), screen_share: Promise.resolve(),
  };
  /** Captures acquired but not committed to a sender yet. */
  private pendingCaptures: Record<TrackSource, Set<MediaStream>> = {
    microphone: new Set(), camera: new Set(), screen_share: new Set(),
  };
  private interruptedMedia = new Set<TrackSource>();
  private localMediaErrorSource: TrackSource | null = null;

  // Speaking detection
  private audioContext: AudioContext | null = null;
  private analyser: AnalyserNode | null = null;
  private speakingInterval: ReturnType<typeof setInterval> | null = null;

  // Pending ICE candidates received before remote description is set
  private pendingCandidates: RTCIceCandidateInit[] = [];
  private remoteDescriptionSet = false;
  private signalingUpdates: Promise<void> = Promise.resolve();
  private mediaGeneration: number | null = null;
  private remoteMediaStates = new Map<string, VoiceMediaStateEvent>();

  handleMediaState(event: VoiceMediaStateEvent): void {
    if (!this.pc || event.channelId !== this.channelId) return;
    const previous = this.remoteMediaStates.get(event.peerId);
    if (previous && (event.generation < previous.generation
      || (event.generation === previous.generation && event.revision <= previous.revision))) return;
    this.remoteMediaStates.set(event.peerId, event);
    if (event.peerId === this.identity) {
      if (event.present && this.mediaGeneration === event.generation) this.publishMediaState();
      return;
    }
    this.media?.restrict(event.peerId, event.generation, 0, event.present && event.state?.microphone === true);
    this.media?.restrict(event.peerId, event.generation, 1, event.present && event.state?.camera === true);
    this.media?.restrict(event.peerId, event.generation, 2, event.present && event.state?.screenShare === true);
    this.remoteAudioTracks = this.remoteAudioTracks.filter(publication => publication.track.readyState === 'live');
    this.remoteVideoTracks = this.remoteVideoTracks.filter(publication => publication.track.readyState === 'live').map(publication => {
      if (publication.sender !== event.peerId) return publication;
      const isPublished = this.isRemoteVideoPublished(publication.id, publication.sender);
      return publication.isPublished === isPublished ? publication : { ...publication, isPublished };
    });
    this.onRemoteTracksChanged?.();
  }

  private isRemoteVideoPublished(id: string, sender: string | null): boolean {
    const event = sender ? this.remoteMediaStates.get(sender) : undefined;
    if (!event) return true; // An authenticated native frame may arrive before its media-state hint.
    return event.present && (id.startsWith('screen-') ? event.state?.screenShare : event.state?.camera) !== false;
  }

  private publishMediaState(): void {
    if (!this.pc || this.mediaGeneration === null) return;
    this.signaling.sendMediaState?.(this.channelId, this.mediaGeneration, {
      microphone: this.isMicrophoneEnabled, camera: this.isCameraEnabled, screenShare: this.isScreenShareEnabled,
    });
  }

  constructor(
    iceServers: RTCIceServer[],
    channelId: string,
    identity: string,
    signaling: SignalingCallbacks,
  ) {
    this.iceServers = iceServers;
    this.channelId = channelId;
    this._identity = identity;
    this.signaling = signaling;
  }

  // ── Getters (localParticipant-compatible) ──

  get identity(): string {
    return this._identity;
  }

  get isMicrophoneEnabled(): boolean {
    return this.micTrack !== null && this.micTrack.readyState === 'live' && this.micTrack.enabled;
  }

  get isCameraEnabled(): boolean {
    return this.cameraTrack !== null && this.cameraTrack.readyState === 'live' && this.cameraTrack.enabled;
  }

  get isScreenShareEnabled(): boolean {
    return this.screenTrack !== null && this.screenTrack.readyState === 'live' && this.screenTrack.enabled;
  }

  wasMediaInterrupted(source: TrackSource): boolean {
    return this.interruptedMedia.has(source);
  }

  clearLocalMediaError(): void {
    if (!this.localMediaError) return;
    this.localMediaError = null;
    this.localMediaErrorSource = null;
    this.onLocalTrackChanged?.();
  }

  /**
   * Track publications map compatible with the Tauri media restore hook.
   * Keys are source strings, values have `.source`, `.track.mediaStreamTrack`, `.isMuted`.
   */
  get trackPublications(): Map<string, TrackPublication> {
    const pubs = new Map<string, TrackPublication>();
    if (this.micTrack) {
      pubs.set(TrackSource.Microphone, {
        source: TrackSource.Microphone,
        track: { mediaStreamTrack: this.micTrack },
        isMuted: !this.micTrack.enabled,
      });
    }
    if (this.cameraTrack) {
      pubs.set(TrackSource.Camera, {
        source: TrackSource.Camera,
        track: { mediaStreamTrack: this.cameraTrack },
        isMuted: !this.cameraTrack.enabled,
      });
    }
    if (this.screenTrack) {
      pubs.set(TrackSource.ScreenShare, {
        source: TrackSource.ScreenShare,
        track: { mediaStreamTrack: this.screenTrack },
        isMuted: !this.screenTrack.enabled,
      });
    }
    return pubs;
  }

  // ── Lifecycle ──

  /**
   * Create the peer connection, acquire the microphone, and send an SDP offer.
   * The caller must wire up handleAnswer/handleIceCandidate from WS messages.
   */
  async connect(options?: { microphoneEnabled?: boolean; inputDeviceId?: string | null }): Promise<void> {
    if (this.pc || this.nativeSetup) throw new Error('A voice connection is already active');
    this.initialMicrophoneEnabled = options?.microphoneEnabled !== false;
    this.setConnectionState(ConnectionState.Connecting);
    await this.beginNative(options);
  }

  private async beginNative(options?: { microphoneEnabled?: boolean; inputDeviceId?: string | null }): Promise<void> {
    if (!this.signaling.prepareNative || !this.signaling.connect) throw new Error('This voice client requires current native media signaling');
    // The browser owns credential-free STUN only. Configured relay routes
    // use the compiled carrier before any RTCPeerConnection is constructed.
    const nativeCarrier = NativeIceCarrier.required(this.iceServers);
    const request = ++this.connectionRequest, setup = new AbortController(); this.nativeSetup?.abort(); this.nativeSetup = setup;
    const certified = await getE2eControls(this.identity).ensureCertifiedDevice();
    if (request !== this.connectionRequest || setup.signal.aborted) return;
    let client: NativeVoiceClient | null = null;
    client = await NativeVoiceClient.create(certified.certificate, this.channelId, {
      connected: generation => {
        if (this.native !== client) return;
        this.mediaGeneration = generation;
        if (this.handshakeTimer !== null) { clearTimeout(this.handshakeTimer); this.handshakeTimer = null; }
        this.releaseRetiring(); this.renewing = false; this.publishMediaState(); this.setConnectionState(ConnectionState.Connected);
      },
      renew: () => { if (this.native === client) void this.renewNative(); },
      caption: (speaker, text) => { if (this.native === client) this.onCaption?.(speaker, text); },
      audio: (sender, generation, samples) => {
        if (this.native === client && this.media) this.media.receiveAudio(sender, generation, samples); else samples.fill(0);
      },
      video: (sender, generation, kind, frame) => {
        if (this.native === client && this.media) this.media.receiveVideo(sender, generation, kind, frame); else frame.close();
      },
      failure: error => { if (this.native === client) this.failNative(error); },
    }, setup.signal);
    if (request !== this.connectionRequest || setup.signal.aborted) { client.close(); return; }
    this.retiring = { pc: this.pc, native: this.native, media: this.media };
    this.native = client;
    const pc = nativeCarrier ? new NativeIceCarrier(this.iceServers, this.channelId)
      : new RTCPeerConnection({ iceServers: this.iceServers, bundlePolicy: 'max-bundle' }); this.pc = pc;
    this.mediaGeneration = null; this.answered = false; this.remoteDescriptionSet = false; this.pendingCandidates = [];
    this.remoteMediaStates.clear(); this.remoteAudioTracks = []; this.remoteVideoTracks = []; this.onRemoteTracksChanged?.();
    this.signalingUpdates = Promise.resolve();
    this.media = await NativeVoiceMedia.create(client, {
      audio: (sender, stream) => {
        if (this.pc !== pc) { stream.getTracks().forEach(track => track.stop()); return; }
        const track = stream.getAudioTracks()[0]; if (!track) throw new Error('Native audio output is missing');
        const id = 'audio-' + sender;
        this.remoteAudioTracks = [...this.remoteAudioTracks.filter(value => value.id !== id), { id, sender, track, stream }];
        track.onended = () => { if (this.pc === pc) { this.remoteAudioTracks = this.remoteAudioTracks.filter(value => value.track !== track); this.onRemoteTracksChanged?.(); } };
        this.onRemoteTracksChanged?.();
      },
      video: (sender, kind, stream) => {
        if (this.pc !== pc) { stream.getTracks().forEach(track => track.stop()); return; }
        const track = stream.getVideoTracks()[0]; if (!track) throw new Error('Native video output is missing');
        const id = (kind === 2 ? 'screen-' : 'video-') + sender;
        this.remoteVideoTracks = [...this.remoteVideoTracks.filter(value => value.id !== id),
          { id, sender, track, stream, isPublished: this.isRemoteVideoPublished(id, sender) }];
        track.onended = () => { if (this.pc === pc) { this.remoteVideoTracks = this.remoteVideoTracks.filter(value => value.track !== track); this.onRemoteTracksChanged?.(); } };
        this.onRemoteTracksChanged?.();
      },
    }, () => this.pc === pc && this.native === client, error => this.failNative(error));
    if (request !== this.connectionRequest || this.pc !== pc) { this.media?.close(); client.close(); return; }
    this.micSender = this.media.publisher(0); this.cameraSender = this.media.publisher(1); this.screenSender = this.media.publisher(2);
    pc.onconnectionstatechange = () => {
      if (this.pc !== pc) return;
      if (pc.connectionState !== 'disconnected' && this.reconnectTimer !== null) { clearTimeout(this.reconnectTimer); this.reconnectTimer = null; }
      if (pc.connectionState === 'failed' || pc.connectionState === 'closed') { this.failNative(new Error('Native voice carrier stopped')); return; }
      if (pc.connectionState === 'disconnected') {
        this.setConnectionState(ConnectionState.Reconnecting);
        if (this.reconnectTimer === null) this.reconnectTimer = setTimeout(() => { if (this.pc === pc) this.failNative(new Error('Native voice reconnection timed out')); }, 30000);
      } else if (pc.connectionState === 'connected' && this.mediaGeneration !== null) this.setConnectionState(ConnectionState.Connected);
    };
    if (pc instanceof NativeIceCarrier) {
      pc.onIceCandidate = candidate => { if (this.pc === pc) this.signaling.sendIceCandidate(this.channelId,
        candidate.candidate ?? '', candidate.sdpMid ?? null, candidate.sdpMLineIndex ?? null); };
      pc.onNativeChannel = port => {
        if (this.pc !== pc || !this.answered) { port.close(); pc.close(); return; }
        void client!.attachNativeCarrier(port, pc).catch(error => { if (this.pc === pc) this.failNative(error); });
      };
    } else {
      pc.onicecandidate = event => { if (this.pc === pc && event.candidate) this.signaling.sendIceCandidate(this.channelId,
        event.candidate.candidate, event.candidate.sdpMid, event.candidate.sdpMLineIndex); };
      pc.ontrack = event => { event.track.stop(); if (this.pc === pc) this.failNative(new Error('Unprotected RTP tracks are outside the native media session')); };
      pc.ondatachannel = event => {
        if (this.pc !== pc || !this.answered || event.channel.label !== NATIVE_VOICE_LABEL) { event.channel.close(); return; }
        void client!.attachCarrier(event.channel).catch(error => { if (this.pc === pc) this.failNative(error); });
      };
    }
    for (const [track, sender] of [[this.micTrack, this.micSender], [this.cameraTrack, this.cameraSender], [this.screenTrack, this.screenSender]] as const) {
      if (track?.readyState === 'live' && track.enabled) await sender.replaceTrack(track);
      if (request !== this.connectionRequest || this.pc !== pc) return;
    }
    if (!this.micTrack && this.initialMicrophoneEnabled && !this.renewing) {
      try { await this.setMicrophoneEnabled(true, options?.inputDeviceId ? { deviceId: options.inputDeviceId } : undefined); }
      catch { this.localMediaError = 'Microphone capture is unavailable. Unmute to try again.'; this.localMediaErrorSource = TrackSource.Microphone; this.onLocalTrackChanged?.(); }
    }
    if (request !== this.connectionRequest || this.pc !== pc) return;
    this.nativeSetup = null;
    if (this.handshakeTimer !== null) clearTimeout(this.handshakeTimer);
    this.handshakeTimer = setTimeout(() => { if (this.pc === pc) this.failNative(new Error('Native voice establishment timed out')); }, 60000);
    this.signaling.prepareNative(this.channelId, certified.certificate);
  }

  handleNativeContext(context: NativeVoiceContext): Promise<void> {
    return this.enqueueSignaling(async pc => {
      const client = this.native; if (!client || this.answered) throw new Error('Native voice preparation is out of sequence');
      const offer = await client.prepare(context);
      if (this.pc !== pc || this.native !== client) return;
      this.signaling.connect!(this.channelId, offer);
    });
  }
  private async renewNative(): Promise<void> {
    if (this.renewing || !this.native) return;
    this.renewing = true; this.setConnectionState(ConnectionState.Reconnecting);
    try { await this.beginNative({ microphoneEnabled: false }); }
    catch (error) { this.failNative(error); }
  }
  private releaseRetiring(): void {
    const old = this.retiring; this.retiring = null;
    old?.media?.close(); old?.native?.close(); old?.pc?.close();
  }
  private failNative(error: unknown): void {
    const message = error instanceof Error ? error.message : 'Native voice failed';
    this.disconnect(); this.localMediaError = message; this.onLocalTrackChanged?.();
  }

  /** Apply WebSocket signaling in wire order, including asynchronous SDP work. */
  private enqueueSignaling(operation: (pc: RTCPeerConnection | NativeIceCarrier) => Promise<void>): Promise<void> {
    const pc = this.pc;
    if (!pc) return Promise.resolve();
    const update = this.signalingUpdates.then(async () => {
      if (this.pc !== pc) return;
      await operation(pc);
    });
    this.signalingUpdates = update.catch(error => {
      if (this.pc === pc) this.failNative(error);
    });
    return update;
  }

  private async applyRemoteDescription(pc: RTCPeerConnection | NativeIceCarrier, type: RTCSdpType, sdp: string): Promise<void> {
    await pc.setRemoteDescription({ type, sdp });
    if (this.pc !== pc) return;
    this.remoteDescriptionSet = true;
    const candidates = this.pendingCandidates.splice(0);
    for (const candidate of candidates) {
      if (this.pc !== pc) return;
      await pc.addIceCandidate(candidate);
    }
  }

  /**
   * Answer an offer the SERVER initiated.
   *
   * The SFU offers both the initial session and subsequent changes.
   * When somebody joins or leaves the call, the SFU's track
   * set for this connection changes, and adding a track to an established
   * connection requires a fresh offer/answer. Without answering, the new
   * tracks never become live — a call stays frozen at whoever was in it when
   * this peer joined.
   */
  handleRemoteOffer(sdp: string, authority?: NativeMediaAnswer): Promise<void> {
    return this.enqueueSignaling(async pc => {
      if (!authority || !this.native || this.answered || sdp.length > 256 * 1024) throw new Error('A current native media answer is required');
      const client = this.native; await client.accept(authority);
      if (this.pc !== pc || this.native !== client) return;
      this.releaseRetiring(); this.answered = true;
      await this.applyRemoteDescription(pc, 'offer', sdp);
      if (this.pc !== pc) return;
      const answer = await pc.createAnswer();
      if (this.pc !== pc) return;
      await pc.setLocalDescription(answer);
      if (this.pc === pc) this.signaling.sendAnswer(this.channelId, answer.sdp!);
    });
  }

  handleAnswer(_sdp: string): Promise<void> {
    const error = new Error('Voice requires a server offer with current native media authority');
    this.failNative(error); return Promise.reject(error);
  }

  /** Handle an ICE candidate from the SFU. */
  handleIceCandidate(init: RTCIceCandidateInit): Promise<void> {
    return this.enqueueSignaling(async (pc) => {
      if (typeof init.candidate !== 'string' || init.candidate.length > 8192 || this.pendingCandidates.length >= 128) throw new Error('Native ICE candidate bound exceeded');
      if (!this.remoteDescriptionSet) this.pendingCandidates.push(init);
      else await pc.addIceCandidate(init);
    });
  }

  /** Tear down the peer connection and all local tracks. */
  disconnect(): void {
    this.connectionRequest++; this.nativeSetup?.abort(); this.nativeSetup = null;
    if (this.handshakeTimer !== null) { clearTimeout(this.handshakeTimer); this.handshakeTimer = null; }
    this.media?.close(); this.media = null; this.native?.close(); this.native = null;
    this.releaseRetiring(); this.renewing = false; this.answered = false;
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.stopSpeakingDetection();
    this.interruptedMedia.clear();
    this.localMediaError = null;
    this.localMediaErrorSource = null;
    for (const source of Object.values(TrackSource)) {
      this.mediaRequests[source] += 1;
      for (const stream of this.pendingCaptures[source]) stream.getTracks().forEach((track) => track.stop());
      this.pendingCaptures[source].clear();
    }

    if (this.micTrack) {
      this.micTrack.onended = null;
      this.micTrack.stop();
      this.micTrack = null;
      this.micSender = null;
    }
    if (this.cameraTrack) {
      this.cameraTrack.onended = null;
      this.cameraTrack.stop();
      this.cameraTrack = null;
      this.cameraSender = null;
    }
    if (this.screenTrack) {
      this.screenTrack.onended = null;
      this.screenTrack.stop();
      this.screenTrack = null;
      this.screenSender = null;
    }
    this.micSender = null;
    this.cameraSender = null;
    this.screenSender = null;

    if (this.pc) {
      this.pc.onconnectionstatechange = null;
      if (this.pc instanceof NativeIceCarrier) {
        this.pc.onIceCandidate = null; this.pc.onNativeChannel = null;
      } else {
        this.pc.onicecandidate = null; this.pc.ontrack = null; this.pc.ondatachannel = null;
      }
      this.pc.close();
      this.pc = null;
    }

    this.remoteAudioTracks = [];
    this.remoteVideoTracks = [];
    this.mediaGeneration = null;
    this.remoteMediaStates.clear();
    this.remoteDescriptionSet = false;
    this.pendingCandidates = [];
    this.setConnectionState(ConnectionState.Disconnected);
  }

  // ── Media controls ──

  /** Change a capture atomically; failed replacement keeps the working track. */
  private async updateLocalMedia(
    source: TrackSource,
    enabled: boolean,
    capture: () => Promise<MediaStream>,
  ): Promise<void> {
    const pc = this.pc;
    if (!pc) throw new Error('Not connected');
    const request = ++this.mediaRequests[source];
    // A pending replaceTrack does not yet own a publication, but its device
    // is already recording. Stop it immediately when superseded or muted.
    for (const pending of this.pendingCaptures[source]) pending.getTracks().forEach((track) => track.stop());
    this.pendingCaptures[source].clear();
    const current = () => this.pc === pc && this.mediaRequests[source] === request;
    const getTrack = () => source === TrackSource.Microphone ? this.micTrack
      : source === TrackSource.Camera ? this.cameraTrack : this.screenTrack;
    const setTrack = (track: MediaStreamTrack | null) => {
      if (source === TrackSource.Microphone) this.micTrack = track;
      else if (source === TrackSource.Camera) this.cameraTrack = track;
      else this.screenTrack = track;
    };

    // Turning capture off is immediate, even while an earlier permission
    // prompt or replaceTrack is pending. Its eventual result is invalidated.
    if (!enabled) {
      const publisher = source === TrackSource.Microphone ? this.micSender : source === TrackSource.Camera ? this.cameraSender : this.screenSender;
      void publisher?.replaceTrack(null);
      const previous = getTrack();
      if (previous) { previous.onended = null; previous.stop(); }
      setTrack(null);
      this.publishMediaState();
      this.interruptedMedia.delete(source);
      if (this.localMediaErrorSource === source) this.clearLocalMediaError();
      if (source === TrackSource.Microphone) {
        this.stopSpeakingDetection();
        this.isSpeaking = false;
      }
      this.onLocalTrackChanged?.();
    }

    const stream = enabled ? await capture() : null;
    const stopCapture = () => {
      stream?.getTracks().forEach((track) => track.stop());
      if (stream) this.pendingCaptures[source].delete(stream);
    };
    if (!current()) { stopCapture(); return; }
    if (stream) this.pendingCaptures[source].add(stream);
    const update = this.mediaUpdates[source].then(async () => {
      if (!current()) { stopCapture(); return; }
      const newTrack = source === TrackSource.Microphone
        ? stream?.getAudioTracks()[0] : stream?.getVideoTracks()[0];
      if (enabled && !newTrack) {
        stopCapture();
        throw new Error('The selected device did not provide a media track');
      }
      // Capture state is native and may change while replaceTrack is awaited.
      const captureEnded = () => newTrack?.readyState === 'ended';
      if (captureEnded()) {
        stopCapture();
        throw new Error('The selected capture stopped before it could be published. Try again.');
      }
      const sender = source === TrackSource.Microphone ? this.micSender
        : source === TrackSource.Camera ? this.cameraSender : this.screenSender;
      try {
        if (sender) {
          await sender.replaceTrack(newTrack ?? null);
        } else if (newTrack) throw new Error('Native capture publisher is unavailable');
      } catch (err) {
        stopCapture();
        throw err;
      }
      if (!current()) {
        stopCapture();
        // A superseded replacement may have reached the transport while its
        // promise was pending. Restore the committed track (or mute) before
        // the next queued sender change, including when the newer capture fails.
        if (this.pc === pc && sender) await sender.replaceTrack(getTrack());
        return;
      }
      if (captureEnded()) {
        stopCapture();
        if (sender) await sender.replaceTrack(getTrack());
        throw new Error('The selected capture stopped before it could be published. Try again.');
      }
      const oldTrack = getTrack();
      if (oldTrack && oldTrack !== newTrack) { oldTrack.onended = null; oldTrack.stop(); }
      if (stream) this.pendingCaptures[source].delete(stream);
      setTrack(newTrack ?? null);
      this.publishMediaState();
      this.interruptedMedia.delete(source);
      if (this.localMediaErrorSource === source) this.clearLocalMediaError();
      if (source === TrackSource.Microphone && stream) this.startSpeakingDetection(stream);
      if (newTrack) {
        newTrack.onended = () => {
          if (this.pc !== pc || getTrack() !== newTrack) return;
          if (source === TrackSource.ScreenShare) {
            // The browser's Stop sharing action is an ordinary user stop.
            void this.setScreenShareEnabled(false).catch(() => {});
            return;
          }
          setTrack(null);
          this.publishMediaState();
          this.interruptedMedia.add(source);
          if (source === TrackSource.Microphone) {
            this.stopSpeakingDetection();
            this.isSpeaking = false;
          }
          this.localMediaErrorSource = source;
          this.localMediaError = source === TrackSource.Camera
            ? 'Camera capture stopped unexpectedly. Turn on the camera to try again.'
            : 'Microphone capture stopped unexpectedly. Unmute the microphone to try again.';
          this.onLocalTrackChanged?.();
          // An old capture may end while a device switch is in progress.
          // Detach only that exact track after queued replacements settle.
          const publisher = source === TrackSource.Microphone ? this.micSender : this.cameraSender;
          const release = this.mediaUpdates[source].then(async () => {
            if (this.pc === pc && publisher?.track === newTrack) await publisher.replaceTrack(null);
          });
          this.mediaUpdates[source] = release.catch(() => {});
        };
      }
      this.onLocalTrackChanged?.();
    });
    // A rejected device switch must not poison later attempts for this source.
    this.mediaUpdates[source] = update.catch(() => {});
    await update;
  }

  async setMicrophoneEnabled(enabled: boolean, opts?: { deviceId?: string }): Promise<void> {
    this.initialMicrophoneEnabled = enabled;
    if (!enabled && !this.pc) { this.mediaRequests.microphone++; return; }
    await this.updateLocalMedia(TrackSource.Microphone, enabled, async () => {
      // Acquire new mic track (respects device selection)
      const constraints: MediaTrackConstraints = {
        echoCancellation: true,
        noiseSuppression: true,
      };
      // `exact`, not a bare value.
      //
      // A bare `deviceId` is an IDEAL constraint: the browser uses that device
      // when it is present and silently substitutes any other when it is not.
      // So a microphone the user chose in settings and later unplugged was
      // quietly replaced by a different one, with nothing said — on the call
      // sites whose own comments say they "respect the selected device".
      // `exact` makes the request mean what those comments claim; the caller
      // decides what to do when it cannot be met.
      if (opts?.deviceId) constraints.deviceId = { exact: opts.deviceId };

      return navigator.mediaDevices.getUserMedia({ audio: constraints });
    });
  }

  async setCameraEnabled(enabled: boolean, opts?: { deviceId?: string }): Promise<void> {
    await this.updateLocalMedia(TrackSource.Camera, enabled, async () => {
      const constraints: MediaTrackConstraints = {
        width: { ideal: 640 },
        height: { ideal: 480 },
        frameRate: { ideal: 24 },
      };
      // `exact` for the same reason as the microphone above — and here it also
      // makes an existing recovery path reachable. `useLocalMedia` catches
      // `NotFoundError`/`OverconstrainedError` to raise "Saved camera not
      // found or disconnected" with a "Use default camera" button; a bare
      // constraint never produces either error, so that prompt could not
      // appear no matter which camera was missing.
      if (opts?.deviceId) constraints.deviceId = { exact: opts.deviceId };

      return navigator.mediaDevices.getUserMedia({ video: constraints });
    });
  }

  async setScreenShareEnabled(enabled: boolean): Promise<void> {
    await this.updateLocalMedia(TrackSource.ScreenShare, enabled, () =>
      navigator.mediaDevices.getDisplayMedia({
        video: { width: { max: 3840 }, height: { max: 2160 }, frameRate: { max: 30 } },
        audio: false,
      }),
    );
  }

  // ── Speaking detection ──

  private startSpeakingDetection(stream: MediaStream): void {
    this.stopSpeakingDetection();

    try {
      this.audioContext = new AudioContext();
      const source = this.audioContext.createMediaStreamSource(stream);
      this.analyser = this.audioContext.createAnalyser();
      this.analyser.fftSize = 256;
      source.connect(this.analyser);

      const dataArray = new Uint8Array(this.analyser.frequencyBinCount);

      this.speakingInterval = setInterval(() => {
        if (!this.analyser) return;
        this.analyser.getByteFrequencyData(dataArray);
        // Average energy across frequency bins
        let sum = 0;
        for (let i = 0; i < dataArray.length; i++) sum += dataArray[i];
        const avg = sum / dataArray.length;
        // Threshold: treat > 20 as speaking (tuned for voice frequencies)
        this.isSpeaking = avg > 20;
      }, 100);
    } catch {
      // AudioContext not available (e.g. test environment)
    }
  }

  private stopSpeakingDetection(): void {
    if (this.speakingInterval) {
      clearInterval(this.speakingInterval);
      this.speakingInterval = null;
    }
    if (this.audioContext) {
      this.audioContext.close().catch(() => {});
      this.audioContext = null;
    }
    this.analyser = null;
  }

  // ── Internals ──

  private setConnectionState(state: NativeConnectionState): void {
    if (this.connectionState === state) return;
    this.connectionState = state;
    this.onConnectionStateChange?.(state);
  }
}
