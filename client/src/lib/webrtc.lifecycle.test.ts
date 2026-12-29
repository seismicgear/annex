import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

type NativeClientCallbacks = {
  connected: (generation: number) => void;
  renew: () => void;
  caption: (speaker: string, text: string) => void;
  audio: (sender: string, generation: number, samples: Int16Array) => void;
  video: (sender: string, generation: number, kind: number, frame: { close(): void }) => void;
  failure: (error: Error) => void;
};
type NativeMediaCallbacks = {
  audio: (sender: string, stream: MediaStream) => void;
  video: (sender: string, kind: number, stream: MediaStream) => void;
};

let nativeCallbacks: NativeClientCallbacks | null = null;
let mediaCallbacks: NativeMediaCallbacks | null = null;
let senders: { track: MediaStreamTrack | null; replaceTrack: ReturnType<typeof vi.fn> }[] = [];
const fakeCert = { version: 2, device_id: 'dev-1' } as never;
const fakeAuthority = { version: 3 } as never;
const fakeContext = { version: 3 } as never;
const fakeOffer = { version: 3, offer: 'native-offer' } as never;

vi.mock('./e2e-store', () => ({
  getE2eControls: () => ({
    ensureCertifiedDevice: vi.fn(async () => ({
      device_id: 'dev-1',
      server_identity: 'annex-server:' + 'a'.repeat(64),
      certificate: fakeCert,
    })),
  }),
}));

vi.mock('./native-voice-client', () => ({
  NATIVE_VOICE_LABEL: 'annex-native-voice',
  NativeVoiceClient: {
    create: vi.fn(async (_cert: unknown, _channelId: string, callbacks: NativeClientCallbacks) => {
      nativeCallbacks = callbacks;
      return {
        prepare: vi.fn(async () => fakeOffer),
        accept: vi.fn(async () => {}),
        attachCarrier: vi.fn(async () => {}),
        attachNativeCarrier: vi.fn(async () => {}),
        close: vi.fn(),
      };
    }),
  },
}));

vi.mock('./native-voice-media', () => ({
  NativeVoiceMedia: {
    create: vi.fn(async (_client: unknown, callbacks: NativeMediaCallbacks) => {
      mediaCallbacks = callbacks;
      senders = [0, 1, 2].map(() => {
        const sender = {
          track: null as MediaStreamTrack | null,
          replaceTrack: vi.fn(async (value: MediaStreamTrack | null) => { sender.track = value; }),
        };
        return sender;
      });
      return {
        publisher: vi.fn((slot: number) => senders[slot]),
        restrict: vi.fn(),
        receiveAudio: vi.fn(),
        receiveVideo: vi.fn(),
        close: vi.fn(),
      };
    }),
  },
}));

import { TrackSource, WebRtcSession } from './webrtc';

function track(kind: 'audio' | 'video') {
  const value = {
    kind, enabled: true, readyState: 'live', onended: null as (() => void) | null,
    stop: vi.fn(() => { value.readyState = 'ended'; }),
  };
  return value;
}

function stream(mediaTrack: ReturnType<typeof track>): MediaStream {
  return {
    getTracks: () => [mediaTrack],
    getAudioTracks: () => mediaTrack.kind === 'audio' ? [mediaTrack] : [],
    getVideoTracks: () => mediaTrack.kind === 'video' ? [mediaTrack] : [],
  } as unknown as MediaStream;
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

const getUserMedia = vi.fn();
const getDisplayMedia = vi.fn();
const originalDevices = navigator.mediaDevices;

class PeerConnection {
  connectionState: RTCPeerConnectionState = 'new';
  onconnectionstatechange: (() => void) | null = null;
  ontrack: ((event: RTCTrackEvent) => void) | null = null;
  transceivers: { kind: string; direction?: RTCRtpTransceiverDirection; sender: { track: MediaStreamTrack | null; replaceTrack: ReturnType<typeof vi.fn> } }[] = [];
  addTransceiver = vi.fn((kind: string, init?: RTCRtpTransceiverInit) => {
    const sender = {
      track: null as MediaStreamTrack | null,
      replaceTrack: vi.fn(async (value: MediaStreamTrack | null) => { sender.track = value; }),
    };
    const transceiver = { kind, direction: init?.direction, sender };
    this.transceivers.push(transceiver);
    return transceiver;
  });
  addTrack = vi.fn();
  getTransceivers = vi.fn(() => this.transceivers);
  createOffer = vi.fn(async () => ({ type: 'offer', sdp: 'offer-sdp' }));
  createAnswer = vi.fn(async () => ({ type: 'answer', sdp: 'answer-sdp' }));
  setRemoteDescription = vi.fn<(description: RTCSessionDescriptionInit) => Promise<void>>().mockResolvedValue(undefined);
  addIceCandidate = vi.fn<(candidate: RTCIceCandidateInit) => Promise<void>>().mockResolvedValue(undefined);
  setLocalDescription = vi.fn(async () => {});
  close = vi.fn();
}

let pc: PeerConnection;
let session: WebRtcSession;
let sendOffer = vi.fn<(channelId: string, sdp: string) => void>();
let sendAnswer = vi.fn<(channelId: string, sdp: string) => void>();
let prepareNative = vi.fn();
let connectNative = vi.fn();
const sendMediaState = vi.fn();

beforeEach(() => {
  getUserMedia.mockReset();
  getDisplayMedia.mockReset();
  pc = new PeerConnection();
  vi.stubGlobal('RTCPeerConnection', class { constructor() { return pc; } });
  Object.defineProperty(navigator, 'mediaDevices', {
    configurable: true, value: { getUserMedia, getDisplayMedia },
  });
  sendOffer = vi.fn();
  sendAnswer = vi.fn();
  prepareNative = vi.fn();
  connectNative = vi.fn();
  sendMediaState.mockReset();
  nativeCallbacks = null;
  mediaCallbacks = null;
  senders = [];
  session = new WebRtcSession([], 'room', 'member', {
    sendOffer, sendAnswer, sendMediaState, prepareNative, connect: connectNative, sendIceCandidate: vi.fn(),
  });
});

afterEach(() => {
  session.disconnect();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  Object.defineProperty(navigator, 'mediaDevices', { configurable: true, value: originalDevices });
});

const sources = [
  { name: 'microphone', source: TrackSource.Microphone, index: 0, kind: 'audio' as const,
    capture: getUserMedia, set: (value: boolean) => session.setMicrophoneEnabled(value) },
  { name: 'camera', source: TrackSource.Camera, index: 1, kind: 'video' as const,
    capture: getUserMedia, set: (value: boolean) => session.setCameraEnabled(value) },
  { name: 'screen', source: TrackSource.ScreenShare, index: 2, kind: 'video' as const,
    capture: getDisplayMedia, set: (value: boolean) => session.setScreenShareEnabled(value) },
];

describe('WebRTC publication lifecycle', () => {
  it('reports committed capture, immediate stop, and native capture loss for the admitted connection', async () => {
    await session.connect({ microphoneEnabled: false });
    nativeCallbacks?.connected(7);
    session.handleMediaState({ channelId: 'room', peerId: 'member', generation: 7, revision: 0, present: true, state: null });
    expect(sendMediaState).toHaveBeenLastCalledWith('room', 7, { microphone: false, camera: false, screenShare: false });
    const camera = track('video');
    getUserMedia.mockResolvedValueOnce(stream(camera));
    await session.setCameraEnabled(true);
    expect(sendMediaState.mock.lastCall?.[2].camera).toBe(true);
    camera.readyState = 'ended';
    camera.onended?.();
    expect(sendMediaState.mock.lastCall?.[2].camera).toBe(false);
    const screen = track('video');
    getDisplayMedia.mockResolvedValueOnce(stream(screen));
    await session.setScreenShareEnabled(true);
    expect(sendMediaState.mock.lastCall?.[2].screenShare).toBe(true);
    const pending = deferred<void>();
    senders[2].replaceTrack.mockImplementationOnce(() => pending.promise);
    const stopping = session.setScreenShareEnabled(false);
    expect(sendMediaState.mock.lastCall?.[2].screenShare).toBe(false);
    pending.resolve();
    await stopping;
  });

  it('hides a stopped live receiver and resumes the same track without accepting stale connection events', async () => {
    await session.connect({ microphoneEnabled: false });
    const receiver = { ...track('video'), id: 'screen-peer', muted: false };
    mediaCallbacks?.video('peer', 2, stream(receiver));
    const state = { channelId: 'room', peerId: 'peer', generation: 3, revision: 1, present: true,
      state: { microphone: true, camera: true, screenShare: false } };
    session.handleMediaState(state);
    expect(receiver.readyState).toBe('live');
    expect(session.remoteVideoTracks[0].isPublished).toBe(false);
    session.handleMediaState({ ...state, revision: 2, state: { ...state.state, screenShare: true } });
    expect(session.remoteVideoTracks[0].isPublished).toBe(true);
    expect(session.remoteVideoTracks[0].track).toBe(receiver);
    session.handleMediaState(state);
    expect(session.remoteVideoTracks[0].isPublished).toBe(true);
    session.handleMediaState({ ...state, generation: 4, revision: 0, state: null });
    session.handleMediaState({ ...state, revision: 99, present: false });
    expect(session.remoteVideoTracks[0].isPublished).toBe(true);
    session.handleMediaState({ ...state, generation: 4, revision: 1, present: false });
    expect(session.remoteVideoTracks[0].isPublished).toBe(false);
  });

  it('waits for the server offer and answers without reversing negotiation roles', async () => {
    const connect = vi.fn();
    const prepare = vi.fn();
    session = new WebRtcSession([], 'room', 'member', {
      sendOffer, prepareNative: prepare, connect, sendAnswer, sendIceCandidate: vi.fn(),
    });
    await session.connect({ microphoneEnabled: false });
    expect(prepare).toHaveBeenCalledWith('room', fakeCert);
    await session.handleNativeContext(fakeContext);
    expect(connect).toHaveBeenCalledWith('room', fakeOffer);
    expect(prepareNative).not.toHaveBeenCalled();
    expect(sendOffer).not.toHaveBeenCalled();
    expect(pc.createOffer).not.toHaveBeenCalled();
    await session.handleRemoteOffer('server-initial-offer', fakeAuthority);
    expect(sendAnswer).toHaveBeenCalledTimes(1);
    await expect(session.handleRemoteOffer('server-duplicate-offer', fakeAuthority)).rejects.toThrow('native media answer');
    expect(pc.createOffer).not.toHaveBeenCalled();
  });
  it('retains capture through temporary transport loss and cancels the recovery deadline on reconnect', async () => {
    vi.useFakeTimers();
    await session.connect({ microphoneEnabled: false });
    const camera = track('video');
    getUserMedia.mockResolvedValueOnce(stream(camera));
    await session.setCameraEnabled(true);
    nativeCallbacks?.connected(1);
    pc.connectionState = 'connected';
    pc.onconnectionstatechange?.();
    pc.connectionState = 'disconnected';
    pc.onconnectionstatechange?.();
    expect(session.connectionState).toBe('reconnecting');
    await vi.advanceTimersByTimeAsync(20_000);
    expect(camera.stop).not.toHaveBeenCalled();
    expect(pc.close).not.toHaveBeenCalled();
    pc.connectionState = 'connected';
    pc.onconnectionstatechange?.();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(session.connectionState).toBe('connected');
    expect(session.isCameraEnabled).toBe(true);
  });

  it('ends a recovery that cannot reconnect and ignores a departed connection callback', async () => {
    vi.useFakeTimers();
    await session.connect({ microphoneEnabled: false });
    pc.connectionState = 'disconnected';
    const oldChange = pc.onconnectionstatechange;
    oldChange?.();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(session.connectionState).toBe('disconnected');
    session.disconnect();
    pc.connectionState = 'connected';
    oldChange?.();
    expect(session.connectionState).toBe('disconnected');
  });

  for (const kind of ['audio', 'video'] as const) {
    it(`keeps one ${kind} publication when rejoin repeats a receiver event`, async () => {
      await session.connect({ microphoneEnabled: false });
      const remote = { ...track(kind), id: `${kind}-peer` };
      if (kind === 'audio') {
        mediaCallbacks?.audio('peer', stream(remote));
        mediaCallbacks?.audio('peer', stream(remote));
      } else {
        mediaCallbacks?.video('peer', 1, stream(remote));
        mediaCallbacks?.video('peer', 1, stream(remote));
      }
      const publications = kind === 'audio' ? session.remoteAudioTracks : session.remoteVideoTracks;
      expect(publications).toHaveLength(1);
      expect(publications[0].track).toBe(remote);
    });

    it(`retains replacement ${kind} when an old receiver with the same ID ends late`, async () => {
      await session.connect({ microphoneEnabled: false });
      const previous = { ...track(kind), id: `${kind}-peer` };
      const replacement = { ...track(kind), id: `${kind}-peer` };
      if (kind === 'audio') mediaCallbacks?.audio('peer', stream(previous));
      else mediaCallbacks?.video('peer', 1, stream(previous));
      const staleEnd = previous.onended;
      if (kind === 'audio') mediaCallbacks?.audio('peer', stream(replacement));
      else mediaCallbacks?.video('peer', 1, stream(replacement));
      staleEnd?.();
      const publications = kind === 'audio' ? session.remoteAudioTracks : session.remoteVideoTracks;
      expect(publications).toHaveLength(1);
      expect(publications[0].track).toBe(replacement);
    });
  }

  it('applies the server offer before answering and drains early ICE in wire order', async () => {
    await session.connect({ microphoneEnabled: false });
    const earlyCandidate = { candidate: 'early', sdpMid: '0' };
    await session.handleIceCandidate(earlyCandidate);
    expect(pc.addIceCandidate).not.toHaveBeenCalled();
    const offerGate = deferred<void>();
    pc.setRemoteDescription.mockReturnValueOnce(offerGate.promise);
    const serverOffer = session.handleRemoteOffer('server-offer', fakeAuthority);
    const laterCandidate = session.handleIceCandidate({ candidate: 'later', sdpMid: '3' });
    await vi.waitFor(() => expect(pc.setRemoteDescription).toHaveBeenCalledTimes(1));
    expect(pc.setRemoteDescription).toHaveBeenCalledExactlyOnceWith({ type: 'offer', sdp: 'server-offer' });
    expect(pc.createAnswer).not.toHaveBeenCalled();
    offerGate.resolve(undefined);
    await Promise.all([serverOffer, laterCandidate]);
    expect(pc.addIceCandidate.mock.calls).toEqual([[earlyCandidate], [{ candidate: 'later', sdpMid: '3' }]]);
    expect(sendAnswer).toHaveBeenCalledExactlyOnceWith('room', 'answer-sdp');
    await expect(session.handleAnswer('legacy-answer')).rejects.toThrow('server offer');
  });

  it('discards answer creation when the call ends during SDP processing', async () => {
    await session.connect({ microphoneEnabled: false });
    const offerGate = deferred<void>();
    pc.setRemoteDescription.mockReturnValueOnce(offerGate.promise);
    const serverOffer = session.handleRemoteOffer('server-offer', fakeAuthority);
    await vi.waitFor(() => expect(pc.setRemoteDescription).toHaveBeenCalledTimes(1));
    session.disconnect();
    offerGate.resolve(undefined);
    await serverOffer;
    expect(pc.setRemoteDescription).toHaveBeenCalledTimes(1);
    expect(pc.createAnswer).not.toHaveBeenCalled();
    expect(sendAnswer).not.toHaveBeenCalled();
  });

  it('negotiates independent camera and screen slots before either is enabled', async () => {
    await session.connect({ microphoneEnabled: false });
    expect(getUserMedia).not.toHaveBeenCalled();
    expect(senders).toHaveLength(3);
    const camera = track('video');
    const screen = track('video');
    getUserMedia.mockResolvedValueOnce(stream(camera));
    getDisplayMedia.mockResolvedValueOnce(stream(screen));
    await session.setCameraEnabled(true);
    await session.setScreenShareEnabled(true);
    expect(senders[1].track).toBe(camera);
    expect(senders[2].track).toBe(screen);
    expect(pc.addTrack).not.toHaveBeenCalled();
    expect(prepareNative).toHaveBeenCalledTimes(1);
  });

  it('uses the selected microphone for the initial call capture', async () => {
    getUserMedia.mockResolvedValueOnce(stream(track('audio')));
    await session.connect({ inputDeviceId: 'chosen-microphone' });
    expect(getUserMedia).toHaveBeenCalledWith({ audio: {
      echoCancellation: true, noiseSuppression: true, deviceId: { exact: 'chosen-microphone' },
    } });
  });

  it('does not send an offer or retain a capture after leaving during initial permission', async () => {
    const capture = deferred<MediaStream>();
    getUserMedia.mockReturnValueOnce(capture.promise);
    const connecting = session.connect();
    await vi.waitFor(() => expect(getUserMedia).toHaveBeenCalledOnce());
    session.disconnect();
    const microphone = track('audio');
    capture.resolve(stream(microphone));
    await connecting;
    expect(microphone.stop).toHaveBeenCalled();
    expect(sendOffer).not.toHaveBeenCalled();
    expect(session.trackPublications.size).toBe(0);
  });

  for (const media of sources) {
    describe(media.name, () => {
      it('rejects a capture that ended before publication without losing the working device', async () => {
        await session.connect({ microphoneEnabled: false });
        const working = track(media.kind);
        const ended = track(media.kind);
        ended.readyState = 'ended';
        media.capture.mockResolvedValueOnce(stream(working)).mockResolvedValueOnce(stream(ended));
        await media.set(true);
        await expect(media.set(true)).rejects.toThrow('stopped before it could be published');
        expect(senders[media.index].track).toBe(working);
        expect(working.stop).not.toHaveBeenCalled();
        expect(ended.stop).toHaveBeenCalledOnce();
      });

      it('restores the old sender if the acquired device ends during replacement', async () => {
        await session.connect({ microphoneEnabled: false });
        const working = track(media.kind);
        const ended = track(media.kind);
        media.capture.mockResolvedValueOnce(stream(working)).mockResolvedValueOnce(stream(ended));
        await media.set(true);
        const sender = senders[media.index];
        sender.replaceTrack.mockImplementationOnce(async (value: MediaStreamTrack | null) => {
          sender.track = value;
          ended.readyState = 'ended';
        });
        await expect(media.set(true)).rejects.toThrow('stopped before it could be published');
        expect(sender.track).toBe(working);
        expect(working.stop).not.toHaveBeenCalled();
      });

      if (media.source !== TrackSource.ScreenShare) {
        it('removes an externally ended capture, surfaces recovery, and clears the error after retry', async () => {
          await session.connect({ microphoneEnabled: false });
          const captured = track(media.kind);
          const replacement = track(media.kind);
          media.capture.mockResolvedValueOnce(stream(captured)).mockResolvedValueOnce(stream(replacement));
          await media.set(true);
          const changed = vi.fn();
          session.onLocalTrackChanged = changed;
          captured.readyState = 'ended';
          captured.onended?.();
          expect(session.trackPublications.has(media.source)).toBe(false);
          expect(session.localMediaError).toContain('capture stopped unexpectedly');
          expect(session.wasMediaInterrupted(media.source)).toBe(true);
          expect(changed).toHaveBeenCalled();
          await vi.waitFor(() => expect(senders[media.index].track).toBeNull());
          await media.set(true);
          expect(session.trackPublications.get(media.source)?.track?.mediaStreamTrack).toBe(replacement);
          expect(session.localMediaError).toBeNull();
          expect(session.wasMediaInterrupted(media.source)).toBe(false);
          // A queued old native event must not unpublish the replacement.
          captured.onended?.();
          expect(senders[media.index].track).toBe(replacement);
        });

        it('does not detach a new device when the old source ends during a pending switch', async () => {
          await session.connect({ microphoneEnabled: false });
          const old = track(media.kind);
          const replacement = track(media.kind);
          media.capture.mockResolvedValueOnce(stream(old)).mockResolvedValueOnce(stream(replacement));
          await media.set(true);
          const gate = deferred<void>();
          const sender = senders[media.index];
          sender.replaceTrack.mockImplementationOnce(async (value: MediaStreamTrack | null) => {
            await gate.promise;
            sender.track = value;
          });
          const switching = media.set(true);
          await vi.waitFor(() => expect(sender.replaceTrack).toHaveBeenCalledWith(replacement));
          old.readyState = 'ended';
          old.onended?.();
          gate.resolve(undefined);
          await switching;
          await Promise.resolve();
          expect(sender.track).toBe(replacement);
          expect(replacement.stop).not.toHaveBeenCalled();
          expect(session.localMediaError).toBeNull();
          expect(session.wasMediaInterrupted(media.source)).toBe(false);
        });
      }

      it('stops capture immediately when muted during a pending sender replacement', async () => {
        await session.connect({ microphoneEnabled: false });
        const captured = track(media.kind);
        media.capture.mockResolvedValueOnce(stream(captured));
        const gate = deferred<void>();
        const sender = senders[media.index];
        sender.replaceTrack.mockImplementationOnce(async (value: MediaStreamTrack | null) => {
          await gate.promise;
          sender.track = value;
        });
        const enabling = media.set(true);
        await vi.waitFor(() => expect(sender.replaceTrack).toHaveBeenCalledWith(captured));
        const disabling = media.set(false);
        expect(captured.stop).toHaveBeenCalled();
        gate.resolve(undefined);
        await Promise.all([enabling, disabling]);
        expect(sender.track).toBeNull();
        expect(session.trackPublications.has(media.source)).toBe(false);
      });

      it('restores the working publication when a superseding capture fails', async () => {
        await session.connect({ microphoneEnabled: false });
        const working = track(media.kind);
        const provisional = track(media.kind);
        media.capture.mockResolvedValueOnce(stream(working)).mockResolvedValueOnce(stream(provisional));
        await media.set(true);
        const gate = deferred<void>();
        const sender = senders[media.index];
        sender.replaceTrack.mockImplementationOnce(async (value: MediaStreamTrack | null) => {
          await gate.promise;
          sender.track = value;
        });
        const replacing = media.set(true);
        await vi.waitFor(() => expect(sender.replaceTrack).toHaveBeenCalledWith(provisional));
        media.capture.mockRejectedValueOnce(new Error('newest device unavailable'));
        await expect(media.set(true)).rejects.toThrow('newest device unavailable');
        gate.resolve(undefined);
        await replacing;
        expect(sender.track).toBe(working);
        expect(working.stop).not.toHaveBeenCalled();
        expect(provisional.stop).toHaveBeenCalled();
      });

      it('keeps the working device and stops a new capture when replacement fails', async () => {
        await session.connect({ microphoneEnabled: false });
        const working = track(media.kind);
        const replacement = track(media.kind);
        media.capture.mockResolvedValueOnce(stream(working)).mockResolvedValueOnce(stream(replacement));
        await media.set(true);
        senders[media.index].replaceTrack.mockRejectedValueOnce(new Error('device rejected'));
        await expect(media.set(true)).rejects.toThrow('device rejected');
        expect(working.stop).not.toHaveBeenCalled();
        expect(replacement.stop).toHaveBeenCalledTimes(1);
        expect(session.trackPublications.get(media.source)?.track?.mediaStreamTrack).toBe(working);
      });

      it('cancels a pending capture when turned off', async () => {
        await session.connect({ microphoneEnabled: false });
        const capture = deferred<MediaStream>();
        media.capture.mockReturnValueOnce(capture.promise);
        const enabling = media.set(true);
        await media.set(false);
        const captured = track(media.kind);
        capture.resolve(stream(captured));
        await enabling;
        expect(captured.stop).toHaveBeenCalledTimes(1);
        expect(senders[media.index].track).toBeNull();
        expect(session.trackPublications.has(media.source)).toBe(false);
      });

      it('releases a capture that resolves after disconnect', async () => {
        await session.connect({ microphoneEnabled: false });
        const capture = deferred<MediaStream>();
        media.capture.mockReturnValueOnce(capture.promise);
        const enabling = media.set(true);
        session.disconnect();
        const captured = track(media.kind);
        capture.resolve(stream(captured));
        await enabling;
        expect(captured.stop).toHaveBeenCalledTimes(1);
        expect(session.trackPublications.size).toBe(0);
      });

      it('keeps the newest device when permission requests resolve out of order', async () => {
        await session.connect({ microphoneEnabled: false });
        const oldCapture = deferred<MediaStream>();
        const oldTrack = track(media.kind);
        const latestTrack = track(media.kind);
        media.capture.mockReturnValueOnce(oldCapture.promise).mockResolvedValueOnce(stream(latestTrack));
        const first = media.set(true);
        await media.set(true);
        oldCapture.resolve(stream(oldTrack));
        await first;
        expect(oldTrack.stop).toHaveBeenCalledTimes(1);
        expect(latestTrack.stop).not.toHaveBeenCalled();
        expect(senders[media.index].track).toBe(latestTrack);
        expect(session.trackPublications.get(media.source)?.track?.mediaStreamTrack).toBe(latestTrack);
      });
    });
  }
});
