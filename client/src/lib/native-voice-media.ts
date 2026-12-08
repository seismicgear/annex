/** Local capture/playback only. Network records and private keys stay in the worker. */
import { NativeVoiceClient } from './native-voice-client';

interface Capture { start(revision: number): void; close(): void }
interface AudioOutput { generation: number; node: AudioWorkletNode; destination: MediaStreamAudioDestinationNode }
interface VideoOutput { generation: number; canvas: HTMLCanvasElement; context: CanvasRenderingContext2D; stream: MediaStream }
export interface NativePlayback {
  audio(sender: string, stream: MediaStream): void;
  video(sender: string, kind: 1 | 2, stream: MediaStream): void;
}

export class NativeCaptureSender {
  track: MediaStreamTrack | null = null;
  private request = 0;
  private revision = 0;
  private capture: Capture | null = null;
  constructor(private readonly owner: NativeVoiceMedia, private readonly kind: 0 | 1 | 2) {}
  async replaceTrack(track: MediaStreamTrack | null): Promise<void> {
    const request = ++this.request;
    if (track === null) { this.retire(); return; }
    const capture = await this.owner.prepare(this.kind, track);
    if (!this.owner.current() || request !== this.request || track.readyState !== 'live') { capture.close(); return; }
    const revision = ++this.revision;
    try { capture.start(revision); this.owner.client.setIntent(this.kind, revision, true); }
    catch (error) { capture.close(); throw error; }
    this.capture?.close(); this.capture = capture; this.track = track;
  }
  private retire(): void {
    this.capture?.close(); this.capture = null; this.track = null;
    try { this.owner.client.setIntent(this.kind, ++this.revision, false); } catch { /* The worker may already be retired. */ }
  }
  close(): void { this.request++; this.retire(); }
}

export class NativeVoiceMedia {
  private closed = false;
  private readonly senders: NativeCaptureSender[];
  private readonly audio = new Map<string, AudioOutput>();
  private readonly video = new Map<string, VideoOutput>();
  private readonly context: AudioContext;
  private constructor(readonly client: NativeVoiceClient, private readonly playback: NativePlayback,
    private readonly admitted: () => boolean, private readonly failure: (error: Error) => void) {
    this.context = new AudioContext({ sampleRate: 48000 });
    this.senders = [0, 1, 2].map(kind => new NativeCaptureSender(this, kind as 0 | 1 | 2));
  }
  static async create(client: NativeVoiceClient, playback: NativePlayback, admitted: () => boolean,
    failure: (error: Error) => void): Promise<NativeVoiceMedia> {
    const value = new NativeVoiceMedia(client, playback, admitted, failure);
    try {
      if (value.context.sampleRate !== 48000 || !value.context.audioWorklet || typeof VideoFrame !== 'function')
        throw new Error('This browser requires the current native audio/video capture provider');
      await value.context.audioWorklet.addModule(new URL('./native-voice-audio.worklet.js', import.meta.url).href);
      if (!value.current()) throw new Error('Native media context retired during capture initialization');
      await value.context.resume();
      if (!value.current()) throw new Error('Native media context retired during capture initialization');
      return value;
    } catch (error) { value.close(); throw error; }
  }
  current(): boolean { return !this.closed && this.admitted(); }
  publisher(kind: 0 | 1 | 2): NativeCaptureSender { return this.senders[kind]; }
  private fail(error: unknown): void { if (this.current()) this.failure(error instanceof Error ? error : new Error('Native capture failed')); }
  async prepare(kind: 0 | 1 | 2, track: MediaStreamTrack): Promise<Capture> {
    if (!this.current() || track.readyState !== 'live' || track.kind !== (kind === 0 ? 'audio' : 'video')) throw new Error('Native capture is no longer current');
    if (kind === 0) {
      const source = this.context.createMediaStreamSource(new MediaStream([track]));
      const node = new AudioWorkletNode(this.context, 'annex-native-voice-audio', {
        numberOfInputs: 1, numberOfOutputs: 1, outputChannelCount: [1], processorOptions: { mode: 'capture' },
      });
      const silent = this.context.createGain(); silent.gain.value = 0;
      let active = false, revision = 0, originUs = 0;
      node.port.onmessage = event => {
        const value = event.data as { samples?: Float32Array; timestampUs?: number; revision?: number };
        if (!(value.samples instanceof Float32Array)) return;
        if (!active || !this.current() || value.revision !== revision || value.samples.length !== 960 || !Number.isSafeInteger(value.timestampUs)) {
          value.samples.fill(0); return;
        }
        try { this.client.pushAudio(value.samples, originUs + value.timestampUs!, revision); }
        catch (error) { if (value.samples.byteLength) value.samples.fill(0); this.fail(error); }
      };
      return {
        start: next => { revision = next; originUs = Math.floor(performance.now() * 1000); active = true; node.port.postMessage({ type: 'intent', revision, enabled: true }); source.connect(node); node.connect(silent); silent.connect(this.context.destination); },
        close: () => { active = false; node.port.postMessage({ type: 'stop' }); node.port.onmessage = null; source.disconnect(); node.disconnect(); silent.disconnect(); node.port.close(); },
      };
    }
    const video = document.createElement('video'); video.muted = true; video.playsInline = true;
    video.srcObject = new MediaStream([track]);
    let active = false, closed = false, revision = 0, callback: number | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null, lastTimestamp = -1;
    const close = () => {
      closed = true; active = false;
      if (callback !== null) video.cancelVideoFrameCallback?.(callback);
      if (timer !== null) clearTimeout(timer);
      video.pause(); video.srcObject = null;
    };
    try { await video.play(); } catch (error) { close(); throw error; }
    if (!this.current() || track.readyState !== 'live') { close(); throw new Error('Native video capture was retired'); }
    const next = () => {
      if (!active || closed || !this.current() || track.readyState !== 'live') return;
      const deliver = () => {
        callback = null; timer = null;
        if (!active || closed || !this.current() || track.readyState !== 'live') return;
        try {
          if (video.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA) {
            if (video.videoWidth < 1 || video.videoHeight < 1 || video.videoWidth > 3840 || video.videoHeight > 2160)
              throw new Error('The selected capture exceeds the supported native media dimensions');
            const timestamp = Math.max(lastTimestamp + 1, Math.floor(performance.now() * 1000)); lastTimestamp = timestamp;
            this.client.pushVideo(kind, new VideoFrame(video, { timestamp, duration: 33333 }), revision);
          }
          next();
        } catch (error) { close(); this.fail(error); }
      };
      if (typeof video.requestVideoFrameCallback === 'function') callback = video.requestVideoFrameCallback(deliver);
      else timer = setTimeout(deliver, 34);
    };
    return { start: nextRevision => { if (closed) throw new Error('Native video capture was closed'); revision = nextRevision; active = true; next(); }, close };
  }
  receiveAudio(sender: string, generation: number, samples: Float32Array): void {
    if (!this.current()) { samples.fill(0); return; }
    let output = this.audio.get(sender);
    if (output && generation < output.generation) { samples.fill(0); return; }
    try {
      if (!output || generation !== output.generation) {
        this.dropAudio(sender);
        if (this.audio.size >= 64) throw new Error('Native audio participant capacity exceeded');
        const node = new AudioWorkletNode(this.context, 'annex-native-voice-audio', {
          numberOfInputs: 0, numberOfOutputs: 1, outputChannelCount: [1], processorOptions: { mode: 'playback' },
        });
        const destination = this.context.createMediaStreamDestination(); node.connect(destination);
        output = { generation, node, destination }; this.audio.set(sender, output);
        node.port.postMessage({ type: 'intent', revision: generation, enabled: true });
        this.playback.audio(sender, destination.stream);
      }
      output.node.port.postMessage({ type: 'pcm', samples }, [samples.buffer as ArrayBuffer]);
    } catch (error) { if (samples.byteLength) samples.fill(0); this.fail(error); }
  }
  receiveVideo(sender: string, generation: number, kind: 1 | 2, frame: VideoFrame): void {
    try {
      if (!this.current()) return;
      const key = JSON.stringify([sender, kind]); let output = this.video.get(key);
      if (output && generation < output.generation) return;
      if (frame.displayWidth < 1 || frame.displayHeight < 1 || frame.displayWidth > 3840 || frame.displayHeight > 2160)
        throw new Error('Native playback dimensions exceeded');
      if (!output || generation !== output.generation) {
        this.dropVideo(sender, kind);
        if (this.video.size >= 128) throw new Error('Native video participant capacity exceeded');
        const canvas = document.createElement('canvas'); canvas.width = frame.displayWidth; canvas.height = frame.displayHeight;
        const context = canvas.getContext('2d', { alpha: false });
        if (!context || typeof canvas.captureStream !== 'function') throw new Error('Native video playback is unavailable');
        const stream = canvas.captureStream(30); output = { generation, canvas, context, stream }; this.video.set(key, output);
        this.playback.video(sender, kind, stream);
      }
      if (output.canvas.width !== frame.displayWidth || output.canvas.height !== frame.displayHeight) {
        output.canvas.width = frame.displayWidth; output.canvas.height = frame.displayHeight;
      }
      output.context.drawImage(frame, 0, 0, output.canvas.width, output.canvas.height);
    } catch (error) { this.fail(error); } finally { frame.close(); }
  }
  restrict(sender: string, generation: number, kind: 0 | 1 | 2, enabled: boolean): void {
    if (!this.current()) return;
    this.client.restrictRemote(sender, generation, kind, enabled);
    if (enabled) return;
    if (kind === 0) { const output = this.audio.get(sender); if (output && output.generation <= generation) this.dropAudio(sender); }
    else { const output = this.video.get(JSON.stringify([sender, kind])); if (output && output.generation <= generation) this.dropVideo(sender, kind); }
  }
  private dropAudio(sender: string): void {
    const output = this.audio.get(sender); if (!output) return;
    output.node.port.postMessage({ type: 'stop' }); output.node.disconnect(); output.node.port.close();
    output.destination.stream.getTracks().forEach(track => track.stop()); this.audio.delete(sender);
  }
  private dropVideo(sender: string, kind: 1 | 2): void {
    const key = JSON.stringify([sender, kind]), output = this.video.get(key); if (!output) return;
    output.context.clearRect(0, 0, output.canvas.width, output.canvas.height); output.canvas.width = 1; output.canvas.height = 1;
    output.stream.getTracks().forEach(track => track.stop()); this.video.delete(key);
  }
  close(): void {
    if (this.closed) return; this.closed = true;
    for (const sender of this.senders) sender.close();
    for (const sender of this.audio.keys()) this.dropAudio(sender);
    for (const key of this.video.keys()) { const [sender, kind] = JSON.parse(key) as [string, 1 | 2]; this.dropVideo(sender, kind); }
    void this.context.close().catch(() => {});
  }
}
