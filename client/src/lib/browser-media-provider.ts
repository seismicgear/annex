import source from '@annex-browser-media/annex_browser_media.js?raw';
import wasmUrl from '@annex-browser-media/annex_browser_media_bg.wasm?url';
import artifact from '@annex-browser-media/artifact.json';
import { providerModule, providerWasm } from './browser-provider-artifacts';

export interface MediaPlanEntry { sender: 0 | 1; stream_id: string; track_id: string; ssrc: number; codec: string; mode: 0 | 1 }
export interface BrowserMedia {
  planDigest(): Uint8Array;
  sealData(stream: number, isString: boolean, bytes: Uint8Array): Uint8Array;
  openData(stream: number, bytes: Uint8Array): Uint8Array;
  sealFrame(ssrc: number, bytes: Uint8Array): Uint8Array; openFrame(ssrc: number, bytes: Uint8Array): Uint8Array;
  sealRtpPayload(ssrc: number, bytes: Uint8Array): Uint8Array; openRtpPayload(ssrc: number, bytes: Uint8Array): Uint8Array;
  protectRtp(bytes: Uint8Array): Uint8Array; unprotectRtp(bytes: Uint8Array): Uint8Array;
  protectRtcp(bytes: Uint8Array): Uint8Array; unprotectRtcp(bytes: Uint8Array): Uint8Array;
  destroy(): void; free(): void;
}
type Constructor = new (binding: Uint8Array, payload: Uint8Array, srtp: Uint8Array, client: boolean,
  payloadEpoch: bigint, trustEpoch: bigint, plan: string) => BrowserMedia;
let loading: Promise<Constructor> | undefined;
async function load(): Promise<Constructor> {
  if (!loading) loading = (async () => {
    if (artifact.schema !== 'annex-browser-media-provider-v1' || artifact.wasmBindgenVersion !== '0.2.108'
      || !/^[a-f0-9]{64}$/.test(artifact.sourceSha256)) throw new Error('Native media provider recipe differs');
    const [module, bytes] = await Promise.all([providerModule(source, artifact.moduleSha256), providerWasm(wasmUrl, artifact.wasmSha256, 64 * 1024 * 1024)]);
    if (typeof module.default !== 'function' || typeof module.BrowserMedia !== 'function' || typeof module.descriptor !== 'function') throw new Error('Native media provider API missing');
    await (module.default as (input: { module_or_path: Uint8Array }) => Promise<unknown>)({ module_or_path: bytes });
    const descriptor = JSON.parse((module.descriptor as () => string)()) as Record<string, unknown>;
    if (descriptor.schema !== 'annex-browser-media-provider-v1' || descriptor.sframe_suite !== 5 || descriptor.srtp_profile !== 8
      || descriptor.dtls_protocol !== 65276 || descriptor.group !== 4588 || descriptor.cipher !== 4866) throw new Error('Native media provider parameters differ');
    return module.BrowserMedia as Constructor;
  })();
  return loading;
}
/** Called by the actual native record worker only after bilateral proof+ACK. */
export async function createBrowserMedia(binding: Uint8Array, payload: Uint8Array, srtp: Uint8Array,
  payloadEpoch: number, trustEpoch: number, plan: readonly MediaPlanEntry[]): Promise<BrowserMedia> {
  const Constructor = await load();
  return new Constructor(binding, payload, srtp, true, BigInt(payloadEpoch), BigInt(trustEpoch), JSON.stringify(plan));
}
export async function prepareBrowserMedia(): Promise<void> { await load(); }
