import source from '@annex-browser-dtls/annex_browser_dtls.mjs?raw';
import wasmUrl from '@annex-browser-dtls/annex_browser_dtls.wasm?url';
import artifact from '@annex-browser-dtls/artifact.json';
import { providerModule, providerWasm } from './browser-provider-artifacts';

type Pointer = number;
interface Module {
  HEAPU8: Uint8Array;
  _malloc(length: number): Pointer; _free(pointer: Pointer): void;
  _annex_browser_identity_new(): Pointer; _annex_browser_identity_free(identity: Pointer): void;
  _annex_browser_certificate(identity: Pointer, out: Pointer, capacity: number): number;
  _annex_browser_connect(identity: Pointer, server: number, fingerprint: Pointer, now: bigint): Pointer;
  _ki_rtc_dtls_free(connection: Pointer): void;
  _ki_rtc_dtls_receive(connection: Pointer, bytes: Pointer, length: number, now: bigint): number;
  _ki_rtc_dtls_write(connection: Pointer, bytes: Pointer, length: number, now: bigint): number;
  _ki_rtc_dtls_pop_datagram(connection: Pointer, out: Pointer, capacity: number): number;
  _ki_rtc_dtls_pop_application(connection: Pointer, out: Pointer, capacity: number): number;
  _ki_rtc_dtls_timeout(connection: Pointer, now: bigint): number;
  _ki_rtc_dtls_timeout_delay(connection: Pointer, out: Pointer): number;
  _ki_rtc_dtls_negotiated(connection: Pointer, out: Pointer): number;
  _ki_rtc_dtls_is_closed(connection: Pointer): number;
  _ki_rtc_dtls_export(connection: Pointer, label: Pointer, labelLength: number, context: Pointer, contextLength: number, out: Pointer, length: number): number;
  _ki_rtc_dtls_close(connection: Pointer, now: bigint): number;
}
export interface DtlsFacts { clientCertificate: Uint8Array; serverCertificate: Uint8Array }
const time = (): bigint => BigInt(Math.floor(performance.now() * 1000));
let loading: Promise<Module> | undefined;
async function load(): Promise<Module> {
  if (!loading) loading = (async () => {
    if (artifact.schema !== 'annex-browser-dtls-provider-v1' || artifact.emscriptenVersion !== '7.0.3'
      || artifact.boringsslRevision !== '9c0e2c3d9b4a4ba34906f49a611514e32a2a422b'
      || artifact.wasmMaximumBytes !== 268435456 || !/^[a-f0-9]{64}$/.test(artifact.sourceSha256)) throw new Error('Native DTLS provider recipe differs');
    const [module, bytes] = await Promise.all([providerModule(source, artifact.moduleSha256), providerWasm(wasmUrl, artifact.wasmSha256, 64 * 1024 * 1024)]);
    if (typeof module.default !== 'function') throw new Error('Native DTLS provider factory missing');
    return await (module.default as (options: object) => Promise<Module>)({ wasmBinary: bytes,
      noInitialRun: true, print: () => undefined, printErr: () => undefined,
      locateFile: () => { throw new Error('Unexpected native provider file'); },
      onAbort: () => { throw new Error('Native DTLS provider aborted'); } });
  })();
  return loading;
}
/** Worker-only actual BoringSSL connection. No certificate or group probe is
 * substituted for the connection carrying the bilateral proof and records. */
export class BrowserDtlsProvider {
  private connection = 0; private identity = 0; private closed = false;
  private constructor(private readonly module: Module) {
    this.identity = module._annex_browser_identity_new();
    if (!this.identity) throw new Error('Native DTLS identity generation failed');
  }
  static async create(): Promise<BrowserDtlsProvider> { return new BrowserDtlsProvider(await load()); }
  private memory<T>(length: number, operation: (pointer: number) => T): T {
    if (this.closed || length < 0 || length > 131072) throw new Error('Native DTLS memory bound');
    const pointer = this.module._malloc(Math.max(1, length)); if (!pointer) throw new Error('Native DTLS allocation failed');
    try { return operation(pointer); } finally { this.module.HEAPU8.fill(0, pointer, pointer + Math.max(1, length)); this.module._free(pointer); }
  }
  private input<T>(bytes: Uint8Array, operation: (pointer: number) => T): T {
    return this.memory(bytes.length, pointer => { this.module.HEAPU8.set(bytes, pointer); return operation(pointer); });
  }
  certificateDer(): Uint8Array {
    const length = this.module._annex_browser_certificate(this.identity, 0, 0);
    if (!length || length > 65536) throw new Error('Native DTLS certificate bound');
    return this.memory(length, pointer => {
      if (this.module._annex_browser_certificate(this.identity, pointer, length) !== length) throw new Error('Native DTLS certificate changed');
      return this.module.HEAPU8.slice(pointer, pointer + length);
    });
  }
  connect(fingerprint: Uint8Array, server = false): void {
    if (this.connection || fingerprint.length !== 32 || !fingerprint.some(value => value !== 0)) throw new Error('Native DTLS peer pin invalid');
    this.connection = this.input(fingerprint, pointer => this.module._annex_browser_connect(this.identity, Number(server), pointer, time()));
    if (!this.connection) throw new Error('Native DTLS connection refused');
  }
  private live(): number {
    if (this.closed || !this.connection || this.module._ki_rtc_dtls_is_closed(this.connection)) throw new Error('Native DTLS connection closed');
    return this.connection;
  }
  receive(bytes: Uint8Array): void {
    if (!bytes.length || bytes.length > 18432) throw new Error('Native DTLS datagram bound');
    const connection = this.live(); if (this.input(bytes, pointer => this.module._ki_rtc_dtls_receive(connection, pointer, bytes.length, time())) !== 0) throw new Error('Native DTLS receive refused');
  }
  writeControl(bytes: Uint8Array): void {
    if (!bytes.length || bytes.length > 1100) throw new Error('Native DTLS application bound');
    const connection = this.live(); if (this.input(bytes, pointer => this.module._ki_rtc_dtls_write(connection, pointer, bytes.length, time())) !== 0) throw new Error('Native DTLS application refused');
  }
  private pop(application: boolean): Uint8Array | null {
    const connection = this.live(); return this.memory(18432, pointer => {
      const length = application ? this.module._ki_rtc_dtls_pop_application(connection, pointer, 18432) : this.module._ki_rtc_dtls_pop_datagram(connection, pointer, 18432);
      if (length > 18432) throw new Error('Native DTLS output bound');
      return length ? this.module.HEAPU8.slice(pointer, pointer + length) : null;
    });
  }
  poll(): { datagrams: Uint8Array[]; records: Uint8Array[] } {
    const result = { datagrams: [] as Uint8Array[], records: [] as Uint8Array[] };
    for (const [application, target] of [[false, result.datagrams], [true, result.records]] as const) {
      for (let index = 0; index < 512; index++) { const bytes = this.pop(application); if (!bytes) break; target.push(bytes); }
    }
    return result;
  }
  timeout(): void { if (this.module._ki_rtc_dtls_timeout(this.live(), time()) !== 0) throw new Error('Native DTLS timeout refused'); }
  timeoutDelay(): number | null {
    return this.memory(8, pointer => {
      const status = this.module._ki_rtc_dtls_timeout_delay(this.live(), pointer); if (status === 0) return null;
      if (status !== 1) throw new Error('Native DTLS timeout state');
      const micros = new DataView(this.module.HEAPU8.buffer).getBigUint64(pointer, true);
      return Number(micros > 100000n ? 100000n : micros) / 1000;
    });
  }
  facts(): DtlsFacts | null {
    return this.memory(72, pointer => {
      const status = this.module._ki_rtc_dtls_negotiated(this.live(), pointer); if (status === 0) return null;
      if (status !== 1) throw new Error('Native DTLS negotiation refused');
      const view = new DataView(this.module.HEAPU8.buffer);
      if (view.getUint16(pointer, true) !== 0xfefc || view.getUint16(pointer + 2, true) !== 0x11ec
        || view.getUint16(pointer + 4, true) !== 8 || view.getUint16(pointer + 6, true) !== 0x1302) throw new Error('Native DTLS negotiated floor differs');
      return { clientCertificate: this.module.HEAPU8.slice(pointer + 8, pointer + 40), serverCertificate: this.module.HEAPU8.slice(pointer + 40, pointer + 72) };
    });
  }
  export(label: string, context: Uint8Array, length: number): Uint8Array {
    if (!['EXPORTER-KI-RTC-Peer-Authentication-v1', 'EXPORTER-KI-RTC-Payload-v1', 'EXTRACTOR-dtls_srtp'].includes(label)
      || context.length > 16384 || ![64, 88].includes(length) || !this.facts()) throw new Error('Native DTLS exporter scope refused');
    const encoded = new TextEncoder().encode(label); const connection = this.live();
    return this.input(encoded, labelPointer => this.input(context, contextPointer => this.memory(length, pointer => {
      if (this.module._ki_rtc_dtls_export(connection, labelPointer, encoded.length, contextPointer, context.length, pointer, length) !== 0) throw new Error('Native DTLS exporter refused');
      return this.module.HEAPU8.slice(pointer, pointer + length);
    })));
  }
  destroy(): void {
    if (this.closed) return;
    if (this.connection) { this.module._ki_rtc_dtls_close(this.connection, time()); this.module._ki_rtc_dtls_free(this.connection); this.connection = 0; }
    if (this.identity) { this.module._annex_browser_identity_free(this.identity); this.identity = 0; }
    this.closed = true;
  }
}
