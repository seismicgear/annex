/** UI-side public actor facade. Device keys and channel keys stay in the worker. */
import { authHeaders, fetchAuthenticated, getCredentialContext, isCredentialContextCurrent, request,
  StaleCredentialContextError, subscribeCredentialContext, type CredentialContext } from '@/api/core';
import { beginLiveOperation } from './session-ownership';
import type { MigrationProgress } from './content-migration';
import { E2eKeyPendingError } from './e2e-channel';
import { E2eTrustRequiredError, E2eRecoveryRequiredError } from './e2e-manifest-session';
import { observeVerifiedChannelView, type VerifiedChannelView } from './verified-channel';
import { resolveDeviceAuthority, resolveDeviceAuthorityRoot } from './device-authority';
import { resolveDeviceProof } from './device-certificate';
import type { E2eControls, ExternalWrapSigner, ExternalWrapSigningRequest } from './e2e-api-v2';
import type { E2eApiV2 } from './e2e-v2-protocol';
import type { ResolvedChannelKey } from './e2e-manager-v2';
import type { E2eChannelManagerV2 } from './e2e-manager-v2';
import { E2E_API_OPERATIONS, E2E_WORKER_VERSION, E2E_WORKER_QUEUE, E2E_WORKER_BYTES,
  E2E_WORKER_TIMEOUT, e2eMessageBytes, eraseE2eMessage, e2eFailure,
  type E2eWorkerInput, type E2eWorkerOutput, type E2eWorkerFailure,
  type E2eApiOperation, type E2eManagerOperation } from './e2e-worker-protocol';

export type PublicChannelKey = Omit<ResolvedChannelKey, 'cek'>;
export interface E2eManagerProxy {
  ensureDevicePublished(channelId: string): Promise<string>;
  resolveChannelKey(channelId: string): Promise<PublicChannelKey>;
  reconcile(channelId: string): Promise<void>;
  encrypt(channelId: string, plaintext: string): Promise<string>;
  encryptEdit(channelId: string, plaintext: string, previousWire: string): Promise<string>;
  decrypt(channelId: string, body: string): Promise<string>;
  prepareAttachment: E2eChannelManagerV2['prepareAttachment'];
  openAttachment: E2eChannelManagerV2['openAttachment'];
  forget(): void;
}
export type E2eWorkerApi = E2eApiV2 & E2eControls & { forget(): void };
type Pending = { resolve(value: unknown): void; reject(error: unknown): void; timer: ReturnType<typeof setTimeout>; bytes: number };
let nextGeneration = 1;

function restoreError(failure: E2eWorkerFailure): Error {
  if (failure.name === 'E2eKeyPendingError') return new E2eKeyPendingError(failure.channelId ?? '');
  if (failure.name === 'E2eRecoveryRequiredError') return new E2eRecoveryRequiredError();
  if (failure.name === 'E2eTrustRequiredError' && failure.prompt && typeof failure.prompt === 'object') {
    const prompt = failure.prompt as { authorityIdentity?: unknown; channelId?: unknown; genesisHash?: unknown; migration?: unknown };
    if (typeof prompt.authorityIdentity === 'string' && typeof prompt.channelId === 'string' && typeof prompt.genesisHash === 'string') {
      let migration: import('./e2e-manifest-session').ManifestTrustPrompt['migration'];
      if (prompt.migration !== undefined) {
        const candidate = prompt.migration as NonNullable<typeof migration>;
        if (!candidate || typeof candidate !== 'object' || !candidate.previousPin
          || !Number.isSafeInteger(candidate.previousPin.seq) || candidate.previousPin.seq < 1
          || ![candidate.previousPin.hash, candidate.previousPin.genesisHash, candidate.legacyHeadHash, candidate.archivedRecordsSha256]
            .every(value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value))) return new Error('Invalid channel migration confirmation');
        migration = candidate;
      }
      return new E2eTrustRequiredError({ authorityIdentity: prompt.authorityIdentity, channelId: prompt.channelId,
        genesisHash: prompt.genesisHash, ...(migration ? { migration } : {}) });
    }
  }
  const error = new Error(failure.message); error.name = failure.name;
  if (failure.status !== undefined) Object.assign(error, { status: failure.status });
  return error;
}

function admittedRequest(path: unknown, options: unknown, migration = false): { path: string; method: string; body?: string } {
  if (typeof path !== 'string' || path.length > 4096 || !path.startsWith('/api/') || path.includes('\\') || path.includes('#')) {
    throw new Error('Invalid encryption request route');
  }
  const parsed = new URL(path, 'https://annex.invalid');
  if (`${parsed.pathname}${parsed.search}` !== path) throw new Error('Noncanonical encryption request route');
  const value = options === undefined ? {} : options as RequestInit;
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid encryption request options');
  if (Object.keys(value).some(key => !['method', 'body'].includes(key))) throw new Error('Encryption worker cannot select request credentials');
  const method = (value.method ?? 'GET').toUpperCase();
  const keyRead = /^\/api\/keys\/(?:certificate-context|[A-Za-z0-9_.:-]+|proofs\/[0-9a-f]{64})$/.test(parsed.pathname);
  const registryRead = /^\/api\/registry\/path\/[0-9a-f]{64}$/.test(parsed.pathname);
  const channelRead = /^\/api\/channels\/[^/]+\/(?:key-status|key-manifest|member-keys|key-wraps)$/.test(parsed.pathname);
  const write = method === 'PUT' && parsed.pathname === '/api/keys/me'
    || method === 'DELETE' && /^\/api\/keys\/me\/[0-9a-f]{64}$/.test(parsed.pathname)
    || method === 'POST' && /^\/api\/channels\/[^/]+\/(?:key-manifest(?:\/migrate)?|key-wraps)$/.test(parsed.pathname);
  const migrationRoute = migration && (
    (method === 'GET' || method === 'POST') && /^\/api\/channels\/[^/]+\/pq-content-migration(?:\/finish)?$/.test(parsed.pathname)
    || method === 'GET' && /^\/api\/channels\/[^/]+\/pq-content-migration\/receipt$/.test(parsed.pathname));
  if (!(method === 'GET' && (keyRead || registryRead || channelRead)) && !write && !migrationRoute) throw new Error('Encryption request route is outside this actor');
  if (!migration && (parsed.searchParams.get('purpose') === 'post-quantum-migration'
    || [...parsed.searchParams.keys()].some(key => key.startsWith('legacy_') || key.startsWith('classical_')))) {
    throw new Error('Legacy content is available only to the explicit migration actor');
  }
  if (value.body !== undefined && (typeof value.body !== 'string' || value.body.length * 2 > E2E_WORKER_BYTES)) throw new Error('Invalid encryption request body');
  if (method === 'GET' && value.body !== undefined) throw new Error('Encryption read cannot carry a body');
  if (!migration && method === 'POST' && parsed.pathname.endsWith('/key-wraps') && typeof value.body === 'string') {
    let body: Record<string, unknown>;
    try { body = JSON.parse(value.body) as Record<string, unknown>; } catch { throw new Error('Invalid encryption request body'); }
    if (body?.purpose === 'post-quantum-migration' || body?.migration === 'post-quantum-migration' || body?.migration === true
      || body?.operation === 'commit_migration_epoch') throw new Error('Migration key issuance requires the explicit migration actor');
  }
  return { path, method, ...(typeof value.body === 'string' ? { body: value.body } : {}) };
}

export class E2eWorkerActor {
  readonly api: E2eWorkerApi;
  readonly manager: E2eManagerProxy;
  private readonly context: CredentialContext;
  private readonly generation = nextGeneration++;
  private readonly worker: Worker;
  private unsubscribe: () => void = () => {};
  private retired = false;
  private sequence = 0;
  private pendingBytes = 0;
  private readonly pending = new Map<number, Pending>();
  private readonly brokers = new Map<number, AbortController>();

  constructor(private readonly pseudonym: string, private readonly externalWrapSigner?: ExternalWrapSigner,
    private readonly mode: 'normal' | 'post-quantum-migration' = 'normal') {
    this.context = getCredentialContext();
    if (this.context.pseudonymId !== pseudonym || !Number.isSafeInteger(this.generation)) throw new StaleCredentialContextError('Encryption actor');
    this.worker = new Worker(new URL('./e2e-worker.ts', import.meta.url), { type: 'module', name: mode === 'normal' ? 'annex-e2e' : 'annex-content-migration' });
    try {
      this.unsubscribe = subscribeCredentialContext(() => this.forget());
      this.worker.onmessage = event => { void this.receive(event.data); };
      this.worker.onerror = () => this.forget(new Error('The encryption worker stopped'));
      this.worker.onmessageerror = () => this.forget(new Error('Invalid encryption worker response'));
      this.send({ version: E2E_WORKER_VERSION, kind: 'start', generation: this.generation,
        context: this.context, pseudonym, externalWrapSigner: !!externalWrapSigner, mode });
      const methods: Record<string, unknown> = { assertCurrent: () => this.assertCurrent(), forget: () => this.forget() };
      for (const operation of E2E_API_OPERATIONS) methods[operation] = (...args: unknown[]) => this.call('api', operation, args);
      this.api = methods as E2eWorkerApi;
      this.manager = {
        ensureDevicePublished: id => this.call('manager', 'ensureDevicePublished', [id]) as Promise<string>,
        resolveChannelKey: id => this.call('manager', 'resolveChannelKey', [id]) as Promise<PublicChannelKey>,
        reconcile: id => this.call('manager', 'reconcile', [id]) as Promise<void>,
        encrypt: (id, text) => this.call('manager', 'encrypt', [id, text]) as Promise<string>,
        encryptEdit: (id, text, previous) => this.call('manager', 'encryptEdit', [id, text, previous]) as Promise<string>,
        decrypt: (id, body) => this.call('manager', 'decrypt', [id, body]) as Promise<string>,
        prepareAttachment: (...args) => this.call('manager', 'prepareAttachment', args) as ReturnType<E2eChannelManagerV2['prepareAttachment']>,
        openAttachment: (...args) => this.call('manager', 'openAttachment', args) as Promise<Uint8Array>,
        forget: () => this.forget(),
      };
    } catch (error) { this.unsubscribe(); this.worker.terminate(); throw error; }
  }

  assertCurrent(): void {
    if (this.retired || !isCredentialContextCurrent(this.context)) throw new StaleCredentialContextError('Encryption operation');
  }
  private send(message: E2eWorkerInput): void { this.assertCurrent(); e2eMessageBytes(message); this.worker.postMessage(message); }
  private call(target: 'api' | 'manager' | 'migration' | 'close', operation: E2eApiOperation | E2eManagerOperation | 'database' | 'step', args: unknown[]): Promise<unknown> {
    this.assertCurrent();
    const bytes = e2eMessageBytes(args);
    if (this.pending.size >= E2E_WORKER_QUEUE || this.pendingBytes + bytes > E2E_WORKER_BYTES) return Promise.reject(new Error('Encryption operation queue is full'));
    const id = ++this.sequence;
    if (!Number.isSafeInteger(id)) { this.forget(); return Promise.reject(new Error('Encryption operation sequence exhausted')); }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => this.forget(new Error('Encryption operation timed out')), E2E_WORKER_TIMEOUT);
      this.pending.set(id, { resolve, reject, timer, bytes }); this.pendingBytes += bytes;
      try { this.send({ version: 1, kind: 'call', generation: this.generation, id, target, operation, args }); }
      catch (error) { this.forget(error instanceof Error ? error : new Error('Encryption operation failed')); }
    });
  }

  private async receive(raw: unknown): Promise<void> {
    if (this.retired) { eraseE2eMessage(raw); return; }
    try {
      this.assertCurrent(); e2eMessageBytes(raw);
      const message = raw as E2eWorkerOutput;
      if (!message || message.version !== 1 || message.generation !== this.generation || !Number.isSafeInteger(message.id) || message.id < 1) throw new Error('Invalid encryption response');
      if (message.kind === 'result') {
        const pending = this.pending.get(message.id);
        if (!pending) { eraseE2eMessage(message.value); return; }
        this.pending.delete(message.id); this.pendingBytes -= pending.bytes; clearTimeout(pending.timer);
        this.assertCurrent();
        if (message.error) { eraseE2eMessage(message.value); pending.reject(restoreError(message.error)); }
        else pending.resolve(message.value);
        return;
      }
      if (message.kind !== 'broker' || this.brokers.size >= 8 || this.brokers.has(message.id)) throw new Error('Invalid encryption broker request');
      const controller = new AbortController(); this.brokers.set(message.id, controller);
      let result: unknown;
      try {
        const [first, second] = message.args;
        switch (message.operation) {
          case 'request': {
            const input = admittedRequest(first, second, this.mode === 'post-quantum-migration');
            result = await request(input.path, { method: input.method, body: input.body,
              headers: authHeaders(this.pseudonym), signal: controller.signal }, 120_000, 32 * 1024 * 1024);
            break;
          }
          case 'migration-binary':
            if (this.mode !== 'post-quantum-migration' || message.args.length !== 3) throw new Error('Migration attachment custody is not enabled');
            result = await this.migrationBinary(first, second, message.args[2], controller.signal); break;
          case 'observe':
            observeVerifiedChannelView(this.pseudonym, first as VerifiedChannelView); result = null; break;
          case 'external-wrap-sign':
            if (!this.externalWrapSigner) throw new Error('No external key authorization signer was selected');
            result = await this.externalWrapSigner(first as ExternalWrapSigningRequest); break;
          case 'authority-context':
            if (typeof first !== 'string') throw new Error('Invalid authority identity');
            result = await resolveDeviceAuthority(first); break;
          case 'authority-root':
            if (typeof first !== 'string') throw new Error('Invalid authority identity');
            result = await resolveDeviceAuthorityRoot(first); break;
          case 'membership-proof':
            result = await resolveDeviceProof(first as Parameters<typeof resolveDeviceProof>[0]); break;
          default: throw new Error('Unknown encryption broker operation');
        }
        this.assertCurrent(); controller.signal.throwIfAborted(); e2eMessageBytes(result);
        this.send({ version: 1, kind: 'broker-result', generation: this.generation, id: message.id, value: result });
      } catch (error) {
        eraseE2eMessage(result);
        if (!this.retired && isCredentialContextCurrent(this.context)) this.send({ version: 1, kind: 'broker-result',
          generation: this.generation, id: message.id, error: e2eFailure(error) });
      } finally { eraseE2eMessage(result); eraseE2eMessage(message.args); this.brokers.delete(message.id); }
    } catch (error) { eraseE2eMessage(raw); this.forget(error instanceof Error ? error : new Error('Encryption response failed')); }
  }


  async migrateContentStep(channelId: string): Promise<MigrationProgress> {
    if (this.mode !== 'post-quantum-migration' || !channelId || channelId.length > 256) throw new Error('Explicit migration custody is required');
    const progress = await this.call('migration', 'step', [channelId, 'post-quantum-migration']) as MigrationProgress;
    if (!progress || !['ready', 'migrating', 'finalizing', 'complete'].includes(progress.phase)
      || !Number.isSafeInteger(progress.completed) || progress.completed < 0) throw new Error('Invalid retained-content migration progress');
    return progress;
  }

  private async migrationBinary(path: unknown, method: unknown, body: unknown, controllerSignal: AbortSignal): Promise<unknown> {
    this.assertCurrent();
    if (typeof path !== 'string' || path.length > 4096 || path.includes('\\') || path.includes('#')
      || (method !== 'GET' && method !== 'PUT')) throw new Error('Invalid migration attachment request');
    const url = new URL(path, 'https://annex.invalid');
    if (url.origin !== 'https://annex.invalid' || url.pathname + url.search !== path
      || !/^\/api\/channels\/[^/]+\/pq-content-migration\/attachments\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(url.pathname)) {
      throw new Error('Migration attachment route is outside this actor');
    }
    const allowed = new Set(['purpose', 'device_id', 'source_sha256',
      ...(method === 'PUT' ? ['target_epoch', 'target_key_id', 'target_sha256'] : [])]);
    for (const key of url.searchParams.keys()) {
      if (!allowed.has(key) || url.searchParams.getAll(key).length !== 1) throw new Error('Invalid migration attachment query');
    }
    if (url.searchParams.get('purpose') !== 'post-quantum-migration'
      || !/^[0-9a-f]{64}$/.test(url.searchParams.get('device_id') ?? '')
      || !/^[0-9a-f]{64}$/.test(url.searchParams.get('source_sha256') ?? '')) throw new Error('Invalid migration attachment scope');
    const maximum = 50 * 1024 * 1024 + 28;
    if (method === 'GET' && body !== undefined) throw new Error('Migration attachment read cannot carry a body');
    if (method === 'PUT') {
      const epoch = url.searchParams.get('target_epoch') ?? '';
      if (!(body instanceof Uint8Array) || body.byteLength < 28 || body.byteLength > maximum
        || !/^[1-9][0-9]*$/.test(epoch) || !Number.isSafeInteger(Number(epoch))
        || !/^[0-9a-f]{64}$/.test(url.searchParams.get('target_key_id') ?? '')
        || !/^[0-9a-f]{64}$/.test(url.searchParams.get('target_sha256') ?? '')) throw new Error('Invalid migration replacement ciphertext');
    }
    const operation = beginLiveOperation(this.context.baseUrl, this.pseudonym);
    const signal = AbortSignal.any([controllerSignal, operation.signal, AbortSignal.timeout(120_000)]);
    let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
    const chunks: Uint8Array[] = [];
    const check = () => { this.assertCurrent(); signal.throwIfAborted(); };
    try {
      check();
      const response = await fetchAuthenticated(this.context.baseUrl + path, {
        method, headers: { ...authHeaders(this.pseudonym), ...(method === 'PUT' ? { 'Content-Type': 'application/octet-stream' } : {}) },
        ...(body instanceof Uint8Array ? { body: body.slice().buffer } : {}), signal, redirect: 'error',
      });
      check();
      if (!response.ok) {
        await response.body?.cancel().catch(() => {});
        throw Object.assign(new Error('Migration attachment request failed (HTTP ' + response.status + ')'), { status: response.status });
      }
      const limit = method === 'GET' ? maximum : 64 * 1024;
      const declared = response.headers.get('Content-Length');
      if (declared !== null && (!/^[0-9]+$/.test(declared) || !Number.isSafeInteger(Number(declared)) || Number(declared) > limit)) {
        await response.body?.cancel().catch(() => {}); throw new Error('Migration attachment response exceeded its byte limit');
      }
      reader = response.body?.getReader();
      if (!reader) throw new Error('Migration attachment response is empty');
      let total = 0;
      for (;;) {
        const part = await reader.read(); check();
        if (part.done) break;
        total += part.value.byteLength;
        if (total > limit) { part.value.fill(0); throw new Error('Migration attachment response exceeded its byte limit'); }
        chunks.push(part.value);
      }
      const bytes = new Uint8Array(total); let offset = 0;
      for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
      check();
      if (method === 'GET') return bytes;
      try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown; }
      catch { throw new Error('The migration attachment response is malformed'); }
      finally { bytes.fill(0); }
    } finally {
      for (const chunk of chunks) chunk.fill(0);
      await reader?.cancel().catch(() => {}); reader?.releaseLock(); operation.release();
    }
  }

  async closeDatabase(): Promise<void> {
    if (this.retired) return;
    try { await this.call('close', 'database', []); } finally { this.forget(); }
  }
  forget(reason: Error = new StaleCredentialContextError('Encryption actor')): void {
    if (this.retired) return;
    this.retired = true; this.unsubscribe();
    for (const controller of this.brokers.values()) controller.abort(reason);
    this.brokers.clear();
    for (const pending of this.pending.values()) { clearTimeout(pending.timer); pending.reject(reason); }
    this.pending.clear(); this.pendingBytes = 0;
    try { this.worker.postMessage({ version: 1, kind: 'retire', generation: this.generation }); } finally { this.worker.terminate(); }
  }
}
