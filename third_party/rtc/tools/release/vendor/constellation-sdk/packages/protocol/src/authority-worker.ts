import { KppError } from './errors.js';
import type { AuthorityValidationOptions } from './authority.js';
import type {
  AuthorityBinding, AuthorityCertificate, AuthorityGrant, AuthorityLifecycleStatement, AuthorityPins,
  AuthorityPolicy, AuthorityPublicKey, AuthorityRoots, AuthorityState, AuthoritySubject, DualSignatures,
  RootSignatures, WebhookClaims, WebhookEnvelope, WebhookVerifyOptions,
} from './authority-types.js';

export const AUTHORITY_WORKER_WIRE = 'ki.sdk.authority-worker.v1' as const;
const MAX_PUBLIC_BYTES = 1024 * 1024;
const MAX_JOBS = 8;
const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_TIMEOUT_MS = 60_000;
const encoder = new TextEncoder();

export interface AuthorityVerificationControls {
  /** Abort terminates the active verifier before another admission can use it. */
  signal?: AbortSignal;
  /** Includes time spent waiting in the bounded queue. */
  timeoutMs?: number;
}
export interface ValidatedAuthority {
  policy: AuthorityPolicy; grant: AuthorityGrant; certificateSha256: string;
}
export interface VerifiedWebhookProvenance {
  claims: WebhookClaims; envelopeSha256: string; policy: AuthorityPolicy;
}
type Operation = 'validate-authority' | 'verify-webhook';
type Job =
  | { operation: 'validate-authority'; input: { state: AuthorityState; options: AuthorityValidationOptions } }
  | { operation: 'verify-webhook'; input: { envelope: WebhookEnvelope; options: WebhookVerifyOptions } };
interface Request { schema: typeof AUTHORITY_WORKER_WIRE; id: string; job: Job }
type Result = ValidatedAuthority | VerifiedWebhookProvenance;
const refused = (code = 'KPP_AUTHORITY_WORKER_INPUT'): never => { throw new KppError(code, 403); };
const fail = (code: string, status = 503): KppError => new KppError(code, status);

// Project exact public schemas before structured cloning. A key-store object,
// signer callback or event body cannot hitch a ride on an allowed operation.
function record(value: unknown, required: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype)
    return refused();
  const names = Reflect.ownKeys(value);
  if (names.length < required.length || names.length > required.length + optional.length ||
    names.some(name => typeof name !== 'string' || !required.includes(name) && !optional.includes(name))) return refused();
  const out: Record<string, unknown> = {};
  for (const name of names as string[]) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name)!;
    if (!descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) return refused();
    out[name] = descriptor.value;
  }
  if (required.some(name => !Object.hasOwn(out, name))) return refused();
  return out;
}
function text(value: unknown, maximum = 2048): string {
  if (typeof value !== 'string' || !value.length || value.length > maximum) return refused();
  for (const point of value) if (point.length === 1 && point.charCodeAt(0) >= 0xd800 && point.charCodeAt(0) <= 0xdfff) return refused();
  return value;
}
function hash(value: unknown): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) return refused();
  return value;
}
function integer(value: unknown, minimum = 1): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || Object.is(value, -0) || value < minimum) return refused();
  return value;
}
function flag(value: unknown): boolean { if (typeof value !== 'boolean') return refused(); return value; }
function literal<T extends string | number>(value: unknown, expected: T): T { if (value !== expected) return refused(); return expected; }
function choice<T extends string>(value: unknown, choices: readonly T[]): T {
  if (typeof value !== 'string' || !choices.includes(value as T)) return refused();
  return value as T;
}
function list<T>(value: unknown, maximum: number, project: (item: unknown) => T): T[] {
  if (!Array.isArray(value) || value.length > maximum || Reflect.ownKeys(value).length !== value.length + 1) return refused();
  const result: T[] = [];
  for (let i = 0; i < value.length; i++) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(i));
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return refused();
    result.push(project(descriptor.value));
  }
  return result;
}
function subject(value: unknown): AuthoritySubject | null {
  if (value === null) return null;
  const v = record(value, ['sourceId', 'scopeId', 'partition', 'publisherId']);
  return { sourceId: text(v.sourceId), scopeId: text(v.scopeId), partition: text(v.partition), publisherId: text(v.publisherId) };
}
function key(value: unknown): AuthorityPublicKey {
  const v = record(value, ['keyId', 'algorithm', 'publicKey']);
  const algorithm = choice(v.algorithm, ['Ed25519', 'ML-DSA-87', 'SLH-DSA-SHA2-256s'] as const);
  const publicKey = text(v.publicKey, 3456);
  if (!/^[A-Za-z0-9_-]+$/.test(publicKey)) return refused();
  return { keyId: hash(v.keyId), algorithm, publicKey };
}
function policy(value: unknown): AuthorityPolicy {
  const v = record(value, ['schema', 'version', 'issuer', 'tenant', 'audience', 'source', 'rootsSha256',
    'rootEpoch', 'issuerEpoch', 'trustEpoch', 'grantSha256', 'revokedKeyIds', 'retired']);
  return { schema: literal(v.schema, 'ki.sdk.authority-policy.v2'), version: literal(v.version, 2),
    issuer: text(v.issuer), tenant: text(v.tenant), audience: text(v.audience), source: subject(v.source),
    rootsSha256: hash(v.rootsSha256), rootEpoch: integer(v.rootEpoch), issuerEpoch: integer(v.issuerEpoch),
    trustEpoch: integer(v.trustEpoch), grantSha256: hash(v.grantSha256),
    revokedKeyIds: list(v.revokedKeyIds, 4096, hash), retired: flag(v.retired) };
}
function grant(value: unknown): AuthorityGrant {
  const v = record(value, ['schema', 'version', 'suite', 'issuer', 'tenant', 'audience', 'source', 'purposes',
    'rootsSha256', 'rootEpoch', 'issuerEpoch', 'trustEpoch', 'notBefore', 'expiresAt', 'classical', 'postQuantum']);
  return { schema: literal(v.schema, 'ki.sdk.issuer-grant.v2'), version: literal(v.version, 2),
    suite: literal(v.suite, 'Ed25519+ML-DSA-87'), issuer: text(v.issuer), tenant: text(v.tenant), audience: text(v.audience),
    source: subject(v.source), purposes: list(v.purposes, 3, item => choice(item, ['publication-provenance', 'sdk-release', 'webhook-event'] as const)),
    rootsSha256: hash(v.rootsSha256), rootEpoch: integer(v.rootEpoch), issuerEpoch: integer(v.issuerEpoch),
    trustEpoch: integer(v.trustEpoch), notBefore: integer(v.notBefore), expiresAt: integer(v.expiresAt),
    classical: key(v.classical), postQuantum: key(v.postQuantum) };
}
function signatures(value: unknown, roots: false): DualSignatures;
function signatures(value: unknown, roots: true): RootSignatures;
function signatures(value: unknown, roots: boolean): DualSignatures | RootSignatures {
  const v = record(value, roots ? ['classical', 'postQuantum', 'hashBased'] : ['classical', 'postQuantum']);
  const signature = (input: unknown, maximum: number): string => {
    const result = text(input, maximum); if (!/^[A-Za-z0-9_-]+$/.test(result)) return refused(); return result;
  };
  const result = { classical: signature(v.classical, 86), postQuantum: signature(v.postQuantum, 6170) };
  return roots ? { ...result, hashBased: signature(v.hashBased, 39723) } : result;
}
function roots(value: unknown): AuthorityRoots {
  const v = record(value, ['schema', 'version', 'suite', 'tenant', 'rootEpoch', 'revokedKeyIds', 'classical', 'postQuantum', 'hashBased']);
  return { schema: literal(v.schema, 'ki.sdk.offline-roots.v2'), version: literal(v.version, 2),
    suite: literal(v.suite, 'Ed25519+ML-DSA-87+SLH-DSA-SHA2-256s'), tenant: text(v.tenant),
    rootEpoch: integer(v.rootEpoch), revokedKeyIds: list(v.revokedKeyIds, 4096, hash),
    classical: key(v.classical), postQuantum: key(v.postQuantum), hashBased: key(v.hashBased) };
}
function certificate(value: unknown): AuthorityCertificate {
  const v = record(value, ['schema', 'statement', 'approvals']);
  const s = record(v.statement, ['schema', 'version', 'action', 'previousPolicySha256', 'grant', 'policy']);
  const statement: AuthorityLifecycleStatement = { schema: literal(s.schema, 'ki.sdk.issuer-lifecycle.v2'), version: literal(s.version, 2),
    action: choice(s.action, ['enroll', 'rotate', 'revoke', 'recover'] as const), previousPolicySha256: hash(s.previousPolicySha256),
    grant: grant(s.grant), policy: policy(s.policy) };
  return { schema: literal(v.schema, 'ki.sdk.issuer-certificate.v2'), statement, approvals: signatures(v.approvals, true) };
}
function state(value: unknown): AuthorityState {
  const v = record(value, ['policy', 'bundle']), bundle = record(v.bundle, ['roots', 'certificate']);
  return { policy: policy(v.policy), bundle: { roots: roots(bundle.roots), certificate: certificate(bundle.certificate) } };
}
function pins(value: unknown): AuthorityPins {
  const v = record(value, ['rootsSha256', 'issuer', 'tenant', 'audience', 'source', 'minimumRootEpoch', 'minimumIssuerEpoch', 'minimumTrustEpoch']);
  return { rootsSha256: hash(v.rootsSha256), issuer: text(v.issuer), tenant: text(v.tenant), audience: text(v.audience), source: subject(v.source),
    minimumRootEpoch: integer(v.minimumRootEpoch), minimumIssuerEpoch: integer(v.minimumIssuerEpoch), minimumTrustEpoch: integer(v.minimumTrustEpoch) };
}
function claims(value: unknown): WebhookClaims {
  const v = record(value, ['eventId', 'timestamp', 'destination', 'subscriptionId', 'bodySha256']);
  return { eventId: text(v.eventId), timestamp: integer(v.timestamp), destination: text(v.destination, 8192),
    subscriptionId: text(v.subscriptionId), bodySha256: hash(v.bodySha256) };
}
function binding(value: unknown): AuthorityBinding {
  const v = record(value, ['domain', 'version', 'suite', 'issuer', 'tenant', 'audience', 'purpose', 'rootsSha256',
    'certificateSha256', 'policySha256', 'rootEpoch', 'issuerEpoch', 'trustEpoch', 'classicalKeyId', 'postQuantumKeyId']);
  return { domain: literal(v.domain, 'KI-SDK-PROVENANCE'), version: literal(v.version, 2), suite: literal(v.suite, 'Ed25519+ML-DSA-87'),
    issuer: text(v.issuer), tenant: text(v.tenant), audience: text(v.audience), purpose: literal(v.purpose, 'webhook-event'),
    rootsSha256: hash(v.rootsSha256), certificateSha256: hash(v.certificateSha256), policySha256: hash(v.policySha256),
    rootEpoch: integer(v.rootEpoch), issuerEpoch: integer(v.issuerEpoch), trustEpoch: integer(v.trustEpoch),
    classicalKeyId: hash(v.classicalKeyId), postQuantumKeyId: hash(v.postQuantumKeyId) };
}
function envelope(value: unknown): WebhookEnvelope {
  const v = record(value, ['schema', 'statement', 'signatures']), s = record(v.statement, ['authority', 'issuedAt', 'expiresAt', 'claims']);
  return { schema: literal(v.schema, 'ki.sdk.provenance.v2'),
    statement: { authority: binding(s.authority), issuedAt: integer(s.issuedAt), expiresAt: integer(s.expiresAt), claims: claims(s.claims) },
    signatures: signatures(v.signatures, false) };
}
function validationOptions(value: unknown): AuthorityValidationOptions {
  const v = record(value, ['pins'], ['previousPolicy', 'now', 'allowRetired', 'allowExpired']);
  const result: AuthorityValidationOptions = { pins: pins(v.pins) };
  if (v.previousPolicy !== undefined) result.previousPolicy = v.previousPolicy === null ? null : policy(v.previousPolicy);
  if (v.now !== undefined) result.now = integer(v.now);
  if (v.allowRetired !== undefined) result.allowRetired = flag(v.allowRetired);
  if (v.allowExpired !== undefined) result.allowExpired = flag(v.allowExpired);
  return result;
}
function webhookOptions(value: unknown): WebhookVerifyOptions {
  const v = record(value, ['authority', 'pins', 'expected'], ['previousPolicy', 'now']);
  const result: WebhookVerifyOptions = { authority: state(v.authority), pins: pins(v.pins), expected: claims(v.expected) };
  if (v.previousPolicy !== undefined) result.previousPolicy = v.previousPolicy === null ? null : policy(v.previousPolicy);
  if (v.now !== undefined) result.now = integer(v.now);
  return result;
}
function bounded<T>(value: T): T {
  if (encoder.encode(JSON.stringify(value)).byteLength > MAX_PUBLIC_BYTES) return refused('KPP_AUTHORITY_WORKER_SIZE');
  return value;
}
function frozen<T>(value: T): T {
  if (value && typeof value === 'object') { for (const child of Object.values(value)) frozen(child); Object.freeze(value); }
  return value;
}

/** Shared with the fixed Worker entry; this is a structural public-data projection. */
export function projectAuthorityWorkerRequest(value: unknown): Request {
  const v = record(value, ['schema', 'id', 'job']), j = record(v.job, ['operation', 'input']);
  const schema = literal(v.schema, AUTHORITY_WORKER_WIRE), id = text(v.id, 64);
  if (!/^[1-9][0-9]{0,14}:[1-9][0-9]{0,14}$/.test(id)) return refused();
  let job: Job;
  if (j.operation === 'validate-authority') {
    const input = record(j.input, ['state', 'options']);
    job = { operation: 'validate-authority', input: { state: state(input.state), options: validationOptions(input.options) } };
  } else if (j.operation === 'verify-webhook') {
    const input = record(j.input, ['envelope', 'options']);
    job = { operation: 'verify-webhook', input: { envelope: envelope(input.envelope), options: webhookOptions(input.options) } };
  } else return refused();
  return bounded({ schema, id, job });
}
export function projectAuthorityWorkerResult(operation: 'validate-authority', value: unknown): ValidatedAuthority;
export function projectAuthorityWorkerResult(operation: 'verify-webhook', value: unknown): VerifiedWebhookProvenance;
export function projectAuthorityWorkerResult(operation: Operation, value: unknown): Result;
export function projectAuthorityWorkerResult(operation: Operation, value: unknown): Result {
  if (operation === 'validate-authority') {
    const v = record(value, ['policy', 'grant', 'certificateSha256']);
    return frozen(bounded({ policy: policy(v.policy), grant: grant(v.grant), certificateSha256: hash(v.certificateSha256) }));
  }
  if (operation !== 'verify-webhook') return refused();
  const v = record(value, ['claims', 'envelopeSha256', 'policy']);
  return frozen(bounded({ claims: claims(v.claims), envelopeSha256: hash(v.envelopeSha256), policy: policy(v.policy) }));
}

interface Pending {
  request: Request; deadline: number; signal?: AbortSignal; abort: () => void;
  timer: ReturnType<typeof setTimeout>;
  resolve: (value: Result) => void; reject: (error: Error) => void;
}
const queue: Pending[] = [];
let active: Pending | null = null;
let worker: Worker | null = null;
let sequence = 0;
let generation = 1;
let stoppedGeneration = 0;
let nodeAdmissions = 0;
const clock = (): number => globalThis.performance?.now() ?? Date.now();
function checkAbort(signal?: AbortSignal): void { if (signal?.aborted) throw fail('KPP_AUTHORITY_VERIFICATION_ABORTED', 499); }
function deadlineMs(controls: AuthorityVerificationControls): number {
  const timeout = controls.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeout) || timeout < 1 || timeout > MAX_TIMEOUT_MS) return refused();
  return timeout;
}
function nextId(): string {
  if (++sequence >= 1_000_000_000_000_000) { sequence = 1; generation++; }
  if (generation >= 1_000_000_000_000_000) return refused();
  return `${generation}:${sequence}`;
}
function terminate(): void {
  const previous = worker; worker = null;
  if (previous) { previous.onmessage = null; previous.onerror = null; previous.onmessageerror = null; previous.terminate(); }
}
function remove(pending: Pending): void {
  clearTimeout(pending.timer);
  pending.signal?.removeEventListener('abort', pending.abort);
  if (active === pending) active = null;
  else { const index = queue.indexOf(pending); if (index >= 0) queue.splice(index, 1); }
}
function rejectAll(error: Error): void {
  terminate();
  const entries = [...(active ? [active] : []), ...queue];
  for (const pending of entries) { remove(pending); pending.reject(error); }
}
/** Owner Stop cancels queued work and terminates any executing public verifier. */
export function stopAuthorityVerification(): void {
  stoppedGeneration++;
  rejectAll(fail('KPP_AUTHORITY_VERIFICATION_ABORTED', 499));
}
function cancel(pending: Pending, code: string): void {
  if (active !== pending && !queue.includes(pending)) return;
  if (active === pending) terminate();
  remove(pending); pending.reject(fail(code, code === 'KPP_AUTHORITY_VERIFICATION_ABORTED' ? 499 : 504));
  // Give other listeners on a shared Stop signal a chance to cancel their jobs.
  queueMicrotask(pump);
}
function browserWorker(): Worker {
  if (worker) return worker;
  if (typeof globalThis.Worker !== 'function') throw fail('KPP_AUTHORITY_WORKER_UNAVAILABLE');
  let current: Worker;
  try { current = new Worker(new URL('./authority-worker-entry.js', import.meta.url), { type: 'module', name: 'ki-sdk-public-authority' }); }
  catch { throw fail('KPP_AUTHORITY_WORKER_UNAVAILABLE'); }
  worker = current;
  current.onerror = event => { event.preventDefault(); if (worker === current) rejectAll(fail('KPP_AUTHORITY_WORKER_FAILED')); };
  current.onmessageerror = () => { if (worker === current) rejectAll(fail('KPP_AUTHORITY_WORKER_PROTOCOL')); };
  current.onmessage = event => {
    if (worker !== current) return;
    const pending = active;
    try {
      if (!pending) return refused('KPP_AUTHORITY_WORKER_PROTOCOL');
      const v = record(event.data, ['schema', 'id'], ['result', 'error']);
      if (v.schema !== AUTHORITY_WORKER_WIRE || v.id !== pending.request.id ||
        Object.hasOwn(v, 'result') === Object.hasOwn(v, 'error')) return refused('KPP_AUTHORITY_WORKER_PROTOCOL');
      if (pending.signal?.aborted) { cancel(pending, 'KPP_AUTHORITY_VERIFICATION_ABORTED'); return; }
      if (clock() >= pending.deadline) { cancel(pending, 'KPP_AUTHORITY_WORKER_TIMEOUT'); return; }
      if (Object.hasOwn(v, 'error')) {
        const error = record(v.error, ['code', 'status']);
        if (typeof error.code !== 'string' || !/^[A-Z][A-Z0-9_]{0,95}$/.test(error.code) ||
          typeof error.status !== 'number' || !Number.isInteger(error.status) || error.status < 400 || error.status > 599)
          return refused('KPP_AUTHORITY_WORKER_PROTOCOL');
        remove(pending); pending.reject(new KppError(error.code, error.status));
      } else {
        const result = projectAuthorityWorkerResult(pending.request.job.operation, v.result);
        remove(pending); pending.resolve(result);
      }
      queueMicrotask(pump);
    } catch { rejectAll(fail('KPP_AUTHORITY_WORKER_PROTOCOL')); }
  };
  return current;
}
function pump(): void {
  if (active) return;
  const pending = queue.shift(); if (!pending) return;
  active = pending;
  if (pending.signal?.aborted) { cancel(pending, 'KPP_AUTHORITY_VERIFICATION_ABORTED'); return; }
  if (clock() >= pending.deadline) { cancel(pending, 'KPP_AUTHORITY_WORKER_TIMEOUT'); return; }
  try { browserWorker().postMessage(pending.request); }
  catch (error) { rejectAll(error instanceof KppError ? error : fail('KPP_AUTHORITY_WORKER_UNAVAILABLE')); }
}
function inNode(): boolean {
  // A renderer with Node integration still has a browser thread and must use a
  // Worker. A web Worker likewise cannot impersonate the synchronous Node path.
  if ('document' in globalThis || 'window' in globalThis || 'importScripts' in globalThis) return false;
  const process = (globalThis as unknown as { process?: { release?: { name?: string }; versions?: { node?: string } } }).process;
  return process?.release?.name === 'node' && typeof process.versions?.node === 'string';
}
async function run(job: Job, controls: AuthorityVerificationControls): Promise<Result> {
  const signal = controls.signal;
  checkAbort(signal);
  const timeout = deadlineMs(controls);
  const request = projectAuthorityWorkerRequest({ schema: AUTHORITY_WORKER_WIRE, id: nextId(), job });
  if (inNode()) {
    if (nodeAdmissions >= MAX_JOBS) throw fail('KPP_AUTHORITY_WORKER_BUSY', 429);
    nodeAdmissions++;
    const deadline = clock() + timeout;
    const admittedGeneration = stoppedGeneration;
    try {
      const authority = await import('./authority.js');
      checkAbort(signal);
      if (stoppedGeneration !== admittedGeneration) throw fail('KPP_AUTHORITY_VERIFICATION_ABORTED', 499);
      if (clock() >= deadline) throw fail('KPP_AUTHORITY_WORKER_TIMEOUT', 504);
      const verified = request.job.operation === 'validate-authority'
        ? authority.validateAuthority(request.job.input.state, request.job.input.options)
        : authority.verifyWebhookProvenance(request.job.input.envelope, request.job.input.options);
      checkAbort(signal);
      if (stoppedGeneration !== admittedGeneration) throw fail('KPP_AUTHORITY_VERIFICATION_ABORTED', 499);
      if (clock() >= deadline) throw fail('KPP_AUTHORITY_WORKER_TIMEOUT', 504);
      return projectAuthorityWorkerResult(request.job.operation, verified);
    } finally { nodeAdmissions--; }
  }
  if (queue.length + (active ? 1 : 0) >= MAX_JOBS) throw fail('KPP_AUTHORITY_WORKER_BUSY', 429);
  return new Promise<Result>((resolve, reject) => {
    const pending: Pending = { request, signal, deadline: clock() + timeout, resolve, reject,
      abort: () => cancel(pending, 'KPP_AUTHORITY_VERIFICATION_ABORTED'),
      timer: setTimeout(() => cancel(pending, 'KPP_AUTHORITY_WORKER_TIMEOUT'), timeout) };
    queue.push(pending);
    signal?.addEventListener('abort', pending.abort, { once: true });
    if (signal?.aborted) pending.abort(); else pump();
  });
}

/** Browser authority roots and PQ signatures are verified in the fixed module Worker. */
export async function validateAuthorityAsync(state: AuthorityState, options: AuthorityValidationOptions,
  controls: AuthorityVerificationControls = {}): Promise<ValidatedAuthority> {
  return await run({ operation: 'validate-authority', input: { state, options } }, controls) as ValidatedAuthority;
}
/** Only public claims and body digests are transferred; callers retain raw payloads and replay custody. */
export async function verifyWebhookProvenanceAsync(envelope: WebhookEnvelope, options: WebhookVerifyOptions,
  controls: AuthorityVerificationControls = {}): Promise<VerifiedWebhookProvenance> {
  return await run({ operation: 'verify-webhook', input: { envelope, options } }, controls) as VerifiedWebhookProvenance;
}
