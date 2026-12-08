/// <reference lib="webworker" />
/** One identity/context, one bounded operation queue, one private keyring owner. */
import { workerE2eApiV2 } from './e2e-api-v2';
import { E2eChannelManagerV2 } from './e2e-manager-v2';
import { E2eTrustRequiredError, E2eRecoveryRequiredError } from './e2e-manifest-session';
import { indexedDbKeyringV2, closeE2eKeyringV2 } from './e2e-keyring-v2';
import { installDeviceAuthorityResolver, installDeviceAuthorityRootSource, type OwnerDeviceRoot } from './device-authority';
import { installDeviceProofSource } from './device-certificate';
import { projectVerifiedChannel } from './verified-channel-view';
import { E2E_API_OPERATIONS, E2E_MANAGER_OPERATIONS, E2E_WORKER_QUEUE, E2E_WORKER_BYTES,
  E2E_WORKER_TIMEOUT, e2eMessageBytes, eraseE2eMessage, e2eFailure,
  type E2eWorkerInput, type E2eWorkerOutput, type E2eBrokerKind } from './e2e-worker-protocol';

const endpoint = self as unknown as DedicatedWorkerGlobalScope;
type Call = Extract<E2eWorkerInput, { kind: 'call' }>;
type Broker = { resolve(value: unknown): void; reject(error: unknown): void; timer: ReturnType<typeof setTimeout> };
let generation = 0, retired = false, active = false, brokerId = 0, queuedBytes = 0;
let api: ReturnType<typeof workerE2eApiV2> | null = null;
let manager: E2eChannelManagerV2 | null = null;
let mode: 'normal' | 'post-quantum-migration' = 'normal';
let migration: import('./content-migration').ContentMigrationActor | null = null;
let migrationIdentity = '', migrationBase = '';
const queue: { message: Call; bytes: number }[] = [];
const brokers = new Map<number, Broker>();

function current(): void { if (!generation || retired) throw new Error('Encryption context was retired'); }
function post(message: E2eWorkerOutput): void { current(); e2eMessageBytes(message); endpoint.postMessage(message); }
function broker<T>(operation: E2eBrokerKind, args: unknown[]): Promise<T> {
  current();
  if (brokers.size >= 8) return Promise.reject(new Error('Encryption broker queue is full'));
  const id = ++brokerId;
  if (!Number.isSafeInteger(id)) return Promise.reject(new Error('Encryption broker sequence exhausted'));
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { brokers.delete(id); reject(new Error('Encryption authority lookup timed out')); }, E2E_WORKER_TIMEOUT);
    brokers.set(id, { resolve: value => resolve(value as T), reject, timer });
    try { post({ version: 1, kind: 'broker', generation, id, operation, args }); }
    catch (error) { brokers.delete(id); clearTimeout(timer); reject(error); }
  });
}
function retire(): void {
  if (retired) return;
  retired = true;
  manager?.forget(); manager = null; api = null; migration = null;
  for (const pending of queue) eraseE2eMessage(pending.message);
  queue.length = 0; queuedBytes = 0;
  for (const pending of brokers.values()) { clearTimeout(pending.timer); pending.reject(new Error('Encryption context was retired')); }
  brokers.clear();
  void closeE2eKeyringV2().finally(() => endpoint.close());
}
async function drain(): Promise<void> {
  if (active || retired) return;
  active = true;
  try {
    while (queue.length && !retired) {
      const { message, bytes } = queue.shift()!; queuedBytes -= bytes;
      let result: unknown;
      try {
        current();
        if (message.target === 'close' && message.operation === 'database' && message.args.length === 0) {
          manager!.forget(); await closeE2eKeyringV2(); result = null;
         } else if (message.target === 'migration' && mode === 'post-quantum-migration' && message.operation === 'step') {
          if (message.args.length !== 2 || typeof message.args[0] !== 'string' || message.args[0].length < 1
            || message.args[0].length > 256 || message.args[1] !== mode) throw new Error('Invalid retained-content migration request');
          if (!migration) {
            const { ContentMigrationActor } = await import('./content-migration');
            current();
            migration = new ContentMigrationActor(migrationIdentity, api!, manager!, {
              baseUrl: migrationBase, assertCurrent: current,
              request: (path, options) => broker('request', [path, options]),
              binary: (path, method, body) => broker('migration-binary', [path, method, body]),
            });
          }
          result = await migration.step(message.args[0], mode);
        } else if (message.target === 'api' && (E2E_API_OPERATIONS as readonly string[]).includes(message.operation)) {
          const method = (api as unknown as Record<string, (...args: unknown[]) => Promise<unknown>>)[message.operation];
          result = await method(...message.args);
        } else if (message.target === 'manager' && (E2E_MANAGER_OPERATIONS as readonly string[]).includes(message.operation)) {
          const method = (manager as unknown as Record<string, (...args: unknown[]) => Promise<unknown>>)[message.operation];
          result = await method.apply(manager, message.args);
          if (message.operation === 'resolveChannelKey') {
            const key = result as Awaited<ReturnType<E2eChannelManagerV2['resolveChannelKey']>>;
            // The original key belongs to the worker cache. Do not erase or clone it into a response.
            result = { purpose: key.purpose, authorityServer: key.authorityServer, serverIdentity: key.serverIdentity,
              channelId: key.channelId, epoch: key.epoch, keyId: key.keyId };
          }
        } else throw new Error('Encryption operation is not exported');
        current();
        post({ version: 1, kind: 'result', generation, id: message.id, value: result });
        eraseE2eMessage(result); result = undefined;
      } catch (error) {
        eraseE2eMessage(result);
        if (!retired) {
          const failure = e2eFailure(message.target === 'migration' && error instanceof SyntaxError
            ? new Error('A retained migration record is malformed') : error);
          if (error instanceof E2eTrustRequiredError) failure.name = 'E2eTrustRequiredError';
          if (error instanceof E2eRecoveryRequiredError) failure.name = 'E2eRecoveryRequiredError';
          if (failure.name === 'E2eKeyPendingError' && typeof message.args[0] === 'string') failure.channelId = message.args[0];
          post({ version: 1, kind: 'result', generation, id: message.id, error: failure });
        }
      } finally { eraseE2eMessage(message.args); }
    }
  } finally { active = false; }
}

endpoint.onmessage = event => {
  const input = event.data as E2eWorkerInput;
  try {
    e2eMessageBytes(input);
    if (!input || input.version !== 1 || !Number.isSafeInteger(input.generation) || input.generation < 1) throw new Error('Invalid encryption actor message');
    if (input.kind === 'start') {
      if (generation || retired || input.context.pseudonymId !== input.pseudonym
        || !['normal', 'post-quantum-migration'].includes(input.mode)) throw new Error('Encryption actor cannot be rebound');
      generation = input.generation;
      mode = input.mode; migrationIdentity = input.pseudonym; migrationBase = input.context.baseUrl;
      installDeviceAuthorityResolver(identity => broker('authority-context', [identity]));
      installDeviceAuthorityRootSource(identity => broker<OwnerDeviceRoot | null>('authority-root', [identity]));
      installDeviceProofSource(reference => broker<string>('membership-proof', [reference]));
      api = workerE2eApiV2(input.pseudonym, {
        context: input.context, assertCurrent: current,
        request: (path, options) => broker('request', [path, options]),
        observe: history => { void broker('observe', [projectVerifiedChannel(history)]).catch(() => retire()); },
        ...(input.externalWrapSigner ? { externalWrapSigner: value => broker('external-wrap-sign', [value]) } : {}),
      });
      manager = new E2eChannelManagerV2(input.pseudonym, api, indexedDbKeyringV2());
      return;
    }
    if (input.generation !== generation || retired) { eraseE2eMessage(input); return; }
    if (input.kind === 'retire') { retire(); return; }
    if (input.kind === 'broker-result') {
      const pending = brokers.get(input.id);
      if (!pending) { eraseE2eMessage(input.value); return; }
      brokers.delete(input.id); clearTimeout(pending.timer);
      if (input.error) pending.reject(Object.assign(new Error(input.error.message), { name: input.error.name, status: input.error.status }));
      else pending.resolve(input.value);
      return;
    }
    if (input.kind !== 'call' || !Number.isSafeInteger(input.id) || input.id < 1 || !Array.isArray(input.args)) throw new Error('Invalid encryption operation');
    const bytes = e2eMessageBytes(input);
    if (queue.length >= E2E_WORKER_QUEUE || queuedBytes + bytes > E2E_WORKER_BYTES) {
      post({ version: 1, kind: 'result', generation, id: input.id, error: e2eFailure(new Error('Encryption operation queue is full')) });
      eraseE2eMessage(input); return;
    }
    queue.push({ message: input, bytes }); queuedBytes += bytes; void drain();
  } catch { eraseE2eMessage(input); retire(); }
};
endpoint.onmessageerror = () => retire();
