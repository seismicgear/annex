/** Bounded public RPC for the normal encryption actor. No key export operation. */
import type { CredentialContext } from '@/api/core';

export const E2E_WORKER_VERSION = 1;
export const E2E_WORKER_QUEUE = 32;
export const E2E_WORKER_BYTES = 64 * 1024 * 1024;
export const E2E_WORKER_TIMEOUT = 180_000;
export const E2E_API_OPERATIONS = [
  'ensureCertifiedDevice', 'inspectChannel', 'trustChannel', 'trustManifestMigration', 'migrateManifest', 'setEncryption',
  'recoverChannel', 'leaveManifest', 'channelDevices', 'approveChannelDevice',
  'revokeChannelDevice', 'admissionDevices', 'admitChannelMember', 'setAdmissionPolicy',
  'setChannelRole', 'removeChannelMember', 'getState', 'publishDevice', 'getDevices',
  'revokeDevice', 'getDirectory', 'getWraps', 'postWraps',
] as const;
export const E2E_MANAGER_OPERATIONS = [
  'ensureDevicePublished', 'resolveChannelKey', 'reconcile', 'encrypt', 'encryptEdit', 'decrypt',
  'prepareAttachment', 'openAttachment',
] as const;
export type E2eApiOperation = typeof E2E_API_OPERATIONS[number];
export type E2eManagerOperation = typeof E2E_MANAGER_OPERATIONS[number];
export type E2eBrokerKind = 'request' | 'observe' | 'external-wrap-sign'
  | 'authority-context' | 'authority-root' | 'membership-proof' | 'migration-binary';
export interface E2eWorkerFailure {
  name: string; message: string; status?: number; channelId?: string; prompt?: unknown;
}
export type E2eWorkerInput =
  | { version: 1; kind: 'start'; generation: number; context: CredentialContext; pseudonym: string; externalWrapSigner: boolean; mode: 'normal' | 'post-quantum-migration' }
  | { version: 1; kind: 'call'; generation: number; id: number; target: 'api' | 'manager' | 'migration' | 'close'; operation: string; args: unknown[] }
  | { version: 1; kind: 'broker-result'; generation: number; id: number; value?: unknown; error?: E2eWorkerFailure }
  | { version: 1; kind: 'retire'; generation: number };
export type E2eWorkerOutput =
  | { version: 1; kind: 'result'; generation: number; id: number; value?: unknown; error?: E2eWorkerFailure }
  | { version: 1; kind: 'broker'; generation: number; id: number; operation: E2eBrokerKind; args: unknown[] };

/** Account the complete structured-clone payload, including Maps and binary views. */
export function e2eMessageBytes(value: unknown): number {
  const seen = new Set<object>();
  let total = 0;
  function visit(item: unknown, depth: number): void {
    if (depth > 64) throw new Error('Encryption message nesting exceeded');
    if (item === null || item === undefined || typeof item === 'boolean' || typeof item === 'number') { total += 16; }
    else if (typeof item === 'string') { total += item.length * 2; }
    else if (typeof item === 'object') {
      if (seen.has(item)) throw new Error('Encryption message must be acyclic');
      seen.add(item);
      if (item instanceof ArrayBuffer) total += item.byteLength;
      else if (ArrayBuffer.isView(item)) total += item.byteLength;
      else if (item instanceof Map) for (const [key, entry] of item) { visit(key, depth + 1); visit(entry, depth + 1); }
      else if (item instanceof Set) for (const entry of item) visit(entry, depth + 1);
      else if (Array.isArray(item)) for (const entry of item) visit(entry, depth + 1);
      else if (Object.getPrototypeOf(item) === Object.prototype || Object.getPrototypeOf(item) === null) {
        for (const [key, entry] of Object.entries(item)) { total += key.length * 3; visit(entry, depth + 1); }
      } else throw new Error('Unsupported encryption message value');
      seen.delete(item);
    } else throw new Error('Unsupported encryption message value');
    if (total > E2E_WORKER_BYTES) throw new Error('Encryption message exceeded its byte limit');
  }
  visit(value, 0); return total;
}

export function eraseE2eMessage(value: unknown, seen = new Set<object>()): void {
  if (!value || typeof value !== 'object' || seen.has(value)) return;
  seen.add(value);
  if (value instanceof ArrayBuffer) new Uint8Array(value).fill(0);
  else if (ArrayBuffer.isView(value)) new Uint8Array(value.buffer, value.byteOffset, value.byteLength).fill(0);
  else if (value instanceof Map) for (const [key, entry] of value) { eraseE2eMessage(key, seen); eraseE2eMessage(entry, seen); }
  else if (value instanceof Set) for (const entry of value) eraseE2eMessage(entry, seen);
  else for (const entry of Object.values(value)) eraseE2eMessage(entry, seen);
}

export function e2eFailure(error: unknown): E2eWorkerFailure {
  const value = error instanceof Error ? error : new Error('Encryption operation failed');
  const typed = value as Error & { status?: unknown; channelId?: unknown; prompt?: unknown };
  return { name: value.name.slice(0, 80), message: value.message.slice(0, 4096),
    ...(typeof typed.status === 'number' && Number.isInteger(typed.status) ? { status: typed.status } : {}),
    ...(typeof typed.channelId === 'string' ? { channelId: typed.channelId.slice(0, 256) } : {}),
    ...(typed.prompt && typeof typed.prompt === 'object' ? { prompt: typed.prompt } : {}) };
}
