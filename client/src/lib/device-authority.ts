import { openDB, type DBSchema } from 'idb';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, bytesToHex } from '@noble/hashes/utils.js';

export type DeviceAuthorityPurpose = 'annex-channel-authority' | 'annex-device-ownership' |
  'annex-federation' | 'annex-native-media' | 'annex-observe' | 'annex-rtx-author';
export interface DeviceAuthorityCheckpoint {
  version: 2; suite: 'ed25519+ml-dsa87+slh-dsa-sha2-256s'; purpose: 'annex-device-issuer';
  server_identity: string; tenant: string; audience: string; trust_epoch: number;
  previous_sha256: string | null; not_before: number; expires_at: number;
  operation: 'issue' | 'rotate' | 'revoke' | 'recover'; issuer_public_hex: string; issuer_key_id: string;
  authorized_purposes: DeviceAuthorityPurpose[]; accepted_epochs: number[]; revoked_certificates: string[];
  next_root_public_hex: string | null; signature_hex: string; next_root_signature_hex: string | null;
}
export interface DeviceAuthorityChain { version: 2; checkpoints: DeviceAuthorityCheckpoint[] }
export interface OwnerDeviceRoot {
  version: 2; server_identity: string; source_server: string; root_public_hex: string; root_sha256: string;
  minimum_epoch: number; current_epoch: number; current_checkpoint_sha256: string; generation: number;
}
export interface CurrentDeviceAuthority {
  readonly server_identity: string; readonly source_server: string; readonly root_public_hex: string;
  readonly authority: DeviceAuthorityChain; readonly trust_epoch: number; readonly issuer_key_id: string;
  readonly authority_checkpoint_sha256: string; readonly expires_at: number;
}
export type DeviceAuthorityResolver = (serverIdentity: string) => Promise<unknown>;
export type DeviceAuthorityRootSource = (serverIdentity: string) => Promise<OwnerDeviceRoot | null>;
export interface DeviceAuthorityEffectLease {
  readonly signal: AbortSignal;
  assertCurrent(): void;
  withCurrent<T>(effect: () => T): T;
  close(): void;
}
const utf8 = new TextEncoder();
const canonical = (value: unknown): Uint8Array => utf8.encode(JSON.stringify(value));
const digest = (value: Uint8Array): string => bytesToHex(sha256(value));
const PURPOSES: DeviceAuthorityPurpose[] = ['annex-channel-authority', 'annex-device-ownership', 'annex-federation', 'annex-native-media', 'annex-observe', 'annex-rtx-author'];
const identities = /^annex-server:[0-9a-f]{64}$/;
export class DeviceAuthorityError extends Error {
  constructor(message = 'The independently installed device authority is unavailable or changed') { super(message); this.name = 'DeviceAuthorityError'; }
}
export function strictHex(value: unknown, length: number): Uint8Array {
  if (typeof value !== 'string' || value.length !== length * 2 || !/^[0-9a-f]+$/.test(value)) throw new DeviceAuthorityError('Invalid authority encoding');
  return Uint8Array.from(value.match(/../g)!, part => Number.parseInt(part, 16));
}
function integer(value: unknown, minimum = 1): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < minimum) throw new DeviceAuthorityError();
  return value;
}
function exact(value: unknown, keys: string[]): asserts value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).length !== keys.length || keys.some(key => !Object.hasOwn(value, key))) throw new DeviceAuthorityError();
}
function text(value: unknown, maximum: number): string {
  if (typeof value !== 'string' || !value.length || utf8.encode(value).length > maximum
    || /[\u0000-\u001f\u007f-\u009f]/u.test(value)
    || new TextDecoder('utf-8', { fatal: true }).decode(utf8.encode(value)) !== value) throw new DeviceAuthorityError();
  return value;
}
function ordered<T extends string | number>(value: unknown, maximum: number, predicate: (item: T) => boolean): asserts value is T[] {
  if (!Array.isArray(value) || !value.length || value.length > maximum || value.some(item => !predicate(item as T))
    || value.some((item, index) => index > 0 && value[index - 1] >= item)) throw new DeviceAuthorityError();
}
function freeze<T>(value: T): T {
  if (value && typeof value === 'object') { for (const item of Object.values(value)) freeze(item); Object.freeze(value); }
  return value;
}
export function verifyDual(publicKey: Uint8Array, input: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== 2624 || signature.length !== 4691) return false;
  const bytes = input.slice();
  try {
    const classical = ed25519.verify(signature.subarray(0, 64), bytes, publicKey.subarray(0, 32), { zip215: false });
    const quantum = ml_dsa87.verify(signature.subarray(64), bytes, publicKey.subarray(32));
    return classical && quantum;
  } catch { return false; } finally { bytes.fill(0); }
}
export function verifyTriple(publicKey: Uint8Array, input: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== 2688 || signature.length !== 34483) return false;
  const bytes = input.slice();
  try {
    const dual = verifyDual(publicKey.subarray(0, 2624), bytes, signature.subarray(0, 4691));
    const hashBased = slh_dsa_sha2_256s.verify(signature.subarray(4691), bytes, publicKey.subarray(2624));
    return dual && hashBased;
  } catch { return false; } finally { bytes.fill(0); }
}
export function deviceAuthorityCheckpointBytes(c: DeviceAuthorityCheckpoint): Uint8Array {
  return canonical(['annex-device-authority-v2', c.version, c.suite, c.purpose, c.server_identity, c.tenant, c.audience,
    c.trust_epoch, c.previous_sha256, c.not_before, c.expires_at, c.operation, c.issuer_public_hex, c.issuer_key_id,
    c.authorized_purposes, c.accepted_epochs, c.revoked_certificates, c.next_root_public_hex]);
}
export function deviceAuthorityCheckpointDigest(c: DeviceAuthorityCheckpoint): string {
  return digest(canonical(['annex-device-authority-checkpoint-v2', bytesToHex(deviceAuthorityCheckpointBytes(c)), c.signature_hex, c.next_root_signature_hex]));
}
const rootKeys = ['version', 'server_identity', 'source_server', 'root_public_hex', 'root_sha256',
  'minimum_epoch', 'current_epoch', 'current_checkpoint_sha256', 'generation'];
export function parseOwnerDeviceRoot(value: unknown): OwnerDeviceRoot {
  exact(value, rootKeys); const root = structuredClone(value) as unknown as OwnerDeviceRoot;
  if (root.version !== 2 || !identities.test(root.server_identity)) throw new DeviceAuthorityError();
  const publicKey = strictHex(root.root_public_hex, 2688);
  if (root.root_sha256 !== digest(concatBytes(utf8.encode('annex-device-root-v2'), publicKey))) throw new DeviceAuthorityError();
  integer(root.minimum_epoch); integer(root.current_epoch); integer(root.generation);
  strictHex(root.current_checkpoint_sha256, 32);
  if (root.current_epoch < root.minimum_epoch) throw new DeviceAuthorityError();
  const url = new URL(root.source_server);
  if (url.origin !== root.source_server || url.username || url.password || url.hash || url.search
    || (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname)))) throw new DeviceAuthorityError();
  return freeze(root);
}
interface RootDatabase extends DBSchema { roots: { key: string; value: OwnerDeviceRoot } }
const rootDatabase = () => openDB<RootDatabase>('annex-device-roots-v2', 1, {
  upgrade(db) { db.createObjectStore('roots', { keyPath: 'server_identity' }); },
});
async function localRoot(serverIdentity: string): Promise<OwnerDeviceRoot | null> {
  const db = await rootDatabase();
  try { const value = await db.get('roots', serverIdentity); return value ? parseOwnerDeviceRoot(value) : null; }
  finally { db.close(); }
}
function locks(): LockManager {
  if (!globalThis.navigator?.locks) throw new DeviceAuthorityError('Current device authority requires the browser lock service');
  return globalThis.navigator.locks;
}
const lockName = (identity: string): string => 'annex-device-authority-v2:' + identity;
let authorityResolver: DeviceAuthorityResolver = async serverIdentity => {
  const { request, getCredentialContext, isCredentialContextCurrent } = await import('../api/core');
  const context = getCredentialContext();
  const result = await request<unknown>('/api/keys/authority/' + encodeURIComponent(serverIdentity));
  if (!isCredentialContextCurrent(context)) throw new DeviceAuthorityError();
  return result;
};
let rootSource: DeviceAuthorityRootSource = localRoot;
const current = new Map<string, CurrentDeviceAuthority>();
const admitted = new WeakSet<CurrentDeviceAuthority>();
const checkedAt = new WeakMap<CurrentDeviceAuthority, number>();
const generations = new Map<string, number>();
const activeLeases = new Map<string, Set<() => void>>();
const pending = new Map<string, Promise<CurrentDeviceAuthority>>();
const channel = typeof BroadcastChannel === 'undefined' ? null : new BroadcastChannel('annex-device-authority-v2');
function invalidate(identity?: string): void {
  const names = identity ? [identity] : [...new Set([...current.keys(), ...activeLeases.keys()])];
  for (const name of names) {
    current.delete(name); generations.set(name, (generations.get(name) ?? 0) + 1);
    for (const close of [...(activeLeases.get(name) ?? [])]) close();
  }
}
channel?.addEventListener('message', event => {
  const value: unknown = event.data;
  if (value && typeof value === 'object' && 'server_identity' in value && typeof value.server_identity === 'string'
    && identities.test(value.server_identity)) invalidate(value.server_identity);
});
export function installDeviceAuthorityResolver(resolver: DeviceAuthorityResolver): void { invalidate(); authorityResolver = resolver; }
export function installDeviceAuthorityRootSource(source: DeviceAuthorityRootSource): void { invalidate(); rootSource = source; }
export async function resolveDeviceAuthority(serverIdentity: string): Promise<unknown> {
  if (!identities.test(serverIdentity)) throw new DeviceAuthorityError();
  return authorityResolver(serverIdentity);
}
export async function resolveDeviceAuthorityRoot(serverIdentity: string): Promise<OwnerDeviceRoot | null> {
  if (!identities.test(serverIdentity)) throw new DeviceAuthorityError();
  const value = await rootSource(serverIdentity);
  const root = value === null ? null : parseOwnerDeviceRoot(value);
  if (root && root.server_identity !== serverIdentity) throw new DeviceAuthorityError();
  return root;
}
/** Called only by the explicit owner-root import flow, never by a response parser. */
export async function installOwnerDeviceRoot(value: unknown): Promise<OwnerDeviceRoot> {
  const root = parseOwnerDeviceRoot(value);
  return locks().request(lockName(root.server_identity), { mode: 'exclusive' }, async () => {
    const db = await rootDatabase();
    try {
      const tx = db.transaction('roots', 'readwrite');
      const prior = await tx.store.get(root.server_identity);
      if (prior && rootKeys.every(key => prior[key as keyof OwnerDeviceRoot] === root[key as keyof OwnerDeviceRoot])) {
        await tx.done; return root;
      }
      if (prior && (prior.root_sha256 !== root.root_sha256 || prior.source_server !== root.source_server
        || root.minimum_epoch < prior.minimum_epoch || root.current_epoch < prior.current_epoch
        || root.generation <= prior.generation
        || root.current_epoch === prior.current_epoch && root.current_checkpoint_sha256 !== prior.current_checkpoint_sha256)) {
        tx.abort(); throw new DeviceAuthorityError('Owner root import cannot replace an anchor or roll back its retained floor');
      }
      await tx.store.put(root); await tx.done;
    } finally { db.close(); }
    invalidate(root.server_identity); channel?.postMessage({ server_identity: root.server_identity });
    return root;
  });
}
const checkpointKeys = ['version', 'suite', 'purpose', 'server_identity', 'tenant', 'audience', 'trust_epoch',
  'previous_sha256', 'not_before', 'expires_at', 'operation', 'issuer_public_hex', 'issuer_key_id', 'authorized_purposes',
  'accepted_epochs', 'revoked_certificates', 'next_root_public_hex', 'signature_hex', 'next_root_signature_hex'];
function verifyEvidence(value: unknown, owner: OwnerDeviceRoot): CurrentDeviceAuthority {
  exact(value, ['version', 'server_identity', 'root_public_hex', 'authority']);
  if (value.version !== 2 || value.server_identity !== owner.server_identity || value.root_public_hex !== owner.root_public_hex) throw new DeviceAuthorityError();
  exact(value.authority, ['version', 'checkpoints']);
  if (value.authority.version !== 2 || !Array.isArray(value.authority.checkpoints)
    || !value.authority.checkpoints.length || value.authority.checkpoints.length > 64) throw new DeviceAuthorityError();
  const chain = structuredClone(value.authority) as unknown as DeviceAuthorityChain;
  let root = strictHex(owner.root_public_hex, 2688), previous: string | null = null, prior: DeviceAuthorityCheckpoint | undefined;
  for (const c of chain.checkpoints) {
    exact(c, checkpointKeys); integer(c.trust_epoch); integer(c.not_before, 0); integer(c.expires_at); text(c.tenant, 256);
    if (c.version !== 2 || c.suite !== 'ed25519+ml-dsa87+slh-dsa-sha2-256s' || c.purpose !== 'annex-device-issuer'
      || c.server_identity !== owner.server_identity || c.audience !== owner.server_identity
      || c.trust_epoch !== (prior?.trust_epoch ?? 0) + 1 || c.previous_sha256 !== previous
      || !['issue', 'rotate', 'revoke', 'recover'].includes(c.operation)
      || c.expires_at <= c.not_before || c.expires_at - c.not_before > 31 * 86400) throw new DeviceAuthorityError();
    ordered<DeviceAuthorityPurpose>(c.authorized_purposes, PURPOSES.length, p => PURPOSES.includes(p));
    ordered<number>(c.accepted_epochs, 64, e => Number.isSafeInteger(e) && e > 0 && e <= c.trust_epoch);
    if (!Array.isArray(c.revoked_certificates) || c.revoked_certificates.length > 4096
      || c.revoked_certificates.some((hash, i) => !/^[0-9a-f]{64}$/.test(hash) || i > 0 && c.revoked_certificates[i - 1] >= hash)) throw new DeviceAuthorityError();
    if (digest(strictHex(c.issuer_public_hex, 2624)) !== c.issuer_key_id
      || !verifyTriple(root, deviceAuthorityCheckpointBytes(c), strictHex(c.signature_hex, 34483))) throw new DeviceAuthorityError();
    if (c.next_root_public_hex !== null || c.next_root_signature_hex !== null) {
      const next = strictHex(c.next_root_public_hex, 2688);
      if (!verifyTriple(next, deviceAuthorityCheckpointBytes(c), strictHex(c.next_root_signature_hex, 34483))) throw new DeviceAuthorityError();
      root = next;
    }
    if (prior && (c.tenant !== prior.tenant || c.not_before < prior.not_before
      || prior.revoked_certificates.some(hash => !c.revoked_certificates.includes(hash)))) throw new DeviceAuthorityError();
    previous = deviceAuthorityCheckpointDigest(c); prior = c;
    if (c.trust_epoch === owner.current_epoch && previous !== owner.current_checkpoint_sha256) throw new DeviceAuthorityError('Authority forks the independently retained checkpoint');
  }
  const now = Math.floor(Date.now() / 1000);
  if (!prior || prior.trust_epoch < owner.minimum_epoch || prior.trust_epoch < owner.current_epoch
    || prior.not_before > now || prior.expires_at <= now) throw new DeviceAuthorityError();
  return freeze({ server_identity: owner.server_identity, source_server: owner.source_server, root_public_hex: owner.root_public_hex,
    authority: chain, trust_epoch: prior.trust_epoch, issuer_key_id: prior.issuer_key_id,
    authority_checkpoint_sha256: previous!, expires_at: prior.expires_at });
}
async function retainFloor(owner: OwnerDeviceRoot, authority: CurrentDeviceAuthority): Promise<void> {
  if (authority.trust_epoch === owner.current_epoch) return;
  await locks().request(lockName(owner.server_identity), { mode: 'exclusive' }, async () => {
    const db = await rootDatabase();
    try {
      const tx = db.transaction('roots', 'readwrite'), prior = await tx.store.get(owner.server_identity);
      if (!prior || prior.root_sha256 !== owner.root_sha256 || prior.generation !== owner.generation
        || prior.current_epoch !== owner.current_epoch || prior.current_checkpoint_sha256 !== owner.current_checkpoint_sha256) {
        tx.abort(); throw new DeviceAuthorityError('Independent authority floor changed');
      }
      await tx.store.put({ ...prior, current_epoch: authority.trust_epoch,
        current_checkpoint_sha256: authority.authority_checkpoint_sha256, generation: integer(prior.generation + 1) });
      await tx.done;
    } finally { db.close(); }
    invalidate(owner.server_identity); channel?.postMessage({ server_identity: owner.server_identity });
  });
}
export async function refreshDeviceAuthority(serverIdentity: string): Promise<CurrentDeviceAuthority> {
  const running = pending.get(serverIdentity); if (running) return running;
  const operation = (async () => {
    const owner = await resolveDeviceAuthorityRoot(serverIdentity);
    if (!owner) throw new DeviceAuthorityError('An independently installed owner root is required');
    const value = await resolveDeviceAuthority(serverIdentity);
    const authority = verifyEvidence(value, owner);
    await retainFloor(owner, authority);
    const after = await resolveDeviceAuthorityRoot(serverIdentity);
    if (!after || after.root_sha256 !== owner.root_sha256 || after.current_epoch !== authority.trust_epoch
      || after.current_checkpoint_sha256 !== authority.authority_checkpoint_sha256) throw new DeviceAuthorityError();
    const previous = current.get(serverIdentity);
    const selected = previous && previous.root_public_hex === authority.root_public_hex
      && previous.trust_epoch === authority.trust_epoch
      && previous.authority_checkpoint_sha256 === authority.authority_checkpoint_sha256 ? previous : authority;
    admitted.add(selected); checkedAt.set(selected, performance.now()); current.set(serverIdentity, selected); return selected;
  })();
  pending.set(serverIdentity, operation);
  try { return await operation; } finally { if (pending.get(serverIdentity) === operation) pending.delete(serverIdentity); }
}
export function assertDeviceAuthorityCurrent(authority: CurrentDeviceAuthority): void {
  const now = Math.floor(Date.now() / 1000), head = authority.authority.checkpoints.at(-1);
  if (!admitted.has(authority) || current.get(authority.server_identity) !== authority || !head
    || head.not_before > now || head.expires_at <= now) throw new DeviceAuthorityError();
}
export async function currentDeviceAuthority(serverIdentity: string): Promise<CurrentDeviceAuthority> {
  const value = current.get(serverIdentity);
  if (value) {
    try { assertDeviceAuthorityCurrent(value); if (performance.now() - (checkedAt.get(value) ?? -Infinity) < 15_000) return value; }
    catch { invalidate(serverIdentity); }
  }
  return refreshDeviceAuthority(serverIdentity);
}
export function activeDeviceRootPublic(authority: CurrentDeviceAuthority): Uint8Array {
  assertDeviceAuthorityCurrent(authority);
  let publicKey = strictHex(authority.root_public_hex, 2688);
  for (const checkpoint of authority.authority.checkpoints) if (checkpoint.next_root_public_hex !== null) {
    publicKey = strictHex(checkpoint.next_root_public_hex, 2688);
  }
  return publicKey;
}
export async function acquireDeviceAuthorityEffectLease(serverIdentity: string, expected: {
  purpose: DeviceAuthorityPurpose; trustEpoch: number; checkpointSha256: string;
}): Promise<DeviceAuthorityEffectLease> {
  const authority = await currentDeviceAuthority(serverIdentity);
  if (authority.trust_epoch !== expected.trustEpoch || authority.authority_checkpoint_sha256 !== expected.checkpointSha256
    || !authority.authority.checkpoints.at(-1)!.authorized_purposes.includes(expected.purpose)) throw new DeviceAuthorityError();
  const generation = generations.get(serverIdentity) ?? 0;
  return new Promise<DeviceAuthorityEffectLease>((resolve, reject) => {
    void locks().request(lockName(serverIdentity), { mode: 'shared' }, async () => {
      const owner = await resolveDeviceAuthorityRoot(serverIdentity);
      if (!owner || owner.current_epoch !== authority.trust_epoch || owner.current_checkpoint_sha256 !== authority.authority_checkpoint_sha256) throw new DeviceAuthorityError();
      const stop = new AbortController(); let closed = false; let release!: () => void;
      const held = new Promise<void>(done => { release = done; });
      const close = () => {
        if (closed) return; closed = true; clearTimeout(timer); stop.abort(new DeviceAuthorityError());
        activeLeases.get(serverIdentity)?.delete(close); release();
      };
      const assertCurrent = () => {
        if (closed || generation !== (generations.get(serverIdentity) ?? 0)) throw new DeviceAuthorityError();
        assertDeviceAuthorityCurrent(authority);
      };
      const timer = setTimeout(close, Math.max(1, Math.min(60_000, authority.expires_at * 1000 - Date.now())));
      const leases = activeLeases.get(serverIdentity) ?? new Set<() => void>(); leases.add(close); activeLeases.set(serverIdentity, leases);
      const lease: DeviceAuthorityEffectLease = Object.freeze({ signal: stop.signal, assertCurrent,
        withCurrent: <T>(effect: () => T): T => { assertCurrent(); const result = effect(); assertCurrent(); return result; }, close });
      try { assertCurrent(); resolve(lease); await held; } finally { close(); }
    }).catch(reject);
  });
}

