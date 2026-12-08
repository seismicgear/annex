/** Worker-only complete identity/keyring snapshot and idempotent restoration. */
import { openDB, type IDBPDatabase } from 'idb';
import { getIdentity, saveIdentity } from './db';
import type { StoredIdentity } from '@/types';
import { E2E_CUSTODY_VERSION, E2E_CUSTODY_STORES, RECOVERY_KEYRING_STORES } from './e2e-custody-schema';
import { createRecoveryEnvelope, openRecoveryEnvelope, decodeRecoveryPlaintext, RECOVERY_MAX_PLAINTEXT } from './recovery-envelope';
import { decodeCanonicalBase64 } from './e2e-v2';
import { toBase64, toHex, utf8 } from './e2e';
import { sha256 } from '@noble/hashes/sha2.js';
import { eraseE2eMessage } from './e2e-worker-protocol';

const MAX_RECORDS = 10000;
type Entry = { store: string; key: IDBValidKey; value: unknown };
type Portable = Pick<StoredIdentity, 'sk' | 'roleCode' | 'nodeId' | 'commitmentHex' | 'pseudonymId' | 'serverSlug' | 'createdAt'>;
type Snapshot = { version: 3; purpose: 'identity-and-channel-custody'; identity: Portable; records: Entry[] };
function portable(input: StoredIdentity): Portable {
  if (!input || typeof input.sk !== 'string' || !/^[0-9a-f]{1,64}$/i.test(input.sk) ||
    !Number.isSafeInteger(input.roleCode) || input.roleCode < 1 || !Number.isSafeInteger(input.nodeId) || input.nodeId < 0 ||
    typeof input.commitmentHex !== 'string' || !/^[0-9a-f]{64}$/.test(input.commitmentHex) ||
    input.pseudonymId !== null && (typeof input.pseudonymId !== 'string' || !/^[0-9a-f]{64}$/.test(input.pseudonymId)) ||
    typeof input.serverSlug !== 'string' || input.serverSlug.length > 256 || typeof input.createdAt !== 'string' || input.createdAt.length > 64)
    throw new Error('The retained identity is not a complete portable identity');
  return { sk: input.sk, roleCode: input.roleCode, nodeId: input.nodeId, commitmentHex: input.commitmentHex,
    pseudonymId: input.pseudonymId, serverSlug: input.serverSlug, createdAt: input.createdAt };
}
function encode(value: unknown, depth = 0): unknown {
  if (depth > 32) throw new Error('Recovery record nesting exceeded');
  if (value instanceof Uint8Array) return { $annexBytes: toBase64(value) };
  if (Array.isArray(value)) return value.map(item => encode(item, depth + 1));
  if (value && typeof value === 'object') {
    if (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) throw new Error('Unsupported custody record');
    return Object.fromEntries(Object.keys(value).sort().map(key => {
      if (['$annexBytes','__proto__','constructor','prototype'].includes(key)) throw new Error('Reserved custody field');
      return [key, encode((value as Record<string, unknown>)[key], depth + 1)];
    }));
  }
  if (value === null || typeof value === 'string' || typeof value === 'boolean' || typeof value === 'number' && Number.isFinite(value)) return value;
  throw new Error('Unsupported custody value');
}
function decode(value: unknown, depth = 0): unknown {
  if (depth > 32) throw new Error('Recovery record nesting exceeded');
  if (Array.isArray(value)) return value.map(item => decode(item, depth + 1));
  if (value && typeof value === 'object') {
    const item = value as Record<string, unknown>;
    if ('$annexBytes' in item) {
      if (Object.keys(item).length !== 1 || typeof item.$annexBytes !== 'string') throw new Error('Invalid encrypted custody bytes');
      return decodeCanonicalBase64(item.$annexBytes, RECOVERY_MAX_PLAINTEXT);
    }
    return Object.fromEntries(Object.keys(item).sort().map(key => {
      if (['__proto__','constructor','prototype'].includes(key)) throw new Error('Reserved custody field');
      return [key, decode(item[key], depth + 1)];
    }));
  }
  if (value === null || typeof value === 'string' || typeof value === 'boolean' || typeof value === 'number' && Number.isFinite(value)) return value;
  throw new Error('Unsupported encrypted custody value');
}
function same(left: unknown, right: unknown): boolean { return JSON.stringify(encode(left)) === JSON.stringify(encode(right)); }
function belongs(store: string, key: IDBValidKey, pseudonym: string | null): boolean {
  if (!pseudonym) return false;
  if (store === 'device_secrets') return key === pseudonym;
  if (store === 'channel_keys') return typeof key === 'string' && key.startsWith(pseudonym + ':') && key.length <= 1024;
  return Array.isArray(key) && key.length >= 2 && key.length <= 8 && typeof key[0] === 'string' &&
    /^annex-server:[0-9a-f]{64}$/.test(key[0]) && key[1] === pseudonym &&
    key.every(part => typeof part === 'string' && part.length <= 2048 || typeof part === 'number' && Number.isSafeInteger(part) && part >= 0);
}
async function database(): Promise<IDBPDatabase> {
  return openDB('annex-e2e', E2E_CUSTODY_VERSION, { upgrade(db) {
    for (const store of E2E_CUSTODY_STORES) if (!db.objectStoreNames.contains(store)) db.createObjectStore(store);
  }, blocking(_current, _next, event) { (event.target as IDBDatabase).close(); } });
}
export async function createIdentityRecovery(identityId: string, assertCurrent: () => void) {
  assertCurrent();
  const identity = await getIdentity(identityId); assertCurrent();
  if (!identity) throw new Error('The selected identity no longer exists');
  const principal = portable(identity), db = await database(), records: Entry[] = [];
  let plaintext: Uint8Array | undefined;
  try {
    const tx = db.transaction([...RECOVERY_KEYRING_STORES], 'readonly');
    let scanned = 0, retainedBytes = 0;
    for (const name of RECOVERY_KEYRING_STORES) {
      const store = tx.objectStore(name);
      let cursor = await store.openKeyCursor();
      while (cursor) {
        assertCurrent();
        if (++scanned > 100000) throw new Error('The local custody inventory exceeds its bounded snapshot limit');
        if (belongs(name, cursor.key, principal.pseudonymId)) {
          if (records.length >= MAX_RECORDS) throw new Error('The complete identity backup exceeds its record limit');
          const value = await store.get(cursor.key);
          retainedBytes += JSON.stringify(encode({ store: name, key: cursor.key, value })).length;
          if (retainedBytes > RECOVERY_MAX_PLAINTEXT) { eraseE2eMessage(value); throw new Error('The complete identity backup exceeds its custody limit'); }
          records.push({ store: name, key: cursor.key, value });
        }
        cursor = await cursor.continue();
      }
    }
    await tx.done; assertCurrent();
    const after = await getIdentity(identityId); assertCurrent();
    if (!after || !same(portable(after), principal)) throw new Error('The identity changed while its archive was being created');
    const snapshot: Snapshot = { version: 3, purpose: 'identity-and-channel-custody', identity: principal, records };
    plaintext = utf8.encode(JSON.stringify(encode(snapshot)));
    const sealed = createRecoveryEnvelope(plaintext, { identityId, pseudonymId: principal.pseudonymId, serverSlug: principal.serverSlug });
    assertCurrent(); return { ...sealed, records: records.length };
  } finally { plaintext?.fill(0); eraseE2eMessage(records); db.close(); }
}

export async function restoreIdentityRecovery(archive: string, recoveryKey: string, assertCurrent: () => void): Promise<{ identityId: string; records: number }> {
  assertCurrent();
  const opened = openRecoveryEnvelope(archive, recoveryKey);
  let snapshot: Snapshot | undefined, db: IDBPDatabase | undefined;
  try {
    snapshot = decode(decodeRecoveryPlaintext(opened.plaintext)) as Snapshot;
    if (!snapshot || snapshot.version !== 3 || snapshot.purpose !== 'identity-and-channel-custody' ||
      !Array.isArray(snapshot.records) || snapshot.records.length > MAX_RECORDS) throw new Error('Invalid complete identity archive');
    const principal = portable(snapshot.identity as StoredIdentity);
    if (principal.pseudonymId !== opened.scope.pseudonymId || principal.serverSlug !== opened.scope.serverSlug)
      throw new Error('Identity archive scope differs from its authenticated metadata');
    const seen = new Set<string>();
    for (const entry of snapshot.records) {
      if (!entry || !RECOVERY_KEYRING_STORES.includes(entry.store as typeof RECOVERY_KEYRING_STORES[number]) ||
        !belongs(entry.store, entry.key, principal.pseudonymId)) throw new Error('The archive contains another identity’s custody');
      const id = JSON.stringify([entry.store, entry.key]); if (seen.has(id)) throw new Error('The archive repeats a custody record'); seen.add(id);
    }
    assertCurrent(); db = await database(); assertCurrent();
    const archiveSha256 = toHex(sha256(utf8.encode(archive)));
    const tx = db.transaction([...RECOVERY_KEYRING_STORES, 'recovery_import_receipts_v3'], 'readwrite');
    let identityId: string;
    try {
      const receipts = tx.objectStore('recovery_import_receipts_v3');
      const receipt = await receipts.get(opened.archiveId) as { identityId: string; archiveSha256: string } | undefined;
      if (receipt && receipt.archiveSha256 !== archiveSha256) throw new Error('This recovery archive identifier was already used for other bytes');
      identityId = receipt?.identityId ?? crypto.randomUUID();
      for (const entry of snapshot.records) {
        assertCurrent(); const store = tx.objectStore(entry.store), previous = await store.get(entry.key);
        if (previous === undefined) await store.add(entry.value, entry.key);
        else if (!same(previous, entry.value)) {
          // Restoring old custody never replaces an active device or rewinds a durable channel pin.
          if (entry.store.startsWith('active_devices_')) continue;
          if (entry.store === 'channel_manifest_pins_v1') {
            const current = previous as { seq?: number; genesisHash?: string }, imported = entry.value as { seq?: number; genesisHash?: string };
            if (current.genesisHash === imported.genesisHash && Number.isSafeInteger(current.seq) && Number.isSafeInteger(imported.seq) && current.seq! >= imported.seq!) continue;
          }
          throw new Error('Recovery would overwrite different retained encryption custody');
        }
      }
      if (!receipt) await receipts.add({ identityId, archiveSha256 }, opened.archiveId);
      assertCurrent(); await tx.done;
    } catch (error) { try { tx.abort(); } catch { /* transaction already ended */ } await tx.done.catch(() => {}); throw error; }
    // The E2E receipt makes a retry after an interrupted identity write resume the same import.
    assertCurrent();
    const existing = await getIdentity(identityId!); assertCurrent();
    if (existing && !same(portable(existing), principal)) throw new Error('The recovered identity identifier is already occupied');
    if (!existing) await saveIdentity({ ...principal, id: identityId!, sessionToken: null, leafIndex: null, zkProofPayload: null });
    assertCurrent(); return { identityId: identityId!, records: snapshot.records.length };
  } finally { opened.plaintext.fill(0); eraseE2eMessage(snapshot); db?.close(); }
}
