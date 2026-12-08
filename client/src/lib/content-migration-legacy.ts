/** Classical decoders are imported only by the explicitly selected migration worker. */
import type { IDBPDatabase } from 'idb';
import { E2eError, decryptContent, openFrom, publicKeyFromSecret, toHex, utf8 } from './e2e';
import { channelKeyId, decodeCanonicalBase64, decodeHex32, decodeUtf8Strict, deviceIdForPublicKey, openChannelKeyV2 } from './e2e-v2';
import { indexedDbKeyringV2 } from './e2e-keyring-v2';
import { certificateDigest } from './device-certificate';
import { parseWrapAuthorization, verifyWrapAuthorization } from './e2e-manifest';
import { openPrivateAttachment, parsePrivateAttachment, type PrivateAttachment } from './encrypted-attachments';
import { MIGRATION_PURPOSE, object, text, hash, counter, digest, exact, same } from './content-migration-protocol';
import type { MigrationScope } from './e2e-api-v2';
import type { LocalEncryptionDevice } from './e2e-v2-protocol';

type ClassicalCursor = { epoch: number; key_id: string; device_id: string; purpose: string };
type HybridCursor = { epoch: number; key_id: string };
export interface LegacyKeyCursor { rawEpoch: number | null; classical: ClassicalCursor | null; hybrid: HybridCursor | null }
export const initialLegacyCursor = (): LegacyKeyCursor => ({ rawEpoch: 0,
  classical: { epoch: 0, key_id: '', device_id: '', purpose: '' }, hybrid: { epoch: 0, key_id: '' } });
export function parseLegacyKeyCursor(value: unknown): LegacyKeyCursor {
  const c = object(value); exact(c, ['rawEpoch', 'classical', 'hybrid']);
  const rawEpoch = c.rawEpoch === null ? null : counter(c.rawEpoch);
  let classical: ClassicalCursor | null = null, hybrid: HybridCursor | null = null;
  if (c.classical !== null) {
    const v = object(c.classical); exact(v, ['epoch', 'key_id', 'device_id', 'purpose']);
    const epoch = counter(v.epoch);
    if (epoch === 0) {
      if (v.key_id !== '' || v.device_id !== '' || v.purpose !== '') throw new Error('Invalid initial migration key cursor');
      classical = { epoch, key_id: '', device_id: '', purpose: '' };
    } else {
      if (v.purpose !== 'current' && v.purpose !== 'legacy') throw new Error('Invalid migration key purpose');
      classical = { epoch, key_id: hash(v.key_id), device_id: hash(v.device_id), purpose: v.purpose };
    }
  }
  if (c.hybrid !== null) {
    const v = object(c.hybrid); exact(v, ['epoch', 'key_id']); const epoch = counter(v.epoch);
    if (epoch === 0 && v.key_id !== '') throw new Error('Invalid initial migration key cursor');
    hybrid = { epoch, key_id: epoch === 0 ? '' : hash(v.key_id) };
  }
  return { rawEpoch, classical, hybrid };
}
export function legacyKeysExhausted(cursor: LegacyKeyCursor): boolean {
  return cursor.rawEpoch === null && cursor.classical === null && cursor.hybrid === null;
}
interface LegacyKey { epoch: number; keyId: string; namespace: string; raw: boolean; cek: Uint8Array }
function secret(value: unknown): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== 32) throw new Error('Retained migration key is malformed');
  return value.slice();
}
function collection(value: unknown): Record<string, unknown>[] {
  if (!Array.isArray(value) || value.length > 200) throw new Error('Migration key page exceeds its bound');
  return value.map(object);
}
function compare(a: (number | string)[], b: (number | string)[]): number {
  for (let i = 0; i < a.length; i++) { if (a[i] < b[i]) return -1; if (a[i] > b[i]) return 1; }
  return 0;
}
const classicalTuple = (c: ClassicalCursor) => [c.epoch, c.key_id, c.device_id, c.purpose];
const hybridTuple = (c: HybridCursor) => [c.epoch, c.key_id];
export class LegacyMigrationKeys {
  private readonly devices = new Map<string, Uint8Array>();
  private readonly keys = new Map<string, LegacyKey>();
  private db: IDBPDatabase | null = null;
  private hybridDevice: LocalEncryptionDevice | null = null;
  constructor(private readonly pseudonym: string, private readonly channel: string, private readonly scope: MigrationScope,
    private readonly request: (path: string, options?: RequestInit) => Promise<unknown>, private readonly check: () => void,
    purpose: typeof MIGRATION_PURPOSE) {
    if (purpose !== MIGRATION_PURPOSE) throw new Error('Explicit migration custody is required');
  }
  private rememberDevice(value: unknown): void {
    const seed = secret(value);
    try {
      const id = deviceIdForPublicKey(publicKeyFromSecret(seed));
      if (!this.devices.has(id)) {
        if (this.devices.size >= 10000) throw new Error('Retained device custody exceeds its bound');
        this.devices.set(id, seed.slice());
      }
    } finally { seed.fill(0); }
  }
  private remember(key: LegacyKey): void {
    counter(key.epoch, 1); text(key.namespace, 2048);
    if (channelKeyId(key.cek) !== key.keyId) throw new Error('Retained migration key fingerprint differs');
    const id = JSON.stringify([key.epoch, key.keyId, key.namespace, key.raw]);
    if (!this.keys.has(id)) {
      if (this.keys.size >= 10000) throw new Error('Retained channel custody exceeds its bound');
      this.keys.set(id, { ...key, cek: key.cek.slice() });
    }
  }
  async load(db: IDBPDatabase): Promise<void> {
    this.check(); this.db = db;
    const old = await db.get('device_secrets', this.pseudonym); this.check();
    if (old !== undefined) { try { this.rememberDevice(old); } finally { if (old instanceof Uint8Array) old.fill(0); } }
    const devices = await db.getAll('device_keys_v2', IDBKeyRange.bound(
      [this.scope.state.server_identity, this.pseudonym], [this.scope.state.server_identity, this.pseudonym, []]), 10001);
    this.check(); if (devices.length > 10000) throw new Error('Retained device custody exceeds its bound');
    try { for (const value of devices) this.rememberDevice(value); }
    finally { for (const value of devices) if (value instanceof Uint8Array) value.fill(0); }
    const prefix = [this.scope.state.authority_identity, this.pseudonym, this.channel];
    for (const store of ['channel_keyring_v2', 'content_migration_keys_v3']) {
      const values = await db.getAll(store, IDBKeyRange.bound(prefix, [...prefix, []]), 10001); this.check();
      if (values.length > 10000) throw new Error('Retained channel custody exceeds its bound');
      try {
        for (const value of values) {
          const v = object(value), cek = secret(v.cek);
          try {
            if (store === 'channel_keyring_v2') {
              if (v.purpose !== 'current' && v.purpose !== 'legacy') throw new Error('Invalid retained channel key purpose');
              this.remember({ epoch: counter(v.epoch, 1), keyId: hash(v.keyId), namespace: text(v.authorityServer, 2048), raw: v.purpose === 'legacy', cek });
            } else {
              if (typeof v.raw !== 'boolean') throw new Error('Invalid retained migration key kind');
              this.remember({ epoch: counter(v.epoch, 1), keyId: hash(v.keyId), namespace: text(v.namespace, 2048), raw: v.raw, cek });
            }
          } finally { cek.fill(0); }
        }
      } finally { for (const value of values) { const cek = (value as { cek?: unknown })?.cek; if (cek instanceof Uint8Array) cek.fill(0); } }
    }
    const raw = await db.get('channel_keys', this.pseudonym + ':' + this.channel); this.check();
    if (raw !== undefined) {
      const value = object(raw), cek = secret(value.cek);
      try { this.remember({ epoch: counter(value.epoch, 1), keyId: channelKeyId(cek), namespace: this.scope.state.authority_identity, raw: true, cek }); }
      finally { cek.fill(0); if (value.cek instanceof Uint8Array) value.cek.fill(0); }
    }
  }
  private async retain(key: LegacyKey): Promise<void> {
    this.check(); this.remember(key);
    const tx = this.db!.transaction('content_migration_keys_v3', 'readwrite');
    try {
      await tx.store.put(key, [this.scope.state.authority_identity, this.pseudonym, this.channel,
        key.epoch, key.keyId, key.namespace, key.raw ? 'raw' : 'epoch']);
      this.check(); await tx.done; this.check();
    } catch (error) { try { tx.abort(); } catch { /* already settled */ } await tx.done.catch(() => {}); throw error; }
  }
  async fetchPage(cursor: LegacyKeyCursor): Promise<LegacyKeyCursor> {
    this.check();
    const q = new URLSearchParams({ purpose: MIGRATION_PURPOSE, device_id: this.scope.certificate.device_id, limit: '200',
      after_epoch: String(Number.MAX_SAFE_INTEGER), legacy_wrap_after_epoch: String(cursor.rawEpoch ?? Number.MAX_SAFE_INTEGER),
      classical_after_epoch: String(cursor.classical?.epoch ?? Number.MAX_SAFE_INTEGER),
      legacy_after_epoch: String(cursor.hybrid?.epoch ?? Number.MAX_SAFE_INTEGER) });
    if (cursor.classical?.epoch) {
      q.set('classical_after_key_id', cursor.classical.key_id); q.set('classical_after_device_id', cursor.classical.device_id);
      q.set('classical_after_purpose', cursor.classical.purpose);
    }
    if (cursor.hybrid?.epoch) q.set('legacy_after_key_id', cursor.hybrid.key_id);
    const page = object(await this.request('/api/channels/' + encodeURIComponent(this.channel) + '/key-wraps?' + q)); this.check();
    const state = object(page.state);
    if (state.server_identity !== this.scope.state.server_identity || state.authority_identity !== this.scope.state.authority_identity) throw new Error('Retained key authority changed');
    const raw = collection(page.legacy_wraps), classical = collection(page.classical_device_wraps), hybrid = collection(page.legacy_device_wraps);
    let rawLast = cursor.rawEpoch ?? Number.MAX_SAFE_INTEGER;
    for (const wrap of raw) {
      const epoch = counter(wrap.epoch, 1);
      if (epoch <= rawLast || wrap.key_epoch !== epoch) throw new Error('Migration raw key page is not ordered'); rawLast = epoch;
      const namespace = text(wrap.authority_namespace, 2048), bytes = decodeCanonicalBase64(text(wrap.wrapped_key_b64, 65536), 49152);
      for (const seed of this.devices.values()) {
        let cek: Uint8Array | undefined;
        try { cek = openFrom(bytes, seed, MIGRATION_PURPOSE); }
        catch { continue; }
        try {
          if (cek.length !== 32) throw new Error('Retained raw key capsule is malformed');
          await this.retain({ epoch, keyId: channelKeyId(cek), namespace, raw: true, cek });
          break;
        } finally { cek.fill(0); }
      }
    }
    let classicalLast = cursor.classical ? classicalTuple(cursor.classical) : [Number.MAX_SAFE_INTEGER, '', '', ''];
    for (const wrap of classical) {
      const c = { epoch: counter(wrap.epoch, 1), key_id: hash(wrap.key_id), device_id: hash(wrap.recipient_device_id), purpose: text(wrap.purpose, 16) };
      if (!['current', 'legacy'].includes(c.purpose) || compare(classicalTuple(c), classicalLast) <= 0) throw new Error('Migration device key page is not ordered');
      classicalLast = classicalTuple(c);
      const seed = this.devices.get(c.device_id); if (!seed) continue;
      const namespace = text(wrap.authority_namespace, 2048);
      let plaintext: Uint8Array;
      try { plaintext = openFrom(decodeCanonicalBase64(text(wrap.wrapped_key_b64, 65536), 49152), seed, MIGRATION_PURPOSE); }
      catch { throw new Error('Retained device key capsule cannot be authenticated'); }
      let cek: Uint8Array | undefined;
      try {
        let decoded: unknown;
        try { decoded = JSON.parse(decodeUtf8Strict(plaintext)); } catch { throw new Error('Retained device key capsule is malformed'); }
        const domain = c.purpose === 'current' ? 'annex-key-wrap-v2' : 'annex-legacy-key-wrap-v2';
        if (!Array.isArray(decoded) || decoded.length !== 8 || !same(decoded.slice(0, 7),
          [domain, namespace, this.channel, c.epoch, c.key_id, this.pseudonym, c.device_id])) throw new Error('Retained device key capsule names another context');
        cek = decodeCanonicalBase64(decoded[7], 32);
        await this.retain({ epoch: c.epoch, keyId: c.key_id, namespace, raw: c.purpose === 'legacy', cek });
      } finally { plaintext.fill(0); cek?.fill(0); }
    }
    let hybridLast = cursor.hybrid ? hybridTuple(cursor.hybrid) : [Number.MAX_SAFE_INTEGER, ''];
    for (const wrap of hybrid) {
      const c = { epoch: counter(wrap.epoch, 1), key_id: hash(wrap.key_id) };
      if (compare(hybridTuple(c), hybridLast) <= 0 || wrap.recipient_device_id !== this.scope.certificate.device_id) throw new Error('Migration hybrid key page is not ordered');
      hybridLast = hybridTuple(c);
      const receipt = parseWrapAuthorization(wrap.authorization);
      const historical = this.scope.lineage.history.get(receipt.manifest_seq);
      if (!historical || receipt.operation !== 'admit_legacy_devices' || receipt.sender_pseudonym_id !== wrap.sender_pseudonym_id
        || receipt.sender_device_id !== wrap.sender_device_id) throw new Error('Legacy key transfer lacks its authorized current-suite lineage');
      const encoded = text(wrap.wrapped_key_b64, 4096);
      verifyWrapAuthorization(receipt, historical, { recipient_pseudonym_id: this.pseudonym,
        recipient_device_id: this.scope.certificate.device_id, wrapped_key_b64: encoded }, c.epoch, c.key_id);
      const recipient = historical.members.get(this.pseudonym)?.devices.get(this.scope.certificate.device_id);
      if (!recipient) throw new Error('Migration key recipient was not admitted');
      this.hybridDevice ??= await indexedDbKeyringV2().getOrCreateDevice(this.scope.state.server_identity, this.pseudonym); this.check();
      if (this.hybridDevice.deviceId !== recipient.device_id) throw new Error('Migration device custody changed');
      const cek = openChannelKeyV2(encoded, this.hybridDevice.secret, {
        authorityServer: receipt.authority_identity, channelId: this.channel, epoch: c.epoch, keyId: c.key_id,
        recipientPseudonym: this.pseudonym, recipientDeviceId: recipient.device_id, membershipHash: receipt.manifest_hash,
        senderCertificateSha256: receipt.sender_certificate_sha256, recipientCertificateSha256: certificateDigest(recipient),
      });
      try { await this.retain({ epoch: c.epoch, keyId: c.key_id, namespace: text(wrap.authority_namespace, 2048), raw: true, cek }); }
      finally { cek.fill(0); }
    }
    const next = parseLegacyKeyCursor({ rawEpoch: page.next_legacy_wrap_after_epoch,
      classical: page.next_classical_cursor, hybrid: page.next_legacy_cursor });
    if (next.rawEpoch !== null && (!raw.length || next.rawEpoch !== rawLast)
      || next.classical !== null && (!classical.length || !same(classicalTuple(next.classical), classicalLast))
      || next.hybrid !== null && (!hybrid.length || !same(hybridTuple(next.hybrid), hybridLast))) throw new Error('Migration key cursor does not name its page');
    this.check(); return next;
  }
  decrypt(body: string): string | null {
    this.check();
    if (/^annex.message.v[12]:/.test(body)) return body;
    const raw = /^e2e1:([A-Za-z0-9+/=]+)$/.exec(body);
    const epoch = /^e2e2:([1-9][0-9]*):([0-9a-f]{64}):([A-Za-z0-9+/=]+)$/.exec(body);
    if (!raw && !epoch) throw new E2eError('Unsupported retained content envelope');
    const bytes = decodeCanonicalBase64(raw ? raw[1] : epoch![3], 16 * 1024 * 1024);
    if (bytes.length < 28) throw new Error('Retained content is truncated');
    const expectedEpoch = epoch ? counter(Number(epoch[1]), 1) : null;
    for (const key of this.keys.values()) {
      if (raw ? !key.raw : key.raw || key.epoch !== expectedEpoch || key.keyId !== epoch![2]) continue;
      let plaintext: Uint8Array;
      try { plaintext = decryptContent(key.cek, bytes, raw ? utf8.encode(this.channel)
        : utf8.encode(JSON.stringify(['annex-message-v2', key.namespace, this.channel, key.epoch, key.keyId]))); }
      catch { continue; }
      try { this.check(); return decodeUtf8Strict(plaintext); } finally { plaintext.fill(0); }
    }
    return null;
  }
  close(): void {
    for (const value of this.devices.values()) value.fill(0);
    for (const value of this.keys.values()) value.cek.fill(0);
    this.hybridDevice?.secret.fill(0); this.hybridDevice = null; this.devices.clear(); this.keys.clear(); this.db = null;
  }
}
export function parseLegacyPrivateMessage(content: string): { text: string; attachments: PrivateAttachment[]; version: 1 | 2 | null } {
  const match = /^annex.message.v([12]):/.exec(content);
  if (!match) return { text: content, attachments: [], version: null };
  let raw: unknown;
  try { raw = JSON.parse(content.slice(match[0].length)); } catch { throw new Error('Retained private message is malformed'); }
  const value = object(raw); exact(value, ['text', 'attachments']);
  if (typeof value.text !== 'string' || !Array.isArray(value.attachments) || value.attachments.length > 16) throw new Error('Retained private message is malformed');
  const attachments = value.attachments.map(parsePrivateAttachment);
  if (new Set(attachments.map(a => a.id)).size !== attachments.length) throw new Error('Retained private attachments repeat an identifier');
  return { text: value.text, attachments, version: Number(match[1]) as 1 | 2 };
}
export function openLegacyAttachment(ciphertext: Uint8Array, descriptor: PrivateAttachment, channel: string, version: 1 | 2): Uint8Array {
  if (version === 2) return openPrivateAttachment(ciphertext, descriptor, channel);
  const a = parsePrivateAttachment(descriptor);
  if (a.channelId !== channel || ciphertext.length !== a.bytes + 28 || digest(ciphertext) !== a.ciphertextSha256) throw new Error('Retained attachment differs from its private descriptor');
  const key = decodeHex32(a.fileKeyHex);
  let plaintext: Uint8Array | undefined;
  try {
    plaintext = decryptContent(key, ciphertext, utf8.encode(JSON.stringify(['annex-attachment-v1', a.authorityNamespace, channel, a.id, a.epoch, a.keyId])));
    if (digest(plaintext) !== a.plaintextSha256) throw new Error('Retained attachment plaintext digest differs');
    return plaintext;
  } catch (error) { plaintext?.fill(0); throw error; }
  finally { key.fill(0); }
}
