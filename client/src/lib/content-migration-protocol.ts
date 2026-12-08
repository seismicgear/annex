/** Versioned retained-content migration bytes shared with the native authority. */
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { toHex, utf8 } from './e2e';
import { strictHex, verifyDual } from './device-authority';
import { certificateDigest, parseDeviceCertificate, verifyHistoricalDeviceCertificate } from './device-certificate';
import { assertManifestCurrent, currentManifestWitness } from './e2e-manifest';
import { verifyNativeAuthorityToken } from './native-authority-token';
import type { MigrationScope } from './e2e-api-v2';

export const MIGRATION_PURPOSE = 'post-quantum-migration' as const;
export type MigrationKind = 'authority' | 'edit' | 'message' | 'outbox' | 'attachment';
export interface MigrationCursor { object_kind: Exclude<MigrationKind, 'attachment'>; object_id: string }
export interface RetainedItem extends MigrationCursor { source_sha256: string; body: string; provenance: unknown }
export interface MigrationItem {
  object_kind: MigrationKind; object_id: string; source_sha256: string; target_sha256: string;
  target_body: string; target_epoch: number; target_key_id: string;
}
export interface VerifiedMigrationReceipt extends MigrationItem { provenance: unknown }
export interface MigrationPage {
  version: 3; purpose: typeof MIGRATION_PURPOSE; server_identity: string; authority_identity: string;
  channel_id: string; manifest_seq: number; manifest_hash: string; trust_epoch: number;
  items: RetainedItem[]; next_cursor: MigrationCursor | null;
}
const kinds = ['authority', 'edit', 'message', 'outbox'];
export function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Malformed migration record');
  return value as Record<string, unknown>;
}
export function exact(value: Record<string, unknown>, keys: string[]): void {
  if (Object.keys(value).length !== keys.length || keys.some(key => !Object.hasOwn(value, key))) throw new Error('Unrecognized migration fields');
}
export function text(value: unknown, maximum = 4096): string {
  if (typeof value !== 'string' || !value.length || utf8.encode(value).length > maximum
    || new TextDecoder('utf-8', { fatal: true }).decode(utf8.encode(value)) !== value) throw new Error('Invalid migration text');
  return value;
}
export function hash(value: unknown): string { strictHex(value, 32); return value as string; }
export function counter(value: unknown, minimum = 0): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < minimum) throw new Error('Invalid migration counter');
  return value;
}
function canonicalValue(value: unknown, depth = 0): unknown {
  if (depth > 64) throw new Error('Migration record nesting exceeded');
  if (Array.isArray(value)) return value.map(entry => canonicalValue(entry, depth + 1));
  if (value !== null && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort()
    .map(key => [key, canonicalValue((value as Record<string, unknown>)[key], depth + 1)]));
  if (value === null || typeof value === 'string' || typeof value === 'boolean'
    || typeof value === 'number' && Number.isFinite(value)) return value;
  throw new Error('Invalid migration canonical value');
}
export function canonical(value: unknown): Uint8Array { return utf8.encode(JSON.stringify(canonicalValue(value))); }
export function digest(value: Uint8Array): string { return toHex(sha256(value)); }
export function same(a: unknown, b: unknown): boolean { return digest(canonical(a)) === digest(canonical(b)); }
export function parseCursor(value: unknown): MigrationCursor | null {
  if (value === null) return null;
  const item = object(value); exact(item, ['object_kind', 'object_id']);
  if (!kinds.includes(String(item.object_kind))) throw new Error('Invalid migration cursor kind');
  return { object_kind: item.object_kind as MigrationCursor['object_kind'], object_id: text(item.object_id, 8192) };
}
export function parseMigrationItem(value: unknown): MigrationItem {
  const item = object(value);
  exact(item, ['object_kind', 'object_id', 'source_sha256', 'target_sha256', 'target_body', 'target_epoch', 'target_key_id']);
  if (![...kinds, 'attachment'].includes(String(item.object_kind))) throw new Error('Invalid migration object kind');
  return { object_kind: item.object_kind as MigrationKind, object_id: text(item.object_id, 8192),
    source_sha256: hash(item.source_sha256), target_sha256: hash(item.target_sha256), target_body: text(item.target_body, 2 * 1024 * 1024),
    target_epoch: counter(item.target_epoch, 1), target_key_id: hash(item.target_key_id) };
}
export function migrationHeaders(scope: MigrationScope) {
  const final = scope.lineage.final; assertManifestCurrent(final, true);
  if (!scope.lineage.trusted || !final.head || scope.state.authority_identity !== final.authorityIdentity) throw new Error('Migration requires trusted current channel authority');
  return { version: 3 as const, purpose: MIGRATION_PURPOSE, device_id: scope.certificate.device_id,
    certificate_sha256: certificateDigest(scope.certificate), trust_epoch: scope.certificate.trust_epoch,
    manifest_seq: final.head.seq, manifest_hash: final.head.hash };
}
export function itemTuple(item: MigrationItem): [MigrationKind, string, string, string, number, string, string] {
  return [item.object_kind, item.object_id, item.source_sha256, item.target_sha256, item.target_epoch, item.target_key_id, digest(utf8.encode(item.target_body))];
}
export function migrationInput(scope: MigrationScope, channelId: string, items: MigrationItem[]): Uint8Array {
  const h = migrationHeaders(scope);
  return canonical(['annex-content-migration-v3', 3, scope.state.authority_identity, channelId,
    h.manifest_seq, h.manifest_hash, h.trust_epoch, h.device_id, h.certificate_sha256, items.map(itemTuple)]);
}
export function finishInput(scope: MigrationScope, channelId: string, inventory: string, epoch: number, keyId: string): Uint8Array {
  const h = migrationHeaders(scope);
  return canonical(['annex-content-migration-finish-v3', 3, scope.state.authority_identity, channelId,
    h.manifest_seq, h.manifest_hash, h.trust_epoch, h.device_id, h.certificate_sha256, hash(inventory), counter(epoch, 1), hash(keyId)]);
}
export function parseMigrationPage(value: unknown, scope: MigrationScope, channelId: string): MigrationPage {
  const page = object(value); exact(page, ['version', 'purpose', 'server_identity', 'authority_identity', 'channel_id',
    'manifest_seq', 'manifest_hash', 'trust_epoch', 'items', 'next_cursor']);
  const h = migrationHeaders(scope);
  if (page.version !== 3 || page.purpose !== MIGRATION_PURPOSE || page.server_identity !== scope.state.authority_identity
    || page.authority_identity !== scope.state.authority_identity || page.channel_id !== channelId
    || page.manifest_seq !== h.manifest_seq || page.manifest_hash !== h.manifest_hash || page.trust_epoch !== h.trust_epoch
    || !Array.isArray(page.items) || page.items.length > 8) throw new Error('Migration page no longer matches its current channel scope');
  const items = page.items.map(raw => {
    const item = object(raw); exact(item, ['object_kind', 'object_id', 'source_sha256', 'body', 'provenance']);
    const cursor = parseCursor({ object_kind: item.object_kind, object_id: item.object_id })!;
    const body = text(item.body, 16 * 1024 * 1024), source = hash(item.source_sha256);
    if (!/^(?:e2e[12]:|annex.message.v[12]:)/.test(body) || digest(utf8.encode(body)) !== source) throw new Error('Retained source body has changed');
    return { ...cursor, source_sha256: source, body, provenance: item.provenance };
  });
  return { ...page, items, next_cursor: parseCursor(page.next_cursor) } as unknown as MigrationPage;
}
export async function verifyMigrationReceipt(value: unknown, scope: MigrationScope, channelId: string,
  kind: MigrationKind, id: string, source: string): Promise<VerifiedMigrationReceipt> {
  const wrapper = object(value); exact(wrapper, ['request', 'item', 'certificate', 'receipt', 'current_attestation']);
  const item = parseMigrationItem(wrapper.item), request = object(wrapper.request), receipt = object(wrapper.receipt);
  const certificate = parseDeviceCertificate(wrapper.certificate), attestation = object(wrapper.current_attestation);
  exact(attestation, ['statement', 'authority']);
  const statement = object(attestation.statement);
  exact(statement, ['version', 'purpose', 'authority_identity', 'channel_id', 'request_sha256', 'item_sha256',
    'certificate_sha256', 'receipt_sha256', 'issued_at', 'expires_at']);
  const now = Math.floor(Date.now() / 1000);
  if (item.object_kind !== kind || item.object_id !== id || item.source_sha256 !== source
    || statement.version !== 3 || statement.purpose !== 'annex-content-migration-receipt'
    || statement.authority_identity !== scope.state.authority_identity || statement.channel_id !== channelId
    || counter(statement.issued_at) > now || counter(statement.expires_at) <= now
    || Number(statement.expires_at) - Number(statement.issued_at) > 30
    || statement.request_sha256 !== digest(canonical(request)) || statement.item_sha256 !== digest(canonical(item))
    || statement.certificate_sha256 !== digest(canonical(certificate)) || statement.receipt_sha256 !== digest(canonical(receipt))) {
    throw new Error('Migration receipt is stale or names another replacement');
  }
  const lease = await verifyNativeAuthorityToken(attestation.authority, canonical(statement), {
    identity: scope.state.authority_identity, purpose: 'annex-channel-authority',
  });
  try {
    exact(request, ['version', 'purpose', 'authority_identity', 'channel_id', 'manifest_seq', 'manifest_hash',
      'trust_epoch', 'device_id', 'certificate_sha256', 'tuples', 'signature_hex', 'ml_dsa87_signature_hex']);
    exact(receipt, ['version', 'authority_identity', 'channel_id', 'authorization_sha256', 'item', 'provenance', 'certificate', 'request']);
    if (request.version !== 3 || request.purpose !== MIGRATION_PURPOSE || request.authority_identity !== scope.state.authority_identity
      || request.channel_id !== channelId || request.trust_epoch !== certificate.trust_epoch || request.device_id !== certificate.device_id
      || request.certificate_sha256 !== certificateDigest(certificate) || receipt.version !== 3
      || receipt.authority_identity !== request.authority_identity || receipt.channel_id !== channelId
      || receipt.authorization_sha256 !== digest(canonical(request)) || !same(receipt.item, item)
      || !same(receipt.certificate, certificate) || !same(receipt.request, request)) throw new Error('Migration receipt bindings differ');
    const original = scope.lineage.history.get(counter(request.manifest_seq, 1));
    const member = original?.members.get(certificate.pseudonym_id);
    if (!original || original.head?.hash !== request.manifest_hash || member?.role !== 'moderator'
      || certificateDigest(member.devices.get(certificate.device_id) ?? certificate) !== request.certificate_sha256
      || !member.devices.has(certificate.device_id)) throw new Error('Migration signer was not the admitted moderator at its recorded manifest');
    assertManifestCurrent(original);
    await verifyHistoricalDeviceCertificate(certificate, { serverIdentity: certificate.server_identity,
      pseudonym: certificate.pseudonym_id, deviceId: certificate.device_id, publicKeyHex: certificate.x25519_pub_hex,
      mlKemPublicKeyHex: certificate.ml_kem768_pub_hex }, { head: currentManifestWitness(scope.lineage.final),
      authorityIdentity: scope.state.authority_identity, channelId, seq: counter(request.manifest_seq, 1) });
    if (!Array.isArray(request.tuples) || !request.tuples.length || request.tuples.length > 8) throw new Error('Invalid migration receipt tuple count');
    let previous = '';
    for (const raw of request.tuples) {
      if (!Array.isArray(raw) || raw.length !== 7 || ![...kinds, 'attachment'].includes(raw[0])) throw new Error('Malformed migration receipt tuple');
      text(raw[1], 8192); hash(raw[2]); hash(raw[3]); counter(raw[4], 1); hash(raw[5]); hash(raw[6]);
      const order = raw[0] + '\0' + raw[1]; if (previous && order <= previous) throw new Error('Migration receipt tuples are not uniquely ordered'); previous = order;
    }
    if (!request.tuples.some(tuple => same(tuple, itemTuple(item)))) throw new Error('Migration replacement was not authorized');
    const input = canonical(['annex-content-migration-v3', 3, request.authority_identity, channelId,
      request.manifest_seq, request.manifest_hash, request.trust_epoch, request.device_id, request.certificate_sha256, request.tuples]);
    if (!verifyDual(concatBytes(strictHex(certificate.ed25519_pub_hex, 32), strictHex(certificate.ml_dsa87_pub_hex, 2592)), input,
      concatBytes(strictHex(request.signature_hex, 64), strictHex(request.ml_dsa87_signature_hex, 4627)))) throw new Error('Both migration device signatures are required');
    lease.assertCurrent(); assertManifestCurrent(scope.lineage.final, true);
    if (Math.floor(Date.now() / 1000) >= Number(statement.expires_at)) throw new Error('Migration receipt expired during authorization');
    return { ...item, provenance: receipt.provenance };
  } finally { lease.close(); }
}
