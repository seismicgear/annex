/** Independent member authorization. A server directory alone never authorizes a key recipient. */
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { strictHex, verifyDual, verifyTriple, currentDeviceAuthority, refreshDeviceAuthority, deviceAuthorityCheckpointDigest, assertDeviceAuthorityCurrent } from './device-authority';
import { parseManifestHeadWitness, requireVerifiedManifestHead, type ManifestHeadWitness, type VerifiedManifestHead } from './manifest-head';
import { sha256 } from '@noble/hashes/sha2.js';
import { E2eError, toHex, utf8 } from './e2e';
import { decodeCanonicalBase64, decodeHex32, requireSafeInteger } from './e2e-v2';
import { certificateDigest, parseDeviceCertificate, verifyDeviceCertificate, verifyHistoricalDeviceCertificate, type DeviceCertificate } from './device-certificate';
import type { ChannelWrapCommit, ChannelWrapUpload, MemberDeviceKey } from './e2e-v2-protocol';

export const CHANNEL_SUITE = 'annex-e2e3-xwing-ed25519-mldsa87-chacha20poly1305' as const;
export type JoinPolicy = 'eligible_self_join' | 'moderator_admission';
export interface ManifestMigrationOperation {
  kind: 'migrate_manifest'; legacy_head_seq: number; legacy_head_hash: string; legacy_genesis_hash: string;
  legacy_records_sha256: string; join_policy: JoinPolicy; history_policy: 'all_members'; enabled: boolean;
  members: { pseudonym_id: string; role: 'member' | 'moderator'; certificates: DeviceCertificate[] }[];
  revoked_devices: [string, string][]; trust_epoch: number; issuer_key_id: string;
  authority_checkpoint_sha256: string; root_signature_hex: string;
}
export type ManifestOperation =
  | ManifestMigrationOperation
  | { kind: 'genesis'; join_policy: JoinPolicy; history_policy: 'all_members'; certificate: DeviceCertificate }
  | { kind: 'join' | 'admit_member' | 'admit_device' | 'recover_device'; certificate: DeviceCertificate }
  | { kind: 'leave' }
  | { kind: 'remove_member'; pseudonym_id: string }
  | { kind: 'set_role'; pseudonym_id: string; role: 'member' | 'moderator' }
  | { kind: 'revoke_device'; device_id: string }
  | { kind: 'set_policy'; join_policy: JoinPolicy }
  | { kind: 'set_encryption'; enabled: boolean };
export interface SignedManifestEvent {
  version: 2; suite: typeof CHANNEL_SUITE; authority_identity: string; channel_id: string; seq: number; previous_hash: string;
  operation: ManifestOperation; signer_pseudonym_id: string; signer_device_id: string;
  signer_certificate_sha256: string; signer_trust_epoch: number; event_hash: string; signature_hex: string; ml_dsa87_signature_hex: string;
}
export interface ManifestProjection {
  head_seq: number; head_hash: string; genesis_hash: string | null; join_policy: JoinPolicy; history_policy: 'all_members';
  e2e_enabled: boolean;
  revoked_devices: [string, string][];
  members: { pseudonym_id: string; role: 'member' | 'moderator'; devices: { device_id: string; certificate_sha256: string }[] }[];
}
export interface ManifestPage {
  version: 2; authority_identity: string; channel_id: string; head_seq: number;
  head_hash: string; genesis_hash: string | null; head_witness: ManifestHeadWitness | null; events: SignedManifestEvent[]; next_after_seq: number | null;
}
export interface ManifestPin { seq: number; hash: string; genesisHash: string }
export type WrapDigest = [string, string, string, string];
export interface WrapAuthorizationReceipt {
  version: 2; suite: typeof CHANNEL_SUITE; authority_identity: string; channel_id: string;
  sender_pseudonym_id: string; sender_device_id: string; sender_certificate_sha256: string; sender_trust_epoch: number;
  manifest_seq: number; manifest_hash: string; operation: ChannelWrapCommit['operation'];
  expected_revision: number; epoch: number; key_id: string; wrap_digests: WrapDigest[];
  signature_hex: string; ml_dsa87_signature_hex: string; authorization_sha256: string;
}
interface Member { role: 'member' | 'moderator'; devices: Map<string, DeviceCertificate> }
export interface VerifiedManifest {
  authorityIdentity: string; channelId: string; head: ManifestPin | null; joinPolicy: JoinPolicy; enabled: boolean;
  members: Map<string, Member>; revokedDevices: Set<string>; certificates: Map<string, DeviceCertificate>;
  migration: ManifestMigrationOperation | null; legacyRevocations: Map<string, string>;
}

function fail(message: string): never { throw new E2eError(message); }
function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return fail('Invalid manifest object');
  return value as Record<string, unknown>;
}
function exact(value: Record<string, unknown>, keys: string[]): void {
  if (Object.keys(value).length !== keys.length || Object.keys(value).some(key => !keys.includes(key))) fail('Unrecognized manifest fields');
}
function string(value: unknown, max = 256): string {
  if (typeof value !== 'string' || !value.length || value.length > max) return fail('Invalid manifest text');
  return value;
}
function hash(value: unknown): string { const result = string(value, 64); decodeHex32(result); return result; }
function number(value: unknown, minimum = 0): number {
  if (typeof value !== 'number') return fail('Invalid manifest counter');
  return requireSafeInteger(value, minimum);
}
function signature(value: unknown): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{128}$/.test(value)) return fail('Invalid manifest signature encoding');
  return value;
}
function pqSignature(value: unknown): string { strictHex(value, 4627); return value as string; }
function authority(value: unknown): string {
  if (typeof value !== 'string' || !/^annex-server:[0-9a-f]{64}$/.test(value)) return fail('Invalid manifest authority');
  return value;
}
function policy(value: unknown): JoinPolicy {
  if (value !== 'eligible_self_join' && value !== 'moderator_admission') return fail('Unsupported channel admission policy');
  return value;
}
export function canonicalOperation(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalOperation);
  if (value !== null && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonicalOperation((value as Record<string, unknown>)[key])]));
  if (typeof value === 'number') requireSafeInteger(value);
  if (!['string', 'number', 'boolean'].includes(typeof value) && value !== null) fail('Invalid canonical manifest value');
  return value;
}
export function parseManifestOperation(value: unknown): ManifestOperation {
  const item = record(value);
  switch (item.kind) {
    case 'migrate_manifest': {
      exact(item, ['kind', 'legacy_head_seq', 'legacy_head_hash', 'legacy_genesis_hash', 'legacy_records_sha256',
        'join_policy', 'history_policy', 'enabled', 'members', 'revoked_devices', 'trust_epoch', 'issuer_key_id',
        'authority_checkpoint_sha256', 'root_signature_hex']);
      if (item.history_policy !== 'all_members' || typeof item.enabled !== 'boolean'
        || !Array.isArray(item.members) || !item.members.length || item.members.length > 10000
        || !Array.isArray(item.revoked_devices) || item.revoked_devices.length > 100000) return fail('Invalid migration snapshot');
      strictHex(item.root_signature_hex, 34483);
      const members = item.members.map(value => {
        const member = record(value); exact(member, ['pseudonym_id', 'role', 'certificates']);
        const pseudonym_id = hash(member.pseudonym_id);
        if (!['member', 'moderator'].includes(String(member.role)) || !Array.isArray(member.certificates)
          || member.certificates.length > 64) return fail('Invalid migration member');
        const certificates = member.certificates.map(parseDeviceCertificate);
        if (certificates.some((certificate, index) => certificate.pseudonym_id !== pseudonym_id
          || index > 0 && certificates[index - 1].device_id >= certificate.device_id)) return fail('Migration certificates must be uniquely ordered by device');
        return { pseudonym_id, role: member.role as 'member' | 'moderator', certificates };
      });
      if (members.some((member, index) => index > 0 && members[index - 1].pseudonym_id >= member.pseudonym_id)) return fail('Migration members must be uniquely ordered');
      const revoked_devices = item.revoked_devices.map(value => {
        if (!Array.isArray(value) || value.length !== 2) return fail('Invalid migration revocation');
        return value.map(hash) as [string, string];
      });
      if (revoked_devices.some((value, index) => index > 0 &&
        (revoked_devices[index - 1][0] > value[0] || revoked_devices[index - 1][0] === value[0] && revoked_devices[index - 1][1] >= value[1]))) {
        return fail('Migration revocations must be uniquely ordered');
      }
      const operation: ManifestMigrationOperation = { kind: 'migrate_manifest', legacy_head_seq: number(item.legacy_head_seq, 1),
        legacy_head_hash: hash(item.legacy_head_hash), legacy_genesis_hash: hash(item.legacy_genesis_hash),
        legacy_records_sha256: hash(item.legacy_records_sha256), join_policy: policy(item.join_policy), history_policy: 'all_members',
        enabled: item.enabled, members, revoked_devices, trust_epoch: number(item.trust_epoch, 1),
        issuer_key_id: hash(item.issuer_key_id), authority_checkpoint_sha256: hash(item.authority_checkpoint_sha256),
        root_signature_hex: item.root_signature_hex as string };
      if (utf8.encode(JSON.stringify(operation)).length > 16 * 1024 * 1024) return fail('Migration snapshot exceeds its wire bound');
      return operation;
    }
    case 'genesis':
      exact(item, ['kind', 'join_policy', 'history_policy', 'certificate']);
      if (item.history_policy !== 'all_members') return fail('Unsupported channel history policy');
      return { kind: 'genesis', join_policy: policy(item.join_policy), history_policy: 'all_members', certificate: parseDeviceCertificate(item.certificate) };
    case 'join': case 'admit_member': case 'admit_device': case 'recover_device':
      exact(item, ['kind', 'certificate']);
      return { kind: item.kind, certificate: parseDeviceCertificate(item.certificate) };
    case 'leave': exact(item, ['kind']); return { kind: 'leave' };
    case 'remove_member': exact(item, ['kind', 'pseudonym_id']); return { kind: 'remove_member', pseudonym_id: hash(item.pseudonym_id) };
    case 'set_role':
      exact(item, ['kind', 'pseudonym_id', 'role']);
      if (item.role !== 'member' && item.role !== 'moderator') return fail('Invalid manifest member role');
      return { kind: 'set_role', pseudonym_id: hash(item.pseudonym_id), role: item.role };
    case 'revoke_device': exact(item, ['kind', 'device_id']); return { kind: 'revoke_device', device_id: hash(item.device_id) };
    case 'set_policy': exact(item, ['kind', 'join_policy']); return { kind: 'set_policy', join_policy: policy(item.join_policy) };
    case 'set_encryption':
      exact(item, ['kind', 'enabled']);
      if (typeof item.enabled !== 'boolean') return fail('Invalid signed encryption policy');
      return { kind: 'set_encryption', enabled: item.enabled };
    default: return fail('Unsupported manifest operation');
  }
}
export function parseManifestEvent(value: unknown): SignedManifestEvent {
  const item = record(value);
  exact(item, ['version', 'suite', 'authority_identity', 'channel_id', 'seq', 'previous_hash', 'operation',
    'signer_pseudonym_id', 'signer_device_id', 'signer_certificate_sha256', 'signer_trust_epoch', 'event_hash', 'signature_hex', 'ml_dsa87_signature_hex']);
  if (item.version !== 2 || item.suite !== CHANNEL_SUITE) return fail('Unsupported manifest suite');
  const seq = number(item.seq, 1);
  if (seq === 1 && item.previous_hash !== '') return fail('Genesis must not have a predecessor');
  return { version: 2, suite: CHANNEL_SUITE, authority_identity: authority(item.authority_identity), channel_id: string(item.channel_id),
    seq, previous_hash: seq === 1 ? '' : hash(item.previous_hash), operation: parseManifestOperation(item.operation),
    signer_pseudonym_id: hash(item.signer_pseudonym_id), signer_device_id: hash(item.signer_device_id),
    signer_certificate_sha256: hash(item.signer_certificate_sha256), signer_trust_epoch: number(item.signer_trust_epoch, 1),
    event_hash: hash(item.event_hash), signature_hex: signature(item.signature_hex), ml_dsa87_signature_hex: pqSignature(item.ml_dsa87_signature_hex) };
}
export function parseManifestPage(value: unknown): ManifestPage {
  const item = record(value);
  if (item.version !== 2 || !Array.isArray(item.events) || item.events.length > 200) return fail('Invalid manifest history page');
  const head = number(item.head_seq);
  const result: ManifestPage = { version: 2, authority_identity: authority(item.authority_identity), channel_id: string(item.channel_id),
    head_seq: head, head_hash: head === 0 && item.head_hash === '' ? '' : hash(item.head_hash),
    genesis_hash: item.genesis_hash === null ? null : hash(item.genesis_hash),
    head_witness: item.head_witness === null ? null : parseManifestHeadWitness(item.head_witness), events: item.events.map(parseManifestEvent),
    next_after_seq: item.next_after_seq === null ? null : number(item.next_after_seq, 1) };
  if ((head === 0) !== (result.genesis_hash === null) || (head === 0) !== (result.head_witness === null)) return fail('Invalid manifest genesis reference');
  return result;
}
export function parseManifestProjection(value: unknown): ManifestProjection {
  const item = record(value);
  if (item.history_policy !== 'all_members' || typeof item.e2e_enabled !== 'boolean'
    || !Array.isArray(item.members) || item.members.length > 10000
    || !Array.isArray(item.revoked_devices) || item.revoked_devices.length > 100000) return fail('Invalid channel manifest projection');
  const head = number(item.head_seq);
  return { head_seq: head, head_hash: head === 0 && item.head_hash === '' ? '' : hash(item.head_hash),
    genesis_hash: item.genesis_hash === null ? null : hash(item.genesis_hash), join_policy: policy(item.join_policy), history_policy: 'all_members',
    e2e_enabled: item.e2e_enabled, revoked_devices: item.revoked_devices.map(value => {
      if (!Array.isArray(value) || value.length !== 2) return fail('Invalid revoked device tuple');
      return [hash(value[0]), hash(value[1])] as [string, string];
    }).sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1])),
    members: item.members.map(value => {
      const member = record(value);
      if (!Array.isArray(member.devices) || member.devices.length > 10000 || (member.role !== 'member' && member.role !== 'moderator')) return fail('Invalid manifest member');
      return { pseudonym_id: hash(member.pseudonym_id), role: member.role as 'member' | 'moderator', devices: member.devices.map(value => {
        const device = record(value); return { device_id: hash(device.device_id), certificate_sha256: hash(device.certificate_sha256) };
      }).sort((a, b) => a.device_id.localeCompare(b.device_id)) };
    }).sort((a, b) => a.pseudonym_id.localeCompare(b.pseudonym_id)) };
}
export function parseWrapAuthorization(value: unknown): WrapAuthorizationReceipt {
  const item = record(value);
  exact(item, ['version', 'suite', 'authority_identity', 'channel_id', 'sender_pseudonym_id', 'sender_device_id',
    'sender_certificate_sha256', 'sender_trust_epoch', 'manifest_seq', 'manifest_hash', 'operation', 'expected_revision',
    'epoch', 'key_id', 'wrap_digests', 'signature_hex', 'ml_dsa87_signature_hex', 'authorization_sha256']);
  if (item.version !== 2 || item.suite !== CHANNEL_SUITE || !['commit_epoch', 'commit_migration_epoch', 'admit_devices', 'admit_history_devices', 'admit_legacy_devices'].includes(String(item.operation))
    || !Array.isArray(item.wrap_digests) || item.wrap_digests.length < 1 || item.wrap_digests.length > 10000) return fail('Invalid key authorization receipt');
  return { version: 2, suite: CHANNEL_SUITE, authority_identity: authority(item.authority_identity), channel_id: string(item.channel_id),
    sender_pseudonym_id: hash(item.sender_pseudonym_id), sender_device_id: hash(item.sender_device_id), sender_certificate_sha256: hash(item.sender_certificate_sha256), sender_trust_epoch: number(item.sender_trust_epoch, 1),
    manifest_seq: number(item.manifest_seq, 1), manifest_hash: hash(item.manifest_hash), operation: item.operation as ChannelWrapCommit['operation'],
    expected_revision: number(item.expected_revision), epoch: number(item.epoch, 1), key_id: hash(item.key_id),
    wrap_digests: item.wrap_digests.map(value => {
      if (!Array.isArray(value) || value.length !== 4) return fail('Invalid key authorization tuple');
      return value.map(hash) as WrapDigest;
    }), signature_hex: signature(item.signature_hex), ml_dsa87_signature_hex: pqSignature(item.ml_dsa87_signature_hex), authorization_sha256: hash(item.authorization_sha256) };
}
export function manifestSigningInput(event: Omit<SignedManifestEvent, 'event_hash' | 'signature_hex' | 'ml_dsa87_signature_hex'>): Uint8Array {
  return utf8.encode(JSON.stringify(['annex-channel-manifest-v2', 2, event.suite, event.authority_identity, event.channel_id,
    event.seq, event.previous_hash, canonicalOperation(event.operation), event.signer_pseudonym_id,
    event.signer_device_id, event.signer_certificate_sha256, event.signer_trust_epoch]));
}
export function signManifestEvent(
  base: Pick<SignedManifestEvent, 'authority_identity' | 'channel_id' | 'seq' | 'previous_hash' | 'operation'>,
  certificate: DeviceCertificate, secret: Uint8Array, mlDsaSecret: Uint8Array,
): SignedManifestEvent {
  if (toHex(ed25519.getPublicKey(secret)) !== certificate.ed25519_pub_hex) return fail('Manifest signer does not own its certificate');
  const event = { version: 2 as const, suite: CHANNEL_SUITE, ...base, signer_pseudonym_id: certificate.pseudonym_id,
    signer_device_id: certificate.device_id, signer_certificate_sha256: certificateDigest(certificate), signer_trust_epoch: certificate.trust_epoch };
  const input = manifestSigningInput(event);
  const signed = parseManifestEvent({ ...event, event_hash: toHex(sha256(input)), signature_hex: toHex(ed25519.sign(input, secret)),
    ml_dsa87_signature_hex: toHex(ml_dsa87.sign(input, mlDsaSecret)) });
  verifySignature(input, signed.signature_hex, signed.ml_dsa87_signature_hex, certificate);
  return signed;
}
function verifySignature(input: Uint8Array, encoded: string, pqEncoded: string, certificate: DeviceCertificate): void {
  if (!verifyDual(concatBytes(strictHex(certificate.ed25519_pub_hex, 32), strictHex(certificate.ml_dsa87_pub_hex, 2592)),
    input, concatBytes(strictHex(encoded, 64), strictHex(pqEncoded, 4627)))) fail('Both member signatures are required');
}
export function emptyManifest(authorityIdentity: string, channelId: string): VerifiedManifest {
  return { authorityIdentity: authority(authorityIdentity), channelId: string(channelId), head: null,
    joinPolicy: 'moderator_admission', enabled: false, members: new Map(), revokedDevices: new Set(), certificates: new Map(),
    migration: null, legacyRevocations: new Map() };
}
function cloneManifest(previous: VerifiedManifest): VerifiedManifest {
  return { ...previous, members: new Map([...previous.members].map(([id, member]) => [id, { ...member, devices: new Map(member.devices) }])),
    revokedDevices: new Set(previous.revokedDevices), certificates: new Map(previous.certificates), legacyRevocations: new Map(previous.legacyRevocations) };
}
function protectLastModerator(state: VerifiedManifest, pseudonym: string): void {
  if (state.members.get(pseudonym)?.role === 'moderator' && state.members.size > 1
    && [...state.members.values()].filter(member => member.role === 'moderator').length === 1) fail('The last channel moderator cannot be removed');
}

/** Purely reconstructs authorization from member-signed history; no server projection is trusted. */
export async function applyManifestEvent(previous: VerifiedManifest, value: unknown, witnessedHead?: VerifiedManifestHead): Promise<VerifiedManifest> {
  const event = parseManifestEvent(value);
  if (event.authority_identity !== previous.authorityIdentity || event.channel_id !== previous.channelId
    || event.seq !== (previous.head?.seq ?? 0) + 1 || event.previous_hash !== (previous.head?.hash ?? '')) fail('Manifest ancestry or channel binding does not match');
  const input = manifestSigningInput(event);
  if (toHex(sha256(input)) !== event.event_hash) fail('Manifest event digest is invalid');
  const operation = event.operation;
  const verifyCertificate = (certificate: DeviceCertificate) => {
    const expected = { serverIdentity: certificate.server_identity, pseudonym: certificate.pseudonym_id,
      deviceId: certificate.device_id, publicKeyHex: certificate.x25519_pub_hex, mlKemPublicKeyHex: certificate.ml_kem768_pub_hex };
    return witnessedHead ? verifyHistoricalDeviceCertificate(certificate, expected, { head: witnessedHead,
      authorityIdentity: event.authority_identity, channelId: event.channel_id, seq: event.seq }) : verifyDeviceCertificate(certificate, expected);
  };
  const certificate = 'certificate' in operation ? operation.certificate : null;
  if (certificate) {
    // A federated participant keeps its origin registry identity. Channel
    // authority is established separately by the signed admission lineage.
    await verifyCertificate(certificate);
    if (previous.revokedDevices.has(certificate.device_id)) fail('A revoked encryption device cannot be readmitted');
    if (certificate.previous_certificate_sha256 !== null) {
      const predecessor = previous.certificates.get(certificate.previous_certificate_sha256);
      if (!predecessor || predecessor.pseudonym_id !== certificate.pseudonym_id
        || predecessor.generation + 1 !== certificate.generation) fail('Certificate replacement lineage is not established');
    }
  }
  if (operation.kind === 'migrate_manifest') {
    if (previous.head || previous.members.size || event.seq !== 1) fail('A migration snapshot must start its own explicit current chain');
    await verifyManifestMigration(operation, event.authority_identity, event.channel_id, witnessedHead);
    for (const member of operation.members) for (const device of member.certificates) await verifyCertificate(device);
  }
  const selfCertified = operation.kind === 'genesis' || operation.kind === 'join' || operation.kind === 'recover_device';
  const signerMember = previous.members.get(event.signer_pseudonym_id);
  const migrationSigner = operation.kind === 'migrate_manifest'
    ? operation.members.find(member => member.pseudonym_id === event.signer_pseudonym_id && member.role === 'moderator')
      ?.certificates.find(device => device.device_id === event.signer_device_id) : undefined;
  const signer = migrationSigner ?? (selfCertified ? certificate : signerMember?.devices.get(event.signer_device_id));
  if (!signer || signer.pseudonym_id !== event.signer_pseudonym_id || signer.device_id !== event.signer_device_id
    || certificateDigest(signer) !== event.signer_certificate_sha256 || signer.trust_epoch !== event.signer_trust_epoch) fail('Manifest signer is not an authorized device');
  await verifyCertificate(signer);
  verifySignature(input, event.signature_hex, event.ml_dsa87_signature_hex, signer);
  const state = cloneManifest(previous);
  const needModerator = () => { if (signerMember?.role !== 'moderator') fail('This action requires an authorized channel moderator'); };
  switch (operation.kind) {
    case 'migrate_manifest':
      state.migration = operation; state.joinPolicy = operation.join_policy; state.enabled = operation.enabled;
      state.members = new Map(operation.members.map(member => [member.pseudonym_id,
        { role: member.role, devices: new Map(member.certificates.map(certificate => [certificate.device_id, certificate])) }]));
      for (const member of operation.members) for (const device of member.certificates) state.certificates.set(certificateDigest(device), device);
      for (const [pid, id] of operation.revoked_devices) {
        if (state.legacyRevocations.has(id) || [...state.members.values()].some(member => member.devices.has(id))) fail('Migration revocation conflicts with a current device');
        state.revokedDevices.add(id); state.legacyRevocations.set(id, pid);
      }
      break;
    case 'genesis':
      if (previous.head || state.members.size) fail('A channel cannot replace its genesis');
      state.joinPolicy = operation.join_policy;
      state.enabled = true;
      state.members.set(signer.pseudonym_id, { role: 'moderator', devices: new Map([[signer.device_id, signer]]) });
      break;
    case 'join':
      if (!previous.head || previous.joinPolicy !== 'eligible_self_join' || signerMember) fail('This channel does not authorize self-admission');
      state.members.set(signer.pseudonym_id, { role: state.members.size === 0 ? 'moderator' : 'member', devices: new Map([[signer.device_id, signer]]) });
      break;
    case 'admit_member':
      needModerator();
      if (state.members.has(operation.certificate.pseudonym_id)) fail('The identity is already a channel member');
      state.members.set(operation.certificate.pseudonym_id, { role: 'member', devices: new Map([[operation.certificate.device_id, operation.certificate]]) });
      break;
    case 'leave': protectLastModerator(state, signer.pseudonym_id); state.members.delete(signer.pseudonym_id); break;
    case 'remove_member':
      needModerator();
      if (operation.pseudonym_id === signer.pseudonym_id || !state.members.has(operation.pseudonym_id)) fail('Invalid member removal');
      protectLastModerator(state, operation.pseudonym_id); state.members.delete(operation.pseudonym_id); break;
    case 'set_role': {
      needModerator();
      const member = state.members.get(operation.pseudonym_id);
      if (!member) return fail('Role target is not a channel member');
      if (operation.role === 'member') protectLastModerator(state, operation.pseudonym_id);
      member.role = operation.role; break;
    }
    case 'admit_device': {
      const member = state.members.get(signer.pseudonym_id);
      if (!member || operation.certificate.pseudonym_id !== signer.pseudonym_id) fail('A device can only admit its own identity');
      member!.devices.set(operation.certificate.device_id, operation.certificate); break;
    }
    case 'recover_device': {
      const member = state.members.get(signer.pseudonym_id);
      if (!member || member.devices.has(signer.device_id)) fail('Identity recovery requires a new device of an existing member');
      for (const id of member.devices.keys()) state.revokedDevices.add(id);
      member.devices = new Map([[signer.device_id, signer]]); break;
    }
    case 'revoke_device': {
      const member = state.members.get(signer.pseudonym_id);
      if (!member?.devices.has(operation.device_id)) fail('A device may only revoke a device of its own identity');
      member!.devices.delete(operation.device_id); state.revokedDevices.add(operation.device_id); break;
    }
    case 'set_policy': needModerator(); state.joinPolicy = operation.join_policy; break;
    case 'set_encryption': needModerator(); state.enabled = operation.enabled; break;
  }
  if (state.members.size > 0 && ![...state.members.values()].some(member => member.role === 'moderator')) {
    fail('An encrypted channel must retain an authorized moderator');
  }
  if (state.members.size === 0 && state.joinPolicy !== 'eligible_self_join') {
    fail('The final moderator must allow eligible self-join before leaving an empty channel');
  }
  if (certificate) state.certificates.set(certificateDigest(certificate), certificate);
  state.head = { seq: event.seq, hash: event.event_hash, genesisHash: previous.head?.genesisHash ?? event.event_hash };
  return state;
}

export function manifestProjection(state: VerifiedManifest): ManifestProjection {
  return { head_seq: state.head?.seq ?? 0, head_hash: state.head?.hash ?? '', genesis_hash: state.head?.genesisHash ?? null,
    join_policy: state.joinPolicy, history_policy: 'all_members', e2e_enabled: state.enabled,
    revoked_devices: [...state.revokedDevices].map(device_id => {
      const cert = [...state.certificates.values()].find(value => value.device_id === device_id);
      const pseudonym = cert?.pseudonym_id ?? state.legacyRevocations.get(device_id);
      if (!pseudonym) return fail('A revoked device has no established owner');
      return [pseudonym, device_id] as [string, string];
    }).sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1])), members: [...state.members].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
      .map(([pseudonym_id, member]) => ({ pseudonym_id, role: member.role, devices: [...member.devices].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
        .map(([device_id, cert]) => ({ device_id, certificate_sha256: certificateDigest(cert) })) })) };
}
export function checkManifestPin(pin: ManifestPin | null, history: Map<number, VerifiedManifest>, final: VerifiedManifest): void {
  if (!pin) return;
  const previous = history.get(pin.seq)?.head;
  if (!final.head || final.head.seq < pin.seq || !previous || previous.hash !== pin.hash || previous.genesisHash !== pin.genesisHash) {
    fail('The channel manifest rolled back or conflicts with the previously trusted history');
  }
}
export function checkManifestRecipient(state: VerifiedManifest, recipient: MemberDeviceKey): string {
  const certificate = state.members.get(recipient.pseudonym_id)?.devices.get(recipient.device_id);
  if (!certificate || recipient.device_certificate === null || certificate.x25519_pub_hex !== recipient.x25519_pub_hex
    || certificate.ml_kem768_pub_hex !== recipient.ml_kem768_pub_hex
    || certificateDigest(certificate) !== certificateDigest(recipient.device_certificate)) fail('The server supplied a recipient outside the verified channel manifest');
  return certificateDigest(certificate);
}
export function wrapSigningInput(receipt: Omit<WrapAuthorizationReceipt, 'signature_hex' | 'ml_dsa87_signature_hex' | 'authorization_sha256'>): Uint8Array {
  return utf8.encode(JSON.stringify(['annex-channel-key-authorization-v2', receipt.version, receipt.suite,
    receipt.authority_identity, receipt.channel_id, receipt.sender_pseudonym_id, receipt.sender_device_id,
    receipt.sender_certificate_sha256, receipt.sender_trust_epoch, receipt.manifest_seq, receipt.manifest_hash,
    receipt.operation, receipt.expected_revision, receipt.epoch, receipt.key_id, receipt.wrap_digests]));
}
export function wrapAuthorizationDigest(receipt: WrapAuthorizationReceipt): string {
  return toHex(sha256(utf8.encode(JSON.stringify(['annex-channel-key-authorization-digest-v2',
    toHex(sha256(wrapSigningInput(receipt))), receipt.signature_hex, receipt.ml_dsa87_signature_hex]))));
}
function digestOrder(a: WrapDigest, b: WrapDigest): number { return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0; }
export function signWrapAuthorization(
  state: VerifiedManifest, request: ChannelWrapCommit, recipients: MemberDeviceKey[], certificate: DeviceCertificate,
  secret: Uint8Array, mlDsaSecret: Uint8Array,
): WrapAuthorizationReceipt {
  assertManifestCurrent(state, true);
  if (!state.head || request.sender_device_id !== certificate.device_id
    || certificateDigest(state.members.get(certificate.pseudonym_id)?.devices.get(certificate.device_id) ?? certificate) !== certificateDigest(certificate)
    || !state.members.get(certificate.pseudonym_id)?.devices.has(certificate.device_id)
    || toHex(ed25519.getPublicKey(secret)) !== certificate.ed25519_pub_hex) return fail('This device is not an authorized key distributor');
  const tuples = request.wraps.map((wrap): WrapDigest => {
    const recipient = recipients.find(value => value.pseudonym_id === wrap.recipient_pseudonym_id && value.device_id === wrap.recipient_device_id);
    if (!recipient) return fail('Key wrap recipient is absent from the captured directory');
    return [recipient.pseudonym_id, recipient.device_id, checkManifestRecipient(state, recipient), toHex(sha256(decodeCanonicalBase64(wrap.wrapped_key_b64, 3072)))];
  }).sort(digestOrder);
  if (tuples.some((value, index) => index > 0 && digestOrder(tuples[index - 1], value) === 0)) fail('Duplicate key wrap recipient');
  const receipt: WrapAuthorizationReceipt = { version: 2, suite: CHANNEL_SUITE,
    authority_identity: state.authorityIdentity, channel_id: state.channelId,
    sender_pseudonym_id: certificate.pseudonym_id, sender_device_id: certificate.device_id,
    sender_certificate_sha256: certificateDigest(certificate), sender_trust_epoch: certificate.trust_epoch,
    manifest_seq: state.head.seq, manifest_hash: state.head.hash, operation: request.operation,
    expected_revision: request.expected_revision, epoch: request.epoch, key_id: request.key_id, wrap_digests: tuples,
    signature_hex: '', ml_dsa87_signature_hex: '', authorization_sha256: '' };
  const input = wrapSigningInput(receipt);
  receipt.signature_hex = toHex(ed25519.sign(input, secret));
  receipt.ml_dsa87_signature_hex = toHex(ml_dsa87.sign(input, mlDsaSecret));
  receipt.authorization_sha256 = wrapAuthorizationDigest(receipt);
  verifySignature(input, receipt.signature_hex, receipt.ml_dsa87_signature_hex, certificate);
  assertManifestCurrent(state, true);
  return parseWrapAuthorization(receipt);
}
export function verifyWrapAuthorization(receipt: WrapAuthorizationReceipt, state: VerifiedManifest, wrap: ChannelWrapUpload, epoch: number, keyId: string): void {
  assertManifestCurrent(state);
  if (receipt.version !== 2 || receipt.suite !== CHANNEL_SUITE || receipt.authority_identity !== state.authorityIdentity || receipt.channel_id !== state.channelId
    || receipt.manifest_seq !== state.head?.seq || receipt.manifest_hash !== state.head.hash
    || receipt.epoch !== epoch || receipt.key_id !== keyId) fail('Key authorization is bound to another channel, epoch or manifest');
  number(receipt.expected_revision); number(receipt.epoch, 1); hash(receipt.key_id); signature(receipt.signature_hex);
  if (!['commit_epoch', 'commit_migration_epoch', 'admit_devices', 'admit_history_devices', 'admit_legacy_devices'].includes(receipt.operation)) fail('Unknown key authorization operation');
  const signer = state.members.get(receipt.sender_pseudonym_id)?.devices.get(receipt.sender_device_id);
  if (!signer || signer.trust_epoch !== receipt.sender_trust_epoch || certificateDigest(signer) !== receipt.sender_certificate_sha256) fail('Key authorization signer was not admitted at this manifest');
  if (!Array.isArray(receipt.wrap_digests) || !receipt.wrap_digests.length || receipt.wrap_digests.length > 10000) fail('Invalid key authorization recipients');
  for (const [index, tuple] of receipt.wrap_digests.entries()) {
    if (!Array.isArray(tuple) || tuple.length !== 4) fail('Malformed key authorization tuple');
    tuple.forEach(hash);
    if (index > 0 && digestOrder(receipt.wrap_digests[index - 1], tuple) >= 0) fail('Key authorization recipients are not uniquely ordered');
    const recipient = state.members.get(tuple[0])?.devices.get(tuple[1]);
    if (!recipient || certificateDigest(recipient) !== tuple[2]) fail('Key authorization includes an unauthorized recipient');
  }
  const matched = receipt.wrap_digests.find(tuple => tuple[0] === wrap.recipient_pseudonym_id && tuple[1] === wrap.recipient_device_id);
  if (!matched || matched[3] !== toHex(sha256(decodeCanonicalBase64(wrap.wrapped_key_b64, 3072)))) fail('Key wrap bytes do not match their signed authorization');
  const input = wrapSigningInput(receipt);
  if (wrapAuthorizationDigest(receipt) !== receipt.authorization_sha256) fail('Key authorization digest is invalid');
  verifySignature(input, receipt.signature_hex, receipt.ml_dsa87_signature_hex, signer);
  assertManifestCurrent(state);
}

const witnessed = new WeakMap<VerifiedManifest, { head: VerifiedManifestHead; snapshot: string }>();
function manifestSnapshot(value: VerifiedManifest): string {
  return toHex(sha256(utf8.encode(JSON.stringify([value.authorityIdentity, value.channelId, manifestProjection(value), value.migration,
    [...value.certificates].map(([hash, certificate]) => [hash, certificateDigest(certificate)]).sort(),
    [...value.members].map(([pid, member]) => [pid, [...member.devices].map(([id, cert]) => [id, certificateDigest(cert)]).sort()]).sort()]))));
}
/** Called only once every signed ancestor has reached the exact advertised current head. */
export function bindManifestHead(history: Map<number, VerifiedManifest>, final: VerifiedManifest, head: VerifiedManifestHead): void {
  requireVerifiedManifestHead(head);
  const witness = head.witness;
  if (final.authorityIdentity !== witness.authority_identity || final.channelId !== witness.channel_id
    || final.head?.seq !== witness.head_seq || final.head.hash !== witness.head_hash
    || final.head.genesisHash !== witness.genesis_hash || history.get(final.head.seq) !== final) fail('Witnessed manifest reconstruction is incomplete');
  for (const state of history.values()) if (state.head) {
    requireVerifiedManifestHead(head, { authorityIdentity: state.authorityIdentity, channelId: state.channelId, seq: state.head.seq });
    witnessed.set(state, { head, snapshot: manifestSnapshot(state) });
  }
}
export function currentManifestWitness(state: VerifiedManifest): VerifiedManifestHead {
  assertManifestCurrent(state, true);
  return witnessed.get(state)!.head;
}
export function assertManifestCurrent(state: VerifiedManifest, latest = false): void {
  const evidence = witnessed.get(state);
  if (!evidence || !state.head || evidence.snapshot !== manifestSnapshot(state)) fail('The manifest has no unchanged current authority witness');
  requireVerifiedManifestHead(evidence.head, { authorityIdentity: state.authorityIdentity, channelId: state.channelId, seq: state.head.seq });
  if (latest && (state.head.seq !== evidence.head.witness.head_seq || state.head.hash !== evidence.head.witness.head_hash)) fail('A current operation cannot use a historical manifest');
}

export function manifestMigrationInput(operation: ManifestMigrationOperation, authorityIdentity: string, channelId: string): Uint8Array {
  return utf8.encode(JSON.stringify(['annex-channel-manifest-migration-v3', 3, CHANNEL_SUITE, authorityIdentity, channelId,
    operation.legacy_head_seq, operation.legacy_head_hash, operation.legacy_genesis_hash, operation.legacy_records_sha256,
    canonicalOperation({ join_policy: operation.join_policy, history_policy: operation.history_policy, enabled: operation.enabled,
      members: operation.members, revoked_devices: operation.revoked_devices }),
    operation.trust_epoch, operation.issuer_key_id, operation.authority_checkpoint_sha256]));
}
async function verifyManifestMigration(operation: ManifestMigrationOperation, authorityIdentity: string, channelId: string,
  witnessedHead?: VerifiedManifestHead): Promise<void> {
  let authority = await currentDeviceAuthority(authorityIdentity);
  if (operation.trust_epoch > authority.trust_epoch) authority = await refreshDeviceAuthority(authorityIdentity);
  if (witnessedHead) requireVerifiedManifestHead(witnessedHead, { authorityIdentity, channelId, seq: 1 });
  const checkpoint = authority.authority.checkpoints.find(value => value.trust_epoch === operation.trust_epoch);
  if (!checkpoint || checkpoint.issuer_key_id !== operation.issuer_key_id || checkpoint.audience !== authorityIdentity
    || deviceAuthorityCheckpointDigest(checkpoint) !== operation.authority_checkpoint_sha256
    || !checkpoint.authorized_purposes.includes('annex-channel-authority')
    || !authority.authority.checkpoints.at(-1)!.authorized_purposes.includes('annex-channel-authority')
    || !witnessedHead && operation.trust_epoch !== authority.trust_epoch) fail('Migration approval is outside the independently installed authority');
  let root = strictHex(authority.root_public_hex, 2688);
  for (const retained of authority.authority.checkpoints) {
    if (retained.trust_epoch > operation.trust_epoch) break;
    if (retained.next_root_public_hex !== null) root = strictHex(retained.next_root_public_hex, 2688);
  }
  if (!verifyTriple(root, manifestMigrationInput(operation, authorityIdentity, channelId), strictHex(operation.root_signature_hex, 34483))) {
    fail('Migration requires independent classical, ML-DSA and SLH-DSA root approval');
  }
  assertDeviceAuthorityCurrent(authority);
  if (witnessedHead) requireVerifiedManifestHead(witnessedHead, { authorityIdentity, channelId, seq: 1 });
}
export function requireManifestMigrationPin(previous: ManifestPin, final: VerifiedManifest): ManifestMigrationOperation {
  assertManifestCurrent(final, true);
  const migration = final.migration;
  if (!migration || !final.head || previous.genesisHash !== migration.legacy_genesis_hash
    || previous.seq > migration.legacy_head_seq
    || previous.seq === migration.legacy_head_seq && previous.hash !== migration.legacy_head_hash
    || previous.genesisHash === final.head.genesisHash) fail('Migration does not bind the previously trusted channel');
  return migration;
}
