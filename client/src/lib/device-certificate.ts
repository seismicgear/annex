/** Device possession and independent issuer admission; channel membership remains a separate lineage. */
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { shippedProofDescriptor } from './membership-verification-core';
import { E2eError, toHex, utf8 } from './e2e';
import { decodeHex32, deviceIdForPublicKey, requireSafeInteger } from './e2e-v2';
import { currentDeviceAuthority, refreshDeviceAuthority, assertDeviceAuthorityCurrent,
  deviceAuthorityCheckpointDigest, strictHex, verifyDual, type CurrentDeviceAuthority,
  type DeviceAuthorityChain } from './device-authority';
import { requireVerifiedManifestHead, type VerifiedManifestHead } from './manifest-head';
import { verifyMembershipProof } from './membership-verification';
import { BN254_FR, MAX_PROOF_WIRE_BYTES, validateProofDescriptor, validateProofWire,
  type ProofDescriptor, type MembershipStarkProof } from './membership-verification-input';
import { computeTopicHashV2, computeTopicNullifierV2, generateMembershipProofV2, type MembershipProofInput } from './zk';

export const DEVICE_CERTIFICATE_SUITE = 'x25519+ml-kem768/ed25519+ml-dsa87' as const;
export interface DeviceProofReference extends ProofDescriptor { sha256: string }
export interface DeviceCertificate {
  version: 2; suite: typeof DEVICE_CERTIFICATE_SUITE; server_identity: string; tenant: string;
  audience: string; purpose: 'annex-device-ownership'; trust_epoch: number; issuer_key_id: string;
  authority_checkpoint_sha256: string; topic: string; pseudonym_id: string; device_id: string;
  x25519_pub_hex: string; ml_kem768_pub_hex: string; ed25519_pub_hex: string; ml_dsa87_pub_hex: string;
  root_hex: string; commitment_hex: string; nullifier_hex: string; generation: number;
  previous_certificate_sha256: string | null; proof: DeviceProofReference; public_signals: string[];
  signature_hex: string; ml_dsa87_signature_hex: string; issuer_signature_hex: string;
}
export interface CertificateContext {
  version: 2; server_identity: string; server_ed25519_pub_hex: string; topic: string;
  commitment_hex: string; nullifier_hex: string; trust_epoch: number; issuer_key_id: string;
  authority_checkpoint_sha256: string; verifier: ProofDescriptor; root_public_hex: string;
  authority: DeviceAuthorityChain; signature_hex: string;
}
export type CertificateBody = Omit<DeviceCertificate, 'proof' | 'public_signals' |
  'signature_hex' | 'ml_dsa87_signature_hex' | 'issuer_signature_hex'>;
export interface PreparedDeviceCertificate { certificate: DeviceCertificate; membershipProof: MembershipStarkProof }
export interface DeviceProofRequest extends DeviceProofReference { server_identity: string }
export type DeviceProofSource = (reference: DeviceProofRequest) => Promise<string>;

const bodyKeys = ['version', 'suite', 'server_identity', 'tenant', 'audience', 'purpose', 'trust_epoch',
  'issuer_key_id', 'authority_checkpoint_sha256', 'topic', 'pseudonym_id', 'device_id', 'x25519_pub_hex',
  'ml_kem768_pub_hex', 'ed25519_pub_hex', 'ml_dsa87_pub_hex', 'root_hex', 'commitment_hex', 'nullifier_hex',
  'generation', 'previous_certificate_sha256'];
const descriptorKeys = ['protocol', 'suite', 'circuit', 'program_sha256'];
function exact(value: unknown, keys: string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).length !== keys.length || Object.keys(value).some(key => !keys.includes(key))) {
    throw new E2eError('Malformed device certificate');
  }
  return value as Record<string, unknown>;
}
function text(value: unknown, maximum: number): string {
  if (typeof value !== 'string' || !value.length || value.length > maximum || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new E2eError('Invalid certificate text');
  }
  return value;
}
function hex(value: unknown, length = 32): string { strictHex(value, length); return value as string; }
function integer(value: unknown): number {
  if (typeof value !== 'number') throw new E2eError('Invalid certificate counter');
  return requireSafeInteger(value, 1);
}
function field(value: unknown): string {
  const result = hex(value);
  if (BigInt('0x' + result) >= BN254_FR) throw new E2eError('Certificate scalar is outside the field');
  return result;
}
function identity(value: unknown): string {
  if (typeof value !== 'string' || !/^annex-server:[0-9a-f]{64}$/.test(value)) throw new E2eError('Invalid certificate issuer identity');
  return value;
}
const canonical = (value: unknown): Uint8Array => utf8.encode(JSON.stringify(value));
const digest = (value: Uint8Array): string => toHex(sha256(value));
function frozen<T>(value: T): T {
  if (value && typeof value === 'object') { for (const entry of Object.values(value)) frozen(entry); Object.freeze(value); }
  return value;
}
/** The packaged descriptor is generated from the actual maintained proof program. */
export function membershipVerifierDescriptor(): ProofDescriptor {
  const descriptor = shippedProofDescriptor('membership_v2');
  exact(descriptor, descriptorKeys); validateProofDescriptor(descriptor);
  if (descriptor.circuit !== 'membership_v2') throw new E2eError('Invalid shipped membership relation');
  return frozen({ ...descriptor });
}
function parseDescriptor(value: unknown): ProofDescriptor {
  exact(value, descriptorKeys); validateProofDescriptor(value);
  const expected = membershipVerifierDescriptor();
  if (descriptorKeys.some(key => value[key as keyof ProofDescriptor] !== expected[key as keyof ProofDescriptor])) {
    throw new E2eError('The proof descriptor differs from this application');
  }
  return { ...value };
}
function proofReference(value: unknown): DeviceProofReference {
  const item = exact(value, [...descriptorKeys, 'sha256']);
  return { ...parseDescriptor(Object.fromEntries(descriptorKeys.map(key => [key, item[key]]))), sha256: hex(item.sha256) };
}
function parse(value: unknown, draft: boolean): DeviceCertificate {
  const item = exact(value, [...bodyKeys, 'proof', 'public_signals', 'signature_hex', 'ml_dsa87_signature_hex', 'issuer_signature_hex']);
  if (item.version !== 2 || item.suite !== DEVICE_CERTIFICATE_SUITE || item.purpose !== 'annex-device-ownership') {
    throw new E2eError('Unsupported device certificate suite');
  }
  const server = identity(item.server_identity), generation = integer(item.generation);
  if (item.audience !== server || (generation === 1) !== (item.previous_certificate_sha256 === null)
    || !Array.isArray(item.public_signals) || item.public_signals.length !== 5) throw new E2eError('Invalid certificate scope or lineage');
  const certificate: DeviceCertificate = {
    version: 2, suite: DEVICE_CERTIFICATE_SUITE, server_identity: server, tenant: text(item.tenant, 256),
    audience: server, purpose: 'annex-device-ownership', trust_epoch: integer(item.trust_epoch),
    issuer_key_id: hex(item.issuer_key_id), authority_checkpoint_sha256: hex(item.authority_checkpoint_sha256),
    topic: text(item.topic, 2048), pseudonym_id: hex(item.pseudonym_id), device_id: hex(item.device_id),
    x25519_pub_hex: hex(item.x25519_pub_hex), ml_kem768_pub_hex: hex(item.ml_kem768_pub_hex, 1184),
    ed25519_pub_hex: hex(item.ed25519_pub_hex), ml_dsa87_pub_hex: hex(item.ml_dsa87_pub_hex, 2592),
    root_hex: field(item.root_hex), commitment_hex: field(item.commitment_hex), nullifier_hex: field(item.nullifier_hex),
    generation, previous_certificate_sha256: item.previous_certificate_sha256 === null ? null : hex(item.previous_certificate_sha256),
    proof: proofReference(item.proof), public_signals: item.public_signals.map(field),
    signature_hex: hex(item.signature_hex, 64), ml_dsa87_signature_hex: hex(item.ml_dsa87_signature_hex, 4627),
    issuer_signature_hex: draft && item.issuer_signature_hex === '' ? '' : hex(item.issuer_signature_hex, 4691),
  };
  if (canonical(certificate).length > 64 * 1024) throw new E2eError('Device certificate exceeds its wire bound');
  return frozen(certificate);
}
export function parseDeviceCertificate(value: unknown): DeviceCertificate { return parse(value, false); }
export function certificateBodyBytes(c: CertificateBody): Uint8Array {
  return canonical(['annex-device-certificate-v2', c.version, c.suite, c.server_identity, c.tenant, c.audience,
    c.purpose, c.trust_epoch, c.issuer_key_id, c.authority_checkpoint_sha256, c.topic, c.pseudonym_id, c.device_id,
    c.x25519_pub_hex, c.ml_kem768_pub_hex, c.ed25519_pub_hex, c.ml_dsa87_pub_hex, c.root_hex,
    c.commitment_hex, c.nullifier_hex, c.generation, c.previous_certificate_sha256]);
}
export function certificateBodyDigest(certificate: CertificateBody): string { return digest(certificateBodyBytes(certificate)); }
export function certificateDigest(c: DeviceCertificate): string {
  return digest(canonical(['annex-device-certificate-digest-v2', certificateBodyDigest(c), c.proof.sha256,
    c.signature_hex, c.ml_dsa87_signature_hex, c.issuer_signature_hex]));
}
export function certificateChallenge(certificate: CertificateBody): string {
  return (BigInt('0x' + certificateBodyDigest(certificate)) % BN254_FR).toString(16).padStart(64, '0');
}
export function certificatePossessionPayload(c: Pick<DeviceCertificate, keyof CertificateBody | 'proof'>): Uint8Array {
  return canonical(['annex-device-possession-v2', certificateBodyDigest(c), c.proof.sha256]);
}
export function certificateIssuancePayload(c: DeviceCertificate): Uint8Array {
  return canonical(['annex-device-issuance-v2', certificateBodyDigest(c), c.proof.sha256, c.signature_hex, c.ml_dsa87_signature_hex]);
}
export function deviceProofDigest(proof: MembershipStarkProof): string {
  validateProofWire(proof);
  return digest(canonical(['annex-device-membership-proof-v3', proof.protocol, proof.suite, proof.circuit, proof.program_sha256, proof.proof]));
}
export function parseCertificateContext(value: unknown): CertificateContext {
  const item = exact(value, ['version', 'server_identity', 'server_ed25519_pub_hex', 'topic', 'commitment_hex',
    'nullifier_hex', 'trust_epoch', 'issuer_key_id', 'authority_checkpoint_sha256', 'verifier', 'root_public_hex', 'authority', 'signature_hex']);
  const publicKey = hex(item.server_ed25519_pub_hex), server = 'annex-server:' + digest(decodeHex32(publicKey));
  if (item.version !== 2 || item.server_identity !== server) throw new E2eError('Server routing identity does not match its context');
  exact(item.authority, ['version', 'checkpoints']);
  const authority = item.authority as unknown as DeviceAuthorityChain;
  if (authority.version !== 2 || !Array.isArray(authority.checkpoints) || !authority.checkpoints.length
    || authority.checkpoints.length > 64) throw new E2eError('Invalid authority evidence');
  return frozen({ version: 2, server_identity: server, server_ed25519_pub_hex: publicKey, topic: text(item.topic, 2048),
    commitment_hex: field(item.commitment_hex), nullifier_hex: field(item.nullifier_hex),
    trust_epoch: integer(item.trust_epoch), issuer_key_id: hex(item.issuer_key_id),
    authority_checkpoint_sha256: hex(item.authority_checkpoint_sha256), verifier: parseDescriptor(item.verifier),
    root_public_hex: hex(item.root_public_hex, 2688), authority: structuredClone(authority), signature_hex: hex(item.signature_hex, 4691) });
}
export async function verifyCertificateContext(value: unknown): Promise<CertificateContext> {
  const c = parseCertificateContext(value);
  let authority = await currentDeviceAuthority(c.server_identity);
  if (c.trust_epoch > authority.trust_epoch) authority = await refreshDeviceAuthority(c.server_identity);
  const issuer = authority.authority.checkpoints.at(-1)!;
  const input = canonical(['annex-device-context-v2', c.version, c.server_identity, c.server_ed25519_pub_hex,
    c.topic, c.commitment_hex, c.nullifier_hex, c.trust_epoch, c.issuer_key_id, c.authority_checkpoint_sha256,
    [c.verifier.protocol, c.verifier.suite, c.verifier.circuit, c.verifier.program_sha256], c.root_public_hex]);
  if (c.trust_epoch !== authority.trust_epoch || c.issuer_key_id !== authority.issuer_key_id
    || c.authority_checkpoint_sha256 !== authority.authority_checkpoint_sha256 || c.root_public_hex !== authority.root_public_hex
    || JSON.stringify(c.authority) !== JSON.stringify(authority.authority) || !issuer.authorized_purposes.includes('annex-device-ownership')
    || !verifyDual(strictHex(issuer.issuer_public_hex, 2624), input, strictHex(c.signature_hex, 4691))) {
    throw new E2eError('Certificate context is not signed by the current independently installed issuer');
  }
  assertDeviceAuthorityCurrent(authority); return c;
}
let source: DeviceProofSource = async reference => {
  const { request, getCredentialContext, isCredentialContextCurrent } = await import('../api/core');
  const context = getCredentialContext();
  const value = await request<unknown>('/api/keys/proofs/' + reference.sha256, undefined, 120_000, MAX_PROOF_WIRE_BYTES);
  if (!isCredentialContextCurrent(context)) throw new E2eError('Identity changed while fetching a device proof');
  return JSON.stringify(value);
};
export function installDeviceProofSource(next: DeviceProofSource): void { source = next; mathematics.clear(); }
export async function resolveDeviceProof(reference: DeviceProofRequest): Promise<string> {
  identity(reference.server_identity);
  const { server_identity: _identity, ...ref } = reference;
  proofReference(ref);
  const raw = await source({ ...ref, server_identity: reference.server_identity });
  if (typeof raw !== 'string' || raw.length > MAX_PROOF_WIRE_BYTES || utf8.encode(raw).length > MAX_PROOF_WIRE_BYTES) {
    throw new E2eError('The device proof exceeds its bounded wire format');
  }
  const proof: unknown = JSON.parse(raw); validateProofWire(proof);
  if (deviceProofDigest(proof) !== reference.sha256 || descriptorKeys.some(key =>
    proof[key as keyof ProofDescriptor] !== reference[key as keyof ProofDescriptor])) throw new E2eError('Device proof reference mismatch');
  return raw;
}
interface ExpectedDevice { serverIdentity: string; pseudonym: string; deviceId: string; publicKeyHex: string; mlKemPublicKeyHex?: string }
function bind(c: DeviceCertificate, expected: ExpectedDevice): void {
  if (c.server_identity !== expected.serverIdentity || c.pseudonym_id !== expected.pseudonym || c.device_id !== expected.deviceId
    || c.x25519_pub_hex !== expected.publicKeyHex || expected.mlKemPublicKeyHex !== undefined && c.ml_kem768_pub_hex !== expected.mlKemPublicKeyHex
    || deviceIdForPublicKey(decodeHex32(c.x25519_pub_hex)) !== c.device_id
    || digest(utf8.encode(c.topic + ':' + c.nullifier_hex)) !== c.pseudonym_id) throw new E2eError('Device certificate names another identity or key');
}
async function checkPossession(c: DeviceCertificate): Promise<void> {
  const topic = (await computeTopicHashV2(c.topic)).toString(16).padStart(64, '0');
  const signals = [c.root_hex, c.commitment_hex, c.nullifier_hex, topic, certificateChallenge(c)];
  if (signals.some((signal, index) => c.public_signals[index] !== signal)
    || !verifyDual(concatBytes(strictHex(c.ed25519_pub_hex, 32), strictHex(c.ml_dsa87_pub_hex, 2592)),
      certificatePossessionPayload(c), concatBytes(strictHex(c.signature_hex, 64), strictHex(c.ml_dsa87_signature_hex, 4627)))) {
    throw new E2eError('Both device possession signatures and exact proof inputs are required');
  }
}
const mathematics = new Map<string, Promise<void>>();
async function checkMathematics(c: DeviceCertificate): Promise<void> {
  const key = certificateDigest(c), prior = mathematics.get(key); if (prior) return prior;
  if (mathematics.size >= 128) mathematics.delete(mathematics.keys().next().value!);
  const pending = (async () => {
    await checkPossession(c);
    const proof: unknown = JSON.parse(await resolveDeviceProof({ ...c.proof, server_identity: c.server_identity }));
    validateProofWire(proof);
    if (!await verifyMembershipProof(c.public_signals.map(signal => BigInt('0x' + signal).toString()), proof)) {
      throw new E2eError('Device membership proof is invalid');
    }
  })();
  mathematics.set(key, pending);
  try { await pending; } catch (error) { mathematics.delete(key); throw error; }
}
function admitIssuer(c: DeviceCertificate, authority: CurrentDeviceAuthority, historical: boolean): void {
  assertDeviceAuthorityCurrent(authority);
  const current = authority.authority.checkpoints.at(-1)!;
  const original = authority.authority.checkpoints.find(item => item.trust_epoch === c.trust_epoch);
  if (!original || !current.authorized_purposes.includes('annex-device-ownership')
    || !original.authorized_purposes.includes('annex-device-ownership') || original.issuer_key_id !== c.issuer_key_id
    || original.tenant !== c.tenant || original.audience !== c.audience || original.server_identity !== c.server_identity
    || deviceAuthorityCheckpointDigest(original) !== c.authority_checkpoint_sha256
    || !historical && (!current.accepted_epochs.includes(c.trust_epoch) || current.revoked_certificates.includes(certificateDigest(c)))
    || !verifyDual(strictHex(original.issuer_public_hex, 2624), certificateIssuancePayload(c), strictHex(c.issuer_signature_hex, 4691))) {
    throw new E2eError('The certificate is not admitted by its independent issuer');
  }
}
export async function verifyDeviceCertificate(value: unknown, expected: ExpectedDevice): Promise<DeviceCertificate> {
  const c = parseDeviceCertificate(value); bind(c, expected); await checkMathematics(c);
  const authority = await currentDeviceAuthority(c.server_identity);
  admitIssuer(c, authority, false); return c;
}
/** Historical mathematics is usable only during replay to a genuine current witnessed manifest head. */
export async function verifyHistoricalDeviceCertificate(value: unknown, expected: ExpectedDevice,
  history: { head: VerifiedManifestHead; authorityIdentity: string; channelId: string; seq: number }): Promise<DeviceCertificate> {
  requireVerifiedManifestHead(history.head, history);
  const c = parseDeviceCertificate(value); bind(c, expected); await checkMathematics(c);
  admitIssuer(c, await currentDeviceAuthority(c.server_identity), true);
  requireVerifiedManifestHead(history.head, history); return c;
}
/** An unsigned issuer slot is a request, and is never retained as an issued certificate. */
export async function createDeviceCertificate(input: {
  context: CertificateContext; pseudonym: string; publicKeyHex: string; mlKemPublicKeyHex: string;
  signingSecret: Uint8Array; mlDsaSecret: Uint8Array; mlDsaPublic: Uint8Array;
  membership: MembershipProofInput; rootHex: string; previous?: DeviceCertificate;
}): Promise<PreparedDeviceCertificate> {
  const context = await verifyCertificateContext(input.context);
  const authority = await currentDeviceAuthority(context.server_identity), issuer = authority.authority.checkpoints.at(-1)!;
  const nullifier = await computeTopicNullifierV2(input.membership.sk, context.topic);
  if (context.nullifier_hex !== nullifier || digest(utf8.encode(context.topic + ':' + nullifier)) !== input.pseudonym) {
    throw new E2eError('The local identity does not own this registered pseudonym');
  }
  if (input.signingSecret.length !== 32 || input.mlDsaSecret.length !== 4896 || input.mlDsaPublic.length !== 2592) {
    throw new E2eError('Invalid device signing custody');
  }
  if (input.previous && (input.previous.pseudonym_id !== input.pseudonym || input.previous.server_identity !== context.server_identity
    || input.previous.device_id === deviceIdForPublicKey(decodeHex32(input.publicKeyHex)))) throw new E2eError('Invalid replacement certificate context');
  const body: CertificateBody = { version: 2, suite: DEVICE_CERTIFICATE_SUITE, server_identity: context.server_identity,
    tenant: issuer.tenant, audience: issuer.audience, purpose: 'annex-device-ownership', trust_epoch: context.trust_epoch,
    issuer_key_id: context.issuer_key_id, authority_checkpoint_sha256: context.authority_checkpoint_sha256,
    topic: context.topic, pseudonym_id: input.pseudonym, device_id: deviceIdForPublicKey(decodeHex32(input.publicKeyHex)),
    x25519_pub_hex: hex(input.publicKeyHex), ml_kem768_pub_hex: hex(input.mlKemPublicKeyHex, 1184),
    ed25519_pub_hex: toHex(ed25519.getPublicKey(input.signingSecret)), ml_dsa87_pub_hex: toHex(input.mlDsaPublic),
    root_hex: field(input.rootHex), commitment_hex: context.commitment_hex, nullifier_hex: nullifier,
    generation: input.previous ? integer(input.previous.generation + 1) : 1,
    previous_certificate_sha256: input.previous ? certificateDigest(input.previous) : null };
  const generated = await generateMembershipProofV2(input.membership, context.topic, certificateChallenge(body));
  const proof = generated.proof; validateProofWire(proof); parseDescriptor(Object.fromEntries(descriptorKeys.map(key => [key, proof[key as keyof ProofDescriptor]])));
  const reference: DeviceProofReference = { protocol: proof.protocol, suite: proof.suite, circuit: proof.circuit,
    program_sha256: proof.program_sha256, sha256: deviceProofDigest(proof) };
  const possession = certificatePossessionPayload({ ...body, proof: reference });
  const draft = parse({ ...body, proof: reference,
    public_signals: generated.publicSignals.map(signal => BigInt(signal).toString(16).padStart(64, '0')),
    signature_hex: toHex(ed25519.sign(possession, input.signingSecret)),
    ml_dsa87_signature_hex: toHex(ml_dsa87.sign(possession, input.mlDsaSecret)), issuer_signature_hex: '' }, true);
  await checkPossession(draft); assertDeviceAuthorityCurrent(authority);
  return { certificate: draft, membershipProof: proof };
}
