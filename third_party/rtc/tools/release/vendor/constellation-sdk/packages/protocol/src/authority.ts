import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { KppError } from './errors.js';
import type {
  AuthorityBinding, AuthorityCertificate, AuthorityEnvelope, AuthorityGrant, AuthorityIssuerRequest,
  AuthorityLifecycleStatement, AuthorityPins, AuthorityPolicy, AuthorityPublicKey, AuthorityPurpose,
  AuthorityRole, AuthorityRootSigner, AuthorityRoots, AuthoritySignOptions, AuthoritySigner, AuthorityState,
  AuthoritySubject, DualSignatures, PublicationClaims, PublicationEnvelope, PublicationFloor,
  PublicationVerifyOptions, RootSignatures, SdkReleaseClaims, SdkReleaseEnvelope,
  WebhookClaims, WebhookEnvelope, WebhookVerifyOptions,
} from './authority-types.js';
export type * from './authority-types.js';

export const AUTHORITY_SUITE = 'Ed25519+ML-DSA-87' as const;
export const AUTHORITY_ROOT_SUITE = 'Ed25519+ML-DSA-87+SLH-DSA-SHA2-256s' as const;
export const AUTHORITY_MAX_BYTES = 262144;
export const PROVENANCE_MAX_BYTES = 4 * 1024 * 1024;
const encoder = new TextEncoder();
const roles: readonly AuthorityRole[] = ['classical', 'postQuantum', 'hashBased'];
const leafRoles = ['classical', 'postQuantum'] as const;
const algorithms = { classical: 'Ed25519', postQuantum: 'ML-DSA-87', hashBased: 'SLH-DSA-SHA2-256s' } as const;
const publicSizes = { classical: 32, postQuantum: 2592, hashBased: 64 } as const;
const signatureSizes = { classical: 64, postQuantum: 4627, hashBased: 29792 } as const;
const purposes: readonly AuthorityPurpose[] = ['publication-provenance', 'sdk-release', 'webhook-event'];
const epoch = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0;
const hash = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const text = (v: unknown, maximum = 2048): v is string => typeof v === 'string' && v.length > 0 && v.length <= maximum;
const seconds = (): number => Math.floor(Date.now() / 1000);
const refuse = (code = 'KPP_AUTHORITY_REFUSED'): never => { throw new KppError(code, 403); };
const digest = (bytes: Uint8Array): string => bytesToHex(sha256(bytes));

/** New authority encoding only. Existing KPP canonical/schema/identity bytes are unchanged. */
export function canonicalRecord(value: unknown, maximum = AUTHORITY_MAX_BYTES): string {
  let entries = 0, stringBytes = 0;
  const encode = (item: unknown, depth: number): string => {
    if (++entries > 131072 || depth > 32) return refuse('KPP_AUTHORITY_SIZE');
    if (item === null || typeof item === 'boolean') return JSON.stringify(item);
    if (typeof item === 'number') {
      if (!Number.isSafeInteger(item) || Object.is(item, -0)) return refuse();
      return String(item);
    }
    if (typeof item === 'string') {
      for (const point of item) if (point.length === 1 && point.charCodeAt(0) >= 0xd800 && point.charCodeAt(0) <= 0xdfff) return refuse();
      stringBytes += encoder.encode(item).length;
      if (stringBytes > maximum) return refuse('KPP_AUTHORITY_SIZE');
      return JSON.stringify(item);
    }
    if (!item || typeof item !== 'object' || Object.getOwnPropertySymbols(item).length) return refuse();
    if (Array.isArray(item)) {
      if (item.length > 65536 || Object.keys(item).length !== item.length) return refuse();
      return `[${item.map(child => encode(child, depth + 1)).join(',')}]`;
    }
    if (Object.getPrototypeOf(item) !== Object.prototype) return refuse();
    const descriptors = Object.getOwnPropertyDescriptors(item);
    return `{${Object.keys(descriptors).sort().map(key => {
      const property = descriptors[key];
      if (!property.enumerable || !Object.hasOwn(property, 'value')) return refuse();
      return `${encode(key, depth + 1)}:${encode(property.value, depth + 1)}`;
    }).join(',')}}`;
  };
  const result = encode(value, 0);
  if (encoder.encode(result).length > maximum) refuse('KPP_AUTHORITY_SIZE');
  return result;
}
export const authorityFingerprint = (value: unknown, maximum = AUTHORITY_MAX_BYTES): string => digest(encoder.encode(canonicalRecord(value, maximum)));
export const provenanceFingerprint = (value: unknown): string => authorityFingerprint(value, PROVENANCE_MAX_BYTES);
/** Canonical public-envelope digest shared by upload, webhook and release admission. */
export const authoritySha256 = (value: unknown): string => provenanceFingerprint(value);
export const provenanceBytesSha256 = (bytes: Uint8Array): string => digest(bytes);
function clone<T>(value: T, maximum = AUTHORITY_MAX_BYTES): T { return JSON.parse(canonicalRecord(value, maximum)) as T; }
function frozen<T>(value: T, maximum = AUTHORITY_MAX_BYTES): T {
  const copy = clone(value, maximum);
  const freeze = (item: unknown): void => { if (item && typeof item === 'object') { for (const child of Object.values(item)) freeze(child); Object.freeze(item); } };
  freeze(copy); return copy;
}
function exact(value: unknown, fields: readonly string[]): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype && Object.keys(value).length === fields.length && fields.every(key => Object.hasOwn(value, key));
}
export function authorityBase64Url(bytes: Uint8Array): string {
  let raw = ''; for (let i = 0; i < bytes.length; i += 4096) raw += String.fromCharCode(...bytes.subarray(i, i + 4096));
  return btoa(raw).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
export function authorityDecodeBytes(value: unknown, size: number): Uint8Array {
  if (typeof value !== 'string' || value.length !== Math.ceil(size * 4 / 3) || !/^[A-Za-z0-9_-]+$/.test(value)) return refuse();
  try {
    const binary = atob(value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4));
    const bytes = Uint8Array.from(binary, char => char.charCodeAt(0));
    if (bytes.length !== size || authorityBase64Url(bytes) !== value) return refuse();
    return bytes;
  } catch { return refuse(); }
}
export function authorityPublicKey(role: AuthorityRole, bytes: Uint8Array): AuthorityPublicKey {
  if (!roles.includes(role) || !(bytes instanceof Uint8Array) || bytes.length !== publicSizes[role]) return refuse();
  return frozen({ algorithm: algorithms[role], keyId: digest(bytes), publicKey: authorityBase64Url(bytes) });
}
function publicKey(role: AuthorityRole, key: AuthorityPublicKey): Uint8Array {
  if (!exact(key, ['keyId', 'algorithm', 'publicKey']) || key.algorithm !== algorithms[role] || !hash(key.keyId)) return refuse();
  const raw = authorityDecodeBytes(key.publicKey, publicSizes[role]);
  if (digest(raw) !== key.keyId) return refuse(); return raw;
}
function signature(role: AuthorityRole, key: AuthorityPublicKey, bytes: Uint8Array, encoded: string): void {
  const raw = publicKey(role, key), sig = authorityDecodeBytes(encoded, signatureSizes[role]);
  try {
    const valid = role === 'classical' ? ed25519.verify(sig, bytes, raw, { zip215: false }) :
      role === 'postQuantum' ? ml_dsa87.verify(sig, bytes, raw) : slh_dsa_sha2_256s.verify(sig, bytes, raw);
    if (valid !== true) refuse('KPP_PROVENANCE_SIGNATURE_INVALID');
  } catch { refuse('KPP_PROVENANCE_SIGNATURE_INVALID'); }
}
function domain(name: string, value: unknown, maximum = AUTHORITY_MAX_BYTES): Uint8Array {
  const prefix = encoder.encode(name + '\0v2\0'), body = encoder.encode(canonicalRecord(value, maximum));
  const out = new Uint8Array(prefix.length + body.length); out.set(prefix); out.set(body, prefix.length); return out;
}
function revoked(value: unknown): asserts value is string[] {
  if (!Array.isArray(value) || value.length > 4096 || value.some((id, i) => !hash(id) || i > 0 && value[i - 1] >= id)) refuse();
}
function subject(value: AuthoritySubject | null): void {
  if (value === null) return;
  if (!exact(value, ['sourceId', 'scopeId', 'partition', 'publisherId']) ||
      !text(value.sourceId) || !text(value.scopeId) || !text(value.partition) || !text(value.publisherId)) refuse();
  try { new URL(value.sourceId); new URL(value.publisherId); } catch { refuse(); }
}
function identity(value: { issuer: string; tenant: string; audience: string; source: AuthoritySubject | null }): void {
  if (!text(value.issuer) || !text(value.tenant) || !text(value.audience)) refuse();
  try { new URL(value.issuer); } catch { refuse(); } subject(value.source);
}
function equal(a: unknown, b: unknown): boolean { return authorityFingerprint(a) === authorityFingerprint(b); }
function pins(value: AuthorityPins): void {
  if (!exact(value, ['rootsSha256', 'issuer', 'tenant', 'audience', 'source', 'minimumRootEpoch', 'minimumIssuerEpoch', 'minimumTrustEpoch']) ||
      !hash(value.rootsSha256) || !epoch(value.minimumRootEpoch) || !epoch(value.minimumIssuerEpoch) || !epoch(value.minimumTrustEpoch)) refuse();
  identity(value);
}
export function validateAuthorityRoots(value: AuthorityRoots, approvedPin: string): AuthorityRoots {
  if (!exact(value, ['schema', 'version', 'suite', 'tenant', 'rootEpoch', 'revokedKeyIds', ...roles]) ||
      value.schema !== 'ki.sdk.offline-roots.v2' || value.version !== 2 || value.suite !== AUTHORITY_ROOT_SUITE ||
      !text(value.tenant) || !epoch(value.rootEpoch) || !hash(approvedPin) || authorityFingerprint(value) !== approvedPin) refuse();
  revoked(value.revokedKeyIds);
  for (const role of roles) publicKey(role, value[role]);
  if (new Set(roles.map(role => value[role].keyId)).size !== roles.length) refuse();
  return frozen(value);
}
function grant(value: AuthorityGrant): void {
  if (!exact(value, ['schema', 'version', 'suite', 'issuer', 'tenant', 'audience', 'source', 'purposes', 'rootsSha256',
    'rootEpoch', 'issuerEpoch', 'trustEpoch', 'notBefore', 'expiresAt', ...leafRoles]) ||
      value.schema !== 'ki.sdk.issuer-grant.v2' || value.version !== 2 || value.suite !== AUTHORITY_SUITE ||
      !hash(value.rootsSha256) || ![value.rootEpoch, value.issuerEpoch, value.trustEpoch, value.notBefore, value.expiresAt].every(epoch) ||
      value.expiresAt <= value.notBefore || !Array.isArray(value.purposes) || value.purposes.length < 1 || value.purposes.length > 3 ||
      value.purposes.some((p, i) => !purposes.includes(p) || i > 0 && value.purposes[i - 1] >= p) ||
      value.purposes.includes('publication-provenance') && value.source === null) refuse();
  identity(value); for (const role of leafRoles) publicKey(role, value[role]);
  if (value.classical.keyId === value.postQuantum.keyId) refuse();
}
function policy(value: AuthorityPolicy): void {
  if (!exact(value, ['schema', 'version', 'issuer', 'tenant', 'audience', 'source', 'rootsSha256', 'rootEpoch',
    'issuerEpoch', 'trustEpoch', 'grantSha256', 'revokedKeyIds', 'retired']) ||
      value.schema !== 'ki.sdk.authority-policy.v2' || value.version !== 2 || !hash(value.rootsSha256) || !hash(value.grantSha256) ||
      ![value.rootEpoch, value.issuerEpoch, value.trustEpoch].every(epoch) || typeof value.retired !== 'boolean') refuse();
  identity(value); revoked(value.revokedKeyIds);
}
/** Call inside the same durable transaction that reserves an event/publication. */
export function requireAuthorityPolicySuccessor(previous: AuthorityPolicy | null | undefined, next: AuthorityPolicy): void {
  policy(next); if (!previous) return; policy(previous);
  if (previous.issuer !== next.issuer || previous.tenant !== next.tenant || previous.audience !== next.audience ||
      !equal(previous.source, next.source) || next.rootEpoch < previous.rootEpoch || next.issuerEpoch < previous.issuerEpoch ||
      next.trustEpoch < previous.trustEpoch || next.rootEpoch === previous.rootEpoch && next.rootsSha256 !== previous.rootsSha256 ||
      next.issuerEpoch === previous.issuerEpoch && next.grantSha256 !== previous.grantSha256 ||
      next.trustEpoch === previous.trustEpoch && !equal(previous, next) ||
      previous.retired && next.issuerEpoch === previous.issuerEpoch && !next.retired ||
      previous.revokedKeyIds.some(id => !next.revokedKeyIds.includes(id))) refuse('KPP_AUTHORITY_ROLLBACK');
}
function lifecycle(value: AuthorityLifecycleStatement): void {
  if (!exact(value, ['schema', 'version', 'action', 'previousPolicySha256', 'grant', 'policy']) ||
      value.schema !== 'ki.sdk.issuer-lifecycle.v2' || value.version !== 2 ||
      !['enroll', 'rotate', 'revoke', 'recover'].includes(value.action) || !hash(value.previousPolicySha256)) refuse();
  grant(value.grant); policy(value.policy);
  const g = value.grant, p = value.policy;
  if (p.issuer !== g.issuer || p.tenant !== g.tenant || p.audience !== g.audience || !equal(p.source, g.source) ||
      p.rootsSha256 !== g.rootsSha256 || p.rootEpoch !== g.rootEpoch || p.issuerEpoch !== g.issuerEpoch ||
      p.grantSha256 !== authorityFingerprint(g) || p.trustEpoch < g.trustEpoch ||
      (value.action === 'revoke') !== p.retired || value.action !== 'revoke' && p.trustEpoch !== g.trustEpoch ||
      value.action === 'enroll' && value.previousPolicySha256 !== authorityFingerprint(null)) refuse();
  for (const role of leafRoles) if (p.revokedKeyIds.includes(g[role].keyId) !== p.retired) refuse();
}
export const issuerLifecycleBytes = (statement: AuthorityLifecycleStatement): Uint8Array => { lifecycle(statement); return domain('KI-SDK-ISSUER-LIFECYCLE', statement); };
export const issuerPossessionBytes = (statement: AuthorityLifecycleStatement): Uint8Array => { lifecycle(statement); return domain('KI-SDK-ISSUER-POSSESSION', statement); };
const rootApprovalCache = new Map<string, true>();
function rootApprovals(roots: AuthorityRoots, value: RootSignatures, bytes: Uint8Array, denied: readonly string[]): void {
  if (!exact(value, roles)) refuse();
  for (const role of roles) if (roots.revokedKeyIds.includes(roots[role].keyId) || denied.includes(roots[role].keyId)) refuse();
  // Cache only immutable root signature mathematics. Scope, epoch, predecessor,
  // revocation, notBefore and expiry are still evaluated on every admission.
  const cacheKey = authorityFingerprint([authorityFingerprint(roots), authorityFingerprint(value), digest(bytes), authorityFingerprint(denied)]);
  if (rootApprovalCache.has(cacheKey)) { rootApprovalCache.delete(cacheKey); rootApprovalCache.set(cacheKey, true); return; }
  for (const role of roles) signature(role, roots[role], bytes, value[role]);
  if (rootApprovalCache.size >= 16) rootApprovalCache.delete(rootApprovalCache.keys().next().value!);
  rootApprovalCache.set(cacheKey, true);
}
export interface AuthorityValidationOptions {
  pins: AuthorityPins; previousPolicy?: AuthorityPolicy | null; now?: number;
  allowRetired?: boolean; allowExpired?: boolean;
}
export function validateAuthority(state: AuthorityState, options: AuthorityValidationOptions): {
  policy: AuthorityPolicy; grant: AuthorityGrant; certificateSha256: string;
} {
  pins(options.pins); const trusted = clone(state);
  if (!exact(trusted, ['policy', 'bundle']) || !exact(trusted.bundle, ['roots', 'certificate'])) refuse();
  const { roots, certificate } = trusted.bundle;
  validateAuthorityRoots(roots, options.pins.rootsSha256);
  if (!exact(certificate, ['schema', 'statement', 'approvals']) || certificate.schema !== 'ki.sdk.issuer-certificate.v2') refuse();
  const statement = certificate.statement, bytes = issuerLifecycleBytes(statement), g = statement.grant, p = trusted.policy;
  if (!equal(p, statement.policy) || g.rootsSha256 !== options.pins.rootsSha256 || g.rootEpoch !== roots.rootEpoch ||
      g.tenant !== roots.tenant || g.issuer !== options.pins.issuer || g.tenant !== options.pins.tenant ||
      g.audience !== options.pins.audience || !equal(g.source, options.pins.source) ||
      p.rootEpoch < options.pins.minimumRootEpoch || p.issuerEpoch < options.pins.minimumIssuerEpoch ||
      p.trustEpoch < options.pins.minimumTrustEpoch || roles.some(role => leafRoles.some(leaf => roots[role].keyId === g[leaf].keyId)) ||
      roots.revokedKeyIds.some(id => !p.revokedKeyIds.includes(id))) refuse();
  rootApprovals(roots, certificate.approvals, bytes, options.previousPolicy?.revokedKeyIds ?? []);
  requireAuthorityPolicySuccessor(options.previousPolicy, p);
  if (options.previousPolicy && !equal(options.previousPolicy, p) &&
      statement.previousPolicySha256 !== authorityFingerprint(options.previousPolicy)) refuse('KPP_AUTHORITY_HISTORY_REQUIRED');
  const now = options.now ?? seconds(); if (!epoch(now)) refuse();
  if (!options.allowRetired && (p.retired || leafRoles.some(role => p.revokedKeyIds.includes(g[role].keyId) || roots.revokedKeyIds.includes(g[role].keyId)))) refuse('KPP_AUTHORITY_REVOKED');
  if (now < g.notBefore || !options.allowExpired && now >= g.expiresAt) refuse('KPP_AUTHORITY_EXPIRED');
  return frozen({ policy: p, grant: g, certificateSha256: authorityFingerprint(certificate) });
}
/** The current state must be read from protected custody, never from a request. */
export async function prepareAuthorityIssuerRequest(options: {
  previous: AuthorityState | null; roots: AuthorityRoots; pins: AuthorityPins;
  action: AuthorityLifecycleStatement['action']; grant?: AuthorityGrant; signer?: AuthoritySigner; now?: number;
}): Promise<AuthorityIssuerRequest> {
  const now = options.now ?? seconds(), roots = validateAuthorityRoots(options.roots, options.pins.rootsSha256);
  pins(options.pins); if (!epoch(now)) refuse();
  const previous = options.previous ? clone(options.previous) : null;
  if (previous) {
    const oldPins = { ...options.pins, rootsSha256: previous.policy.rootsSha256, minimumRootEpoch: previous.policy.rootEpoch,
      minimumIssuerEpoch: previous.policy.issuerEpoch, minimumTrustEpoch: previous.policy.trustEpoch };
    validateAuthority(previous, { pins: oldPins, now, allowRetired: true, allowExpired: true });
  }
  if ((!previous && options.action !== 'enroll') || (previous && options.action === 'enroll')) refuse();
  const g = clone(options.action === 'revoke' ? previous!.bundle.certificate.statement.grant : options.grant!);
  grant(g);
  if (g.issuer !== options.pins.issuer || g.tenant !== options.pins.tenant || g.audience !== options.pins.audience ||
      !equal(g.source, options.pins.source) || g.rootsSha256 !== options.pins.rootsSha256 || g.rootEpoch !== roots.rootEpoch || g.tenant !== roots.tenant) refuse();
  const retired = new Set([...(previous?.policy.revokedKeyIds ?? []), ...(previous?.bundle.roots.revokedKeyIds ?? []), ...roots.revokedKeyIds]);
  if (previous) for (const role of leafRoles) retired.add(previous.bundle.certificate.statement.grant[role].keyId);
  if (options.action !== 'revoke' && (g.trustEpoch !== (previous?.policy.trustEpoch ?? 0) + 1 ||
      g.issuerEpoch <= (previous?.policy.issuerEpoch ?? 0) || now < g.notBefore || now >= g.expiresAt ||
      leafRoles.some(role => retired.has(g[role].keyId)))) refuse();
  if (options.action === 'revoke' && previous!.policy.retired) refuse();
  const next: AuthorityPolicy = { schema: 'ki.sdk.authority-policy.v2', version: 2, issuer: g.issuer, tenant: g.tenant,
    audience: g.audience, source: g.source, rootsSha256: g.rootsSha256, rootEpoch: g.rootEpoch, issuerEpoch: g.issuerEpoch,
    trustEpoch: (previous?.policy.trustEpoch ?? 0) + 1, grantSha256: authorityFingerprint(g), revokedKeyIds: [...retired].sort(), retired: options.action === 'revoke' };
  requireAuthorityPolicySuccessor(previous?.policy, next);
  const statement: AuthorityLifecycleStatement = { schema: 'ki.sdk.issuer-lifecycle.v2', version: 2, action: options.action,
    previousPolicySha256: authorityFingerprint(previous?.policy ?? null), grant: g, policy: next };
  issuerLifecycleBytes(statement);
  let possession: DualSignatures | null = null;
  if (options.action !== 'revoke') {
    if (!options.signer || options.signer.classicalKeyId !== g.classical.keyId || options.signer.postQuantumKeyId !== g.postQuantum.keyId) refuse();
    possession = await options.signer.sign(issuerPossessionBytes(statement));
    verifyDual(g, issuerPossessionBytes(statement), possession);
  }
  return frozen({ schema: 'ki.sdk.issuer-request.v2', statement, possession });
}
export function inspectAuthorityIssuerRequest(request: AuthorityIssuerRequest, options: {
  previous: AuthorityState | null; roots: AuthorityRoots; pins: AuthorityPins; now?: number;
}): AuthorityLifecycleStatement {
  if (!exact(request, ['schema', 'statement', 'possession']) || request.schema !== 'ki.sdk.issuer-request.v2') refuse();
  const statement = clone(request.statement), roots = validateAuthorityRoots(options.roots, options.pins.rootsSha256);
  issuerLifecycleBytes(statement); pins(options.pins);
  const { grant: g, policy: p } = statement, before = options.previous?.policy ?? null;
  if (options.previous) validateAuthority(options.previous, { pins: { ...options.pins, rootsSha256: before!.rootsSha256,
    minimumRootEpoch: before!.rootEpoch, minimumIssuerEpoch: before!.issuerEpoch, minimumTrustEpoch: before!.trustEpoch },
    now: options.now, allowRetired: true, allowExpired: true });
  if (statement.previousPolicySha256 !== authorityFingerprint(before) || (!before) !== (statement.action === 'enroll') ||
      g.issuer !== options.pins.issuer || g.tenant !== options.pins.tenant || g.audience !== options.pins.audience ||
      !equal(g.source, options.pins.source) || g.rootEpoch !== roots.rootEpoch || g.rootsSha256 !== options.pins.rootsSha256 ||
      g.tenant !== roots.tenant || p.trustEpoch !== (before?.trustEpoch ?? 0) + 1 ||
      p.rootEpoch < options.pins.minimumRootEpoch || p.issuerEpoch < options.pins.minimumIssuerEpoch || p.trustEpoch < options.pins.minimumTrustEpoch) refuse();
  requireAuthorityPolicySuccessor(before, p);
  const expected = new Set([...(before?.revokedKeyIds ?? []), ...(options.previous?.bundle.roots.revokedKeyIds ?? []), ...roots.revokedKeyIds]);
  if (options.previous) for (const role of leafRoles) expected.add(options.previous.bundle.certificate.statement.grant[role].keyId);
  if (!equal([...expected].sort(), p.revokedKeyIds) || roles.some(role => leafRoles.some(leaf => roots[role].keyId === g[leaf].keyId))) refuse();
  const now = options.now ?? seconds(); if (!epoch(now)) refuse();
  if (statement.action === 'revoke') {
    if (!before || before.retired || request.possession !== null || !equal(g, options.previous!.bundle.certificate.statement.grant)) refuse();
  } else {
    if (g.issuerEpoch <= (before?.issuerEpoch ?? 0) || now < g.notBefore || now >= g.expiresAt || !request.possession ||
        leafRoles.some(role => expected.has(g[role].keyId))) refuse();
    verifyDual(g, issuerPossessionBytes(statement), request.possession);
  }
  return frozen(statement);
}
export async function approveAuthorityIssuerComponent(request: AuthorityIssuerRequest, options: {
  previous: AuthorityState | null; roots: AuthorityRoots; pins: AuthorityPins; signer: AuthorityRootSigner; now?: number;
}): Promise<string> {
  const statement = inspectAuthorityIssuerRequest(request, options), role = options.signer.role;
  if (!roles.includes(role) || options.signer.keyId !== options.roots[role].keyId ||
      options.roots.revokedKeyIds.includes(options.signer.keyId) || options.previous?.policy.revokedKeyIds.includes(options.signer.keyId)) refuse();
  const bytes = issuerLifecycleBytes(statement), encoded = await options.signer.sign(bytes);
  inspectAuthorityIssuerRequest(request, { ...options, now: seconds() });
  signature(role, options.roots[role], bytes, encoded); return encoded;
}
export function verifyAuthorityIssuerComponent(request: AuthorityIssuerRequest, role: AuthorityRole, encoded: string, options: {
  previous: AuthorityState | null; roots: AuthorityRoots; pins: AuthorityPins; now?: number;
}): void {
  const statement = inspectAuthorityIssuerRequest(request, options);
  if (!roles.includes(role) || options.roots.revokedKeyIds.includes(options.roots[role].keyId) ||
      options.previous?.policy.revokedKeyIds.includes(options.roots[role].keyId)) refuse();
  signature(role, options.roots[role], issuerLifecycleBytes(statement), encoded);
}
export function assembleAuthorityIssuer(request: AuthorityIssuerRequest, approvals: RootSignatures, options: {
  previous: AuthorityState | null; roots: AuthorityRoots; pins: AuthorityPins; now?: number;
}): AuthorityState {
  const statement = inspectAuthorityIssuerRequest(request, options);
  const certificate: AuthorityCertificate = { schema: 'ki.sdk.issuer-certificate.v2', statement, approvals: clone(approvals) };
  const state: AuthorityState = { policy: statement.policy, bundle: { roots: clone(options.roots), certificate } };
  validateAuthority(state, { pins: options.pins, previousPolicy: options.previous?.policy, now: options.now,
    allowRetired: statement.action === 'revoke', allowExpired: statement.action === 'revoke' });
  return frozen(state);
}
function verifyDual(g: AuthorityGrant, bytes: Uint8Array, signatures: DualSignatures): void {
  if (!exact(signatures, leafRoles)) refuse();
  for (const role of leafRoles) signature(role, g[role], bytes, signatures[role]);
}
function binding(state: AuthorityState, admitted: ReturnType<typeof validateAuthority>, purpose: AuthorityPurpose): AuthorityBinding {
  const g = admitted.grant, p = admitted.policy;
  if (!g.purposes.includes(purpose)) refuse();
  return { domain: 'KI-SDK-PROVENANCE', version: 2, suite: AUTHORITY_SUITE, issuer: g.issuer, tenant: g.tenant,
    audience: g.audience, purpose, rootsSha256: p.rootsSha256, certificateSha256: admitted.certificateSha256,
    policySha256: authorityFingerprint(p), rootEpoch: p.rootEpoch, issuerEpoch: p.issuerEpoch, trustEpoch: p.trustEpoch,
    classicalKeyId: g.classical.keyId, postQuantumKeyId: g.postQuantum.keyId };
}
function uint(value: unknown, positive = false): value is string {
  return typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) <= 18446744073709551615n && (!positive || value !== '0');
}
function size(value: unknown): value is number { return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0; }
function publication(value: PublicationClaims): void {
  if (!exact(value, ['source', 'manifestSha256', 'discoverySha256', 'artifacts', 'changes', 'sequence', 'previousEnvelopeSha256',
    'previousManifestSha256', 'cursor', 'withdrawalsSha256']) || !exact(value.source, ['sourceId', 'scopeId', 'partition', 'publisherId', 'visibility', 'policyRevision'])) refuse();
  const s = value.source;
  subject({ sourceId: s.sourceId, scopeId: s.scopeId, partition: s.partition, publisherId: s.publisherId });
  if (!['public', 'restricted'].includes(s.visibility) || !text(s.policyRevision) || !hash(value.manifestSha256) || !hash(value.discoverySha256) ||
      !hash(value.withdrawalsSha256) || !uint(value.sequence, true) || value.cursor !== null && !uint(value.cursor) ||
      value.previousEnvelopeSha256 !== null && !hash(value.previousEnvelopeSha256) || value.previousManifestSha256 !== null && !hash(value.previousManifestSha256) ||
      !Array.isArray(value.artifacts) || value.artifacts.length > 65536 || !Array.isArray(value.changes) || value.changes.length > 65536) refuse();
  for (const [i, entry] of value.artifacts.entries()) {
    if (!exact(entry, ['url', 'sha256', 'byteLength']) || !text(entry.url, 8192) || !hash(entry.sha256) || !size(entry.byteLength) ||
        i > 0 && value.artifacts[i - 1].url >= entry.url) refuse();
    try { const url = new URL(entry.url); if (url.username || url.password || url.hash) refuse(); } catch { refuse(); }
  }
  for (const entry of value.changes) if (!exact(entry, ['sha256', 'byteLength']) || !hash(entry.sha256) || !size(entry.byteLength)) refuse();
  if (value.sequence === '1' ? value.previousEnvelopeSha256 !== null || value.previousManifestSha256 !== null :
      value.previousEnvelopeSha256 === null || value.previousManifestSha256 === null) refuse();
}
function webhook(value: WebhookClaims): void {
  if (!exact(value, ['eventId', 'timestamp', 'destination', 'subscriptionId', 'bodySha256']) || !text(value.eventId) ||
      !epoch(value.timestamp) || !text(value.destination, 8192) || !text(value.subscriptionId) || !hash(value.bodySha256)) refuse();
  try { const url = new URL(value.destination); if (url.protocol !== 'https:' || url.username || url.password || url.hash) refuse(); } catch { refuse(); }
}
function sdkRelease(value: SdkReleaseClaims): void {
  if (!exact(value, ['manifestSha256', 'artifacts', 'source']) || !hash(value.manifestSha256) ||
      !exact(value.source, ['repository', 'commit', 'tree']) || !text(value.source.repository) ||
      !/^[0-9a-f]{40}$/.test(value.source.commit) || !/^[0-9a-f]{40}$/.test(value.source.tree) ||
      !Array.isArray(value.artifacts) || !value.artifacts.length || value.artifacts.length > 4096) refuse();
  for (const [i, entry] of value.artifacts.entries()) if (!exact(entry, ['path', 'sha256', 'byteLength']) || !text(entry.path, 1024) ||
      entry.path.startsWith('/') || entry.path.includes('\\') || entry.path.includes(':') || entry.path.split('/').some(p => !p || p === '.' || p === '..') ||
      !hash(entry.sha256) || !size(entry.byteLength) || i > 0 && value.artifacts[i - 1].path >= entry.path) refuse();
}
function claimsValid(purpose: AuthorityPurpose, claims: PublicationClaims | WebhookClaims | SdkReleaseClaims): void {
  if (purpose === 'publication-provenance') publication(claims as PublicationClaims);
  else if (purpose === 'webhook-event') webhook(claims as WebhookClaims);
  else if (purpose === 'sdk-release') sdkRelease(claims as SdkReleaseClaims);
  else refuse();
}
function scopeClaims(purpose: AuthorityPurpose, claims: PublicationClaims | WebhookClaims | SdkReleaseClaims, g: AuthorityGrant): void {
  if (purpose !== 'publication-provenance') return;
  const s = (claims as PublicationClaims).source;
  if (!equal(g.source, { sourceId: s.sourceId, scopeId: s.scopeId, partition: s.partition, publisherId: s.publisherId }) || g.issuer !== s.publisherId) refuse();
}
async function signEnvelope<T extends PublicationClaims | WebhookClaims | SdkReleaseClaims>(purpose: AuthorityPurpose, value: T,
  options: AuthoritySignOptions): Promise<AuthorityEnvelope<T>> {
  const claims = clone(value, PROVENANCE_MAX_BYTES), authority = clone(options.authority), trustedPins = clone(options.pins);
  claimsValid(purpose, claims);
  const admitted = validateAuthority(authority, { pins: trustedPins }); scopeClaims(purpose, claims, admitted.grant);
  const { issuedAt, expiresAt, signer } = options;
  if (!epoch(issuedAt) || !epoch(expiresAt) || expiresAt <= issuedAt || issuedAt < admitted.grant.notBefore ||
      expiresAt > admitted.grant.expiresAt || issuedAt > seconds() || expiresAt <= seconds() ||
      signer.classicalKeyId !== admitted.grant.classical.keyId || signer.postQuantumKeyId !== admitted.grant.postQuantum.keyId) refuse();
  const statement = { authority: binding(authority, admitted, purpose), issuedAt, expiresAt, claims };
  const bytes = domain('KI-SDK-PROVENANCE', statement, PROVENANCE_MAX_BYTES), signatures = await signer.sign(bytes);
  validateAuthority(authority, { pins: trustedPins });
  if (expiresAt <= seconds()) refuse('KPP_AUTHORITY_EXPIRED');
  verifyDual(admitted.grant, bytes, signatures);
  return frozen({ schema: 'ki.sdk.provenance.v2', statement, signatures }, PROVENANCE_MAX_BYTES);
}
function verifyEnvelope<T extends PublicationClaims | WebhookClaims | SdkReleaseClaims>(purpose: AuthorityPurpose, value: AuthorityEnvelope<T>,
  options: { authority: AuthorityState; pins: AuthorityPins; expected: T; previousPolicy?: AuthorityPolicy | null; now?: number }, historical = false): {
    claims: T; envelopeSha256: string; policy: AuthorityPolicy;
  } {
  const envelope = clone(value, PROVENANCE_MAX_BYTES), expected = clone(options.expected, PROVENANCE_MAX_BYTES);
  if (!exact(envelope, ['schema', 'statement', 'signatures']) || envelope.schema !== 'ki.sdk.provenance.v2' ||
      !exact(envelope.statement, ['authority', 'issuedAt', 'expiresAt', 'claims'])) refuse();
  const { statement } = envelope, now = options.now ?? seconds();
  claimsValid(purpose, expected); claimsValid(purpose, statement.claims);
  if (provenanceFingerprint(statement.claims) !== provenanceFingerprint(expected)) refuse('KPP_PROVENANCE_MISMATCH');
  const admitted = validateAuthority(options.authority, { pins: options.pins, previousPolicy: options.previousPolicy, now,
    allowRetired: historical, allowExpired: historical });
  scopeClaims(purpose, statement.claims, admitted.grant);
  if (!equal(statement.authority, binding(options.authority, admitted, purpose)) || !epoch(statement.issuedAt) || !epoch(statement.expiresAt) ||
      statement.issuedAt < admitted.grant.notBefore || statement.expiresAt > admitted.grant.expiresAt || statement.expiresAt <= statement.issuedAt ||
      statement.issuedAt > now || !historical && now >= statement.expiresAt) refuse('KPP_AUTHORITY_EXPIRED');
  verifyDual(admitted.grant, domain('KI-SDK-PROVENANCE', statement, PROVENANCE_MAX_BYTES), envelope.signatures);
  return frozen({ claims: statement.claims, envelopeSha256: provenanceFingerprint(envelope), policy: admitted.policy }, PROVENANCE_MAX_BYTES);
}
export const signPublicationProvenance = (claims: PublicationClaims, options: AuthoritySignOptions): Promise<PublicationEnvelope> => signEnvelope('publication-provenance', claims, options);
export const signWebhookProvenance = (claims: WebhookClaims, options: AuthoritySignOptions): Promise<WebhookEnvelope> => signEnvelope('webhook-event', claims, options);
export const signSdkReleaseProvenance = (claims: SdkReleaseClaims, options: AuthoritySignOptions): Promise<SdkReleaseEnvelope> => signEnvelope('sdk-release', claims, options);
export const verifyWebhookProvenance = (envelope: WebhookEnvelope, options: WebhookVerifyOptions): { claims: WebhookClaims; envelopeSha256: string; policy: AuthorityPolicy } => verifyEnvelope('webhook-event', envelope, options);
export const verifySdkReleaseProvenance = (envelope: SdkReleaseEnvelope, options: { authority: AuthorityState; pins: AuthorityPins; expected: SdkReleaseClaims; previousPolicy?: AuthorityPolicy | null; now?: number }): { claims: SdkReleaseClaims; envelopeSha256: string; policy: AuthorityPolicy } => verifyEnvelope('sdk-release', envelope, options);
function evidence(claims: PublicationClaims): string {
  const { sequence: _sequence, previousEnvelopeSha256: _envelope, previousManifestSha256: _manifest, ...content } = claims;
  return provenanceFingerprint(content);
}
function floor(value: PublicationFloor): void {
  if (!exact(value, ['schema', 'source', 'issuer', 'tenant', 'audience', 'policy', 'sequence', 'envelopeSha256', 'manifestSha256', 'cursor',
    'withdrawalsSha256', 'evidenceSha256']) || value.schema !== 'ki.kpp.publication-floor.v2' || !uint(value.sequence, true) ||
      !hash(value.envelopeSha256) || !hash(value.manifestSha256) || !hash(value.withdrawalsSha256) || !hash(value.evidenceSha256) ||
      value.cursor !== null && !uint(value.cursor)) refuse();
  identity(value); policy(value.policy);
  if (value.issuer !== value.policy.issuer || value.tenant !== value.policy.tenant || value.audience !== value.policy.audience ||
      !equal(value.source, value.policy.source)) refuse();
}
export function verifyPublicationProvenance(envelope: PublicationEnvelope, options: PublicationVerifyOptions): {
  claims: PublicationClaims; envelopeSha256: string; policy: AuthorityPolicy; nextFloor: PublicationFloor;
} {
  const minimum = options.minimum ? clone(options.minimum) : null;
  if (minimum) floor(minimum);
  const verified = verifyEnvelope('publication-provenance', envelope, { ...options, previousPolicy: minimum?.policy });
  const c = verified.claims, s = c.source, subjectValue = { sourceId: s.sourceId, scopeId: s.scopeId, partition: s.partition, publisherId: s.publisherId };
  const nextFloor: PublicationFloor = { schema: 'ki.kpp.publication-floor.v2', source: subjectValue, issuer: verified.policy.issuer,
    tenant: verified.policy.tenant, audience: verified.policy.audience, policy: verified.policy, sequence: c.sequence,
    envelopeSha256: verified.envelopeSha256, manifestSha256: c.manifestSha256, cursor: c.cursor,
    withdrawalsSha256: c.withdrawalsSha256, evidenceSha256: evidence(c) };
  if (minimum) {
    if (!equal(minimum.source, subjectValue) || minimum.issuer !== nextFloor.issuer || minimum.tenant !== nextFloor.tenant || minimum.audience !== nextFloor.audience) refuse();
    if (verified.envelopeSha256 === minimum.envelopeSha256) {
      if (!equal(minimum, nextFloor)) refuse('KPP_PUBLICATION_ROLLBACK');
    } else {
      if (BigInt(c.sequence) !== BigInt(minimum.sequence) + 1n || c.previousEnvelopeSha256 !== minimum.envelopeSha256 ||
          c.previousManifestSha256 !== minimum.manifestSha256 || (c.cursor === null) !== (minimum.cursor === null)) refuse('KPP_PUBLICATION_HISTORY_REQUIRED');
      if (c.manifestSha256 === minimum.manifestSha256) {
        if (nextFloor.evidenceSha256 !== minimum.evidenceSha256 || c.cursor !== minimum.cursor || c.withdrawalsSha256 !== minimum.withdrawalsSha256) refuse('KPP_PUBLICATION_ROLLBACK');
      } else if (c.cursor !== null && BigInt(c.cursor) <= BigInt(minimum.cursor!)) refuse('KPP_PUBLICATION_ROLLBACK');
    }
  } else if (options.bootstrap !== true && (c.sequence !== '1' || c.previousEnvelopeSha256 !== null || c.previousManifestSha256 !== null)) refuse('KPP_PUBLICATION_BOOTSTRAP_REQUIRED');
  return frozen({ ...verified, nextFloor }, PROVENANCE_MAX_BYTES);
}
/** Authenticates only an exact previously committed receipt; never returns an admission floor. */
export function verifyHistoricalPublicationProvenance(envelope: PublicationEnvelope, options: {
  authority: AuthorityState; pins: AuthorityPins; accepted: PublicationFloor; now?: number;
}): { historical: true; claims: PublicationClaims; envelopeSha256: string; policy: AuthorityPolicy } {
  const accepted = clone(options.accepted); floor(accepted);
  if (provenanceFingerprint(envelope) !== accepted.envelopeSha256 || !equal(options.authority.policy, accepted.policy)) refuse();
  const historicalPins: AuthorityPins = { ...options.pins, minimumRootEpoch: accepted.policy.rootEpoch,
    minimumIssuerEpoch: accepted.policy.issuerEpoch, minimumTrustEpoch: accepted.policy.trustEpoch };
  const verified = verifyEnvelope('publication-provenance', envelope, { authority: options.authority, pins: historicalPins,
    expected: envelope.statement.claims, now: options.now }, true);
  if (verified.claims.sequence !== accepted.sequence || verified.claims.manifestSha256 !== accepted.manifestSha256 ||
      verified.claims.cursor !== accepted.cursor || verified.claims.withdrawalsSha256 !== accepted.withdrawalsSha256 ||
      evidence(verified.claims) !== accepted.evidenceSha256 || !equal(verified.policy, accepted.policy)) refuse();
  return frozen({ historical: true as const, ...verified }, PROVENANCE_MAX_BYTES);
}
