import type { WireSourceIdentity } from './wire.js';

export type AuthorityPurpose = 'publication-provenance' | 'webhook-event' | 'sdk-release';
export type AuthorityRole = 'classical' | 'postQuantum' | 'hashBased';
export type AuthoritySubject = Pick<WireSourceIdentity, 'sourceId' | 'scopeId' | 'partition' | 'publisherId'>;
export interface AuthorityPublicKey {
  keyId: string;
  algorithm: 'Ed25519' | 'ML-DSA-87' | 'SLH-DSA-SHA2-256s';
  /** Canonical base64url of the algorithm's standard fixed-size public bytes. */
  publicKey: string;
}
export interface AuthorityRoots {
  schema: 'ki.sdk.offline-roots.v2'; version: 2;
  suite: 'Ed25519+ML-DSA-87+SLH-DSA-SHA2-256s';
  tenant: string; rootEpoch: number; revokedKeyIds: string[];
  classical: AuthorityPublicKey; postQuantum: AuthorityPublicKey; hashBased: AuthorityPublicKey;
}
export interface AuthorityPins {
  rootsSha256: string; issuer: string; tenant: string; audience: string;
  source: AuthoritySubject | null;
  minimumRootEpoch: number; minimumIssuerEpoch: number; minimumTrustEpoch: number;
}
export interface AuthorityGrant {
  schema: 'ki.sdk.issuer-grant.v2'; version: 2; suite: 'Ed25519+ML-DSA-87';
  issuer: string; tenant: string; audience: string; source: AuthoritySubject | null;
  purposes: AuthorityPurpose[]; rootsSha256: string;
  rootEpoch: number; issuerEpoch: number; trustEpoch: number;
  notBefore: number; expiresAt: number;
  classical: AuthorityPublicKey; postQuantum: AuthorityPublicKey;
}
export interface AuthorityPolicy {
  schema: 'ki.sdk.authority-policy.v2'; version: 2;
  issuer: string; tenant: string; audience: string; source: AuthoritySubject | null;
  rootsSha256: string; rootEpoch: number; issuerEpoch: number; trustEpoch: number;
  grantSha256: string; revokedKeyIds: string[]; retired: boolean;
}
export type DualSignatures = { classical: string; postQuantum: string };
export type RootSignatures = DualSignatures & { hashBased: string };
export interface AuthorityLifecycleStatement {
  schema: 'ki.sdk.issuer-lifecycle.v2'; version: 2;
  action: 'enroll' | 'rotate' | 'revoke' | 'recover';
  previousPolicySha256: string; grant: AuthorityGrant; policy: AuthorityPolicy;
}
export interface AuthorityIssuerRequest {
  schema: 'ki.sdk.issuer-request.v2'; statement: AuthorityLifecycleStatement;
  possession: DualSignatures | null;
}
export interface AuthorityCertificate {
  schema: 'ki.sdk.issuer-certificate.v2'; statement: AuthorityLifecycleStatement;
  approvals: RootSignatures;
}
export interface AuthorityState {
  policy: AuthorityPolicy; bundle: { roots: AuthorityRoots; certificate: AuthorityCertificate };
}
export interface AuthoritySigner {
  readonly classicalKeyId: string; readonly postQuantumKeyId: string;
  sign(bytes: Uint8Array): Promise<DualSignatures>;
}
export interface AuthorityRootSigner {
  readonly role: AuthorityRole; readonly keyId: string;
  sign(bytes: Uint8Array): Promise<string>;
}
export interface AuthoritySignOptions {
  authority: AuthorityState; pins: AuthorityPins; signer: AuthoritySigner;
  /** Unix seconds, bound into both signatures. */
  issuedAt: number; expiresAt: number;
}
export interface PublicationClaims {
  source: WireSourceIdentity; manifestSha256: string; discoverySha256: string;
  artifacts: { url: string; sha256: string; byteLength: number }[];
  changes: { sha256: string; byteLength: number }[];
  sequence: string; previousEnvelopeSha256: string | null; previousManifestSha256: string | null;
  cursor: string | null; withdrawalsSha256: string;
}
export interface WebhookClaims {
  eventId: string; timestamp: number; destination: string; subscriptionId: string; bodySha256: string;
}
export interface SdkReleaseClaims {
  manifestSha256: string;
  artifacts: { path: string; sha256: string; byteLength: number }[];
  source: { repository: string; commit: string; tree: string };
}
export interface AuthorityBinding {
  domain: 'KI-SDK-PROVENANCE'; version: 2; suite: 'Ed25519+ML-DSA-87';
  issuer: string; tenant: string; audience: string; purpose: AuthorityPurpose;
  rootsSha256: string; certificateSha256: string; policySha256: string;
  rootEpoch: number; issuerEpoch: number; trustEpoch: number;
  classicalKeyId: string; postQuantumKeyId: string;
}
export interface AuthorityEnvelope<T> {
  schema: 'ki.sdk.provenance.v2';
  statement: { authority: AuthorityBinding; issuedAt: number; expiresAt: number; claims: T };
  signatures: DualSignatures;
}
export type PublicationEnvelope = AuthorityEnvelope<PublicationClaims>;
export type WebhookEnvelope = AuthorityEnvelope<WebhookClaims>;
export type SdkReleaseEnvelope = AuthorityEnvelope<SdkReleaseClaims>;
export interface PublicationFloor {
  schema: 'ki.kpp.publication-floor.v2';
  source: AuthoritySubject; issuer: string; tenant: string; audience: string;
  policy: AuthorityPolicy; sequence: string; envelopeSha256: string; manifestSha256: string;
  cursor: string | null; withdrawalsSha256: string; evidenceSha256: string;
}
export interface PublicationVerifyOptions {
  authority: AuthorityState; pins: AuthorityPins; expected: PublicationClaims;
  minimum?: PublicationFloor | null; now?: number;
  /** Explicit first adoption into a genuinely empty protected consumer slot. */
  bootstrap?: boolean;
}
export interface WebhookVerifyOptions {
  authority: AuthorityState; pins: AuthorityPins; expected: WebhookClaims;
  previousPolicy?: AuthorityPolicy | null; now?: number;
}
