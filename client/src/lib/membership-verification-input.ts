/** Shared wire validation. The verifier program is selected by the build, never by a peer. */
export const MEMBERSHIP_PROOF_PROTOCOL = 'annex-membership-stark-v3' as const;
export const MEMBERSHIP_PROOF_SUITE = 'plonky3-0.8.0-hiding-fri-goldilocks5-sha512' as const;
export const MAX_PROOF_BYTES = 16 * 1024 * 1024;
export const MAX_PROOF_WIRE_BYTES = Math.ceil(MAX_PROOF_BYTES / 3) * 4 + 4096;
export const BN254_FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export type ProofCircuit = 'membership_v2' | 'channel_eligibility' | 'link_pseudonyms' | 'federation_attestation';
export interface ProofDescriptor {
  protocol: typeof MEMBERSHIP_PROOF_PROTOCOL;
  suite: typeof MEMBERSHIP_PROOF_SUITE;
  circuit: ProofCircuit;
  program_sha256: string;
}
export interface MembershipStarkProof extends ProofDescriptor { proof: string }
export type MembershipProof = MembershipStarkProof;

const COUNTS: Record<ProofCircuit, number> = {
  membership_v2: 5, channel_eligibility: 4, link_pseudonyms: 4, federation_attestation: 3,
};
const HEX = /^[0-9a-f]{64}$/;
function canonicalBase64(value: string): boolean {
  const end = value.length - (value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0);
  for (let i = 0; i < end; i++) {
    const c = value.charCodeAt(i);
    if (!(c >= 65 && c <= 90 || c >= 97 && c <= 122 || c >= 48 && c <= 57 || c === 43 || c === 47)) return false;
  }
  return end >= 2;
}
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function canonicalField(value: unknown): value is string {
  return typeof value === 'string' && /^(0|[1-9][0-9]{0,76})$/.test(value) && BigInt(value) < BN254_FR;
}

export function validateProofDescriptor(value: unknown): asserts value is ProofDescriptor {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid proof descriptor.');
  const v = value as Record<string, unknown>;
  if (v.protocol !== MEMBERSHIP_PROOF_PROTOCOL || v.suite !== MEMBERSHIP_PROOF_SUITE
    || typeof v.circuit !== 'string' || !Object.hasOwn(COUNTS, v.circuit)
    || typeof v.program_sha256 !== 'string' || !HEX.test(v.program_sha256)) {
    throw new Error('Unsupported membership proof provider or program.');
  }
}

export function validateProofWire(proof: unknown): asserts proof is MembershipStarkProof {
  validateProofDescriptor(proof);
  const value = proof as unknown as Record<string, unknown>;
  if (Object.keys(value).length !== 5 || !Object.keys(value).every(key =>
    ['protocol', 'suite', 'circuit', 'program_sha256', 'proof'].includes(key))) {
    throw new Error('Unknown proof field.');
  }
  const encoded = value.proof;
  if (typeof encoded !== 'string' || !encoded.length || encoded.length > Math.ceil(MAX_PROOF_BYTES / 3) * 4
    || encoded.length % 4 !== 0 || !canonicalBase64(encoded)) throw new Error('Invalid bounded proof encoding.');
  const padding = encoded.endsWith('==') ? 2 : encoded.endsWith('=') ? 1 : 0;
  if (encoded.length / 4 * 3 - padding > MAX_PROOF_BYTES
    || padding === 2 && (ALPHABET.indexOf(encoded.at(-3)!) & 15) !== 0
    || padding === 1 && (ALPHABET.indexOf(encoded.at(-2)!) & 3) !== 0) {
    throw new Error('Noncanonical proof encoding.');
  }
}

export function validateProofVerification(signals: unknown, proof: unknown, circuit: ProofCircuit): asserts proof is MembershipStarkProof {
  validateProofWire(proof);
  if (proof.circuit !== circuit || !Array.isArray(signals) || signals.length !== COUNTS[circuit]
    || !signals.every(canonicalField)) throw new Error('Invalid canonical proof public inputs.');
}

export function validateMembershipVerification(signals: unknown, proof: unknown): asserts proof is MembershipStarkProof {
  validateProofVerification(signals, proof, 'membership_v2');
}
