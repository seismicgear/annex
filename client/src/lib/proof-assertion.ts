import { shippedProofDescriptor } from './membership-verification-core';
import { BN254_FR, MAX_PROOF_WIRE_BYTES, validateMembershipVerification, type MembershipStarkProof } from './membership-verification-input';

/** Matches crates/annex-server/src/proof_assertions.rs exactly. */
export interface MembershipAssertionInput {
  version: 3;
  protocolVersion: 'v2';
  root_hex: string;
  commitment_hex: string;
  topic: string;
  publicSignals: string[];
  proof: MembershipStarkProof;
}
export interface CachedMembershipAssertion extends MembershipAssertionInput { assertionRef: string }
export const MAX_ASSERTION_BODY_BYTES = MAX_PROOF_WIRE_BYTES + 16 * 1024;
export function isAssertionReference(value: unknown): value is string {
  return typeof value === 'string' && /^pq3:[0-9a-f]{64}$/.test(value);
}
export function membershipAssertion(input: MembershipAssertionInput): MembershipAssertionInput {
  validateMembershipVerification(input.publicSignals, input.proof);
  const expected = shippedProofDescriptor('membership_v2');
  const field = (value: string) => /^[0-9a-f]{64}$/.test(value) && BigInt(`0x${value}`) < BN254_FR;
  const topic = new TextEncoder().encode(input.topic);
  if (input.version !== 3 || input.protocolVersion !== 'v2' || !field(input.root_hex) || !field(input.commitment_hex)
    || input.proof.program_sha256 !== expected.program_sha256 || topic.length < 1 || topic.length > 1024
    || new TextDecoder('utf-8', { fatal: true }).decode(topic) !== input.topic
    || BigInt(input.publicSignals[0]) !== BigInt(`0x${input.root_hex}`)
    || BigInt(input.publicSignals[1]) !== BigInt(`0x${input.commitment_hex}`)) throw new Error('Invalid membership assertion binding');
  return { version: 3, protocolVersion: 'v2', root_hex: input.root_hex, commitment_hex: input.commitment_hex,
    topic: input.topic, publicSignals: [...input.publicSignals], proof: { ...input.proof } };
}
export async function membershipAssertionReference(input: MembershipAssertionInput): Promise<string> {
  const value = membershipAssertion(input), proof = value.proof;
  const bytes = new TextEncoder().encode(JSON.stringify(['annex-membership-assertion-v3', 3,
    proof.protocol, proof.suite, proof.circuit, proof.program_sha256,
    value.root_hex, value.commitment_hex, value.topic, value.publicSignals, proof.proof]));
  if (bytes.length > MAX_ASSERTION_BODY_BYTES) throw new Error('Membership assertion exceeds its bound');
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return `pq3:${Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('')}`;
}
/** The public proof remains local for certificate verification and renewal.
 * Only assertionRef is emitted in an authentication header. */
export function cachedMembershipAssertion(payload: string): CachedMembershipAssertion {
  if (payload.length > MAX_ASSERTION_BODY_BYTES || new TextEncoder().encode(payload).length > MAX_ASSERTION_BODY_BYTES)
    throw new Error('Cached membership assertion exceeds its bound');
  const raw: unknown = JSON.parse(payload);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('Invalid cached membership assertion');
  const value = raw as CachedMembershipAssertion;
  if (Object.keys(value).sort().join(',') !== 'assertionRef,commitment_hex,proof,protocolVersion,publicSignals,root_hex,topic,version'
    || !isAssertionReference(value.assertionRef)) throw new Error('A current proof assertion reference is required');
  return { ...membershipAssertion(value), assertionRef: value.assertionRef };
}
