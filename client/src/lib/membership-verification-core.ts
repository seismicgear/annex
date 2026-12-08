import * as provider from '@annex-membership-proof/provider';
import {
  validateMembershipVerification, validateProofDescriptor,
  type MembershipStarkProof, type ProofCircuit, type ProofDescriptor,
} from './membership-verification-input';

/** Metadata compiled into this client; reading it never instantiates the WASM heap. */
export function shippedProofDescriptor(circuit: ProofCircuit = 'membership_v2'): Readonly<ProofDescriptor> {
  const expected = provider.artifact.descriptors[circuit];
  validateProofDescriptor(expected);
  if (expected.circuit !== circuit) throw new Error('The shipped proof descriptor has the wrong circuit');
  return Object.freeze({ protocol: expected.protocol, suite: expected.suite,
    circuit: expected.circuit, program_sha256: expected.program_sha256 });
}

export async function initializeProofProvider(circuit: ProofCircuit): Promise<void> {
  await provider.initialize();
  const actual = JSON.parse(provider.descriptor(circuit));
  validateProofDescriptor(actual);
  const expected = shippedProofDescriptor(circuit);
  if (!expected || actual.protocol !== expected.protocol || actual.suite !== expected.suite
    || actual.circuit !== expected.circuit || actual.program_sha256 !== expected.program_sha256) {
    throw new Error('The proof program differs from the source-built provider');
  }
}
/** Worker-only mathematical verification against the source-built relation. */
export async function verifyMembershipProof(signals: string[], proof: MembershipStarkProof): Promise<boolean> {
  validateMembershipVerification(signals, proof);
  await initializeProofProvider('membership_v2');
  return provider.verify(JSON.stringify(proof), JSON.stringify(signals));
}

