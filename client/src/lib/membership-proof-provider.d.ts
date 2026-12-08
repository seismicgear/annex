declare module '@annex-membership-proof/provider' {
  type ProofCircuit = 'membership_v2' | 'channel_eligibility' | 'link_pseudonyms' | 'federation_attestation';
  interface ProofDescriptor { protocol: string; suite: string; circuit: ProofCircuit; program_sha256: string }
  export const artifact: Readonly<{ schema: string; wasmSha256: string; sourceSha256: string; wasmMaximumBytes: number; peakBytes: number; descriptors: Record<ProofCircuit, ProofDescriptor> }>;
  export function initialize(): Promise<void>;
  export function descriptor(circuit: string): string;
  export function prove(circuit: string, input: string): string;
  export function verify(proof: string, signals: string): boolean;
}

