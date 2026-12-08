import { verifyMembershipProof } from '../lib/membership-verification-core';
import { withProofMemoryLease } from '../lib/proof-memory-lease';
import type { MembershipStarkProof } from '../lib/membership-verification-input';
let admitted = false;
self.onmessage = (event: MessageEvent<{ kind: string; jobId: string; signals: string[]; proof: MembershipStarkProof }>) => {
  const message = event.data;
  if (admitted || !message || message.kind !== 'verify' || typeof message.jobId !== 'string') return;
  admitted = true;
  void withProofMemoryLease(async () => {
    self.postMessage({ kind: 'lease', jobId: message.jobId });
    try {
      const valid = await verifyMembershipProof(message.signals, message.proof);
      self.postMessage({ kind: 'result', jobId: message.jobId, valid });
    } catch { self.postMessage({ kind: 'error', jobId: message.jobId }); }
  }).catch(() => self.postMessage({ kind: 'error', jobId: message.jobId }));
};

