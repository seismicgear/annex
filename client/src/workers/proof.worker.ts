import * as provider from '@annex-membership-proof/provider';
import { initializeProofProvider } from '../lib/membership-verification-core';
import { withProofMemoryLease } from '../lib/proof-memory-lease';
import { validateProofVerification, type ProofCircuit } from '../lib/membership-verification-input';
type Start = { kind: 'start'; jobId: string; circuit: ProofCircuit; input: Record<string, string | string[]> };
let admitted = false;
self.onmessage = (event: MessageEvent<Start>) => {
  const message = event.data;
  if (admitted || !message || message.kind !== 'start' || typeof message.jobId !== 'string') return;
  admitted = true;
  void withProofMemoryLease(async () => {
    self.postMessage({ kind: 'lease', jobId: message.jobId });
    let encoded = '';
    try {
      self.postMessage({ kind: 'status', jobId: message.jobId, stage: 'loading_assets' });
      await initializeProofProvider(message.circuit);
      encoded = JSON.stringify(message.input);
      if (new TextEncoder().encode(encoded).length > 32768) throw new Error('witness bound');
      self.postMessage({ kind: 'status', jobId: message.jobId, stage: 'computing_witness' });
      self.postMessage({ kind: 'status', jobId: message.jobId, stage: 'generating_proof' });
      const result = JSON.parse(provider.prove(message.circuit, encoded));
      validateProofVerification(result.publicSignals, result.proof, message.circuit);
      self.postMessage({ kind: 'result', jobId: message.jobId, proof: result.proof, publicSignals: result.publicSignals });
    } catch {
      self.postMessage({ kind: 'error', jobId: message.jobId, error: { name: 'ProofError', message: 'The current membership proof could not be produced.' } });
    } finally {
      encoded = '';
      for (const key of Object.keys(message.input)) message.input[key] = '';
      // The parent terminates this worker, including retained WASM/JS heaps.
    }
  }).catch(() => self.postMessage({ kind: 'error', jobId: message.jobId, error: { name: 'ProofQueueError', message: 'The proof memory lease could not be acquired.' } }));
};

