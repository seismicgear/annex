import type { MembershipStarkProof } from './membership-verification-input';
import { validateMembershipVerification } from './membership-verification-input';
import { PROOF_QUEUE_TIMEOUT_MS } from './proof-memory-lease';
export const MEMBERSHIP_VERIFICATION_TIMEOUT_MS = 30_000;
type Job = { signals: string[]; proof: MembershipStarkProof; resolve: (valid: boolean) => void; reject: (error: Error) => void; expires: number };
const queued: Job[] = [];
let active: { cancel: () => void } | null = null;

/** The one-shot worker holds the same-origin Web Lock until it is terminated. */
export function verifyMembershipProof(signals: string[], proof: MembershipStarkProof): Promise<boolean> {
  validateMembershipVerification(signals, proof);
  if (queued.length >= 2) return Promise.reject(new Error('The proof verification queue is full.'));
  return new Promise((resolve, reject) => {
    queued.push({ signals: [...signals], proof: { ...proof }, resolve, reject, expires: performance.now() + PROOF_QUEUE_TIMEOUT_MS });
    startNext();
  });
}
export function cancelMembershipVerifications(): void {
  const error = new Error('Membership verification was cancelled.');
  for (const job of queued.splice(0)) job.reject(error);
  active?.cancel();
}
function startNext(): void {
  if (active) return;
  const job = queued.shift(); if (!job) return;
  if (performance.now() >= job.expires) { job.reject(new Error('Membership verification queue expired.')); queueMicrotask(startNext); return; }
  let worker: Worker;
  try { worker = new Worker(new URL('../workers/membership-verification.worker.ts', import.meta.url), { type: 'module' }); }
  catch { job.reject(new Error('The membership verifier could not start.')); queueMicrotask(startNext); return; }
  const jobId = crypto.randomUUID(); let finished = false;
  let timer: ReturnType<typeof setTimeout>;
  const finish = (result: boolean | Error) => {
    if (finished) return; finished = true;
    clearTimeout(timer);
    worker.onmessage = null; worker.onerror = null; worker.onmessageerror = null;
    // This exact worker owns both the origin-wide lock and its WASM allocation.
    worker.terminate(); active = null;
    if (result instanceof Error) job.reject(result); else job.resolve(result);
    queueMicrotask(startNext);
  };
  active = { cancel: () => finish(new Error('Membership verification was cancelled.')) };
  timer = setTimeout(() => finish(new Error('The proof memory lease timed out.')), Math.max(1, job.expires - performance.now()));
  worker.onerror = () => finish(new Error('The membership verifier failed.'));
  worker.onmessageerror = () => finish(new Error('The membership verifier returned an unreadable response.'));
  worker.onmessage = event => {
    const result = event.data as Record<string, unknown> | null;
    if (!result || result.jobId !== jobId) return;
    if (result.kind === 'lease') {
      clearTimeout(timer); timer = setTimeout(() => finish(new Error('Membership verification timed out.')), MEMBERSHIP_VERIFICATION_TIMEOUT_MS); return;
    }
    if (result.kind === 'result' && typeof result.valid === 'boolean') finish(result.valid);
    else finish(new Error('The membership verifier could not verify this proof.'));
  };
  try { worker.postMessage({ kind: 'verify', jobId, signals: job.signals, proof: job.proof }); }
  catch { finish(new Error('The membership verifier could not receive this proof.')); }
}
