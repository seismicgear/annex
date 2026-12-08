/** One origin-wide allocator admission across windows and nested workers.
 * The callback deliberately never returns after replying. Terminating this
 * exact one-shot worker releases its Web Lock and its WASM memory together.
 */
export const PROOF_MEMORY_LOCK = 'annex-membership-stark-v3-memory';
export const PROOF_QUEUE_TIMEOUT_MS = 30_000;
export async function withProofMemoryLease(operation: () => Promise<void>): Promise<never> {
  if (!globalThis.navigator?.locks) throw new Error('The current proof runtime requires an origin-wide memory lease');
  const cancellation = new AbortController();
  const timeout = setTimeout(() => cancellation.abort(), PROOF_QUEUE_TIMEOUT_MS);
  try {
    await navigator.locks.request(PROOF_MEMORY_LOCK, { mode: 'exclusive', signal: cancellation.signal }, async () => {
      clearTimeout(timeout);
      await operation();
      // The parent terminates the worker after its result/error. Releasing here
      // would allow another tab to allocate while this worker still holds memory.
      await new Promise<never>(() => {});
    });
  } finally { clearTimeout(timeout); }
  throw new Error('Proof memory lease ended');
}

