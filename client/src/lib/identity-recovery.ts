/** Public local recovery facade. Only sealed artifacts or a restored identity ID leave its worker. */
import { getCredentialContext, isCredentialContextCurrent, subscribeCredentialContext } from '@/api/core';
import { RECOVERY_MAX_WIRE } from './recovery-envelope';
export interface IdentityRecoveryArtifacts { archive: string; recoveryKey: string; archiveId: string; records: number }
function operation<T>(request: Record<string, unknown>, signal?: AbortSignal): Promise<T> {
  if (signal?.aborted) return Promise.reject(new Error('Recovery operation was canceled'));
  const context = getCredentialContext();
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('../workers/recovery.worker.ts', import.meta.url), { type: 'module', name: 'annex-local-recovery' });
    let finished = false, unsubscribe = () => {};
    const finish = (error?: Error, result?: T) => {
      if (finished) return; finished = true; clearTimeout(timeout); unsubscribe();
      signal?.removeEventListener('abort', canceled); worker.terminate();
      if (error) reject(error); else resolve(result!);
    };
    const canceled = () => finish(new Error('Recovery operation was canceled'));
    const timeout = setTimeout(() => finish(new Error('Recovery operation exceeded its time limit')), 120000);
    unsubscribe = subscribeCredentialContext(() => { if (!isCredentialContextCurrent(context)) canceled(); });
    signal?.addEventListener('abort', canceled, { once: true });
    worker.onerror = () => finish(new Error('The local recovery worker stopped'));
    worker.onmessageerror = () => finish(new Error('Invalid recovery response'));
    worker.onmessage = event => {
      if (!isCredentialContextCurrent(context) || signal?.aborted) { canceled(); return; }
      const message = event.data as { version?: number; error?: unknown; result?: T };
      if (!message || message.version !== 3) { finish(new Error('Invalid recovery response')); return; }
      if (message.error) finish(new Error(typeof message.error === 'string' ? message.error : 'Recovery failed'));
      else finish(undefined, message.result);
    };
    try { worker.postMessage({ version: 3, ...request }); } catch { finish(new Error('Recovery operation could not start')); }
  });
}
export async function createIdentityRecoveryBackup(identityId: string, signal?: AbortSignal): Promise<IdentityRecoveryArtifacts> {
  const result = await operation<IdentityRecoveryArtifacts>({ operation: 'create', identityId }, signal);
  if (!result || typeof result.archive !== 'string' || result.archive.length > RECOVERY_MAX_WIRE ||
    typeof result.recoveryKey !== 'string' || result.recoveryKey.length > 4096 || !/^[0-9a-f-]{36}$/.test(result.archiveId) ||
    !Number.isSafeInteger(result.records) || result.records < 0 || result.records > 10000) throw new Error('Invalid recovery artifacts');
  return result;
}
export async function restoreIdentityRecoveryBackup(archive: string, recoveryKey: string, signal?: AbortSignal) {
  if (archive.length > RECOVERY_MAX_WIRE || recoveryKey.length > 4096) throw new Error('The selected recovery artifacts exceed their size limits');
  const result = await operation<{ identityId: string; records: number }>({ operation: 'restore', archive, recoveryKey }, signal);
  if (!result || !/^[0-9a-f-]{36}$/.test(result.identityId) || !Number.isSafeInteger(result.records) || result.records < 0 || result.records > 10000)
    throw new Error('Invalid restored identity receipt');
  return result;
}
