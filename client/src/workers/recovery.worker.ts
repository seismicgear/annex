/// <reference lib="webworker" />
/** One bounded local recovery operation; private identity/keyring contents never cross RPC. */
import { createIdentityRecovery, restoreIdentityRecovery } from '@/lib/recovery-custody';
import { RECOVERY_MAX_WIRE } from '@/lib/recovery-envelope';
const endpoint = self as unknown as DedicatedWorkerGlobalScope;
let started = false, retired = false;
function current(): void { if (retired) throw new Error('Recovery operation was canceled'); }
endpoint.onmessage = event => {
  const value = event.data as { version?: unknown; operation?: unknown; identityId?: unknown; archive?: unknown; recoveryKey?: unknown };
  if (started || !value || value.version !== 3) { retired = true; endpoint.close(); return; }
  started = true;
  void (async () => {
    try {
      let result: unknown;
      if (value.operation === 'create' && typeof value.identityId === 'string' && value.identityId.length <= 64)
        result = await createIdentityRecovery(value.identityId, current);
      else if (value.operation === 'restore' && typeof value.archive === 'string' && value.archive.length <= RECOVERY_MAX_WIRE &&
        typeof value.recoveryKey === 'string' && value.recoveryKey.length <= 4096)
        result = await restoreIdentityRecovery(value.archive, value.recoveryKey, current);
      else throw new Error('Invalid bounded recovery operation');
      current(); endpoint.postMessage({ version: 3, result });
    } catch {
      // Parser and crypto errors must never echo recovery-key or plaintext bytes.
      if (!retired) endpoint.postMessage({ version: 3, error: value.operation === 'restore'
        ? 'The backup could not be restored. Use its matching recovery key and keep existing local custody unchanged.'
        : 'The complete encrypted backup could not be created. Existing identity and encryption custody have been kept.' });
    } finally { retired = true; endpoint.close(); }
  })();
};
endpoint.onmessageerror = () => { retired = true; endpoint.close(); };
