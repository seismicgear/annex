import { validateAuthority, verifyWebhookProvenance } from './authority.js';
import { KppError } from './errors.js';
import { AUTHORITY_WORKER_WIRE, projectAuthorityWorkerRequest, projectAuthorityWorkerResult } from './authority-worker.js';

interface AuthorityWorkerScope {
  onmessage: ((event: MessageEvent<unknown>) => void) | null;
  postMessage(value: unknown): void;
  close(): void;
  importScripts: (...urls: string[]) => void;
}
const scope = globalThis as unknown as AuthorityWorkerScope;
if ('document' in globalThis || typeof scope.postMessage !== 'function' || typeof scope.importScripts !== 'function')
  throw new Error('AUTHORITY_WORKER_CONTEXT_REQUIRED');

scope.onmessage = event => {
  let id: string | null = null;
  try {
    const request = projectAuthorityWorkerRequest(event.data);
    id = request.id;
    const job = request.job;
    const result = job.operation === 'validate-authority'
      ? validateAuthority(job.input.state, job.input.options)
      : verifyWebhookProvenance(job.input.envelope, job.input.options);
    scope.postMessage({ schema: AUTHORITY_WORKER_WIRE, id, result: projectAuthorityWorkerResult(job.operation, result) });
  } catch (error) {
    if (id === null) { scope.close(); return; }
    const code = error instanceof KppError ? error.code : 'KPP_AUTHORITY_VERIFICATION_FAILED';
    const status = error instanceof KppError ? error.status : 403;
    scope.postMessage({ schema: AUTHORITY_WORKER_WIRE, id, error: { code, status } });
  }
};
