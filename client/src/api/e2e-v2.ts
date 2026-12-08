/** Public normal-path encryption facade. Private work is owned by a bounded worker. */
import { E2eWorkerActor, type E2eWorkerApi } from '@/lib/e2e-worker-client';
import type { ExternalWrapSigner } from '@/lib/e2e-api-v2';
export type { E2eControls, ExternalWrapSigner, ExternalWrapSigningRequest } from '@/lib/e2e-api-v2';
export { parseChannelKeyState, parseChannelKeyDirectory, parseOwnChannelWraps } from '@/lib/e2e-api-v2';

export function boundE2eApiV2(pseudonym: string, externalWrapSigner?: ExternalWrapSigner): E2eWorkerApi {
  return new E2eWorkerActor(pseudonym, externalWrapSigner).api;
}
