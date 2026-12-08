/** Normal encryption actors are scoped to the exact current credential generation. */
import { getCredentialContext, subscribeCredentialContext, StaleCredentialContextError } from '@/api/core';
import type { E2eControls } from '@/api/e2e-v2';
import { E2eWorkerActor, type E2eManagerProxy } from './e2e-worker-client';
import { cancelMembershipVerifications } from './membership-verification';
import { clearVerifiedChannels } from './verified-channel';

const actors = new Map<string, E2eWorkerActor>();
function actor(pseudonym: string): E2eWorkerActor {
  const context = getCredentialContext();
  if (context.pseudonymId !== pseudonym) throw new StaleCredentialContextError('Encryption identity');
  const namespace = JSON.stringify([context.serial, context.baseUrl, pseudonym]);
  let current = actors.get(namespace);
  if (current) {
    try { current.assertCurrent(); return current; }
    catch { current.forget(); actors.delete(namespace); }
  }
  if (actors.size >= 8) throw new Error('Encryption context limit reached');
  current = new E2eWorkerActor(pseudonym); actors.set(namespace, current); return current;
}
export function getE2eControls(pseudonym: string): E2eControls { return actor(pseudonym).api; }
export function getE2eChannelManager(pseudonym: string): E2eManagerProxy { return actor(pseudonym).manager; }
export function clearE2eManagers(): void {
  for (const current of actors.values()) current.forget();
  actors.clear(); cancelMembershipVerifications(); clearVerifiedChannels();
}
subscribeCredentialContext(() => clearE2eManagers());

/** Close all worker-owned handles before the existing explicit fresh-install deletion. */
export async function resetE2eDbHandle(): Promise<void> {
  const current = [...actors.values()]; actors.clear();
  try { await Promise.all(current.map(value => value.closeDatabase())); }
  finally { for (const value of current) value.forget(); cancelMembershipVerifications(); clearVerifiedChannels(); }
}
