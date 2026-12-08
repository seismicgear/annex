/** UI observations of independently verified history. No directory response populates this store. */
import { getCredentialContext } from '@/api/core';
import type { ManifestHistory } from './e2e-manifest-session';
import { projectVerifiedChannel, type VerifiedChannelView } from './verified-channel-view';
export type { VerifiedChannelView } from './verified-channel-view';

const views = new Map<string, VerifiedChannelView>();
const listeners = new Set<() => void>();
function key(pseudonym: string, channelId: string): string {
  return JSON.stringify([getCredentialContext().serial, pseudonym, channelId]);
}
export function observeVerifiedChannel(pseudonym: string, history: ManifestHistory): void {
  observeVerifiedChannelView(pseudonym, projectVerifiedChannel(history));
}
export function observeVerifiedChannelView(pseudonym: string, value: VerifiedChannelView): void {
  const validHash = (input: unknown) => typeof input === 'string' && /^[0-9a-f]{64}$/.test(input);
  if (!value || !/^annex-server:[0-9a-f]{64}$/.test(value.authorityIdentity) || typeof value.channelId !== 'string'
    || !value.channelId.length || value.channelId.length > 256 || typeof value.trusted !== 'boolean' || typeof value.enabled !== 'boolean'
    || !['eligible_self_join', 'moderator_admission'].includes(value.joinPolicy)
    || value.genesisHash !== null && !validHash(value.genesisHash) || value.headHash !== null && !validHash(value.headHash)
    || !Array.isArray(value.members) || value.members.length > 10000
    || value.members.some(member => !validHash(member.pseudonym) || !['member', 'moderator'].includes(member.role)
      || !Array.isArray(member.devices) || member.devices.length > 64 || !member.devices.every(validHash))) throw new Error('Invalid verified channel display');
  const snapshot = structuredClone(value);
  const id = key(pseudonym, value.channelId);
  if (JSON.stringify(views.get(id)) === JSON.stringify(snapshot)) return;
  views.set(id, snapshot);
  for (const listener of listeners) listener();
}
export function getVerifiedChannel(pseudonym: string, channelId: string): VerifiedChannelView | null {
  return views.get(key(pseudonym, channelId)) ?? null;
}
export function subscribeVerifiedChannels(listener: () => void): () => void {
  listeners.add(listener); return () => { listeners.delete(listener); };
}
export function clearVerifiedChannels(): void {
  views.clear(); for (const listener of listeners) listener();
}
