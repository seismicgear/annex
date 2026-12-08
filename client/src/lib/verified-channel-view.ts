import type { ManifestHistory } from './e2e-manifest-session';
import type { JoinPolicy } from './e2e-manifest';

export interface VerifiedChannelView {
  authorityIdentity: string; channelId: string; genesisHash: string | null; headHash: string | null;
  trusted: boolean; enabled: boolean; joinPolicy: JoinPolicy;
  members: { pseudonym: string; role: 'member' | 'moderator'; devices: string[] }[];
}
/** Display-only projection. Proofs, certificate copies and history caches remain in the worker. */
export function projectVerifiedChannel(history: ManifestHistory): VerifiedChannelView {
  const value = history.final;
  return { authorityIdentity: value.authorityIdentity, channelId: value.channelId,
    genesisHash: value.head?.genesisHash ?? null, headHash: value.head?.hash ?? null, trusted: history.trusted,
    enabled: value.enabled, joinPolicy: value.joinPolicy,
    members: [...value.members].map(([pseudonym, member]) => ({ pseudonym, role: member.role, devices: [...member.devices.keys()].sort() }))
      .sort((left, right) => left.pseudonym.localeCompare(right.pseudonym)) };
}
