import { concatBytes } from '@noble/hashes/utils.js';
import { E2eError, utf8 } from './e2e';
import { acquireDeviceAuthorityEffectLease, currentDeviceAuthority, refreshDeviceAuthority, strictHex, verifyDual,
  type DeviceAuthorityEffectLease } from './device-authority';

export interface ManifestHeadWitness {
  version: 3; purpose: 'annex-channel-manifest-head'; authority_identity: string; channel_id: string;
  head_seq: number; head_hash: string; genesis_hash: string; trust_epoch: number; issuer_key_id: string;
  checkpoint_sha256: string; issued_at: number; expires_at: number; signature_hex: string; ml_dsa87_signature_hex: string;
}
export interface VerifiedManifestHead {
  readonly witness: Readonly<ManifestHeadWitness>;
  assertCurrent(): void;
  close(): void;
}
const admitted = new WeakSet<VerifiedManifestHead>();
export class ManifestHeadExpiredError extends E2eError {
  constructor() { super('The current manifest witness must be renewed'); }
}
function integer(value: unknown, minimum = 1): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < minimum) throw new Error('Invalid manifest head counter');
  return value;
}
export function parseManifestHeadWitness(value: unknown): ManifestHeadWitness {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('A current independent manifest head witness is required');
  const witness = value as ManifestHeadWitness;
  const keys = ['version', 'purpose', 'authority_identity', 'channel_id', 'head_seq', 'head_hash', 'genesis_hash', 'trust_epoch',
    'issuer_key_id', 'checkpoint_sha256', 'issued_at', 'expires_at', 'signature_hex', 'ml_dsa87_signature_hex'];
  if (Object.keys(witness).length !== keys.length || Object.keys(witness).some(key => !keys.includes(key))
    || witness.version !== 3 || witness.purpose !== 'annex-channel-manifest-head'
    || !/^annex-server:[0-9a-f]{64}$/.test(witness.authority_identity) || typeof witness.channel_id !== 'string'
    || !witness.channel_id.length || witness.channel_id.length > 256) throw new Error('Invalid manifest head witness');
  integer(witness.head_seq); integer(witness.trust_epoch); integer(witness.issued_at); integer(witness.expires_at);
  for (const hash of [witness.head_hash, witness.genesis_hash, witness.issuer_key_id, witness.checkpoint_sha256]) strictHex(hash, 32);
  strictHex(witness.signature_hex, 64); strictHex(witness.ml_dsa87_signature_hex, 4627);
  return { ...witness };
}
export async function verifyManifestHeadWitness(value: unknown, expected: {
  authorityIdentity: string; channelId: string; seq: number; hash: string; genesis: string | null;
}): Promise<VerifiedManifestHead> {
  const witness = Object.freeze(parseManifestHeadWitness(value));
  if (witness.authority_identity !== expected.authorityIdentity || witness.channel_id !== expected.channelId
    || witness.head_seq !== expected.seq || witness.head_hash !== expected.hash || witness.genesis_hash !== expected.genesis)
    throw new Error('Manifest head witness names another lineage');
  let authority = await currentDeviceAuthority(expected.authorityIdentity);
  if (witness.trust_epoch > authority.trust_epoch) authority = await refreshDeviceAuthority(expected.authorityIdentity);
  const checkpoint = authority.authority.checkpoints.at(-1)!;
  if (witness.trust_epoch !== authority.trust_epoch || witness.issuer_key_id !== authority.issuer_key_id
    || witness.checkpoint_sha256 !== authority.authority_checkpoint_sha256
    || !checkpoint.authorized_purposes.includes('annex-channel-authority') || checkpoint.audience !== expected.authorityIdentity
    || witness.expires_at > checkpoint.expires_at) throw new Error('Manifest witness issuer is not current');
  const lease: DeviceAuthorityEffectLease = await acquireDeviceAuthorityEffectLease(expected.authorityIdentity, {
    purpose: 'annex-channel-authority', trustEpoch: authority.trust_epoch, checkpointSha256: authority.authority_checkpoint_sha256,
  });
  const assertCurrent = () => {
    if (witness.expires_at <= Math.floor(Date.now() / 1000)) throw new ManifestHeadExpiredError();
    lease.withCurrent(() => {
      const now = Math.floor(Date.now() / 1000);
      if (witness.expires_at <= now) throw new ManifestHeadExpiredError();
      if (witness.issued_at > now + 5 || witness.expires_at <= witness.issued_at
        || witness.expires_at - witness.issued_at > 60) throw new Error('Manifest head witness expired');
    });
  };
  try {
    assertCurrent();
    const statement = utf8.encode(JSON.stringify(['annex-channel-manifest-head-v3', 3, witness.authority_identity, witness.channel_id,
      witness.head_seq, witness.head_hash, witness.genesis_hash, witness.trust_epoch, witness.issuer_key_id,
      witness.checkpoint_sha256, witness.issued_at, witness.expires_at]));
    if (!verifyDual(strictHex(checkpoint.issuer_public_hex, 2624), statement,
      concatBytes(strictHex(witness.signature_hex, 64), strictHex(witness.ml_dsa87_signature_hex, 4627))))
      throw new Error('Both independent manifest head signatures are required');
    assertCurrent();
    const result: VerifiedManifestHead = Object.freeze({ witness, assertCurrent, close: () => { admitted.delete(result); lease.close(); } });
    admitted.add(result); return result;
  } catch (error) { lease.close(); throw error; }
}
export function requireVerifiedManifestHead(value: VerifiedManifestHead, context?: { authorityIdentity: string; channelId: string; seq: number }): void {
  if (!admitted.has(value)) throw new Error('Historical certificates require an independently witnessed manifest head');
  value.assertCurrent();
  if (context && (value.witness.authority_identity !== context.authorityIdentity || value.witness.channel_id !== context.channelId
    || context.seq < 1 || context.seq > value.witness.head_seq)) throw new Error('Historical certificate is outside the witnessed manifest');
}
