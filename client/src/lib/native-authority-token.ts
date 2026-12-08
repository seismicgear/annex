/** Current native authority tokens are resolved only through independently installed roots. */
import { sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { currentDeviceAuthority, refreshDeviceAuthority, acquireDeviceAuthorityEffectLease, strictHex, verifyDual,
  type DeviceAuthorityPurpose, type DeviceAuthorityEffectLease } from './device-authority';

interface NativeAuthorityToken {
  version: 3; suite: 'ed25519+ml-dsa87'; issuer: string; tenant: string; audience: string; purpose: string;
  trust_epoch: number; key_id: string; checkpoint_sha256: string; payload_sha512: string; payload_bytes: number; signature_hex: string;
}
const encoder = new TextEncoder();
const fields = ['version', 'suite', 'issuer', 'tenant', 'audience', 'purpose', 'trust_epoch',
  'key_id', 'checkpoint_sha256', 'payload_sha512', 'payload_bytes', 'signature_hex'];

export async function verifyNativeAuthorityToken(wire: unknown, payload: Uint8Array, expected: {
  identity: string; purpose: DeviceAuthorityPurpose;
}): Promise<DeviceAuthorityEffectLease> {
  if (typeof wire !== 'string' || encoder.encode(wire).length > 16 * 1024 || payload.byteLength > 32 * 1024 * 1024) {
    throw new Error('Native authority token exceeds its bound');
  }
  let token: NativeAuthorityToken;
  try { token = JSON.parse(wire) as NativeAuthorityToken; }
  catch { throw new Error('Native authority token is malformed'); }
  if (!token || typeof token !== 'object' || Array.isArray(token)
    || Object.keys(token).length !== fields.length || fields.some(key => !Object.hasOwn(token, key))
    || token.version !== 3 || token.suite !== 'ed25519+ml-dsa87'
    || token.issuer !== expected.identity || token.purpose !== expected.purpose || token.audience !== expected.purpose
    || !Number.isSafeInteger(token.trust_epoch) || token.trust_epoch < 1
    || !Number.isSafeInteger(token.payload_bytes) || token.payload_bytes !== payload.byteLength
    || token.payload_sha512 !== bytesToHex(sha512(payload))) throw new Error('Native authority token has another payload or scope');
  strictHex(token.key_id, 32); strictHex(token.checkpoint_sha256, 32); strictHex(token.payload_sha512, 64);
  let authority = await currentDeviceAuthority(expected.identity);
  if (token.trust_epoch > authority.trust_epoch) authority = await refreshDeviceAuthority(expected.identity);
  const checkpoint = authority.authority.checkpoints.at(-1)!;
  if (token.trust_epoch !== authority.trust_epoch || token.key_id !== authority.issuer_key_id
    || token.checkpoint_sha256 !== authority.authority_checkpoint_sha256 || token.tenant !== checkpoint.tenant
    || !checkpoint.authorized_purposes.includes(expected.purpose)) throw new Error('Native authority issuer is retired or outside this purpose');
  const lease = await acquireDeviceAuthorityEffectLease(expected.identity, {
    purpose: expected.purpose, trustEpoch: token.trust_epoch, checkpointSha256: token.checkpoint_sha256,
  });
  try {
    lease.assertCurrent();
    const bytes = encoder.encode(JSON.stringify(['annex-native-authority-v3', 3, token.suite, token.issuer, token.tenant,
      token.audience, token.purpose, token.trust_epoch, token.key_id, token.checkpoint_sha256, token.payload_sha512, token.payload_bytes]));
    if (!verifyDual(strictHex(checkpoint.issuer_public_hex, 2624), bytes, strictHex(token.signature_hex, 4691))) {
      throw new Error('Both native authority signatures are required');
    }
    lease.assertCurrent(); return lease;
  } catch (error) { lease.close(); throw error; }
}
