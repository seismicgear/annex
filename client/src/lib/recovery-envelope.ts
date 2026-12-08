/** Recovery custody uses one XWing recipient. Both KEM components derive the wrapping key. */
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { xwingKeyPair, encapsulateHybrid, decapsulateHybrid, randomSecret } from './post-quantum';
import { toBase64, toHex, utf8 } from './e2e';
import { decodeCanonicalBase64, decodeUtf8Strict } from './e2e-v2';

export const RECOVERY_SUITE = 'xwing-mlkem768-x25519-hkdf-sha256-chacha20poly1305';
export const RECOVERY_MAX_PLAINTEXT = 16 * 1024 * 1024;
export const RECOVERY_MAX_WIRE = 24 * 1024 * 1024;
export interface RecoveryScope { identityId: string; pseudonymId: string | null; serverSlug: string }
interface Header {
  format: 'annex.recovery-archive'; version: 3; suite: typeof RECOVERY_SUITE;
  purpose: 'identity-and-channel-custody'; archiveId: string; createdAt: string;
  identityId: string; pseudonymId: string | null; serverSlug: string; recipientSha256: string;
}
interface Envelope extends Header { kemCiphertext: string; wrappedKey: string; ciphertext: string }
interface RecoveryKey { format: 'annex.recovery-key'; version: 3; suite: typeof RECOVERY_SUITE;
  archiveId: string; recipientSha256: string; seed: string }
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HASH = /^[0-9a-f]{64}$/;
function invalid(): never { throw new Error('The encrypted backup or separate recovery key is invalid'); }
function object(value: unknown, fields: string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return invalid();
  const result = value as Record<string, unknown>;
  if (Object.keys(result).sort().join(',') !== fields.sort().join(',')) return invalid();
  return result;
}
function header(value: unknown): Header {
  const h = value as Header;
  if (!h || h.format !== 'annex.recovery-archive' || h.version !== 3 || h.suite !== RECOVERY_SUITE ||
    h.purpose !== 'identity-and-channel-custody' || !UUID.test(h.archiveId) || !UUID.test(h.identityId) ||
    typeof h.createdAt !== 'string' || h.createdAt.length !== 24 || !Number.isFinite(Date.parse(h.createdAt)) ||
    new Date(h.createdAt).toISOString() !== h.createdAt ||
    h.pseudonymId !== null && (typeof h.pseudonymId !== 'string' || !HASH.test(h.pseudonymId)) ||
    typeof h.serverSlug !== 'string' || h.serverSlug.length > 256 || !HASH.test(h.recipientSha256)) return invalid();
  return { format: h.format, version: 3, suite: RECOVERY_SUITE, purpose: h.purpose,
    archiveId: h.archiveId, createdAt: h.createdAt, identityId: h.identityId,
    pseudonymId: h.pseudonymId, serverSlug: h.serverSlug, recipientSha256: h.recipientSha256 };
}
function metadata(h: Header): Uint8Array {
  return utf8.encode(JSON.stringify(['annex-recovery-archive-v3', h.version, h.suite, h.purpose,
    h.archiveId, h.createdAt, h.identityId, h.pseudonymId, h.serverSlug, h.recipientSha256]));
}
function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let offset = 0; for (const p of parts) { out.set(p, offset); offset += p.length; } return out;
}
function seal(key: Uint8Array, plain: Uint8Array, aad: Uint8Array): Uint8Array {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  return concat(nonce, chacha20poly1305(key, nonce, aad).encrypt(plain));
}
function open(key: Uint8Array, wire: Uint8Array, aad: Uint8Array): Uint8Array {
  if (wire.length < 28) return invalid();
  return chacha20poly1305(key, wire.subarray(0, 12), aad).decrypt(wire.subarray(12));
}
function wrappingKey(shared: Uint8Array, aad: Uint8Array): Uint8Array {
  return hkdf(sha256, shared, sha256(aad), utf8.encode('annex-recovery-dek-v3/' + RECOVERY_SUITE), 32);
}

/** The recovery key is a separate artifact and is never embedded in the archive. */
export function createRecoveryEnvelope(plaintext: Uint8Array, scope: RecoveryScope): { archive: string; recoveryKey: string; archiveId: string } {
  if (plaintext.length < 1 || plaintext.length > RECOVERY_MAX_PLAINTEXT) throw new Error('The complete backup exceeds the 16 MiB custody limit');
  const pair = xwingKeyPair(), dek = randomSecret();
  let shared: Uint8Array | undefined, kek: Uint8Array | undefined;
  try {
    const h = header({ format: 'annex.recovery-archive', version: 3, suite: RECOVERY_SUITE,
      purpose: 'identity-and-channel-custody', archiveId: crypto.randomUUID(), createdAt: new Date().toISOString(),
      ...scope, recipientSha256: toHex(sha256(pair.publicKey)) });
    const kem = encapsulateHybrid(pair.publicKey); shared = kem.sharedSecret;
    const aad = concat(metadata(h), kem.cipherText); kek = wrappingKey(shared, aad);
    const wrapped = seal(kek, dek, aad);
    const ciphertext = seal(dek, plaintext, concat(aad, wrapped));
    const archive = JSON.stringify({ ...h, kemCiphertext: toBase64(kem.cipherText), wrappedKey: toBase64(wrapped), ciphertext: toBase64(ciphertext) } satisfies Envelope);
    const recoveryKey = JSON.stringify({ format: 'annex.recovery-key', version: 3, suite: RECOVERY_SUITE,
      archiveId: h.archiveId, recipientSha256: h.recipientSha256, seed: toBase64(pair.secretKey) } satisfies RecoveryKey);
    // Creation requires an exact plaintext restoration before any archive can leave custody.
    const restored = openRecoveryEnvelope(archive, recoveryKey);
    try {
      if (restored.plaintext.length !== plaintext.length || !restored.plaintext.every((byte, index) => byte === plaintext[index]))
        throw new Error('The encrypted backup could not restore its complete contents');
    } finally { restored.plaintext.fill(0); }
    return { archive, recoveryKey, archiveId: h.archiveId };
  } finally { pair.secretKey.fill(0); dek.fill(0); shared?.fill(0); kek?.fill(0); }
}

export function openRecoveryEnvelope(archive: string, recoveryKey: string): { plaintext: Uint8Array; scope: RecoveryScope; archiveId: string } {
  if (typeof archive !== 'string' || archive.length > RECOVERY_MAX_WIRE || typeof recoveryKey !== 'string' || recoveryKey.length > 4096) return invalid();
  const value = object(JSON.parse(archive), ['format','version','suite','purpose','archiveId','createdAt','identityId','pseudonymId','serverSlug','recipientSha256','kemCiphertext','wrappedKey','ciphertext']);
  const h = header(value);
  const recovery = object(JSON.parse(recoveryKey), ['format','version','suite','archiveId','recipientSha256','seed']) as unknown as RecoveryKey;
  if (recovery.format !== 'annex.recovery-key' || recovery.version !== 3 || recovery.suite !== RECOVERY_SUITE ||
    recovery.archiveId !== h.archiveId || recovery.recipientSha256 !== h.recipientSha256) return invalid();
  const seed = decodeCanonicalBase64(recovery.seed, 32);
  let shared: Uint8Array | undefined, kek: Uint8Array | undefined, dek: Uint8Array | undefined;
  try {
    if (seed.length !== 32) return invalid();
    const pair = xwingKeyPair(seed);
    try { if (toHex(sha256(pair.publicKey)) !== h.recipientSha256) return invalid(); }
    finally { pair.secretKey.fill(0); }
    if (typeof value.kemCiphertext !== 'string' || typeof value.wrappedKey !== 'string' || typeof value.ciphertext !== 'string') return invalid();
    const kem = decodeCanonicalBase64(value.kemCiphertext, 1120), wrapped = decodeCanonicalBase64(value.wrappedKey, 60);
    if (kem.length !== 1120 || wrapped.length !== 60) return invalid();
    const aad = concat(metadata(h), kem); shared = decapsulateHybrid(kem, seed); kek = wrappingKey(shared, aad);
    dek = open(kek, wrapped, aad); if (dek.length !== 32) return invalid();
    const plaintext = open(dek, decodeCanonicalBase64(value.ciphertext, RECOVERY_MAX_PLAINTEXT + 28), concat(aad, wrapped));
    return { plaintext, scope: { identityId: h.identityId, pseudonymId: h.pseudonymId, serverSlug: h.serverSlug }, archiveId: h.archiveId };
  } finally { seed.fill(0); shared?.fill(0); kek?.fill(0); dek?.fill(0); }
}

/** Used only for artifact recognition; it does not admit an archive or its contents. */
export function isRecoveryEnvelope(value: string): boolean {
  if (value.length > RECOVERY_MAX_WIRE) return false;
  try { return JSON.parse(value)?.format === 'annex.recovery-archive'; } catch { return false; }
}
export function decodeRecoveryPlaintext(value: Uint8Array): unknown { return JSON.parse(decodeUtf8Strict(value)); }
