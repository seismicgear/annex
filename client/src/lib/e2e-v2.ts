/** Context-authenticated device wraps and epoch-addressed content envelopes. */
import { x25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { CHANNEL_SUITE, encapsulateHybrid, decapsulateHybrid, xwingKeyPair } from './post-quantum';
import {
  decryptContent, E2eError, encryptContent, fromBase64, toBase64, toHex, utf8,
} from './e2e';

export const E2E_V2_PREFIX = 'e2e3:';
const KEY_DOMAIN = utf8.encode('annex-channel-key-v2\0');
const LOWER_HEX_32 = /^[0-9a-f]{64}$/;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export interface EpochContext {
  authorityServer: string;
  channelId: string;
  epoch: number;
  keyId: string;
}

export interface WrapContext extends EpochContext {
  recipientPseudonym: string;
  recipientDeviceId: string;
  membershipHash: string;
  senderCertificateSha256: string;
  recipientCertificateSha256: string;
}

export type WrapPurpose = 'current' | 'legacy';

export function requireSafeInteger(value: number, minimum = 0): number {
  if (!Number.isSafeInteger(value) || value < minimum) throw new E2eError('Invalid key epoch or revision');
  return value;
}

export function decodeHex32(value: string): Uint8Array {
  if (!LOWER_HEX_32.test(value)) throw new E2eError('Expected 32 bytes of canonical lowercase hex');
  return Uint8Array.from({ length: 32 }, (_, index) => Number.parseInt(value.slice(index * 2, index * 2 + 2), 16));
}

export function decodeCanonicalBase64(value: string, maximumBytes = Number.MAX_SAFE_INTEGER): Uint8Array {
  if (typeof value !== 'string' || value.length > Math.ceil(maximumBytes / 3) * 4 || !BASE64.test(value)) {
    throw new E2eError('Invalid canonical base64');
  }
  const decoded = fromBase64(value);
  if (decoded.length > maximumBytes || toBase64(decoded) !== value) throw new E2eError('Invalid canonical base64');
  return decoded;
}

export function decodeUtf8Strict(value: Uint8Array): string {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(value); }
  catch { throw new E2eError('Encrypted content is not valid UTF-8'); }
}

function requireText(value: string, maximum: number): void {
  if (typeof value !== 'string' || !value.length || value.length > maximum
    || decodeUtf8Strict(utf8.encode(value)) !== value) throw new E2eError('Invalid encryption context');
}

function requireEpochContext(context: EpochContext): void {
  requireText(context.authorityServer, 2048);
  requireText(context.channelId, 256);
  requireSafeInteger(context.epoch, 1);
  decodeHex32(context.keyId);
}

function requireWrapContext(context: WrapContext): void {
  requireEpochContext(context);
  requireText(context.recipientPseudonym, 512);
  decodeHex32(context.recipientDeviceId);
  decodeHex32(context.membershipHash);
  decodeHex32(context.senderCertificateSha256);
  decodeHex32(context.recipientCertificateSha256);
}

/** Public identifier of immutable X25519 material; rejects low-order keys. */
export function deviceIdForPublicKey(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) throw new E2eError('Device public key must be 32 bytes');
  try { x25519.getSharedSecret(new Uint8Array(32).fill(0x42), publicKey); }
  catch { throw new E2eError('Device public key is noncontributory'); }
  return toHex(sha256(publicKey));
}

export function channelKeyId(cek: Uint8Array): string {
  if (cek.length !== 32) throw new E2eError('Channel key must be 32 bytes');
  const input = new Uint8Array(KEY_DOMAIN.length + cek.length);
  input.set(KEY_DOMAIN);
  input.set(cek, KEY_DOMAIN.length);
  return toHex(sha256(input));
}

function requireMatchingKey(cek: Uint8Array, context: EpochContext): void {
  requireEpochContext(context);
  if (channelKeyId(cek) !== context.keyId) throw new E2eError('Channel key fingerprint does not match the envelope');
}

function concatenate(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) { result.set(part, offset); offset += part.length; }
  return result;
}

function wrapHeader(): Uint8Array {
  const header = new Uint8Array(16);
  header.set(utf8.encode('ANXWRP3\0'));
  new DataView(header.buffer).setUint16(8, 1, false);
  header[10] = 1;
  return header;
}

function wrapMetadata(context: WrapContext, publicKey: Uint8Array): Uint8Array {
  requireWrapContext(context);
  if (publicKey.length !== 1216 || deviceIdForPublicKey(publicKey.subarray(1184)) !== context.recipientDeviceId)
    throw new E2eError('Recipient device does not match its hybrid public key');
  return utf8.encode(JSON.stringify(['annex-key-wrap-v3', CHANNEL_SUITE, context.authorityServer,
    context.channelId, context.epoch, context.keyId, context.recipientPseudonym, context.recipientDeviceId,
    context.membershipHash, context.senderCertificateSha256, context.recipientCertificateSha256, toHex(sha256(publicKey))]));
}

/** Current XWing encapsulation; the nine context fields are covered by AEAD. */
export function sealChannelKeyV2(
  cek: Uint8Array, recipientPublicKey: Uint8Array, context: WrapContext, purpose: WrapPurpose = 'current',
): string {
  if (purpose !== 'current') throw new E2eError('Legacy key transfer requires the explicit migration operation');
  requireMatchingKey(cek, context);
  const metadata = wrapMetadata(context, recipientPublicKey), metadataHash = sha256(metadata), header = wrapHeader();
  const encapsulated = encapsulateHybrid(recipientPublicKey);
  let key: Uint8Array | undefined;
  try {
    key = hkdf(sha256, encapsulated.sharedSecret, metadataHash,
      utf8.encode('annex-channel-key-wrap-v3/' + CHANNEL_SUITE), 32);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const aad = concatenate(header, metadata, encapsulated.cipherText);
    const ciphertext = chacha20poly1305(key, nonce, aad).encrypt(cek);
    const wire = concatenate(header, metadataHash, encapsulated.cipherText, nonce, ciphertext);
    if (wire.length !== 1228) throw new E2eError('Invalid hybrid wrap size');
    return toBase64(wire);
  } finally { encapsulated.sharedSecret.fill(0); key?.fill(0); }
}

export function openChannelKeyV2(
  sealed: string, recipientSecret: Uint8Array, context: WrapContext, purpose: WrapPurpose = 'current',
): Uint8Array {
  if (purpose !== 'current') throw new E2eError('Legacy key transfer requires the explicit migration operation');
  const pair = xwingKeyPair(recipientSecret);
  const bytes = decodeCanonicalBase64(sealed, 1228), header = wrapHeader();
  let shared: Uint8Array | undefined, key: Uint8Array | undefined, cek: Uint8Array | undefined;
  try {
    const metadata = wrapMetadata(context, pair.publicKey), metadataHash = sha256(metadata);
    if (bytes.length !== 1228 || !header.every((byte, index) => bytes[index] === byte) ||
        !metadataHash.every((byte, index) => bytes[16 + index] === byte)) throw new E2eError('Invalid hybrid wrap binding');
    const ciphertext = bytes.subarray(48, 1168);
    shared = decapsulateHybrid(ciphertext, recipientSecret);
    key = hkdf(sha256, shared, metadataHash, utf8.encode('annex-channel-key-wrap-v3/' + CHANNEL_SUITE), 32);
    cek = chacha20poly1305(key, bytes.subarray(1168, 1180), concatenate(header, metadata, ciphertext))
      .decrypt(bytes.subarray(1180));
    requireMatchingKey(cek, context);
    return cek;
  } catch (error) { cek?.fill(0); throw error; }
  finally { pair.secretKey.fill(0); shared?.fill(0); key?.fill(0); }
}

export function messageAadV2(context: EpochContext): Uint8Array {
  requireEpochContext(context);
  return utf8.encode(JSON.stringify(['annex-message-v3', CHANNEL_SUITE, context.authorityServer,
    context.channelId, context.epoch, context.keyId]));
}

export interface ParsedMessageV2 { epoch: number; keyId: string; ciphertext: Uint8Array }

export function parseMessageV2(body: string): ParsedMessageV2 {
  const match = /^e2e3:([1-9][0-9]*):([0-9a-f]{64}):([A-Za-z0-9+/=]+)$/.exec(body);
  if (!match) throw new E2eError('Invalid encrypted message envelope');
  const epoch = requireSafeInteger(Number(match[1]), 1);
  const ciphertext = decodeCanonicalBase64(match[3]);
  if (ciphertext.length < 28) throw new E2eError('Encrypted message is truncated');
  return { epoch, keyId: match[2], ciphertext };
}

export function encryptMessageV2(plaintext: string, cek: Uint8Array, context: EpochContext): string {
  requireMatchingKey(cek, context);
  // Do not silently replace malformed JavaScript strings before encryption.
  if (decodeUtf8Strict(utf8.encode(plaintext)) !== plaintext) throw new E2eError('Message is not valid Unicode');
  return `${E2E_V2_PREFIX}${context.epoch}:${context.keyId}:${toBase64(encryptContent(cek, utf8.encode(plaintext), messageAadV2(context)))}`;
}

export function decryptMessageV2(body: string, cek: Uint8Array, context: EpochContext): string {
  requireMatchingKey(cek, context);
  const parsed = parseMessageV2(body);
  if (parsed.epoch !== context.epoch || parsed.keyId !== context.keyId) throw new E2eError('Message uses another key epoch');
  return decodeUtf8Strict(decryptContent(cek, parsed.ciphertext, messageAadV2(context)));
}

export function attachmentAad(context: EpochContext, attachmentId: string): Uint8Array {
  requireEpochContext(context);
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(attachmentId)) {
    throw new E2eError('Attachment ID must be a canonical UUID');
  }
  return utf8.encode(JSON.stringify(['annex-attachment-v2', CHANNEL_SUITE, context.authorityServer,
    context.channelId, attachmentId, context.epoch, context.keyId]));
}

export function encryptAttachment(
  plaintext: Uint8Array, fileKey: Uint8Array, context: EpochContext, attachmentId: string,
): Uint8Array {
  return encryptContent(fileKey, plaintext, attachmentAad(context, attachmentId));
}

export function decryptAttachment(
  ciphertext: Uint8Array, fileKey: Uint8Array, context: EpochContext, attachmentId: string,
  expectedHash: string, expectedBytes: number,
): Uint8Array {
  decodeHex32(expectedHash);
  requireSafeInteger(expectedBytes);
  if (ciphertext.length !== expectedBytes + 28 || toHex(sha256(ciphertext)) !== expectedHash) {
    throw new E2eError('Encrypted attachment size or digest does not match its authenticated descriptor');
  }
  return decryptContent(fileKey, ciphertext, attachmentAad(context, attachmentId));
}
