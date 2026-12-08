/** QR identity transfer with an independently conveyed 256-bit pairing secret.
 * Device keys and session caches are excluded from the portable payload. */

import type { StoredIdentity, DeviceLinkPayload } from '@/types';
import qrcode from 'qrcode-generator';

qrcode.stringToBytes = (value: string) => Array.from(new TextEncoder().encode(value));

const LINK_SUITE = 'AES-256-GCM/HKDF-SHA256';
const MAX_LINK_BYTES = 16384;
const PAIRING_SECRET = /^[A-Za-z0-9_-]{43}$/;

/** Portable identity material; proof/session caches belong to the source device. */
type PortableIdentity = Pick<StoredIdentity,
  'sk' | 'roleCode' | 'nodeId' | 'commitmentHex' | 'pseudonymId' | 'serverSlug' | 'createdAt'>;

function portableIdentity(identity: PortableIdentity): PortableIdentity {
  return {
    sk: identity.sk,
    roleCode: identity.roleCode,
    nodeId: identity.nodeId,
    commitmentHex: identity.commitmentHex,
    pseudonymId: identity.pseudonymId ?? null,
    serverSlug: identity.serverSlug,
    createdAt: identity.createdAt,
  };
}

/** A canonical base64url encoding of exactly 32 fresh random bytes. */
export function generatePairingCode(): string {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  try { return toBase64(secret).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, ''); }
  finally { secret.fill(0); }
}

async function deriveKey(code: string, salt: Uint8Array): Promise<CryptoKey> {
  if (!PAIRING_SECRET.test(code) || salt.length !== 32) throw new Error('A current 43-character pairing code is required');
  const secret = fromBase64(code.replaceAll('-', '+').replaceAll('_', '/') + '=');
  if (secret.length !== 32 || toBase64(secret).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '') !== code)
    throw new Error('The pairing code is not canonical');
  try {
    const material = await crypto.subtle.importKey('raw', secret.buffer as ArrayBuffer, 'HKDF', false, ['deriveKey']);
    return await crypto.subtle.deriveKey({ name: 'HKDF', salt: salt.buffer as ArrayBuffer,
      info: new TextEncoder().encode('annex-device-link-v2/' + LINK_SUITE), hash: 'SHA-256' }, material,
      { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  } finally { secret.fill(0); }
}
function linkAad(salt: Uint8Array): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(['annex-device-link-v2', LINK_SUITE, toBase64(salt)]));
}

function toBase64(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/**
 * Encrypt an identity for transfer. Returns the QR payload and the pairing code.
 * The pairing code must be communicated out-of-band (displayed on screen).
 */
export async function encryptIdentity(
  identity: StoredIdentity,
  pairingCode: string,
): Promise<DeviceLinkPayload> {
  assertPortableIdentity(identity);
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(pairingCode, salt);

  // Explicit allow-list: large cached proofs made a fully registered identity
  // exceed QR capacity, and a new device must establish its own session.
  const plaintext = new TextEncoder().encode(JSON.stringify(portableIdentity(identity)));
  if (plaintext.length > MAX_LINK_BYTES) { plaintext.fill(0); throw new Error('Identity transfer exceeds its bound'); }
  let ciphertext: ArrayBuffer;
  try { ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer, additionalData: linkAad(salt).buffer as ArrayBuffer }, key, plaintext); }
  finally { plaintext.fill(0); }

  return {
    v: 2,
    data: toBase64(new Uint8Array(ciphertext)),
    iv: toBase64(iv),
    salt: toBase64(salt),
  };
}

/**
 * Decrypt an identity from a scanned QR payload using the pairing code.
 * Throws if the code is wrong or data is corrupted.
 */
export async function decryptIdentity(
  payload: DeviceLinkPayload,
  pairingCode: string,
): Promise<StoredIdentity> {
  payload = decodePayload(JSON.stringify(payload));
  const salt = fromBase64(payload.salt);
  const iv = fromBase64(payload.iv);
  const ciphertext = fromBase64(payload.data);
  const key = await deriveKey(pairingCode, salt);

  let plaintext: ArrayBuffer;
  try {
    plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer, additionalData: linkAad(salt).buffer as ArrayBuffer },
      key,
      ciphertext.buffer as ArrayBuffer,
    );
  } catch {
    // Chromium may return OperationError with an empty message. A failed
    // authentication must still produce a visible, actionable import error.
    throw new Error('Unable to decrypt this transfer. Check the pairing code and transfer code, then try again.');
  }

  const retained = new Uint8Array(plaintext);
  try {
    const parsed: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(retained));
    assertPortableIdentity(parsed);
    return { ...portableIdentity(parsed), id: crypto.randomUUID(),
      createdAt: parsed.createdAt || new Date().toISOString(), sessionToken: null, leafIndex: null };
  } finally { retained.fill(0); }
}

/**
 * Narrow a decrypted blob to a `StoredIdentity`, or throw.
 *
 * AES-GCM authenticates the ciphertext, so a wrong pairing code cannot get
 * this far — but authentication says the bytes are the ones that were sent,
 * not that they describe a usable identity. `as StoredIdentity` asserted the
 * shape without checking it, so a payload from a build whose identity record
 * differed, or one truncated before encryption, imported cleanly and the
 * dialog said "Identity imported successfully!" over a record the app could
 * not sign with. The failure surfaced later, somewhere else, as an identity
 * that simply did not work.
 */
function assertPortableIdentity(value: unknown): asserts value is PortableIdentity {
  const v = value as Record<string, unknown> | null;
  if (!v || typeof v !== 'object') {
    throw new Error('Transfer did not contain an identity');
  }
  const missing: string[] = (['sk', 'commitmentHex'] as const).filter(
    (k) => typeof v[k] !== 'string' || !(v[k] as string),
  );
  // A locally created identity legitimately has no server selected yet.
  if (typeof v.serverSlug !== 'string') missing.push('serverSlug');
  if (!Number.isSafeInteger(v.roleCode)) missing.push('roleCode');
  if (!Number.isSafeInteger(v.nodeId)) missing.push('nodeId');
  if (v.pseudonymId != null && typeof v.pseudonymId !== 'string') missing.push('pseudonymId');
  if (v.createdAt != null && typeof v.createdAt !== 'string') missing.push('createdAt');
  if (missing.length > 0) {
    throw new Error(`Transfer is missing identity fields: ${missing.join(', ')}`);
  }
}

/** Encode a DeviceLinkPayload as a compact string suitable for QR code. */
export function encodePayload(payload: DeviceLinkPayload): string {
  return JSON.stringify(payload);
}

/** Decode a scanned QR string back into a DeviceLinkPayload. */
export function decodePayload(raw: string): DeviceLinkPayload {
  if (typeof raw !== 'string' || raw.length > MAX_LINK_BYTES * 2) throw new Error('Invalid device link payload');
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.v !== 2 ||
      Object.keys(parsed).sort().join(',') !== 'data,iv,salt,v')
    throw new Error('Legacy device links require the explicit migration operation');
  for (const [field, minimum, maximum] of [['iv', 12, 12], ['salt', 32, 32], ['data', 17, MAX_LINK_BYTES + 16]] as const) {
    const value = parsed[field];
    if (typeof value !== 'string' || value.length > Math.ceil(maximum / 3) * 4 ||
        !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))
      throw new Error('Invalid device link payload');
    const decoded = fromBase64(value);
    if (decoded.length < minimum || decoded.length > maximum || toBase64(decoded) !== value)
      throw new Error('Invalid device link payload');
  }
  return parsed as DeviceLinkPayload;
}

/**
 * Generate an SVG QR code from a string.
 * Uses QR byte encoding with medium error correction and a four-module quiet
 * zone, so standard QR readers can recover the encrypted transfer payload.
 * Throws if the payload exceeds QR capacity or the requested size is invalid.
 */
export function generateQrSvg(data: string, size = 384): string {
  if (!Number.isFinite(size) || size <= 0) throw new Error('QR image size must be positive');
  const code = qrcode(0, 'M');
  code.addData(data, 'Byte');
  try {
    code.make();
  } catch {
    throw new Error('This identity is too large for a QR code. Copy the transfer code instead.');
  }
  const moduleCount = code.getModuleCount();
  const quietZone = 4;
  // All SVG attribute values below are derived from numeric computations
  // (no user-controlled strings), so XSS injection via attribute values is
  // not possible. The `size` and coordinates are always finite numbers.
  // Whole display pixels keep the finder/alignment patterns uniform. At a
  // phone width, fractional modules alternate between two and three pixels
  // and independent readers can no longer locate the encrypted payload.
  const moduleSize = Math.floor(size / (moduleCount + 2 * quietZone));
  if (moduleSize < 1) throw new Error('This display is too small for the QR code. Copy the transfer code instead.');
  const offset = Math.floor((size - moduleCount * moduleSize) / 2);

  // Every dark module is emitted into ONE path rather than its own <rect>.
  // The per-rect version produced thousands of DOM nodes, which was slow to
  // lay out and slow for anything that walks the
  // DOM — it timed out Playwright's trace snapshotter outright. A single
  // path renders identically at a fraction of the node count.
  const segments: string[] = [];
  for (let row = 0; row < moduleCount; row++) {
    for (let col = 0; col < moduleCount; col++) {
      if (code.isDark(row, col)) {
        const x = offset + col * moduleSize;
        const y = offset + row * moduleSize;
        // `h`/`v`/`h`/`z` draws the square relative to the `M` origin.
        segments.push(`M${x} ${y}h${moduleSize}v${moduleSize}h-${moduleSize}z`);
      }
    }
  }

  const parts: string[] = [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" shape-rendering="crispEdges">`,
    `<rect width="${size}" height="${size}" fill="white"/>`,
  ];
  if (segments.length > 0) {
    parts.push(`<path d="${segments.join('')}" fill="black"/>`);
  }

  parts.push('</svg>');
  return parts.join('');
}
