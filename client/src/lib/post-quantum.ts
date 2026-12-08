/** Maintained primitives shared by worker-owned device and content custody. */
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';

export const CHANNEL_SUITE = 'annex-e2e3-xwing-ed25519-mldsa87-chacha20poly1305';
export const XWING_PUBLIC_BYTES = 1216;
export const XWING_CIPHERTEXT_BYTES = 1120;
export const ML_KEM768_PUBLIC_BYTES = 1184;
export const ML_DSA87_PUBLIC_BYTES = 2592;
export const ML_DSA87_SECRET_BYTES = 4896;
export const ML_DSA87_SIGNATURE_BYTES = 4627;

export function randomSecret(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

export function xwingKeyPair(seed?: Uint8Array): { secretKey: Uint8Array; publicKey: Uint8Array } {
  if (seed !== undefined && (!(seed instanceof Uint8Array) || seed.length !== 32)) throw new Error('Invalid hybrid device seed');
  const input = seed === undefined ? randomSecret() : seed.slice();
  let pair: ReturnType<typeof ml_kem768_x25519.keygen> | undefined;
  try {
    pair = ml_kem768_x25519.keygen(input);
    if (pair.secretKey.length !== 32 || pair.publicKey.length !== XWING_PUBLIC_BYTES)
      throw new Error('Invalid hybrid provider output');
    return { secretKey: pair.secretKey.slice(), publicKey: pair.publicKey.slice() };
  } finally { input.fill(0); pair?.secretKey.fill(0); }
}

export function hybridPublicKey(mlKemPublic: Uint8Array, x25519Public: Uint8Array): Uint8Array {
  if (mlKemPublic.length !== ML_KEM768_PUBLIC_BYTES || x25519Public.length !== 32)
    throw new Error('Invalid hybrid device public key');
  const result = new Uint8Array(XWING_PUBLIC_BYTES);
  result.set(mlKemPublic); result.set(x25519Public, ML_KEM768_PUBLIC_BYTES);
  return result;
}

export function encapsulateHybrid(publicKey: Uint8Array) {
  if (publicKey.length !== XWING_PUBLIC_BYTES) throw new Error('Invalid hybrid recipient');
  const result = ml_kem768_x25519.encapsulate(publicKey);
  if (result.cipherText.length !== XWING_CIPHERTEXT_BYTES || result.sharedSecret.length !== 32) {
    result.sharedSecret.fill(0); throw new Error('Invalid hybrid provider output');
  }
  return result;
}

export function decapsulateHybrid(ciphertext: Uint8Array, seed: Uint8Array): Uint8Array {
  if (ciphertext.length !== XWING_CIPHERTEXT_BYTES || seed.length !== 32)
    throw new Error('Invalid hybrid ciphertext');
  return ml_kem768_x25519.decapsulate(ciphertext, seed);
}

export function generateMlDsaSigningKey() {
  const pair = ml_dsa87.keygen();
  if (pair.secretKey.length !== ML_DSA87_SECRET_BYTES || pair.publicKey.length !== ML_DSA87_PUBLIC_BYTES) {
    pair.secretKey.fill(0); throw new Error('Invalid signing provider output');
  }
  return pair;
}

export function mlDsaPublicKey(secret: Uint8Array): Uint8Array {
  if (secret.length !== ML_DSA87_SECRET_BYTES) throw new Error('Invalid device signing key');
  return ml_dsa87.getPublicKey(secret);
}

export function signBoth(message: Uint8Array, edSecret: Uint8Array, mlDsaSecret: Uint8Array) {
  if (edSecret.length !== 32 || mlDsaSecret.length !== ML_DSA87_SECRET_BYTES || message.length > 4 * 1024 * 1024)
    throw new Error('Invalid device signing input');
  const input = new Uint8Array(message);
  let classical: Uint8Array | undefined;
  try {
    classical = ed25519.sign(input, edSecret);
    return { classical, mlDsa: ml_dsa87.sign(input, mlDsaSecret) };
  } catch (error) { classical?.fill(0); throw error; }
  finally { input.fill(0); }
}

export function verifyBoth(message: Uint8Array, edPublic: Uint8Array, mlDsaPublic: Uint8Array,
  classical: Uint8Array, mlDsa: Uint8Array): boolean {
  if (edPublic.length !== 32 || mlDsaPublic.length !== ML_DSA87_PUBLIC_BYTES || classical.length !== 64 ||
      mlDsa.length !== ML_DSA87_SIGNATURE_BYTES) return false;
  const input = new Uint8Array(message);
  try { return ed25519.verify(classical, input, edPublic, { zip215: false }) && ml_dsa87.verify(mlDsa, input, mlDsaPublic); }
  catch { return false; }
  finally { input.fill(0); }
}
