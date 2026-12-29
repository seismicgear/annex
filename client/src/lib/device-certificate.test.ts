// @vitest-environment node
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  certificateChallenge, certificateDigest, installDeviceProofSource, membershipVerifierDescriptor,
  parseCertificateContext, parseDeviceCertificate, verifyDeviceCertificate,
} from './device-certificate';
import { installDeviceAuthorityResolver, installDeviceAuthorityRootSource } from './device-authority';
import { shippedProofDescriptor } from './membership-verification-core';

// Node has no browser Worker. Exercise the exact worker computation, with real
// pinned PQ STARK verification; the transport lifecycle is tested separately.
vi.mock('./membership-verification', () => import('./membership-verification-core'));

// Test-only v2 public fixture with a genuine PQ STARK membership proof.
// No identity, X25519, ML-KEM, Ed25519, ML-DSA, SLH-DSA or server private key is retained here.
const fixture = JSON.parse(readFileSync(new URL('./__fixtures__/device-certificate-public.json', import.meta.url), 'utf8'));
const certificate = parseDeviceCertificate(fixture.certificate);
const expected = {
  serverIdentity: certificate.server_identity,
  pseudonym: certificate.pseudonym_id,
  deviceId: certificate.device_id,
  publicKeyHex: certificate.x25519_pub_hex,
  mlKemPublicKeyHex: certificate.ml_kem768_pub_hex,
};

function ensureNodeTestEnv() {
  if (!globalThis.navigator?.locks) {
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: {
        ...(globalThis.navigator ?? {}),
        locks: {
          request: async (name: string, optsOrCb: unknown, maybeCb?: unknown) => {
            const cb = (typeof optsOrCb === 'function' ? optsOrCb : maybeCb) as (lock: { name: string }) => Promise<unknown>;
            return cb({ name });
          },
        },
      },
    });
  }
  const origFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (raw.includes('membership_proof_bg.wasm')) {
      const fsPath = raw.replace(/^\/@fs\//, '').replace(/^file:\/\/\//, '').split('?')[0];
      const bytes = readFileSync(fsPath);
      return new Response(bytes, { status: 200, headers: { 'Content-Type': 'application/wasm' } });
    }
    return origFetch(input, init);
  }) as typeof fetch;
}

beforeAll(() => {
  ensureNodeTestEnv();
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime((fixture.fixture_time_sec + 5) * 1000);
  installDeviceAuthorityRootSource(async id => (id === fixture.owner_root.server_identity ? fixture.owner_root : null));
  installDeviceAuthorityResolver(async () => fixture.authority_evidence);
  installDeviceProofSource(async ref => {
    if (ref.sha256 === certificate.proof.sha256) return fixture.membership_proof;
    throw new Error('Unknown proof reference');
  });
});

afterAll(() => {
  vi.useRealTimers();
});

describe('independently pinned device certificate verification', () => {
  it('matches the shipped PQ verifier descriptor and verifies an actual possession proof', async () => {
    expect(membershipVerifierDescriptor()).toEqual(shippedProofDescriptor('membership_v2'));
    expect(parseCertificateContext(fixture.context)).toEqual(fixture.context);
    expect(await verifyDeviceCertificate(certificate, expected)).toEqual(certificate);
  }, 30000);

  it('refuses a different server key or remotely advertised verifier', () => {
    expect(() => parseCertificateContext({ ...fixture.context, server_ed25519_pub_hex: '01'.repeat(32) })).toThrow('does not match');
    expect(() => parseCertificateContext({ ...fixture.context, verifier: { ...fixture.context.verifier, program_sha256: 'ff'.repeat(32) } })).toThrow('differs from this application');
  });

  it.each(['serverIdentity', 'pseudonym', 'deviceId', 'publicKeyHex'] as const)('binds %s to the independently expected context', async field => {
    await expect(verifyDeviceCertificate(certificate, { ...expected, [field]: '00'.repeat(32) })).rejects.toThrow('another identity');
  });

  it('refuses a validly shaped but false STARK proof, independently of the possession signature', async () => {
    const parsedProof = JSON.parse(fixture.membership_proof);
    const bytes = Buffer.from(parsedProof.proof, 'base64');
    bytes[Math.min(64, bytes.length - 1)] ^= 1;
    const tamperedProofJson = JSON.stringify({ ...parsedProof, proof: bytes.toString('base64') });
    installDeviceProofSource(async () => tamperedProofJson);
    try {
      await expect(verifyDeviceCertificate(certificate, expected)).rejects.toThrow();
    } finally {
      installDeviceProofSource(async ref => {
        if (ref.sha256 === certificate.proof.sha256) return fixture.membership_proof;
        throw new Error('Unknown proof reference');
      });
    }
  }, 30000);

  it('refuses a false Ed25519 possession signature before accepting proof ownership', async () => {
    await expect(verifyDeviceCertificate({ ...certificate, signature_hex: '00'.repeat(64) }, expected)).rejects.toThrow('possession signature');
  });

  it('binds every public signal to the certificate body rather than accepting any membership proof', async () => {
    const changed = structuredClone(certificate);
    changed.public_signals[4] = '00'.repeat(32);
    await expect(verifyDeviceCertificate(changed, expected)).rejects.toThrow('exact proof inputs');
  });

  it('requires canonical field, proof reference, signature and lineage representations', () => {
    expect(() => parseDeviceCertificate({ ...certificate, root_hex: 'ff'.repeat(32) })).toThrow('outside the field');
    expect(() => parseDeviceCertificate({ ...certificate, generation: 2 })).toThrow('lineage');
    expect(() => parseDeviceCertificate({ ...certificate, signature_hex: certificate.signature_hex.toUpperCase() })).toThrow('Invalid authority encoding');
    expect(() => parseDeviceCertificate({ ...certificate, proof: { ...certificate.proof, program_sha256: 'ff'.repeat(32) } })).toThrow('differs from this application');
    expect(() => parseDeviceCertificate({ ...certificate, public_signals: [...certificate.public_signals, '00'.repeat(32)] })).toThrow('lineage');
  });

  it('binds proof digest, challenge, and replacement lineage into the certificate digest', () => {
    expect(certificateChallenge(certificate)).toBe(certificate.public_signals[4]);
    expect(certificateDigest({ ...certificate, generation: 2, previous_certificate_sha256: certificateDigest(certificate) })).not.toBe(certificateDigest(certificate));
  });
});
