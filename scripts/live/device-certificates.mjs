// Actual issued device enrollment. Signing and hybrid decryption custody stay
// inside protocol.mjs; this adapter forwards only public certificates and
// purpose-bound operations to the reached channel callers.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import {
  register, request, digest, hex, createChannel, joinChannel, closeIdentity,
  ensureDeviceCertificate, verifiedAuthority, assertAuthorityCurrent,
  certificateBody, certificateDigest,
} from './protocol.mjs';
import { proofDescriptor } from './protocol-proof.mjs';

export { certificateBody, certificateDigest };
const prime = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export const certificateChallenge = certificate =>
  hex(BigInt('0x' + digest(certificateBody(certificate))) % prime);

// The caller can compare only the independently shipped transparent program.
// A retained Groth16 verification key cannot become a current proof provider.
export function verifierFingerprint(descriptor) {
  assert.deepEqual(descriptor, proofDescriptor('membership_v2'));
  return descriptor.program_sha256;
}

export async function makeDeviceCertificate(identity, context, options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options)
      || Object.keys(options).some(key => key !== 'previous')) {
    throw new Error('Device replacement accepts only an existing public certificate');
  }
  const authority = await verifiedAuthority(identity, 'annex-device-ownership');
  assertAuthorityCurrent(authority);
  assert.equal(context.version, 2);
  assert.equal(context.server_identity, authority.server_identity);
  assert.equal(context.topic, identity.topic);
  assert.equal(context.commitment_hex, identity.commitment);
  assert.equal(context.trust_epoch, authority.trust_epoch);
  assert.equal(context.issuer_key_id, authority.issuer_key_id);
  assert.equal(context.authority_checkpoint_sha256, authority.authority_checkpoint_sha256);
  assert.equal(verifierFingerprint(context.verifier), proofDescriptor('membership_v2').program_sha256);

  // This is the actual publication operation. Its immutable retained result is
  // reused on retry; no extra signer or recipient key is manufactured here.
  const device = await ensureDeviceCertificate(identity, { previous: options.previous ?? null });
  assertAuthorityCurrent(authority);
  assert.equal(device.certificate.server_identity, authority.server_identity);
  assert.equal(device.certificate.pseudonym_id, identity.pseudonym);
  assert.equal(device.certificate.topic, identity.topic);
  assert.equal(device.certificate.trust_epoch, authority.trust_epoch);
  assert.equal(device.certificate.authority_checkpoint_sha256, authority.authority_checkpoint_sha256);
  assert.equal(device.certificate.nullifier_hex, context.nullifier_hex);
  const signing = Object.freeze({
    publicKey: device.certificate.ed25519_pub_hex,
    mlDsaPublicKey: device.certificate.ml_dsa87_pub_hex,
    signBoth: bytes => device.signBoth(bytes),
  });
  return Object.freeze({ certificate: device.certificate, authority: device.authority, signing, device });
}

// Explicit live fixture entry point only. Importing this adapter performs no
// registration, issuance, proof work, network requests or signing.
async function main(session) {
  const receipts = [], identities = [];
  const record = (action, details = {}) => {
    receipts.push({ at: new Date().toISOString(), action, ...details });
    console.log('[device-certificate-live] ' + action);
  };
  let complete = false;
  try {
    const founder = await register(session.url); identities.push(founder);
    const context = await request(session.url, '/api/keys/certificate-context', { token: founder.token });
    const { certificate, device } = await makeDeviceCertificate(founder, context);
    const channel = 'certificate-' + Date.now();
    await createChannel(founder, channel, 'Text', 'Local'); await joinChannel(founder, channel);
    const publish = (cert, token = founder.token, expected = 200) => request(session.url, '/api/keys/me', {
      method: 'PUT', token, expected, body: {
        version: 2, x25519_pub_hex: cert.x25519_pub_hex, ml_kem768_pub_hex: cert.ml_kem768_pub_hex,
        device_certificate: cert, membership_proof: null,
      },
    });
    assert.equal((await publish(certificate)).created, false);
    assert.equal((await publish(certificate)).created, false);
    await request(session.url, '/api/keys/me', { method: 'PUT', token: founder.token, expected: 400,
      body: { version: 2, x25519_pub_hex: certificate.x25519_pub_hex,
        ml_kem768_pub_hex: certificate.ml_kem768_pub_hex, device_certificate: null, membership_proof: null } });
    await publish({ ...certificate, unrecognized_authorization: true }, founder.token, 400);
    // A deliberately old wire version remains a refusal fixture.
    await request(session.url, '/api/keys/me', { method: 'PUT', token: founder.token, expected: 400,
      body: { version: 1, x25519_pub_hex: certificate.x25519_pub_hex, device_certificate: certificate } });
    const directory = await request(session.url, '/api/keys/' + founder.pseudonym, { token: founder.token });
    assert.deepEqual(directory.devices.find(value => value.device_id === certificate.device_id).device_certificate, certificate);
    record('Issued hybrid certificate read back unchanged and idempotently republished; null and legacy authorization refused',
      { certificate_sha256: certificateDigest(certificate) });
    for (const field of ['server_identity', 'pseudonym_id', 'ed25519_pub_hex', 'ml_dsa87_pub_hex',
      'ml_kem768_pub_hex', 'root_hex', 'nullifier_hex']) {
      const tampered = structuredClone(certificate);
      tampered[field] = field === 'server_identity'
        ? 'annex-server:' + '0'.repeat(64)
        : '0'.repeat(certificate[field].length);
      await publish(tampered, founder.token, 400);
    }
    const badProof = structuredClone(certificate); badProof.proof.sha256 = '0'.repeat(64);
    await publish(badProof, founder.token, 400);
    for (const [field, length] of [['signature_hex', 128], ['ml_dsa87_signature_hex', 9254]]) {
      const tampered = structuredClone(certificate); tampered[field] = '0'.repeat(length);
      await publish(tampered, founder.token, 400);
    }
    const attacker = await register(session.url); identities.push(attacker);
    await publish(certificate, attacker.token, 400);
    record('Substituted context, either public key, proof reference, either possession signature and identity refused');

    const publicProof = device.publicProof();
    await request(session.url, '/api/zk/verify-membership', { method: 'POST', expected: 401, body: {
      root: certificate.root_hex, commitment: certificate.commitment_hex, topic: certificate.topic,
      proof: publicProof.proof, publicSignals: publicProof.publicSignals,
      protocolVersion: 'v2', nullifierHex: certificate.nullifier_hex,
      topicHashHex: certificate.public_signals[3], challengeHex: certificate.public_signals[4],
    } });
    record('Static ownership proof cannot authenticate a fresh session');

    const replaced = await makeDeviceCertificate(founder, context, { previous: certificate });
    assert.equal((await publish(replaced.certificate)).created, false);
    assert.equal(replaced.certificate.generation, certificate.generation + 1);
    assert.equal(replaced.certificate.previous_certificate_sha256, certificateDigest(certificate));
    await assert.rejects(() => makeDeviceCertificate(founder, context, { device }),
      /only an existing public certificate/);
    record('Explicit replacement lineage retained; caller-supplied private custody refused');
    await request(session.url, '/api/keys/me/' + certificate.device_id, { method: 'DELETE', token: founder.token });
    await publish(certificate, founder.token, 403);
    record('Revoked certified material cannot be revived');

    writeFileSync(join(session.data, 'device-certificate-public-fixture.json'), JSON.stringify({
      certificate, proof: publicProof.proof, publicSignals: publicProof.publicSignals,
      verifier: context.verifier, root_sha256: device.authority.root_sha256,
      authority: device.authority.authority,
    }, null, 2));
    complete = true;
  } catch (error) {
    record('FAILED', { error: error.message }); process.exitCode = 1;
  } finally {
    for (const identity of identities) closeIdentity(identity);
    writeFileSync(join(session.data, 'device-certificate-live-evidence.json'),
      JSON.stringify({ complete, binary_sha256: session.binary_sha256, receipts }, null, 2));
  }
  return complete;
}
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const session = JSON.parse(readFileSync(process.argv[2], 'utf8').replace(/^\uFEFF/, ''));
  process.exit(await main(session) ? 0 : 1);
}
