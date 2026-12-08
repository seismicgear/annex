// Independent real cross-peer encryption acceptance. Private keys exist only
// in this process; all identities, certificates, manifests, wraps and uploads
// are accepted through production endpoints. No database mutations or mocks.
import assert from 'node:assert/strict';
import { randomBytes, randomUUID, createCipheriv, createDecipheriv, timingSafeEqual } from 'node:crypto';
import { authenticate, register, request, authenticatedFetch, verifiedServerIdentityKey, certificateBody, digest, createChannel, joinChannel,
  socket, history, until } from './protocol.mjs';
import { makeDeviceCertificate, certificateDigest } from './device-certificates.mjs';
import { verifiedPeerAuthority, assertAuthorityCurrent, verifyDual, checkpointDigest, strictHex, exact } from './protocol-authority.mjs';

const canonical = value => Array.isArray(value) ? value.map(canonical) : value && typeof value === 'object'
  ? Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])])) : value;
const json = value => JSON.stringify(canonical(value));
const CHANNEL_SUITE = 'annex-e2e3-xwing-ed25519-mldsa87-chacha20poly1305';
function signature(certificate, input, signed) {
  const publicKey = Buffer.concat([strictHex(certificate.ed25519_pub_hex, 32), strictHex(certificate.ml_dsa87_pub_hex, 2592)]);
  const signatures = Buffer.concat([strictHex(signed.signature_hex, 64), strictHex(signed.ml_dsa87_signature_hex, 4627)]);
  assert(verifyDual(publicKey, Buffer.from(input), signatures), 'Both independent device signatures are required');
}
function sameSecret(a, b) { assert(a.length === b.length && timingSafeEqual(a, b), 'Secret bytes match without disclosure'); }
function encrypt(key, plain, aad) {
  const nonce = randomBytes(12), cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad, { plaintextLength: plain.length });
  return Buffer.concat([nonce, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
}
function decrypt(key, bytes, aad) {
  const cipher = createDecipheriv('chacha20-poly1305', key, bytes.subarray(0, 12), { authTagLength: 16 });
  cipher.setAAD(aad, { plaintextLength: bytes.length - 28 }); cipher.setAuthTag(bytes.subarray(-16));
  return Buffer.concat([cipher.update(bytes.subarray(12, -16)), cipher.final()]);
}
const keyId = key => digest(Buffer.concat([Buffer.from('annex-channel-key-v2\0'), key]));
const manifestInput = event => Buffer.from(json(['annex-channel-manifest-v2', 2, event.suite,
  event.authority_identity, event.channel_id, event.seq, event.previous_hash, event.operation,
  event.signer_pseudonym_id, event.signer_device_id, event.signer_certificate_sha256, event.signer_trust_epoch]));
const wrapInput = value => Buffer.from(JSON.stringify(['annex-channel-key-authorization-v2', value.version, value.suite,
  value.authority_identity, value.channel_id, value.sender_pseudonym_id, value.sender_device_id,
  value.sender_certificate_sha256, value.sender_trust_epoch, value.manifest_seq, value.manifest_hash,
  value.operation, value.expected_revision, value.epoch, value.key_id, value.wrap_digests]));
const authorizationDigest = value => digest(Buffer.from(JSON.stringify(['annex-channel-key-authorization-digest-v2',
  digest(wrapInput(value)), value.signature_hex, value.ml_dsa87_signature_hex])));
const wrapContext = (authority, channel, epoch, id, recipient, senderCertificateSha256, membershipHash) => ({
  authorityServer: authority, channelId: channel, epoch, keyId: id,
  recipientPseudonym: recipient.pseudonym_id, recipientDeviceId: recipient.device_id,
  membershipHash, senderCertificateSha256, recipientCertificateSha256: certificateDigest(recipient),
});
async function manifestHead(identity, page) {
  const w = Object.freeze({ ...page.head_witness });
  exact(w, ['version', 'purpose', 'authority_identity', 'channel_id', 'head_seq', 'head_hash', 'genesis_hash',
    'trust_epoch', 'issuer_key_id', 'checkpoint_sha256', 'issued_at', 'expires_at', 'signature_hex', 'ml_dsa87_signature_hex']);
  assert.equal(w.version, 3); assert.equal(w.purpose, 'annex-channel-manifest-head');
  for (const field of ['authority_identity', 'channel_id', 'head_seq', 'head_hash', 'genesis_hash']) assert.equal(w[field], page[field]);
  for (const field of ['head_seq', 'trust_epoch', 'issued_at', 'expires_at']) assert(Number.isSafeInteger(w[field]) && w[field] > 0);
  for (const field of ['head_hash', 'genesis_hash', 'issuer_key_id', 'checkpoint_sha256']) strictHex(w[field], 32);
  const authority = await verifiedPeerAuthority(identity, w.authority_identity, 'annex-channel-authority');
  const issuer = authority.authority.checkpoints.at(-1);
  assert.equal(w.trust_epoch, authority.trust_epoch); assert.equal(w.issuer_key_id, authority.issuer_key_id);
  assert.equal(w.checkpoint_sha256, authority.authority_checkpoint_sha256);
  assert.equal(w.checkpoint_sha256, checkpointDigest(issuer));
  assert(issuer.authorized_purposes.includes('annex-channel-authority')); assert(w.expires_at <= issuer.expires_at);
  const current = () => {
    assertAuthorityCurrent(authority);
    const now = Math.floor(Date.now() / 1000);
    assert(w.issued_at <= now + 5 && w.expires_at > now && w.expires_at > w.issued_at && w.expires_at - w.issued_at <= 60,
      'Historical material requires a current bounded independently signed head');
  };
  const input = Buffer.from(JSON.stringify(['annex-channel-manifest-head-v3', 3, w.authority_identity, w.channel_id,
    w.head_seq, w.head_hash, w.genesis_hash, w.trust_epoch, w.issuer_key_id, w.checkpoint_sha256, w.issued_at, w.expires_at]));
  current();
  assert(verifyDual(strictHex(issuer.issuer_public_hex, 2624), input,
    Buffer.concat([strictHex(w.signature_hex, 64), strictHex(w.ml_dsa87_signature_hex, 4627)])));
  current(); return Object.freeze({ witness: Object.freeze({ ...w }), assertCurrent: current });
}

export async function runEncryptedAuthorityAcceptance({ hostFounder, vmFounder, publicKeys,
  record, setPeerOnline, readRows, readUploadBytes }) {
  const founders = [hostFounder, vmFounder], devices = [], allCertificates = new Map(), connections = [];
  const keys = new Map(), attachments = [], events = [], knownCertificates = new Map(), heads = new Map();
  const channel = `encrypted-federation-${randomUUID().slice(0, 12)}`;
  let authority, offline = null;
  const emit = (action, details = {}) => record(`Encrypted federation: ${action}`, details);
  const api = (node, route, options = {}) => request(founders[node].url, route, { token: founders[node].token, ...options });
  async function certify(node, previous = null) {
    const identity = founders[node]; await authenticate(identity);
    const context = await api(node, '/api/keys/certificate-context');
    assert.equal(context.server_ed25519_pub_hex, await verifiedServerIdentityKey(identity));
    assert.equal(context.server_ed25519_pub_hex, publicKeys[node]);
    assert.equal(context.server_identity, `annex-server:${digest(Buffer.from(publicKeys[node], 'hex'))}`);
    const device = await makeDeviceCertificate(identity, context, { previous });
    const accepted = await api(node, '/api/keys/me', { method: 'PUT', body: {
      version: 2, x25519_pub_hex: device.certificate.x25519_pub_hex, ml_kem768_pub_hex: device.certificate.ml_kem768_pub_hex,
      device_certificate: device.certificate, membership_proof: null,
    } });
    assert.equal(accepted.created, false); allCertificates.set(device.certificate.device_id, device.certificate);
    knownCertificates.set(device.certificate.device_id, certificateDigest(device.certificate));
    return { ...device, context };
  }
  function signEvent(node, operation) {
    const certificate = devices[node].certificate;
    const value = { version: 2, suite: CHANNEL_SUITE, authority_identity: authority, channel_id: channel,
      seq: events.length + 1, previous_hash: events.at(-1)?.event_hash ?? '', operation,
      signer_pseudonym_id: certificate.pseudonym_id, signer_device_id: certificate.device_id,
      signer_certificate_sha256: certificateDigest(certificate), signer_trust_epoch: certificate.trust_epoch };
    const input = manifestInput(value);
    return { ...value, event_hash: digest(input), ...devices[node].signing.signBoth(input) };
  }
  async function verifyCertificate(node, certificate, head, historical = false) {
    // This exact public certificate and its full membership proof were admitted
    // by opaque device custody during certify(), before entering this map.
    assert.equal(knownCertificates.get(certificate.device_id), certificateDigest(certificate));
    if (historical) head.assertCurrent();
    const admitted = await verifiedPeerAuthority(founders[node], certificate.server_identity, 'annex-device-ownership');
    const current = admitted.authority.checkpoints.at(-1);
    const issuer = admitted.authority.checkpoints.find(item => item.trust_epoch === certificate.trust_epoch);
    assert(issuer); assert.equal(certificate.version, 2); assert.equal(certificate.purpose, 'annex-device-ownership');
    assert.equal(certificate.audience, certificate.server_identity); assert.equal(issuer.tenant, certificate.tenant);
    assert.equal(issuer.audience, certificate.audience); assert.equal(issuer.issuer_key_id, certificate.issuer_key_id);
    assert.equal(checkpointDigest(issuer), certificate.authority_checkpoint_sha256);
    assert(issuer.authorized_purposes.includes('annex-device-ownership'));
    assert(current.authorized_purposes.includes('annex-device-ownership'));
    if (!historical) {
      assert(current.accepted_epochs.includes(certificate.trust_epoch));
      assert(!current.revoked_certificates.includes(certificateDigest(certificate)));
    }
    const bodyHash = digest(certificateBody(certificate));
    signature(certificate, Buffer.from(JSON.stringify(['annex-device-possession-v2', bodyHash, certificate.proof.sha256])), certificate);
    const issued = Buffer.from(JSON.stringify(['annex-device-issuance-v2', bodyHash, certificate.proof.sha256,
      certificate.signature_hex, certificate.ml_dsa87_signature_hex]));
    assert(verifyDual(strictHex(issuer.issuer_public_hex, 2624), issued, strictHex(certificate.issuer_signature_hex, 4691)));
    assertAuthorityCurrent(admitted);
    if (historical) head.assertCurrent();
  }
  async function verifyManifest(node) {
    const page = await api(node, `/api/channels/${channel}/key-manifest`);
    assert.equal(page.version, 2); assert.equal(page.authority_identity, authority); assert.equal(page.channel_id, channel);
    assert.equal(page.next_after_seq, null); assert.equal(page.events.length, events.length);
    const head = await manifestHead(founders[node], page);
    let previous = '';
    for (const [index, event] of page.events.entries()) {
      assert.equal(digest(json(event)), digest(json(events[index])), 'Unmodified actually signed event');
      assert.equal(event.version, 2); assert.equal(event.suite, CHANNEL_SUITE);
      assert.equal(event.previous_hash, previous); assert.equal(event.seq, index + 1);
      const certificate = allCertificates.get(event.signer_device_id); assert(certificate);
      assert.equal(event.signer_certificate_sha256, certificateDigest(certificate));
      assert.equal(event.signer_trust_epoch, certificate.trust_epoch);
      await verifyCertificate(node, certificate, head, true);
      const input = manifestInput(event); assert.equal(event.event_hash, digest(input));
      signature(certificate, input, event); previous = event.event_hash;
    }
    assert.equal(page.head_hash, previous); assert.equal(page.head_seq, events.length);
    assert.equal(page.genesis_hash, events[0].event_hash); head.assertCurrent(); heads.set(node, head);
    return page;
  }
  async function append(node, operation, verifyNodes = [0, 1]) {
    if (events.length) await verifyManifest(node);
    else await verifiedPeerAuthority(founders[node], authority, 'annex-channel-authority');
    const event = signEvent(node, operation);
    const response = await api(node, `/api/channels/${channel}/key-manifest`, { method: 'POST', body: event });
    assert.equal(response.applied, true); assert.equal(response.manifest.head_hash, event.event_hash);
    events.push(event);
    for (const peer of verifyNodes) await verifyManifest(peer);
    return response;
  }
  function admittedAt(count = events.length) {
    const members = new Map();
    for (const event of events.slice(0, count)) {
      const operation = event.operation;
      if (['genesis', 'join', 'admit_member'].includes(operation.kind)) {
        members.set(operation.certificate.pseudonym_id, new Set([operation.certificate.device_id]));
      } else if (operation.kind === 'recover_device') {
        assert(members.has(operation.certificate.pseudonym_id));
        members.set(operation.certificate.pseudonym_id, new Set([operation.certificate.device_id]));
      } else if (operation.kind === 'remove_member') members.delete(operation.pseudonym_id);
      else throw new Error('Acceptance verifier needs an explicit rule for this manifest operation');
    }
    return members;
  }
  function recipients(directory) {
    assert.equal(directory.authority_identity, authority); assert.equal(directory.e2e_enabled, true);
    const admitted = admittedAt();
    const expected = [...admitted].flatMap(([pid, ids]) => [...ids].map(id => `${pid}:${id}`)).sort();
    assert.deepEqual(directory.member_keys.map(row => `${row.pseudonym_id}:${row.device_id}`).sort(), expected,
      'Recipient set must equal the independently reconstructed member-signed admission lineage');
    for (const row of directory.member_keys) {
      const certificate = allCertificates.get(row.device_id); assert(certificate, 'No unrecognized server-selected recipient');
      assert.equal(digest(json(row.device_certificate)), digest(json(certificate)));
      assert.equal(row.certificate_sha256, certificateDigest(certificate));
      const member = directory.manifest.members.find(value => value.pseudonym_id === row.pseudonym_id);
      assert(member?.devices.some(value => value.device_id === row.device_id && value.certificate_sha256 === row.certificate_sha256));
    }
    assert.equal(directory.manifest.head_hash, events.at(-1).event_hash);
    return directory.member_keys;
  }
  async function wraps(node, directory, key, operation = 'commit_epoch', epoch = directory.required_epoch, targets = recipients(directory)) {
    await verifyManifest(node);
    const head = heads.get(node), id = keyId(key), certificate = devices[node].certificate;
    await verifyCertificate(node, certificate, head);
    const wrapped = [];
    for (const row of targets) {
      const recipient = allCertificates.get(row.device_id); assert(recipient);
      assert.equal(certificateDigest(recipient), row.certificate_sha256);
      assert.equal(digest(json(row.device_certificate)), digest(json(recipient)));
      await verifyCertificate(node, recipient, head);
      const bound = wrapContext(authority, channel, epoch, id, recipient, certificateDigest(certificate), events.at(-1).event_hash);
      const wrapped_key_b64 = await devices[node].device.sealChannelKey(key, recipient, bound);
      assert.equal(Buffer.from(wrapped_key_b64, 'base64').length, 1228);
      wrapped.push({ recipient_pseudonym_id: row.pseudonym_id, recipient_device_id: row.device_id, wrapped_key_b64 });
    }
    const tuples = wrapped.map(value => [value.recipient_pseudonym_id, value.recipient_device_id,
      certificateDigest(allCertificates.get(value.recipient_device_id)), digest(Buffer.from(value.wrapped_key_b64, 'base64'))])
      .sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0);
    const receipt = { version: 2, suite: CHANNEL_SUITE, authority_identity: authority, channel_id: channel,
      sender_pseudonym_id: certificate.pseudonym_id, sender_device_id: certificate.device_id,
      sender_certificate_sha256: certificateDigest(certificate), sender_trust_epoch: certificate.trust_epoch,
      manifest_seq: events.length, manifest_hash: events.at(-1).event_hash, operation,
      expected_revision: directory.revision, epoch, key_id: id, wrap_digests: tuples };
    head.assertCurrent();
    const signatures = devices[node].signing.signBoth(wrapInput(receipt));
    head.assertCurrent();
    return { version: 2, operation, expected_revision: directory.revision, epoch, key_id: id,
      sender_device_id: certificate.device_id, wraps: wrapped, authorization: { manifest_seq: events.length,
        manifest_hash: events.at(-1).event_hash, ...signatures } };
  }
  async function keyRead(node, epoch, expected, device = devices[node]) {
    await verifyManifest(node);
    const head = heads.get(node), page = await api(node, `/api/channels/${channel}/key-wraps?device_id=${device.certificate.device_id}`);
    const wrap = page.wraps.find(value => value.epoch === epoch); assert(wrap, 'Actual device-specific persisted wrap');
    const receipt = wrap.authorization; assert(receipt);
    exact(receipt, ['version', 'suite', 'authority_identity', 'channel_id', 'sender_pseudonym_id', 'sender_device_id',
      'sender_certificate_sha256', 'sender_trust_epoch', 'manifest_seq', 'manifest_hash', 'operation', 'expected_revision',
      'epoch', 'key_id', 'wrap_digests', 'signature_hex', 'ml_dsa87_signature_hex', 'authorization_sha256']);
    assert(Number.isSafeInteger(receipt.manifest_seq) && receipt.manifest_seq > 0 && receipt.manifest_seq <= events.length);
    assert.equal(wrap.authority_namespace, authority); assert.equal(receipt.authority_identity, authority);
    assert.equal(receipt.channel_id, channel); assert.equal(receipt.epoch, epoch); assert.equal(receipt.key_id, keyId(expected));
    assert.equal(receipt.manifest_hash, events[receipt.manifest_seq - 1].event_hash);
    const signer = allCertificates.get(receipt.sender_device_id); assert(signer);
    const admission = admittedAt(receipt.manifest_seq);
    assert(admission.get(receipt.sender_pseudonym_id)?.has(receipt.sender_device_id));
    assert.equal(receipt.sender_certificate_sha256, certificateDigest(signer));
    assert.equal(receipt.version, 2); assert.equal(receipt.suite, CHANNEL_SUITE);
    assert.equal(receipt.sender_trust_epoch, signer.trust_epoch); await verifyCertificate(node, signer, head, true);
    const input = wrapInput(receipt); assert.equal(receipt.authorization_sha256, authorizationDigest(receipt)); signature(signer, input, receipt);
    const tuple = receipt.wrap_digests.find(value => value[0] === founders[node].pseudonym && value[1] === device.certificate.device_id);
    assert(tuple); assert.equal(tuple[2], certificateDigest(device.certificate)); assert.equal(tuple[3], digest(Buffer.from(wrap.wrapped_key_b64, 'base64')));
    for (const [pid, id, certHash] of receipt.wrap_digests) {
      assert(admission.get(pid)?.has(id)); assert.equal(certificateDigest(allCertificates.get(id)), certHash);
    }
    head.assertCurrent();
    const bound = wrapContext(authority, channel, epoch, keyId(expected), device.certificate,
      receipt.sender_certificate_sha256, receipt.manifest_hash);
    const key = device.device.openChannelKey(wrap.wrapped_key_b64, bound);
    try { head.assertCurrent(); sameSecret(key, expected); }
    catch (error) { key.fill(0); throw error; }
    return key;
  }
  async function commit(node, targets = [0, 1]) {
    const directory = await api(node, `/api/channels/${channel}/member-keys`), key = randomBytes(32);
    let retained = false;
    try {
      const body = await wraps(node, directory, key), result = await api(node, `/api/channels/${channel}/key-wraps`, { method: 'POST', body });
      assert.equal(result.status, 'ok'); assert.equal(result.state.current_epoch, body.epoch); keys.set(body.epoch, key); retained = true;
      for (const peer of targets) (await keyRead(peer, body.epoch, key)).fill(0);
      return { key, epoch: body.epoch, id: body.key_id, body };
    } finally { if (!retained) key.fill(0); }
  }
  const messageAad = key => Buffer.from(JSON.stringify(['annex-message-v3', CHANNEL_SUITE, authority, channel, key.epoch, key.id]));
  const bodyFor = (plain, key) => `e2e3:${key.epoch}:${key.id}:${encrypt(key.key, Buffer.from(plain), messageAad(key)).toString('base64')}`;
  async function message(node, plain, key, ids = []) {
    const body = bodyFor(plain, key), requestId = randomUUID();
    connections[node].send({ type: 'message', channelId: channel, content: body, attachmentIds: ids, clientRequestId: requestId });
    const accepted = await connections[node].wait(frame => frame.clientRequestId === requestId, 'actual encrypted publication acknowledgement');
    assert.equal(accepted.type, 'message'); assert.equal(accepted.content, body);
    const peer = await connections[1 - node].wait(frame => frame.type === 'message' && frame.messageId === accepted.messageId, 'independent encrypted peer delivery');
    assert.equal(peer.content, body); const opened = await keyRead(1 - node, key.epoch, key.key);
    try { assert.equal(digest(decrypt(opened, Buffer.from(peer.content.split(':')[3], 'base64'), messageAad(key))), digest(plain)); }
    finally { opened.fill(0); }
    for (const founder of founders) {
      const stored = (await history(founder, channel)).find(value => value.message_id === accepted.messageId); assert(stored);
      assert.equal(stored.content, body); assert(!stored.content.includes(plain));
      const raw = readRows(founder.url, 'SELECT content FROM messages WHERE message_id=?', [accepted.messageId])[0];
      assert(raw.content.startsWith('\x01ar1:')); assert(!raw.content.includes(plain));
    }
    return accepted;
  }
  async function grant(node, device = devices[node].certificate.device_id) {
    return (await api(node, '/api/uploads/grant', { method: 'POST', body: { device_id: device } })).token;
  }
  async function fetchFile(node, item, token, expected = 200) {
    const url = new URL(item.descriptor.url, founders[node].url); url.searchParams.set('t', token);
    const response = await authenticatedFetch(founders[node], url, { signal: AbortSignal.timeout(45_000), maxResponseBytes: Math.max(65536, item.plain.length + 28) });
    if (expected !== 200) { assert([].concat(expected).includes(response.status), `Actual encrypted file refusal ${response.status}`); await response.arrayBuffer(); return; }
    if ([404, 409, 503].includes(response.status)) { await response.arrayBuffer(); return null; }
    assert.equal(response.status, 200); const bytes = Buffer.from(await response.arrayBuffer());
    assert.equal(digest(bytes), item.descriptor.ciphertextSha256); assert.equal(bytes.length, item.plain.length + 28);
    const aad = Buffer.from(JSON.stringify(['annex-attachment-v2', CHANNEL_SUITE, authority, channel, item.descriptor.id, item.descriptor.epoch, item.descriptor.keyId]));
    assert.equal(digest(decrypt(Buffer.from(item.descriptor.fileKeyHex, 'hex'), bytes, aad)), digest(item.plain));
    return bytes;
  }
  async function attachment(node, key) {
    const id = randomUUID(), fileKey = randomBytes(32), plain = Buffer.from(`confidential file ${randomUUID()}\n`);
    const name = `private-${randomUUID()}.txt`, aad = Buffer.from(JSON.stringify(['annex-attachment-v2', CHANNEL_SUITE, authority, channel, id, key.epoch, key.id]));
    const bytes = encrypt(fileKey, plain, aad), form = new FormData();
    for (const [field, value] of Object.entries({ attachment_id: id, epoch: String(key.epoch), key_id: key.id, category: 'file' })) form.append(field, value);
    form.append('file', new Blob([bytes], { type: 'application/octet-stream' }), `${id}.bin`);
    await api(node, `/api/channels/${channel}/upload-policy`);
    const response = await authenticatedFetch(founders[node], `/api/channels/${channel}/encrypted-upload`, {
      method: 'POST', body: form, signal: AbortSignal.timeout(30_000), maxResponseBytes: 65536,
    });
    assert.equal(response.status, 200); const upload = await response.json();
    assert.equal(upload.upload_id, id); assert.equal(upload.ciphertext_sha256, digest(bytes)); assert.equal(upload.encrypted, true);
    const descriptor = { id, url: upload.url, name, contentType: 'text/plain', category: 'file', bytes: plain.length,
      plaintextSha256: digest(plain), ciphertextSha256: digest(bytes), fileKeyHex: fileKey.toString('hex'),
      epoch: key.epoch, keyId: key.id, authorityNamespace: authority, channelId: channel,
      originIdentity: upload.origin_identity, originatingServer: upload.originating_server };
    fileKey.fill(0);
    const privateBody = `annex.message.v2:${JSON.stringify({ text: `file marker ${randomUUID()}`, attachments: [descriptor] })}`;
    const sent = await message(node, privateBody, key, [id]);
    const item = { node, descriptor, plain, bytes, message: sent, privateBody, paths: [], grants: [] };
    for (let peer = 0; peer < 2; peer++) {
      const token = await grant(peer); item.grants[peer] = token;
      const actual = await until(() => fetchFile(peer, item, token), 'actual opaque binary transfer and independent decryption', 90_000);
      assert.equal(digest(actual), digest(bytes)); assert.equal(digest(readUploadBytes(founders[peer].url, id)), digest(bytes));
      const metadata = readRows(founders[peer].url, 'SELECT * FROM uploads WHERE upload_id=?', [id])[0]; assert(metadata);
      assert.equal(metadata.encrypted, 1); assert.equal(metadata.original_filename, 'encrypted.bin');
      assert.equal(metadata.content_type, 'application/octet-stream'); assert.equal(metadata.size_bytes, bytes.length);
      assert.equal(metadata.ciphertext_sha256, digest(bytes)); item.paths[peer] = metadata.storage_path;
      const raw = JSON.stringify(metadata); for (const secret of [name, plain.toString('utf8'), descriptor.fileKeyHex]) assert(!raw.includes(secret));
      const binding = readRows(founders[peer].url, 'SELECT descriptor_json FROM channel_authority_attachment_bindings WHERE attachment_id=?', [id])[0]; assert(binding);
      for (const secret of [name, plain.toString('utf8'), descriptor.fileKeyHex]) assert(!binding.descriptor_json.includes(secret));
      assert.equal(readRows(founders[peer].url, 'SELECT COUNT(*) AS n FROM message_uploads WHERE message_id=? AND upload_id=?', [sent.messageId, id])[0].n, 1);
    }
    attachments.push(item); emit('Actual opaque attachment decrypted at both peers; disk and signed metadata contain ciphertext/opaque IDs only',
      { attachmentId: id, messageId: sent.messageId, bytes: bytes.length, ciphertextSha256: digest(bytes) });
    return item;
  }
  try {
    const outsider = await register(hostFounder.url);
    for (let node = 0; node < 2; node++) devices[node] = await certify(node);
    authority = devices[0].context.server_identity;
    await createChannel(hostFounder, channel); await joinChannel(hostFounder, channel);
    await api(0, `/api/channels/${channel}/authority/initialize`, { method: 'POST', body: { expected_authority_identity: authority } });
    const peers = await api(1, '/api/federation/authority-peers'), peer = peers.peers.find(value => value.base_url === hostFounder.url); assert(peer);
    await api(1, `/api/federation/channels/${channel}/attach`, { method: 'POST', body: {
      peer_id: peer.peer_id, authority_identity: authority, device_id: devices[1].certificate.device_id,
    } });
    await append(0, { kind: 'genesis', join_policy: 'eligible_self_join', history_policy: 'all_members', certificate: devices[0].certificate });
    await append(1, { kind: 'join', certificate: devices[1].certificate });
    // A rejected operation retains its immutable intent ID at the origin.
    // Fault a distinct unused departure, not the successful Join's same ID.
    const invalid = signEvent(1, { kind: 'leave' }); invalid.signature_hex = '00'.repeat(64);
    await api(1, `/api/channels/${channel}/key-manifest`, { method: 'POST', body: invalid, expected: 403 });
    await verifyManifest(0); await verifyManifest(1);
    await request(outsider.url, `/api/channels/${channel}/member-keys`, { token: outsider.token, expected: 403 });
    const directory = await api(1, `/api/channels/${channel}/member-keys`); assert.equal(recipients(directory).length, 2);
    const invalidKey = randomBytes(32), invalidWrap = await wraps(1, directory, invalidKey); invalidKey.fill(0);
    invalidWrap.authorization.signature_hex = '00'.repeat(64);
    await api(1, `/api/channels/${channel}/key-wraps`, { method: 'POST', body: invalidWrap, expected: 403 });
    const initial = await commit(1); // The remote HUMAN genuinely commits at the pinned authority.
    const staleKey = randomBytes(32);
    try { await api(0, `/api/channels/${channel}/key-wraps`, { method: 'POST', body: await wraps(0, directory, staleKey), expected: 409 }); }
    finally { staleKey.fill(0); }
    emit('Genuine remote member-signed admission and epoch commit verified independently; forged signatures, outsider directory and stale CAS refused',
      { channel, authority, manifestHead: events.at(-1).event_hash, epoch: initial.epoch, keyId: initial.id });
    for (const founder of founders) { const connection = await socket(founder); connection.send({ type: 'subscribe', channelId: channel }); connections.push(connection); }
    for (let node = 0; node < 2; node++) await attachment(node, initial);
    const unboundGrant = await api(1, '/api/uploads/grant', { method: 'POST', body: {} });
    await fetchFile(1, attachments[0], unboundGrant.token, [403, 404]);
    await api(1, '/api/uploads/grant', { method: 'POST', body: { device_id: devices[0].certificate.device_id }, expected: 403 });
    const editId = randomUUID(), edited = `annex.message.v2:${JSON.stringify({ text: `edited-${randomUUID()}`, attachments: [attachments[1].descriptor] })}`;
    const editedBody = bodyFor(edited, initial);
    connections[1].send({ type: 'edit_message', channelId: channel, messageId: attachments[1].message.messageId,
      content: editedBody, clientRequestId: editId });
    assert.equal((await connections[1].wait(frame => frame.clientRequestId === editId ||
      (frame.type === 'message_edited' && frame.messageId === attachments[1].message.messageId && frame.content === editedBody),
    'encrypted remote edit')).type, 'message_edited');
    await connections[0].wait(frame => frame.type === 'message_edited' && frame.messageId === attachments[1].message.messageId &&
      frame.content === editedBody, 'independent encrypted edit');
    for (let node = 0; node < 2; node++) {
      const edits = await api(node, `/api/channels/${channel}/messages/${attachments[1].message.messageId}/edits`);
      assert(edits.some(value => value.old_content === attachments[1].message.content));
      assert.equal(digest(await fetchFile(node, attachments[1], attachments[1].grants[node])), digest(attachments[1].bytes));
    }
    const wrongAad = Buffer.from(JSON.stringify(['annex-message-v3', CHANNEL_SUITE, devices[1].context.server_identity, channel, initial.epoch, initial.id]));
    assert.throws(() => decrypt(initial.key, Buffer.from(attachments[0].message.content.split(':')[3], 'base64'), wrongAad));
    emit('Remote encrypted edit preserves ciphertext audit/file association; an unrelated authority namespace cannot decrypt');

    await setPeerOnline(hostFounder.url, false); offline = hostFounder.url;
    await fetchFile(1, attachments[0], attachments[0].grants[1], 503);
    await fetchFile(1, attachments[1], attachments[1].grants[1], 503);
    await setPeerOnline(hostFounder.url, true); offline = null;
    connections[0] = await socket(hostFounder); connections[0].send({ type: 'subscribe', channelId: channel });
    for (const item of attachments) await until(() => fetchFile(1, item, item.grants[1]), 'fresh authority access after actual same-disk restart', 90_000);
    await verifyManifest(0); await verifyManifest(1); (await keyRead(1, initial.epoch, initial.key)).fill(0);
    emit('Both origin-owned and replica encrypted bytes refuse reads during actual authority outage and recover after same-disk restart');

    const oldDevice = devices[1], oldGrant = await grant(1);
    devices[1] = await certify(1, oldDevice.certificate);
    await append(1, { kind: 'recover_device', certificate: devices[1].certificate });
    // Recovery does not erase prior sealed history entitlements. A globally
    // valid old certificate can retain old wraps, but gains no new epoch or
    // current attachment authority from them.
    const preservedHistory = await api(1, `/api/channels/${channel}/key-wraps?device_id=${oldDevice.certificate.device_id}`);
    const oldWrap = preservedHistory.wraps.find(value => value.epoch === initial.epoch); assert(oldWrap);
    (await keyRead(1, initial.epoch, initial.key, oldDevice)).fill(0);
    await fetchFile(1, attachments[0], oldGrant, [403, 404]);
    // Newly certified material has no historical file entitlement before wraps.
    const replacementGrant = await grant(1);
    await fetchFile(1, attachments[0], replacementGrant, [403, 404]);
    const rotated = await commit(0);
    const excludedOldDevice = await api(1, `/api/channels/${channel}/key-wraps?device_id=${oldDevice.certificate.device_id}`);
    assert(!excludedOldDevice.wraps.some(value => value.epoch === rotated.epoch));
    const oldDirectory = await api(0, `/api/channels/${channel}/member-keys`);
    const oldEpoch = oldDirectory.historical_epochs.find(value => value.epoch === initial.epoch && value.key_id === initial.id);
    assert(oldEpoch?.missing_devices.some(value => value.device_id === devices[1].certificate.device_id));
    const historyWraps = await wraps(0, oldDirectory, initial.key, 'admit_history_devices', initial.epoch, oldEpoch.missing_devices);
    await api(0, `/api/channels/${channel}/key-wraps`, { method: 'POST', body: historyWraps });
    const recoveredKey = await keyRead(1, initial.epoch, initial.key);
    try {
      const oldMessages = await history(vmFounder, channel);
      for (const item of attachments) {
        const stored = oldMessages.find(value => value.message_id === item.message.messageId); assert(stored);
        const plain = decrypt(recoveredKey, Buffer.from(stored.content.split(':')[3], 'base64'), messageAad(initial)).toString('utf8');
        assert(plain.startsWith('annex.message.v2:'));
        const recovered = JSON.parse(plain.slice('annex.message.v2:'.length)).attachments.find(value => value.id === item.descriptor.id);
        assert.equal(digest(json(recovered)), digest(json(item.descriptor)), 'New device derives the actual historical file key from received ciphertext');
      }
    } finally { recoveredKey.fill(0); }
    for (const item of attachments) await until(() => fetchFile(1, item, replacementGrant), 'explicit historical entitlement after actual device recovery');
    connections[1].ws.close(); connections[1] = await socket(vmFounder); connections[1].send({ type: 'subscribe', channelId: channel });
    await message(1, `post-recovery-${randomUUID()}`, rotated);
    emit('Actual new-device recovery preserves prior sealed history but revokes current old-device file authority, excludes it from new keys and requires signed history admission for the replacement',
      { previousDevice: oldDevice.certificate.device_id, replacementDevice: devices[1].certificate.device_id, epoch: rotated.epoch });

    await setPeerOnline(vmFounder.url, false); offline = vmFounder.url;
    await append(0, { kind: 'remove_member', pseudonym_id: vmFounder.pseudonym }, [0]);
    const finalEpoch = await commit(0, [0]);
    await setPeerOnline(vmFounder.url, true); offline = null;
    await api(1, `/api/channels/${channel}/messages?limit=100`, { expected: 403 });
    await api(1, `/api/channels/${channel}/key-wraps?device_id=${devices[1].certificate.device_id}`, { expected: 403 });
    for (const item of attachments) await fetchFile(1, item, replacementGrant, [403, 404]);
    assert.equal(readRows(hostFounder.url, 'SELECT COUNT(*) AS n FROM channel_device_key_wraps WHERE channel_id=? AND epoch=? AND recipient_pseudonym_id=?',
      [channel, finalEpoch.epoch, vmFounder.pseudonym])[0].n, 0);
    emit('Signed member removal during real peer outage denies fresh history/wraps/files on reconnect and excludes that member from the next epoch');

    await api(0, `/api/channels/${channel}`, { method: 'DELETE' });
    for (const item of attachments) for (let node = 0; node < 2; node++) {
      await until(() => readRows(founders[node].url, 'SELECT COUNT(*) AS n FROM uploads WHERE upload_id=?', [item.descriptor.id])[0].n === 0,
        'ordered encrypted-channel deletion removes actual upload metadata', 90_000);
      await until(() => readUploadBytes(founders[node].url, item.descriptor.id, item.paths[node]) === null,
        'actual opaque file deletion on both peers', 60_000);
      await fetchFile(node, item, node === 0 ? item.grants[0] : replacementGrant, [403, 404]);
    }
    emit('Ordered encrypted-channel deletion removes both original and replica disk bytes and refuses saved grants');
    return { complete: true, channelId: channel, actualDeviceCertificates: 3, epochs: keys.size,
      scope: 'Real HTTP or configured data-channel protocol and independent crypto; browser encrypted UI is a separate lane' };
  } finally {
    for (const connection of connections) connection.ws.close();
    for (const key of keys.values()) key.fill(0);
    if (offline) await setPeerOnline(offline, true);
  }
}
