/** Current public device authority for native protocol callers.
 * Owner roots come only from independently selected protected files. */
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { assertPrivateSdkRuntimePath } from '../../third_party/rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';

const MAX_ROOT = 16384, MAX_WIRE = 8 * 1024 * 1024;
const purposes = ['annex-channel-authority', 'annex-device-ownership', 'annex-federation', 'annex-native-media', 'annex-observe', 'annex-rtx-author'];
const rootKeys = ['version', 'server_identity', 'source_server', 'root_public_hex', 'root_sha256',
  'minimum_epoch', 'current_epoch', 'current_checkpoint_sha256', 'generation'];
const checkpointKeys = ['version', 'suite', 'purpose', 'server_identity', 'tenant', 'audience', 'trust_epoch',
  'previous_sha256', 'not_before', 'expires_at', 'operation', 'issuer_public_hex', 'issuer_key_id',
  'authorized_purposes', 'accepted_epochs', 'revoked_certificates', 'next_root_public_hex', 'signature_hex', 'next_root_signature_hex'];
const hex64 = /^[a-f0-9]{64}$/, serverId = /^annex-server:[a-f0-9]{64}$/;
const bytes = value => Buffer.from(JSON.stringify(value), 'utf8');
const sha = value => createHash('sha256').update(value).digest('hex');
const refuse = () => { throw new Error('ANNEX_CURRENT_AUTHORITY_REFUSED'); };
export function exact(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== keys.length
      || keys.some(key => !Object.hasOwn(value, key))) refuse();
  return value;
}
export function strictHex(value, length) {
  if (typeof value !== 'string' || value.length !== 2 * length || !/^[a-f0-9]+$/.test(value)) refuse();
  return Buffer.from(value, 'hex');
}
function number(value, minimum = 1) {
  if (!Number.isSafeInteger(value) || value < minimum) refuse();
  return value;
}
function text(value, maximum) {
  if (typeof value !== 'string' || !value.length || Buffer.byteLength(value) > maximum
    || /[\u0000-\u001f\u007f-\u009f]/u.test(value) || Buffer.from(value).toString('utf8') !== value) refuse();
  return value;
}
function sorted(value, maximum, check, empty = false) {
  if (!Array.isArray(value) || (!empty && !value.length) || value.length > maximum
    || value.some((entry, index) => !check(entry) || (index > 0 && value[index - 1] >= entry))) refuse();
}
function freeze(value) {
  if (value && typeof value === 'object') { for (const item of Object.values(value)) freeze(item); Object.freeze(value); }
  return value;
}
export function verifyDual(publicKey, input, signature) {
  if (!(input instanceof Uint8Array) || publicKey?.length !== 2624 || signature?.length !== 4691) return false;
  const snapshot = new Uint8Array(input);
  try {
    const ed = ed25519.verify(signature.subarray(0, 64), snapshot, publicKey.subarray(0, 32), { zip215: false });
    const ml = ml_dsa87.verify(signature.subarray(64), snapshot, publicKey.subarray(32));
    return ed && ml;
  } catch { return false; } finally { snapshot.fill(0); }
}
function verifyTriple(publicKey, input, signature) {
  if (publicKey?.length !== 2688 || signature?.length !== 34483) return false;
  const snapshot = new Uint8Array(input);
  try {
    const dual = verifyDual(publicKey.subarray(0, 2624), snapshot, signature.subarray(0, 4691));
    const slh = slh_dsa_sha2_256s.verify(signature.subarray(4691), snapshot, publicKey.subarray(2624));
    return dual && slh;
  } catch { return false; } finally { snapshot.fill(0); }
}
function checkpointBytes(c) {
  return bytes(['annex-device-authority-v2', c.version, c.suite, c.purpose, c.server_identity, c.tenant, c.audience,
    c.trust_epoch, c.previous_sha256, c.not_before, c.expires_at, c.operation, c.issuer_public_hex, c.issuer_key_id,
    c.authorized_purposes, c.accepted_epochs, c.revoked_certificates, c.next_root_public_hex]);
}
export function checkpointDigest(c) {
  return sha(bytes(['annex-device-authority-checkpoint-v2', checkpointBytes(c).toString('hex'), c.signature_hex, c.next_root_signature_hex]));
}
function origin(value) {
  text(value, 4096); const url = new URL(value);
  if (url.origin !== value || url.username || url.password || url.hash || url.search
    || (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname)))) refuse();
  return value;
}
function parseRoot(value) {
  exact(value, rootKeys); const root = structuredClone(value);
  if (root.version !== 2 || !serverId.test(root.server_identity) || origin(root.source_server) !== root.source_server) refuse();
  const publicKey = strictHex(root.root_public_hex, 2688);
  if (root.root_sha256 !== sha(Buffer.concat([Buffer.from('annex-device-root-v2'), publicKey]))) refuse();
  number(root.minimum_epoch); number(root.current_epoch); number(root.generation);
  strictHex(root.current_checkpoint_sha256, 32);
  if (root.current_epoch < root.minimum_epoch) refuse();
  return freeze(root);
}
function fileIdentity(s) { return [s.dev, s.ino, s.size, s.mtimeNs, s.ctimeNs].join(':'); }
function heldRoot(record) {
  exact(record, ['path', 'sha256']);
  if (typeof record.path !== 'string' || !path.isAbsolute(record.path) || path.normalize(record.path) !== record.path
    || /[\u0000-\u001f\u007f]/u.test(record.path) || !hex64.test(record.sha256)) refuse();
  for (let at = record.path;; at = path.dirname(at)) {
    const info = fs.lstatSync(at);
    if (info.isSymbolicLink() || (at === record.path ? !info.isFile() : !info.isDirectory())) refuse();
    if (path.dirname(at) === at) break;
  }
  if(process.platform==='win32'){assertPrivateSdkRuntimePath(path.dirname(record.path),true);assertPrivateSdkRuntimePath(record.path);}
  const handle = fs.openSync(record.path, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const before = fs.fstatSync(handle, { bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.size < 1n || before.size > BigInt(MAX_ROOT)
      || (process.platform !== 'win32' && ((Number(before.mode) & 0o022) || Number(before.uid) !== process.getuid()))) refuse();
    const raw = Buffer.alloc(Number(before.size)); let offset = 0;
    while (offset < raw.length) { const count = fs.readSync(handle, raw, offset, raw.length - offset, offset); if (!count) refuse(); offset += count; }
    const after = fs.fstatSync(handle, { bigint: true });
    const current = fs.lstatSync(record.path, { bigint: true });
    if (fileIdentity(before) !== fileIdentity(after) || fileIdentity(before) !== fileIdentity(current)
      || sha(raw) !== record.sha256 || raw.toString('utf8').includes('\ufffd')) refuse();
    const root = parseRoot(JSON.parse(raw.toString('utf8')));
    return { record: freeze({ ...record }), handle, identity: fileIdentity(before), root };
  } catch (error) { fs.closeSync(handle); throw error; }
}
let selected;
function selection() {
  if (selected) return selected;
  const raw = process.env.ANNEX_OWNER_DEVICE_ROOT_FILES;
  if (typeof raw !== 'string' || Buffer.byteLength(raw) > 32768) refuse();
  const values = JSON.parse(raw);
  if (!Array.isArray(values) || !values.length || values.length > 64) refuse();
  const opened = [];
  try {
    for (const value of values) {
      const entry = heldRoot(value);
      if (opened.some(prior => prior.root.server_identity === entry.root.server_identity
        || prior.root.source_server === entry.root.source_server || prior.record.path === entry.record.path)) {
        fs.closeSync(entry.handle); refuse();
      }
      opened.push(entry);
    }
    selected = opened; return selected;
  } catch (error) { for (const entry of opened) fs.closeSync(entry.handle); throw error; }
}
function assertRoot(entry) {
  const s = fs.fstatSync(entry.handle, { bigint: true }), named = fs.lstatSync(entry.record.path, { bigint: true });
  if (named.isSymbolicLink() || fileIdentity(s) !== entry.identity || fileIdentity(named) !== entry.identity) refuse();
  const raw = Buffer.alloc(Number(s.size)); let offset = 0;
  while (offset < raw.length) { const count = fs.readSync(entry.handle, raw, offset, raw.length - offset, offset); if (!count) refuse(); offset += count; }
  if (sha(raw) !== entry.record.sha256 || fileIdentity(fs.fstatSync(entry.handle, { bigint: true })) !== entry.identity
    || fileIdentity(fs.lstatSync(entry.record.path, { bigint: true })) !== entry.identity) refuse();
}
let transport;
export function configureAuthorityTransport(value) {
  if (transport || !value || typeof value.request !== 'function' || typeof value.assertIdentityCurrent !== 'function') refuse();
  transport = Object.freeze({ request: value.request, assertIdentityCurrent: value.assertIdentityCurrent });
}
const admissions = new WeakMap();
const current = new Map();
const identityIds = new WeakMap();
let nextIdentity = 1;
function ownerFor(identity) {
  if (!transport || !identity || typeof identity.url !== 'string') refuse();
  transport.assertIdentityCurrent(identity);
  const url = new URL(identity.url);
  if (url.username || url.password || url.hash || url.search) refuse();
  const owner = selection().filter(entry => entry.root.source_server === url.origin
    && (identity.server_identity === undefined || identity.server_identity === entry.root.server_identity));
  if (owner.length !== 1) refuse();
  assertRoot(owner[0]); return owner[0];
}
function evidence(value, owner, purpose) {
  exact(value, ['version', 'server_identity', 'root_public_hex', 'authority']);
  if (value.version !== 2 || value.server_identity !== owner.server_identity || value.root_public_hex !== owner.root_public_hex) refuse();
  exact(value.authority, ['version', 'checkpoints']);
  if (value.authority.version !== 2 || !Array.isArray(value.authority.checkpoints) || !value.authority.checkpoints.length
    || value.authority.checkpoints.length > 64) refuse();
  const authority = structuredClone(value.authority);
  let root = strictHex(owner.root_public_hex, 2688), previous = null, prior;
  for (const c of authority.checkpoints) {
    exact(c, checkpointKeys); number(c.trust_epoch); number(c.not_before, 0); number(c.expires_at); text(c.tenant, 256);
    if (c.version !== 2 || c.suite !== 'ed25519+ml-dsa87+slh-dsa-sha2-256s' || c.purpose !== 'annex-device-issuer'
      || c.server_identity !== owner.server_identity || c.audience !== owner.server_identity || c.previous_sha256 !== previous
      || c.trust_epoch !== (prior?.trust_epoch ?? 0) + 1 || !['issue', 'rotate', 'revoke', 'recover'].includes(c.operation)
      || c.expires_at <= c.not_before || c.expires_at - c.not_before > 31 * 86400) refuse();
    sorted(c.authorized_purposes, purposes.length, p => purposes.includes(p));
    sorted(c.accepted_epochs, 64, e => Number.isSafeInteger(e) && e > 0 && e <= c.trust_epoch);
    sorted(c.revoked_certificates, 4096, h => hex64.test(h), true);
    if (sha(strictHex(c.issuer_public_hex, 2624)) !== c.issuer_key_id
      || !verifyTriple(root, checkpointBytes(c), strictHex(c.signature_hex, 34483))) refuse();
    if (c.next_root_public_hex !== null || c.next_root_signature_hex !== null) {
      const next = strictHex(c.next_root_public_hex, 2688);
      if (!verifyTriple(next, checkpointBytes(c), strictHex(c.next_root_signature_hex, 34483))) refuse();
      root = next;
    }
    if ((!prior && c.operation !== 'issue') || (prior && (c.tenant !== prior.tenant || c.not_before < prior.not_before
      || prior.revoked_certificates.some(hash => !c.revoked_certificates.includes(hash))
      || (c.operation === 'issue')
      || (c.operation === 'revoke' && c.issuer_public_hex !== prior.issuer_public_hex)))) refuse();
    previous = checkpointDigest(c); prior = c;
  }
  const now = Math.floor(Date.now() / 1000);
  if (!prior || prior.not_before > now || prior.expires_at <= now
    || prior.trust_epoch !== owner.current_epoch || prior.trust_epoch < owner.minimum_epoch
    || previous !== owner.current_checkpoint_sha256 || !prior.authorized_purposes.includes(purpose)) refuse();
  return freeze({ server_identity: owner.server_identity, source_server: owner.source_server, root_public_hex: owner.root_public_hex,
    authority, trust_epoch: prior.trust_epoch, issuer_key_id: prior.issuer_key_id,
    authority_checkpoint_sha256: previous, expires_at: prior.expires_at });
}
async function admitAuthority(identity, entry, purpose) {
  if (!purposes.includes(purpose)) refuse();
  ownerFor(identity); assertRoot(entry);
  const token = identity.token, pid = identity.pseudonym, url = identity.url;
  const value = await transport.request(identity, '/api/keys/authority/' + encodeURIComponent(entry.root.server_identity),
    { maxResponseBytes: MAX_WIRE });
  transport.assertIdentityCurrent(identity); assertRoot(entry);
  if (identity.token !== token || identity.pseudonym !== pid || identity.url !== url) refuse();
  const result = evidence(value, entry.root, purpose);
  if (!identityIds.has(identity)) identityIds.set(identity, nextIdentity++);
  const key = identityIds.get(identity) + '\0' + entry.root.server_identity + '\0' + purpose;
  const retained = current.get(key);
  const priorAdmission = retained && admissions.get(retained);
  const authority = retained && priorAdmission?.token === token && priorAdmission?.pid === pid && priorAdmission?.url === url
    && retained.authority_checkpoint_sha256 === result.authority_checkpoint_sha256
    && retained.root_public_hex === result.root_public_hex ? retained : result;
  admissions.set(authority, { identity, token, pid, url, entry, purpose, key });
  current.set(key, authority); return authority;
}
export async function verifiedAuthority(identity, purpose) {
  return admitAuthority(identity, ownerFor(identity), purpose);
}
/** The local bearer never travels to the independently mapped remote origin. */
export async function verifiedPeerAuthority(identity, serverIdentity, purpose) {
  ownerFor(identity);
  const matches = selection().filter(entry => entry.root.server_identity === serverIdentity);
  if (matches.length !== 1) refuse();
  return admitAuthority(identity, matches[0], purpose);
}
export function currentAuthority(identity, serverIdentity, purpose) {
  const id = identityIds.get(identity);
  if (!id || !purposes.includes(purpose)) refuse();
  const value = current.get(id + '\0' + serverIdentity + '\0' + purpose);
  assertAuthorityCurrent(value); return value;
}
export function forgetAuthority(identity) {
  const id=identityIds.get(identity);
  if(!id)return;
  const prefix=id+'\0';
  for(const [key,authority] of current){if(key.startsWith(prefix)){current.delete(key);admissions.delete(authority);}}
  identityIds.delete(identity);
}
export function ownerServerIdentity(value) {
  const url = new URL(value);
  if (url.username || url.password || url.hash || url.search || url.origin !== value) refuse();
  const entries = selection().filter(entry => entry.root.source_server === url.origin);
  if (entries.length !== 1) refuse();
  assertRoot(entries[0]); return entries[0].root.server_identity;
}
export function assertOwnerCurrent(identity) { ownerFor(identity); }
export function assertAuthorityCurrent(authority) {
  const admitted = admissions.get(authority);
  if (!admitted || current.get(admitted.key) !== authority || authority.expires_at <= Math.floor(Date.now() / 1000)) refuse();
  transport.assertIdentityCurrent(admitted.identity); assertRoot(admitted.entry);
  if (admitted.identity.token !== admitted.token || admitted.identity.pseudonym !== admitted.pid || admitted.identity.url !== admitted.url) refuse();
}
export async function verifiedServerIdentityKey(identity) {
  const authority = await verifiedAuthority(identity, 'annex-device-ownership');
  const context = await transport.request(identity, '/api/keys/certificate-context', { maxResponseBytes: MAX_WIRE });
  exact(context, ['version', 'server_identity', 'server_ed25519_pub_hex', 'topic', 'commitment_hex', 'nullifier_hex',
    'trust_epoch', 'issuer_key_id', 'authority_checkpoint_sha256', 'verifier', 'root_public_hex', 'authority', 'signature_hex']);
  exact(context.verifier, ['protocol', 'suite', 'circuit', 'program_sha256']);
  const key = strictHex(context.server_ed25519_pub_hex, 32), issuer = authority.authority.checkpoints.at(-1);
  if (context.version !== 2 || 'annex-server:' + sha(key) !== authority.server_identity
    || context.server_identity !== authority.server_identity || context.topic !== identity.topic || context.commitment_hex !== identity.commitment
    || context.trust_epoch !== authority.trust_epoch || context.issuer_key_id !== authority.issuer_key_id
    || context.authority_checkpoint_sha256 !== authority.authority_checkpoint_sha256 || context.root_public_hex !== authority.root_public_hex
    || JSON.stringify(context.authority) !== JSON.stringify(authority.authority)
    || context.verifier.protocol !== 'annex-membership-stark-v3'
    || context.verifier.suite !== 'plonky3-0.8.0-hiding-fri-goldilocks5-sha512'
    || context.verifier.circuit !== 'membership_v2' || !hex64.test(context.verifier.program_sha256)
    || !hex64.test(context.nullifier_hex)
    || sha(Buffer.from(context.topic + ':' + context.nullifier_hex)) !== identity.pseudonym) refuse();
  const input = bytes(['annex-device-context-v2', 2, context.server_identity, context.server_ed25519_pub_hex,
    context.topic, context.commitment_hex, context.nullifier_hex, context.trust_epoch, context.issuer_key_id,
    context.authority_checkpoint_sha256, [context.verifier.protocol, context.verifier.suite, context.verifier.circuit,
      context.verifier.program_sha256], context.root_public_hex]);
  if (!verifyDual(strictHex(issuer.issuer_public_hex, 2624), input, strictHex(context.signature_hex, 4691))) refuse();
  assertAuthorityCurrent(authority);
  return context.server_ed25519_pub_hex;
}
