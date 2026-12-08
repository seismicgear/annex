import {
  createCipheriv, createDecipheriv, createPrivateKey, createPublicKey, generateKeyPairSync,
  hkdfSync, randomBytes, randomUUID, sign, verify, type KeyObject,
} from 'node:crypto';
import {
  constants, closeSync, existsSync, fstatSync, fsyncSync, linkSync, lstatSync, mkdirSync,
  openSync, readSync, realpathSync, unlinkSync, writeSync,
} from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import {
  AUTHORITY_MAX_BYTES, AUTHORITY_SUITE, PROVENANCE_MAX_BYTES, approveAuthorityIssuerComponent,
  assembleAuthorityIssuer, authorityBase64Url, authorityDecodeBytes, authorityFingerprint,
  authorityPublicKey, canonicalRecord, inspectAuthorityIssuerRequest, prepareAuthorityIssuerRequest,
  provenanceBytesSha256, requireAuthorityPolicySuccessor, validateAuthority, validateAuthorityRoots, verifyAuthorityIssuerComponent,
} from './authority.js';
import type {
  AuthorityGrant, AuthorityIssuerRequest, AuthorityPins, AuthorityPolicy, AuthorityPublicKey, AuthorityPurpose,
  AuthorityRole, AuthorityRootSigner, AuthorityRoots, AuthoritySigner, AuthorityState, RootSignatures,
} from './authority-types.js';
import { requireHybridTlsRuntime } from './node-tls.js';

export type ProtectedPathChecker = (file: string, directory: boolean) => void;
export interface NodeProtectedOptions { assertProtectedPath?: ProtectedPathChecker }
const roles = ['classical', 'postQuantum', 'hashBased'] as const;
const leaves = ['classical', 'postQuantum'] as const;
const nativeAlgorithms = { classical: 'ed25519', postQuantum: 'ml-dsa-87', hashBased: 'slh-dsa-sha2-256s' } as const;
const signatureSizes = { classical: 64, postQuantum: 4627, hashBased: 29792 } as const;
const seconds = () => Math.floor(Date.now() / 1000);
function fail(code: string): never { throw Object.assign(new Error(code), { code }); }
function snapshot<T>(value: T, maximum = AUTHORITY_MAX_BYTES): T { return JSON.parse(canonicalRecord(value, maximum)) as T; }
function shape(value: unknown, fields: readonly string[]): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype
    && Object.keys(value).length === fields.length && fields.every(key => Object.hasOwn(value, key));
}
function canonicalPath(file: string): string {
  if (!path.isAbsolute(file) || file.includes('\0') || path.resolve(file) !== file) fail('KPP_CUSTODY_PATH_INVALID');
  if (process.platform === 'win32' && !/^[A-Za-z]:\\/.test(file)) fail('KPP_CUSTODY_PATH_INVALID');
  return file;
}
function noLinks(file: string): void {
  canonicalPath(file);
  for (let current = file; ; current = path.dirname(current)) {
    if (lstatSync(current).isSymbolicLink()) fail('KPP_CUSTODY_PATH_INVALID');
    if (path.dirname(current) === current) break;
  }
  if (realpathSync(file) !== file) fail('KPP_CUSTODY_PATH_INVALID');
}
/** Only metadata enters the installed OS ACL API; no secret bytes enter its process. */
function windowsPath(file: string, directory: boolean, created: boolean): void {
  const systemRoot = process.env.SystemRoot ?? process.env.WINDIR;
  if (!systemRoot || !/^[A-Za-z]:\\/.test(systemRoot) || path.resolve(systemRoot) !== systemRoot ||
      process.env.SystemRoot && process.env.WINDIR && process.env.SystemRoot.toLowerCase() !== process.env.WINDIR.toLowerCase()) fail('KPP_CUSTODY_PATH_INVALID');
  noLinks(systemRoot);
  const executable = path.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  noLinks(executable);
  const script = `$ErrorActionPreference='Stop';$r=ConvertFrom-Json ([Console]::In.ReadToEnd());$f=[IO.Path]::GetFullPath($r.path);if([IO.DriveInfo]::new([IO.Path]::GetPathRoot($f)).DriveType-eq[IO.DriveType]::Network){throw 'network'};$n=$f;while($n){$i=Get-Item -LiteralPath $n -Force;if(($i.Attributes-band[IO.FileAttributes]::ReparsePoint)-ne 0){throw 'reparse'};$n=[IO.Path]::GetDirectoryName($n)};$i=Get-Item -LiteralPath $f -Force;if([bool]$i.PSIsContainer-ne[bool]$r.directory){throw 'kind'};$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;$a=Get-Acl -LiteralPath $f;if($a.GetOwner([Security.Principal.SecurityIdentifier]).Value-ne$sid.Value){throw 'owner'};if($r.created){$a.SetAccessRuleProtection($true,$false);foreach($v in @($a.Access)){$a.RemoveAccessRuleSpecific($v)};$inh=if($r.directory){[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'}else{[Security.AccessControl.InheritanceFlags]::None};$a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inh,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow));Set-Acl -LiteralPath $f -AclObject $a;$a=Get-Acl -LiteralPath $f};if(-not$a.AreAccessRulesProtected){throw 'inheritance'};$rs=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));if($rs.Count-ne 1-or$rs[0].IdentityReference.Value-ne$sid.Value-or$rs[0].AccessControlType-ne[Security.AccessControl.AccessControlType]::Allow-or$rs[0].FileSystemRights-ne[Security.AccessControl.FileSystemRights]::FullControl){throw 'acl'};[Console]::Out.Write('private')`;
  const result = spawnSync(executable, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], {
    input: JSON.stringify({ path: file, directory, created }), encoding: 'utf8', timeout: 15000,
    maxBuffer: 16384, windowsHide: true, env: { SystemRoot: systemRoot, WINDIR: systemRoot },
  });
  if (result.error || result.status !== 0 || result.stdout !== 'private') fail('KPP_CUSTODY_PERMISSIONS');
}
export function assertNodeProtectedPath(file: string, directory = false): void {
  noLinks(file);
  if (process.platform === 'win32') windowsPath(file, directory, false);
  const stat = lstatSync(file);
  if ((directory ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1) ||
      process.platform !== 'win32' && ((stat.mode & 0o077) !== 0 || stat.uid !== process.getuid?.())) fail('KPP_CUSTODY_PERMISSIONS');
}
function check(file: string, directory: boolean, options: NodeProtectedOptions): void {
  // An injected platform policy can strengthen admission; it never removes canonical/no-link checks.
  assertNodeProtectedPath(file, directory);
  if (options.assertProtectedPath && options.assertProtectedPath !== assertNodeProtectedPath) options.assertProtectedPath(file, directory);
  const stat = lstatSync(file);
  if (directory ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1) fail('KPP_CUSTODY_PERMISSIONS');
}
function directory(file: string, options: NodeProtectedOptions): string {
  canonicalPath(file);
  if (!existsSync(file)) {
    check(path.dirname(file), true, options); mkdirSync(file, { mode: 0o700 });
    if (process.platform === 'win32') windowsPath(file, true, true);
    syncDirectory(path.dirname(file));
  }
  check(file, true, options); return file;
}
function syncDirectory(file: string): void {
  if (process.platform === 'win32') return;
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try { fsyncSync(fd); } finally { closeSync(fd); }
}
function protectedBytes(file: string, maximum: number, options: NodeProtectedOptions): Buffer {
  check(path.dirname(file), true, options); check(file, false, options);
  const before = lstatSync(file), fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  let bytes: Buffer | undefined;
  try {
    const opened = fstatSync(fd);
    if (before.dev !== opened.dev || before.ino !== opened.ino || !opened.isFile() || opened.nlink !== 1 ||
        opened.size < 1 || opened.size > maximum || process.platform !== 'win32' && ((opened.mode & 0o077) !== 0 || opened.uid !== process.getuid?.())) fail('KPP_CUSTODY_FILE_INVALID');
    bytes = Buffer.alloc(opened.size); let offset = 0;
    while (offset < bytes.length) { const count = readSync(fd, bytes, offset, bytes.length - offset, offset); if (!count) fail('KPP_CUSTODY_FILE_CHANGED'); offset += count; }
    const extra = Buffer.alloc(1), after = fstatSync(fd), retained = lstatSync(file);
    if (readSync(fd, extra, 0, 1, offset) !== 0 || after.size !== opened.size || after.mtimeMs !== opened.mtimeMs ||
        after.ctimeMs !== opened.ctimeMs || retained.dev !== opened.dev || retained.ino !== opened.ino) fail('KPP_CUSTODY_FILE_CHANGED');
    check(file, false, options); return bytes;
  } catch (error) { bytes?.fill(0); throw error; } finally { closeSync(fd); }
}
export function readNodeAuthorityDocument<T = unknown>(file: string, options: NodeProtectedOptions & { maximumBytes?: number } = {}): T {
  const maximum = options.maximumBytes ?? AUTHORITY_MAX_BYTES;
  if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > PROVENANCE_MAX_BYTES) fail('KPP_CUSTODY_SIZE');
  const bytes = protectedBytes(file, maximum, options);
  try { return snapshot(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as T, maximum); }
  catch { return fail('KPP_CUSTODY_DOCUMENT_INVALID'); } finally { bytes.fill(0); }
}
function immutableBytes(file: string, bytes: Uint8Array, options: NodeProtectedOptions): void {
  canonicalPath(file); check(path.dirname(file), true, options);
  if (existsSync(file)) {
    const retained = protectedBytes(file, Math.max(bytes.length, 1), options);
    try { if (!retained.equals(Buffer.from(bytes))) fail('KPP_CUSTODY_IMMUTABLE_CONFLICT'); return; } finally { retained.fill(0); }
  }
  const temporary = path.join(path.dirname(file), `.authority-${randomUUID()}.tmp`);
  const fd = openSync(temporary, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0), 0o600);
  try {
    if (process.platform === 'win32') windowsPath(temporary, false, true);
    check(temporary, false, options);
    let offset = 0; while (offset < bytes.length) { const count = writeSync(fd, bytes, offset, bytes.length - offset); if (!count) fail('KPP_CUSTODY_WRITE_FAILED'); offset += count; }
    fsyncSync(fd);
  } finally { closeSync(fd); }
  try {
    try { linkSync(temporary, file); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      const retained = protectedBytes(file, Math.max(bytes.length, 1), options);
      try { if (!retained.equals(Buffer.from(bytes))) fail('KPP_CUSTODY_IMMUTABLE_CONFLICT'); } finally { retained.fill(0); }
    }
    unlinkSync(temporary); syncDirectory(path.dirname(file)); check(file, false, options);
  } finally { if (existsSync(temporary)) unlinkSync(temporary); }
}
export function writeNodeAuthorityDocument(file: string, value: unknown, options: NodeProtectedOptions & { maximumBytes?: number } = {}): void {
  const bytes = Buffer.from(canonicalRecord(value, options.maximumBytes ?? AUTHORITY_MAX_BYTES));
  try { immutableBytes(file, bytes, options); } finally { bytes.fill(0); }
}
/** Creates only a symmetric custody master. Offline signing roots are never generated here. */
export function createNodeAuthorityUnlock(options: NodeProtectedOptions & { file: string }): { file: string; created: boolean } {
  if (existsSync(options.file)) { const existing = protectedBytes(options.file, 32, options); try { if (existing.length !== 32) fail('KPP_CUSTODY_UNLOCK_INVALID'); } finally { existing.fill(0); } return { file: options.file, created: false }; }
  const master = randomBytes(32);
  try { immutableBytes(options.file, master, options); return { file: options.file, created: true }; } finally { master.fill(0); }
}
function separated(keyFile: string, unlockFile: string): void {
  canonicalPath(keyFile); canonicalPath(unlockFile);
  const relative = path.relative(path.dirname(keyFile), unlockFile);
  if (!relative || !relative.startsWith('..' + path.sep) && relative !== '..' && !path.isAbsolute(relative)) fail('KPP_CUSTODY_UNLOCK_SEPARATION');
}
const nativeGenerate = generateKeyPairSync as unknown as (algorithm: string, options: object) => { privateKey: KeyObject; publicKey: KeyObject };
export function requireNodeAuthorityProvider(): void {
  requireHybridTlsRuntime();
}
function nativeSignature(role: AuthorityRole, key: KeyObject, bytes: Uint8Array): string {
  if (key.type !== 'private' || key.asymmetricKeyType !== nativeAlgorithms[role]) fail('KPP_CUSTODY_KEY_TYPE');
  const signature = sign(null, bytes, key);
  if (signature.length !== signatureSizes[role] || !verify(null, bytes, createPublicKey(key), signature)) fail('KPP_SIGNATURE_PROVIDER_UNAVAILABLE');
  return authorityBase64Url(signature);
}
function publicRecord(role: AuthorityRole, key: KeyObject): AuthorityPublicKey {
  if (key.asymmetricKeyType !== nativeAlgorithms[role]) fail('KPP_CUSTODY_KEY_TYPE');
  const publicKey = key.type === 'private' ? createPublicKey(key) : key;
  // Native raw-public export contains no private scalar/seed and preserves the standard FIPS public bytes.
  const raw = (publicKey.export as unknown as (options: { format: 'raw-public' }) => Buffer)({ format: 'raw-public' });
  return authorityPublicKey(role, raw);
}
type PrivateBinding = {
  schema: 'ki.sdk.private-binding.v2'; kind: 'issuer' | 'root-component';
  rootsSha256: string; grant: AuthorityGrant | null; role: AuthorityRole | null;
  publicKeys: Partial<Record<AuthorityRole, AuthorityPublicKey>>;
};
type SealedComponent = { salt: string; nonce: string; ciphertext: string; tag: string };
type PrivateRecord = { schema: 'ki.sdk.private-custody.v2'; version: 2; binding: PrivateBinding; components: Partial<Record<AuthorityRole, SealedComponent>> };
function componentAad(binding: PrivateBinding, role: AuthorityRole): Buffer {
  return Buffer.from(canonicalRecord({ domain: 'KI-SDK-PRIVATE-PKCS8', version: 2, suite: 'AES-256-GCM+HKDF-SHA256', binding, role }));
}
function masterKey(file: string, options: NodeProtectedOptions): Buffer {
  const master = protectedBytes(file, 32, options); if (master.length !== 32) { master.fill(0); fail('KPP_CUSTODY_UNLOCK_INVALID'); } return master;
}
function derived(master: Buffer, salt: Uint8Array, aad: Buffer): Buffer {
  return Buffer.from(hkdfSync('sha256', master, salt, Buffer.concat([Buffer.from('KI-SDK-PRIVATE-PKCS8-KEY\0v2\0'), aad]), 32));
}
function storePrivate(file: string, unlockFile: string, binding: PrivateBinding, keys: Partial<Record<AuthorityRole, KeyObject>>, options: NodeProtectedOptions): void {
  separated(file, unlockFile); const master = masterKey(unlockFile, options), components: PrivateRecord['components'] = {};
  try {
    for (const role of roles) if (keys[role]) {
      if (authorityFingerprint(publicRecord(role, keys[role]!)) !== authorityFingerprint(binding.publicKeys[role])) fail('KPP_CUSTODY_KEY_MISMATCH');
      const pkcs8 = keys[role]!.export({ format: 'der', type: 'pkcs8' }), salt = randomBytes(32), nonce = randomBytes(12);
      const aad = componentAad(binding, role), key = derived(master, salt, aad);
      try {
        const cipher = createCipheriv('aes-256-gcm', key, nonce); cipher.setAAD(aad);
        const ciphertext = Buffer.concat([cipher.update(pkcs8), cipher.final()]);
        components[role] = { salt: authorityBase64Url(salt), nonce: authorityBase64Url(nonce), ciphertext: authorityBase64Url(ciphertext), tag: authorityBase64Url(cipher.getAuthTag()) };
        ciphertext.fill(0);
      } finally { key.fill(0); pkcs8.fill(0); }
    }
    writeNodeAuthorityDocument(file, { schema: 'ki.sdk.private-custody.v2', version: 2, binding, components }, options);
  } finally { master.fill(0); }
}
function readPrivate(file: string, unlockFile: string, options: NodeProtectedOptions): { record: PrivateRecord; keys: Partial<Record<AuthorityRole, KeyObject>>; unchanged: () => void } {
  separated(file, unlockFile); const record = readNodeAuthorityDocument<PrivateRecord>(file, options);
  if (!shape(record, ['schema', 'version', 'binding', 'components']) || record.schema !== 'ki.sdk.private-custody.v2' || record.version !== 2 ||
      !shape(record.binding, ['schema', 'kind', 'rootsSha256', 'grant', 'role', 'publicKeys']) || record.binding.schema !== 'ki.sdk.private-binding.v2' ||
      !['issuer', 'root-component'].includes(record.binding.kind) || !/^[0-9a-f]{64}$/.test(record.binding.rootsSha256)) fail('KPP_CUSTODY_KEY_INVALID');
  const expectedRoles: readonly AuthorityRole[] = record.binding.kind === 'issuer' ? leaves : [record.binding.role!];
  if (expectedRoles.some(role => !roles.includes(role)) || !shape(record.components, expectedRoles) || !shape(record.binding.publicKeys, expectedRoles) ||
      record.binding.kind === 'issuer' && (record.binding.role !== null || !record.binding.grant) ||
      record.binding.kind === 'root-component' && record.binding.grant !== null) fail('KPP_CUSTODY_KEY_INVALID');
  const master = masterKey(unlockFile, options), masterPin = provenanceBytesSha256(master), recordPin = authorityFingerprint(record);
  const keys: Partial<Record<AuthorityRole, KeyObject>> = {};
  try {
    for (const role of expectedRoles) {
      const part = record.components[role]!;
      if (!shape(part, ['salt', 'nonce', 'ciphertext', 'tag']) || typeof part.ciphertext !== 'string' || part.ciphertext.length > 65536) fail('KPP_CUSTODY_KEY_INVALID');
      const salt = authorityDecodeBytes(part.salt, 32), nonce = authorityDecodeBytes(part.nonce, 12), tag = authorityDecodeBytes(part.tag, 16);
      const ciphertext = authorityDecodeBytes(part.ciphertext, Math.floor(part.ciphertext.length * 3 / 4)), aad = componentAad(record.binding, role), key = derived(master, salt, aad);
      let pendingPlain: Buffer | undefined, plain: Buffer | undefined;
      try {
        const decipher = createDecipheriv('aes-256-gcm', key, nonce); decipher.setAAD(aad); decipher.setAuthTag(tag);
        pendingPlain = decipher.update(ciphertext);
        const final = decipher.final();
        try { plain = Buffer.concat([pendingPlain, final]); } finally { final.fill(0); }
        const parsed = createPrivateKey({ key: plain, format: 'der', type: 'pkcs8' });
        if (authorityFingerprint(publicRecord(role, parsed)) !== authorityFingerprint(record.binding.publicKeys[role])) fail('KPP_CUSTODY_KEY_MISMATCH');
        keys[role] = parsed;
      } catch { fail('KPP_CUSTODY_KEY_INVALID'); } finally { key.fill(0); pendingPlain?.fill(0); plain?.fill(0); }
    }
  } finally { master.fill(0); }
  const unchanged = () => {
    if (authorityFingerprint(readNodeAuthorityDocument(file, options)) !== recordPin) fail('KPP_CUSTODY_KEY_CHANGED');
    const currentMaster = masterKey(unlockFile, options);
    try { if (provenanceBytesSha256(currentMaster) !== masterPin) fail('KPP_CUSTODY_KEY_CHANGED'); } finally { currentMaster.fill(0); }
  };
  return { record, keys, unchanged };
}
function issuerSigner(grant: AuthorityGrant, loaded: ReturnType<typeof readPrivate>): AuthoritySigner {
  if (loaded.record.binding.kind !== 'issuer' || authorityFingerprint(loaded.record.binding.grant) !== authorityFingerprint(grant) ||
      loaded.record.binding.rootsSha256 !== grant.rootsSha256 || leaves.some(role => authorityFingerprint(loaded.record.binding.publicKeys[role]) !== authorityFingerprint(grant[role]))) fail('KPP_CUSTODY_KEY_MISMATCH');
  return Object.freeze({ classicalKeyId: grant.classical.keyId, postQuantumKeyId: grant.postQuantum.keyId,
    async sign(bytes: Uint8Array) {
      requireNodeAuthorityProvider(); if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > PROVENANCE_MAX_BYTES + 256) fail('KPP_CUSTODY_SIZE');
      signingDomain(bytes, ['KI-SDK-PROVENANCE', 'KI-SDK-ISSUER-POSSESSION']);
      loaded.unchanged(); const owned = Buffer.from(bytes);
      try {
        const signatures = { classical: nativeSignature('classical', loaded.keys.classical!, owned), postQuantum: nativeSignature('postQuantum', loaded.keys.postQuantum!, owned) };
        loaded.unchanged(); return signatures;
      } catch { return fail('KPP_CUSTODY_SIGNING_REFUSED'); } finally { owned.fill(0); }
    },
  });
}
export interface NodeAuthoritySignerOptions extends NodeProtectedOptions {
  authority: AuthorityState; pins: AuthorityPins; keyFile: string; unlockFile: string; now?: number;
}
export async function loadNodeAuthoritySigner(options: NodeAuthoritySignerOptions): Promise<AuthoritySigner> {
  requireNodeAuthorityProvider();
  const state = snapshot(options.authority), pins = snapshot(options.pins), admitted = validateAuthority(state, { pins, now: options.now });
  const signer = issuerSigner(admitted.grant, readPrivate(options.keyFile, options.unlockFile, options));
  return Object.freeze({ classicalKeyId: signer.classicalKeyId, postQuantumKeyId: signer.postQuantumKeyId,
    async sign(bytes: Uint8Array) {
      validateAuthority(state, { pins }); const result = await signer.sign(bytes); validateAuthority(state, { pins }); return result;
    },
  });
}
export async function loadNodeAuthorityRootSigner(options: NodeProtectedOptions & {
  roots: AuthorityRoots; rootPin: string; role: AuthorityRole; keyFile: string; unlockFile: string;
}): Promise<AuthorityRootSigner> {
  requireNodeAuthorityProvider(); const roots = validateAuthorityRoots(options.roots, options.rootPin);
  if (!roles.includes(options.role) || roots.revokedKeyIds.includes(roots[options.role].keyId)) fail('KPP_AUTHORITY_REVOKED');
  const loaded = readPrivate(options.keyFile, options.unlockFile, options), role = options.role;
  if (loaded.record.binding.kind !== 'root-component' || loaded.record.binding.role !== role || loaded.record.binding.rootsSha256 !== options.rootPin ||
      authorityFingerprint(loaded.record.binding.publicKeys[role]) !== authorityFingerprint(roots[role])) fail('KPP_CUSTODY_KEY_MISMATCH');
  return Object.freeze({ role, keyId: roots[role].keyId, async sign(bytes: Uint8Array) {
    requireNodeAuthorityProvider(); if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > AUTHORITY_MAX_BYTES + 256) fail('KPP_CUSTODY_SIZE');
    signingDomain(bytes, ['KI-SDK-ISSUER-LIFECYCLE']);
    loaded.unchanged(); const owned = Buffer.from(bytes);
    try { const result = nativeSignature(role, loaded.keys[role]!, owned); loaded.unchanged(); return result; }
    catch { return fail('KPP_CUSTODY_SIGNING_REFUSED'); } finally { owned.fill(0); }
  } });
}
function signingDomain(bytes: Uint8Array, allowed: readonly string[]): void {
  const value = Buffer.from(bytes);
  for (const name of allowed) {
    const prefix = Buffer.from(name + '\0v2\0');
    if (!value.subarray(0, prefix.length).equals(prefix)) continue;
    try {
      const encoded = new TextDecoder('utf-8', { fatal: true }).decode(value.subarray(prefix.length));
      if (canonicalRecord(JSON.parse(encoded), PROVENANCE_MAX_BYTES) !== encoded) fail('KPP_CUSTODY_SIGNING_DOMAIN');
      return;
    } catch { fail('KPP_CUSTODY_SIGNING_DOMAIN'); }
  }
  fail('KPP_CUSTODY_SIGNING_DOMAIN');
}
/** One existing encrypted root component per invocation; no root generation or private return. */
export function importNodeAuthorityRootKey(options: NodeProtectedOptions & {
  roots: AuthorityRoots; rootPin: string; role: AuthorityRole; encryptedPkcs8File: string; passphraseFile: string;
  keyFile: string; unlockFile: string;
}): { keyFile: string; keyId: string; rootPin: string; role: AuthorityRole } {
  requireNodeAuthorityProvider(); const roots = validateAuthorityRoots(options.roots, options.rootPin);
  if (!roles.includes(options.role) || roots.revokedKeyIds.includes(roots[options.role].keyId)) fail('KPP_AUTHORITY_REVOKED');
  separated(options.encryptedPkcs8File, options.passphraseFile);
  const encrypted = protectedBytes(options.encryptedPkcs8File, 65536, options), passphrase = protectedBytes(options.passphraseFile, 1024, options);
  try {
    const prefixes = [Buffer.from('-----BEGIN ENCRYPTED PRIVATE KEY-----\n'), Buffer.from('-----BEGIN ENCRYPTED PRIVATE KEY-----\r\n')];
    if (!prefixes.some(prefix => encrypted.subarray(0, prefix.length).equals(prefix))) fail('KPP_CUSTODY_ENCRYPTED_PKCS8_REQUIRED');
    const key = createPrivateKey({ key: encrypted, format: 'pem', passphrase });
    if (authorityFingerprint(publicRecord(options.role, key)) !== authorityFingerprint(roots[options.role])) fail('KPP_CUSTODY_KEY_MISMATCH');
    const binding: PrivateBinding = { schema: 'ki.sdk.private-binding.v2', kind: 'root-component', rootsSha256: options.rootPin,
      grant: null, role: options.role, publicKeys: { [options.role]: roots[options.role] } };
    if (existsSync(options.keyFile)) {
      const loaded = readPrivate(options.keyFile, options.unlockFile, options);
      if (authorityFingerprint(loaded.record.binding) !== authorityFingerprint(binding)) fail('KPP_CUSTODY_IMMUTABLE_CONFLICT');
    } else storePrivate(options.keyFile, options.unlockFile, binding, { [options.role]: key }, options);
    return { keyFile: options.keyFile, keyId: roots[options.role].keyId, rootPin: options.rootPin, role: options.role };
  } catch { return fail('KPP_CUSTODY_ROOT_IMPORT_REFUSED'); } finally { encrypted.fill(0); passphrase.fill(0); }
}

function database(directoryPath: string, fileName: string, options: NodeProtectedOptions): DatabaseSync {
  const root = directory(directoryPath, options), file = path.join(root, fileName);
  if (!existsSync(file)) {
    const fd = openSync(file, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);
    try { if (process.platform === 'win32') windowsPath(file, false, true); check(file, false, options); fsyncSync(fd); } finally { closeSync(fd); }
    syncDirectory(root);
  }
  check(file, false, options);
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF;');
  return db;
}
function transaction<T>(db: DatabaseSync, operation: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try { const result = operation(); db.exec('COMMIT'); return result; }
  catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; }
}
/** Owner-custodied policy floor; the transaction authenticates the exact predecessor before advancing. */
export class NodeAuthorityPolicyStore {
  private readonly db: DatabaseSync;
  constructor(options: NodeProtectedOptions & { directory: string }) {
    this.db = database(options.directory, 'authority-policy.sqlite', options);
    this.db.exec('CREATE TABLE IF NOT EXISTS authority_policy (singleton INTEGER PRIMARY KEY CHECK(singleton=1), policy TEXT NOT NULL);');
  }
  read(): AuthorityPolicy | null {
    const row = this.db.prepare('SELECT policy FROM authority_policy WHERE singleton=1').get() as { policy: string } | undefined;
    if (!row) return null;
    const policy = snapshot(JSON.parse(row.policy) as AuthorityPolicy); requireAuthorityPolicySuccessor(policy, policy); return policy;
  }
  admit(authority: AuthorityState, pins: AuthorityPins, options: { allowRetired?: boolean; allowExpired?: boolean; now?: number } = {}): AuthorityPolicy {
    const state = snapshot(authority), trusted = snapshot(pins);
    return transaction(this.db, () => {
      const admitted = validateAuthority(state, { ...options, pins: trusted, previousPolicy: this.read() });
      this.db.prepare('INSERT INTO authority_policy(singleton,policy) VALUES(1,?) ON CONFLICT(singleton) DO UPDATE SET policy=excluded.policy').run(canonicalRecord(admitted.policy));
      return admitted.policy;
    });
  }
  close(): void { this.db.close(); }
}

type Pending = { request: AuthorityIssuerRequest; requestPin: string; operationPin: string; keyFile: string | null };
export interface NodeAuthorityCustodyOptions extends NodeProtectedOptions { directory: string; unlockFile: string }
export interface NodeAuthorityPrepareOptions {
  roots: AuthorityRoots; pins: AuthorityPins; action: 'enroll' | 'rotate' | 'revoke' | 'recover';
  notBefore?: number; expiresAt?: number; purposes?: AuthorityPurpose[]; issuerEpoch?: number;
  /** An explicit offline-root recovery of a missing/compromised leaf; never runtime fallback. */
  lostLeafRecovery?: boolean; now?: number;
}
export class NodeAuthorityCustody {
  private readonly options: NodeAuthorityCustodyOptions;
  private readonly db: DatabaseSync;
  private busy = false;
  constructor(options: NodeAuthorityCustodyOptions) {
    this.options = { ...options, directory: canonicalPath(options.directory), unlockFile: canonicalPath(options.unlockFile) };
    separated(path.join(options.directory, 'custody.json'), options.unlockFile);
    const master = masterKey(options.unlockFile, options); master.fill(0);
    this.db = database(options.directory, 'issuer-custody.sqlite', options);
    directory(path.join(options.directory, 'keys'), options); directory(path.join(options.directory, 'generations'), options);
    directory(path.join(options.directory, 'requests'), options);
    this.db.exec(`CREATE TABLE IF NOT EXISTS issuer_active(singleton INTEGER PRIMARY KEY CHECK(singleton=1), request_pin TEXT NOT NULL, state TEXT NOT NULL, key_file TEXT);
      CREATE TABLE IF NOT EXISTS issuer_pending(singleton INTEGER PRIMARY KEY CHECK(singleton=1), record TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS issuer_history(request_pin TEXT PRIMARY KEY, previous_policy_sha256 TEXT NOT NULL, state TEXT NOT NULL, request TEXT NOT NULL, approvals TEXT NOT NULL, key_file TEXT);`);
  }
  private active(): { requestPin: string; state: AuthorityState; keyFile: string | null } | null {
    const row = this.db.prepare('SELECT request_pin,state,key_file FROM issuer_active WHERE singleton=1').get() as { request_pin: string; state: string; key_file: string | null } | undefined;
    return row ? { requestPin: row.request_pin, state: snapshot(JSON.parse(row.state) as AuthorityState), keyFile: row.key_file } : null;
  }
  current(pins: AuthorityPins): { requestPin: string; authority: AuthorityState; keyFile: string | null } | null {
    if (this.busy) fail('KPP_CUSTODY_BUSY'); const current = this.active(); if (!current) return null;
    validateAuthority(current.state, { pins, allowExpired: true, allowRetired: true });
    return { requestPin: current.requestPin, authority: current.state, keyFile: current.keyFile };
  }
  private pending(): Pending | null {
    const row = this.db.prepare('SELECT record FROM issuer_pending WHERE singleton=1').get() as { record: string } | undefined;
    if (!row) return null;
    const result = snapshot(JSON.parse(row.record) as Pending);
    if (!shape(result, ['request', 'requestPin', 'operationPin', 'keyFile']) || authorityFingerprint(result.request) !== result.requestPin || !/^[0-9a-f]{64}$/.test(result.operationPin)) fail('KPP_CUSTODY_JOURNAL_INVALID');
    return result;
  }
  async prepare(input: NodeAuthorityPrepareOptions): Promise<Pending & { requestFile: string; previousFile: string | null }> {
    if (this.busy) fail('KPP_CUSTODY_BUSY'); this.busy = true;
    try {
      this.db.exec('BEGIN IMMEDIATE');
      requireNodeAuthorityProvider(); const options = snapshot(input), previous = this.active()?.state ?? null;
      const roots = validateAuthorityRoots(options.roots, options.pins.rootsSha256), now = options.now ?? seconds();
      if ((options.action === 'recover') !== (options.lostLeafRecovery === true)) fail('KPP_CUSTODY_RECOVERY_EXPLICIT');
      const operationPin = authorityFingerprint({ schema: 'ki.sdk.issuer-operation.v2', previousPolicySha256: authorityFingerprint(previous?.policy ?? null),
        rootsSha256: options.pins.rootsSha256, pins: options.pins, action: options.action,
        notBefore: options.notBefore ?? null, expiresAt: options.expiresAt ?? null, purposes: options.purposes ?? null,
        issuerEpoch: options.issuerEpoch ?? null, lostLeafRecovery: options.lostLeafRecovery ?? false });
      let pending = this.pending();
      if (pending && pending.operationPin !== operationPin) fail('KPP_CUSTODY_PENDING_CONFLICT');
      const retainedRequest = path.join(this.options.directory, 'requests', operationPin + '.json');
      if (!pending && existsSync(retainedRequest)) {
        const retained = readNodeAuthorityDocument<Pending>(retainedRequest, this.options);
        const expectedKeyFile = options.action === 'revoke' ? null : path.join(this.options.directory, 'keys', operationPin + '.json');
        if (!shape(retained, ['request', 'requestPin', 'operationPin', 'keyFile']) || retained.operationPin !== operationPin ||
            authorityFingerprint(retained.request) !== retained.requestPin || retained.keyFile !== expectedKeyFile ||
            retained.request.statement.action !== options.action) fail('KPP_CUSTODY_JOURNAL_INVALID');
        inspectAuthorityIssuerRequest(retained.request, { previous, roots, pins: options.pins, now });
        pending = retained;
        this.db.prepare('INSERT INTO issuer_pending(singleton,record) VALUES(1,?)').run(canonicalRecord(pending));
      }
      if (!pending) {
        let grant: AuthorityGrant | undefined, signer: AuthoritySigner | undefined, keyFile: string | null = null;
        if (options.action !== 'revoke') {
          keyFile = path.join(this.options.directory, 'keys', operationPin + '.json');
          if (!existsSync(keyFile)) {
            if (!Number.isSafeInteger(options.notBefore) || !Number.isSafeInteger(options.expiresAt) || !Array.isArray(options.purposes)) fail('KPP_CUSTODY_GRANT_REQUIRED');
            const classical = nativeGenerate('ed25519', {}).privateKey, postQuantum = nativeGenerate('ml-dsa-87', {}).privateKey;
            grant = { schema: 'ki.sdk.issuer-grant.v2', version: 2, suite: AUTHORITY_SUITE, issuer: options.pins.issuer, tenant: options.pins.tenant,
              audience: options.pins.audience, source: options.pins.source, purposes: [...options.purposes].sort(), rootsSha256: options.pins.rootsSha256,
              rootEpoch: roots.rootEpoch, issuerEpoch: options.issuerEpoch ?? (previous?.policy.issuerEpoch ?? 0) + 1,
              trustEpoch: (previous?.policy.trustEpoch ?? 0) + 1, notBefore: options.notBefore!, expiresAt: options.expiresAt!,
              classical: publicRecord('classical', classical), postQuantum: publicRecord('postQuantum', postQuantum) };
            storePrivate(keyFile, this.options.unlockFile, { schema: 'ki.sdk.private-binding.v2', kind: 'issuer', rootsSha256: grant.rootsSha256,
              grant, role: null, publicKeys: { classical: grant.classical, postQuantum: grant.postQuantum } }, { classical, postQuantum }, this.options);
          }
          const loaded = readPrivate(keyFile, this.options.unlockFile, this.options); grant = loaded.record.binding.grant ?? undefined;
          if (!grant || grant.notBefore !== options.notBefore || grant.expiresAt !== options.expiresAt ||
              authorityFingerprint(grant.purposes) !== authorityFingerprint([...options.purposes!].sort()) ||
              grant.issuerEpoch !== (options.issuerEpoch ?? (previous?.policy.issuerEpoch ?? 0) + 1)) fail('KPP_CUSTODY_PENDING_CONFLICT');
          signer = issuerSigner(grant, loaded);
        }
        const request = await prepareAuthorityIssuerRequest({ previous, roots, pins: options.pins, action: options.action, grant, signer, now });
        pending = { request, requestPin: authorityFingerprint(request), operationPin, keyFile };
        // Retain the exact randomized possession packet before exposing any request.
        // A crash before SQLite commit resumes these same bytes and component approvals.
        writeNodeAuthorityDocument(retainedRequest, pending, this.options);
        this.db.prepare('INSERT INTO issuer_pending(singleton,record) VALUES(1,?)').run(canonicalRecord(pending));
      } else inspectAuthorityIssuerRequest(pending.request, { previous, roots, pins: options.pins, now });
      const stage = directory(path.join(this.options.directory, 'generations', pending.requestPin), this.options);
      const requestFile = path.join(stage, 'request.json'), previousFile = previous ? path.join(stage, 'previous.json') : null;
      writeNodeAuthorityDocument(requestFile, pending.request, this.options);
      if (previousFile) writeNodeAuthorityDocument(previousFile, previous, this.options);
      this.db.exec('COMMIT'); return { ...snapshot(pending), requestFile, previousFile };
    } catch (error) { try { this.db.exec('ROLLBACK'); } catch {} throw error; } finally { this.busy = false; }
  }
  install(input: { requestPin: string; roots: AuthorityRoots; pins: AuthorityPins; approvalFiles: Record<AuthorityRole, string>; now?: number }): {
    authority: AuthorityState; requestPin: string; keyFile: string | null; authorityFile: string; policyFile: string; pinsFile: string; replayed: boolean;
  } {
    if (this.busy) fail('KPP_CUSTODY_BUSY'); const options = snapshot(input);
    return transaction(this.db, () => {
      const current = this.active(), pending = this.pending();
      if (!/^[0-9a-f]{64}$/.test(options.requestPin)) fail('KPP_CUSTODY_REQUEST_PIN');
      if (current?.requestPin === options.requestPin) {
        validateAuthority(current.state, { pins: options.pins, now: options.now, allowExpired: true, allowRetired: true });
        return this.publish(current.state, options.pins, options.requestPin, current.keyFile, true);
      }
      if (!pending || pending.requestPin !== options.requestPin) fail('KPP_CUSTODY_REQUEST_PIN');
      const approvals = {} as RootSignatures;
      for (const role of roles) {
        const record = readNodeAuthorityDocument<AuthorityComponentApproval>(options.approvalFiles[role], this.options);
        if (!shape(record, ['schema', 'role', 'rootPin', 'requestPin', 'statementSha256', 'signature']) || record.schema !== 'ki.sdk.issuer-component-approval.v2' ||
            record.role !== role || record.rootPin !== options.pins.rootsSha256 || record.requestPin !== pending.requestPin ||
            record.statementSha256 !== authorityFingerprint(pending.request.statement)) fail('KPP_CUSTODY_APPROVAL_MISMATCH');
        approvals[role] = record.signature;
      }
      const state = assembleAuthorityIssuer(pending.request, approvals, { previous: current?.state ?? null, roots: options.roots, pins: options.pins, now: options.now });
      if (!state.policy.retired) issuerSigner(state.bundle.certificate.statement.grant, readPrivate(pending.keyFile!, this.options.unlockFile, this.options));
      const result = this.publish(state, options.pins, pending.requestPin, state.policy.retired ? null : pending.keyFile, false);
      const generation = path.dirname(result.authorityFile);
      writeNodeAuthorityDocument(path.join(generation, 'approvals.json'), approvals, this.options);
      this.db.prepare('INSERT INTO issuer_history(request_pin,previous_policy_sha256,state,request,approvals,key_file) VALUES(?,?,?,?,?,?)')
        .run(pending.requestPin, pending.request.statement.previousPolicySha256, canonicalRecord(state), canonicalRecord(pending.request), canonicalRecord(approvals), pending.keyFile);
      this.db.prepare('INSERT INTO issuer_active(singleton,request_pin,state,key_file) VALUES(1,?,?,?) ON CONFLICT(singleton) DO UPDATE SET request_pin=excluded.request_pin,state=excluded.state,key_file=excluded.key_file')
        .run(pending.requestPin, canonicalRecord(state), state.policy.retired ? null : pending.keyFile);
      this.db.prepare('DELETE FROM issuer_pending WHERE singleton=1').run(); return result;
    });
  }
  private publish(authority: AuthorityState, pins: AuthorityPins, requestPin: string, keyFile: string | null, replayed: boolean) {
    const root = directory(path.join(this.options.directory, 'generations', requestPin), this.options);
    const authorityFile = path.join(root, 'authority.json'), policyFile = path.join(root, 'policy.json'), pinsFile = path.join(root, 'pins.json');
    writeNodeAuthorityDocument(authorityFile, authority, this.options); writeNodeAuthorityDocument(policyFile, authority.policy, this.options);
    writeNodeAuthorityDocument(pinsFile, { ...pins, minimumRootEpoch: authority.policy.rootEpoch, minimumIssuerEpoch: authority.policy.issuerEpoch, minimumTrustEpoch: authority.policy.trustEpoch }, this.options);
    return { authority, requestPin, keyFile, authorityFile, policyFile, pinsFile, replayed };
  }
  cancelPreparedRequest(requestPin: string): void {
    if (this.busy) fail('KPP_CUSTODY_BUSY');
    transaction(this.db, () => { const pending = this.pending(); if (!pending || pending.requestPin !== requestPin) fail('KPP_CUSTODY_REQUEST_PIN');
      this.db.prepare('DELETE FROM issuer_pending WHERE singleton=1').run(); });
  }
  close(): void { if (this.busy) fail('KPP_CUSTODY_BUSY'); this.db.close(); }
}

export interface AuthorityComponentApproval {
  schema: 'ki.sdk.issuer-component-approval.v2'; role: AuthorityRole; rootPin: string;
  requestPin: string; statementSha256: string; signature: string;
}
/** Assembles the public, verified packet without changing installed custody or deployment variables. */
export function assembleNodeAuthorityIssuer(options: NodeProtectedOptions & {
  requestFile: string; requestPin: string; previousFile: string | null; rootsFile: string; rootPin: string; pinsFile: string;
  approvalFiles: Record<AuthorityRole, string>; outputFile: string;
}): { authorityFile: string; authoritySha256: string; requestPin: string } {
  const request = readNodeAuthorityDocument<AuthorityIssuerRequest>(options.requestFile, options);
  if (authorityFingerprint(request) !== options.requestPin) fail('KPP_CUSTODY_REQUEST_PIN');
  const previous = options.previousFile ? readNodeAuthorityDocument<AuthorityState>(options.previousFile, options) : null;
  const roots = readNodeAuthorityDocument<AuthorityRoots>(options.rootsFile, options), pins = readNodeAuthorityDocument<AuthorityPins>(options.pinsFile, options);
  if (pins.rootsSha256 !== options.rootPin) fail('KPP_CUSTODY_ROOT_PIN');
  const approvals = {} as RootSignatures;
  for (const role of roles) {
    const record = readNodeAuthorityDocument<AuthorityComponentApproval>(options.approvalFiles[role], options);
    if (!shape(record, ['schema', 'role', 'rootPin', 'requestPin', 'statementSha256', 'signature']) || record.schema !== 'ki.sdk.issuer-component-approval.v2' ||
        record.role !== role || record.rootPin !== options.rootPin || record.requestPin !== options.requestPin ||
        record.statementSha256 !== authorityFingerprint(request.statement)) fail('KPP_CUSTODY_APPROVAL_MISMATCH');
    approvals[role] = record.signature;
  }
  const authority = assembleAuthorityIssuer(request, approvals, { previous, roots, pins });
  writeNodeAuthorityDocument(options.outputFile, authority, options);
  return { authorityFile: options.outputFile, authoritySha256: authorityFingerprint(authority), requestPin: options.requestPin };
}
/** Independent root role, explicit request pin, protected predecessor and public approval output. */
export async function approveNodeAuthorityIssuerComponent(options: NodeProtectedOptions & {
  requestFile: string; requestPin: string; previousFile: string | null; rootsFile: string; rootPin: string; pinsFile: string;
  role: AuthorityRole; keyFile: string; unlockFile: string; outputFile: string;
}): Promise<{ outputFile: string; approvalPin: string; requestPin: string; role: AuthorityRole }> {
  const request = readNodeAuthorityDocument<AuthorityIssuerRequest>(options.requestFile, options);
  if (authorityFingerprint(request) !== options.requestPin) fail('KPP_CUSTODY_REQUEST_PIN');
  const previous = options.previousFile ? readNodeAuthorityDocument<AuthorityState>(options.previousFile, options) : null;
  const roots = readNodeAuthorityDocument<AuthorityRoots>(options.rootsFile, options), pins = readNodeAuthorityDocument<AuthorityPins>(options.pinsFile, options);
  if (pins.rootsSha256 !== options.rootPin) fail('KPP_CUSTODY_ROOT_PIN');
  inspectAuthorityIssuerRequest(request, { previous, roots, pins });
  if (existsSync(options.outputFile)) {
    const existing = readNodeAuthorityDocument<AuthorityComponentApproval>(options.outputFile, options);
    if (!shape(existing, ['schema', 'role', 'rootPin', 'requestPin', 'statementSha256', 'signature']) || existing.schema !== 'ki.sdk.issuer-component-approval.v2' ||
        existing.role !== options.role || existing.rootPin !== options.rootPin || existing.requestPin !== options.requestPin ||
        existing.statementSha256 !== authorityFingerprint(request.statement)) fail('KPP_CUSTODY_IMMUTABLE_CONFLICT');
    verifyAuthorityIssuerComponent(request, options.role, existing.signature, { previous, roots, pins });
    return { outputFile: options.outputFile, approvalPin: authorityFingerprint(existing), requestPin: options.requestPin, role: options.role };
  }
  const signer = await loadNodeAuthorityRootSigner({ ...options, roots, rootPin: options.rootPin });
  const signature = await approveAuthorityIssuerComponent(request, { previous, roots, pins, signer });
  const approval: AuthorityComponentApproval = { schema: 'ki.sdk.issuer-component-approval.v2', role: options.role, rootPin: options.rootPin,
    requestPin: options.requestPin, statementSha256: authorityFingerprint(request.statement), signature };
  // Re-read the independent public inputs before committing the approval after an asynchronous key unlock.
  if (authorityFingerprint(readNodeAuthorityDocument(options.requestFile, options)) !== options.requestPin ||
      authorityFingerprint(readNodeAuthorityDocument(options.rootsFile, options)) !== options.rootPin ||
      authorityFingerprint(readNodeAuthorityDocument(options.pinsFile, options)) !== authorityFingerprint(pins) ||
      (options.previousFile ? authorityFingerprint(readNodeAuthorityDocument(options.previousFile, options)) : authorityFingerprint(null)) !== authorityFingerprint(previous)) fail('KPP_CUSTODY_INPUT_CHANGED');
  writeNodeAuthorityDocument(options.outputFile, approval, options);
  return { outputFile: options.outputFile, approvalPin: authorityFingerprint(approval), requestPin: options.requestPin, role: options.role };
}
