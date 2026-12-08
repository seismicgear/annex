import { closeSync, constants, existsSync, fstatSync, fsyncSync, lstatSync, openSync, readSync, realpathSync, rmSync, writeSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalRecord } from '@kuykendall/constellation-protocol/authority';
import { assertNodeProtectedPath } from '@kuykendall/constellation-protocol/authority-node';
import { admitSdkRuntimeArtifact, requireSdkRuntimeProvider } from './vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';
import { admitSourceRelease, recheckSourceFiles, exportSourceAuthoritySnapshot, importSourceAuthoritySnapshot } from './source.mjs';
import { configureSourceBootstrap } from './prepare-bootstrap.mjs';
import { contained, createPrivateDirectory, createPrivateFile, digestFile, exact, hashPattern, ordinary, readBytes, readCanonical, refuse, relativePath, syncDirectory, walkFiles } from './files.mjs';

const MAGIC = Buffer.from('KI-ANNEX-BUILD-INPUTS-V1\n');
const MAX_HEADER = 16 * 1024 * 1024;
const MAX_BUNDLE = 1536 * 1024 * 1024;
const MAX_FILES = 65536;
const repository = 'seismicgear/annex';
const packageVersion = '0.1.3';
const entryFields = ['path', 'sha256', 'bytes', 'mode'];
const headerFields = ['schema', 'version', 'repository', 'packageVersion', 'manifestSha256', 'minimumReleaseSequence', 'minimumSecurityEpoch',
  'runtimeManifestSha256', 'bootstrapLockSha256', 'createdAt', 'expiresAt', 'files'];
const inputFields = ['directory', 'sourceDirectory', 'authorityDirectory', 'expected', 'approval', 'runtimeManifestFile', 'runtimeManifestSha256',
  'bootstrapDirectory', 'bootstrapLockSha256', 'expiresAt', 'outputFile'];
const now = () => Math.floor(Date.now() / 1000);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
function absolute(file) {
  if (typeof file !== 'string' || !path.isAbsolute(file) || path.resolve(file) !== file || /[\u0000-\u001f]/.test(file)) refuse('ANNEX_BUILD_PATH');
  return file;
}
function write(fd, bytes) { for (let offset = 0; offset < bytes.length;) { const count = writeSync(fd, bytes, offset, bytes.length - offset); if (!count) refuse('ANNEX_BUILD_WRITE'); offset += count; } }
function streamFile(file, maximum, effect) {
  const before = ordinary(file), fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)), buffer = Buffer.alloc(1024 * 1024);
  try {
    const opened = fstatSync(fd);
    if (opened.dev !== before.dev || opened.ino !== before.ino || opened.size !== before.size || opened.nlink !== 1 || opened.size < 1 || opened.size > maximum) refuse('ANNEX_BUILD_FILE');
    let offset = 0;
    while (offset < opened.size) {
      const count = readSync(fd, buffer, 0, Math.min(buffer.length, opened.size - offset), offset);
      if (!count) refuse('ANNEX_BUILD_CHANGED'); effect(buffer.subarray(0, count)); offset += count;
    }
    const after = fstatSync(fd), retained = lstatSync(file);
    if (after.size !== opened.size || after.mtimeMs !== opened.mtimeMs || after.ctimeMs !== opened.ctimeMs || retained.dev !== opened.dev || retained.ino !== opened.ino) refuse('ANNEX_BUILD_CHANGED');
  } finally { buffer.fill(0); closeSync(fd); }
}
function verifierFiles(directory, pin) {
  absolute(directory); assertNodeProtectedPath(directory, true);
  const lock = readCanonical(path.join(directory, 'bootstrap-lock.json'), MAX_HEADER, true);
  if (lock.sha256 !== pin || !exact(lock.value, ['schema', 'version', 'files']) || lock.value.schema !== 'ki.rtc.source-bootstrap-lock.v1' || lock.value.version !== 1 ||
      !Array.isArray(lock.value.files) || !lock.value.files.length || lock.value.files.length > MAX_FILES) refuse('ANNEX_BUILD_VERIFIER_PIN');
  const files = lock.value.files.map((entry, index) => {
    if (!exact(entry, entryFields) || !hashPattern.test(entry.sha256) || !Number.isSafeInteger(entry.bytes) || entry.bytes < 0 || entry.bytes > 128 * 1024 * 1024 ||
        ![0o600, 0o700].includes(entry.mode) || entry.path === 'bootstrap-lock.json' || index && lock.value.files[index - 1].path >= entry.path) refuse('ANNEX_BUILD_VERIFIER_LOCK');
    relativePath(entry.path);
    const file = path.join(directory, entry.path); assertNodeProtectedPath(file);
    const measured = digestFile(file, Math.max(1, entry.bytes));
    if (measured.sha256 !== entry.sha256 || measured.byteLength !== entry.bytes || process.platform !== 'win32' && (lstatSync(file).mode & 0o777) !== entry.mode) refuse('ANNEX_BUILD_VERIFIER_CHANGED');
    return { ...entry, path: 'verifier/' + entry.path, source: file };
  });
  const expected = [...lock.value.files.map(entry => entry.path), 'bootstrap-lock.json'].sort();
  const actual = walkFiles(directory, MAX_FILES);
  if (actual.length !== expected.length || actual.some((file, index) => file !== expected[index]) ||
      !expected.includes('build-inputs.mjs') || !expected.includes('bootstrap.cjs')) refuse('ANNEX_BUILD_VERIFIER_CLOSURE');
  files.push({ path: 'verifier/bootstrap-lock.json', sha256: lock.sha256, bytes: lock.bytes.length, mode: 0o600, source: path.join(directory, 'bootstrap-lock.json') });
  return files;
}
function prepare(input) {
  if (!exact(input, inputFields) || !exact(input.expected, ['repository', 'packageVersion']) || input.expected.repository !== repository || input.expected.packageVersion !== packageVersion ||
      !Number.isSafeInteger(input.expiresAt) || input.expiresAt <= now() || input.expiresAt > now() + 86400 || !hashPattern.test(input.bootstrapLockSha256)) refuse('ANNEX_BUILD_INPUT');
  for (const field of ['directory', 'sourceDirectory', 'authorityDirectory', 'runtimeManifestFile', 'bootstrapDirectory', 'outputFile']) absolute(input[field]);
  assertNodeProtectedPath(path.dirname(input.outputFile), true);
  for (const candidate of [input.directory, input.sourceDirectory, input.authorityDirectory, input.bootstrapDirectory, path.dirname(input.runtimeManifestFile)]) {
    if (contained(candidate, input.outputFile)) refuse('ANNEX_BUILD_OUTPUT_SEPARATION');
  }
  const admission = admitSourceRelease({ directory: input.directory, sourceDirectory: input.sourceDirectory, authorityDirectory: input.authorityDirectory,
    expected: input.expected, approval: input.approval });
  const runtime = admitSdkRuntimeArtifact({ manifestFile: input.runtimeManifestFile, manifestSha256: input.runtimeManifestSha256, protectedInput: true });
  if (!['linux', 'darwin', 'win32'].includes(runtime.manifest.platform) ||
      runtime.manifest.executable !== (runtime.manifest.platform === 'win32' ? 'bin/node.exe' : 'bin/node')) refuse('ANNEX_BUILD_RUNTIME_TARGET');
  const snapshot = exportSourceAuthoritySnapshot(admission);
  const manifest = readCanonical(path.join(input.directory, 'source-manifest.json'), MAX_HEADER, true);
  const provenance = readCanonical(path.join(input.directory, 'source-provenance.json'), MAX_HEADER, true);
  if (provenance.value.envelope.statement.expiresAt < input.expiresAt) refuse('ANNEX_BUILD_RELEASE_EXPIRY');
  const files = verifierFiles(input.bootstrapDirectory, input.bootstrapLockSha256);
  for (const entry of runtime.manifest.files) files.push({ ...entry, path: 'node/' + entry.path, source: path.join(path.dirname(input.runtimeManifestFile), entry.path) });
  const runtimeBytes = readBytes(input.runtimeManifestFile, 1024 * 1024);
  files.push({ path: 'node/runtime.json', sha256: sha(runtimeBytes), bytes: runtimeBytes.length, mode: 0o600, source: input.runtimeManifestFile });
  for (const [name, read] of [['release/source-manifest.json', manifest], ['release/source-provenance.json', provenance]])
    files.push({ path: name, sha256: read.sha256, bytes: read.bytes.length, mode: 0o600, value: read.bytes });
  files.push({ path: 'public-authority.json', sha256: snapshot.sha256, bytes: snapshot.bytes.length, mode: 0o600, value: snapshot.bytes });
  files.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  if (files.length > MAX_FILES || files.reduce((total, entry) => total + entry.bytes, 0) > MAX_BUNDLE - MAX_HEADER) refuse('ANNEX_BUILD_BUNDLE_SIZE');
  const header = { schema: 'ki.annex.build-inputs.v1', version: 1, repository, packageVersion,
    manifestSha256: admission.manifestSha256, minimumReleaseSequence: input.approval.minimumReleaseSequence, minimumSecurityEpoch: input.approval.minimumSecurityEpoch,
    runtimeManifestSha256: input.runtimeManifestSha256, bootstrapLockSha256: input.bootstrapLockSha256, createdAt: now(), expiresAt: input.expiresAt,
    files: files.map(({ path, sha256, bytes, mode }) => ({ path, sha256, bytes, mode })) };
  return { admission, runtime, snapshot, files, header };
}
function validateHeader(header) {
  if (!exact(header, headerFields) || header.schema !== 'ki.annex.build-inputs.v1' || header.version !== 1 || header.repository !== repository || header.packageVersion !== packageVersion ||
      ![header.manifestSha256, header.runtimeManifestSha256, header.bootstrapLockSha256].every(value => hashPattern.test(value)) ||
      typeof header.minimumReleaseSequence !== 'string' || !/^[1-9][0-9]{0,19}$/.test(header.minimumReleaseSequence) ||
      !Number.isSafeInteger(header.minimumSecurityEpoch) || header.minimumSecurityEpoch < 1 || !Number.isSafeInteger(header.createdAt) || !Number.isSafeInteger(header.expiresAt) ||
      header.createdAt > now() || header.expiresAt <= now() || header.expiresAt <= header.createdAt || header.expiresAt - header.createdAt > 86400 ||
      !Array.isArray(header.files) || !header.files.length || header.files.length > MAX_FILES) refuse('ANNEX_BUILD_MANIFEST');
  let total = 0;
  for (const [index, entry] of header.files.entries()) {
    if (!exact(entry, entryFields) || !hashPattern.test(entry.sha256) || !Number.isSafeInteger(entry.bytes) || entry.bytes < 0 || entry.bytes > 512 * 1024 * 1024 ||
        ![0o600, 0o700].includes(entry.mode) || index && header.files[index - 1].path >= entry.path ||
        !/^(?:node\/|verifier\/|release\/|public-authority\.json$)/.test(entry.path)) refuse('ANNEX_BUILD_ENTRY');
    relativePath(entry.path); total += entry.bytes;
  }
  if (total > MAX_BUNDLE - MAX_HEADER) refuse('ANNEX_BUILD_BUNDLE_SIZE');
}
function prefix(header) {
  const raw = Buffer.from(canonicalRecord(header, MAX_HEADER)), count = Buffer.alloc(4); count.writeUInt32BE(raw.length);
  return Buffer.concat([MAGIC, count, raw]);
}
export function exportBuildInputs(input) {
  const selected = prepare(input), initial = prefix(selected.header);
  if (existsSync(input.outputFile)) refuse('ANNEX_BUILD_OUTPUT_EXISTS');
  const fd = openSync(input.outputFile, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600), overall = createHash('sha256');
  let accepted = false, bytes = 0;
  const emit = chunk => { bytes += chunk.length; if (bytes > MAX_BUNDLE) refuse('ANNEX_BUILD_BUNDLE_SIZE'); write(fd, chunk); overall.update(chunk); };
  try {
    emit(initial);
    for (const entry of selected.files) {
      const measured = createHash('sha256'); let count = 0;
      const chunk = value => { measured.update(value); count += value.length; emit(value); };
      if (entry.value) chunk(entry.value); else if (entry.bytes) streamFile(entry.source, entry.bytes, chunk);
      if (count !== entry.bytes || measured.digest('hex') !== entry.sha256) refuse('ANNEX_BUILD_CHANGED');
    }
    recheckSourceFiles(selected.admission);
    if (exportSourceAuthoritySnapshot(selected.admission).sha256 !== selected.snapshot.sha256) refuse('ANNEX_BUILD_AUTHORITY_CHANGED');
    admitSdkRuntimeArtifact({ manifestFile: input.runtimeManifestFile, manifestSha256: input.runtimeManifestSha256, protectedInput: true });
    verifierFiles(input.bootstrapDirectory, input.bootstrapLockSha256);
    fsyncSync(fd); accepted = true;
    return { schema: 'ki.annex.build-inputs-export.v1', file: input.outputFile, sha256: overall.digest('hex'), bytes,
      manifestSha256: selected.admission.manifestSha256, runtimeManifestSha256: input.runtimeManifestSha256, expiresAt: input.expiresAt };
  } finally { closeSync(fd); if (!accepted) rmSync(input.outputFile, { force: true }); else syncDirectory(path.dirname(input.outputFile)); }
}
function readBundle(file, pin) {
  absolute(file); assertNodeProtectedPath(path.dirname(file), true); assertNodeProtectedPath(file);
  if (!hashPattern.test(pin)) refuse('ANNEX_BUILD_BUNDLE_PIN');
  const measured = createHash('sha256'); streamFile(file, MAX_BUNDLE, bytes => measured.update(bytes));
  if (measured.digest('hex') !== pin) refuse('ANNEX_BUILD_BUNDLE_PIN');
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  const read = (count, offset) => { const value = Buffer.alloc(count); for (let read = 0; read < count;) { const n = readSync(fd, value, read, count - read, offset + read); if (!n) refuse('ANNEX_BUILD_TRUNCATED'); read += n; } return value; };
  try {
    if (!read(MAGIC.length, 0).equals(MAGIC)) refuse('ANNEX_BUILD_FORMAT');
    const length = read(4, MAGIC.length).readUInt32BE(); if (!length || length > MAX_HEADER) refuse('ANNEX_BUILD_MANIFEST');
    const raw = read(length, MAGIC.length + 4), value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
    if (canonicalRecord(value, MAX_HEADER) !== raw.toString('utf8')) refuse('ANNEX_BUILD_MANIFEST');
    validateHeader(value);
    let offset = MAGIC.length + 4 + length;
    const rebound = createHash('sha256'); rebound.update(prefix(value));
    const buffer = Buffer.alloc(1024 * 1024);
    for (const entry of value.files) {
      const hash = createHash('sha256'); let remaining = entry.bytes;
      while (remaining) { const count = readSync(fd, buffer, 0, Math.min(buffer.length, remaining), offset); if (!count) refuse('ANNEX_BUILD_TRUNCATED'); hash.update(buffer.subarray(0, count)); rebound.update(buffer.subarray(0, count)); remaining -= count; offset += count; }
      if (hash.digest('hex') !== entry.sha256) refuse('ANNEX_BUILD_FILE_PIN');
    }
    buffer.fill(0); if (offset !== fstatSync(fd).size || rebound.digest('hex') !== pin) refuse('ANNEX_BUILD_TRAILING_DATA');
    return value;
  } finally { closeSync(fd); }
}
export function checkBuildInputs(input, bundle, pin) {
  if (absolute(bundle) !== input.outputFile) refuse('ANNEX_BUILD_OUTPUT_BINDING');
  const selected = prepare(input), header = readBundle(bundle, pin);
  const compare = value => { const result = { ...value }; delete result.createdAt; return canonicalRecord(result, MAX_HEADER); };
  if (compare(header) !== compare(selected.header)) refuse('ANNEX_BUILD_APPROVAL_CHANGED');
  recheckSourceFiles(selected.admission);
  return { schema: 'ki.annex.build-inputs-current.v1', current: true, sha256: pin, manifestSha256: selected.admission.manifestSha256, expiresAt: header.expiresAt };
}
export function importBuildInputs(directory, sourceDirectory, bundlePin) {
  absolute(directory); absolute(sourceDirectory); assertNodeProtectedPath(directory, true); assertNodeProtectedPath(sourceDirectory, true);
  if (!hashPattern.test(bundlePin) || contained(directory, sourceDirectory) || contained(sourceDirectory, directory)) refuse('ANNEX_BUILD_SOURCE_SEPARATION');
  const header = readCanonical(path.join(directory, 'bundle-manifest.json'), MAX_HEADER, true).value; validateHeader(header);
  const hash = createHash('sha256'); hash.update(prefix(header));
  for (const entry of header.files) {
    const file = path.join(directory, entry.path); assertNodeProtectedPath(file);
    if (process.platform !== 'win32' && (lstatSync(file).mode & 0o777) !== entry.mode) refuse('ANNEX_BUILD_MODE');
    const measured = digestFile(file, Math.max(1, entry.bytes));
    if (measured.sha256 !== entry.sha256 || measured.byteLength !== entry.bytes) refuse('ANNEX_BUILD_FILE_PIN');
    if (entry.bytes) streamFile(file, entry.bytes, bytes => hash.update(bytes));
  }
  if (hash.digest('hex') !== bundlePin) refuse('ANNEX_BUILD_BUNDLE_PIN');
  requireSdkRuntimeProvider();
  const runtime = admitSdkRuntimeArtifact({ manifestFile: path.join(directory, 'node', 'runtime.json'), manifestSha256: header.runtimeManifestSha256, protectedInput: true });
  if (realpathSync(process.execPath) !== runtime.executable || process.versions.node !== runtime.manifest.nodeVersion || process.versions.openssl !== runtime.manifest.opensslVersion) refuse('ANNEX_BUILD_COMPILED_RUNTIME');
  const bootstrapDirectory = path.join(directory, 'verifier'); verifierFiles(bootstrapDirectory, header.bootstrapLockSha256);
  const custodyDirectory = path.join(directory, 'custody'); createPrivateDirectory(custodyDirectory);
  const authorityDirectory = path.join(custodyDirectory, 'authority');
  const approval = { manifestSha256: header.manifestSha256, minimumReleaseSequence: header.minimumReleaseSequence, minimumSecurityEpoch: header.minimumSecurityEpoch };
  importSourceAuthoritySnapshot({ directory: authorityDirectory, snapshot: readCanonical(path.join(directory, 'public-authority.json'), MAX_HEADER, true).value, approval });
  createPrivateFile(path.join(authorityDirectory, 'build-validity.json'), Buffer.from(canonicalRecord({ schema: 'ki.annex.build-custody-validity.v1',
    repository, manifestSha256: header.manifestSha256, expiresAt: header.expiresAt }, 65536)));
  const bootstrapFile = path.join(bootstrapDirectory, 'bootstrap.cjs'), configurationFile = path.join(custodyDirectory, 'source-bootstrap.json');
  configureSourceBootstrap({ configurationFile, bootstrapDirectory, nodeExecutable: runtime.executable,
    nodeSha256: digestFile(runtime.executable, 768 * 1024 * 1024).sha256,
    bootstrapSha256: digestFile(bootstrapFile, 128 * 1024).sha256, bootstrapLockSha256: header.bootstrapLockSha256,
    admissions: [{ repository, packageVersion, sourceDirectory, releaseDirectory: path.join(directory, 'release'), authorityDirectory, ...approval }] });
  const environment = { KI_RTC_SOURCE_CUSTODY: configurationFile, KI_SDK_RUNTIME_MANIFEST_FILE: runtime.manifestFile, KI_SDK_RUNTIME_MANIFEST_SHA256: runtime.manifestSha256 };
  createPrivateFile(path.join(directory, 'environment.json'), Buffer.from(canonicalRecord(environment, 65536)));
  return { directory, sourceDirectory, manifestSha256: header.manifestSha256, environment };
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const [operation, directoryFlag, directory, sourceFlag, source, pinFlag, pin, ...extra] = process.argv.slice(2);
    if (operation !== 'import' || directoryFlag !== '--directory' || sourceFlag !== '--source' || pinFlag !== '--sha256' || extra.length) refuse('ANNEX_BUILD_IMPORT_ARGUMENTS');
    process.stdout.write(canonicalRecord(importBuildInputs(directory, source, pin), 65536) + '\n');
  } catch (error) { process.stderr.write(String(error?.code ?? 'ANNEX_BUILD_IMPORT_REFUSED') + '\n'); process.exitCode = 1; }
}
