import { createHash } from 'node:crypto';
import { existsSync, lstatSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { canonicalRecord } from '@kuykendall/constellation-protocol/authority';
import { assertNodeProtectedPath, writeNodeAuthorityDocument } from '@kuykendall/constellation-protocol/authority-node';
import { MAX_FILE_BYTES, MAX_MANIFEST_BYTES, MAX_PACKAGE_BYTES, MAX_PACKAGE_FILES, contained, createPrivateDirectory, createPrivateFile, digestFile, hashPattern, ordinary, readBytes, readCanonical, refuse, relativePath } from './files.mjs';
import { BORINGSSL_COMMIT, MANIFEST_NAME, sourceScope, validateSourceManifest, inspectSourceFiles } from './source.mjs';
import { MABOS_REPOSITORY, MABOS_DEPENDENCY_LOCKS } from './mabos-source.mjs';

const commitPattern = /^[a-f0-9]{40}$/;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
function ensurePrivateDirectory(directory) {
  if (existsSync(directory)) { assertNodeProtectedPath(directory, true); return; }
  ensurePrivateDirectory(path.dirname(directory)); createPrivateDirectory(directory);
}
function immutableFile(file, bytes, mode) {
  ensurePrivateDirectory(path.dirname(file));
  if (existsSync(file)) {
    const actual = digestFile(file, bytes.length);
    if (actual.byteLength !== bytes.length || actual.sha256 !== hash(bytes) ||
        process.platform !== 'win32' && (lstatSync(file).mode & 0o777) !== mode) refuse('RTC_RELEASE_IMMUTABLE_CONFLICT');
  } else createPrivateFile(file, bytes, mode);
}
function gitReader(executable, executableSha256) {
  executable = path.resolve(executable); ordinary(executable);
  if (!hashPattern.test(executableSha256) || digestFile(executable, 128 * 1024 * 1024).sha256 !== executableSha256) refuse('RTC_RELEASE_GIT_PIN');
  const env = { PATH: path.dirname(executable), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_SYSTEM: '', GIT_CONFIG_GLOBAL: '',
    GIT_NO_REPLACE_OBJECTS: '1', GIT_ATTR_NOSYSTEM: '1', LC_ALL: 'C' };
  if (process.platform === 'win32') {
    const systemRoot = process.env.SystemRoot;
    if (!systemRoot || !path.isAbsolute(systemRoot)) refuse('RTC_RELEASE_OS');
    env.SystemRoot = systemRoot; env.WINDIR = systemRoot;
  }
  return (directory, args, maximum) => {
    ordinary(directory, true);
    if (digestFile(executable, 128 * 1024 * 1024).sha256 !== executableSha256) refuse('RTC_RELEASE_GIT_CHANGED');
    const result = spawnSync(executable, ['-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=', '-c', 'core.pager=', '-C', directory, ...args],
      { env, encoding: null, timeout: 30000, maxBuffer: maximum, windowsHide: true });
    if (result.error || result.signal || result.status !== 0 || !Buffer.isBuffer(result.stdout)) refuse('RTC_RELEASE_GIT_READ');
    return result.stdout;
  };
}

/** Copy immutable Git objects into a bounded source snapshot; never run a checkout or hook. */
export function prepareSourceRelease({ checkout, directory, gitExecutable, gitSha256, expectedCommit, packageVersion,
  releaseSequence, securityEpoch, repository, lockFile, dependencyLocks }) {
  const scope = sourceScope(repository); checkout = path.resolve(checkout); directory = path.resolve(directory); lockFile = path.resolve(lockFile);
  dependencyLocks ??= repository === MABOS_REPOSITORY ? MABOS_DEPENDENCY_LOCKS : ['Cargo.lock', 'tools/release/package-lock.json'];
  if (!commitPattern.test(expectedCommit) || contained(checkout, directory) || contained(directory, checkout)) refuse('RTC_RELEASE_SNAPSHOT_SEPARATION');
  ordinary(checkout, true); assertNodeProtectedPath(directory, true);
  const git = gitReader(gitExecutable, gitSha256), files = [], gitlinks = [], source = path.join(directory, 'source');
  ensurePrivateDirectory(source);
  let total = 0;
  const recordFile = (name, bytes, mode, gitBlob) => {
    relativePath(name); total += bytes.length;
    if (bytes.length > MAX_FILE_BYTES || total > MAX_PACKAGE_BYTES || files.length >= MAX_PACKAGE_FILES) refuse('RTC_RELEASE_PACKAGE_SIZE');
    immutableFile(path.join(source, name), bytes, mode);
    files.push({ path: name, sha256: hash(bytes), byteLength: bytes.length, mode, gitBlob });
  };
  const copyTree = (root, commit, prefix, depth) => {
    if (depth > 4 || !commitPattern.test(commit)) refuse('RTC_RELEASE_SOURCE_PIN');
    const tree = git(root, ['rev-parse', '--verify', commit + '^{tree}'], 1024).toString('ascii').trim();
    if (!commitPattern.test(tree)) refuse('RTC_RELEASE_SOURCE_PIN');
    const listing = git(root, ['ls-tree', '-r', '-l', '-z', '--full-tree', commit], MAX_MANIFEST_BYTES);
    let start = 0;
    while (start < listing.length) {
      const end = listing.indexOf(0, start); if (end < 0) refuse('RTC_RELEASE_GIT_TREE');
      const record = new TextDecoder('utf-8', { fatal: true }).decode(listing.subarray(start, end)); start = end + 1;
      const tab = record.indexOf('\t'); if (tab < 0) refuse('RTC_RELEASE_GIT_TREE');
      const [mode, type, object, size] = record.slice(0, tab).trim().split(/\s+/), name = relativePath(prefix + record.slice(tab + 1));
      if (!commitPattern.test(object)) refuse('RTC_RELEASE_GIT_TREE');
      if (mode === '160000' && type === 'commit') {
        if (gitlinks.length >= 16) refuse('RTC_RELEASE_SOURCE_PIN');
        const provider = name === 'rtc-dtls/vendor/boringssl' || name === 'rtc/rtc-dtls/vendor/boringssl';
        const dependencyRepository = provider ? 'google/boringssl' : scope.packageId === 'webrtc' && name === 'rtc' ? 'seismicgear/rtc' : null;
        if (!dependencyRepository || provider && object !== BORINGSSL_COMMIT) refuse('RTC_RELEASE_SOURCE_PIN');
        const dependencyDirectory = path.join(checkout, name);
        const dependencyTree = copyTree(dependencyDirectory, object, name + '/', depth + 1);
        gitlinks.push({ path: name, repository: dependencyRepository, commit: object, tree: dependencyTree });
      } else {
        const length = Number(size);
        if (type !== 'blob' || !['100644', '100755'].includes(mode) || !Number.isSafeInteger(length) || length < 0 || length > MAX_FILE_BYTES) refuse('RTC_RELEASE_GIT_FILE');
        const bytes = git(root, ['cat-file', 'blob', object], Math.max(1024, length + 1));
        if (bytes.length !== length || createHash('sha1').update(Buffer.from(`blob ${length}\0`)).update(bytes).digest('hex') !== object) refuse('RTC_RELEASE_GIT_OBJECT');
        // SHA-1 here checks Git addressing only; release authority signs SHA-256.
        recordFile(name, bytes, mode === '100755' ? 0o700 : 0o600, object);
      }
    }
    return tree;
  };
  const tree = copyTree(checkout, expectedCommit, '', 0);
  const lockBytes = readBytes(lockFile, 16 * 1024 * 1024), retained = files.find(file => file.path === 'Cargo.lock');
  if (retained) {
    if (retained.sha256 !== hash(lockBytes) || retained.byteLength !== lockBytes.length) refuse('RTC_RELEASE_DEPENDENCY_LOCK');
  } else recordFile('Cargo.lock', lockBytes, 0o600, null);
  files.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  gitlinks.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  const manifest = validateSourceManifest({ schema: 'ki.rtc.source-release.v1', version: 1, packageId: scope.packageId, packageVersion,
    releaseSequence, securityEpoch, source: { repository, commit: expectedCommit, tree },
    profile: { version: 1, dtls: 'DTLS1.3', group: 'X25519MLKEM768', recordCipher: 'TLS_AES_256_GCM_SHA384',
      srtp: 'SRTP_AEAD_AES_256_GCM', payload: 'SFRAME_AES_256_GCM_SHA512', authority: 'CLASSICAL_AND_ML_DSA_87' },
    files, gitlinks, dependencyLocks: [...dependencyLocks].sort() }, { repository, packageVersion });
  inspectSourceFiles(source, manifest);
  writeNodeAuthorityDocument(path.join(directory, MANIFEST_NAME), manifest, { maximumBytes: MAX_MANIFEST_BYTES });
  return { manifestSha256: hash(Buffer.from(canonicalRecord(manifest, MAX_MANIFEST_BYTES))), source: manifest.source, files: files.length };
}
