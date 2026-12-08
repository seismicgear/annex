import { createHash, randomUUID } from 'node:crypto';
import { closeSync, constants, existsSync, fsyncSync, linkSync, lstatSync, openSync, opendirSync, rmSync } from 'node:fs';
import path from 'node:path';
import { MAX_MANIFEST_BYTES, MAX_PACKAGE_BYTES, MAX_PACKAGE_FILES, MANIFEST_NAME, assertNodeProtectedPath, canonicalRecord,
  contained, createPrivateDirectory, createPrivateFile, digestFile, exact, hashPattern, inspectSourceFiles,
  prepareSourceRelease, protectCreatedSdkRuntimePath, readCanonical, refuse, relativePath, syncDirectory,
  validateSourceManifest } from './shared.mjs';
import { RTC_COMMIT, RTC_REPOSITORY, WEBRTC_REPOSITORY } from './pins.mjs';

const gitHash = /^[a-f0-9]{40}$/;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const compare = (left, right) => left.path < right.path ? -1 : left.path > right.path ? 1 : 0;

export function absolutePath(value) {
  if (typeof value !== 'string' || !path.isAbsolute(value) || path.resolve(value) !== value || /[\u0000-\u001f]/.test(value)) refuse('WEBRTC_RELEASE_PATH');
  return value;
}
export function separated(left, right) {
  if (contained(left, right) || contained(right, left)) refuse('WEBRTC_RELEASE_CUSTODY_SEPARATION');
}
function retireInterruptedLink(file, cache, namePattern) {
  if (!existsSync(file) || !existsSync(cache)) return;
  const retained = lstatSync(file, { bigint: true });
  if (!retained.isFile() || retained.isSymbolicLink() || retained.nlink < 2n) return;
  assertNodeProtectedPath(cache, true);
  const directory = opendirSync(cache); let count = 0;
  try {
    for (let entry; (entry = directory.readSync()) !== null;) {
      if (++count > MAX_PACKAGE_FILES) refuse('WEBRTC_RELEASE_COPY_COUNT');
      if (!namePattern.test(entry.name) || !entry.isFile() || entry.isSymbolicLink()) continue;
      const candidate = path.join(cache, entry.name), stat = lstatSync(candidate, { bigint: true });
      if (stat.isFile() && !stat.isSymbolicLink() && stat.dev === retained.dev && stat.ino === retained.ino) rmSync(candidate);
    }
  } finally { directory.closeSync(); }
  syncDirectory(cache);
}
export function immutableDocument(file, value) {
  const bytes = Buffer.from(canonicalRecord(value, MAX_MANIFEST_BYTES));
  retireInterruptedLink(file, path.dirname(file), /^\.manifest-[a-f0-9-]{36}\.part$/);
  if (!existsSync(file)) {
    const temporary = path.join(path.dirname(file), '.manifest-' + randomUUID() + '.part');
    try {
      createPrivateFile(temporary, bytes);
      try { linkSync(temporary, file); }
      catch (error) { if (error.code !== 'EEXIST') throw error; }
    } finally { rmSync(temporary, { force: true }); }
    syncDirectory(path.dirname(file));
  }
  const prior = readCanonical(file, MAX_MANIFEST_BYTES, true);
  if (prior.sha256 !== hash(bytes)) refuse('WEBRTC_RELEASE_IMMUTABLE_CONFLICT');
  return hash(bytes);
}
function directory(root, name) {
  relativePath(name);
  let current = root;
  assertNodeProtectedPath(current, true);
  for (const component of name.split('/')) {
    current = path.join(current, component);
    if (existsSync(current)) assertNodeProtectedPath(current, true);
    else createPrivateDirectory(current);
  }
  return current;
}
function sameFile(file, entry) {
  const actual = digestFile(file, entry.byteLength);
  if (actual.sha256 !== entry.sha256 || actual.byteLength !== entry.byteLength ||
      process.platform !== 'win32' && (lstatSync(file).mode & 0o777) !== entry.mode) refuse('WEBRTC_RELEASE_IMMUTABLE_CONFLICT');
}
function installFile(from, releaseDirectory, entry) {
  const source = directory(releaseDirectory, 'source');
  const parent = path.posix.dirname(entry.path);
  if (parent !== '.') directory(source, parent);
  const destination = path.join(source, entry.path);
  retireInterruptedLink(destination, path.join(releaseDirectory, '.source-copy'), /^[a-f0-9-]{36}\.part$/);
  if (existsSync(destination)) { sameFile(destination, entry); return; }
  const cache = directory(releaseDirectory, '.source-copy');
  const temporary = path.join(cache, randomUUID() + '.part');
  try {
    const fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), entry.mode);
    try {
      protectCreatedSdkRuntimePath(temporary);
      const actual = digestFile(from, entry.byteLength, fd);
      if (actual.sha256 !== entry.sha256 || actual.byteLength !== entry.byteLength) refuse('WEBRTC_RELEASE_SOURCE_CHANGED');
      fsyncSync(fd);
    } finally { closeSync(fd); }
    // A hard-link publication is exclusive even when another preparer races
    // this path. Remove the temporary link before admitting the final file.
    try { linkSync(temporary, destination); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
  } finally { rmSync(temporary, { force: true }); }
  sameFile(destination, entry);
  syncDirectory(path.dirname(destination));
}

/** The consumer contains the identical independently released RTC source. */
export function matchNestedRtc(consumer, rtc) {
  validateSourceManifest(consumer, { repository: WEBRTC_REPOSITORY, packageVersion: consumer.packageVersion });
  validateSourceManifest(rtc, { repository: RTC_REPOSITORY, packageVersion: rtc.packageVersion });
  if (rtc.source.commit !== RTC_COMMIT) refuse('WEBRTC_RELEASE_RTC_PIN');
  const rtcLink = consumer.gitlinks.find(link => link.path === 'rtc');
  if (!rtcLink || rtcLink.repository !== RTC_REPOSITORY || rtcLink.commit !== RTC_COMMIT || rtcLink.tree !== rtc.source.tree) refuse('WEBRTC_RELEASE_RTC_PIN');
  const nested = consumer.files.filter(file => file.path.startsWith('rtc/'));
  if (nested.length !== rtc.files.length) refuse('WEBRTC_RELEASE_RTC_CLOSURE');
  for (let index = 0; index < rtc.files.length; index++) {
    const expected = rtc.files[index], actual = nested[index];
    if (actual.path !== 'rtc/' + expected.path || actual.sha256 !== expected.sha256 || actual.byteLength !== expected.byteLength ||
        actual.mode !== expected.mode || actual.gitBlob !== expected.gitBlob) refuse('WEBRTC_RELEASE_RTC_CLOSURE');
  }
  const links = consumer.gitlinks.filter(link => link.path.startsWith('rtc/'));
  if (links.length !== rtc.gitlinks.length) refuse('WEBRTC_RELEASE_RTC_CLOSURE');
  for (let index = 0; index < rtc.gitlinks.length; index++) {
    const expected = rtc.gitlinks[index], actual = links[index];
    if (actual.path !== 'rtc/' + expected.path || actual.repository !== expected.repository || actual.commit !== expected.commit || actual.tree !== expected.tree)
      refuse('WEBRTC_RELEASE_RTC_CLOSURE');
  }
  const expectedLocks = ['Cargo.lock', ...rtc.dependencyLocks.map(name => 'rtc/' + name)].sort();
  if (canonicalRecord(consumer.dependencyLocks) !== canonicalRecord(expectedLocks)) refuse('WEBRTC_RELEASE_DEPENDENCY_LOCK');
}

function options(value) {
  if (!exact(value, ['directory', 'lockFile', 'lockSha256', 'packageVersion', 'releaseSequence', 'securityEpoch']) || !hashPattern.test(value.lockSha256))
    refuse('WEBRTC_RELEASE_PREPARE_ARGUMENTS');
  const releaseDirectory = absolutePath(value.directory), lockFile = absolutePath(value.lockFile);
  assertNodeProtectedPath(releaseDirectory, true);
  assertNodeProtectedPath(path.dirname(lockFile), true);
  assertNodeProtectedPath(lockFile);
  if (digestFile(lockFile, 16 * 1024 * 1024).sha256 !== value.lockSha256) refuse('WEBRTC_RELEASE_DEPENDENCY_LOCK');
  if (contained(releaseDirectory, lockFile)) refuse('WEBRTC_RELEASE_CUSTODY_SEPARATION');
  return { ...value, directory: releaseDirectory, lockFile };
}
function prepareStage(input, configuration, checkout, expectedCommit, repository, dependencyLocks) {
  // Fresh staging leaves a prior interrupted preparation resumable: final
  // files are published atomically and existing matching files are reused.
  const stage = directory(configuration.directory, '.git-source-' + randomUUID());
  try {
    prepareSourceRelease({ checkout, directory: stage, gitExecutable: absolutePath(input.gitExecutable), gitSha256: input.gitSha256,
      expectedCommit, repository, packageVersion: configuration.packageVersion, releaseSequence: configuration.releaseSequence,
      securityEpoch: configuration.securityEpoch, lockFile: configuration.lockFile, dependencyLocks });
    const manifest = validateSourceManifest(readCanonical(path.join(stage, MANIFEST_NAME)).value,
      { repository, packageVersion: configuration.packageVersion });
    const lock = manifest.files.find(file => file.path === 'Cargo.lock');
    if (!lock || lock.sha256 !== configuration.lockSha256) refuse('WEBRTC_RELEASE_DEPENDENCY_LOCK');
    return { directory: stage, source: path.join(stage, 'source'), manifest };
  } catch (error) {
    rmSync(stage, { recursive: true, force: true });
    throw error;
  }
}

/** Creates unsigned immutable manifests. Signing remains an explicit owner command. */
export function prepareConsumerRelease(input) {
  if (!exact(input, ['checkout', 'gitExecutable', 'gitSha256', 'expectedCommit', 'rtc', 'webrtc']) ||
      !gitHash.test(input.expectedCommit) || !hashPattern.test(input.gitSha256)) refuse('WEBRTC_RELEASE_PREPARE_ARGUMENTS');
  const checkout = absolutePath(input.checkout), rtc = options(input.rtc), webrtc = options(input.webrtc);
  separated(rtc.directory, webrtc.directory);
  for (const target of [rtc.directory, webrtc.directory]) separated(checkout, target);
  for (const lock of [rtc.lockFile, webrtc.lockFile]) for (const target of [rtc.directory, webrtc.directory])
    if (contained(target, lock)) refuse('WEBRTC_RELEASE_CUSTODY_SEPARATION');
  let nested, top;
  try {
  nested = prepareStage(input, rtc, path.join(checkout, 'rtc'), RTC_COMMIT, RTC_REPOSITORY,
    ['Cargo.lock', 'tools/release/package-lock.json']);
  top = prepareStage(input, webrtc, checkout, input.expectedCommit, WEBRTC_REPOSITORY,
    ['Cargo.lock', 'rtc/tools/release/package-lock.json']);
  const lock = nested.manifest.files.find(file => file.path === 'Cargo.lock');
  const retained = top.manifest.files.find(file => file.path === 'rtc/Cargo.lock');
  if (retained && canonicalRecord({ ...retained, path: 'Cargo.lock' }) !== canonicalRecord(lock)) refuse('WEBRTC_RELEASE_DEPENDENCY_LOCK');
  const files = [...top.manifest.files];
  if (!retained) files.push({ ...lock, path: 'rtc/Cargo.lock' });
  files.sort(compare);
  const manifest = validateSourceManifest({ ...top.manifest, files,
    dependencyLocks: ['Cargo.lock', ...nested.manifest.dependencyLocks.map(name => 'rtc/' + name)].sort() },
    { repository: WEBRTC_REPOSITORY, packageVersion: webrtc.packageVersion });
  matchNestedRtc(manifest, nested.manifest);
  if (manifest.files.reduce((total, file) => total + file.byteLength, 0) +
      nested.manifest.files.reduce((total, file) => total + file.byteLength, 0) > MAX_PACKAGE_BYTES) refuse('WEBRTC_RELEASE_PACKAGE_SIZE');
  for (const [configuration, sourceManifest] of [[rtc, nested.manifest], [webrtc, manifest]]) {
    const target = path.join(configuration.directory, MANIFEST_NAME);
    if (existsSync(target) && readCanonical(target).sha256 !== hash(Buffer.from(canonicalRecord(sourceManifest, MAX_MANIFEST_BYTES))))
      refuse('WEBRTC_RELEASE_IMMUTABLE_CONFLICT');
  }
  for (const entry of nested.manifest.files) installFile(path.join(nested.source, entry.path), rtc.directory, entry);
  for (const entry of manifest.files) installFile(entry.path === 'rtc/Cargo.lock' ? path.join(nested.source, 'Cargo.lock') :
    path.join(top.source, entry.path), webrtc.directory, entry);
  inspectSourceFiles(path.join(rtc.directory, 'source'), nested.manifest);
  inspectSourceFiles(path.join(webrtc.directory, 'source'), manifest);
  inspectSourceFiles(path.join(webrtc.directory, 'source', 'rtc'), nested.manifest);
  return { rtc: { directory: rtc.directory, source: nested.manifest.source,
    manifestSha256: immutableDocument(path.join(rtc.directory, MANIFEST_NAME), nested.manifest) },
  webrtc: { directory: webrtc.directory, source: manifest.source,
    manifestSha256: immutableDocument(path.join(webrtc.directory, MANIFEST_NAME), manifest) } };
  } finally {
    for (const stage of [top, nested]) if (stage) rmSync(stage.directory, { recursive: true, force: true });
  }
}
