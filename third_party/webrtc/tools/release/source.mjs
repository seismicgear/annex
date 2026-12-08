import path from 'node:path';
import { existsSync } from 'node:fs';
import { MANIFEST_NAME, MAX_MANIFEST_BYTES, admitSourceRelease, assertNodeProtectedPath, canonicalRecord,
  configureSourceBootstrap, contained, digestFile, exact, hashPattern, inspectSourceFiles, readCanonical,
  recheckSourceFiles, refuse, signSourceRelease, validateSourceManifest } from './shared.mjs';
import { absolutePath, matchNestedRtc, separated } from './prepare.mjs';
import { RTC_REPOSITORY, WEBRTC_REPOSITORY } from './pins.mjs';

function release(value, repository) {
  if (!exact(value, ['directory', 'authorityDirectory', 'packageVersion', 'manifestSha256', 'minimumReleaseSequence', 'minimumSecurityEpoch']) ||
      !hashPattern.test(value.manifestSha256) || typeof value.minimumReleaseSequence !== 'string' ||
      !/^[1-9][0-9]{0,19}$/.test(value.minimumReleaseSequence) || BigInt(value.minimumReleaseSequence) > 18446744073709551615n ||
      !Number.isSafeInteger(value.minimumSecurityEpoch) || value.minimumSecurityEpoch < 1) refuse('WEBRTC_RELEASE_APPROVAL');
  const directory = absolutePath(value.directory), authorityDirectory = absolutePath(value.authorityDirectory);
  for (const item of [directory, authorityDirectory]) assertNodeProtectedPath(item, true);
  const expected = { repository, packageVersion: value.packageVersion };
  const read = readCanonical(path.join(directory, MANIFEST_NAME), MAX_MANIFEST_BYTES, true);
  const manifest = validateSourceManifest(read.value, expected);
  if (read.sha256 !== value.manifestSha256 || BigInt(manifest.releaseSequence) < BigInt(value.minimumReleaseSequence) ||
      manifest.securityEpoch < value.minimumSecurityEpoch) refuse('WEBRTC_RELEASE_APPROVAL');
  return { directory, authorityDirectory, expected, manifest, approval: { manifestSha256: value.manifestSha256,
    minimumReleaseSequence: value.minimumReleaseSequence, minimumSecurityEpoch: value.minimumSecurityEpoch } };
}

function pair(input) {
  if (!exact(input, ['rtc', 'webrtc'])) refuse('WEBRTC_RELEASE_PAIR');
  const rtc = release(input.rtc, RTC_REPOSITORY), webrtc = release(input.webrtc, WEBRTC_REPOSITORY);
  separated(rtc.directory, webrtc.directory);
  separated(rtc.authorityDirectory, webrtc.authorityDirectory);
  for (const publication of [rtc, webrtc]) for (const trusted of [rtc, webrtc]) separated(publication.directory, trusted.authorityDirectory);
  rtc.sourceDirectory = path.join(webrtc.directory, 'source', 'rtc');
  webrtc.sourceDirectory = path.join(webrtc.directory, 'source');
  matchNestedRtc(webrtc.manifest, rtc.manifest);
  inspectSourceFiles(webrtc.sourceDirectory, webrtc.manifest);
  inspectSourceFiles(rtc.sourceDirectory, rtc.manifest);
  return { rtc, webrtc };
}
function admit(release) {
  return admitSourceRelease({ directory: release.directory, sourceDirectory: release.sourceDirectory,
    authorityDirectory: release.authorityDirectory, expected: release.expected, approval: release.approval });
}

/** Both independently signed releases admit the same nested bytes and lock. */
export function admitConsumerRelease(input) {
  const selected = pair(input);
  const rtc = admit(selected.rtc), webrtc = admit(selected.webrtc);
  recheckSourceFiles(rtc);
  recheckSourceFiles(webrtc);
  return { rtc, webrtc };
}
export function admissionSummary(admissions) {
  const summarize = value => ({ repository: value.expected.repository, sourceDirectory: value.sourceDirectory,
    manifestSha256: value.manifestSha256, envelopeSha256: value.envelopeSha256, policySha256: value.policySha256,
    source: value.manifest.source, releaseSequence: value.manifest.releaseSequence, securityEpoch: value.manifest.securityEpoch });
  return { rtc: summarize(admissions.rtc), webrtc: summarize(admissions.webrtc) };
}

/** Sign only the explicitly selected release with its own enrolled authority. */
export async function signConsumerRelease(input) {
  if (!exact(input, ['target', 'releases', 'keyFile', 'unlockFile']) || !['rtc', 'webrtc'].includes(input.target)) refuse('WEBRTC_RELEASE_SIGN_TARGET');
  const selected = pair(input.releases), keyFile = absolutePath(input.keyFile), unlockFile = absolutePath(input.unlockFile);
  for (const item of [keyFile, unlockFile]) for (const publication of [selected.rtc, selected.webrtc])
    if (contained(publication.directory, item)) refuse('WEBRTC_RELEASE_CUSTODY_SEPARATION');
  // The consumer issuer cannot supply the RTC issuer's approval implicitly.
  // RTC issuance is a separate command with separately held signing custody.
  if (input.target === 'webrtc') recheckSourceFiles(admit(selected.rtc));
  const target = selected[input.target];
  return signSourceRelease({ directory: target.directory, authorityDirectory: target.authorityDirectory,
    expected: target.expected, keyFile, unlockFile });
}

function configurationAdmission(value) {
  return { repository: value.expected.repository, packageVersion: value.expected.packageVersion,
    sourceDirectory: value.sourceDirectory, releaseDirectory: value.directory, authorityDirectory: value.authorityDirectory,
    manifestSha256: value.approval.manifestSha256, minimumReleaseSequence: value.approval.minimumReleaseSequence,
    minimumSecurityEpoch: value.approval.minimumSecurityEpoch };
}

/** Explicitly install both independently approved source admissions. */
export function configureConsumerBootstrap(input) {
  if (!exact(input, ['configurationFile', 'bootstrapDirectory', 'nodeExecutable', 'nodeSha256', 'bootstrapSha256', 'bootstrapLockSha256', 'releases']))
    refuse('WEBRTC_RELEASE_CONFIGURATION');
  const selected = pair(input.releases);
  recheckSourceFiles(admit(selected.rtc));
  recheckSourceFiles(admit(selected.webrtc));
  const configurationFile = absolutePath(input.configurationFile), bootstrapDirectory = absolutePath(input.bootstrapDirectory);
  const nodeExecutable = absolutePath(input.nodeExecutable), bootstrapFile = path.join(bootstrapDirectory, 'bootstrap.cjs');
  for (const directory of [path.dirname(configurationFile), bootstrapDirectory, path.dirname(nodeExecutable)]) assertNodeProtectedPath(directory, true);
  for (const file of [nodeExecutable, bootstrapFile]) assertNodeProtectedPath(file);
  if (contained(bootstrapDirectory, configurationFile)) refuse('WEBRTC_RELEASE_CUSTODY_SEPARATION');
  for (const publication of [selected.rtc, selected.webrtc]) {
    for (const candidate of [publication.directory, publication.sourceDirectory]) {
      separated(candidate, bootstrapDirectory);
      for (const trusted of [selected.rtc.authorityDirectory, selected.webrtc.authorityDirectory]) separated(candidate, trusted);
      if ([configurationFile, nodeExecutable].some(file => contained(candidate, file))) refuse('WEBRTC_RELEASE_CUSTODY_SEPARATION');
    }
  }
  const admissions = [configurationAdmission(selected.rtc), configurationAdmission(selected.webrtc)];
  const configuration = { schema: 'ki.rtc.source-bootstrap.v1', nodeExecutable, nodeSha256: input.nodeSha256,
    bootstrapFile, bootstrapSha256: input.bootstrapSha256, bootstrapLockSha256: input.bootstrapLockSha256, admissions };
  if (existsSync(configurationFile)) {
    for (const pin of [input.nodeSha256, input.bootstrapSha256, input.bootstrapLockSha256]) if (!hashPattern.test(pin)) refuse('WEBRTC_RELEASE_BOOTSTRAP_PIN');
    const lock = readCanonical(path.join(bootstrapDirectory, 'bootstrap-lock.json'), MAX_MANIFEST_BYTES, true);
    if (digestFile(nodeExecutable, 768 * 1024 * 1024).sha256 !== input.nodeSha256 ||
        digestFile(bootstrapFile, 128 * 1024).sha256 !== input.bootstrapSha256 ||
        lock.sha256 !== input.bootstrapLockSha256 || lock.value.schema !== 'ki.rtc.source-bootstrap-lock.v1')
      refuse('WEBRTC_RELEASE_BOOTSTRAP_PIN');
    const retained = readCanonical(configurationFile, 65536, true);
    if (canonicalRecord(retained.value, 65536) !== canonicalRecord(configuration, 65536)) refuse('WEBRTC_RELEASE_IMMUTABLE_CONFLICT');
    return { configurationFile, configurationSha256: retained.sha256, admissions: admissions.length };
  }
  return configureSourceBootstrap({ configurationFile, bootstrapDirectory, nodeExecutable, nodeSha256: input.nodeSha256,
    bootstrapSha256: input.bootstrapSha256, bootstrapLockSha256: input.bootstrapLockSha256, admissions });
}
