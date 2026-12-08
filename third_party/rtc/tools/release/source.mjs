import { existsSync, lstatSync, renameSync, rmSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';
import { authorityFingerprint, canonicalRecord, provenanceFingerprint, signSdkReleaseProvenance, validateAuthority, validateAuthorityRoots, verifySdkReleaseProvenance } from '@kuykendall/constellation-protocol/authority';
import { assertNodeProtectedPath, loadNodeAuthoritySigner, writeNodeAuthorityDocument } from '@kuykendall/constellation-protocol/authority-node';
import { MAX_FILE_BYTES, MAX_MANIFEST_BYTES, MAX_PACKAGE_BYTES, MAX_PACKAGE_FILES, contained, createPrivateDirectory, createPrivateFile, digestFile, exact, hashPattern, ordinary, readCanonical, refuse, relativePath, syncDirectory, walkFiles } from './files.mjs';
import { validateReleaseRootTransition } from './root-transition.mjs';
import { ANNEX_REPOSITORY, validateAnnexSource } from './annex-source.mjs';

export const MANIFEST_NAME = 'source-manifest.json';
export const PROVENANCE_NAME = 'source-provenance.json';
export const BORINGSSL_COMMIT = '9c0e2c3d9b4a4ba34906f49a611514e32a2a422b';
const admittedObjects = new WeakMap();
const decimal = value => typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value) && BigInt(value) <= 18446744073709551615n;
const gitHash = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);
const version = value => typeof value === 'string' && value.length <= 128 && /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?(?:\+[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$/.test(value);
const immutable = value => { if (value && typeof value === 'object') { for (const item of Object.values(value)) immutable(item); Object.freeze(value); } return value; };

export function sourceScope(repository) {
  if (!['seismicgear/rtc', 'seismicgear/webrtc', ANNEX_REPOSITORY].includes(repository)) refuse('RTC_RELEASE_REPOSITORY');
  const packageId = repository.slice(repository.indexOf('/') + 1);
  return { repository, packageId, issuer: 'https://github.com/' + repository, audience: 'urn:ki:' + packageId + ':source-release' };
}
function scopeFromPins(pins) {
  const scope = sourceScope(String(pins.issuer).replace(/^https:\/\/github\.com\//, ''));
  if (pins.issuer !== scope.issuer || pins.audience !== scope.audience || pins.source !== null) refuse('RTC_RELEASE_AUTHORITY_SCOPE');
  return scope;
}
function boundEntry(entry) {
  if (!exact(entry, ['path', 'sha256', 'byteLength', 'mode', 'gitBlob']) || !hashPattern.test(entry.sha256) ||
      !Number.isSafeInteger(entry.byteLength) || entry.byteLength < 0 || entry.byteLength > MAX_FILE_BYTES ||
      ![0o600, 0o700].includes(entry.mode) || entry.gitBlob !== null && !gitHash(entry.gitBlob)) refuse('RTC_RELEASE_ENTRY');
  relativePath(entry.path); return entry;
}
export function validateSourceManifest(value, expected) {
  if (!exact(value, ['schema', 'version', 'packageId', 'packageVersion', 'releaseSequence', 'securityEpoch', 'source', 'profile', 'files', 'gitlinks', 'dependencyLocks']) ||
      value.schema !== 'ki.rtc.source-release.v1' || value.version !== 1 || !version(value.packageVersion) || !decimal(value.releaseSequence) ||
      !Number.isSafeInteger(value.securityEpoch) || value.securityEpoch < 1 || !exact(value.source, ['repository', 'commit', 'tree']) ||
      !gitHash(value.source.commit) || !gitHash(value.source.tree) || !Array.isArray(value.files) || !value.files.length || value.files.length > MAX_PACKAGE_FILES ||
      !Array.isArray(value.gitlinks) || value.gitlinks.length > 16 || !Array.isArray(value.dependencyLocks) || !value.dependencyLocks.length || value.dependencyLocks.length > 64)
    refuse('RTC_RELEASE_MANIFEST');
  const scope = sourceScope(value.source.repository);
  if (value.packageId !== scope.packageId || !exact(value.profile, ['version', 'dtls', 'group', 'recordCipher', 'srtp', 'payload', 'authority']) ||
      value.profile.version !== 1 || value.profile.dtls !== 'DTLS1.3' || value.profile.group !== 'X25519MLKEM768' ||
      value.profile.recordCipher !== 'TLS_AES_256_GCM_SHA384' || value.profile.srtp !== 'SRTP_AEAD_AES_256_GCM' ||
      value.profile.payload !== 'SFRAME_AES_256_GCM_SHA512' || value.profile.authority !== 'CLASSICAL_AND_ML_DSA_87') refuse('RTC_RELEASE_PROFILE');
  let total = 0; const names = new Set(), folded = new Set(), prefixes = new Map();
  for (const [index, entry] of value.files.entries()) {
    boundEntry(entry);
    if (index > 0 && value.files[index - 1].path >= entry.path || folded.has(entry.path.toLowerCase())) refuse('RTC_RELEASE_PATH_COLLISION');
    total += entry.byteLength; if (total > MAX_PACKAGE_BYTES) refuse('RTC_RELEASE_PACKAGE_SIZE');
    names.add(entry.path); folded.add(entry.path.toLowerCase());
    let prefix = '';
    for (const part of entry.path.split('/')) {
      prefix += (prefix ? '/' : '') + part;
      if (prefixes.has(prefix.toLowerCase()) && prefixes.get(prefix.toLowerCase()) !== prefix) refuse('RTC_RELEASE_PATH_COLLISION');
      prefixes.set(prefix.toLowerCase(), prefix);
    }
  }
  for (const name of names) for (let parent = path.posix.dirname(name); parent !== '.'; parent = path.posix.dirname(parent))
    if (names.has(parent) || folded.has(parent.toLowerCase())) refuse('RTC_RELEASE_PATH_COLLISION');
  if (!names.has('Cargo.toml') || scope.repository !== ANNEX_REPOSITORY &&
      (!names.has('LICENSE-MIT') || !names.has('LICENSE-APACHE'))) refuse('RTC_RELEASE_SOURCE_CLOSURE');
  for (const [index, name] of value.dependencyLocks.entries()) {
    relativePath(name);
    if (!names.has(name) || !/(?:^|\/)(?:Cargo\.lock|package-lock\.json)$/.test(name) || index > 0 && value.dependencyLocks[index - 1] >= name)
      refuse('RTC_RELEASE_DEPENDENCY_LOCK');
  }
  if (!value.dependencyLocks.includes('Cargo.lock')) refuse('RTC_RELEASE_DEPENDENCY_LOCK');
  for (const [index, link] of value.gitlinks.entries()) {
    if (!exact(link, ['path', 'repository', 'commit', 'tree']) || !gitHash(link.commit) || !gitHash(link.tree) || index > 0 && value.gitlinks[index - 1].path >= link.path)
      refuse('RTC_RELEASE_SOURCE_PIN');
    relativePath(link.path);
    if (!value.files.some(file => file.path.startsWith(link.path + '/'))) refuse('RTC_RELEASE_SOURCE_CLOSURE');
    if (link.repository === 'google/boringssl') {
      if (link.commit !== BORINGSSL_COMMIT || !['rtc-dtls/vendor/boringssl', 'rtc/rtc-dtls/vendor/boringssl'].includes(link.path)) refuse('RTC_RELEASE_PROVIDER_PIN');
    } else if (link.repository !== 'seismicgear/rtc' || scope.packageId !== 'webrtc' || link.path !== 'rtc') refuse('RTC_RELEASE_SOURCE_PIN');
  }
  if (scope.repository === ANNEX_REPOSITORY) {
    validateAnnexSource(value, names);
  } else {
    const providerPath = scope.packageId === 'rtc' ? 'rtc-dtls/vendor/boringssl' : 'rtc/rtc-dtls/vendor/boringssl';
    if (!value.gitlinks.some(link => link.path === providerPath && link.repository === 'google/boringssl') ||
        scope.packageId === 'webrtc' && !value.gitlinks.some(link => link.path === 'rtc' && link.repository === 'seismicgear/rtc')) refuse('RTC_RELEASE_PROVIDER_PIN');
  }
  if (expected && (!exact(expected, ['repository', 'packageVersion']) || expected.repository !== scope.repository || expected.packageVersion !== value.packageVersion))
    refuse('RTC_RELEASE_TARGET_MISMATCH');
  return immutable(JSON.parse(canonicalRecord(value, MAX_MANIFEST_BYTES)));
}
function releaseClaims(read, manifest) {
  // The canonical manifest binds every source, mode, native gitlink and lock.
  // Its digest is signed without inflating the shared 4096-artifact wire limit.
  return { manifestSha256: read.sha256, source: manifest.source,
    artifacts: [{ path: MANIFEST_NAME, sha256: read.sha256, byteLength: read.bytes.length }] };
}
export function inspectSourceRelease(directory, expected, sourceDirectory = path.join(directory, 'source')) {
  directory = path.resolve(directory); sourceDirectory = path.resolve(sourceDirectory);
  ordinary(directory, true); ordinary(sourceDirectory, true);
  const read = readCanonical(path.join(directory, MANIFEST_NAME));
  const manifest = validateSourceManifest(read.value, expected);
  const sidecar = readCanonical(path.join(directory, PROVENANCE_NAME)).value;
  if (!exact(sidecar, ['schema', 'envelope']) || sidecar.schema !== 'ki.rtc.source-provenance.v1') refuse('RTC_RELEASE_SIGNATURES_REQUIRED');
  inspectSourceFiles(sourceDirectory, manifest);
  return { directory, sourceDirectory, manifest, manifestBytes: read.bytes, claims: releaseClaims(read, manifest), envelope: sidecar.envelope };
}
export function inspectSourceFiles(sourceDirectory, manifest) {
  sourceDirectory = path.resolve(sourceDirectory); ordinary(sourceDirectory, true);
  const names = walkFiles(sourceDirectory);
  if (names.length !== manifest.files.length || names.some((name, index) => name !== manifest.files[index].path)) refuse('RTC_RELEASE_UNMANIFESTED_FILE');
  for (const file of manifest.files) {
    const absolute = path.join(sourceDirectory, file.path), actual = digestFile(absolute, file.byteLength);
    if (actual.sha256 !== file.sha256 || actual.byteLength !== file.byteLength ||
        process.platform !== 'win32' && (lstatSync(absolute).mode & 0o777) !== file.mode) refuse('RTC_RELEASE_SOURCE_MISMATCH');
  }
}

function authorityPaths(directory) {
  directory = path.resolve(directory); assertNodeProtectedPath(directory, true);
  return { directory, pins: path.join(directory, 'pins.json'), roots:path.join(directory,'roots.json'), transitions:path.join(directory,'root-transitions'),
    database: path.join(directory, 'release-custody.sqlite'), heads: path.join(directory, 'authority-heads'), releases: path.join(directory,'release-heads') };
}
function authorityPins(files) {
  let pins=readCanonical(files.pins,MAX_MANIFEST_BYTES,true).value;
  validateAuthorityRoots(readCanonical(files.roots,MAX_MANIFEST_BYTES,true).value,pins.rootsSha256);
  scopeFromPins(pins);
  assertNodeProtectedPath(files.transitions,true);
  const names=walkFiles(files.transitions,128);
  if(names.some(name=>!/^[1-9][0-9]{0,15}\.json$/.test(name)))refuse('RTC_RELEASE_ROOT_TRANSITION');
  names.sort((a,b)=>Number(a.slice(0,-5))-Number(b.slice(0,-5)));
  const transitions=[];
  for(const name of names){const record=readCanonical(path.join(files.transitions,name),MAX_MANIFEST_BYTES,true).value,previousPins=pins;
    const next=validateReleaseRootTransition(record,pins);
    if(name!==next.authority.policy.rootEpoch+'.json')refuse('RTC_RELEASE_ROOT_TRANSITION');
    transitions.push({record,previousPins});pins=next.pins;
  }
  return {pins,transitions};
}
function openStore(directory, initialize = false) {
  const files = authorityPaths(directory);
  if (!existsSync(files.database)) {
    if (!initialize) refuse('RTC_RELEASE_CUSTODY_UNINITIALIZED');
    createPrivateFile(files.database, Buffer.alloc(0));
  }
  assertNodeProtectedPath(files.database);
  const db = new DatabaseSync(files.database);
  db.exec('PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF;');
  if (initialize) db.exec('CREATE TABLE IF NOT EXISTS authority (singleton INTEGER PRIMARY KEY CHECK(singleton=1), state TEXT NOT NULL); CREATE TABLE IF NOT EXISTS release_floor (target TEXT PRIMARY KEY, security_epoch INTEGER NOT NULL, sequence TEXT NOT NULL, manifest_sha256 TEXT NOT NULL, envelope_sha256 TEXT NOT NULL, policy TEXT NOT NULL); CREATE TABLE IF NOT EXISTS issuance (identity TEXT PRIMARY KEY, envelope TEXT NOT NULL);');
  return { db, files };
}
function currentAuthority(db, files) {
  const {pins}=authorityPins(files);
  const row = db.prepare('SELECT state FROM authority WHERE singleton=1').get(); if (!row) refuse('RTC_RELEASE_AUTHORITY_REQUIRED');
  const authority = JSON.parse(row.state); validateAuthority(authority, { pins, allowRetired: true, allowExpired: true });
  assertNodeProtectedPath(files.heads, true);
  const heads = walkFiles(files.heads, 4096); let latest = null;
  for (const file of heads) {
    if (!/^[1-9][0-9]{0,15}\.json$/.test(file)) refuse('RTC_RELEASE_HEAD');
    const head = readCanonical(path.join(files.heads, file), MAX_MANIFEST_BYTES, true).value;
    if (!exact(head, ['schema', 'trustEpoch', 'policySha256', 'authoritySha256']) || head.schema !== 'ki.rtc.authority-head.v1' ||
        String(head.trustEpoch) + '.json' !== file || !hashPattern.test(head.policySha256) || !hashPattern.test(head.authoritySha256)) refuse('RTC_RELEASE_HEAD');
    if (!latest || head.trustEpoch > latest.trustEpoch) latest = head;
  }
  if (!latest || latest.trustEpoch !== authority.policy.trustEpoch || latest.policySha256 !== authorityFingerprint(authority.policy) || latest.authoritySha256 !== authorityFingerprint(authority))
    refuse('RTC_RELEASE_CUSTODY_RESTORE_REQUIRED');
  return { authority, pins };
}
function releaseKey(manifest) { return manifest.packageId; }
function verifyAgainstStore(db, files, publication, advance = true, verifiedProof = null) {
  const trusted = currentAuthority(db, files), key = releaseKey(publication.manifest);
  const previous = db.prepare('SELECT security_epoch,sequence,manifest_sha256,envelope_sha256,policy FROM release_floor WHERE target=?').get(key);
  const manifest = publication.manifest;
  const buildValidity = path.join(files.directory, 'build-validity.json');
  if (existsSync(buildValidity)) {
    const lease = readCanonical(buildValidity, 65536, true).value;
    if (!exact(lease, ['schema', 'repository', 'manifestSha256', 'expiresAt']) || lease.schema !== 'ki.annex.build-custody-validity.v1' ||
        lease.repository !== ANNEX_REPOSITORY || manifest.source.repository !== lease.repository || lease.manifestSha256 !== publication.claims.manifestSha256 ||
        !Number.isSafeInteger(lease.expiresAt) || Math.floor(Date.now() / 1000) >= lease.expiresAt) refuse('ANNEX_BUILD_CUSTODY_EXPIRED');
  }
  if (scopeFromPins(trusted.pins).repository !== manifest.source.repository) refuse('RTC_RELEASE_AUTHORITY_SCOPE');
  const releaseHeads = path.join(files.releases,key); let external = null;
  assertNodeProtectedPath(files.releases,true);
  if (existsSync(releaseHeads)) {
    assertNodeProtectedPath(releaseHeads,true);
    for (const file of walkFiles(releaseHeads,4096)) {
      const head = readCanonical(path.join(releaseHeads,file),MAX_MANIFEST_BYTES,true).value;
      if (!exact(head,['schema','target','securityEpoch','sequence','manifestSha256']) || head.schema !== 'ki.rtc.source-head.v1' || head.target !== key ||
          !decimal(head.sequence) || file !== head.sequence+'.json' || !hashPattern.test(head.manifestSha256) || !Number.isSafeInteger(head.securityEpoch) || head.securityEpoch < 1)
        refuse('RTC_RELEASE_HEAD');
      if (!external || BigInt(head.sequence)>BigInt(external.sequence)) external=head;
    }
  } else if (advance) createPrivateDirectory(releaseHeads);
  if (external && (manifest.securityEpoch < external.securityEpoch || BigInt(manifest.releaseSequence) < BigInt(external.sequence) ||
      manifest.releaseSequence === external.sequence && publication.claims.manifestSha256 !== external.manifestSha256)) refuse('RTC_RELEASE_ROLLBACK');
  if (previous && (manifest.securityEpoch < previous.security_epoch || BigInt(manifest.releaseSequence) < BigInt(previous.sequence) ||
      manifest.releaseSequence === previous.sequence && publication.claims.manifestSha256 !== previous.manifest_sha256)) refuse('RTC_RELEASE_ROLLBACK');
  let verified;
  if (verifiedProof) {
    const current=validateAuthority(trusted.authority,{pins:trusted.pins}),statement=publication.envelope.statement;
    if(authorityFingerprint(current.policy)!==verifiedProof.policySha256||statement.authority.policySha256!==verifiedProof.policySha256||
        statement.authority.certificateSha256!==current.certificateSha256||statement.authority.rootsSha256!==trusted.pins.rootsSha256||
        Math.floor(Date.now()/1000)>=statement.expiresAt)refuse('RTC_RELEASE_AUTHORITY_CHANGED');
    verified={policy:current.policy,envelopeSha256:verifiedProof.envelopeSha256};
  } else verified = verifySdkReleaseProvenance(publication.envelope, { ...trusted, expected: publication.claims });
  if (advance) writeNodeAuthorityDocument(path.join(releaseHeads,manifest.releaseSequence+'.json'), { schema:'ki.rtc.source-head.v1',target:key,
    securityEpoch:manifest.securityEpoch,sequence:manifest.releaseSequence,manifestSha256:publication.claims.manifestSha256 });
  if (advance) db.prepare('INSERT INTO release_floor(target,security_epoch,sequence,manifest_sha256,envelope_sha256,policy) VALUES(?,?,?,?,?,?) ON CONFLICT(target) DO UPDATE SET security_epoch=excluded.security_epoch,sequence=excluded.sequence,manifest_sha256=excluded.manifest_sha256,envelope_sha256=excluded.envelope_sha256,policy=excluded.policy')
    .run(key, manifest.securityEpoch, manifest.releaseSequence, publication.claims.manifestSha256, verified.envelopeSha256, canonicalRecord(verified.policy));
  return { trusted, verified };
}
/** The protected authority store and release floor are selected independently of the candidate. */
export function admitSourceRelease({ directory, authorityDirectory, expected, sourceDirectory = path.join(directory, 'source'), approval = null }) {
  if (!exact(expected, ['repository', 'packageVersion'])) refuse('RTC_RELEASE_TARGET_REQUIRED');
  directory = path.resolve(directory); authorityDirectory = path.resolve(authorityDirectory); sourceDirectory = path.resolve(sourceDirectory);
  for (const candidate of [directory, sourceDirectory]) if (contained(candidate, authorityDirectory) || contained(authorityDirectory, candidate)) refuse('RTC_RELEASE_CUSTODY_SEPARATION');
  const publication = inspectSourceRelease(directory, expected, sourceDirectory);
  if (approval !== null && (!exact(approval, ['manifestSha256', 'minimumReleaseSequence', 'minimumSecurityEpoch']) ||
      !hashPattern.test(approval.manifestSha256) || !decimal(approval.minimumReleaseSequence) || !Number.isSafeInteger(approval.minimumSecurityEpoch) ||
      approval.minimumSecurityEpoch < 1 || publication.claims.manifestSha256 !== approval.manifestSha256 ||
      BigInt(publication.manifest.releaseSequence) < BigInt(approval.minimumReleaseSequence) || publication.manifest.securityEpoch < approval.minimumSecurityEpoch))
    refuse('RTC_RELEASE_INDEPENDENT_FLOOR');
  const { db, files } = openStore(authorityDirectory);
  try {
    db.exec('BEGIN IMMEDIATE'); const { verified } = verifyAgainstStore(db, files, publication); db.exec('COMMIT');
    const result = immutable({ schema: 'ki.rtc.source-admission.v1', directory, sourceDirectory, authorityDirectory, expected: { ...expected }, manifest: publication.manifest,
      manifestSha256: publication.claims.manifestSha256, envelopeSha256: verified.envelopeSha256, policySha256: authorityFingerprint(verified.policy) });
    admittedObjects.set(result, publication); return result;
  } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; } finally { db.close(); }
}
export function recheckSourceRelease(admission) {
  const publication = admittedObjects.get(admission); if (!publication) refuse('RTC_RELEASE_ADMISSION_REQUIRED');
  const { db, files } = openStore(admission.authorityDirectory);
  try {
    db.exec('BEGIN IMMEDIATE'); const { verified } = verifyAgainstStore(db, files, publication, false, admission);
    if (verified.envelopeSha256 !== admission.envelopeSha256 || authorityFingerprint(verified.policy) !== admission.policySha256) refuse('RTC_RELEASE_AUTHORITY_CHANGED');
    db.exec('COMMIT');
  } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; } finally { db.close(); }
}

/** Recheck both independent authority and the exact source immediately before a build effect. */
export function recheckSourceFiles(admission) {
  if (!admittedObjects.has(admission)) refuse('RTC_RELEASE_ADMISSION_REQUIRED');
  recheckSourceRelease(admission);
  inspectSourceFiles(admission.sourceDirectory, admission.manifest);
}
/** Owner operation. Public roots are admitted against an independently supplied pin. */
export function initializeReleaseAuthority({ directory, pinsFile, rootsFile, rootsSha256, authorityFile, repository }) {
  const files = authorityPaths(directory), pins = readCanonical(path.resolve(pinsFile), MAX_MANIFEST_BYTES, true).value;
  const roots = readCanonical(path.resolve(rootsFile), MAX_MANIFEST_BYTES, true).value;
  if (pins.rootsSha256 !== rootsSha256 || scopeFromPins(pins).repository !== sourceScope(repository).repository) refuse('RTC_RELEASE_AUTHORITY_SCOPE');
  validateAuthorityRoots(roots, rootsSha256);
  writeNodeAuthorityDocument(files.pins, pins);
  writeNodeAuthorityDocument(files.roots,roots);
  if (!existsSync(files.transitions)) createPrivateDirectory(files.transitions);
  if (!existsSync(files.heads)) createPrivateDirectory(files.heads);
  if (!existsSync(files.releases)) createPrivateDirectory(files.releases);
  const { db } = openStore(directory, true); db.close();
  return installReleaseAuthority({ directory, authorityFile });
}
/** Journals the authenticated policy head before SQL; restore must replay this exact head. */
export function installReleaseAuthority({ directory, authorityFile }) {
  const { db, files } = openStore(directory), next = readCanonical(path.resolve(authorityFile), MAX_MANIFEST_BYTES, true).value;
  try {
    db.exec('BEGIN IMMEDIATE'); const {pins}=authorityPins(files);
    const previousRow = db.prepare('SELECT state FROM authority WHERE singleton=1').get(), previous = previousRow ? JSON.parse(previousRow.state) : null;
    validateAuthority(next, { pins, previousPolicy: previous?.policy, allowRetired: true, allowExpired: true });
    const retained = walkFiles(files.heads, 4096).map(file => readCanonical(path.join(files.heads, file), MAX_MANIFEST_BYTES, true).value);
    if (retained.some(head => head.trustEpoch > next.policy.trustEpoch || head.trustEpoch === next.policy.trustEpoch && head.authoritySha256 !== authorityFingerprint(next)))
      refuse('RTC_RELEASE_AUTHORITY_ROLLBACK');
    writeNodeAuthorityDocument(path.join(files.heads, next.policy.trustEpoch + '.json'), { schema: 'ki.rtc.authority-head.v1', trustEpoch: next.policy.trustEpoch,
      policySha256: authorityFingerprint(next.policy), authoritySha256: authorityFingerprint(next) });
    db.prepare('INSERT INTO authority(singleton,state) VALUES(1,?) ON CONFLICT(singleton) DO UPDATE SET state=excluded.state').run(canonicalRecord(next)); db.exec('COMMIT');
    return { policySha256: authorityFingerprint(next.policy), trustEpoch: next.policy.trustEpoch, retired: next.policy.retired };
  } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; } finally { db.close(); }
}
export function installReleaseRootTransition({directory,transitionFile,expectedTransitionSha256}) {
  if(!hashPattern.test(expectedTransitionSha256))refuse('RTC_RELEASE_ROOT_APPROVAL_PIN');
  const read=readCanonical(path.resolve(transitionFile),MAX_MANIFEST_BYTES,true),record=read.value;
  if(read.sha256!==expectedTransitionSha256)refuse('RTC_RELEASE_ROOT_APPROVAL_PIN');
  const {db,files}=openStore(directory);
  try{
    db.exec('BEGIN IMMEDIATE');const current=authorityPins(files),previousRow=db.prepare('SELECT state FROM authority WHERE singleton=1').get();
    if(!previousRow)refuse('RTC_RELEASE_AUTHORITY_REQUIRED');const previous=JSON.parse(previousRow.state);
    const replay=current.transitions.find(item=>authorityFingerprint(item.record,MAX_MANIFEST_BYTES)===expectedTransitionSha256);
    const accepted=validateReleaseRootTransition(record,replay?replay.previousPins:current.pins);
    if(replay&&current.transitions.at(-1)!==replay)refuse('RTC_RELEASE_ROOT_ROLLBACK');
    if(authorityFingerprint(previous)!==authorityFingerprint(record.previousAuthority)&&authorityFingerprint(previous)!==authorityFingerprint(record.nextAuthority))refuse('RTC_RELEASE_ROOT_PREDECESSOR');
    const next=accepted.authority;
    writeNodeAuthorityDocument(path.join(files.transitions,next.policy.rootEpoch+'.json'),record,{maximumBytes:MAX_MANIFEST_BYTES});
    writeNodeAuthorityDocument(path.join(files.heads,next.policy.trustEpoch+'.json'),{schema:'ki.rtc.authority-head.v1',trustEpoch:next.policy.trustEpoch,
      policySha256:authorityFingerprint(next.policy),authoritySha256:authorityFingerprint(next)});
    db.prepare('UPDATE authority SET state=? WHERE singleton=1').run(canonicalRecord(next));db.exec('COMMIT');
    return {transitionSha256:expectedTransitionSha256,rootEpoch:next.policy.rootEpoch,trustEpoch:next.policy.trustEpoch};
  }catch(error){try{db.exec('ROLLBACK');}catch{}throw error;}finally{db.close();}
}

export async function signSourceRelease({ directory, authorityDirectory, keyFile, unlockFile, expected }) {
  directory = path.resolve(directory); authorityDirectory = path.resolve(authorityDirectory);
  for (const file of [authorityDirectory, path.resolve(keyFile), path.resolve(unlockFile)]) if (contained(directory, file)) refuse('RTC_RELEASE_CUSTODY_SEPARATION');
  const manifestRead = readCanonical(path.join(directory, MANIFEST_NAME)), manifest = validateSourceManifest(manifestRead.value, expected);
  const priorSidecar = existsSync(path.join(directory,PROVENANCE_NAME)) ? readCanonical(path.join(directory,PROVENANCE_NAME)) : null;
  if (priorSidecar && priorSidecar.value?.envelope?.statement?.claims?.manifestSha256 !== manifestRead.sha256) refuse('RTC_RELEASE_IMMUTABLE_CONFLICT');
  inspectSourceFiles(path.join(directory, 'source'), manifest);
  const claims = releaseClaims(manifestRead, manifest);
  const { db, files } = openStore(authorityDirectory);
  try {
    const trusted = currentAuthority(db, files), { grant } = validateAuthority(trusted.authority, { pins: trusted.pins });
    const identity = `${manifestRead.sha256}:${authorityFingerprint(trusted.authority.policy)}`;
    const retained = db.prepare('SELECT envelope FROM issuance WHERE identity=?').get(identity);
    const signer = retained ? null : await loadNodeAuthoritySigner({ ...trusted, keyFile: path.resolve(keyFile), unlockFile: path.resolve(unlockFile) });
    let envelope = retained ? JSON.parse(retained.envelope) : await signSdkReleaseProvenance(claims, { ...trusted, signer, issuedAt: Math.floor(Date.now()/1000), expiresAt: grant.expiresAt });
    db.exec('BEGIN IMMEDIATE');
    verifyAgainstStore(db, files, { directory, manifest, claims, envelope });
    db.prepare('INSERT OR IGNORE INTO issuance(identity,envelope) VALUES(?,?)').run(identity, canonicalRecord(envelope, MAX_MANIFEST_BYTES));
    envelope = JSON.parse(db.prepare('SELECT envelope FROM issuance WHERE identity=?').get(identity).envelope);
    verifyAgainstStore(db, files, { directory, manifest, claims, envelope }); db.exec('COMMIT');
    db.exec('BEGIN IMMEDIATE'); verifyAgainstStore(db,files,{directory,manifest,claims,envelope});
    const file = path.join(directory, PROVENANCE_NAME), bytes = Buffer.from(canonicalRecord({ schema: 'ki.rtc.source-provenance.v1', envelope }, MAX_MANIFEST_BYTES));
    const nextHash=createHash('sha256').update(bytes).digest('hex');
    if (existsSync(file) && readCanonical(file).sha256 === nextHash) { db.exec('COMMIT'); return { manifestSha256:manifestRead.sha256,envelopeSha256:provenanceFingerprint(envelope),releaseSequence:manifest.releaseSequence }; }
    if (priorSidecar ? !existsSync(file) || readCanonical(file).sha256 !== priorSidecar.sha256 : existsSync(file)) refuse('RTC_RELEASE_CONCURRENT_PUBLICATION');
    const temporary=path.join(directory,'.provenance-'+randomUUID()+'.json');
    try { createPrivateFile(temporary,bytes); renameSync(temporary,file); syncDirectory(directory); }
    finally { if (existsSync(temporary)) rmSync(temporary,{force:true}); }
    db.exec('COMMIT');
    return { manifestSha256: manifestRead.sha256, envelopeSha256: provenanceFingerprint(envelope), releaseSequence: manifest.releaseSequence };
  } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; } finally { db.close(); }
}

/** Export only the already admitted public head. Private issuance custody is never serialized. */
export function exportSourceAuthoritySnapshot(admission) {
  const publication = admittedObjects.get(admission);
  if (!publication || admission.manifest.source.repository !== ANNEX_REPOSITORY) refuse('ANNEX_BUILD_ADMISSION_REQUIRED');
  const { db, files } = openStore(admission.authorityDirectory);
  try {
    db.exec('BEGIN IMMEDIATE');
    const { trusted } = verifyAgainstStore(db, files, publication, false, admission);
    const row = db.prepare('SELECT security_epoch,sequence,manifest_sha256,envelope_sha256,policy FROM release_floor WHERE target=?').get(admission.manifest.packageId);
    if (!row) refuse('ANNEX_BUILD_RELEASE_FLOOR');
    const basePins = readCanonical(files.pins, MAX_MANIFEST_BYTES, true).value;
    const roots = readCanonical(files.roots, MAX_MANIFEST_BYTES, true).value;
    const transitions = authorityPins(files).transitions.map(item => item.record);
    const authorityHead = readCanonical(path.join(files.heads, trusted.authority.policy.trustEpoch + '.json'), MAX_MANIFEST_BYTES, true).value;
    const releaseHead = readCanonical(path.join(files.releases, admission.manifest.packageId, row.sequence + '.json'), MAX_MANIFEST_BYTES, true).value;
    const value = { schema: 'ki.annex.public-source-custody.v1', version: 1, repository: ANNEX_REPOSITORY,
      pins: basePins, roots, transitions, authority: trusted.authority, authorityHead, releaseHead,
      releaseFloor: { target: admission.manifest.packageId, securityEpoch: row.security_epoch, sequence: row.sequence,
        manifestSha256: row.manifest_sha256, envelopeSha256: row.envelope_sha256, policy: JSON.parse(row.policy) } };
    const bytes = Buffer.from(canonicalRecord(value, MAX_MANIFEST_BYTES));
    db.exec('COMMIT');
    return { value: immutable(value), bytes, sha256: createHash('sha256').update(bytes).digest('hex') };
  } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; } finally { db.close(); }
}

/** Relocate an independently pinned, public-only build snapshot into fresh custody. */
export function importSourceAuthoritySnapshot({ directory, snapshot, approval }) {
  if (!exact(snapshot, ['schema', 'version', 'repository', 'pins', 'roots', 'transitions', 'authority', 'authorityHead', 'releaseHead', 'releaseFloor']) ||
      snapshot.schema !== 'ki.annex.public-source-custody.v1' || snapshot.version !== 1 || snapshot.repository !== ANNEX_REPOSITORY ||
      !Array.isArray(snapshot.transitions) || snapshot.transitions.length > 128 ||
      !exact(approval, ['manifestSha256', 'minimumReleaseSequence', 'minimumSecurityEpoch']) || !hashPattern.test(approval.manifestSha256) ||
      !decimal(approval.minimumReleaseSequence) || !Number.isSafeInteger(approval.minimumSecurityEpoch) || approval.minimumSecurityEpoch < 1)
    refuse('ANNEX_BUILD_PUBLIC_CUSTODY');
  if (scopeFromPins(snapshot.pins).repository !== ANNEX_REPOSITORY) refuse('ANNEX_BUILD_AUTHORITY_SCOPE');
  validateAuthorityRoots(snapshot.roots, snapshot.pins.rootsSha256);
  let pins = snapshot.pins;
  const transitions = [];
  for (const record of snapshot.transitions) {
    const next = validateReleaseRootTransition(record, pins);
    if (scopeFromPins(next.pins).repository !== ANNEX_REPOSITORY) refuse('ANNEX_BUILD_AUTHORITY_SCOPE');
    transitions.push({ name: next.authority.policy.rootEpoch + '.json', record }); pins = next.pins;
  }
  const accepted = validateAuthority(snapshot.authority, { pins });
  const head = snapshot.authorityHead, floor = snapshot.releaseFloor, release = snapshot.releaseHead;
  if (!exact(head, ['schema', 'trustEpoch', 'policySha256', 'authoritySha256']) || head.schema !== 'ki.rtc.authority-head.v1' ||
      head.trustEpoch !== accepted.policy.trustEpoch || head.policySha256 !== authorityFingerprint(accepted.policy) ||
      head.authoritySha256 !== authorityFingerprint(snapshot.authority) ||
      !exact(floor, ['target', 'securityEpoch', 'sequence', 'manifestSha256', 'envelopeSha256', 'policy']) || floor.target !== 'annex' ||
      !decimal(floor.sequence) || !Number.isSafeInteger(floor.securityEpoch) || floor.securityEpoch < approval.minimumSecurityEpoch ||
      BigInt(floor.sequence) < BigInt(approval.minimumReleaseSequence) || floor.manifestSha256 !== approval.manifestSha256 ||
      !hashPattern.test(floor.envelopeSha256) || authorityFingerprint(floor.policy) !== head.policySha256 ||
      !exact(release, ['schema', 'target', 'securityEpoch', 'sequence', 'manifestSha256']) || release.schema !== 'ki.rtc.source-head.v1' ||
      release.target !== floor.target || release.securityEpoch !== floor.securityEpoch || release.sequence !== floor.sequence || release.manifestSha256 !== floor.manifestSha256)
    refuse('ANNEX_BUILD_PUBLIC_FLOOR');
  directory = path.resolve(directory);
  if (existsSync(directory)) refuse('ANNEX_BUILD_CUSTODY_EXISTS');
  assertNodeProtectedPath(path.dirname(directory), true); createPrivateDirectory(directory);
  const files = authorityPaths(directory);
  createPrivateFile(files.pins, Buffer.from(canonicalRecord(snapshot.pins, MAX_MANIFEST_BYTES)));
  createPrivateFile(files.roots, Buffer.from(canonicalRecord(snapshot.roots, MAX_MANIFEST_BYTES)));
  createPrivateDirectory(files.transitions); createPrivateDirectory(files.heads); createPrivateDirectory(files.releases);
  createPrivateDirectory(path.join(files.releases, floor.target));
  for (const entry of transitions) createPrivateFile(path.join(files.transitions, entry.name), Buffer.from(canonicalRecord(entry.record, MAX_MANIFEST_BYTES)));
  createPrivateFile(path.join(files.heads, head.trustEpoch + '.json'), Buffer.from(canonicalRecord(head, MAX_MANIFEST_BYTES)));
  createPrivateFile(path.join(files.releases, floor.target, floor.sequence + '.json'), Buffer.from(canonicalRecord(release, MAX_MANIFEST_BYTES)));
  const { db } = openStore(directory, true);
  try {
    db.exec('BEGIN IMMEDIATE');
    db.prepare('INSERT INTO authority(singleton,state) VALUES(1,?)').run(canonicalRecord(snapshot.authority, MAX_MANIFEST_BYTES));
    db.prepare('INSERT INTO release_floor(target,security_epoch,sequence,manifest_sha256,envelope_sha256,policy) VALUES(?,?,?,?,?,?)')
      .run(floor.target, floor.securityEpoch, floor.sequence, floor.manifestSha256, floor.envelopeSha256, canonicalRecord(floor.policy));
    currentAuthority(db, files); db.exec('COMMIT');
  } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; } finally { db.close(); }
  return { directory, manifestSha256: floor.manifestSha256, trustEpoch: head.trustEpoch };
}
