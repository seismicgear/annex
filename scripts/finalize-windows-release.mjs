#!/usr/bin/env node
// Publish only previously installed, source-bound Windows bytes. No native build
// or signing authority exists here; GITHUB_TOKEN avoids recursive tag builds.
import assert from 'node:assert/strict';
import { hybridFetch, downloadHybrid } from './release-hybrid-http.mjs';
import fs from 'node:fs/promises';
import {createReadStream} from 'node:fs';
import {createHash} from 'node:crypto';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {verifyUpdaterSignature} from './stage-desktop-release.mjs';
import {validateInventory} from './array-release.mjs';
import {uploadReleaseDraft} from './upload-release-draft.mjs';
import {checkReleaseWriteEligibility} from './check-release-write-eligibility.mjs';

const repository = 'seismicgear/annex';
const installers = ['annex-desktop-windows-x86_64.exe', 'annex-desktop-windows-x86_64.msi'];
const hash = async file => {
  const value = createHash('sha256');
  for await (const bytes of createReadStream(file)) value.update(bytes);
  return value.digest('hex');
};

export async function prepareWindowsRelease({directory, output, source, publicKey, acquisition}) {
  assert.match(source, /^[a-f0-9]{40}$/);
  assert.equal(acquisition.repository, repository);
  assert.equal(acquisition.sourceCommit, source);
  assert.match(String(acquisition.candidateRun), /^[1-9][0-9]*$/);
  assert.match(String(acquisition.sourceDraftId), /^[1-9][0-9]*$/);
  assert.equal(typeof acquisition.windowsPublisherUnsigned, 'boolean');
  assert.deepEqual(acquisition.nativeInstallerKinds, ['nsis', 'msi']);
  assert.equal(acquisition.artifactDigestVerified, true);
  assert.equal(acquisition.allFilesChecksumVerified, true);
  assert.equal(acquisition.sourceDraftMatched, true);
  const names = (await fs.readdir(directory)).sort();
  assert(!names.includes('latest.json'), 'A Windows-only release cannot replace the shared updater feed');
  const sums = new Map();
  for (const line of (await fs.readFile(path.join(directory, 'SHA256SUMS'), 'utf8')).trim().split(/\r?\n/)) {
    const match = /^([a-f0-9]{64})  ([A-Za-z0-9_.+-]+)$/.exec(line);
    assert(match && !sums.has(match[2]), 'Malformed or duplicate checksum');
    sums.set(match[2], match[1]);
  }
  assert.deepEqual([...sums.keys()].sort(), names.filter(name => name !== 'SHA256SUMS'));
  assert.deepEqual(acquisition.sourceDraftAssets.map(asset => asset.name).sort(), names);
  const original = new Map();
  for (const name of names) {
    assert.match(name, /^[A-Za-z0-9_.+-]+$/);
    const file = path.join(directory, name), stat = await fs.lstat(file);
    assert(stat.isFile() && !stat.isSymbolicLink() && stat.size > 0);
    const sha256 = await hash(file);
    if (name !== 'SHA256SUMS') assert.equal(sha256, sums.get(name), 'Changed candidate: ' + name);
    const asset = acquisition.sourceDraftAssets.find(row => row.name === name);
    assert.equal(asset.state, 'uploaded'); assert.equal(asset.size, stat.size);
    assert.equal(asset.digest, 'sha256:' + sha256);
    original.set(name, {size: stat.size, sha256});
  }
  const catalog = JSON.parse(await fs.readFile(path.join(directory, 'downloads.json'), 'utf8'));
  assert.equal(catalog.sourceCommit, source); assert.equal(catalog.tag, 'dry-run-' + source);
  assert.equal(catalog.releaseScope, 'windows'); assert.equal(catalog.unsignedDryRun, false);
  assert.match(catalog.version, /^\d+\.\d+\.\d+$/);
  assert.deepEqual(Object.keys(catalog.platforms), ['windows-x86_64']);
  const download = catalog.platforms['windows-x86_64'];
  assert.equal(download.name, installers[0]);
  assert.equal(download.url, 'https://github.com/' + repository + '/releases/download/' + catalog.tag + '/' + installers[0]);
  assert.equal(download.sha256, original.get(installers[0])?.sha256);
  assert.equal(download.size, original.get(installers[0])?.size);
  const inventory = validateInventory(JSON.parse(await fs.readFile(path.join(directory,
    'array-installation-windows-x86_64.json'), 'utf8')), {sourceCommit: source, releaseVersion: catalog.version});
  assert.equal(inventory.platform, 'win32'); assert.equal(inventory.arch, 'x64');
  assert.deepEqual(inventory.artifacts.map(row => row.name).sort(), installers.slice().sort());
  for (const installer of installers) {
    const entry = inventory.artifacts.find(row => row.name === installer);
    assert.equal(entry.sha256, original.get(installer)?.sha256);
    assert.equal(entry.size, original.get(installer)?.size);
    await verifyUpdaterSignature(path.join(directory, installer),
      await fs.readFile(path.join(directory, installer + '.sig'), 'utf8'), publicKey);
  }
  await fs.mkdir(output, {recursive: true});
  assert.equal((await fs.readdir(output)).length, 0, 'Final assembly must be empty');
  for (const name of names) await fs.copyFile(path.join(directory, name), path.join(output, name));
  const tag = 'v' + catalog.version;
  catalog.tag = tag;
  catalog.platforms['windows-x86_64'].url =
    'https://github.com/' + repository + '/releases/download/' + tag + '/' + installers[0];
  await fs.writeFile(path.join(output, 'downloads.json'), JSON.stringify(catalog, null, 2) + '\n');
  const checksums = [];
  for (const name of names.filter(name => name !== 'SHA256SUMS')) {
    const sha256 = await hash(path.join(output, name));
    if (name !== 'downloads.json') assert.equal(sha256, original.get(name).sha256, 'Native bytes must not change');
    checksums.push(sha256 + '  ' + name);
  }
  await fs.writeFile(path.join(output, 'SHA256SUMS'), checksums.join('\n') + '\n');
  return {repository, source, version: catalog.version, tag, installers: installers.map(name =>
    ({name, ...original.get(name)})), originalAssets: acquisition.sourceDraftAssets};
}

export async function finalizeWindowsRelease({directory, output, source, publicKey, acquisition,
  notes, finalNotes, token, harnessCommit, publish = false, fetchImpl = hybridFetch,
  uploadImpl = uploadReleaseDraft}) {
  assert.equal(typeof publish, 'boolean');
  assert.match(harnessCommit, /^[a-f0-9]{40}$/);
  assert(typeof token === 'string' && token.trim());
  const prepared = await prepareWindowsRelease({directory, output, source, publicKey, acquisition});
  const base = 'https://api.github.com/repos/' + repository;
  async function request(route, options = {}) {
    const response = await fetchImpl(base + route, {...options, redirect: 'error',
      signal: AbortSignal.timeout(30_000), headers: {Accept: 'application/vnd.github+json',
        Authorization: 'Bearer ' + token, 'X-GitHub-Api-Version': '2022-11-28',
        'Content-Type': 'application/json', ...options.headers}});
    if (options.absent && response.status === 404) return null;
    assert(response.ok, 'GitHub request failed: ' + response.status);
    return response.json();
  }
  async function sourceDraft() {
    const draft = await request('/releases/' + acquisition.sourceDraftId);
    assert.equal(String(draft.id), String(acquisition.sourceDraftId));
    assert.equal(draft.draft, true); assert.equal(draft.published_at, null);
    assert.equal(draft.target_commitish, source); assert.equal(draft.tag_name, 'dry-run-' + source);
    const assets = draft.assets.map(({id, name, size, digest, state}) => ({id, name, size, digest, state}));
    const expected = acquisition.sourceDraftAssets.map(({id, name, size, digest, state}) => ({id, name, size, digest, state}));
    assert.deepEqual(assets.sort((a, b) => a.name.localeCompare(b.name)),
      expected.sort((a, b) => a.name.localeCompare(b.name)), 'Source draft changed');
  }
  async function inMain(commit) {
    const comparison = await request('/compare/' + commit + '...main');
    return comparison.merge_base_commit?.sha === commit &&
      ['ahead', 'identical'].includes(comparison.status);
  }
  async function checkTag(required = false) {
    const ref = await request('/git/ref/tags/' + prepared.tag, {absent: !required});
    if (!ref) return;
    let object = ref.object;
    for (let depth = 0; object.type === 'tag' && depth < 5; depth++)
      object = (await request('/git/tags/' + object.sha)).object;
    assert.equal(object.type, 'commit'); assert.equal(object.sha, source, 'Release tag source differs');
  }
  await sourceDraft();
  const config = await request('/contents/crates/annex-desktop/tauri.conf.json?ref=' + source);
  assert.equal(config.encoding, 'base64');
  assert.equal(JSON.parse(Buffer.from(config.content, 'base64').toString('utf8')).version, prepared.version);
  await checkTag();
  const existing = await request('/releases/tags/' + prepared.tag, {absent: true});
  const alreadyPublished = existing && existing.draft === false && existing.published_at;
  if (!alreadyPublished)
    await checkReleaseWriteEligibility({repository, tag: prepared.tag, commit: source, token, fetchImpl});
  const sourceInMain = await inMain(source);
  const harnessInMain = harnessCommit === source ? sourceInMain : await inMain(harnessCommit);
  const latest = await request('/releases/latest');
  const receipt = {repository, sourceCommit: source, candidateRun: acquisition.candidateRun,
    sourceDraftId: acquisition.sourceDraftId, assemblyArtifactId: acquisition.artifact.id,
    assemblyArtifactDigest: acquisition.artifact.digest, tag: prepared.tag,
    sourceInMain, harnessInMain, windowsPublisherUnsigned: acquisition.windowsPublisherUnsigned,
    installers: prepared.installers, makeLatest: false, published: false, dryRun: !publish};
  await fs.writeFile(finalNotes, (await fs.readFile(notes, 'utf8')).trim() +
    '\n\nWindows x64 only. The shared updater feed is unchanged.\n' +
    (acquisition.windowsPublisherUnsigned
      ? '\nThese Windows installers are unsigned (no Authenticode publisher signature). Tauri updater signatures authenticate payload bytes separately and do not confer OS publisher trust.\n'
      : '\nWindows publisher signatures were verified by the original native build.\n'));
  if (!publish && !alreadyPublished) return receipt;
  assert(sourceInMain && harnessInMain, 'Source and finalizer must be consolidated into main before publication');
  let released = existing;
  if (!alreadyPublished) {
  const uploaded = await uploadImpl({repository, tag: prepared.tag, commit: source, token,
    directory: output, notes: finalNotes, fetchImpl});
  assert.equal(uploaded.draft, true); assert.equal(uploaded.published, false);
  assert(Number.isSafeInteger(uploaded.releaseId));
  // Recheck current authority/evidence immediately before the publication effect.
  await sourceDraft(); await checkTag();
  assert(await inMain(source) && await inMain(harnessCommit), 'Main ancestry changed');
  const current = await request('/releases/' + uploaded.releaseId);
  assert.equal(current.draft, true); assert.equal(current.published_at, null);
  assert.equal(current.target_commitish, source); assert.equal(current.tag_name, prepared.tag);
  assert.deepEqual(current.assets.map(({id, name, size, digest}) => ({id, name, size, digest})).sort((a, b) => a.name.localeCompare(b.name)),
    uploaded.assets.slice().sort((a, b) => a.name.localeCompare(b.name)));
  released = await request('/releases/' + uploaded.releaseId, {method: 'PATCH',
    body: JSON.stringify({draft: false, prerelease: false, make_latest: 'false'})});
  assert.equal(released.id, uploaded.releaseId); assert.equal(released.draft, false);
  assert.equal(released.tag_name, prepared.tag); assert.equal(released.target_commitish, source);
  assert(released.published_at);
  }
  // Network interruption after publication is resumed by exact readback only.
  // An already published release is never patched, overwritten or republished.
  assert.equal(released.tag_name, prepared.tag); assert.equal(released.target_commitish, source);
  assert.equal(released.draft, false); assert.equal(released.prerelease, false); assert(released.published_at);
  assert.equal(released.body, await fs.readFile(finalNotes, 'utf8'), 'Published release notes differ');
  const finalNames = (await fs.readdir(output)).sort();
  assert.deepEqual(released.assets.map(asset => asset.name).sort(), finalNames);
  for (const asset of released.assets) {
    const file = path.join(output, asset.name);
    assert.equal(asset.state, 'uploaded');
    assert.equal(asset.size, (await fs.stat(file)).size);
    assert.equal(asset.digest, 'sha256:' + await hash(file), 'Published asset differs');
  }
  await checkTag(true);
  assert.equal((await request('/releases/latest')).id, latest.id, 'The shared latest release changed');
  const downloads = [];
  for (const installer of prepared.installers) {
    const url = 'https://github.com/' + repository + '/releases/download/' + prepared.tag + '/' + installer.name;
    let size;
    if(fetchImpl===hybridFetch){
      const directory=await fs.mkdtemp(path.join(path.dirname(path.resolve(output)),'.annex-download-'));
      try{
        const result=await downloadHybrid(url,{destination:path.join(directory,installer.name),
          expectedSha256:installer.sha256,maximumBytes:installer.size,timeoutMs:900_000,maximumRedirects:3});
        size=result.bytes;assert.equal(result.sha256,installer.sha256);
      }finally{await fs.rm(directory,{recursive:true,force:true});}
    }else{
      const response=await fetchImpl(url,{redirect:'follow',signal:AbortSignal.timeout(900_000)});
      assert(response.ok&&response.body,'Anonymous installer download failed');
      const sha=createHash('sha256');size=0;
      for await(const bytes of response.body){size+=bytes.length;assert(size<=installer.size);sha.update(bytes);}
      assert.equal(sha.digest('hex'),installer.sha256);
    }
    assert.equal(size,installer.size);
    downloads.push({url, sha256: installer.sha256, bytes: size, authenticated: false});
  }
  return {...receipt, releaseId: released.id, published: true, publishedAt: released.published_at,
    downloadVerification: downloads, sharedLatestReleaseId: latest.id,
    reusedPublishedRelease: Boolean(alreadyPublished), publishedByThisRun: !alreadyPublished};
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    assert.equal(process.env.GITHUB_REPOSITORY, repository);
    assert.equal(process.env.GITHUB_EVENT_NAME, 'workflow_dispatch');
    assert(['true', 'false'].includes(process.env.ANNEX_FINALIZE_PUBLISH));
    const receipt = await finalizeWindowsRelease({directory: 'release-assets', output: 'final-release-assets',
      source: process.env.SUBJECT_COMMIT, publicKey: process.env.TAURI_SIGNING_PUBLIC_KEY,
      acquisition: JSON.parse(await fs.readFile('windows-release-acquisition.json', 'utf8')),
      notes: 'RELEASE_NOTES.md', finalNotes: 'FINAL_RELEASE_NOTES.md', token: process.env.GH_TOKEN,
      harnessCommit: process.env.GITHUB_SHA, publish: process.env.ANNEX_FINALIZE_PUBLISH === 'true'});
    await fs.writeFile('windows-release-finalization.json', JSON.stringify(receipt, null, 2) + '\n');
    console.log(JSON.stringify(receipt, null, 2));
  } catch (error) {
    console.error('[windows-release-finalization] ' + error.message); process.exitCode = 1;
  }
}
