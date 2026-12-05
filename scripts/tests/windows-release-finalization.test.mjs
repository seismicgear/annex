import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, mkdir, readFile, writeFile, readdir, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash, generateKeyPairSync, randomBytes, sign} from 'node:crypto';
import {stageRelease} from '../stage-desktop-release.mjs';
import {captureInventory} from '../array-release.mjs';
import {prepareWindowsRelease, finalizeWindowsRelease} from '../finalize-windows-release.mjs';

const source = 'a'.repeat(40), repository = 'seismicgear/annex';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
function signer() {
  const {publicKey, privateKey} = generateKeyPairSync('ed25519'), id = randomBytes(8);
  const raw = publicKey.export({type: 'spki', format: 'der'}).subarray(-32);
  return {key: Buffer.from('untrusted comment: component fixture\n' +
    Buffer.concat([Buffer.from('Ed'), id, raw]).toString('base64') + '\n').toString('base64'),
  signature(bytes) {
    const value = sign(null, createHash('blake2b512').update(bytes).digest(), privateKey);
    const comment = 'timestamp:1\tfile:fixture';
    const global = sign(null, Buffer.concat([value, Buffer.from(comment)]), privateKey);
    return Buffer.from('untrusted comment: component fixture\n' +
      Buffer.concat([Buffer.from('ED'), id, value]).toString('base64') +
      '\ntrusted comment: ' + comment + '\n' + global.toString('base64') + '\n').toString('base64');
  }};
}
async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'annex-windows-finalizer-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const artifacts = join(root, 'artifacts'), bundle = join(artifacts, 'annex-windows-x86_64');
  const key = signer();
  for (const filename of ['nsis/Annex_0.1.3_x64-setup.exe', 'msi/Annex_0.1.3_x64_en-US.msi']) {
    const file = join(bundle, filename);
    await mkdir(join(file, '..'), {recursive: true});
    const bytes = Buffer.from('COMPONENT FIXTURE, NOT AN INSTALLER: ' + filename);
    await writeFile(file, bytes); await writeFile(file + '.sig', key.signature(bytes));
  }
  const inventory = await captureInventory({bundle, platform: 'win32', arch: 'x64',
    releaseVersion: '0.1.3', sourceCommit: source,
    readPackagedExecutable: async (_file, kind) => ({sha256: digest(kind), size: 100})});
  await writeFile(join(bundle, 'array-installation.json'), JSON.stringify(inventory));
  const directory = join(root, 'candidate');
  await stageRelease({artifacts, output: directory, version: '0.1.3', tag: 'dry-run-' + source,
    publicKey: key.key, sourceCommit: source, windowsOnly: true, requireArrayMetadata: true});
  const assets = [];
  for (const name of (await readdir(directory)).sort()) {
    const bytes = await readFile(join(directory, name));
    assets.push({id: assets.length + 1, name, size: bytes.length, digest: 'sha256:' + digest(bytes), state: 'uploaded'});
  }
  const acquisition = {repository, sourceCommit: source, candidateRun: '123', sourceDraftId: '77',
    sourceDraftAssets: assets, artifact: {id: 9, digest: 'sha256:' + 'b'.repeat(64)},
    windowsPublisherUnsigned: true, nativeInstallerKinds: ['nsis', 'msi'],
    artifactDigestVerified: true, allFilesChecksumVerified: true, sourceDraftMatched: true};
  const notes = join(root, 'NOTES.md'); await writeFile(notes, 'Annex 0.1.3\n');
  return {root, options: {directory, output: join(root, 'final'), source, publicKey: key.key, acquisition,
    notes, finalNotes: join(root, 'FINAL_NOTES.md'), token: 'fixture-token', harnessCommit: source}};
}
function service(f, {inMain = true, wrongTag = false} = {}) {
  let final = null, writes = 0, uploads = 0, corruptDownload = false;
  const draft = {id: 77, draft: true, published_at: null, target_commitish: source,
    tag_name: 'dry-run-' + source, assets: f.options.acquisition.sourceDraftAssets};
  const response = (value, status = 200) => new Response(JSON.stringify(value), {status});
  async function fetchImpl(url, options = {}) {
    if (url.startsWith('https://github.com/' + repository + '/releases/download/')) {
      assert.equal(options.headers, undefined, 'Public verification must send no credential');
      const name = url.split('/').at(-1);
      return new Response(corruptDownload ? Buffer.from('corrupt download') :
        await readFile(join(f.options.directory, name)));
    }
    const route = url.replace('https://api.github.com/repos/' + repository, '');
    if (route === '') return response({full_name: repository});
    if (route === '/releases/77') return response(draft);
    if (route.startsWith('/contents/')) return response({encoding: 'base64',
      content: Buffer.from(JSON.stringify({version: '0.1.3'})).toString('base64')});
    if (route.startsWith('/compare/')) return response({status: inMain ? 'ahead' : 'diverged',
      merge_base_commit: {sha: inMain ? source : 'c'.repeat(40)}});
    if (route === '/git/ref/tags/v0.1.3') return final?.published_at || wrongTag
      ? response({object: {type: 'commit', sha: wrongTag ? 'd'.repeat(40) : source}}) : response({}, 404);
    if (route === '/releases/latest') return response({id: 12});
    if (route === '/releases/tags/v0.1.3') return final ? response(final) : response({}, 404);
    if (route === '/releases?per_page=100&page=1') return response(final ? [draft, final] : [draft]);
    if (route === '/releases/88') {
      if (options.method === 'PATCH') {
        writes++;
        assert.deepEqual(JSON.parse(options.body), {draft: false, prerelease: false, make_latest: 'false'});
        final = {...final, draft: false, prerelease: false, published_at: '2026-12-02T00:00:00Z'};
      }
      return response(final);
    }
    throw new Error('Unexpected request: ' + route);
  }
  async function uploadImpl({directory, notes, ...args}) {
    uploads++;
    assert.equal(args.commit, source); assert.equal(args.tag, 'v0.1.3');
    const assets = [];
    for (const name of (await readdir(directory)).sort()) {
      const bytes = await readFile(join(directory, name));
      assets.push({id: 100 + assets.length, name, size: bytes.length,
        digest: 'sha256:' + digest(bytes), state: 'uploaded'});
    }
    final = {id: 88, draft: true, prerelease: false, published_at: null, target_commitish: source,
      tag_name: 'v0.1.3', body: await readFile(notes, 'utf8'), assets};
    return {draft: true, published: false, releaseId: 88,
      assets: assets.map(({id, name, size, digest}) => ({id, name, size, digest}))};
  }
  return {fetchImpl, uploadImpl, draft,
    get writes() { return writes; }, get uploads() { return uploads; }, get final() { return final; },
    set corruptDownload(value) { corruptDownload = value; }};
}

test('retargets only download metadata and checksums; signed installer bytes remain exact', async t => {
  const f = await fixture(t);
  const result = await prepareWindowsRelease(f.options);
  assert.equal(result.tag, 'v0.1.3');
  const names = await readdir(f.options.output);
  assert(!names.includes('latest.json'));
  for (const name of names.filter(name => !['downloads.json', 'SHA256SUMS'].includes(name)))
    assert.deepEqual(await readFile(join(f.options.output, name)), await readFile(join(f.options.directory, name)));
  const catalog = JSON.parse(await readFile(join(f.options.output, 'downloads.json')));
  assert.equal(catalog.sourceCommit, source);
  assert.equal(catalog.tag, 'v0.1.3');
  assert.match(catalog.platforms['windows-x86_64'].url, /\/v0.1.3\//);
});

test('refuses changed installer bytes and the wrong updater verification key', async t => {
  const f = await fixture(t);
  await writeFile(join(f.options.directory, 'annex-desktop-windows-x86_64.exe'), 'changed');
  await assert.rejects(prepareWindowsRelease(f.options));
  const g = await fixture(t);
  await assert.rejects(prepareWindowsRelease({...g.options, publicKey: signer().key}), /key does not match/);
});

test('validation-only finalization never uploads or publishes before main promotion', async t => {
  const f = await fixture(t), api = service(f, {inMain: false});
  const receipt = await finalizeWindowsRelease({...f.options, ...api});
  assert.equal(receipt.published, false); assert.equal(receipt.sourceInMain, false);
  assert.equal(api.uploads, 0); assert.equal(api.writes, 0);
});

test('publication requires main ancestry before any write', async t => {
  const f = await fixture(t), api = service(f, {inMain: false});
  await assert.rejects(finalizeWindowsRelease({...f.options, ...api, publish: true}), /main before publication/);
  assert.equal(api.uploads, 0); assert.equal(api.writes, 0);
});

test('publishes once with make_latest=false and verifies anonymous installer bytes', async t => {
  const f = await fixture(t), api = service(f);
  const receipt = await finalizeWindowsRelease({...f.options, ...api, publish: true});
  assert.equal(receipt.published, true); assert.equal(receipt.publishedByThisRun, true);
  assert.equal(receipt.downloadVerification.length, 2);
  assert.equal(api.uploads, 1); assert.equal(api.writes, 1);
  assert.match(api.final.body, /unsigned \(no Authenticode/);
  const resumed = await finalizeWindowsRelease({...f.options, ...api,
    output: join(f.root, 'resumed'), publish: true});
  assert.equal(resumed.reusedPublishedRelease, true);
  assert.equal(resumed.publishedByThisRun, false);
  assert.equal(api.uploads, 1); assert.equal(api.writes, 1);
});

test('interrupted post-publication download verification resumes without any new effect', async t => {
  const f = await fixture(t), api = service(f);
  api.corruptDownload = true;
  await assert.rejects(finalizeWindowsRelease({...f.options, ...api, publish: true}));
  assert.equal(api.writes, 1);
  api.corruptDownload = false;
  const receipt = await finalizeWindowsRelease({...f.options, ...api,
    output: join(f.root, 'retry'), publish: true});
  assert.equal(receipt.reusedPublishedRelease, true);
  assert.equal(api.uploads, 1); assert.equal(api.writes, 1);
});

test('mismatched existing tag and changed source draft are rejected before effects', async t => {
  const f = await fixture(t), api = service(f, {wrongTag: true});
  await assert.rejects(finalizeWindowsRelease({...f.options, ...api, publish: true}), /tag source differs/);
  assert.equal(api.uploads, 0); assert.equal(api.writes, 0);
  const g = await fixture(t), other = service(g);
  other.draft.target_commitish = 'c'.repeat(40);
  await assert.rejects(finalizeWindowsRelease({...g.options, ...other, publish: true}));
  assert.equal(other.uploads, 0);
});

test('a published asset mismatch cannot be overwritten on recovery', async t => {
  const f = await fixture(t), api = service(f);
  await finalizeWindowsRelease({...f.options, ...api, publish: true});
  api.final.assets[0].digest = 'sha256:' + '0'.repeat(64);
  await assert.rejects(finalizeWindowsRelease({...f.options, ...api,
    output: join(f.root, 'changed-final'), publish: true}), /Published asset differs/);
  assert.equal(api.uploads, 1); assert.equal(api.writes, 1);
});
