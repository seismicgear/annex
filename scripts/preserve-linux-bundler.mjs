import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
const repository = 'seismicgear/annex';
const upstream = 'linuxdeploy/linuxdeploy-plugin-appimage';
const source = '536b068787179ea901964bd7dabc7bf61e4941c3';
const digest = '31e9f25d8f6169cd27cf443facf36232f95a47dd890b007adcda375cacc1b098';
const assetId = 817812036;
const size = 16529912;
const name = 'linuxdeploy-plugin-appimage-x86_64.AppImage';
const tag = 'tools-linuxdeploy-appimage-20261201';
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
if (process.env.GITHUB_REPOSITORY !== repository ||
    process.env.GITHUB_REF !== 'refs/heads/release/tooling-custody' ||
    !/^[a-f0-9]{40}$/.test(process.env.GITHUB_SHA ?? '') ||
    process.env.GITHUB_EVENT_NAME !== 'push' || !process.env.GH_TOKEN) throw new Error('Unexpected custody source event');
const intent = JSON.parse(await fs.readFile('.github/release-requests/linux-bundler-custody.json', 'utf8'));
if (JSON.stringify(intent) !== JSON.stringify({
  schemaVersion: 1, id: 'linuxdeploy-appimage-20261201', upstreamAsset: assetId, sha256: digest,
})) throw new Error('Custody request differs from reviewed dependency');
const api = async url => {
  const response = await fetch(url, { headers: { Accept: 'application/vnd.github+json', Authorization: 'Bearer ' + process.env.GH_TOKEN }, redirect: 'error', signal: AbortSignal.timeout(30000) });
  if (!response.ok) throw new Error('Upstream metadata HTTP ' + response.status);
  return response.json();
};
const meta = await api('https://api.github.com/repos/' + upstream + '/releases/assets/' + assetId);
const run = await api('https://api.github.com/repos/' + upstream + '/actions/runs/46669275166');
if (meta.id !== assetId || meta.name !== name || meta.size !== size || meta.digest !== 'sha256:' + digest ||
    run.head_sha !== source || run.conclusion !== 'success') throw new Error('Upstream provenance changed');
const root = path.join(process.env.RUNNER_TEMP, 'annex-tool-custody');
await fs.mkdir(root); // A repeated job gets a fresh runner; never overwrite existing custody bytes.
const binary = path.join(root, name);
execFileSync('curl', ['--fail', '--location', '--retry', '3', '--max-time', '120',
  '--proto', '=https', '--proto-redir', '=https',
  'https://github.com/' + upstream + '/releases/download/continuous/' + name,
  '--output', binary], { stdio: ['ignore', 'ignore', 'inherit'] });
const bytes = await fs.readFile(binary);
if (bytes.length !== size || hash(bytes) !== digest) throw new Error('Upstream binary integrity mismatch');
const license = await fs.readFile('tools/linuxdeploy-appimage-LICENSE.txt');
if (hash(license) !== '3a942a4c2ae542c0b6f500b4922f063388f71e8fa9a5c0055f0720d7031a243e') throw new Error('Reviewed upstream license changed');
await fs.writeFile(path.join(root, 'LICENSE.txt'), license);
const sourceName = 'linuxdeploy-plugin-appimage-' + source + '.tar.gz';
execFileSync('curl', ['--fail', '--location', '--retry', '3', '--max-time', '120',
  '--proto', '=https', '--proto-redir', '=https',
  'https://github.com/' + upstream + '/archive/' + source + '.tar.gz',
  '--output', path.join(root, sourceName)], { stdio: ['ignore', 'ignore', 'inherit'] });
const sourceBytes = await fs.readFile(path.join(root, sourceName));
if (sourceBytes.length < 1000 || sourceBytes.length > 20000000 ||
    sourceBytes[0] !== 0x1f || sourceBytes[1] !== 0x8b) throw new Error('Unexpected upstream source archive');
const provenance = { schemaVersion: 1, purpose: 'Build-only dependency custody; not an Annex application release',
  upstreamRepository: upstream, upstreamSourceCommit: source, upstreamRun: run.html_url,
  upstreamAssetId: assetId, binary: { name, bytes: size, sha256: digest },
  sourceArchive: { name: sourceName, bytes: sourceBytes.length, sha256: hash(sourceBytes) },
  license: { name: 'LICENSE.txt', sha256: hash(license) },
  custodyCommit: process.env.GITHUB_SHA, custodyRun: process.env.GITHUB_RUN_ID };
await fs.writeFile(path.join(root, 'provenance.json'), JSON.stringify(provenance, null, 2) + '\n');
const checks = [name, sourceName, 'LICENSE.txt', 'provenance.json'];
await fs.writeFile(path.join(root, 'SHA256SUMS'), (await Promise.all(checks.map(async file =>
  hash(await fs.readFile(path.join(root, file))) + '  ' + file))).join('\n') + '\n');
const notes = path.join(root, 'notes.md');
await fs.writeFile(notes, 'Reviewed build-only dependency mirror. This is not an Annex installer.\n\n' +
  'Exact upstream source: https://github.com/' + upstream + '/commit/' + source + '\n' +
  'Official build: ' + run.html_url + '\n' +
  'The AppImage bytes match upstream published SHA-256 ' + digest + '.\n' +
  'Source archive, upstream license, provenance and checksums are included. Never replace these assets.\n');
const args = ['release', 'create', tag, ...[...checks, 'SHA256SUMS'].map(file => path.join(root, file)),
  '--repo', repository, '--target', process.env.GITHUB_SHA, '--prerelease', '--latest=false',
  '--title', 'Reviewed Linux AppImage build tool — December 1, 2026', '--notes-file', notes];
execFileSync('gh', args, { stdio: ['ignore', 'inherit', 'inherit'] });
const publicFile = path.join(root, 'download-verification.AppImage');
execFileSync('curl', ['--fail', '--location', '--retry', '3', '--max-time', '120', '--proto', '=https',
  '--proto-redir', '=https', 'https://github.com/' + repository + '/releases/download/' + tag + '/' + name,
  '--output', publicFile], { stdio: ['ignore', 'ignore', 'inherit'] });
if (hash(await fs.readFile(publicFile)) !== digest) throw new Error('Published mirror download differs');
console.log(JSON.stringify({ tag, source, sha256: digest, publishedAndDownloaded: true }));
