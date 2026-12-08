/** Native release evidence and the independently installed release publisher. */
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { admitBuildSource, buildPaths } from './native-build-environment.mjs';
import { releaseSourceContext } from './release-source-context.mjs';

const SOURCE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MAX_ARTIFACT = 2 * 1024 ** 3;
const MAX_RECORD = 512 * 1024;
const sha = value => createHash('sha256').update(value).digest('hex');
const safe = value => typeof value === 'string' && /^[A-Za-z0-9_.+-]{1,160}$/.test(value);
function requireValue(ok, text) { if (!ok) throw new Error(text); }
function same(a, b) { return a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs; }
async function held(file, maximum, secret = false) {
  requireValue(path.isAbsolute(file), 'An absolute release input is required');
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    const before = await handle.stat(), named = await fs.lstat(file);
    requireValue(before.isFile() && !named.isSymbolicLink() && same(before, named) && before.nlink === 1 &&
      before.size > 0 && before.size <= maximum, 'Invalid release input');
    if (process.platform !== 'win32') requireValue(
      (before.uid === process.getuid() || before.uid === 0) && !(before.mode & (secret ? 0o077 : 0o022)),
      'Release input permissions refused');
    return { handle, before, async check() {
      requireValue(same(before, await handle.stat()) && same(before, await fs.lstat(file)), 'Release input changed');
    }, async close() { await handle.close(); } };
  } catch (error) { await handle.close(); throw error; }
}
async function measured(file, maximum = MAX_ARTIFACT) {
  const opened = await held(file, maximum);
  try {
    const hash = createHash('sha256'); let bytes = 0;
    for await (const chunk of opened.handle.createReadStream({ autoClose: false })) {
      bytes += chunk.length; requireValue(bytes <= maximum, 'Release input exceeds its bound'); hash.update(chunk);
    }
    await opened.check(); requireValue(bytes === opened.before.size, 'Release input length changed');
    return { sha256: hash.digest('hex'), bytes };
  } finally { await opened.close(); }
}
async function document(file, maximum = MAX_RECORD) {
  const opened = await held(file, maximum);
  try { const bytes = await opened.handle.readFile(); await opened.check(); return JSON.parse(bytes.toString('utf8')); }
  finally { await opened.close(); }
}
async function files(directory, output = [], depth = 0) {
  requireValue(depth <= 8 && output.length <= 10000, 'Native package inventory exceeds its bound');
  const stat = await fs.lstat(directory);
  requireValue(stat.isDirectory() && !stat.isSymbolicLink(), 'Native package directory refused');
  for (const entry of await fs.readdir(directory, { withFileTypes: true })) {
    requireValue(!entry.isSymbolicLink(), 'Native package symlink refused');
    if (entry.name === 'native-release') continue;
    const file = path.join(directory, entry.name);
    if (entry.isDirectory()) await files(file, output, depth + 1);
    else { requireValue(entry.isFile(), 'Native package member refused'); output.push(file); }
  }
  return output;
}
function targets(platform, arch) {
  if (platform === 'win32' && arch === 'x64') return [
    ['windows-x86_64', 'nsis', /\.exe$/, 'annex-desktop-windows-x86_64.exe'],
    ['windows-x86_64', 'msi', /\.msi$/, 'annex-desktop-windows-x86_64.msi']];
  if (platform === 'linux' && arch === 'x64') return [
    ['linux-x86_64', 'appimage', /\.AppImage$/, 'annex-desktop-linux-x86_64.AppImage'],
    ['linux-x86_64', 'deb', /\.deb$/, 'annex-desktop-linux-x86_64.deb']];
  if (platform === 'darwin' && ['arm64','x64'].includes(arch)) {
    const name = arch === 'arm64' ? 'aarch64' : 'x86_64';
    return [['darwin-' + name, 'dmg', /\.dmg$/, 'annex-desktop-macos-' + name + '.dmg'],
      ['darwin-' + name, 'app', /\.app\.tar\.gz$/, 'annex-desktop-macos-' + name + '.app.tar.gz']];
  }
  throw new Error('Unsupported native release target');
}
function publicEnvironment() {
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (/PRIVATE_KEY|PASSWORD|SECRET|TOKEN|UNLOCK/.test(key)) delete env[key];
  return env;
}
export async function captureNativeRelease({ bundle, platform, arch, releaseVersion, sourceCommit }) {
  const admitted = await admitBuildSource(SOURCE);
  requireValue(/^[a-f0-9]{40}$/.test(sourceCommit), 'Exact release source commit is required');
  const root = path.resolve(bundle), output = path.join(root, 'native-release');
  const generated = buildPaths(SOURCE);
  requireValue(path.relative(SOURCE, root).startsWith('..' + path.sep) || path.isAbsolute(path.relative(SOURCE, root)),
    'Native package evidence must remain outside admitted source');
  const candidates = await files(root);
  await fs.mkdir(output, { mode: 0o700 });
  const records = [];
  for (const [target, kind, pattern, name] of targets(platform, arch)) {
    const matches = candidates.filter(file => pattern.test(path.basename(file)));
    requireValue(matches.length === 1, 'A fixed native release package is missing or duplicated');
    const packageFile = matches[0], before = await measured(packageFile);
    const nativeDirectory = path.join(output, name);
    const { stdout } = await promisify(execFile)(process.platform === 'win32' ? 'python' : 'python3',
      [fileURLToPath(new URL('./packaged-executable.py', import.meta.url)), '--package', packageFile,
        '--kind', kind, '--native-directory', nativeDirectory],
      { cwd: generated.root, env: publicEnvironment(), windowsHide: true, timeout: 300000, maxBuffer: 65536 });
    const result = JSON.parse(stdout);
    requireValue(Array.isArray(result.native_files) && result.native_files.length >= 1 && result.native_files.length <= 3,
      'Packaged native members are required');
    const members = [];
    for (const member of result.native_files) {
      requireValue(['annex-desktop','annex-server','annex-macos-updater'].includes(member.name) &&
        /^[a-f0-9]{64}$/.test(member.sha256) && Number.isSafeInteger(member.size), 'Invalid native package member');
      const actual = await measured(path.join(nativeDirectory, member.name));
      requireValue(actual.sha256 === member.sha256 && actual.bytes === member.size, 'Native package member changed');
      members.push({ name: member.name, sha256: actual.sha256, bytes: actual.bytes });
    }
    const after = await measured(packageFile);
    requireValue(before.sha256 === after.sha256 && before.bytes === after.bytes, 'Native package changed during extraction');
    records.push({ platform: target, artifact_name: name, artifact_sha256: after.sha256,
      artifact_bytes: after.bytes, native_files: members });
  }
  const after = await admitBuildSource(SOURCE);
  requireValue(after.manifestSha256 === admitted.manifestSha256, 'Release source admission changed');
  const receipt = { schema: 'annex-native-package-evidence-v1', repository: 'seismicgear/annex',
    package_id: 'com.annex.desktop', source_commit: sourceCommit, source_admission_sha256: admitted.manifestSha256,
    release_version: releaseVersion, artifacts: records };
  await fs.writeFile(path.join(output, 'receipt.json'), JSON.stringify(receipt) + '\n', { flag: 'wx', mode: 0o600 });
  return receipt;
}
async function copyMember(source, destination, expected) {
  const input = await held(source, MAX_ARTIFACT);
  let output;
  try {
    output = await fs.open(destination, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW || 0), 0o600);
    const hash = createHash('sha256'); let bytes = 0;
    for await (const chunk of input.handle.createReadStream({ autoClose: false })) {
      bytes += chunk.length; requireValue(bytes <= expected.bytes, 'Native member length changed');
      hash.update(chunk); let offset = 0;
      while (offset < chunk.length) offset += (await output.write(chunk, offset)).bytesWritten;
    }
    requireValue(bytes === expected.bytes && hash.digest('hex') === expected.sha256, 'Native member digest changed');
    await input.check(); await output.sync();
  } finally { await output?.close(); await input.close(); }
}
async function publisher() {
  const executable = process.env.ANNEX_RELEASE_PUBLISHER;
  const executablePin = process.env.ANNEX_RELEASE_PUBLISHER_SHA256;
  const configuration = process.env.ANNEX_RELEASE_PUBLISHER_CONFIG;
  requireValue(executable && path.isAbsolute(executable) && configuration && path.isAbsolute(configuration) &&
    /^[a-f0-9]{64}$/.test(executablePin || ''), 'An independently installed native release publisher is required');
  const config = await held(configuration, 65536, true), binary = await held(executable, MAX_ARTIFACT);
  try {
    requireValue((await measured(executable)).sha256 === executablePin, 'Native publisher executable pin mismatch');
    const env = {};
    for (const name of ['SystemRoot','WINDIR','HOME','USERPROFILE','TMPDIR','TEMP','TMP']) if (process.env[name]) env[name] = process.env[name];
    return { async call(request) {
      await config.check(); await binary.check();
      const input = JSON.stringify(request);
      requireValue(Buffer.byteLength(input) <= MAX_RECORD, 'Native publisher request exceeds its bound');
      const response = await new Promise((resolve, reject) => {
        const child = execFile(executable, ['--publisher', configuration], {
          cwd: path.dirname(configuration), env, encoding: 'utf8', windowsHide: true,
          timeout: 600000, killSignal: 'SIGKILL', maxBuffer: MAX_RECORD,
        }, (error, stdout) => error ? reject(new Error('Native release publisher refused')) : resolve(stdout));
        child.stdin.end(input);
      });
      await config.check(); await binary.check();
      requireValue((await measured(executable)).sha256 === executablePin, 'Native publisher changed');
      return JSON.parse(response);
    }, async close() { await binary.close(); await config.close(); } };
  } catch (error) { await binary.close(); await config.close(); throw error; }
}
export async function publishRelease({ artifactsRoot, output, sourceCommit, version, baseUrl, stagedNames, updates, groups }) {
  const subject = await releaseSourceContext();
  requireValue(subject.admission.sourceCommit === sourceCommit, 'Native release subject differs from admitted original source');
  const selected = await publisher();
  try {
    const context = await selected.call({ operation: 'context' });
    requireValue(context.repository === 'seismicgear/annex' && context.package_id === 'com.annex.desktop' &&
      context.source_commit === sourceCommit && context.release_version === version &&
      path.resolve(context.artifact_directory) === path.resolve(output) && path.isAbsolute(context.native_directory),
      'Native publisher scope differs from the staged release');
    const admitted = await subject.check();
    requireValue(admitted.manifestSha256 === context.source_admission_sha256, 'Native publisher source approval differs');
    await fs.mkdir(context.native_directory, { mode: 0o700 });
    const artifacts = [], native = [], found = new Set();
    for (const group of groups) {
      const evidenceRoot = path.join(path.resolve(artifactsRoot), group.group,
        ...(group.key === 'windows-x86_64' ? ['bundle'] : []), 'native-release');
      const record = await document(path.join(evidenceRoot, 'receipt.json'));
      requireValue(record.schema === 'annex-native-package-evidence-v1' && record.repository === context.repository &&
        record.package_id === context.package_id && record.source_commit === sourceCommit &&
        record.source_admission_sha256 === context.source_admission_sha256 && record.release_version === version &&
        Array.isArray(record.artifacts) && record.artifacts.length <= 4, 'Packaged release evidence scope differs');
      for (const item of record.artifacts) {
        requireValue(item.platform === group.key && safe(item.artifact_name) && stagedNames.has(item.artifact_name) &&
          !found.has(item.artifact_name), 'Unexpected native package evidence');
        found.add(item.artifact_name);
        const actual = await measured(path.join(output, item.artifact_name));
        requireValue(actual.sha256 === item.artifact_sha256 && actual.bytes === item.artifact_bytes, 'Staged installer differs from native evidence');
        const url = baseUrl + '/' + item.artifact_name;
        const update = Object.values(updates).find(value => value.url === url);
        artifacts.push({ platform: group.key, kind: update ? 'updater' : 'installer', name: item.artifact_name,
          url, sha256: actual.sha256, bytes: actual.bytes, minisign_sha256: update ? sha(Buffer.from(update.signature)) : null });
        requireValue(Array.isArray(item.native_files) && item.native_files.length >= 1 && item.native_files.length <= 3,
          'Native release members are missing');
        const directory = path.join(context.native_directory, item.artifact_name);
        await fs.mkdir(directory, { mode: 0o700 });
        const seen = new Set();
        for (const member of item.native_files) {
          requireValue(['annex-desktop','annex-server','annex-macos-updater'].includes(member.name) && !seen.has(member.name) &&
            /^[a-f0-9]{64}$/.test(member.sha256) && Number.isSafeInteger(member.bytes) && member.bytes > 0 && member.bytes <= MAX_ARTIFACT,
            'Native member evidence refused');
          seen.add(member.name);
          await copyMember(path.join(evidenceRoot, item.artifact_name, member.name), path.join(directory, member.name), member);
          native.push({ platform: group.key, artifact_name: item.artifact_name, name: member.name, sha256: member.sha256, bytes: member.bytes });
        }
      }
    }
    for (const name of stagedNames) if (/^annex-desktop-.*\.(?:exe|msi|deb|AppImage|dmg|app\.tar\.gz)$/.test(name))
      requireValue(found.has(name), 'A staged installer has no measured native evidence');
    artifacts.sort((a,b) => a.name.localeCompare(b.name));
    native.sort((a,b) => (a.artifact_name + '/' + a.name).localeCompare(b.artifact_name + '/' + b.name));
    const body = { version: 1, suite: 'ed25519+ml-dsa87', purpose: 'annex-desktop-release',
      repository: context.repository, package_id: context.package_id, stream: context.stream,
      release_version: version, release_sequence: context.release_sequence, source_commit: sourceCommit,
      source_tree: context.source_tree, source_admission_sha256: context.source_admission_sha256,
      trust_epoch: context.trust_epoch, issuer_key_id: context.issuer_key_id, checkpoint_sha256: context.checkpoint_sha256,
      not_before: context.not_before, expires_at: context.expires_at, artifacts, native_files: native };
    const envelope = await selected.call({ operation: 'sign', body });
    requireValue(JSON.stringify(envelope.body) === JSON.stringify(body) && /^[a-f0-9]{9382}$/.test(envelope.signature_hex || ''),
      'Native publisher response differs from measured release');
    requireValue((await subject.check()).manifestSha256 === context.source_admission_sha256, 'Release admission changed before publication');
    return envelope;
  } finally { await selected.close(); }
}
