/** Explicit public registry intake. Compilation and materialization stay offline. */
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { assertHybridRuntime, downloadHybrid } from './release-hybrid-http.mjs';
import { command } from './browser-build-tools.mjs';
import { admitBuildSource, buildEnvironment, buildPaths } from './native-build-environment.mjs';
import { initializePrivateDirectory, digestFile } from '../third_party/rtc/tools/release/files.mjs';
import { assertPrivateSdkRuntimePath } from '../third_party/rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';

const TOOL = 'wasm-bindgen-cli', VERSION = '0.2.108';
const PACKAGE = '44ec68e22cd8878c34e01b55fc514eaf75bd3b1c2d095deeb022fa6f8856d174';
const HASH = /^[a-f0-9]{64}$/;
const MAX_ARCHIVE = 64 * 1024 * 1024, MAX_TOTAL = 512 * 1024 * 1024;

function outside(source, directory) {
  if (typeof directory !== 'string' || !path.isAbsolute(directory) || path.normalize(directory) !== directory) {
    throw new Error('ANNEX_TOOL_CACHE_PATH');
  }
  const relative = path.relative(source, directory);
  if (!relative || relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative)) {
    throw new Error('ANNEX_TOOL_CACHE_SEPARATION');
  }
}
export async function acquireWasmBindgenSources({ sourceRoot, cacheDirectory, environment = process.env, signal }) {
  const selected = buildPaths(sourceRoot, environment), env = buildEnvironment(sourceRoot, environment);
  outside(selected.sourceRoot, cacheDirectory);
  const admission = await admitBuildSource(selected.sourceRoot, env);
  assertHybridRuntime();
  initializePrivateDirectory({ directory: cacheDirectory });
  assertPrivateSdkRuntimePath(cacheDirectory, true);
  const actual = fs.realpathSync(cacheDirectory);
  outside(selected.sourceRoot, actual);
  if (actual !== cacheDirectory) throw new Error('ANNEX_TOOL_CACHE_PATH');
  const python = environment.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
  const helper = path.join(selected.sourceRoot, 'scripts/offline-tool-sources.py');
  const current = () => { signal?.throwIfAborted(); assertHybridRuntime(); assertPrivateSdkRuntimePath(cacheDirectory, true); };
  let bytes = 0, downloads = 0;
  async function obtain(name, version, checksum) {
    current();
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(name)
      || !/^[0-9][A-Za-z0-9.+-]{0,127}$/.test(version) || !HASH.test(checksum)) throw new Error('ANNEX_TOOL_PACKAGE_SCOPE');
    const file = path.join(cacheDirectory, name + '-' + version + '.crate');
    let size;
    try {
      fs.lstatSync(file);
      assertPrivateSdkRuntimePath(file);
      const existing = digestFile(file, MAX_ARCHIVE);
      if (existing.sha256 !== checksum) throw new Error('ANNEX_TOOL_PACKAGE_CHANGED');
      size = existing.byteLength;
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      const remaining = MAX_TOTAL - bytes;
      if (remaining < 1) throw new Error('ANNEX_TOOL_DOWNLOAD_BUDGET');
      const result = await downloadHybrid(
        'https://static.crates.io/crates/' + encodeURIComponent(name) + '/' + encodeURIComponent(name + '-' + version) + '.crate',
        { destination: file, expectedSha256: checksum, maximumBytes: Math.min(MAX_ARCHIVE, remaining),
          timeoutMs: 120_000, signal, assertCurrent: current, maximumRedirects: 0 },
      );
      size = result.bytes; downloads++;
    }
    bytes += size;
    if (!Number.isSafeInteger(size) || size < 1 || bytes > MAX_TOTAL) throw new Error('ANNEX_TOOL_DOWNLOAD_BUDGET');
    current();
  }
  await obtain(TOOL, VERSION, PACKAGE);
  const plan = JSON.parse(await command(python, ['-B', '-I', helper, 'registry-plan', '--directory', cacheDirectory],
    { cwd: cacheDirectory, env }, { maximum: 256 * 1024, timeout: 120_000 }));
  if (plan.schema !== 'annex-offline-tool-registry-v1' || plan.version !== 1
    || plan.tool?.name !== TOOL || plan.tool.version !== VERSION || plan.tool.packageSha256 !== PACKAGE
    || !HASH.test(plan.tool.lockSha256) || !HASH.test(plan.closureSha256)
    || !Array.isArray(plan.packages) || plan.packages.length < 1 || plan.packages.length > 512) {
    throw new Error('ANNEX_TOOL_LOCK_SCOPE');
  }
  const names = new Set();
  for (const entry of plan.packages) {
    const key = entry.name + '-' + entry.version;
    if (names.has(key)) throw new Error('ANNEX_TOOL_LOCK_DUPLICATE');
    names.add(key);
    if (entry.name === TOOL && entry.version === VERSION) {
      if (entry.checksum !== PACKAGE) throw new Error('ANNEX_TOOL_LOCK_SCOPE');
      continue;
    }
    await obtain(entry.name, entry.version, entry.checksum);
  }
  if (!names.has(TOOL + '-' + VERSION)) throw new Error('ANNEX_TOOL_LOCK_SCOPE');
  current();
  const after = await admitBuildSource(selected.sourceRoot, env);
  if (after.manifestSha256 !== admission.manifestSha256) throw new Error('ANNEX_TOOL_SOURCE_CHANGED');
  return Object.freeze({ directory: cacheDirectory, closureSha256: plan.closureSha256,
    lockSha256: plan.tool.lockSha256, packages: plan.packages.length, archiveBytes: bytes, downloads });
}
function argumentsFor(values) {
  const selected = {};
  for (let at = 0; at < values.length; at += 2) {
    const option = values[at], value = values[at + 1];
    if (!['--source-root', '--cache'].includes(option) || !value || Object.hasOwn(selected, option)) throw new Error('ANNEX_TOOL_ARGUMENTS');
    selected[option] = value;
  }
  if (Object.keys(selected).length !== 2) throw new Error('ANNEX_TOOL_ARGUMENTS');
  return { sourceRoot: selected['--source-root'], cacheDirectory: selected['--cache'] };
}
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const stop = new AbortController();
  const cancel = () => stop.abort(new Error('ANNEX_TOOL_INTAKE_STOPPED'));
  process.once('SIGINT', cancel); process.once('SIGTERM', cancel);
  try {
    const result = await acquireWasmBindgenSources({ ...argumentsFor(process.argv.slice(2)), signal: stop.signal });
    process.stdout.write(JSON.stringify(result) + '\n');
  } catch {
    process.stderr.write('ANNEX_OFFLINE_TOOL_INTAKE_REFUSED\n');
    process.exitCode = 1;
  } finally { process.removeListener('SIGINT', cancel); process.removeListener('SIGTERM', cancel); }
}
