import { constants, closeSync, existsSync, fchmodSync, fsyncSync, mkdirSync, openSync, realpathSync, writeSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { admitConsumerRelease, admissionSummary } from './source.mjs';
import { MAX_FILE_BYTES, MAX_MANIFEST_BYTES, MAX_PACKAGE_BYTES, MAX_PACKAGE_FILES,
  assertNodeProtectedPath, canonicalRecord, contained, createPrivateDirectory, createPrivateFile,
  digestFile, exact, hashPattern, ordinary, readCanonical, recheckSourceFiles, refuse,
  syncDirectory, walkFiles } from './shared.mjs';

const TOOL_NAMES = ['cargo', 'rustc', 'cc', 'cxx', 'ar', 'ranlib', 'cmake', 'ninja', 'make', 'perl', 'python', 'go', 'shell'];
const MAX_LOG_BYTES = 8 * 1024 * 1024;
const MAX_TOOL_BYTES = 768 * 1024 * 1024;

function absolute(value) {
  if (typeof value !== 'string' || !path.isAbsolute(value) || path.resolve(value) !== value || /[\u0000-\u001f\u007f]/.test(value))
    refuse('WEBRTC_BUILD_PATH');
  return value;
}

function disjoint(left, right) {
  if (contained(left, right) || contained(right, left)) refuse('WEBRTC_BUILD_OUTPUT_SCOPE');
}

function tool(value) {
  if (!exact(value, ['file', 'sha256']) || !hashPattern.test(value.sha256)) refuse('WEBRTC_BUILD_TOOL_PIN');
  const file = absolute(value.file), stat = ordinary(file);
  assertNodeProtectedPath(file);
  if (!(stat.mode & 0o111) || digestFile(file, MAX_TOOL_BYTES).sha256 !== value.sha256) refuse('WEBRTC_BUILD_TOOL_PIN');
  return { file, sha256: value.sha256 };
}

function pinnedTools(input) {
  if (!exact(input, TOOL_NAMES)) refuse('WEBRTC_BUILD_TOOLS');
  return Object.fromEntries(TOOL_NAMES.map(name => [name, tool(input[name])]));
}

function custodyConfiguration(file, releases, admissions) {
  absolute(file);
  const read = readCanonical(file, 65536, true), value = read.value;
  if (!exact(value, ['schema', 'nodeExecutable', 'nodeSha256', 'bootstrapFile', 'bootstrapSha256', 'bootstrapLockSha256', 'admissions']) ||
      value.schema !== 'ki.rtc.source-bootstrap.v1' || !Array.isArray(value.admissions) || value.admissions.length !== 2 ||
      !hashPattern.test(value.bootstrapLockSha256)) refuse('WEBRTC_BUILD_CUSTODY');
  tool({ file: value.nodeExecutable, sha256: value.nodeSha256 });
  const bootstrapFile = absolute(value.bootstrapFile);
  assertNodeProtectedPath(bootstrapFile);
  if (!hashPattern.test(value.bootstrapSha256) || digestFile(bootstrapFile, 128 * 1024).sha256 !== value.bootstrapSha256)
    refuse('WEBRTC_BUILD_CUSTODY');
  const lock = readCanonical(path.join(path.dirname(bootstrapFile), 'bootstrap-lock.json'), MAX_MANIFEST_BYTES, true);
  if (lock.sha256 !== value.bootstrapLockSha256 || lock.value.schema !== 'ki.rtc.source-bootstrap-lock.v1') refuse('WEBRTC_BUILD_CUSTODY');
  if (digestFile(realpathSync(process.execPath), MAX_TOOL_BYTES).sha256 !== value.nodeSha256) refuse('WEBRTC_BUILD_NODE_PIN');
  for (const name of ['rtc', 'webrtc']) {
    const release = releases[name], admission = admissions[name];
    const expected = { repository: admission.expected.repository, packageVersion: admission.expected.packageVersion,
      sourceDirectory: admission.sourceDirectory, releaseDirectory: admission.directory,
      authorityDirectory: admission.authorityDirectory, manifestSha256: admission.manifestSha256,
      minimumReleaseSequence: release.minimumReleaseSequence, minimumSecurityEpoch: release.minimumSecurityEpoch };
    const selected = value.admissions.filter(entry => entry.repository === expected.repository);
    if (selected.length !== 1 || canonicalRecord(selected[0], 65536) !== canonicalRecord(expected, 65536)) refuse('WEBRTC_BUILD_CUSTODY');
  }
  return { file, sha256: read.sha256, value };
}

// The caller pins this immutable cache independently. Cargo receives a private
// copy so its cache locks and bookkeeping never modify the approved seed.
function offlineCache(input) {
  if (!exact(input, ['directory', 'treeSha256']) || !hashPattern.test(input.treeSha256)) refuse('WEBRTC_BUILD_OFFLINE_CACHE');
  const directory = absolute(input.directory);
  ordinary(directory, true); assertNodeProtectedPath(directory, true);
  const files = []; let byteLength = 0;
  for (const relative of walkFiles(directory, MAX_PACKAGE_FILES)) {
    if (!relative.startsWith('registry/') && !relative.startsWith('git/') && relative !== 'CACHEDIR.TAG')
      refuse('WEBRTC_BUILD_CACHE_CONFIGURATION');
    const file = path.join(directory, relative), stat = ordinary(file);
    assertNodeProtectedPath(file);
    const digest = digestFile(file, MAX_FILE_BYTES);
    byteLength += digest.byteLength;
    if (!Number.isSafeInteger(byteLength) || byteLength > MAX_PACKAGE_BYTES) refuse('WEBRTC_BUILD_CACHE_SIZE');
    files.push({ path: relative, mode: stat.mode & 0o777, byteLength: digest.byteLength, sha256: digest.sha256 });
  }
  if (!files.length) refuse('WEBRTC_BUILD_OFFLINE_CACHE');
  const bytes = canonicalRecord({ schema: 'ki.webrtc.offline-cargo.v1', files }, MAX_MANIFEST_BYTES);
  if (createHash('sha256').update(bytes).digest('hex') !== input.treeSha256) refuse('WEBRTC_BUILD_CACHE_PIN');
  return { directory, treeSha256: input.treeSha256, files, byteLength };
}

function copyCache(cache, destination) {
  for (const file of cache.files) {
    const output = path.join(destination, file.path);
    mkdirSync(path.dirname(output), { recursive: true, mode: 0o700 });
    assertNodeProtectedPath(path.dirname(output), true);
    const fd = openSync(output, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
    try {
      const digest = digestFile(path.join(cache.directory, file.path), file.byteLength, fd);
      if (digest.sha256 !== file.sha256 || digest.byteLength !== file.byteLength) refuse('WEBRTC_BUILD_CACHE_CHANGED');
      fchmodSync(fd, file.mode & 0o111 ? 0o700 : 0o600); fsyncSync(fd);
    } finally { closeSync(fd); }
  }
  syncDirectory(destination);
}

function rejectAmbientCargoConfiguration(directory) {
  for (let current = directory;; current = path.dirname(current)) {
    if (['config', 'config.toml'].some(name => existsSync(path.join(current, '.cargo', name)))) refuse('WEBRTC_BUILD_AMBIENT_CARGO_CONFIG');
    if (path.dirname(current) === current) break;
  }
}

function buildEnvironment(tools, directories, custody) {
  const search = [...new Set(TOOL_NAMES.map(name => path.dirname(tools[name].file)))];
  // These names are discovered by maintained native build tools via PATH.
  // Resolve them now against the same path list and require the pinned bytes.
  for (const [name, role] of [['ninja', 'ninja'], ['perl', 'perl'], ['python3', 'python'], ['go', 'go'], ['sh', 'shell']]) {
    const candidate = search.map(directory => path.join(directory, name)).find(file => existsSync(file));
    if (!candidate || realpathSync(candidate) !== tools[role].file) refuse('WEBRTC_BUILD_TOOL_SEARCH_PATH');
  }
  return {
    PATH: search.join(path.delimiter), LANG: 'C', LC_ALL: 'C', TZ: 'UTC',
    CARGO_HOME: directories.cargoHome, CARGO_TARGET_DIR: directories.target,
    CARGO_NET_OFFLINE: 'true', CARGO_NET_GIT_FETCH_WITH_CLI: 'false', CARGO_INCREMENTAL: '0', CARGO_TERM_COLOR: 'never',
    RUSTC: tools.rustc.file, CARGO_ENCODED_RUSTFLAGS: '-Clinker=' + tools.cc.file,
    CC: tools.cc.file, CXX: tools.cxx.file, AR: tools.ar.file, RANLIB: tools.ranlib.file,
    CMAKE: tools.cmake.file, NINJA: tools.ninja.file, MAKE: tools.make.file,
    PERL: tools.perl.file, PYTHON: tools.python.file, PYTHON3: tools.python.file,
    GO_EXECUTABLE: tools.go.file, SHELL: tools.shell.file,
    CMAKE_BUILD_PARALLEL_LEVEL: String(directories.jobs), NUM_JOBS: String(directories.jobs),
    TMPDIR: directories.temporary, TMP: directories.temporary, TEMP: directories.temporary,
    KI_RTC_SOURCE_CUSTODY: custody.file,
  };
}

function runCargo(executable, args, options) {
  return new Promise((resolve, reject) => {
    const log = openSync(options.logFile, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
    let child, failure = null, bytes = 0, finished = false, timer, forced;
    const finish = (code, signal) => {
      if (finished) return; finished = true;
      clearTimeout(timer); clearTimeout(forced);
      process.removeListener('SIGINT', interrupted); process.removeListener('SIGTERM', interrupted);
      try { fsyncSync(log); } catch { failure ??= 'WEBRTC_BUILD_LOG_WRITE'; }
      try { closeSync(log); } catch { failure ??= 'WEBRTC_BUILD_LOG_WRITE'; }
      if (failure || code !== 0 || signal) reject(Object.assign(new Error(failure ?? 'WEBRTC_BUILD_FAILED'), { code: failure ?? 'WEBRTC_BUILD_FAILED' }));
      else resolve({ exitCode: 0, logBytes: bytes });
    };
    const stop = reason => {
      if (finished || failure) return; failure = reason;
      if (Number.isInteger(child?.pid) && child.pid > 0) {
        try { process.kill(-child.pid, 'SIGKILL'); } catch {}
      }
      forced = setTimeout(() => {
        child?.stdout?.destroy(); child?.stderr?.destroy(); finish(null, 'SIGKILL');
      }, 5000);
    };
    const interrupted = () => stop('WEBRTC_BUILD_INTERRUPTED');
    const capture = chunk => {
      if (finished || failure) return;
      bytes += chunk.length;
      if (bytes > MAX_LOG_BYTES) { stop('WEBRTC_BUILD_OUTPUT_BOUND'); return; }
      try {
        let offset = 0;
        while (offset < chunk.length) {
          const written = writeSync(log, chunk, offset, chunk.length - offset);
          if (!written) throw new Error('write');
          offset += written;
        }
      } catch { stop('WEBRTC_BUILD_LOG_WRITE'); }
    };
    try {
      child = spawn(executable, args, { cwd: options.cwd, env: options.env, shell: false,
        detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
      child.stdout.on('data', capture); child.stderr.on('data', capture);
      child.once('error', () => { failure = 'WEBRTC_BUILD_START'; finish(null, null); });
      child.once('close', finish);
      process.on('SIGINT', interrupted); process.on('SIGTERM', interrupted);
      timer = setTimeout(() => stop('WEBRTC_BUILD_DEADLINE'), options.deadlineSeconds * 1000);
    } catch { failure = 'WEBRTC_BUILD_START'; finish(null, null); }
  });
}

/** Explicit admitted source build; this performs no issuance or deployment. */
export async function buildConsumerRelease(input) {
  if (!exact(input, ['schema', 'releases', 'outputDirectory', 'sourceCustodyConfiguration', 'offlineCargoHome', 'tools', 'jobs', 'deadlineSeconds']) ||
      input.schema !== 'ki.webrtc.admitted-build.v1' || !Number.isSafeInteger(input.jobs) || input.jobs < 1 || input.jobs > 2 ||
      !Number.isSafeInteger(input.deadlineSeconds) || input.deadlineSeconds < 1 || input.deadlineSeconds > 7200)
    refuse('WEBRTC_BUILD_INPUT');
  // This launcher uses the existing POSIX builder's process-group termination.
  if (!['linux', 'darwin'].includes(process.platform)) refuse('WEBRTC_BUILD_HOST');
  const admissions = admitConsumerRelease(input.releases);
  const custody = custodyConfiguration(input.sourceCustodyConfiguration, input.releases, admissions);
  const tools = pinnedTools(input.tools), cache = offlineCache(input.offlineCargoHome);
  const outputDirectory = absolute(input.outputDirectory);
  if (existsSync(outputDirectory)) refuse('WEBRTC_BUILD_OUTPUT_EXISTS');
  ordinary(path.dirname(outputDirectory), true); assertNodeProtectedPath(path.dirname(outputDirectory), true);
  const protectedDirectories = [admissions.rtc.directory, admissions.webrtc.directory,
    admissions.rtc.sourceDirectory, admissions.webrtc.sourceDirectory,
    admissions.rtc.authorityDirectory, admissions.webrtc.authorityDirectory,
    cache.directory, path.dirname(custody.value.bootstrapFile),
    ...Object.values(tools).map(value => path.dirname(value.file))];
  for (const directory of protectedDirectories) disjoint(outputDirectory, directory);
  for (const file of [custody.file, custody.value.nodeExecutable]) if (contained(outputDirectory, file)) refuse('WEBRTC_BUILD_OUTPUT_SCOPE');
  rejectAmbientCargoConfiguration(path.dirname(outputDirectory));
  const lockFile = path.join(admissions.webrtc.sourceDirectory, 'Cargo.lock');
  const nestedLockFile = path.join(admissions.rtc.sourceDirectory, 'Cargo.lock');
  const lockSha256 = digestFile(lockFile, MAX_MANIFEST_BYTES).sha256;
  const rtcLockSha256 = digestFile(nestedLockFile, MAX_MANIFEST_BYTES).sha256;

  createPrivateDirectory(outputDirectory);
  const directories = { cargoHome: path.join(outputDirectory, 'cargo-home'), target: path.join(outputDirectory, 'target'),
    temporary: path.join(outputDirectory, 'tmp'), work: path.join(outputDirectory, 'work'), jobs: input.jobs };
  for (const directory of [directories.cargoHome, directories.target, directories.temporary, directories.work]) createPrivateDirectory(directory);
  copyCache(cache, directories.cargoHome);
  const env = buildEnvironment(tools, directories, custody);
  const args = ['build', '--manifest-path', path.join(admissions.webrtc.sourceDirectory, 'Cargo.toml'),
    '--locked', '--offline', '--frozen', '--release', '--lib', '--target-dir', directories.target, '--jobs', String(input.jobs)];
  // Only an admitted source configuration may supplement fixed Cargo options.
  const legacyConfig = path.join(admissions.webrtc.sourceDirectory, '.cargo', 'config');
  const currentConfig = path.join(admissions.webrtc.sourceDirectory, '.cargo', 'config.toml');
  if (existsSync(legacyConfig)) args.push('--config', legacyConfig);
  else if (existsSync(currentConfig)) args.push('--config', currentConfig);
  recheckSourceFiles(admissions.rtc); recheckSourceFiles(admissions.webrtc);
  pinnedTools(tools);
  if (readCanonical(custody.file, 65536, true).sha256 !== custody.sha256) refuse('WEBRTC_BUILD_CUSTODY_CHANGED');
  const logFile = path.join(outputDirectory, 'build.log');
  const completed = await runCargo(tools.cargo.file, args, { cwd: directories.work, env, logFile, deadlineSeconds: input.deadlineSeconds });
  recheckSourceFiles(admissions.rtc); recheckSourceFiles(admissions.webrtc);
  const result = { schema: 'ki.webrtc.build-result.v1', releases: admissionSummary(admissions),
    outputDirectory, targetDirectory: directories.target, logFile, ...completed,
    sourceCustodyConfigurationSha256: custody.sha256, lockSha256, rtcLockSha256,
    offlineCargoTreeSha256: cache.treeSha256, tools };
  const resultFile = path.join(outputDirectory, 'build-result.json');
  createPrivateFile(resultFile, Buffer.from(canonicalRecord(result, MAX_MANIFEST_BYTES)));
  return { ...result, resultFile };
}
