// Built-ins only: this file runs before SDK/client/key modules on a bootstrap Node.
import { createHash, randomUUID } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { Worker } from 'node:worker_threads';
import {
  chmodSync, closeSync, constants, existsSync, fstatSync, fsyncSync, lstatSync, mkdirSync,
  openSync, readSync, realpathSync, renameSync, rmSync, writeSync,
} from 'node:fs';
import path from 'node:path';

export const SDK_NODE_SOURCE = Object.freeze({
  version: '24.23.0', url: 'https://nodejs.org/dist/v24.23.0/node-v24.23.0.tar.xz',
  sha256: '762120ef4b869f99a4225f6b5c469a6f62e103569b4888ae0f56da82e14b404e', maximumBytes: 128 * 1024 * 1024,
});
export const SDK_OPENSSL_SOURCE = Object.freeze({
  version: '3.5.10', bytes: 53337293,
  sha256: '809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03',
  url: 'https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz',
});
const hashPattern = /^[0-9a-f]{64}$/;
const manifestLimit = 1024 * 1024;
const fileLimit = 512 * 1024 * 1024;
const fail = code => { throw Object.assign(new Error(code), { code }); };
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
function exact(value, fields) {
  return value && typeof value === 'object' && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype
    && Object.keys(value).length === fields.length && fields.every(name => Object.hasOwn(value, name));
}
function fullPath(file) {
  if (typeof file !== 'string' || !path.isAbsolute(file) || file.includes('\0') || path.resolve(file) !== file ||
      process.platform === 'win32' && !/^[A-Za-z]:\\/.test(file)) fail('SDK_RUNTIME_PATH_INVALID');
  return file;
}
function ordinary(file, directory = false) {
  fullPath(file);
  for (let value = file; ; value = path.dirname(value)) {
    if (lstatSync(value).isSymbolicLink()) fail('SDK_RUNTIME_PATH_INVALID');
    if (path.dirname(value) === value) break;
  }
  const stat = lstatSync(file);
  if ((directory ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1) || realpathSync(file) !== file) fail('SDK_RUNTIME_PATH_INVALID');
  return stat;
}
let windowsAclWorker = null;
function startWindowsAclWorker(executable, root) {
  const signalBuf = new SharedArrayBuffer(8);
  const signal = new Int32Array(signalBuf);
  const script = "$ErrorActionPreference='Stop';$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;while($null -ne ($line=[Console]::In.ReadLine())){try{$p=ConvertFrom-Json $line;$f=[IO.Path]::GetFullPath($p.path);if([IO.DriveInfo]::new([IO.Path]::GetPathRoot($f)).DriveType-eq[IO.DriveType]::Network){throw 'network'};$n=$f;while($n){$i=Get-Item -LiteralPath $n -Force;if(($i.Attributes-band[IO.FileAttributes]::ReparsePoint)-ne 0){throw 'reparse'};$n=[IO.Path]::GetDirectoryName($n)};$i=Get-Item -LiteralPath $f -Force;if([bool]$i.PSIsContainer-ne[bool]$p.directory){throw 'kind'};$a=Get-Acl -LiteralPath $f;if($a.GetOwner([Security.Principal.SecurityIdentifier]).Value-ne$sid.Value){throw 'owner'};if($p.created){$d=if($p.directory){[Security.AccessControl.DirectorySecurity]::new()}else{[Security.AccessControl.FileSecurity]::new()};$d.SetAccessRuleProtection($true,$false);$inh=if($p.directory){[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'}else{[Security.AccessControl.InheritanceFlags]::None};$d.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inh,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow));[IO.FileSystemAclExtensions]::SetAccessControl($i,$d);$a=Get-Acl -LiteralPath $f};if(-not$a.AreAccessRulesProtected){throw 'inheritance'};$rs=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));if($rs.Count-ne 1-or$rs[0].IdentityReference.Value-ne$sid.Value-or$rs[0].AccessControlType-ne[Security.AccessControl.AccessControlType]::Allow-or$rs[0].FileSystemRights-ne[Security.AccessControl.FileSystemRights]::FullControl){throw 'acl'};[Console]::Out.WriteLine('private')}catch{[Console]::Out.WriteLine('error')}[Console]::Out.Flush()}";
  const workerCode = "const { parentPort, workerData } = require('node:worker_threads');\nconst { spawn } = require('node:child_process');\nconst signal = new Int32Array(workerData.signalBuf);\nconst child = spawn(workerData.executable, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', workerData.script], {\n  stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true,\n  env: { SystemRoot: workerData.root, WINDIR: workerData.root },\n});\nAtomics.store(signal, 1, child.pid || 0); child.unref();\nlet buffer = '', waiting = false;\nfunction finish(code) { if (!waiting) return; waiting = false; Atomics.store(signal, 0, code); Atomics.notify(signal, 0, 1); }\nchild.stdout.setEncoding('utf8');\nchild.stdout.on('data', chunk => {\n  buffer += chunk;\n  const nl = buffer.indexOf('\\n');\n  if (nl !== -1) { const line = buffer.slice(0, nl).trim(); buffer = buffer.slice(nl + 1); finish(line === 'private' ? 1 : 2); }\n});\nchild.on('error', () => finish(2));\nchild.on('exit', () => finish(2));\nparentPort.on('message', line => { waiting = true; try { child.stdin.write(line + '\\n'); } catch { finish(2); } });";
  const worker = new Worker(workerCode, { eval: true, execArgv: [], workerData: { executable, root, script, signalBuf } });
  worker.unref();
  worker.on('error', () => { if (windowsAclWorker?.worker === worker) windowsAclWorker = null; });
  worker.on('exit', () => { if (windowsAclWorker?.worker === worker) windowsAclWorker = null; });
  const cleanup = () => { const pid = Atomics.load(signal, 1); if (pid > 0) { try { process.kill(pid); } catch {} } try { worker.terminate(); } catch {} }; process.once('exit', cleanup); windowsAclWorker = { worker, signal, executable, root, cleanup };
  return windowsAclWorker;
}
function windowsPrivate(file, directory, created = false) {
  const root = process.env.SystemRoot ?? process.env.WINDIR;
  if (!root || !/^[A-Za-z]:\\/.test(root) || path.resolve(root) !== root ||
      process.env.SystemRoot && process.env.WINDIR && process.env.SystemRoot.toLowerCase() !== process.env.WINDIR.toLowerCase()) fail('SDK_RUNTIME_PATH_INVALID');
  let active = windowsAclWorker;
  if (!active || active.root !== root) {
    ordinary(root, true);
    let executable = path.join(root, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    // Windows servicing hardlinks the inbox powershell.exe into WinSxS, so its link
    // count is not 1. Use the installed PowerShell 7 binary for the same ACL check
    // when that happens, and still require an ordinary single-link executable.
    if (lstatSync(executable).nlink !== 1) {
      const alternate = 'C:\\Program Files\\PowerShell\\7\\pwsh.exe';
      if (!existsSync(alternate) || lstatSync(alternate).nlink !== 1) fail('SDK_RUNTIME_PATH_INVALID');
      executable = alternate;
    }
    ordinary(executable);
    active = startWindowsAclWorker(executable, root);
  }
  Atomics.store(active.signal, 0, 0);
  active.worker.postMessage(JSON.stringify({ path: file, directory, created }));
  const waited = Atomics.wait(active.signal, 0, 0, 15000);
  if (waited === 'timed-out' || Atomics.load(active.signal, 0) !== 1) {
    active.cleanup();
    if (windowsAclWorker === active) windowsAclWorker = null;
    fail('SDK_RUNTIME_PERMISSIONS');
  }
}
function privatePath(file, directory = false) {
  const stat = ordinary(file, directory);
  if (process.platform === 'win32') windowsPrivate(file, directory);
  else if (stat.uid !== process.getuid?.() || (stat.mode & 0o077) !== 0) fail('SDK_RUNTIME_PERMISSIONS');
  return stat;
}
function syncDirectory(file) {
  if (process.platform === 'win32') return;
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try { fsyncSync(fd); } finally { closeSync(fd); }
}
function createPrivateDirectory(file) {
  fullPath(file);
  if (!existsSync(file)) {
    privatePath(path.dirname(file), true); mkdirSync(file, { mode: 0o700 });
    if (process.platform === 'win32') windowsPrivate(file, true, true);
    syncDirectory(path.dirname(file));
  }
  privatePath(file, true); return file;
}
function transfer(source, limit, output) {
  const initial = ordinary(source), input = openSync(source, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  const hash = createHash('sha256'), buffer = Buffer.alloc(1024 * 1024); let total = 0;
  try {
    const opened = fstatSync(input);
    if (opened.dev !== initial.dev || opened.ino !== initial.ino || opened.nlink !== 1 || opened.size < 1 || opened.size > limit) fail('SDK_RUNTIME_INPUT_CHANGED');
    for (;;) {
      const count = readSync(input, buffer, 0, buffer.length, total); if (!count) break;
      total += count; if (total > limit) fail('SDK_RUNTIME_INPUT_SIZE'); hash.update(buffer.subarray(0, count));
      if (output !== undefined) { let offset = 0; while (offset < count) { const written = writeSync(output, buffer, offset, count - offset); if (!written) fail('SDK_RUNTIME_WRITE_FAILED'); offset += written; } }
    }
    const after = fstatSync(input), retained = lstatSync(source);
    if (total !== opened.size || after.size !== opened.size || after.mtimeMs !== opened.mtimeMs || after.ctimeMs !== opened.ctimeMs ||
        retained.dev !== opened.dev || retained.ino !== opened.ino) fail('SDK_RUNTIME_INPUT_CHANGED');
    return { bytes: total, sha256: hash.digest('hex') };
  } finally { buffer.fill(0); closeSync(input); }
}
export function sdkRuntimeFileDigest(file, maximumBytes = fileLimit) {
  if (!Number.isSafeInteger(maximumBytes) || maximumBytes < 1 || maximumBytes > 2 * 1024 * 1024 * 1024) fail('SDK_RUNTIME_INPUT_SIZE');
  return transfer(file, maximumBytes);
}
/** For a newly created, task-owned path only; retained paths are validated without ACL changes. */
export function protectCreatedSdkRuntimePath(file, directory = false) {
  ordinary(file, directory);
  if (process.platform === 'win32') windowsPrivate(file, directory, true);
  privatePath(file, directory);
}
export function assertPrivateSdkRuntimePath(file, directory = false) { privatePath(file, directory); }
/** Digest is computed over the same bounded buffers written to protected staging. */
export function copyPinnedSdkRuntimeFile(options) {
  const source = fullPath(options.source), destination = fullPath(options.destination);
  if (!hashPattern.test(options.sha256) || !Number.isSafeInteger(options.maximumBytes) || options.maximumBytes < 1 || options.maximumBytes > 2 * 1024 * 1024 * 1024)
    fail('SDK_RUNTIME_INPUT_SIZE');
  privatePath(path.dirname(destination), true);
  const fd = openSync(destination, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0), 0o600);
  let accepted = false;
  try {
    protectCreatedSdkRuntimePath(destination);
    const copied = transfer(source, options.maximumBytes, fd);
    if (copied.sha256 !== options.sha256 || options.bytes !== undefined && copied.bytes !== options.bytes) fail('SDK_RUNTIME_SOURCE_PIN_MISMATCH');
    fsyncSync(fd); accepted = true; return copied;
  } finally {
    closeSync(fd);
    if (!accepted) rmSync(destination, { force: true });
    else syncDirectory(path.dirname(destination));
  }
}
function smallFile(file, maximum = manifestLimit) {
  const before = ordinary(file); if (before.size < 1 || before.size > maximum) fail('SDK_RUNTIME_INPUT_SIZE');
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)), bytes = Buffer.alloc(before.size);
  try {
    const opened = fstatSync(fd); if (opened.dev !== before.dev || opened.ino !== before.ino || opened.size !== before.size) fail('SDK_RUNTIME_INPUT_CHANGED');
    let offset = 0;
    while (offset < bytes.length) { const count = readSync(fd, bytes, offset, bytes.length - offset, offset); if (!count) fail('SDK_RUNTIME_INPUT_CHANGED'); offset += count; }
    const after = fstatSync(fd), retained = lstatSync(file);
    if (after.size !== opened.size || after.mtimeMs !== opened.mtimeMs || after.ctimeMs !== opened.ctimeMs || retained.dev !== opened.dev || retained.ino !== opened.ino) fail('SDK_RUNTIME_INPUT_CHANGED');
    return bytes;
  } finally { closeSync(fd); }
}
function sourceMatches(actual, expected) {
  return exact(actual, Object.keys(expected)) && Object.keys(expected).every(key => actual[key] === expected[key]);
}
export function validateSdkRuntimeManifest(value) {
  if (!exact(value, ['schema', 'version', 'platform', 'architecture', 'nodeVersion', 'opensslVersion', 'executable', 'sources', 'build', 'files']) ||
      value.schema !== 'ki.sdk.node-runtime.v1' || value.version !== 1 || !['linux', 'darwin', 'win32'].includes(value.platform) ||
      !['x64', 'arm64'].includes(value.architecture) || value.nodeVersion !== SDK_NODE_SOURCE.version || value.opensslVersion !== SDK_OPENSSL_SOURCE.version ||
      value.executable !== (value.platform === 'win32' ? 'bin/node.exe' : 'bin/node') ||
      !exact(value.sources, ['node', 'openssl']) || !sourceMatches(value.sources.node, SDK_NODE_SOURCE) || !sourceMatches(value.sources.openssl, SDK_OPENSSL_SOURCE) ||
      !exact(value.build, ['linkage', 'nodeConfigure', 'providerTarget', 'providerIdentitySha256', 'recipeSha256', 'providerRecipeSha256']) ||
      value.build.linkage !== 'external-static-openssl' || !Array.isArray(value.build.nodeConfigure) || value.build.nodeConfigure.length > 32 ||
      value.build.nodeConfigure.some(flag => typeof flag !== 'string' || !flag.length || flag.length > 8192 || /[\r\n\0]/.test(flag)) ||
      !value.build.nodeConfigure.includes('--shared-openssl') || !value.build.nodeConfigure.includes('--without-node-options') ||
      typeof value.build.providerTarget !== 'string' || value.build.providerTarget.length > 128 ||
      !['providerIdentitySha256', 'recipeSha256', 'providerRecipeSha256'].every(key => hashPattern.test(value.build[key])) ||
      !Array.isArray(value.files) || value.files.length !== 3) fail('SDK_RUNTIME_MANIFEST_INVALID');
  const required = [value.executable, 'LICENSE-node.txt', 'LICENSE-openssl.txt'].sort();
  let total = 0;
  for (const [index, file] of value.files.entries()) {
    if (!exact(file, ['path', 'sha256', 'bytes', 'mode']) || file.path !== required[index] || !hashPattern.test(file.sha256) ||
        !Number.isSafeInteger(file.bytes) || file.bytes < 1 || file.bytes > (file.path === value.executable ? fileLimit : manifestLimit) ||
        file.mode !== (file.path === value.executable ? 0o700 : 0o600)) fail('SDK_RUNTIME_MANIFEST_INVALID');
    total += file.bytes;
  }
  if (total > 768 * 1024 * 1024) fail('SDK_RUNTIME_INPUT_SIZE');
  return Object.freeze(JSON.parse(JSON.stringify(value)));
}
function manifestInput(file, expectedSha256, protectedInput) {
  if (!hashPattern.test(expectedSha256)) fail('SDK_RUNTIME_MANIFEST_PIN_REQUIRED');
  if (protectedInput) { privatePath(path.dirname(file), true); privatePath(file); }
  const bytes = smallFile(file); if (digest(bytes) !== expectedSha256) fail('SDK_RUNTIME_MANIFEST_PIN_MISMATCH');
  let value; try { value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); } catch { fail('SDK_RUNTIME_MANIFEST_INVALID'); }
  const manifest = validateSdkRuntimeManifest(value);
  if (manifest.platform !== process.platform || manifest.architecture !== process.arch) fail('SDK_RUNTIME_TARGET_MISMATCH');
  return { bytes, manifest };
}
export function admitSdkRuntimeArtifact(options) {
  const file = fullPath(options.manifestFile), { manifest } = manifestInput(file, options.manifestSha256, options.protectedInput === true);
  const root = path.dirname(file);
  for (const entry of manifest.files) {
    const source = path.join(root, entry.path);
    if (options.protectedInput === true) { privatePath(path.dirname(source), true); privatePath(source); }
    const actual = transfer(source, entry.bytes);
    if (actual.bytes !== entry.bytes || actual.sha256 !== entry.sha256) fail('SDK_RUNTIME_BINARY_PIN_MISMATCH');
    if (process.platform !== 'win32' && entry.path === manifest.executable && (lstatSync(source).mode & 0o111) === 0) fail('SDK_RUNTIME_NOT_EXECUTABLE');
  }
  return { manifest, manifestFile: file, manifestSha256: options.manifestSha256, executable: path.join(root, manifest.executable) };
}
function privateWrite(file, bytes, mode = 0o600) {
  const fd = openSync(file, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0), mode);
  try {
    if (process.platform === 'win32') windowsPrivate(file, false, true);
    privatePath(file); let offset = 0;
    while (offset < bytes.length) { const count = writeSync(fd, bytes, offset, bytes.length - offset); if (!count) fail('SDK_RUNTIME_WRITE_FAILED'); offset += count; }
    fsyncSync(fd);
  } finally { closeSync(fd); }
}
/** Copies only independently pinned files into a new immutable owner-only generation. */
export function installSdkRuntime(options) {
  const source = fullPath(options.manifestFile), expected = options.manifestSha256;
  const { bytes, manifest } = manifestInput(source, expected, false), destination = createPrivateDirectory(fullPath(options.directory));
  const generation = path.join(destination, expected), manifestFile = path.join(generation, 'runtime.json');
  if (existsSync(generation)) {
    const retained = admitSdkRuntimeArtifact({ manifestFile, manifestSha256: expected, protectedInput: true });
    return runtimeReceipt(retained, true);
  }
  const stage = createPrivateDirectory(path.join(destination, `.install-${randomUUID()}`));
  try {
    createPrivateDirectory(path.join(stage, 'bin'));
    for (const entry of manifest.files) {
      const from = path.join(path.dirname(source), entry.path), to = path.join(stage, entry.path);
      const fd = openSync(to, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, entry.mode);
      try {
        if (process.platform === 'win32') windowsPrivate(to, false, true); else privatePath(to);
        const actual = transfer(from, entry.bytes, fd);
        if (actual.bytes !== entry.bytes || actual.sha256 !== entry.sha256) fail('SDK_RUNTIME_BINARY_PIN_MISMATCH');
        fsyncSync(fd);
      } finally { closeSync(fd); }
      if (process.platform !== 'win32') chmodSync(to, entry.mode);
    }
    privateWrite(path.join(stage, 'runtime.json'), bytes);
    syncDirectory(path.join(stage, 'bin')); syncDirectory(stage);
    try { renameSync(stage, generation); }
    catch (error) {
      if (!existsSync(generation)) throw error;
      admitSdkRuntimeArtifact({ manifestFile, manifestSha256: expected, protectedInput: true });
    }
    syncDirectory(destination);
    return runtimeReceipt(admitSdkRuntimeArtifact({ manifestFile, manifestSha256: expected, protectedInput: true }), false);
  } finally { if (existsSync(stage)) rmSync(stage, { recursive: true }); }
}
function runtimeReceipt(admitted, replayed) {
  return { schema: 'ki.sdk.runtime-installation.v1', manifestFile: admitted.manifestFile, manifestSha256: admitted.manifestSha256,
    executable: admitted.executable, nodeVersion: admitted.manifest.nodeVersion, opensslVersion: admitted.manifest.opensslVersion, replayed,
    environment: { KI_SDK_RUNTIME_MANIFEST_FILE: admitted.manifestFile, KI_SDK_RUNTIME_MANIFEST_SHA256: admitted.manifestSha256 } };
}
export function installSdkRuntimeFromArguments(argv) {
  if (!Array.isArray(argv) || argv.length !== 6) fail('SDK_RUNTIME_INSTALL_ARGUMENTS');
  const values = Object.create(null);
  for (let i = 0; i < argv.length; i += 2) {
    if (!['--manifest', '--sha256', '--directory'].includes(argv[i]) || Object.hasOwn(values, argv[i]) || typeof argv[i + 1] !== 'string') fail('SDK_RUNTIME_INSTALL_ARGUMENTS');
    values[argv[i]] = argv[i + 1];
  }
  return installSdkRuntime({ manifestFile: values['--manifest'], manifestSha256: values['--sha256'], directory: values['--directory'] });
}
export function requireSdkRuntimeProvider() {
  const parse = value => /^(\d+)\.(\d+)\.(\d+)(?:\+[^\s]+)?$/.exec(value ?? '')?.slice(1).map(Number);
  const node = parse(process.versions.node), openssl = parse(process.versions.openssl);
  if (!node || !((node[0] === 24 && node[1] >= 23) || (node[0] === 26 && node[1] >= 14)) ||
      !openssl || openssl[0] !== 3 || !(openssl[1] > 5 || openssl[1] === 5 && openssl[2] >= 10)) fail('SDK_RUNTIME_PROVIDER_REQUIRED');
}
const injectedName = name => /^(?:NODE_OPTIONS|NODE_PATH|NODE_TLS_REJECT_UNAUTHORIZED|OPENSSL_CONF|OPENSSL_CONF_INCLUDE|OPENSSL_MODULES|OPENSSL_ENGINES|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_.*)$/i.test(name);
function cleanEnvironment(source) {
  const result = { ...source };
  for (const key of Object.keys(result)) if (injectedName(key)) delete result[key];
  return result;
}
function selectRuntimePath(environment, executable) {
  const directory = path.dirname(executable), keys = Object.keys(environment).filter(name => process.platform === 'win32' ? name.toLowerCase() === 'path' : name === 'PATH');
  const inherited = keys.length ? environment[keys[0]] ?? '' : '';
  const entries = inherited.split(path.delimiter).filter(value => value && (process.platform === 'win32' ? value.toLowerCase() !== directory.toLowerCase() : value !== directory));
  for (const key of keys) delete environment[key];
  environment.PATH = [directory, ...entries].join(path.delimiter);
}
function cleanCurrentProcess() {
  if (Object.entries(process.env).some(([name, value]) => value && injectedName(name)) ||
      process.execArgv.some(value => /^--openssl-/.test(value) || /^(?:--(?:import|require|loader|experimental-loader|use-openssl-ca|use-bundled-ca)|-r)(?:=|$)/.test(value))) fail('SDK_RUNTIME_INJECTION_REFUSED');
}
/** Runs before command/client/key imports. This function never opens a network connection. */
export async function ensureSdkRuntime(options) {
  const entry = fullPath(options.entry); ordinary(entry);
  const argv = options.argv ?? process.argv.slice(2);
  if (!Array.isArray(argv) || argv.length > 4096 || argv.some(value => typeof value !== 'string' || value.includes('\0') || value.length > 131072)) fail('SDK_RUNTIME_ARGUMENTS');
  const manifestFile = options.manifestFile ?? process.env.KI_SDK_RUNTIME_MANIFEST_FILE;
  const manifestSha256 = options.manifestSha256 ?? process.env.KI_SDK_RUNTIME_MANIFEST_SHA256;
  if (!manifestFile && !manifestSha256) { cleanCurrentProcess(); requireSdkRuntimeProvider(); selectRuntimePath(process.env, process.execPath); return true; }
  if (!manifestFile || !manifestSha256) fail('SDK_RUNTIME_MANIFEST_PIN_REQUIRED');
  const admitted = admitSdkRuntimeArtifact({ manifestFile, manifestSha256, protectedInput: true });
  if (realpathSync(process.execPath) === admitted.executable) {
    cleanCurrentProcess(); requireSdkRuntimeProvider();
    if (process.versions.node !== admitted.manifest.nodeVersion || process.versions.openssl !== admitted.manifest.opensslVersion) fail('SDK_RUNTIME_COMPILED_IDENTITY_MISMATCH');
    selectRuntimePath(process.env, admitted.executable);
    return true;
  }
  if (process.env.KI_SDK_RUNTIME_ACTIVE_PIN) fail('SDK_RUNTIME_REEXEC_REFUSED');
  const environment = cleanEnvironment(process.env);
  selectRuntimePath(environment, admitted.executable);
  environment.KI_SDK_RUNTIME_MANIFEST_FILE = admitted.manifestFile;
  environment.KI_SDK_RUNTIME_MANIFEST_SHA256 = admitted.manifestSha256;
  environment.KI_SDK_RUNTIME_ACTIVE_PIN = admitted.manifestSha256;
  await new Promise((resolve, reject) => {
    const child = spawn(admitted.executable, [entry, ...argv], { env: environment, cwd: process.cwd(), stdio: 'inherit', windowsHide: false, shell: false });
    const interrupt = signal => { if (!child.killed) child.kill(signal); };
    const onInterrupt = () => interrupt('SIGINT'), onTerminate = () => interrupt('SIGTERM');
    process.on('SIGINT', onInterrupt); process.on('SIGTERM', onTerminate);
    const cleanup = () => { process.off('SIGINT', onInterrupt); process.off('SIGTERM', onTerminate); };
    child.once('error', () => { cleanup(); reject(Object.assign(new Error('SDK_RUNTIME_LAUNCH_FAILED'), { code: 'SDK_RUNTIME_LAUNCH_FAILED' })); });
    child.once('exit', (code, signal) => { cleanup(); process.exitCode = code ?? (signal === 'SIGINT' ? 130 : 143); resolve(); });
  });
  return false;
}
