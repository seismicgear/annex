'use strict';
// This independently installed loader imports only Node builtins until its
// complete owner-pinned verifier closure has been admitted.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { Worker } = require('node:worker_threads');
const { pathToFileURL } = require('node:url');
const fail = code => { throw Object.assign(new Error(code), { code }); };
const hash = /^[a-f0-9]{64}$/;
function exact(value, fields) { return value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field)); }
function contained(root,file) { const relative=path.relative(root,file);return relative===''||relative!=='..'&&!relative.startsWith('..'+path.sep)&&!path.isAbsolute(relative); }
function plain(file, directory = false) {
  if (typeof file !== 'string' || !path.isAbsolute(file) || path.resolve(file) !== file || fs.realpathSync(file) !== file || /[\u0000-\u001f]/.test(file)) fail('RTC_BOOTSTRAP_PATH');
  for (let current = file;; current = path.dirname(current)) { if (fs.lstatSync(current).isSymbolicLink()) fail('RTC_BOOTSTRAP_LINK'); if (path.dirname(current) === current) break; }
  const stat = fs.lstatSync(file);
  if (directory ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1) fail('RTC_BOOTSTRAP_FILE');
  return stat;
}
let windowsAclWorker = null;
function startWindowsAclWorker(executable, root) {
  const signalBuf = new SharedArrayBuffer(8);
  const signal = new Int32Array(signalBuf);
  const script = "$ErrorActionPreference='Stop';$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;while($null -ne ($line=[Console]::In.ReadLine())){try{$r=ConvertFrom-Json $line;$p=[IO.Path]::GetFullPath($r.path);if([IO.DriveInfo]::new([IO.Path]::GetPathRoot($p)).DriveType-eq[IO.DriveType]::Network){throw 'network'};$q=$p;while($q){$i=Get-Item -LiteralPath $q -Force;if(($i.Attributes-band[IO.FileAttributes]::ReparsePoint)-ne 0){throw 'reparse'};$q=[IO.Path]::GetDirectoryName($q)};$a=Get-Acl -LiteralPath $p;if($a.GetOwner([Security.Principal.SecurityIdentifier]).Value-ne$sid.Value-or-not$a.AreAccessRulesProtected){throw 'owner'};$v=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));if($v.Count-ne 1-or$v[0].IdentityReference.Value-ne$sid.Value-or$v[0].AccessControlType-ne[Security.AccessControl.AccessControlType]::Allow-or$v[0].FileSystemRights-ne[Security.AccessControl.FileSystemRights]::FullControl){throw 'acl'};[Console]::Out.WriteLine('private')}catch{[Console]::Out.WriteLine('error')}[Console]::Out.Flush()}";
  const workerCode = "const { parentPort, workerData } = require('node:worker_threads');\nconst { spawn } = require('node:child_process');\nconst signal = new Int32Array(workerData.signalBuf);\nconst child = spawn(workerData.executable, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', workerData.script], {\n  stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true,\n  env: { SystemRoot: workerData.root, WINDIR: workerData.root },\n});\nAtomics.store(signal, 1, child.pid || 0); child.unref();\nlet buffer = '', waiting = false;\nfunction finish(code) { if (!waiting) return; waiting = false; Atomics.store(signal, 0, code); Atomics.notify(signal, 0, 1); }\nchild.stdout.setEncoding('utf8');\nchild.stdout.on('data', chunk => {\n  buffer += chunk;\n  const nl = buffer.indexOf('\\n');\n  if (nl !== -1) { const line = buffer.slice(0, nl).trim(); buffer = buffer.slice(nl + 1); finish(line === 'private' ? 1 : 2); }\n});\nchild.on('error', () => finish(2));\nchild.on('exit', () => finish(2));\nparentPort.on('message', line => { waiting = true; try { child.stdin.write(line + '\\n'); } catch { finish(2); } });";
  const worker = new Worker(workerCode, { eval: true, execArgv: [], workerData: { executable, root, script, signalBuf } });
  worker.unref();
  worker.on('error', () => { if (windowsAclWorker?.worker === worker) windowsAclWorker = null; });
  worker.on('exit', () => { if (windowsAclWorker?.worker === worker) windowsAclWorker = null; });
  const cleanup = () => { const pid = Atomics.load(signal, 1); if (pid > 0) { try { process.kill(pid); } catch {} } try { worker.terminate(); } catch {} }; process.once('exit', cleanup); windowsAclWorker = { worker, signal, executable, root, cleanup };
  return windowsAclWorker;
}
function privatePath(file, directory = false) {
  const stat = plain(file, directory);
  if (process.platform !== 'win32') { if (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0) fail('RTC_BOOTSTRAP_PERMISSIONS'); return; }
  const root = process.env.SystemRoot ?? process.env.WINDIR;
  if (!root || !/^[A-Za-z]:\\/.test(root) || process.env.SystemRoot && process.env.WINDIR && process.env.SystemRoot.toLowerCase() !== process.env.WINDIR.toLowerCase()) fail('RTC_BOOTSTRAP_OS');
  let active = windowsAclWorker;
  if (!active || active.root !== root) {
    plain(root, true); let powershell = path.join(root, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'); if (fs.lstatSync(powershell).nlink !== 1) { const alternate = 'C:\\Program Files\\PowerShell\\7\\pwsh.exe'; if (!fs.existsSync(alternate) || fs.lstatSync(alternate).nlink !== 1) fail('RTC_BOOTSTRAP_OS'); powershell = alternate; } plain(powershell);
    active = startWindowsAclWorker(powershell, root);
  }
  Atomics.store(active.signal, 0, 0);
  active.worker.postMessage(JSON.stringify({ path: file }));
  const waited = Atomics.wait(active.signal, 0, 0, 15000);
  if (waited === 'timed-out' || Atomics.load(active.signal, 0) !== 1) {
    active.cleanup();
    if (windowsAclWorker === active) windowsAclWorker = null;
    fail('RTC_BOOTSTRAP_PERMISSIONS');
  }
}
function bytes(file, limit) {
  const stat = plain(file); if (stat.size < 1 || stat.size > limit) fail('RTC_BOOTSTRAP_SIZE');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0)), value = Buffer.alloc(stat.size);
  try { const before = fs.fstatSync(fd); if (before.ino !== stat.ino || before.dev !== stat.dev || before.size !== stat.size) fail('RTC_BOOTSTRAP_CHANGED');
    let offset = 0; while (offset < value.length) { const count = fs.readSync(fd,value,offset,value.length-offset,offset); if (!count) fail('RTC_BOOTSTRAP_CHANGED'); offset += count; }
    const after = fs.fstatSync(fd), retained = fs.lstatSync(file); if (after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || retained.dev !== before.dev || retained.ino !== before.ino) fail('RTC_BOOTSTRAP_CHANGED'); return value;
  } finally { fs.closeSync(fd); }
}
function digest(file, limit) {
  const stat = plain(file); if (stat.size < 0 || stat.size > limit) fail('RTC_BOOTSTRAP_SIZE');
  const fd = fs.openSync(file,fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0)), buffer = Buffer.alloc(1024*1024), state = crypto.createHash('sha256'); let offset = 0;
  try { const before = fs.fstatSync(fd); if (before.ino !== stat.ino || before.dev !== stat.dev || before.size !== stat.size) fail('RTC_BOOTSTRAP_CHANGED');
    for (;;) { const count = fs.readSync(fd,buffer,0,buffer.length,offset); if (!count) break; offset += count; if (offset > stat.size) fail('RTC_BOOTSTRAP_CHANGED'); state.update(buffer.subarray(0,count)); }
    const after = fs.fstatSync(fd), retained = fs.lstatSync(file); if (offset !== stat.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || retained.dev !== before.dev || retained.ino !== before.ino) fail('RTC_BOOTSTRAP_CHANGED'); return { sha256:state.digest('hex'), bytes:offset };
  } finally { buffer.fill(0); fs.closeSync(fd); }
}
function canonical(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' && Number.isSafeInteger(value) && !Object.is(value,-0)) return String(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && Object.getPrototypeOf(value) === Object.prototype) return '{' + Object.keys(value).sort().map(key => JSON.stringify(key)+':'+canonical(value[key])).join(',') + '}';
  fail('RTC_BOOTSTRAP_JSON');
}
function document(file,limit) { const raw = bytes(file,limit), text = new TextDecoder('utf-8',{fatal:true}).decode(raw), value = JSON.parse(text); if (canonical(value) !== text) fail('RTC_BOOTSTRAP_NONCANONICAL'); return { raw,value }; }

function admitVerifierClosure(configurationFile, scope) {
  if (process.execArgv.length || Object.entries(process.env).some(([key, value]) => value && /^(?:NODE_OPTIONS|NODE_PATH|NODE_TLS_REJECT_UNAUTHORIZED|OPENSSL_CONF|OPENSSL_CONF_INCLUDE|OPENSSL_MODULES|OPENSSL_ENGINES|LD_.*|DYLD_.*|GLIBC_TUNABLES)$/i.test(key))) fail('RTC_BOOTSTRAP_INJECTION');
  privatePath(path.dirname(configurationFile), true); privatePath(configurationFile);
  const configuration = document(configurationFile, 65536).value;
  if (!exact(configuration, ['schema', 'nodeExecutable', 'nodeSha256', 'bootstrapFile', 'bootstrapSha256', 'bootstrapLockSha256', 'admissions']) ||
      configuration.schema !== 'ki.rtc.source-bootstrap.v1' || !hash.test(configuration.nodeSha256) || !hash.test(configuration.bootstrapSha256) ||
      !hash.test(configuration.bootstrapLockSha256) || !Array.isArray(configuration.admissions) || !configuration.admissions.length || configuration.admissions.length > 4)
    fail('RTC_BOOTSTRAP_CONFIGURATION');
  for (const file of [configuration.nodeExecutable, configuration.bootstrapFile]) { privatePath(path.dirname(file), true); privatePath(file); }
  if (configuration.nodeExecutable !== fs.realpathSync(process.execPath) || configuration.bootstrapFile !== fs.realpathSync(__filename) ||
      digest(configuration.nodeExecutable, 768 * 1024 * 1024).sha256 !== configuration.nodeSha256 ||
      digest(configuration.bootstrapFile, 128 * 1024).sha256 !== configuration.bootstrapSha256) fail('RTC_BOOTSTRAP_PIN');
  const [major, minor, patch] = process.versions.node.split('.').map(Number);
  if (![major, minor, patch].every(Number.isSafeInteger) || !(major === 24 && minor >= 23 || major === 26 && minor >= 14)) fail('RTC_BOOTSTRAP_RUNTIME');
  const root = path.dirname(configuration.bootstrapFile);
  if (contained(root, configurationFile)) fail('RTC_BOOTSTRAP_CUSTODY_SEPARATION');
  let selected = [];
  if (scope !== undefined) {
    plain(scope.sourceRoot, true);
    selected = configuration.admissions.filter(item => item.repository === scope.repository && item.packageVersion === scope.packageVersion && item.sourceDirectory === scope.sourceRoot);
    if (selected.length !== 1) fail('RTC_BOOTSTRAP_SOURCE_SCOPE');
  }
  const seen = new Set();
  for (const admission of configuration.admissions) {
    if (!exact(admission, ['repository', 'packageVersion', 'sourceDirectory', 'releaseDirectory', 'authorityDirectory', 'manifestSha256', 'minimumReleaseSequence', 'minimumSecurityEpoch']) ||
        !['seismicgear/rtc', 'seismicgear/webrtc', 'seismicgear/annex'].includes(admission.repository) || typeof admission.packageVersion !== 'string' || admission.packageVersion.length > 128 ||
        !hash.test(admission.manifestSha256) || typeof admission.minimumReleaseSequence !== 'string' || !/^[1-9][0-9]{0,19}$/.test(admission.minimumReleaseSequence) ||
        BigInt(admission.minimumReleaseSequence) > 18446744073709551615n || !Number.isSafeInteger(admission.minimumSecurityEpoch) || admission.minimumSecurityEpoch < 1 ||
        seen.has(admission.sourceDirectory)) fail('RTC_BOOTSTRAP_SOURCE_SCOPE');
    seen.add(admission.sourceDirectory);
    for (const directory of [admission.sourceDirectory, admission.releaseDirectory, admission.authorityDirectory]) privatePath(directory, true);
    for (const candidate of [admission.sourceDirectory, admission.releaseDirectory]) {
      for (const trusted of [root, admission.authorityDirectory]) if (contained(candidate, trusted) || contained(trusted, candidate)) fail('RTC_BOOTSTRAP_CUSTODY_SEPARATION');
      if ([configurationFile, configuration.nodeExecutable].some(file => contained(candidate, file))) fail('RTC_BOOTSTRAP_CUSTODY_SEPARATION');
    }
  }
  const lockFile = path.join(root, 'bootstrap-lock.json'); privatePath(lockFile);
  const lockRead = document(lockFile, 16 * 1024 * 1024);
  if (crypto.createHash('sha256').update(lockRead.raw).digest('hex') !== configuration.bootstrapLockSha256) fail('RTC_BOOTSTRAP_LOCK_PIN');
  const lock = lockRead.value;
  if (!exact(lock, ['schema', 'version', 'files']) || lock.schema !== 'ki.rtc.source-bootstrap-lock.v1' || lock.version !== 1 ||
      !Array.isArray(lock.files) || !lock.files.length || lock.files.length > 65536) fail('RTC_BOOTSTRAP_LOCK');
  let total = 0; const expected = new Set();
  for (const [index, entry] of lock.files.entries()) {
    if (!exact(entry, ['path', 'sha256', 'bytes', 'mode']) || typeof entry.path !== 'string' || entry.path.length > 1024 || /[\\:\u0000-\u001f]/.test(entry.path) ||
        entry.path.split('/').some(part => !part || part === '.' || part === '..') || entry.path === 'bootstrap-lock.json' || index > 0 && lock.files[index - 1].path >= entry.path ||
        !hash.test(entry.sha256) || !Number.isSafeInteger(entry.bytes) || entry.bytes < 0 || entry.bytes > 128 * 1024 * 1024 || ![0o600, 0o700].includes(entry.mode))
      fail('RTC_BOOTSTRAP_LOCK');
    total += entry.bytes; if (total > 512 * 1024 * 1024) fail('RTC_BOOTSTRAP_SIZE');
    const file = path.join(root, entry.path); privatePath(file); const actual = digest(file, entry.bytes);
    if (actual.sha256 !== entry.sha256 || actual.bytes !== entry.bytes || process.platform !== 'win32' && (fs.lstatSync(file).mode & 0o777) !== entry.mode)
      fail('RTC_BOOTSTRAP_CLOSURE_PIN');
    expected.add(entry.path);
  }
  let found = 0;
  const walk = (directory, prefix) => {
    privatePath(directory, true);
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const relative = prefix + entry.name; if (relative === 'bootstrap-lock.json') continue;
      if (entry.isDirectory() && !entry.isSymbolicLink()) walk(path.join(directory, entry.name), relative + '/');
      else if (!entry.isFile() || entry.isSymbolicLink() || !expected.has(relative) || ++found > expected.size) fail('RTC_BOOTSTRAP_UNMANIFESTED_FILE');
    }
  };
  walk(root, '');
  if (found !== expected.size || !expected.has('bootstrap-main.mjs') || !expected.has('bootstrap.cjs')) fail('RTC_BOOTSTRAP_CLOSURE');
  return Object.freeze({ root, configuration: Object.freeze(configuration), files: expected,
    selected: selected.length ? Object.freeze({ ...selected[0] }) : null });
}

/** Import only the independently pinned installed loader. Candidate source and
 * public response documents cannot choose an unpinned dependency directory. */
function loadOwnerVerifier(configurationFile, scope) {
  privatePath(path.dirname(configurationFile), true); privatePath(configurationFile);
  const initial = document(configurationFile, 65536);
  const value = initial.value;
  if (!exact(value, ['schema','nodeExecutable','nodeSha256','bootstrapFile','bootstrapSha256','bootstrapLockSha256','admissions']) ||
      value.schema !== 'ki.rtc.source-bootstrap.v1' || !hash.test(value.bootstrapSha256) ||
      !hash.test(value.nodeSha256) || !hash.test(value.bootstrapLockSha256)) fail('RTC_BOOTSTRAP_CONFIGURATION');
  privatePath(path.dirname(value.bootstrapFile), true); privatePath(value.bootstrapFile);
  privatePath(path.dirname(value.nodeExecutable), true); privatePath(value.nodeExecutable);
  if (value.nodeExecutable !== fs.realpathSync(process.execPath) ||
      digest(value.nodeExecutable, 768 * 1024 * 1024).sha256 !== value.nodeSha256 ||
      digest(value.bootstrapFile, 128 * 1024).sha256 !== value.bootstrapSha256) fail('RTC_BOOTSTRAP_PIN');
  const loader = require(value.bootstrapFile);
  if (typeof loader.admitVerifierClosure !== 'function') fail('RTC_BOOTSTRAP_CLOSURE_API');
  const admitted = loader.admitVerifierClosure(configurationFile, scope);
  if (!initial.raw.equals(document(configurationFile, 65536).raw)) fail('RTC_BOOTSTRAP_CHANGED');
  return admitted;
}
module.exports = { admitVerifierClosure, loadOwnerVerifier };
async function main() {
  const args = process.argv.slice(2);
  if (args.length !== 8 || args[0] !== '--configuration' || args[2] !== '--source-root' || args[4] !== '--repository' || args[6] !== '--package-version') fail('RTC_BOOTSTRAP_ARGUMENTS');
  const admitted = admitVerifierClosure(args[1], { sourceRoot: args[3], repository: args[5], packageVersion: args[7] });
  const { admitNativeSource } = await import(pathToFileURL(path.join(admitted.root, 'bootstrap-main.mjs')).href);
  const result = admitNativeSource(admitted.selected);
  process.stdout.write(canonical(result) + '\n');
}
if (require.main === module) main().catch(error => { process.stderr.write(String(error?.code ?? 'RTC_BOOTSTRAP_REFUSED') + '\n'); process.exitCode = 1; });

