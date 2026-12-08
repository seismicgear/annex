#!/usr/bin/env node
// Source-only bootstrap recipe. Invocation is an explicit local build; importing does no work.
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { chmod, copyFile, lstat, mkdir, mkdtemp, readFile, readdir, realpath, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  SDK_NODE_SOURCE, SDK_OPENSSL_SOURCE, sdkRuntimeFileDigest, validateSdkRuntimeManifest, installSdkRuntime,
  assertPrivateSdkRuntimePath, protectCreatedSdkRuntimePath, copyPinnedSdkRuntimeFile,
} from '../packages/protocol/runtime/node-runtime.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const providerPath = path.join(root, 'scripts', 'vendor', 'forge-prepare-runtime-crypto.mjs');
const providerPin = '0e2f7cb163b7268d58f58b2c8a74d7694b2cc0b8bdef526acc73ef9df5db43de';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const refuse = code => { throw Object.assign(new Error(code), { code }); };
function absolute(file) {
  if (typeof file !== 'string' || !path.isAbsolute(file) || path.resolve(file) !== file || /[\r\n\0]/.test(file) ||
      process.platform === 'win32' && (!/^[A-Za-z]:\\/.test(file) || /["%!&|<>^]/.test(file))) refuse('SDK_RUNTIME_BUILD_PATH_INVALID');
  return file;
}
async function ordinary(file, directory = false) {
  absolute(file);
  const stat = await lstat(file);
  if (stat.isSymbolicLink() || !(directory ? stat.isDirectory() : stat.isFile()) || await realpath(file) !== file) refuse('SDK_RUNTIME_BUILD_PATH_INVALID');
  return stat;
}
async function privateBuildRoot(file) {
  absolute(file);
  const parent = path.dirname(file); await ordinary(parent, true);
  for (let value = parent; ; value = path.dirname(value)) { if ((await lstat(value)).isSymbolicLink()) refuse('SDK_RUNTIME_BUILD_PATH_INVALID'); if (path.dirname(value) === value) break; }
  let created = true;
  await mkdir(file, { mode: 0o700, recursive: false }).catch(error => { if (error.code !== 'EEXIST') throw error; created = false; });
  if (created) protectCreatedSdkRuntimePath(file, true); else assertPrivateSdkRuntimePath(file, true);
  const stat = await ordinary(file, true);
  if (process.platform !== 'win32' && (stat.uid !== process.getuid?.() || (stat.mode & 0o077) !== 0)) refuse('SDK_RUNTIME_BUILD_PERMISSIONS');
  return file;
}
function buildEnvironment(input) {
  const allowed = ['PATH', 'Path', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA',
    'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'SDKROOT', 'MACOSX_DEPLOYMENT_TARGET',
    'INCLUDE', 'LIB', 'LIBPATH', 'VCINSTALLDIR', 'VSINSTALLDIR', 'VisualStudioVersion', 'VSCMD_VER', 'VSCMD_ARG_TGT_ARCH', 'VSCMD_ARG_HOST_ARCH'];
  const env = {};
  for (const name of allowed) if (typeof input[name] === 'string') env[name] = input[name];
  env.NUMBER_OF_PROCESSORS = '2'; env.MAKEFLAGS = '-j2'; env.CMAKE_BUILD_PARALLEL_LEVEL = '2';
  if (process.platform === 'win32') {
    const systemRoot = absolute(env.SystemRoot ?? env.WINDIR);
    if (env.SystemRoot && env.WINDIR && env.SystemRoot.toLowerCase() !== env.WINDIR.toLowerCase()) refuse('SDK_RUNTIME_BUILD_PATH_INVALID');
    env.ComSpec = path.join(systemRoot, 'System32', 'cmd.exe');
  }
  return env;
}
function run(program, args, { cwd, env, capture = false, timeout = 120000, windowsVerbatimArguments = false } = {}) {
  const result = spawnSync(program, args, { cwd, env, encoding: 'utf8', timeout, maxBuffer: 32 * 1024 * 1024,
    stdio: capture ? ['ignore', 'pipe', 'pipe'] : ['ignore', 2, 2], windowsHide: true, windowsVerbatimArguments });
  if (result.error || result.status !== 0) refuse('SDK_RUNTIME_BUILD_COMMAND_FAILED');
  return String(result.stdout ?? '');
}
function providerSpawn(program, args, options = {}) {
  return spawnSync(program, args, { ...options, ...(options.stdio === 'inherit' ? { stdio: ['ignore', 2, 2] } : {}) });
}
function assertArchive(file, expected, maximum) {
  const actual = sdkRuntimeFileDigest(absolute(file), maximum);
  if (actual.sha256 !== expected) refuse('SDK_RUNTIME_SOURCE_PIN_MISMATCH');
  return actual;
}
async function sourceArchive(file, stage, env) {
  assertArchive(file, SDK_NODE_SOURCE.sha256, SDK_NODE_SOURCE.maximumBytes);
  const entries = run('tar', ['-tJf', file], { env, capture: true }).split(/\r?\n/).filter(Boolean);
  if (!entries.length || entries.length > 200000 || entries.some(name => !name.startsWith('node-v24.23.0/') || name.includes('\\') || name.split('/').includes('..'))) refuse('SDK_RUNTIME_SOURCE_LAYOUT');
  run('tar', ['-xJf', file, '-C', stage], { env });
  const source = path.join(stage, 'node-v24.23.0'); await ordinary(source, true);
  await ordinary(path.join(source, 'configure.py')); await ordinary(path.join(source, 'vcbuild.bat'));
  return source;
}
async function artifactFile(file, bytes, mode) {
  await writeFile(file, bytes, { flag: 'wx', mode });
  if (process.platform !== 'win32') await chmod(file, mode);
}
/** No downloader is used by this bootstrap. Both maintained source archives are independently pinned inputs. */
export async function prepareSdkRuntime(options = {}) {
  const buildRoot = await privateBuildRoot(absolute(options.buildRoot)), output = absolute(options.output);
  const suppliedNodeArchive = absolute(options.nodeArchive), suppliedOpenSslArchive = absolute(options.opensslArchive);
  const platform = process.platform, architecture = process.arch;
  const supported = platform === 'linux' || platform === 'darwin' ? ['x64', 'arm64'].includes(architecture) : platform === 'win32' && architecture === 'x64';
  if (!supported) refuse('SDK_RUNTIME_BUILD_TARGET_UNSUPPORTED');
  await ordinary(path.dirname(output), true);
  if (await lstat(output).catch(error => { if (error.code === 'ENOENT') return null; throw error; })) refuse('SDK_RUNTIME_OUTPUT_EXISTS');
  const inputs = await mkdtemp(path.join(buildRoot, '.runtime-sources-'));
  protectCreatedSdkRuntimePath(inputs, true);
  try {
  const nodeArchive = path.join(inputs, 'node-source.tar.xz'), opensslArchive = path.join(inputs, 'openssl-source.tar.gz');
  copyPinnedSdkRuntimeFile({ source: suppliedNodeArchive, destination: nodeArchive, sha256: SDK_NODE_SOURCE.sha256, maximumBytes: SDK_NODE_SOURCE.maximumBytes });
  copyPinnedSdkRuntimeFile({ source: suppliedOpenSslArchive, destination: opensslArchive, sha256: SDK_OPENSSL_SOURCE.sha256, maximumBytes: SDK_OPENSSL_SOURCE.bytes, bytes: SDK_OPENSSL_SOURCE.bytes });
  if ((await ordinary(providerPath)).size !== 17261 || digest(await readFile(providerPath)) !== providerPin) refuse('SDK_RUNTIME_PROVIDER_RECIPE_PIN');
  // Import follows its published byte pin. No private Git dependency or source rewrite is involved.
  const { prepareRuntimeCrypto, OPENSSL_SOURCE } = await import(pathToFileURL(providerPath).href);
  if (OPENSSL_SOURCE.version !== SDK_OPENSSL_SOURCE.version || OPENSSL_SOURCE.sha256 !== SDK_OPENSSL_SOURCE.sha256) refuse('SDK_RUNTIME_PROVIDER_RECIPE_PIN');
  const env = buildEnvironment(options.environment ?? process.env);
  env.FORGE_OPENSSL_SOURCE_ARCHIVE = opensslArchive; env.FORGE_OPENSSL_OFFLINE = '1';
  const provider = await prepareRuntimeCrypto({ sourceRoot: root, buildRoot, environment: env, platform, architecture,
    allowBootstrap: true, offline: true, spawn: providerSpawn, fetcher: () => refuse('SDK_RUNTIME_OFFLINE_SOURCES_REQUIRED') });
  // --shared-openssl is upstream's external-provider selector. Only pinned static
  // archives are present in its selected search directory; no runtime DLL fallback is shipped.
  const libs = await readdir(path.join(provider.prefix, 'lib'));
  if (libs.some(name => /(?:\.so(?:\.|$)|\.dylib$|\.dll$)/i.test(name)) || provider.identity.static !== true) refuse('SDK_RUNTIME_STATIC_PROVIDER_REQUIRED');
  const stage = await mkdtemp(path.join(buildRoot, '.node-runtime-'));
  const artifact = await mkdtemp(path.join(path.dirname(output), '.sdk-runtime-artifact-'));
  protectCreatedSdkRuntimePath(stage, true); protectCreatedSdkRuntimePath(artifact, true);
  try {
    const source = await sourceArchive(nodeArchive, stage, env);
    const linkLibraries = platform === 'win32'
      ? ['libssl', 'libcrypto', ...provider.recipe.link.map(name => name.replace(/\.lib$/i, ''))]
      : ['ssl', 'crypto', ...provider.recipe.link.filter(name => name.startsWith('-l')).map(name => name.slice(2)), ...(provider.recipe.link.includes('-pthread') ? ['pthread'] : [])];
    const configure = ['--shared-openssl', '--shared-openssl-includes=' + path.join(provider.prefix, 'include'),
      '--shared-openssl-libpath=' + path.join(provider.prefix, 'lib'),
      '--shared-openssl-libname=' + linkLibraries.join(','),
      '--without-node-options', '--without-npm', '--without-corepack', '--download=none', '--with-intl=full-icu', '--dest-cpu=' + architecture];
    const buildEnv = { ...provider.env, NUMBER_OF_PROCESSORS: '2', MAKEFLAGS: '-j2', CMAKE_BUILD_PARALLEL_LEVEL: '2' };
    if (platform === 'win32') {
      // vcbuild.bat at v24.23.0 explicitly forwards config_flags to configure.py.
      // Its default is Release; omitting the "release" alias avoids its cctest switch.
      // Node common.gypi selects /MT for the executable (node_shared=false).
      // OpenSSL VC-noCE-common selects /MT /Zl for no-shared libraries.
      // GYP_DEFINES/CFLAGS/CL are not inherited, so no /MD override enters either build.
      if (provider.recipe.target !== 'x86_64-pc-windows-msvc' || buildEnv.VSCMD_ARG_TGT_ARCH && buildEnv.VSCMD_ARG_TGT_ARCH.toLowerCase() !== 'x64')
        refuse('SDK_RUNTIME_BUILD_TOOLCHAIN_TARGET');
      buildEnv.config_flags = configure.map(flag => '"' + flag + '"').join(' ');
      buildEnv.msbuild_args = '/m:2';
      const batch = path.join(source, 'vcbuild.bat'); absolute(batch);
      run(buildEnv.ComSpec, ['/d', '/s', '/c', 'call "' + batch + '" x64 ltcg nonpm nocorepack no-cctest'],
        { cwd: source, env: buildEnv, timeout: 4 * 60 * 60 * 1000, windowsVerbatimArguments: true });
    } else {
      run('python3', ['configure.py', ...configure], { cwd: source, env: buildEnv, timeout: 120000 });
      run('make', ['-j2', 'node'], { cwd: source, env: buildEnv, timeout: 4 * 60 * 60 * 1000 });
    }
    const executable = platform === 'win32' ? 'bin/node.exe' : 'bin/node';
    const binary = path.join(source, 'out', 'Release', platform === 'win32' ? 'node.exe' : 'node'); await ordinary(binary);
    // Actual produced executable identity, no credential, external request or synthetic key.
    const measured = JSON.parse(run(binary, ['-p', 'JSON.stringify({node:process.versions.node,openssl:process.versions.openssl,platform:process.platform,architecture:process.arch})'],
      { cwd: source, env: buildEnv, capture: true, timeout: 15000 }));
    if (measured.node !== SDK_NODE_SOURCE.version || measured.openssl !== SDK_OPENSSL_SOURCE.version || measured.platform !== platform || measured.architecture !== architecture) refuse('SDK_RUNTIME_COMPILED_IDENTITY_MISMATCH');
    await mkdir(path.join(artifact, 'bin'), { mode: 0o700 });
    await copyFile(binary, path.join(artifact, executable)); if (platform !== 'win32') await chmod(path.join(artifact, executable), 0o700);
    await artifactFile(path.join(artifact, 'LICENSE-node.txt'), await readFile(path.join(source, 'LICENSE')), 0o600);
    const opensslLicense = run('tar', ['-xOzf', opensslArchive, 'openssl-3.5.10/LICENSE.txt'], { env, capture: true });
    if (!opensslLicense || Buffer.byteLength(opensslLicense) > 1024 * 1024) refuse('SDK_RUNTIME_LICENSE_REQUIRED');
    await artifactFile(path.join(artifact, 'LICENSE-openssl.txt'), opensslLicense, 0o600);
    const names = [executable, 'LICENSE-node.txt', 'LICENSE-openssl.txt'].sort();
    const files = names.map(name => ({ path: name, ...sdkRuntimeFileDigest(path.join(artifact, name)), mode: name === executable ? 0o700 : 0o600 }));
    const manifest = validateSdkRuntimeManifest({ schema: 'ki.sdk.node-runtime.v1', version: 1, platform, architecture,
      nodeVersion: measured.node, opensslVersion: measured.openssl, executable,
      sources: { node: SDK_NODE_SOURCE, openssl: SDK_OPENSSL_SOURCE },
      build: { linkage: 'external-static-openssl', nodeConfigure: configure, providerTarget: provider.recipe.target,
        providerIdentitySha256: digest(Buffer.from(JSON.stringify(provider.identity))), recipeSha256: digest(await readFile(fileURLToPath(import.meta.url))), providerRecipeSha256: providerPin }, files });
    const bytes = Buffer.from(JSON.stringify(manifest, null, 2) + '\n');
    await artifactFile(path.join(artifact, 'runtime.json'), bytes, 0o600);
    await rename(artifact, output);
    const result = { schema: 'ki.sdk.runtime-build.v1', manifestFile: path.join(output, 'runtime.json'), manifestSha256: digest(bytes),
      executable: path.join(output, executable), nodeVersion: measured.node, opensslVersion: measured.openssl };
    if (options.installDirectory) return { ...result, installation: installSdkRuntime({ manifestFile: result.manifestFile,
      manifestSha256: result.manifestSha256, directory: absolute(options.installDirectory) }) };
    return result;
  } finally {
    await rm(stage, { recursive: true, force: true }); await rm(artifact, { recursive: true, force: true });
  }
  } finally { await rm(inputs, { recursive: true, force: true }); }
}
async function cli(argv) {
  const names = new Map([['--node-archive', 'nodeArchive'], ['--openssl-archive', 'opensslArchive'], ['--build-root', 'buildRoot'], ['--output', 'output'], ['--install-directory', 'installDirectory']]);
  const options = {};
  if (argv.length % 2) refuse('SDK_RUNTIME_BUILD_ARGUMENTS');
  for (let index = 0; index < argv.length; index += 2) {
    const key = names.get(argv[index]); if (!key || Object.hasOwn(options, key) || !argv[index + 1]) refuse('SDK_RUNTIME_BUILD_ARGUMENTS');
    options[key] = argv[index + 1];
  }
  if (!options.nodeArchive || !options.opensslArchive || !options.buildRoot || !options.output) refuse('SDK_RUNTIME_BUILD_ARGUMENTS');
  console.log(JSON.stringify(await prepareSdkRuntime(options)));
}
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  cli(process.argv.slice(2)).catch(error => { process.stderr.write((error?.code ?? 'SDK_RUNTIME_BUILD_REFUSED') + '\n'); process.exitCode = 1; });
}
