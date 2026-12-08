#!/usr/bin/env node
/** Existing Tauri build with approved source and mutable output kept separate. */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { buildPaths, buildEnvironment, admitBuildSource } from './native-build-environment.mjs';
import { prepareRuntimeCrypto } from './prepare-runtime-crypto.mjs';
import { npmCommand } from './build-client.mjs';

const source = process.env.ANNEX_ADMITTED_SOURCE_ROOT || fileURLToPath(new URL('..', import.meta.url));
const selected = buildPaths(source), environment = buildEnvironment(source);
function file(from, to) {
  const stat = fs.lstatSync(from);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || stat.size > 8 * 1024 * 1024) throw Error('ANNEX_TAURI_TOOL_INPUT');
  fs.copyFileSync(from, to);
}
async function prepareTools() {
  await admitBuildSource(selected.sourceRoot, environment);
  fs.mkdirSync(selected.root, { recursive: true });
  const lock = selected.tauriTools + '.lock';
  fs.mkdirSync(lock);
  try {
    if (fs.existsSync(selected.tauriTools) && (!fs.lstatSync(selected.tauriTools).isDirectory() || fs.lstatSync(selected.tauriTools).isSymbolicLink()))
      throw Error('ANNEX_TAURI_TOOL_PATH');
    fs.mkdirSync(selected.tauriTools, { recursive: true, mode: 0o700 });
    for (const name of ['package.json', 'package-lock.json'])
      file(path.join(selected.sourceRoot, 'tools/tauri-cli', name), path.join(selected.tauriTools, name));
    const toolEnvironment = { ...environment, NPM_CONFIG_CACHE: path.join(selected.root, 'npm-cache') };
    for (const key of Object.keys(toolEnvironment)) if (/PRIVATE_KEY|PASSWORD|SECRET|TOKEN|UNLOCK/.test(key)) delete toolEnvironment[key];
    npmCommand(toolEnvironment, ['ci', '--ignore-scripts', '--no-audit', '--no-fund'], selected.tauriTools);
    npmCommand(toolEnvironment, ['audit', 'signatures'], selected.tauriTools);
    const cli = path.join(selected.tauriTools, 'node_modules/@tauri-apps/cli/tauri.js');
    execFileSync(process.execPath, [cli, '--version'], { cwd: selected.tauriTools, env: toolEnvironment, stdio: 'inherit' });
    fs.writeFileSync(path.join(selected.tauriTools, 'annex-tool-receipt.json'), JSON.stringify({
      schema: 'annex-tauri-tool-v1', version: '2.11.2',
      packageLockSha256: createHash('sha256').update(fs.readFileSync(path.join(selected.tauriTools, 'package-lock.json'))).digest('hex')
    }) + '\n', { mode: 0o600 });
    await admitBuildSource(selected.sourceRoot, environment);
    return cli;
  } finally { fs.rmdirSync(lock); }
}
const args = process.argv.slice(2);
if (args.length === 1 && args[0] === '--prepare-tools') {
  await prepareTools();
} else {
  if (args.shift() !== 'build') throw Error('ANNEX_TAURI_BUILD_ARGUMENT');
  let config = {}, target;
  const forwarded = [];
  for (let at = 0; at < args.length; at++) {
    const arg = args[at];
    if (arg === '--config') { if (Object.keys(config).length) throw Error('ANNEX_TAURI_CONFIG'); config = JSON.parse(args[++at]); }
    else if (arg === '--target') { if (target) throw Error('ANNEX_TAURI_TARGET'); target = args[++at]; }
    else forwarded.push(arg);
  }
  if (!['x86_64-unknown-linux-gnu', 'x86_64-pc-windows-msvc', 'x86_64-apple-darwin', 'aarch64-apple-darwin'].includes(target))
    throw Error('ANNEX_TAURI_TARGET');
  if (!config || typeof config !== 'object' || Array.isArray(config)) throw Error('ANNEX_TAURI_CONFIG');
  if (environment.ANNEX_UNSIGNED_DRY_RUN !== 'true' && !/^[a-f0-9]{64}$/.test(environment.ANNEX_RELEASE_ROOT_SHA256 || ''))
    throw Error('ANNEX_RELEASE_ROOT_PIN_REQUIRED');
  // This library path is needed only by the existing Linux package bundler.
  // The admitted Node source/provider/asset steps never inherit it.
  const bundlerLibraryPath = environment.LD_LIBRARY_PATH;
  delete environment.LD_LIBRARY_PATH;
  delete process.env.LD_LIBRARY_PATH;
  environment.TAURI_ENV_TARGET_TRIPLE = target;
  environment.ANNEX_RUNTIME_TARGET = target;
  const admission = await admitBuildSource(selected.sourceRoot, environment);
  const cli = await prepareTools();
  execFileSync(process.execPath, [path.join(selected.sourceRoot, 'scripts/build-desktop.js')],
    { cwd: selected.sourceRoot, env: environment, stdio: 'inherit' });
  const base = JSON.parse(fs.readFileSync(path.join(selected.sourceRoot, 'crates/annex-desktop/tauri.conf.json'), 'utf8'));
  const resourceInputs = target.includes('windows') ? JSON.parse(fs.readFileSync(
    path.join(selected.sourceRoot, 'crates/annex-desktop/tauri.windows.conf.json'), 'utf8')).bundle.resources
    : Object.fromEntries(base.bundle.resources.map(item => [item, item.replaceAll('../', '_up_/')]));
  const resources = {};
  for (const [item, destination] of Object.entries(resourceInputs)) {
    const asset = item.startsWith('../../assets/');
    const from = asset ? path.join(selected.desktopAssets, item.slice('../../assets/'.length))
      : path.resolve(selected.sourceRoot, 'crates/annex-desktop', item);
    resources[from + (item.endsWith('/') ? path.sep : '')] = destination;
  }
  config.build = { ...(config.build || {}), frontendDist: selected.clientDist, beforeBuildCommand: null };
  config.bundle = { ...(config.bundle || {}), resources };
  if (target.includes('apple')) config.bundle.macOS = { ...(config.bundle.macOS || {}), files: {
    ...(config.bundle.macOS?.files || {}),
    'XPCServices/com.annex.desktop.installer.xpc': path.join(selected.desktopAssets, 'macos-installer/com.annex.desktop.installer.xpc')
  }};
  const prepared = await prepareRuntimeCrypto({ sourceRoot: selected.sourceRoot, environment, allowBootstrap: true, offline: true });
  const child = { ...prepared.env };
  if (bundlerLibraryPath) child.LD_LIBRARY_PATH = bundlerLibraryPath;
  execFileSync(process.execPath, [cli, 'build', ...forwarded, '--target', target, '--config', JSON.stringify(config)],
    { cwd: path.join(selected.sourceRoot, 'crates/annex-desktop'), env: child, stdio: 'inherit' });
  if ((await admitBuildSource(selected.sourceRoot, environment)).manifestSha256 !== admission.manifestSha256)
    throw Error('ANNEX_TAURI_SOURCE_CHANGED');
}
