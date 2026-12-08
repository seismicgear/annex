import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { admitBuildSource, buildPaths, buildEnvironment } from './native-build-environment.mjs';

function copySource(input, output, limit = { files: 0, bytes: 0 }) {
  const before = fs.lstatSync(input);
  if (before.isSymbolicLink()) throw Error('ANNEX_FRONTEND_SOURCE_LINK');
  if (before.isDirectory()) {
    fs.mkdirSync(output, { mode: 0o700 });
    for (const name of fs.readdirSync(input).sort()) copySource(path.join(input, name), path.join(output, name), limit);
    return;
  }
  if (!before.isFile() || before.nlink !== 1 || ++limit.files > 32768 || (limit.bytes += before.size) > 512 * 1024 * 1024)
    throw Error('ANNEX_FRONTEND_SOURCE_LIMIT');
  const descriptor = fs.openSync(input, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  try {
    const opened = fs.fstatSync(descriptor);
    if (opened.dev !== before.dev || opened.ino !== before.ino || opened.size !== before.size) throw Error('ANNEX_FRONTEND_SOURCE_CHANGED');
    const bytes = fs.readFileSync(descriptor);
    const after = fs.fstatSync(descriptor), retained = fs.lstatSync(input);
    if (after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs ||
        retained.ino !== before.ino || retained.dev !== before.dev) throw Error('ANNEX_FRONTEND_SOURCE_CHANGED');
    fs.writeFileSync(output, bytes, { flag: 'wx', mode: before.mode & 0o111 ? 0o700 : 0o600 });
  } finally { fs.closeSync(descriptor); }
}

export function npmCommand(environment, args, cwd) {
  const cli = environment.ANNEX_NPM_CLI || environment.npm_execpath;
  if (!cli || !path.isAbsolute(cli) || path.basename(cli) !== 'npm-cli.js' ||
      fs.realpathSync(cli) !== cli || !fs.lstatSync(cli).isFile()) throw Error('ANNEX_PINNED_NPM_CLI_REQUIRED');
  execFileSync(process.execPath, [cli, ...args], { cwd, env: environment, stdio: 'inherit', windowsHide: true });
}

export async function buildClient(sourceRoot = process.env.ANNEX_ADMITTED_SOURCE_ROOT ||
  fileURLToPath(new URL('..', import.meta.url)), environment = process.env, development = false) {
  const selected = buildPaths(sourceRoot, environment), env = buildEnvironment(sourceRoot, environment);
  const admitted = await admitBuildSource(selected.sourceRoot, env);
  fs.mkdirSync(selected.root, { recursive: true });
  const lock = selected.clientStaging + '.lock';
  fs.mkdirSync(lock);
  try {
    for (const file of [selected.clientStaging, selected.clientDist]) {
      if (fs.existsSync(file) && (fs.lstatSync(file).isSymbolicLink() || !fs.lstatSync(file).isDirectory()))
        throw Error('ANNEX_FRONTEND_OUTPUT_PATH');
    }
    fs.rmSync(selected.clientStaging, { recursive: true, force: true });
    fs.mkdirSync(selected.clientStaging, { mode: 0o700 });
    const client = path.join(selected.clientStaging, 'client');
    copySource(path.join(selected.sourceRoot, 'client'), client);
    if (fs.existsSync(path.join(client, 'node_modules'))) throw Error('ANNEX_FRONTEND_UNTRACKED_DEPENDENCIES');
    const scripts = path.join(selected.clientStaging, 'scripts');
    fs.mkdirSync(scripts, { mode: 0o700 });
    for (const name of ['native-build-environment.mjs', 'native-build-environment.d.mts'])
      copySource(path.join(selected.sourceRoot, 'scripts', name), path.join(scripts, name));
    fs.writeFileSync(path.join(scripts, 'verify-client-verifier.mjs'),
      'await import(' + JSON.stringify(pathToFileURL(path.join(selected.sourceRoot, 'scripts/verify-client-verifier.mjs')).href) + ');\n',
      { mode: 0o600, flag: 'wx' });
    // Dependency lifecycle hooks and tool children do not receive release keys.
    for (const name of ['TAURI_SIGNING_PRIVATE_KEY', 'TAURI_SIGNING_PRIVATE_KEY_PASSWORD', 'APPLE_CERTIFICATE',
      'APPLE_CERTIFICATE_PASSWORD', 'APPLE_API_KEY', 'APPLE_API_ISSUER', 'AZURE_CLIENT_SECRET', 'NODE_AUTH_TOKEN', 'NPM_TOKEN'])
      delete env[name];
    env.NPM_CONFIG_CACHE = path.join(selected.root, 'npm-cache');
    env.NPM_CONFIG_USERCONFIG = path.join(selected.clientStaging, 'empty.npmrc');
    env.NPM_CONFIG_GLOBALCONFIG = path.join(selected.clientStaging, 'empty-global.npmrc');
    fs.writeFileSync(env.NPM_CONFIG_USERCONFIG, '', { mode: 0o600, flag: 'wx' });
    fs.writeFileSync(env.NPM_CONFIG_GLOBALCONFIG, '', { mode: 0o600, flag: 'wx' });
    env.PUPPETEER_SKIP_DOWNLOAD = '1';
    npmCommand(env, ['ci', '--ignore-scripts', '--no-audit', '--no-fund'], client);
    npmCommand(env, ['run', development ? 'dev' : 'build'], client);
    const current = await admitBuildSource(selected.sourceRoot, env);
    if (current.manifestSha256 !== admitted.manifestSha256 || !development && !fs.lstatSync(path.join(selected.clientDist, 'index.html')).isFile())
      throw Error('ANNEX_FRONTEND_BUILD_BINDING');
    const receipt = { schema: 'annex-frontend-build-v1', sourceSha256: admitted.manifestSha256,
      packageLockSha256: createHash('sha256').update(fs.readFileSync(path.join(client, 'package-lock.json'))).digest('hex'),
      outputDirectory: selected.clientDist };
    fs.writeFileSync(path.join(selected.root, 'frontend-build.json'), JSON.stringify(receipt) + '\n', { mode: 0o600 });
    return receipt;
  } finally { fs.rmdirSync(lock); }
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.slice(2).some(arg => arg !== '--dev')) throw Error('ANNEX_FRONTEND_ARGUMENT');
  await buildClient(undefined, process.env, process.argv.includes('--dev'));
}
