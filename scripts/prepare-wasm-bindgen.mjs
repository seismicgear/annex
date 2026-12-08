/** Build the exact locked binding tool from the admitted offline source closure. */
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { admitBuildSource, buildPaths, buildEnvironment } from './native-build-environment.mjs';
import { materializeToolSources } from './browser-build-tools.mjs';

const VERSION = '0.2.108';
const PACKAGE_SHA256 = '44ec68e22cd8878c34e01b55fc514eaf75bd3b1c2d095deeb022fa6f8856d174';
async function held(file, maximum) {
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    const before = await handle.stat();
    if (!before.isFile() || before.size < 0 || before.size > maximum) throw new Error('Invalid binding-tool source');
    const bytes = await handle.readFile(), after = await handle.stat();
    if (bytes.length !== before.size || before.size !== after.size || before.ino !== after.ino || before.dev !== after.dev
      || before.mtimeMs !== after.mtimeMs) throw new Error('Binding-tool source changed');
    return bytes;
  } finally { await handle.close(); }
}
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
async function packageInput(directory) {
  const root = await fs.lstat(directory);
  if (!root.isDirectory() || root.isSymbolicLink()) throw new Error('Invalid binding-tool source directory');
  const metadata = JSON.parse((await held(path.join(directory, '.cargo-checksum.json'), 1024 * 1024)).toString('utf8'));
  if (metadata.package !== PACKAGE_SHA256 || !metadata.files || Object.keys(metadata.files).length > 1024)
    throw new Error('The exact maintained wasm-bindgen CLI source is required');
  let total = 0;
  for (const [relative, expected] of Object.entries(metadata.files)) {
    if (!relative || relative.includes('\\') || path.isAbsolute(relative) || relative.split('/').some(p => !p || p === '..' || p === '.')
      || !/^[0-9a-f]{64}$/.test(expected)) throw new Error('Invalid binding-tool source inventory');
    let parent = directory;
    for (const component of relative.split('/').slice(0,-1)) {
      parent = path.join(parent, component);
      if (!(await fs.lstat(parent)).isDirectory() || (await fs.lstat(parent)).isSymbolicLink()) throw new Error('Invalid binding-tool source ancestor');
    }
    const bytes = await held(path.join(directory,relative), 32 * 1024 * 1024);
    total += bytes.length;
    if (total > 128 * 1024 * 1024 || sha(bytes) !== expected) throw new Error('Binding-tool source digest differs');
  }
  if (!metadata.files['Cargo.lock'] || !metadata.files['Cargo.toml']) throw new Error('The maintained CLI lockfile is required');
  const manifest = (await held(path.join(directory,'Cargo.toml'), 65536)).toString('utf8');
  if (!/^name\s*=\s*"wasm-bindgen-cli"$/m.test(manifest) || !/^version\s*=\s*"0\.2\.108"$/m.test(manifest))
    throw new Error('Binding-tool package scope differs');
  const actual = new Set();
  async function walk(relative, depth) {
    if (depth > 16) throw new Error('Binding-tool source depth exceeds bound');
    for (const entry of await fs.readdir(path.join(directory, relative), {withFileTypes:true})) {
      if (entry.name.includes('\\') || entry.name === '.' || entry.name === '..') throw new Error('Invalid binding-tool source name');
      const name = relative ? relative + '/' + entry.name : entry.name;
      if (entry.isDirectory()) await walk(name, depth + 1);
      else if (entry.isFile() && !entry.isSymbolicLink()) {
        if (actual.size >= 1025) throw new Error('Binding-tool source inventory exceeds bound');
        actual.add(name);
      } else throw new Error('Binding-tool source contains a link or special file');
    }
  }
  await walk('', 0);
  if (actual.size !== Object.keys(metadata.files).length + 1 || !actual.delete('.cargo-checksum.json')
    || [...actual].some(relative => !Object.hasOwn(metadata.files, relative)))
    throw new Error('Binding-tool source contains unlisted files');
  return metadata.files;
}
export async function prepareWasmBindgen(sourceRoot, environment = process.env) {
  const selected = buildPaths(sourceRoot, environment), env = buildEnvironment(sourceRoot, environment);
  const admission = await admitBuildSource(selected.sourceRoot, env);
  const closure = await materializeToolSources(selected.sourceRoot, env);
  const source = path.join(closure.directory, 'wasm-bindgen-cli-' + VERSION);
  const files = await packageInput(source);
  if (sha(await held(path.join(source, 'Cargo.lock'), 1024 * 1024)) !== closure.lockSha256)
    throw new Error('Binding-tool lock differs from the admitted source closure');
  const output = path.join(selected.root, 'tools', 'wasm-bindgen-' + VERSION);
  const executable = path.join(output,'bin',process.platform === 'win32' ? 'wasm-bindgen.exe' : 'wasm-bindgen');
  const receiptPath = path.join(output,'annex-tool-receipt.json');
  try {
    const receipt = JSON.parse((await held(receiptPath, 4096)).toString('utf8'));
    if (receipt.schema === 'annex-source-built-wasm-bindgen-v1' && receipt.version === VERSION
      && receipt.sourceSha256 === admission.manifestSha256 && receipt.packageSha256 === PACKAGE_SHA256
      && receipt.closureSha256 === closure.manifestSha256 && receipt.lockSha256 === closure.lockSha256
      && receipt.executableSha256 === sha(await held(executable,256*1024*1024))) return executable;
  } catch (error) { if (error.code !== 'ENOENT') throw error; }
  await fs.mkdir(path.dirname(output), { recursive: true });
  const lock = output + '.lock'; await fs.mkdir(lock);
  let copiedSource;
  try {
    // Cargo must not infer membership in the admitted Annex workspace. Copy
    // exactly the pinned package into the external build area, retaining the
    // upstream lockfile and checking every copied byte against its inventory.
    const toolSources = path.join(selected.root,'tool-source');
    await fs.mkdir(toolSources,{recursive:true});
    copiedSource = await fs.mkdtemp(path.join(toolSources,'wasm-bindgen-' + VERSION + '-'));
    for (const [relative, expected] of Object.entries(files)) {
      const bytes = await held(path.join(source,relative),32*1024*1024);
      if (sha(bytes) !== expected) throw new Error('Binding-tool source changed before copy');
      const destination = path.join(copiedSource,relative);
      await fs.mkdir(path.dirname(destination),{recursive:true});
      await fs.writeFile(destination,bytes,{flag:'wx',mode:0o444});
    }
    const cargoHome = path.join(selected.root, 'tool-cargo-home');
    await fs.mkdir(cargoHome, { recursive: true, mode: 0o700 });
    const cargoConfig = path.join(copiedSource, 'annex-offline-cargo.toml');
    const config = '[source.crates-io]\nreplace-with = "annex-binding-tool-vendor"\n'
      + '[source.annex-binding-tool-vendor]\ndirectory = ' + JSON.stringify(closure.directory) + '\n[net]\noffline = true\n';
    await fs.writeFile(cargoConfig, config, { flag: 'wx', mode: 0o600 });
    // The source package's own Cargo.lock is preserved. No network, resolver
    // update, TLS feature, or floating tool install is permitted here.
    await new Promise((resolve,reject) => {
      const child = spawn('cargo',['--config',cargoConfig,'install','--locked','--offline','--no-default-features',
        '--path',copiedSource,'--root',output,'--target-dir',path.join(selected.root,'tool-target'),'--force'], {
        cwd:copiedSource,env:{...env,CARGO_HOME:cargoHome},stdio:['ignore','inherit','inherit'],windowsHide:true });
      const timer = setTimeout(() => { child.kill(); reject(new Error('Binding-tool build deadline exceeded')); }, 30*60*1000);
      child.on('error',error=>{clearTimeout(timer);reject(error);});
      child.on('close',code=>{clearTimeout(timer);if(code===0)resolve();else reject(new Error('Binding-tool build failed'));});
    });
    await packageInput(source);
    const retained = await materializeToolSources(selected.sourceRoot, env);
    if (retained.manifestSha256 !== closure.manifestSha256 || retained.lockSha256 !== closure.lockSha256)
      throw new Error('Binding-tool closure changed during build');
    const current = await admitBuildSource(selected.sourceRoot,env);
    if (current.manifestSha256 !== admission.manifestSha256) throw new Error('Binding-tool source admission changed');
    const receipt = {schema:'annex-source-built-wasm-bindgen-v1',version:VERSION,
      sourceSha256:admission.manifestSha256,packageSha256:PACKAGE_SHA256,
      closureSha256:closure.manifestSha256,lockSha256:closure.lockSha256,
      executableSha256:sha(await held(executable,256*1024*1024))};
    const temporary = receiptPath + '.pending-' + process.pid;
    await fs.writeFile(temporary,JSON.stringify(receipt)+'\n',{flag:'wx',mode:0o444});
    await fs.rename(temporary,receiptPath);
    return executable;
  } finally {
    if (copiedSource) await fs.rm(copiedSource,{recursive:true,force:true});
    await fs.rmdir(lock);
  }
}

