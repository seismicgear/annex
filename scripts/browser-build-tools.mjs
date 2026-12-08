import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';

export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export async function boundedFile(file, maximum) {
  if (!path.isAbsolute(file)) throw new Error('ANNEX_PROVIDER_PATH');
  for (let at = path.dirname(file);; at = path.dirname(at)) {
    const info = await fs.lstat(at);
    if (!info.isDirectory() || info.isSymbolicLink()) throw new Error('ANNEX_PROVIDER_PATH');
    if (path.dirname(at) === at) break;
  }
  const held = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    const before = await held.stat(), named = await fs.lstat(file);
    if (!before.isFile() || named.isSymbolicLink() || before.nlink !== 1 || before.size < 1 || before.size > maximum
      || before.ino !== named.ino || before.dev !== named.dev) throw new Error('ANNEX_PROVIDER_FILE');
    const bytes = await held.readFile(), after = await held.stat(), current = await fs.lstat(file);
    if (bytes.length !== before.size || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs
      || before.ino !== current.ino || before.dev !== current.dev || current.isSymbolicLink()
      || before.size !== current.size || before.mtimeMs !== current.mtimeMs) throw new Error('ANNEX_PROVIDER_FILE_CHANGED');
    return bytes;
  } finally { await held.close(); }
}
export function command(executable, arguments_, options, {maximum=65536, timeout=30*60*1000}={}) {
  return new Promise((resolve,reject) => {
    const child=spawn(executable,arguments_,{...options,stdio:['ignore','pipe','inherit'],windowsHide:true});
    const chunks=[];let size=0,finished=false;
    const stop=error=>{if(finished)return;finished=true;clearTimeout(timer);child.kill();reject(error);};
    const timer=setTimeout(()=>stop(new Error('ANNEX_PROVIDER_COMMAND_DEADLINE')),timeout);
    child.on('error',()=>stop(new Error('ANNEX_PROVIDER_COMMAND_UNAVAILABLE')));
    child.stdout.on('data',bytes=>{size+=bytes.length;if(size>maximum)stop(new Error('ANNEX_PROVIDER_COMMAND_OUTPUT'));else chunks.push(bytes);});
    child.on('close',code=>{
      if(finished)return;
      if(code!==0)return stop(new Error('ANNEX_PROVIDER_COMMAND_FAILED'));
      finished=true;clearTimeout(timer);resolve(Buffer.concat(chunks).toString('utf8'));
    });
  });
}
export async function replaceOutput(staging, output) {
  const retired=output+'.previous-'+process.pid;
  let hadPrevious=false;
  try {
    const info=await fs.lstat(output);
    if(!info.isDirectory()||info.isSymbolicLink())throw new Error('ANNEX_PROVIDER_OUTPUT');
    await fs.rename(output,retired);hadPrevious=true;
  } catch(error){if(error.code!=='ENOENT')throw error;}
  try{await fs.rename(staging,output);}
  catch(error){if(hadPrevious)await fs.rename(retired,output);throw error;}
  if(hadPrevious)await fs.rm(retired,{recursive:true});
}
export async function sourceInventory(source, files) {
  const result={};
  for(const name of files)result[name]=sha256(await boundedFile(path.join(source,name),8*1024*1024));
  return result;
}

/** Expand only the admitted, exact upstream CLI lock closure into mutable storage. */
export async function materializeToolSources(sourceRoot, environment = process.env) {
  const { admitBuildSource, buildPaths, buildEnvironment } = await import('./native-build-environment.mjs');
  const selected = buildPaths(sourceRoot, environment), env = buildEnvironment(sourceRoot, environment);
  const admitted = await admitBuildSource(selected.sourceRoot, env);
  // An explicit registry-cache selection authenticates each original .crate
  // against the pinned CLI archive's genuine lockfile. This path never fetches.
  if (environment.ANNEX_WASM_BINDGEN_CRATE_CACHE !== undefined) {
    const directory = environment.ANNEX_WASM_BINDGEN_CRATE_CACHE;
    if (typeof directory !== 'string' || !path.isAbsolute(directory) || path.normalize(directory) !== directory)
      throw new Error('ANNEX_OFFLINE_TOOL_CACHE_PATH');
    const relative = path.relative(selected.sourceRoot, directory);
    if (!relative || relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative))
      throw new Error('ANNEX_OFFLINE_TOOL_CACHE_SEPARATION');
    const { assertPrivateSdkRuntimePath } = await import('../third_party/rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs');
    assertPrivateSdkRuntimePath(directory, true);
    if (await fs.realpath(directory) !== directory) throw new Error('ANNEX_OFFLINE_TOOL_CACHE_PATH');
    const cache = path.join(selected.root, 'tool-sources');
    await fs.mkdir(cache, { recursive: true, mode: 0o700 });
    const python = environment.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
    const helper = path.join(selected.sourceRoot, 'scripts/offline-tool-sources.py');
    const plan = JSON.parse(await command(python, ['-B', '-I', helper, 'registry-plan', '--directory', directory],
      { cwd: selected.root, env }, { maximum: 256 * 1024, timeout: 120_000 }));
    if (plan.schema !== 'annex-offline-tool-registry-v1' || plan.version !== 1
      || plan.tool?.name !== 'wasm-bindgen-cli' || plan.tool.version !== '0.2.108'
      || plan.tool.packageSha256 !== '44ec68e22cd8878c34e01b55fc514eaf75bd3b1c2d095deeb022fa6f8856d174'
      || !/^[0-9a-f]{64}$/.test(plan.tool.lockSha256) || !/^[0-9a-f]{64}$/.test(plan.closureSha256)
      || !Array.isArray(plan.packages) || plan.packages.length < 1 || plan.packages.length > 512)
      throw new Error('ANNEX_OFFLINE_TOOL_CACHE_SCOPE');
    const output = path.join(cache, 'registry-' + plan.closureSha256);
    const result = JSON.parse(await command(python, ['-B', '-I', helper, 'registry-materialize',
      '--directory', directory, '--output', output, '--closure-sha256', plan.closureSha256],
      { cwd: selected.root, env }, { maximum: 4096, timeout: 10 * 60 * 1000 }));
    if (result.directory !== output || result.closureSha256 !== plan.closureSha256
      || result.lockSha256 !== plan.tool.lockSha256 || !/^[0-9a-f]{64}$/.test(result.manifestSha256)
      || result.packages !== plan.packages.length || !Number.isSafeInteger(result.files)
      || result.files < 1 || result.files > 32768 || !Number.isSafeInteger(result.archiveBytes)
      || result.archiveBytes < 1 || result.archiveBytes > 512 * 1024 * 1024)
      throw new Error('ANNEX_OFFLINE_TOOL_CACHE_RESULT');
    const current = await admitBuildSource(selected.sourceRoot, env);
    if (current.manifestSha256 !== admitted.manifestSha256) throw new Error('ANNEX_OFFLINE_TOOL_SOURCE_CHANGED');
    return Object.freeze({ directory: output, manifestSha256: result.manifestSha256, lockSha256: result.lockSha256 });
  }
  const directory = path.join(selected.sourceRoot, 'third_party/rust/toolchains/wasm-bindgen-0.2.108');
  const manifestPath = path.join(directory, 'source-manifest.json');
  const raw = await boundedFile(manifestPath, 16 * 1024 * 1024);
  const manifestSha256 = sha256(raw), manifest = JSON.parse(raw.toString('utf8'));
  if (manifest.schema !== 'annex-offline-tool-sources-v1' || manifest.version !== 1
    || manifest.repository !== 'seismicgear/annex' || manifest.tool?.name !== 'wasm-bindgen-cli'
    || manifest.tool.version !== '0.2.108'
    || manifest.tool.packageSha256 !== '44ec68e22cd8878c34e01b55fc514eaf75bd3b1c2d095deeb022fa6f8856d174'
    || !/^[0-9a-f]{64}$/.test(manifest.tool.lockSha256)
    || !Array.isArray(manifest.packages) || manifest.packages.length > 512
    || !Array.isArray(manifest.files) || manifest.files.length > 32768)
    throw new Error('ANNEX_OFFLINE_TOOL_SOURCE_SCOPE');
  const cache = path.join(selected.root, 'tool-sources');
  await fs.mkdir(cache, { recursive: true, mode: 0o700 });
  const output = path.join(cache, manifestSha256);
  const python = environment.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
  const result = JSON.parse(await command(python, ['-B', '-I',
    path.join(selected.sourceRoot, 'scripts/offline-tool-sources.py'), 'materialize',
    '--directory', directory, '--output', output, '--sha256', manifestSha256],
    { cwd: selected.root, env }, { maximum: 4096, timeout: 10 * 60 * 1000 }));
  if (result.directory !== output || result.manifestSha256 !== manifestSha256
    || result.packages !== manifest.packages.length || result.files !== manifest.files.length
    || sha256(await boundedFile(manifestPath, 16 * 1024 * 1024)) !== manifestSha256)
    throw new Error('ANNEX_OFFLINE_TOOL_SOURCE_RESULT');
  const current = await admitBuildSource(selected.sourceRoot, env);
  if (current.manifestSha256 !== admitted.manifestSha256) throw new Error('ANNEX_OFFLINE_TOOL_SOURCE_CHANGED');
  return Object.freeze({ directory: output, manifestSha256, lockSha256: manifest.tool.lockSha256 });
}
