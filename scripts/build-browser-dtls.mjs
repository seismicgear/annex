/** Build the actual DTLS 1.3/hybrid native provider for the dedicated worker. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { admitBuildSource, buildEnvironment, buildPaths } from './native-build-environment.mjs';
import { prepareEmscripten } from './prepare-emscripten.mjs';
import { boundedFile, command, replaceOutput, sha256, sourceInventory } from './browser-build-tools.mjs';

export async function buildBrowserDtls(sourceRoot=process.env.ANNEX_ADMITTED_SOURCE_ROOT
  ||fileURLToPath(new URL('..',import.meta.url)),environment=process.env) {
  const selected=buildPaths(sourceRoot,environment),env=buildEnvironment(sourceRoot,environment);
  const admission=await admitBuildSource(selected.sourceRoot,env);
  const tools=await prepareEmscripten(selected.sourceRoot,env);
  let work,staging,lock;
  try{
  const inputs=await sourceInventory(selected.sourceRoot,[
    'client/native/CMakeLists.txt','client/native/dtls_bridge.cc','scripts/build-browser-dtls.mjs',
    'third_party/rtc/rtc-dtls/native/dtls_adapter.h','third_party/rtc/rtc-dtls/native/dtls_adapter.cc',
    'third_party/rtc/rtc-dtls/native/CMakeLists.txt','third_party/rtc/rtc-dtls/vendor/boringssl-source/source.json']);
  await fs.mkdir(path.dirname(selected.browserDtls),{recursive:true});
  const pendingLock=selected.browserDtls+'.build-lock';await fs.mkdir(pendingLock);lock=pendingLock;
    work=await fs.mkdtemp(path.join(selected.root,'browser-dtls-build-'));
    const provider=path.join(work,'provider');
    await command(tools.python,['-B',path.join(selected.sourceRoot,'scripts/materialize-browser-provider.py'),
      '--source',selected.sourceRoot,'--output',provider],{cwd:selected.sourceRoot,env:tools.env});
    const build=path.join(work,'cmake');
    await command('cmake',['-G','Ninja','-S',path.join(selected.sourceRoot,'client/native'),'-B',build,
      '-DCMAKE_BUILD_TYPE=Release','-DCMAKE_TOOLCHAIN_FILE='+tools.toolchain,
      '-DANNEX_SOURCE_ROOT='+selected.sourceRoot,
      '-DKI_RTC_BORINGSSL_SOURCE='+path.join(provider,'source')],
      {cwd:selected.sourceRoot,env:tools.env});
    await command('cmake',['--build',build,'--target','annex_browser_dtls','--parallel','2'],
      {cwd:selected.sourceRoot,env:tools.env});
    staging=await fs.mkdtemp(selected.browserDtls+'.pending-');
    const module=await boundedFile(path.join(build,'annex_browser_dtls.mjs'),8*1024*1024);
    const wasm=await boundedFile(path.join(build,'annex_browser_dtls.wasm'),64*1024*1024);
    const artifact={schema:'annex-browser-dtls-provider-v1',sourceSha256:admission.manifestSha256,
      emscriptenVersion:tools.version,emscriptenRevision:tools.revision,emscriptenArchiveSha256:tools.archiveSha256,
      boringsslRevision:'9c0e2c3d9b4a4ba34906f49a611514e32a2a422b',
      boringsslArchiveSha256:'57951d43dec3d3bf77ebb6bffbc32e911c0bb6b044f7394a6c6749dd61920ef1',
      moduleSha256:sha256(module),wasmSha256:sha256(wasm),wasmMaximumBytes:268435456,sources:inputs};
    await fs.writeFile(path.join(staging,'annex_browser_dtls.mjs'),module,{flag:'wx',mode:0o644});
    await fs.writeFile(path.join(staging,'annex_browser_dtls.wasm'),wasm,{flag:'wx',mode:0o644});
    await fs.writeFile(path.join(staging,'artifact.json'),JSON.stringify(artifact)+'\n',{flag:'wx',mode:0o644});
    const current=await admitBuildSource(selected.sourceRoot,env);
    if(current.manifestSha256!==admission.manifestSha256)throw new Error('ANNEX_BROWSER_SOURCE_CHANGED');
    await replaceOutput(staging,selected.browserDtls);staging=undefined;return Object.freeze(artifact);
  }finally{
    if(staging)await fs.rm(staging,{recursive:true,force:true});
    if(work)await fs.rm(work,{recursive:true,force:true});
    if(lock)await fs.rmdir(lock);
    await tools.close();
  }
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))await buildBrowserDtls();
