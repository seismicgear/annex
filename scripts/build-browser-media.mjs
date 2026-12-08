/** Build the maintained SFrame/SRTP WASM adapter from the admitted source. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { admitBuildSource, buildEnvironment, buildPaths } from './native-build-environment.mjs';
import { prepareWasmBindgen } from './prepare-wasm-bindgen.mjs';
import { boundedFile, command, replaceOutput, sha256, sourceInventory } from './browser-build-tools.mjs';

export async function buildBrowserMedia(sourceRoot=process.env.ANNEX_ADMITTED_SOURCE_ROOT
  ||fileURLToPath(new URL('..',import.meta.url)),environment=process.env) {
  const selected=buildPaths(sourceRoot,environment),env=buildEnvironment(sourceRoot,environment);
  const admission=await admitBuildSource(selected.sourceRoot,env);
  const lock=(await boundedFile(path.join(selected.sourceRoot,'Cargo.lock'),8*1024*1024)).toString('utf8');
  const binding=/\[\[package\]\]\s+name = "wasm-bindgen"\s+version = "([0-9.]+)"/.exec(lock)?.[1];
  if(binding!=='0.2.108')throw new Error('ANNEX_BROWSER_BINDING_VERSION');
  const bindgen=await prepareWasmBindgen(selected.sourceRoot,env);
  const files=await sourceInventory(selected.sourceRoot,['crates/annex-browser-media/Cargo.toml','crates/annex-browser-media/src/lib.rs',
    'third_party/rtc/rtc-srtp/Cargo.toml','third_party/rtc/rtc-shared/Cargo.toml','scripts/build-browser-media.mjs']);
  await fs.mkdir(path.dirname(selected.browserMedia),{recursive:true});
  const gate=selected.browserMedia+'.build-lock';await fs.mkdir(gate);
  let staging;
  try{
    const nativeEnv={...env};delete nativeEnv.RUSTFLAGS;delete nativeEnv.CARGO_ENCODED_RUSTFLAGS;
    nativeEnv.CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='-C panic=abort -C link-arg=--max-memory=268435456';
    await command('cargo',['build','--offline','--locked','--release','--target','wasm32-unknown-unknown',
      '--package','annex-browser-media','--lib'],{cwd:selected.sourceRoot,env:nativeEnv});
    staging=await fs.mkdtemp(selected.browserMedia+'.pending-');
    await command(bindgen,['--target','web','--out-dir',staging,'--out-name','annex_browser_media',
      path.join(selected.cargoTarget,'wasm32-unknown-unknown','release','annex_browser_media.wasm')],{cwd:selected.sourceRoot,env});
    const wasm=await boundedFile(path.join(staging,'annex_browser_media_bg.wasm'),64*1024*1024);
    const module=await boundedFile(path.join(staging,'annex_browser_media.js'),8*1024*1024);
    const artifact={schema:'annex-browser-media-provider-v1',sourceSha256:admission.manifestSha256,
      wasmBindgenVersion:binding,wasmSha256:sha256(wasm),moduleSha256:sha256(module),sources:files};
    await fs.writeFile(path.join(staging,'artifact.json'),JSON.stringify(artifact)+'\n',{flag:'wx',mode:0o644});
    const current=await admitBuildSource(selected.sourceRoot,env);
    if(current.manifestSha256!==admission.manifestSha256)throw new Error('ANNEX_BROWSER_SOURCE_CHANGED');
    await replaceOutput(staging,selected.browserMedia);staging=undefined;return Object.freeze(artifact);
  }finally{if(staging)await fs.rm(staging,{recursive:true,force:true});await fs.rmdir(gate);}
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))await buildBrowserMedia();
