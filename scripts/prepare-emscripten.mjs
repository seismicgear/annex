/** Pinned official Emscripten tool intake. This is a build recipe, never startup. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { downloadHybrid } from './release-hybrid-http.mjs';
import { admitBuildSource, buildEnvironment, buildPaths } from './native-build-environment.mjs';
import { command } from './browser-build-tools.mjs';
import { protectCreatedSdkRuntimePath } from '../third_party/rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';

const VERSION='7.0.3';
const REVISION='2762556ab2453559dda8ae47fd0649e65afcf424';
// Official emsdk6f5f24bb9f054458008a460357f4c012f5808513/bazel/revisions.bzl.
const PACKAGES={
  'linux-x64':['linux','','tar.xz','d0e4b9cd80a25ec9beeaf3675b0bb5c16ea020adb3526f9de0598cbf09a44313'],
  'linux-arm64':['linux','-arm64','tar.xz','4680b9346f8d352da5e9c9d6c563160bd7f7b2e17342f5ee43b8131b330977b8'],
  'darwin-x64':['mac','','tar.xz','1ab27debb0ac9b1efc33d62437a95c1bb193423fccb60571a67c126656a76cdf'],
  'darwin-arm64':['mac','-arm64','tar.xz','9f483cb70f2804b57343e26da6ebc6bd02ac549c3ecf6679748be451e1c1872a'],
  'win32-x64':['win','','zip','b173417d51c3a79e5ce8c33e559f070bd05d2909edd983ad39640f1b47d2237d'],
};
async function pinnedArchive(file,pin){
  const handle=await fs.open(file,'r');
  try{
    const before=await handle.stat(),named=await fs.lstat(file);
    if(!before.isFile()||named.isSymbolicLink()||before.nlink!==1||before.size<1||before.size>2*1024**3
      ||before.ino!==named.ino||before.dev!==named.dev)throw new Error('ANNEX_EMSCRIPTEN_ARCHIVE');
    const digest=createHash('sha256'),buffer=Buffer.alloc(65536);let offset=0;
    for(;;){const {bytesRead}=await handle.read(buffer,0,buffer.length,offset);if(!bytesRead)break;offset+=bytesRead;digest.update(buffer.subarray(0,bytesRead));}
    const after=await handle.stat(),current=await fs.lstat(file);
    if(offset!==before.size||digest.digest('hex')!==pin||after.size!==before.size||after.mtimeMs!==before.mtimeMs
      ||after.ctimeMs!==before.ctimeMs||current.ino!==before.ino||current.dev!==before.dev||current.isSymbolicLink())
      throw new Error('ANNEX_EMSCRIPTEN_ARCHIVE_CHANGED');
  }finally{await handle.close();}
}
export async function prepareEmscripten(sourceRoot,environment=process.env){
  const selected=buildPaths(sourceRoot,environment),env=buildEnvironment(sourceRoot,environment);
  const admission=await admitBuildSource(selected.sourceRoot,env);
  const platform=process.platform+'-'+process.arch,item=PACKAGES[platform];
  if(!item)throw new Error('ANNEX_EMSCRIPTEN_TARGET');
  const [os,suffix,kind,pin]=item;
  const archives=path.join(selected.root,'tool-archives');await fs.mkdir(archives,{recursive:true,mode:0o700});protectCreatedSdkRuntimePath(archives,true);
  const archive=path.join(archives,'emscripten-'+VERSION+'-'+platform+'.'+kind);
  const lock=archive+'.lock';await fs.mkdir(lock,{mode:0o700});
  try{
    try{await pinnedArchive(archive,pin);}
    catch(error){
      if(error.code!=='ENOENT')throw error;
      await downloadHybrid('https://storage.googleapis.com/webassembly/emscripten-releases-builds/'+os+'/'+REVISION+'/wasm-binaries'+suffix+'.'+kind,
        {destination:archive,expectedSha256:pin,maximumBytes:2*1024**3,timeoutMs:45*60*1000});
      await pinnedArchive(archive,pin);
    }
  }finally{await fs.rmdir(lock);}
  const generations=path.join(selected.root,'tool-generations');await fs.mkdir(generations,{recursive:true,mode:0o700});
  const generation=await fs.mkdtemp(path.join(generations,'emscripten-'+VERSION+'-'));
  const upstream=path.join(generation,'upstream');
  const pythonRaw=environment.ANNEX_PYTHON || (process.platform==='win32'?'python':'python3');
  const python=path.isAbsolute(pythonRaw)?pythonRaw:(await command(pythonRaw,['-c','import sys; print(sys.executable)'],{cwd:selected.sourceRoot,env},{capture:true})).trim();
  try{
    await command(python,['-B',path.join(selected.sourceRoot,'scripts/extract-emscripten.py'),'--archive',archive,
      '--sha256',pin,'--kind',kind,'--output',upstream],{cwd:selected.sourceRoot,env},{timeout:10*60*1000});
    const cache=path.join(selected.root,'emscripten-cache',VERSION,platform);
    await fs.mkdir(cache,{recursive:true,mode:0o700});
    const configuration=path.join(generation,'emscripten-config.py');
    const literal=value=>JSON.stringify(value.replaceAll('\\','/'));
    await fs.writeFile(configuration,'LLVM_ROOT='+literal(path.join(upstream,'bin'))+'\nBINARYEN_ROOT='+literal(upstream)
      +'\nEMSCRIPTEN_ROOT='+literal(path.join(upstream,'emscripten'))+'\nNODE_JS=['+literal(process.execPath)+']\nCACHE='+literal(cache)+'\n',
      {flag:'wx',mode:0o600});
    const current=await admitBuildSource(selected.sourceRoot,env);
    if(current.manifestSha256!==admission.manifestSha256)throw new Error('ANNEX_EMSCRIPTEN_SOURCE_CHANGED');
    const toolEnvironment={...env,EM_CONFIG:configuration,EM_CACHE:cache,EMSDK_NODE:process.execPath,EMSDK_PYTHON:python};
    for(const key of ['NODE_OPTIONS','NODE_PATH','PYTHONPATH','PYTHONHOME','EMCC_CFLAGS','EMCC_DEBUG','EMSDK_QUIET'])
      delete toolEnvironment[key];
    return {version:VERSION,revision:REVISION,archiveSha256:pin,python,
      toolchain:path.join(upstream,'emscripten/cmake/Modules/Platform/Emscripten.cmake'),env:toolEnvironment,
      close:()=>fs.rm(generation,{recursive:true,force:true})};
  }catch(error){await fs.rm(generation,{recursive:true,force:true});throw error;}
}
