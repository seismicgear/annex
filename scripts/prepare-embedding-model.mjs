#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {admitBuildSource,buildPaths} from './native-build-environment.mjs';
import {boundedFile,sha256} from './browser-build-tools.mjs';
import {downloadHybrid} from './release-hybrid-http.mjs';
import { protectCreatedSdkRuntimePath } from '../third_party/rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';
const source=fileURLToPath(new URL('..',import.meta.url));
const revision='389b9f64be5aa4ae7a6bc6fe95ef20ce485ae5da';
const files={
  'model.safetensors':'f95ffde02ad06f63ae38eb9d400038cd5ccaf8411ec3cb650c6025113f96cbb8',
  'tokenizer.json':'e67e803f624fb4d67dea1c730d06e1067e1b14d830e2c2202569e3ef0f70bb50',
};
async function main(){
  const args=process.argv.slice(2);
  if(args.some(value=>value!=='--verify')||args.length>1)throw new Error('ANNEX_EMBEDDING_ARGUMENTS');
  const admission=await admitBuildSource(source),selected=buildPaths(source),output=path.join(selected.desktopAssets,'embedding');
  await fs.mkdir(output,{recursive:true,mode:0o700});
  const lock=path.join(selected.root,'embedding.lock');await fs.mkdir(lock,{mode:0o700});
  try{
    for(const [name,pin]of Object.entries(files)){
      const destination=path.join(output,name);
      let exists=false;
      try{const old=await boundedFile(destination,64*1024*1024);exists=true;if(sha256(old)===pin)continue;}
      catch(error){if(error.code!=='ENOENT')throw error;}
      if(args.length)throw new Error('ANNEX_EMBEDDING_PIN');
      const work=await fs.mkdtemp(path.join(selected.root,'embedding-acquire-'));protectCreatedSdkRuntimePath(work,true);
      try{
        const temporary=path.join(work,name);
        await downloadHybrid('https://huggingface.co/minishlab/potion-base-2M/resolve/'+revision+'/'+name,
          {destination:temporary,expectedSha256:pin,maximumBytes:64*1024*1024,timeoutMs:600000,maximumRedirects:3});
        if((await admitBuildSource(source)).manifestSha256!==admission.manifestSha256)throw new Error('ANNEX_EMBEDDING_SOURCE_CHANGED');
        if(exists)await fs.unlink(destination);
        await fs.link(temporary,destination);await fs.unlink(temporary);
      }finally{await fs.rm(work,{recursive:true,force:true});}
    }
    if((await admitBuildSource(source)).manifestSha256!==admission.manifestSha256)throw new Error('ANNEX_EMBEDDING_SOURCE_CHANGED');
  }finally{await fs.rmdir(lock);}
}
main().catch(()=>{process.stderr.write('ANNEX_EMBEDDING_REFUSED\n');process.exitCode=1;});
