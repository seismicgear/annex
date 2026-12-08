#!/usr/bin/env node
// Reassemble actual source-bound provider receipts; no provider is executed.
import fs from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {boundedFile,sha256} from './browser-build-tools.mjs';
import {releaseSourceContext} from './release-source-context.mjs';
const fail=()=>{throw new Error('ANNEX_PROVIDER_EVIDENCE_REFUSED');};
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
function outside(root,file){const r=path.relative(root,file);return !!r&&(r==='..'||r.startsWith('..'+path.sep)||path.isAbsolute(r));}
export async function stageProofProvenance({artifacts,output,windowsOnly=false}){
  const subject=await releaseSourceContext(),root=path.resolve(artifacts),destination=path.resolve(output);
  if(!outside(subject.source,root)||!outside(subject.source,destination)||!outside(root,destination))fail();
  const platforms=windowsOnly?['windows-x86_64']:['linux-x86_64','windows-x86_64','macos-aarch64','macos-x86_64'];
  const entries=[];
  for(const platform of platforms){
    for(const kind of ['membership-proof','browser-dtls','browser-media']){
      const directory=path.join(root,'native-proof-'+platform,kind);
      const raw=await boundedFile(path.join(directory,'artifact.json'),1024*1024),value=JSON.parse(raw.toString('utf8'));
      if(value.sourceSha256!==subject.admission.manifestSha256||!hex(value.wasmSha256))fail();
      const files={};
      let wasm,module;
      if(kind==='membership-proof'){
        if(value.schema!=='annex-membership-provider-v3')fail();
        wasm='membership_proof_bg.wasm';module='membership_proof.js';
        const nodeRaw=await boundedFile(path.join(directory,'node-provider.json'),1024*1024),node=JSON.parse(nodeRaw.toString('utf8'));
        if(node.schema!=='annex-membership-node-provider-v3'||node.sourceSha256!==value.sourceSha256
          ||node.wasm?.file!==wasm||node.wasm.sha256!==value.wasmSha256||node.javascript?.file!==module
          ||!hex(node.javascript.sha256)||JSON.stringify(node.descriptors)!==JSON.stringify(value.descriptors))fail();
        const js=await boundedFile(path.join(directory,module),64*1024*1024);
        if(sha256(js)!==node.javascript.sha256||js.length!==node.javascript.bytes)fail();
        files[module]={sha256:sha256(js),bytes:js.length};
        files['node-provider.json']={sha256:sha256(nodeRaw),bytes:nodeRaw.length};
        files['provider.ts']={sha256:sha256(await boundedFile(path.join(directory,'provider.ts'),4*1024*1024))};
      }else{
        const dtls=kind==='browser-dtls';
        if(value.schema!==(dtls?'annex-browser-dtls-provider-v1':'annex-browser-media-provider-v1')||!hex(value.moduleSha256))fail();
        wasm=dtls?'annex_browser_dtls.wasm':'annex_browser_media_bg.wasm';
        module=dtls?'annex_browser_dtls.mjs':'annex_browser_media.js';
        const js=await boundedFile(path.join(directory,module),64*1024*1024);
        if(sha256(js)!==value.moduleSha256)fail();files[module]={sha256:value.moduleSha256,bytes:js.length};
        if(!value.sources||Array.isArray(value.sources)||Object.keys(value.sources).length>64)fail();
        for(const [name,pin]of Object.entries(value.sources)){
          if(!hex(pin)||path.isAbsolute(name)||name.includes('\\')||name.split('/').some(p=>!p||p==='.'||p==='..'))fail();
          if(sha256(await boundedFile(path.join(subject.source,name),64*1024*1024))!==pin)fail();
        }
      }
      const bytes=await boundedFile(path.join(directory,wasm),64*1024*1024);
      if(sha256(bytes)!==value.wasmSha256)fail();
      files[wasm]={sha256:value.wasmSha256,bytes:bytes.length};
      entries.push({platform,kind,artifact:raw,receipt:{schema:'annex-provider-build-evidence-v1',platform,kind,
        sourceCommit:subject.admission.sourceCommit,sourceTree:subject.admission.sourceTree,
        sourceSha256:subject.admission.manifestSha256,artifactSha256:sha256(raw),files}});
    }
  }
  await subject.check();
  await fs.mkdir(destination,{mode:0o700});
  try{
    for(const entry of entries){
      const prefix=entry.platform+'-'+entry.kind;
      await fs.writeFile(path.join(destination,prefix+'.artifact.json'),entry.artifact,{flag:'wx',mode:0o600});
      await fs.writeFile(path.join(destination,prefix+'.evidence.json'),JSON.stringify(entry.receipt)+'\n',{flag:'wx',mode:0o600});
    }
    await subject.check();
  }catch(error){await fs.rm(destination,{recursive:true,force:true});throw error;}
  return {platforms,providers:entries.length,sourceCommit:subject.admission.sourceCommit};
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    const args={};for(let i=2;i<process.argv.length;i+=2){
      if(!['--artifacts','--output','--windows-only'].includes(process.argv[i])||!process.argv[i+1]||args[process.argv[i]])fail();
      args[process.argv[i]]=process.argv[i+1];
    }
    if(!args['--artifacts']||!args['--output']||args['--windows-only']&&!['true','false'].includes(args['--windows-only']))fail();
    process.stdout.write(JSON.stringify(await stageProofProvenance({artifacts:args['--artifacts'],output:args['--output'],
      windowsOnly:args['--windows-only']==='true'}))+'\n');
  }catch{process.stderr.write('ANNEX_PROVIDER_EVIDENCE_REFUSED\n');process.exitCode=1;}
}
