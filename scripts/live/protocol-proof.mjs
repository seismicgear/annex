/** One bounded job using the exact source-admitted Rust/WASM proof provider. */
import fs from 'node:fs';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { createHash } from 'node:crypto';
import { assertHybridRuntime } from '../release-hybrid-http.mjs';
import { assertPrivateSdkRuntimePath } from '../../third_party/rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';

const PROTOCOL='annex-membership-stark-v3';
const SUITE='plonky3-0.8.0-hiding-fri-goldilocks5-sha512';
const WIRE_LIMIT=Math.ceil(16*1024*1024/3)*4+4096;
export const MAX_PROOF_WIRE_BYTES=WIRE_LIMIT;
const CIRCUITS=['membership_v2','channel_eligibility','link_pseudonyms','federation_attestation'];
const HASH=/^[a-f0-9]{64}$/;
const fail=()=>{throw new Error('ANNEX_MEMBERSHIP_PROVIDER_REFUSED');};
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const fingerprint=s=>[s.dev,s.ino,s.size,s.mtimeNs,s.ctimeNs].join(':');
function exact(value,keys){
 if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).length!==keys.length||keys.some(key=>!Object.hasOwn(value,key)))fail();
}
function file(file,maximum,expected){
 if(typeof file!=='string'||!path.isAbsolute(file)||path.normalize(file)!==file||/[\0\r\n]/.test(file)||!HASH.test(expected))fail();
 for(let at=file;;at=path.dirname(at)){const s=fs.lstatSync(at);if(s.isSymbolicLink()||(at===file?!s.isFile():!s.isDirectory()))fail();if(path.dirname(at)===at)break;}
 if(process.platform==='win32'){assertPrivateSdkRuntimePath(file);assertPrivateSdkRuntimePath(path.dirname(file),true);}
 const fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0));
 try{
  const s=fs.fstatSync(fd,{bigint:true});
  if(!s.isFile()||s.nlink!==1n||s.size<1n||s.size>BigInt(maximum)
   ||process.platform!=='win32'&&(Number(s.uid)!==process.getuid()||(Number(s.mode)&0o022)))fail();
  const id=fingerprint(s);
  const check=()=>{const n=fs.lstatSync(file,{bigint:true});if(n.isSymbolicLink()||fingerprint(n)!==id||fingerprint(fs.fstatSync(fd,{bigint:true}))!==id)fail();};
  const read=()=>{check();const bytes=Buffer.alloc(Number(s.size));let at=0;
   while(at<bytes.length){const n=fs.readSync(fd,bytes,at,bytes.length-at,at);if(!n)fail();at+=n;}check();if(digest(bytes)!==expected)fail();return bytes;};
  return {fd,check,read,size:Number(s.size)};
 }catch(error){fs.closeSync(fd);throw error;}
}
function memoryBound(bytes){
 if(!bytes.subarray(0,8).equals(Buffer.from([0,97,115,109,1,0,0,0])))fail();
 let offset=8,memories=0;
 const unsigned=end=>{let value=0,shift=0;for(let i=0;i<5;i++){if(offset>=end)fail();const b=bytes[offset++];
  if(i===4&&b>15)fail();value+=(b&127)*2**shift;if(!(b&128))return value;shift+=7;}fail();};
 while(offset<bytes.length){
  const section=bytes[offset++],size=unsigned(bytes.length),end=offset+size;if(end>bytes.length)fail();
  if(section===5){
   if(memories||unsigned(end)!==1||unsigned(end)!==1)fail();
   const initial=unsigned(end),maximum=unsigned(end);
   if(maximum*65536!==4_294_901_760||initial>maximum||offset!==end)fail();memories=1;
  }offset=end;
 }if(memories!==1)fail();
}
let retained;
function provider(){
 assertHybridRuntime();
 if(!retained){
  const selected=process.env.ANNEX_MEMBERSHIP_PROVIDER_FILE,pin=process.env.ANNEX_MEMBERSHIP_PROVIDER_SHA256;
  if(!selected||!pin)fail();
  const record=file(selected,65536,pin),opened=[record];
  try{
   const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(record.read()));
   exact(value,['schema','sourceSha256','wasmMaximumBytes','peakBytes','descriptors','javascript','wasm']);
   if(value.schema!=='annex-membership-node-provider-v3'||!HASH.test(value.sourceSha256)
    ||value.wasmMaximumBytes!==4_294_901_760||value.peakBytes!==3_988_004_864)fail();
   exact(value.descriptors,CIRCUITS);
   for(const circuit of CIRCUITS){const d=value.descriptors[circuit];exact(d,['protocol','suite','circuit','program_sha256']);
    if(d.protocol!==PROTOCOL||d.suite!==SUITE||d.circuit!==circuit||!HASH.test(d.program_sha256))fail();}
   for(const [entry,name]of[[value.javascript,'membership_proof.js'],[value.wasm,'membership_proof_bg.wasm']]){
    exact(entry,['file','sha256','bytes']);if(entry.file!==name||!HASH.test(entry.sha256)||!Number.isSafeInteger(entry.bytes)||entry.bytes<1||entry.bytes>64*1024*1024)fail();
   }
   const js=file(path.join(path.dirname(selected),value.javascript.file),64*1024*1024,value.javascript.sha256);opened.push(js);
   const wasm=file(path.join(path.dirname(selected),value.wasm.file),64*1024*1024,value.wasm.sha256);opened.push(wasm);
   if(js.size!==value.javascript.bytes||wasm.size!==value.wasm.bytes)fail();
   memoryBound(wasm.read());js.read();
   retained={record,js,wasm,value,pin,selected};
  }catch(error){for(const value of opened)fs.closeSync(value.fd);throw error;}
 }
 if(process.env.ANNEX_MEMBERSHIP_PROVIDER_FILE!==retained.selected||process.env.ANNEX_MEMBERSHIP_PROVIDER_SHA256!==retained.pin)fail();
 retained.record.read();retained.js.check();retained.wasm.check();return retained;
}
export function proofDescriptor(circuit='membership_v2'){
 if(!CIRCUITS.includes(circuit))fail();return Object.freeze({...provider().value.descriptors[circuit]});
}
const WORKER=`
const {parentPort}=require('node:worker_threads');
parentPort.once('message',async job=>{
 let input;
 try{
  const javascript=new TextDecoder('utf-8',{fatal:true}).decode(job.javascript);
  const module=await import('data:text/javascript;base64,'+Buffer.from(javascript).toString('base64'));
  await module.default({module_or_path:new Uint8Array(job.wasm)});
  const descriptor=JSON.parse(module.descriptor(job.circuit));
  if(JSON.stringify(descriptor)!==JSON.stringify(job.descriptor))throw new Error('descriptor');
  input=new Uint8Array(job.input);
  const text=new TextDecoder('utf-8',{fatal:true}).decode(input);
  let result;
  if(job.operation==='prove')result=module.prove(job.circuit,text);
  else if(job.operation==='verify'){
    const value=JSON.parse(text);result=JSON.stringify({valid:module.verify(JSON.stringify(value.proof),JSON.stringify(value.publicSignals))});
  }else throw new Error('operation');
  if(typeof result!=='string'||Buffer.byteLength(result)>job.maximum)throw new Error('bound');
  parentPort.postMessage({ok:true,result});
 }catch{parentPort.postMessage({ok:false});}
 finally{input?.fill(0);parentPort.close();}
});
`;
let occupied=false;
/** The retained secret never appears in argv, logs or an intermediate file.
 * A worker is terminated after each operation, including cancellation. */
export async function proofJob(operation,circuit,input,{signal,assertCurrent,timeoutMs=15*60*1000}={}){
 if(!['prove','verify'].includes(operation)||!CIRCUITS.includes(circuit)||occupied
  ||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>30*60*1000)fail();
 occupied=true;let worker,encoded;
 try{
  const source=provider(),current=()=>{if(signal?.aborted)fail();provider();assertCurrent?.();};
  current();
  encoded=new TextEncoder().encode(JSON.stringify(input));
  if(encoded.length>(operation==='prove'?32768:WIRE_LIMIT+2048))fail();
  const javascript=new Uint8Array(source.js.read()),wasm=new Uint8Array(source.wasm.read());
  worker=new Worker(WORKER,{eval:true,resourceLimits:{maxOldGenerationSizeMb:256,maxYoungGenerationSizeMb:32,stackSizeMb:16},
   stdout:true,stderr:true,env:{},name:'annex-membership-proof'});
  worker.stdout.resume();worker.stderr.resume();
  const result=await new Promise((resolve,reject)=>{
   let settled=false;
   const stop=()=>finish(new Error('ANNEX_MEMBERSHIP_CANCELLED'));
   const timer=setTimeout(()=>finish(new Error('ANNEX_MEMBERSHIP_DEADLINE')),timeoutMs);
   const fence=setInterval(()=>{try{current();}catch(error){finish(error);}},100);
   const finish=(error,value)=>{if(settled)return;settled=true;clearTimeout(timer);clearInterval(fence);signal?.removeEventListener('abort',stop);
    if(error)reject(error);else resolve(value);};
   signal?.addEventListener('abort',stop,{once:true});
   worker.on('error',()=>finish(new Error('ANNEX_MEMBERSHIP_PROVIDER_FAILED')));
   worker.on('exit',()=>{if(!settled)finish(new Error('ANNEX_MEMBERSHIP_PROVIDER_FAILED'));});
   worker.on('message',value=>{
    try{
     current();if(!value||value.ok!==true||typeof value.result!=='string'||Buffer.byteLength(value.result)>WIRE_LIMIT+8192)fail();
     finish(null,JSON.parse(value.result));
    }catch(error){finish(error);}
   });
   current();worker.postMessage({operation,circuit,input:encoded.buffer,javascript:javascript.buffer,wasm:wasm.buffer,
    descriptor:source.value.descriptors[circuit],maximum:WIRE_LIMIT+8192},[encoded.buffer,javascript.buffer,wasm.buffer]);encoded=undefined;
  });
  current();return result;
 }finally{
  encoded?.fill(0);
  if(worker)await worker.terminate();
  occupied=false;
 }
}
export async function verifyMembership(proof,publicSignals,options={}){
 const result=await proofJob('verify','membership_v2',{proof,publicSignals},options);
 return result?.valid===true;
}
