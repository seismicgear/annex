// Shared actual protocol callers. Private witness and device custody has no export.
import { createRequire } from 'node:module';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomBytes, randomInt, randomUUID, hkdfSync, createCipheriv, createDecipheriv } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import WebSocket from 'ws';
import { assertPrivateSdkRuntimePath, protectCreatedSdkRuntimePath } from '../../third_party/rtc/tools/release/vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';
import { hybridFetch, connectHybridTls, assertHybridRuntime } from '../release-hybrid-http.mjs';
import { proofDescriptor, proofJob, verifyMembership, MAX_PROOF_WIRE_BYTES } from './protocol-proof.mjs';
import {
 configureAuthorityTransport, verifiedAuthority, verifiedPeerAuthority, currentAuthority, assertAuthorityCurrent,
 verifyDual, checkpointDigest, strictHex as readHex, exact, verifiedServerIdentityKey, ownerServerIdentity, assertOwnerCurrent, forgetAuthority,
} from './protocol-authority.mjs';
export { verifiedAuthority, assertAuthorityCurrent, verifiedServerIdentityKey };

const requireZk=createRequire(new URL('../../zk/package.json',import.meta.url));
let poseidon;
async function relation(){assertHybridRuntime();return poseidon??=(await requireZk('circomlibjs').buildPoseidon());}
const prime=21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const PROTOCOL='annex-membership-stark-v3',PROOF_SUITE='plonky3-0.8.0-hiding-fri-goldilocks5-sha512';
const HEX64=/^[a-f0-9]{64}$/;
const privateIdentities=new WeakMap(),authenticatedIdentities=new Map(),activeIdentities=new Set();
const devices=new WeakMap(),pendingDevices=new WeakMap(),retainedDevices=new WeakMap(),deviceWork=new WeakMap();
const verifiedDeviceProofs=new Map(),renewals=new Map();
const retainedChannelKeys=new WeakMap(),recoveryArchives=new WeakMap();
const invalid=()=>new Error('ANNEX_CURRENT_PRIVATE_CUSTODY_REFUSED');
const canonical=value=>Buffer.from(JSON.stringify(value),'utf8');
const sha256=value=>createHash('sha256').update(value).digest('hex');
export const digest=sha256;
export const hex=value=>{const n=BigInt(value);if(n<0n||n>=prime)throw invalid();return n.toString(16).padStart(64,'0');};
const strictHex=(value,bytes=32)=>readHex(value,bytes);
const fieldHex=value=>{strictHex(value);if(BigInt('0x'+value)>=prime)throw invalid();return value;};
const uint=(value,min=0)=>{if(!Number.isSafeInteger(value)||value<min)throw invalid();return value;};
const parseJSON=value=>{try{return JSON.parse(value);}catch{throw new Error('ANNEX_PROTOCOL_JSON_REFUSED');}};
function deepFreeze(value){if(value&&typeof value==='object'){for(const item of Object.values(value))deepFreeze(item);Object.freeze(value);}return value;}
function privateState(identity){const value=privateIdentities.get(identity);if(!value||value.closed)throw invalid();return value;}
function contextFor(identity){const state=privateState(identity),context=state.context;
 if(!context?.token||context.controller.signal.aborted||context.expiresAt<=Date.now()||authenticatedIdentities.get(context.token)!==identity)throw invalid();
 return context;
}
function checkContext(identity,context){assertHybridRuntime();if(privateState(identity).context!==context)throw invalid();
 if(context.controller.signal.aborted||context.token&&contextFor(identity)!==context)throw invalid();}
function assertIdentityCurrent(identity){contextFor(identity);assertHybridRuntime();}
function routeUrl(value,route){
 const base=new URL(value),url=new URL(route,base);
 if(base.origin!==value||base.protocol!=='https:'||url.origin!==base.origin||url.username||url.password||url.hash
  ||Buffer.byteLength(url.href)>8192)throw invalid();
 return url;
}
function requestLimit(route){return /^\/api\/keys\/proofs\/[a-f0-9]{64}$/.test(route)?MAX_PROOF_WIRE_BYTES+4096:8*1024*1024;}
function publicToken(token,pid,maximum=3600){
 if(typeof token!=='string'||token.length>1024||!/^[A-Za-z0-9_-]+$/.test(token))throw invalid();
 const raw=Buffer.from(token,'base64url');if(raw.toString('base64url')!==token)throw invalid();
 const parts=raw.toString('utf8').split('|');
 if(parts.length!==4||parts[0]!==pid||!/^(0|[1-9][0-9]*)$/.test(parts[1])||!/^[1-9][0-9]*$/.test(parts[2])||!HEX64.test(parts[3]))throw invalid();
 const epoch=Number(parts[1]),expires=Number(parts[2]);uint(epoch);uint(expires,1);
 const now=Date.now();if(expires*1000<=now||expires*1000>now+(maximum+5)*1000)throw invalid();
 // Bounds an authenticated server response; server MAC and token-epoch
 // admission remain mandatory at every actual server effect.
 return {epoch,expiresAt:expires*1000};
}
export function sessionHeaders(token){
 const identity=authenticatedIdentities.get(token);if(!identity)throw invalid();
 const context=contextFor(identity);assertOwnerCurrent(identity);
 return {authorization:'Bearer '+context.token,'x-annex-zk-proof':context.assertionRef};
}
async function performAuthenticated(identity,route,options={}){
 const context=contextFor(identity),url=routeUrl(identity.url,route),headers=new Headers(options.headers);
 if(headers.has('authorization')||headers.has('x-annex-zk-proof')||options.credentials==='include')throw invalid();
 assertOwnerCurrent(identity);
 headers.set('authorization','Bearer '+context.token);headers.set('x-annex-zk-proof',context.assertionRef);
 const signal=options.signal?AbortSignal.any([options.signal,context.controller.signal]):context.controller.signal;
 return hybridFetch(url,{...options,headers,signal,redirect:'error',maxResponseBytes:options.maxResponseBytes??requestLimit(url.pathname),
  assertCurrent:()=>{checkContext(identity,context);assertOwnerCurrent(identity);options.assertCurrent?.();}});
}
function assertionInput(identity,value){
 return {version:3,protocolVersion:'v2',root_hex:value.root,commitment_hex:identity.commitment,topic:identity.topic,
  publicSignals:[...value.publicSignals],proof:structuredClone(value.proof)};
}
function assertionReference(value){
 return 'pq3:'+sha256(canonical(['annex-membership-assertion-v3',3,value.proof.protocol,value.proof.suite,value.proof.circuit,
 value.proof.program_sha256,value.root_hex,value.commitment_hex,value.topic,value.publicSignals,value.proof.proof]));
}
async function renewRetiredProof(identity,observed){
 const context=contextFor(identity);if(context.assertionRef!==observed)return;
 if(!renewals.has(context.token)){
  const work=(async()=>{
   const previous=context.assertion,proof=await prove(identity,hex(BigInt(previous.publicSignals[4])));
   checkContext(identity,context);
   for(const index of [1,2,3,4])if(proof.publicSignals[index]!==previous.publicSignals[index])throw invalid();
   const input=assertionInput(identity,proof),expected=assertionReference(input);
   const response=await performAuthenticated(identity,'/api/zk/assertion',{method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify(input),maxRequestBytes:MAX_PROOF_WIRE_BYTES+131072,maxResponseBytes:4096,timeoutMs:120000});
   if(response.status!==200)throw new Error('Membership assertion renewal was refused');
   const result=parseJSON(await response.text());checkContext(identity,context);
   exact(result,['version','assertionRef','expiresAt']);uint(result.expiresAt,1);
   if(result.version!==3||result.assertionRef!==expected||result.expiresAt*1000<=Date.now())throw invalid();
   context.assertionRef=expected;context.assertion=deepFreeze(input);
  })();
  renewals.set(context.token,work);void work.finally(()=>{if(renewals.get(context.token)===work)renewals.delete(context.token);}).catch(()=>{});
 }
 await renewals.get(context.token);
}
export async function authenticatedFetch(identity,route,options={}){
 const context=contextFor(identity),observed=context.assertionRef;
 let response=await performAuthenticated(identity,route,options);
 if(response.status===403){
  const refusal=await response.clone().json().catch(()=>null);
  if(refusal?.error==='zk_root_retired'){
   await response.body?.cancel().catch(()=>{});
   await renewRetiredProof(identity,observed);checkContext(identity,context);
   response=await performAuthenticated(identity,route,options);
  }
 }
 return response;
}
export async function request(url,route,{method='GET',body,token,expected=200,maxResponseBytes,timeoutMs=120000,signal}={}){
 const target=routeUrl(url,route);ownerServerIdentity(url);
 const options={method,body:body===undefined?undefined:JSON.stringify(body),headers:{'content-type':'application/json'},
  maxResponseBytes:maxResponseBytes??requestLimit(target.pathname),maxRequestBytes:52*1024*1024,timeoutMs,signal};
 let response,identity,context;
 if(token!==undefined){identity=authenticatedIdentities.get(token);if(!identity||identity.url!==url)throw invalid();
  context=contextFor(identity);response=await authenticatedFetch(identity,route,options);
 }else response=await hybridFetch(target,{...options,assertCurrent:()=>{ownerServerIdentity(url);}});
 const text=await response.text();if(context)checkContext(identity,context);
 if(response.status!==expected)throw new Error(method+' '+target.pathname+': HTTP '+response.status);
 return text?parseJSON(text):null;
}
configureAuthorityTransport({assertIdentityCurrent,request:async(identity,route,options={})=>{
 const response=await authenticatedFetch(identity,route,options);
 if(response.status!==200)throw new Error('Current public authority was refused');
 const value=parseJSON(await response.text());assertIdentityCurrent(identity);return value;
}});

function scalar(value) {
 if(typeof value!=='string'||!/^(0|[1-9][0-9]*)$/.test(value))throw invalid();
 const field=BigInt(value);if(field>=prime)throw invalid();return field;
}
function textValue(value,maximum){
 if(typeof value!=='string'||!value||Buffer.byteLength(value,'utf8')>maximum
  ||Buffer.from(value,'utf8').toString('utf8')!==value||/[\u0000-\u001f\u007f-\u009f]/u.test(value))throw invalid();
 return value;
}
function topicScalar(topic){return BigInt('0x'+sha256(Buffer.from('annex/v2/topicHash:'+topic)))%prime;}
function secretScalar(identity){return BigInt('0x'+privateState(identity).secret.toString('hex'));}
function nullifier(identity){
 if(!poseidon)throw invalid();
 return hex(poseidon.F.toObject(poseidon([secretScalar(identity),topicScalar(identity.topic),1n])));
}
function parseProof(value){
 exact(value,['protocol','suite','circuit','program_sha256','proof']);
 const descriptor=proofDescriptor('membership_v2');
 if(value.protocol!==PROTOCOL||value.suite!==PROOF_SUITE||value.circuit!=='membership_v2'
  ||value.program_sha256!==descriptor.program_sha256||typeof value.proof!=='string'
  ||value.proof.length<4||value.proof.length>Math.ceil(16*1024*1024/3)*4
  ||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value.proof))throw invalid();
 const proofBytes=Buffer.from(value.proof,'base64');
 if(proofBytes.length<1||proofBytes.length>16*1024*1024||proofBytes.toString('base64')!==value.proof)throw invalid();
 return descriptor;
}
function pathInput(value){
 exact(value,['leafIndex','rootHex','pathElements','pathIndexBits']);
 uint(value.leafIndex);fieldHex(value.rootHex);
 if(value.leafIndex>=2**20||!Array.isArray(value.pathElements)||value.pathElements.length!==20
  ||!Array.isArray(value.pathIndexBits)||value.pathIndexBits.length!==20)throw invalid();
 value.pathElements.forEach(fieldHex);
 for(let index=0;index<20;index++)if(![0,1].includes(value.pathIndexBits[index])
  ||value.pathIndexBits[index]!==Math.floor(value.leafIndex/2**index)%2)throw invalid();
 return value;
}
async function provePath(identity,untrustedPath,challenge){
 await relation();
 const context=privateState(identity).context;checkContext(identity,context);
 const selected=pathInput(structuredClone(untrustedPath)),challengeHex=fieldHex(challenge);
 const input={sk:secretScalar(identity).toString(),roleCode:String(identity.roleCode),nodeId:String(identity.nodeId),
  leafIndex:String(selected.leafIndex),pathElements:selected.pathElements.map(value=>BigInt('0x'+value).toString()),
  pathIndexBits:selected.pathIndexBits.map(String),topicHash:topicScalar(identity.topic).toString(),
  challenge:BigInt('0x'+challengeHex).toString()};
 let result;
 try{
  result=await proofJob('prove','membership_v2',input,{signal:context.controller.signal,
   assertCurrent:()=>{checkContext(identity,context);ownerServerIdentity(identity.url);}});
 }finally{input.sk='0';input.pathElements.fill('0');input.pathIndexBits.fill('0');}
 checkContext(identity,context);exact(result,['proof','publicSignals','verifier']);
 const descriptor=parseProof(result.proof);exact(result.verifier,['protocol','suite','circuit','program_sha256']);
 if(!isDeepStrictEqual(descriptor,result.verifier)||!Array.isArray(result.publicSignals)||result.publicSignals.length!==5)throw invalid();
 result.publicSignals.forEach(scalar);
 const expected=[selected.rootHex,identity.commitment,nullifier(identity),hex(topicScalar(identity.topic)),challengeHex];
 if(result.publicSignals.some((value,index)=>hex(value)!==expected[index]))throw invalid();
 return {proof:deepFreeze(structuredClone(result.proof)),publicSignals:Object.freeze([...result.publicSignals]),
  verifier:descriptor,root:selected.rootHex,topicHash:expected[3]};
}
export async function prove(identity,challenge='0'.repeat(64),version='v2'){
 if(version!=='v2')throw invalid();
 const context=privateState(identity).context;checkContext(identity,context);
 const selected=await request(identity.url,'/api/registry/path/'+identity.commitment,{signal:context.controller.signal});
 checkContext(identity,context);return provePath(identity,selected,challenge);
}
function newContext(){return {controller:new AbortController(),token:null,pseudonym:null,epoch:null,expiresAt:0,
 assertion:null,assertionRef:null,sockets:new Set()};}
function retireContext(context){
 if(!context)return;context.controller.abort();
 if(context.token)authenticatedIdentities.delete(context.token);
 for(const socket of context.sockets)socket.terminate();
 context.sockets.clear();
}
export async function register(url,roleCode=1,topic='annex:acceptance:v2'){
 assertHybridRuntime();routeUrl(url,'/');uint(roleCode,1);if(roleCode>5||activeIdentities.size>=64)throw invalid();
 textValue(topic,256);const serverIdentity=ownerServerIdentity(url),p=await relation();
 let secret;
 do{secret?.fill(0);secret=randomBytes(32);}while(BigInt('0x'+secret.toString('hex'))===0n||BigInt('0x'+secret.toString('hex'))>=prime);
 const nodeId=randomInt(1,1_000_000),commitment=hex(p.F.toObject(p([BigInt('0x'+secret.toString('hex')),BigInt(roleCode),BigInt(nodeId)])));
 const state={secret,closed:false,authenticating:false,context:newContext(),identityId:randomUUID(),createdAt:new Date().toISOString()};
 const identity=Object.freeze({url,roleCode,topic,nodeId,commitment,server_identity:serverIdentity,
  get token(){return privateState(identity).context.token;},
  get pseudonym(){return privateState(identity).context.pseudonym;}});
 privateIdentities.set(identity,state);activeIdentities.add(identity);
 try{
  await request(url,'/api/registry/register',{method:'POST',body:{commitmentHex:commitment,roleCode,nodeId},signal:state.context.controller.signal});
  await authenticate(identity);return identity;
 }catch(error){closeIdentity(identity);throw error;}
}
export async function authenticate(identity){
 const state=privateState(identity);if(state.authenticating)throw invalid();
 state.authenticating=true;retireContext(state.context);state.context=newContext();const context=state.context;
 try{
  const challenge=await request(identity.url,'/api/zk/challenge',{method:'POST',
   body:{commitment:identity.commitment,topic:identity.topic},signal:context.controller.signal});
  checkContext(identity,context);fieldHex(challenge?.challenge);
  const generated=await prove(identity,challenge.challenge),input=assertionInput(identity,generated),reference=assertionReference(input);
  const body={root:generated.root,commitment:identity.commitment,topic:identity.topic,proof:generated.proof,
   publicSignals:generated.publicSignals,protocolVersion:'v2',nullifierHex:hex(generated.publicSignals[2]),
   topicHashHex:generated.topicHash,challengeHex:challenge.challenge};
  const session=await request(identity.url,'/api/zk/verify-membership',{method:'POST',body,signal:context.controller.signal});
  checkContext(identity,context);
  exact(session,['ok','pseudonymId','sessionToken','assertionRef']);
  const pid=sha256(Buffer.from(identity.topic+':'+nullifier(identity)));
  if(session.ok!==true||session.pseudonymId!==pid||session.assertionRef!==reference)throw invalid();
  const token=publicToken(session.sessionToken,pid);
  if(authenticatedIdentities.has(session.sessionToken))throw invalid();
  Object.assign(context,{token:session.sessionToken,pseudonym:pid,epoch:token.epoch,expiresAt:token.expiresAt,
   assertion:deepFreeze(input),assertionRef:reference});
  authenticatedIdentities.set(context.token,identity);checkContext(identity,context);return identity;
 }catch(error){retireContext(context);throw error;}
 finally{state.authenticating=false;}
}
export function closeIdentity(identity){
 const state=privateIdentities.get(identity);if(!state||state.closed)return;
 state.closed=true;retireContext(state.context);state.secret.fill(0);forgetAuthority(identity);
 const values=new Set([devices.get(identity),pendingDevices.get(identity),...(retainedDevices.get(identity)??[])]);
 for(const value of values){if(!value)continue;value.closed=true;value.retired=true;
  value.ed?.fill(0);value.ml?.fill(0);value.hybrid?.fill(0);value.pending=null;value.publicProof=null;}
 for(const entry of retainedChannelKeys.get(identity)?.values()??[])entry.value.cek.fill(0);
 for(const entry of recoveryArchives.get(identity)?.values()??[])entry.keyBytes?.fill(0);
 retainedChannelKeys.delete(identity);recoveryArchives.delete(identity);
 devices.delete(identity);pendingDevices.delete(identity);retainedDevices.delete(identity);deviceWork.delete(identity);activeIdentities.delete(identity);
}
export async function socket(identity){
 const context=contextFor(identity),authority=await verifiedAuthority(identity,'annex-device-ownership');
 checkContext(identity,context);assertAuthorityCurrent(authority);
 const ticket=await request(identity.url,'/api/ws/token',{method:'POST',body:{},token:context.token,maxResponseBytes:4096});
 exact(ticket,['token','expires_in_secs']);uint(ticket.expires_in_secs,1);if(ticket.expires_in_secs>60)throw invalid();
 const admitted=publicToken(ticket.token,identity.pseudonym,60);if(admitted.epoch!==context.epoch)throw invalid();
 const url=routeUrl(identity.url,'/ws');url.protocol='wss:';url.searchParams.set('token',ticket.token);
 const lifetime=Math.min(context.expiresAt,authority.expires_at*1000,Date.now()+30*60*1000);
 const current=()=>{checkContext(identity,context);assertAuthorityCurrent(authority);if(Date.now()>=lifetime)throw invalid();};
 const stream=await connectHybridTls(url,{signal:context.controller.signal,timeoutMs:Math.max(1,lifetime-Date.now()),assertCurrent:current});
 let ws;
 const agent=new https.Agent({keepAlive:false,maxSockets:1});let used=false;
 agent.createConnection=(_options,done)=>{
  try{if(used||Date.now()>=admitted.expiresAt)throw invalid();used=true;current();stream.assertCurrent();done(null,stream);}
  catch(error){done(error);}
 };
 const frames=[];let frameBytes=0;
 try{
  current();ws=new WebSocket(url,{agent,followRedirects:false,perMessageDeflate:false,maxPayload:4*1024*1024,handshakeTimeout:20_000});
  context.sockets.add(ws);
  const stop=()=>ws.terminate();context.controller.signal.addEventListener('abort',stop,{once:true});
  const expiry=setTimeout(stop,Math.max(1,lifetime-Date.now()));
  ws.once('close',()=>{clearTimeout(expiry);context.controller.signal.removeEventListener('abort',stop);
   context.sockets.delete(ws);agent.destroy();stream.destroy();});
  ws.on('error',()=>{});
  ws.on('message',(data,binary)=>{
   try{
    current();if(binary||data.length>4*1024*1024||frames.length>=4096||frameBytes+data.length>16*1024*1024)throw invalid();
    const text=new TextDecoder('utf-8',{fatal:true}).decode(data),frame=parseJSON(text);
    current();frameBytes+=data.length;frames.push(frame);
   }catch{ws.terminate();}
  });
  const send=ws.send.bind(ws);
  ws.send=(data,...rest)=>{current();const size=typeof data==='string'?Buffer.byteLength(data):data?.byteLength;
   if(!Number.isSafeInteger(size)||size>128*1024)throw invalid();return send(data,...rest);};
  await new Promise((resolve,reject)=>{
   const timeout=setTimeout(()=>{ws.terminate();reject(new Error('WebSocket connection timed out'));},20_000);
   const done=()=>clearTimeout(timeout);
   ws.once('open',()=>{done();try{current();resolve();}catch(error){ws.terminate();reject(error);}});
   ws.once('error',()=>{done();reject(new Error('WebSocket connection failed'));});
   ws.once('close',()=>{done();reject(new Error('WebSocket closed before admission'));});
  });
  current();return {ws,frames,send:frame=>ws.send(JSON.stringify(frame)),
   wait:(predicate,label)=>until(()=>{current();return frames.find(predicate);},label)};
 }catch(error){ws?.terminate();agent.destroy();stream.destroy();throw error;}
}
export async function until(read,label,timeoutMs=30_000){
 if(!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>30*60*1000)throw invalid();
 const deadline=Date.now()+timeoutMs;
 while(Date.now()<deadline){const value=await read();if(value)return value;await new Promise(resolve=>setTimeout(resolve,200));}
 throw new Error('Timed out waiting for '+String(label).slice(0,256));
}
export function hashList(values){
 if(!Array.isArray(values)||values.length>10000)throw invalid();
 const hash=createHash('sha256');
 for(const value of [...values].sort()){textValue(value,65536);const bytes=Buffer.from(value),length=Buffer.alloc(8);
  length.writeBigUInt64BE(BigInt(bytes.length));hash.update(length);hash.update(bytes);}
 return hash.digest('hex');
}
export function handshake(policy){
 return {anchor_snapshot:{principles_hash:hashList(policy.principles),prohibited_actions_hash:hashList(policy.prohibited_actions),
  timestamp:Math.floor(Date.now()/1000),principles:policy.principles,prohibited_actions:policy.prohibited_actions},
  capability_contract:{required_capabilities:[],offered_capabilities:policy.agent_required_capabilities,redacted_topics:[]}};
}
export async function createChannel(founder,channelId,type='Text',scope='Federated'){
 return request(founder.url,'/api/channels',{method:'POST',token:founder.token,body:{channel_id:channelId,name:channelId,
  channel_type:type,topic:'Real two-node acceptance',federation_scope:scope,vrp_topic_binding:null,
  required_capabilities_json:null,agent_min_alignment:null,retention_days:null}});
}
export const joinChannel=(identity,channelId)=>request(identity.url,'/api/channels/'+encodeURIComponent(channelId)+'/join',
 {method:'POST',token:identity.token,body:{}});
export const history=(identity,channelId)=>request(identity.url,'/api/channels/'+encodeURIComponent(channelId)+'/messages?limit=100',{token:identity.token});

const CERTIFICATE_FIELDS=['version','suite','server_identity','tenant','audience','purpose','trust_epoch','issuer_key_id',
 'authority_checkpoint_sha256','topic','pseudonym_id','device_id','x25519_pub_hex','ml_kem768_pub_hex','ed25519_pub_hex',
 'ml_dsa87_pub_hex','root_hex','commitment_hex','nullifier_hex','generation','previous_certificate_sha256','proof',
 'public_signals','signature_hex','ml_dsa87_signature_hex','issuer_signature_hex'];
export function certificateBody(c){
 return canonical(['annex-device-certificate-v2',c.version,c.suite,c.server_identity,c.tenant,c.audience,c.purpose,
  c.trust_epoch,c.issuer_key_id,c.authority_checkpoint_sha256,c.topic,c.pseudonym_id,c.device_id,c.x25519_pub_hex,
  c.ml_kem768_pub_hex,c.ed25519_pub_hex,c.ml_dsa87_pub_hex,c.root_hex,c.commitment_hex,c.nullifier_hex,c.generation,
  c.previous_certificate_sha256]);
}
export function certificateDigest(c){
 return sha256(canonical(['annex-device-certificate-digest-v2',sha256(certificateBody(c)),c.proof.sha256,
  c.signature_hex,c.ml_dsa87_signature_hex,c.issuer_signature_hex]));
}
function requireCertificateSignatures(c,authority,historical=false){
 assertAuthorityCurrent(authority);exact(c,CERTIFICATE_FIELDS);
 if(c.version!==2||c.suite!=='x25519+ml-kem768/ed25519+ml-dsa87'||c.purpose!=='annex-device-ownership'
  ||c.server_identity!==authority.server_identity||c.audience!==c.server_identity||canonical(c).length>64*1024)throw invalid();
 uint(c.trust_epoch,1);uint(c.generation,1);textValue(c.tenant,256);textValue(c.topic,2048);
 for(const field of ['issuer_key_id','authority_checkpoint_sha256','pseudonym_id','device_id'])strictHex(c[field]);
 for(const field of ['root_hex','commitment_hex','nullifier_hex'])fieldHex(c[field]);
 for(const[field,length]of[['x25519_pub_hex',32],['ml_kem768_pub_hex',1184],['ed25519_pub_hex',32],['ml_dsa87_pub_hex',2592],
  ['signature_hex',64],['ml_dsa87_signature_hex',4627],['issuer_signature_hex',4691]])strictHex(c[field],length);
 if((c.generation===1)!==(c.previous_certificate_sha256===null))throw invalid();
 if(c.previous_certificate_sha256!==null)strictHex(c.previous_certificate_sha256);
 exact(c.proof,['protocol','suite','circuit','program_sha256','sha256']);strictHex(c.proof.sha256);
 const descriptor=proofDescriptor('membership_v2');
 if(c.proof.protocol!==descriptor.protocol||c.proof.suite!==descriptor.suite||c.proof.circuit!==descriptor.circuit
  ||c.proof.program_sha256!==descriptor.program_sha256)throw invalid();
 if(c.device_id!==sha256(strictHex(c.x25519_pub_hex))
  ||c.pseudonym_id!==sha256(Buffer.from(c.topic+':'+c.nullifier_hex)))throw invalid();
 if(!Array.isArray(c.public_signals)||c.public_signals.length!==5)throw invalid();
 const bodyHash=sha256(certificateBody(c)),expected=[c.root_hex,c.commitment_hex,c.nullifier_hex,
  hex(topicScalar(c.topic)),hex(BigInt('0x'+bodyHash)%prime)];
 c.public_signals.forEach(fieldHex);
 if(c.public_signals.some((value,index)=>value!==expected[index]))throw invalid();
 const head=authority.authority.checkpoints.at(-1);
 if(!head.authorized_purposes.includes('annex-device-ownership')
  ||!historical&&(!head.accepted_epochs.includes(c.trust_epoch)||head.revoked_certificates.includes(certificateDigest(c))))throw invalid();
 const issuer=authority.authority.checkpoints.find(value=>value.trust_epoch===c.trust_epoch);
 if(!issuer||issuer.server_identity!==c.server_identity||issuer.tenant!==c.tenant||issuer.audience!==c.audience
  ||issuer.issuer_key_id!==c.issuer_key_id||checkpointDigest(issuer)!==c.authority_checkpoint_sha256
  ||!issuer.authorized_purposes.includes('annex-device-ownership'))throw invalid();
 const possession=canonical(['annex-device-possession-v2',bodyHash,c.proof.sha256]);
 const issuance=canonical(['annex-device-issuance-v2',bodyHash,c.proof.sha256,c.signature_hex,c.ml_dsa87_signature_hex]);
 const ownPublic=Buffer.concat([strictHex(c.ed25519_pub_hex),strictHex(c.ml_dsa87_pub_hex,2592)]);
 const ownSignature=Buffer.concat([strictHex(c.signature_hex,64),strictHex(c.ml_dsa87_signature_hex,4627)]);
 if(!verifyDual(ownPublic,possession,ownSignature)
  ||!verifyDual(strictHex(issuer.issuer_public_hex,2624),issuance,strictHex(c.issuer_signature_hex,4691)))throw invalid();
 assertAuthorityCurrent(authority);
}
function requireCertificate(c,authority,identity,historical=false){
 requireCertificateSignatures(c,authority,historical);
 if(c.server_identity!==identity.server_identity||c.topic!==identity.topic||c.pseudonym_id!==identity.pseudonym
  ||c.commitment_hex!==identity.commitment||c.nullifier_hex!==nullifier(identity))throw invalid();
}
async function verifiedCertificateContext(identity){
 const context=contextFor(identity),authority=await verifiedAuthority(identity,'annex-device-ownership');
 const incoming=await request(identity.url,'/api/keys/certificate-context',{token:context.token,maxResponseBytes:8*1024*1024});
 checkContext(identity,context);assertAuthorityCurrent(authority);
 exact(incoming,['version','server_identity','server_ed25519_pub_hex','topic','commitment_hex','nullifier_hex',
  'trust_epoch','issuer_key_id','authority_checkpoint_sha256','verifier','root_public_hex','authority','signature_hex']);
 const descriptor=proofDescriptor('membership_v2');
 exact(incoming.verifier,['protocol','suite','circuit','program_sha256']);
 const routingKey=strictHex(incoming.server_ed25519_pub_hex);
 if(incoming.version!==2||incoming.server_identity!==authority.server_identity
  ||'annex-server:'+sha256(routingKey)!==incoming.server_identity||incoming.topic!==identity.topic
  ||incoming.commitment_hex!==identity.commitment||incoming.nullifier_hex!==nullifier(identity)
  ||incoming.trust_epoch!==authority.trust_epoch||incoming.issuer_key_id!==authority.issuer_key_id
  ||incoming.authority_checkpoint_sha256!==authority.authority_checkpoint_sha256||incoming.root_public_hex!==authority.root_public_hex
  ||!isDeepStrictEqual(incoming.authority,authority.authority)||!isDeepStrictEqual(incoming.verifier,descriptor))throw invalid();
 const input=canonical(['annex-device-context-v2',2,incoming.server_identity,incoming.server_ed25519_pub_hex,
  incoming.topic,incoming.commitment_hex,incoming.nullifier_hex,incoming.trust_epoch,incoming.issuer_key_id,
  incoming.authority_checkpoint_sha256,[descriptor.protocol,descriptor.suite,descriptor.circuit,descriptor.program_sha256],incoming.root_public_hex]);
 if(!verifyDual(strictHex(authority.authority.checkpoints.at(-1).issuer_public_hex,2624),input,
  strictHex(incoming.signature_hex,4691)))throw invalid();
 assertAuthorityCurrent(authority);checkContext(identity,context);return {incoming,authority};
}
const CHANNEL_SUITE = 'annex-e2e3-xwing-ed25519-mldsa87-chacha20poly1305';
const WRAP_FIELDS = ['authorityServer','channelId','epoch','keyId','recipientPseudonym','recipientDeviceId',
  'membershipHash','senderCertificateSha256','recipientCertificateSha256'];
const wrapKeyId = key => sha256(Buffer.concat([Buffer.from('annex-channel-key-v2\0'), key]));
function independentAuthority(identity,serverIdentity,purpose) {
  return currentAuthority(identity,serverIdentity,purpose);
}
function createDevice(previous) {
  const seed = randomBytes(32);
  let pair, ml, ed, device;
  try {
    pair = ml_kem768_x25519.keygen(seed); ml = ml_dsa87.keygen(); ed = randomBytes(32);
    if (pair.secretKey.length !== 32 || pair.publicKey.length !== 1216) throw invalid();
    device = { hybrid: new Uint8Array(pair.secretKey), hybridPublic: Buffer.from(pair.publicKey), ed,
      ml: ml.secretKey, certificate: null, pending: null, publicProof: null, previous, closed: false, retired: false,
      public: { ml_dsa87_pub_hex: Buffer.from(ml.publicKey).toString('hex'),
        ml_kem768_pub_hex: Buffer.from(pair.publicKey.subarray(0,1184)).toString('hex'),
        ed25519_pub_hex: Buffer.from(ed25519.getPublicKey(ed)).toString('hex'),
        x25519_pub_hex: Buffer.from(pair.publicKey.subarray(1184)).toString('hex') } };
    return device;
  } catch (error) {
    device?.hybrid.fill(0); ed?.fill(0); ml?.secretKey.fill(0); throw error;
  } finally { seed.fill(0); pair?.secretKey.fill(0); }
}
function currentSigningDevice(identity, context, device) {
  checkContext(identity,context);
  if (device.closed || device.retired || devices.get(identity) !== device || !device.certificate) throw invalid();
  const authority = independentAuthority(identity,identity.server_identity,'annex-device-ownership');
  requireCertificate(device.certificate,authority,identity); return authority;
}
function currentReadingDevice(identity, device) {
  // A retained generation may open its own historical ciphertext after a new
  // login, but cannot sign, create wraps, or become the current device again.
  const context = contextFor(identity), active = devices.get(identity);
  if (device.closed || !device.certificate || !active?.certificate || active.closed) throw invalid();
  const authority = independentAuthority(identity,identity.server_identity,'annex-device-ownership');
  requireCertificate(active.certificate,authority,identity);
  if (active !== device) {
    if (!device.retired || !(retainedDevices.get(identity) ?? []).includes(device)) throw invalid();
    requireCertificate(device.certificate,authority,identity,true);
  } else requireCertificate(device.certificate,authority,identity);
  return context;
}
function wrapBinding(identity, value, recipient, senderDigest) {
  exact(value,WRAP_FIELDS); uint(value.epoch,1);
  for (const name of ['keyId','recipientDeviceId','membershipHash','senderCertificateSha256','recipientCertificateSha256']) strictHex(value[name]);
  for (const [name, maximum] of [['authorityServer',2048],['channelId',256],['recipientPseudonym',512]]) {
    if (typeof value[name] !== 'string' || !value[name] || value[name].length > maximum
      || Buffer.from(value[name],'utf8').toString('utf8') !== value[name]) throw invalid();
  }
  if (value.recipientPseudonym !== recipient.pseudonym_id || value.recipientDeviceId !== recipient.device_id
    || value.recipientCertificateSha256 !== certificateDigest(recipient)
    || senderDigest !== undefined && value.senderCertificateSha256 !== senderDigest) throw invalid();
  return independentAuthority(identity,value.authorityServer,'annex-channel-authority');
}
function wrapMetadata(context, publicKey) {
  return canonical(['annex-key-wrap-v3',CHANNEL_SUITE,context.authorityServer,context.channelId,context.epoch,context.keyId,
    context.recipientPseudonym,context.recipientDeviceId,context.membershipHash,context.senderCertificateSha256,
    context.recipientCertificateSha256,sha256(publicKey)]);
}
function wrapHeader() {
  const header = Buffer.alloc(16); header.write('ANXWRP3\0',0,'ascii'); header.writeUInt16BE(1,8); header[10] = 1;
  return header;
}
function proofDigest(proof) {
  parseProof(proof);
  return sha256(canonical(['annex-device-membership-proof-v3',proof.protocol,proof.suite,proof.circuit,proof.program_sha256,proof.proof]));
}
function rememberVerifiedProof(certificate) {
  const digest = certificateDigest(certificate);
  verifiedDeviceProofs.delete(digest); verifiedDeviceProofs.set(digest,certificate.proof.sha256);
  while (verifiedDeviceProofs.size > 256) verifiedDeviceProofs.delete(verifiedDeviceProofs.keys().next().value);
}
async function admitRecipient(identity, recipient, context) {
  const authority = await verifiedPeerAuthority(identity,recipient.server_identity,'annex-device-ownership');
  requireCertificateSignatures(recipient,authority);
  const digest = certificateDigest(recipient);
  if (verifiedDeviceProofs.get(digest) !== recipient.proof.sha256) {
    const proof = await request(identity.url,'/api/keys/proofs/' + recipient.proof.sha256,{token:context.token});
    checkContext(identity,context);
    if (proofDigest(proof) !== recipient.proof.sha256 || proof.program_sha256 !== recipient.proof.program_sha256
      || !await verifyMembership(proof,recipient.public_signals.map(value => BigInt('0x' + value).toString()),
        {signal:context.controller.signal,assertCurrent:() => checkContext(identity,context)})) throw invalid();
    requireCertificateSignatures(recipient,authority); rememberVerifiedProof(recipient);
  }
  checkContext(identity,context); requireCertificateSignatures(recipient,authority);
  return authority;
}
function deviceCapability(identity, context, device) {
  const authority = currentSigningDevice(identity,context,device);
  return Object.freeze({ certificate: device.certificate, authority,
    signBoth(bytes) {
      if (!(bytes instanceof Uint8Array) || bytes.byteLength > 4 * 1024 * 1024) throw invalid();
      currentSigningDevice(identity,context,device);
      const input = new Uint8Array(bytes);
      try {
        const signatures = { signature_hex: Buffer.from(ed25519.sign(input,device.ed)).toString('hex'),
          ml_dsa87_signature_hex: Buffer.from(ml_dsa87.sign(input,device.ml)).toString('hex') };
        currentSigningDevice(identity,context,device); return signatures;
      } finally { input.fill(0); }
    },
    publicProof() {
      currentReadingDevice(identity,device);
      if (!device.publicProof) throw invalid();
      return structuredClone(device.publicProof);
    },
    async sealChannelKey(cek, recipientCertificate, suppliedContext) {
      currentSigningDevice(identity,context,device);
      if (!(cek instanceof Uint8Array) || cek.length !== 32) throw invalid();
      const clear = Buffer.from(cek), recipient = structuredClone(recipientCertificate), bound = structuredClone(suppliedContext);
      let kem, key;
      try {
        await verifiedPeerAuthority(identity,bound.authorityServer,'annex-channel-authority');
        const channelAuthority = wrapBinding(identity,bound,recipient,certificateDigest(device.certificate));
        if (wrapKeyId(clear) !== bound.keyId) throw invalid();
        const recipientAuthority = await admitRecipient(identity,recipient,context);
        currentSigningDevice(identity,context,device); assertAuthorityCurrent(channelAuthority);
        const publicKey = Buffer.concat([strictHex(recipient.ml_kem768_pub_hex,1184),strictHex(recipient.x25519_pub_hex)]);
        const metadata = wrapMetadata(bound,publicKey), metadataHash = strictHex(sha256(metadata)), header = wrapHeader();
        kem = ml_kem768_x25519.encapsulate(publicKey);
        if (kem.cipherText.length !== 1120) throw invalid();
        key = Buffer.from(hkdfSync('sha256',kem.sharedSecret,metadataHash,Buffer.from('annex-channel-key-wrap-v3/' + CHANNEL_SUITE),32));
        const nonce = randomBytes(12), cipher = createCipheriv('chacha20-poly1305',key,nonce,{authTagLength:16});
        cipher.setAAD(Buffer.concat([header,metadata,kem.cipherText]),{plaintextLength:32});
        const ciphertext = Buffer.concat([cipher.update(clear),cipher.final(),cipher.getAuthTag()]);
        const sealed = Buffer.concat([header,metadataHash,kem.cipherText,nonce,ciphertext]);
        if (sealed.length !== 1228) throw invalid();
        currentSigningDevice(identity,context,device); assertAuthorityCurrent(channelAuthority); assertAuthorityCurrent(recipientAuthority);
        retainChannelKey(identity,bound,clear);
        return sealed.toString('base64');
      } finally { clear.fill(0); kem?.sharedSecret.fill(0); key?.fill(0); }
    },
    openChannelKey(sealed, suppliedContext) {
      currentReadingDevice(identity,device);
      const bound = structuredClone(suppliedContext), channelAuthority = wrapBinding(identity,bound,device.certificate);
      if (typeof sealed !== 'string' || sealed.length !== 1640 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(sealed)) throw invalid();
      const bytes = Buffer.from(sealed,'base64'), header = wrapHeader(), metadata = wrapMetadata(bound,device.hybridPublic);
      const metadataHash = strictHex(sha256(metadata));
      if (bytes.length !== 1228 || bytes.toString('base64') !== sealed || !bytes.subarray(0,16).equals(header)
        || !bytes.subarray(16,48).equals(metadataHash)) throw invalid();
      let shared, key, provisional, cek;
      try {
        const kemCiphertext = bytes.subarray(48,1168);
        shared = ml_kem768_x25519.decapsulate(kemCiphertext,device.hybrid);
        key = Buffer.from(hkdfSync('sha256',shared,metadataHash,Buffer.from('annex-channel-key-wrap-v3/' + CHANNEL_SUITE),32));
        const decipher = createDecipheriv('chacha20-poly1305',key,bytes.subarray(1168,1180),{authTagLength:16});
        decipher.setAAD(Buffer.concat([header,metadata,kemCiphertext]),{plaintextLength:32});
        decipher.setAuthTag(bytes.subarray(1212));
        provisional = decipher.update(bytes.subarray(1180,1212));
        const final = decipher.final();
        try { cek = Buffer.concat([provisional,final]); } finally { final.fill(0); }
        if (cek.length !== 32 || wrapKeyId(cek) !== bound.keyId) throw invalid();
        currentReadingDevice(identity,device); assertAuthorityCurrent(channelAuthority);
        retainChannelKey(identity,bound,cek);
        return cek;
      } catch (error) { cek?.fill(0); throw error; }
      finally { provisional?.fill(0); shared?.fill(0); key?.fill(0); }
    },
  });
}
export async function ensureDeviceCertificate(identity, options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options) || Object.keys(options).some(key => key !== 'previous')) throw invalid();
  const previous = options.previous ?? null, previousDigest = previous === null ? null : certificateDigest(previous);
  const inFlight = deviceWork.get(identity);
  if (inFlight) {
    if (previousDigest !== null && inFlight.previousDigest !== previousDigest) throw new Error('A different device replacement is already pending');
    return inFlight.promise;
  }
  const work = (async () => {
    const context = contextFor(identity), authority = await verifiedAuthority(identity,'annex-device-ownership');
    let device = pendingDevices.get(identity), active = devices.get(identity);
    if (previous !== null) {
      if (!active?.certificate || active.closed) throw invalid();
      if (device) {
        if (!device.previous || certificateDigest(device.previous) !== previousDigest) throw invalid();
      } else if (active.certificate.previous_certificate_sha256 === previousDigest) {
        if (!isDeepStrictEqual(active.previous,previous)) throw invalid();
        return deviceCapability(identity,context,active);
      } else {
        if (certificateDigest(active.certificate) !== previousDigest || !isDeepStrictEqual(active.certificate,previous)
          || (retainedDevices.get(identity) ?? []).length >= 8 || active.certificate.generation >= Number.MAX_SAFE_INTEGER) throw invalid();
        // The previous certificate is already owned immutable custody. This
        // lineage reference authorizes no old signing or issuer reactivation.
        requireCertificate(active.certificate,authority,identity,true);
        device = createDevice(active.certificate); pendingDevices.set(identity,device);
      }
    } else if (!device && active) return deviceCapability(identity,context,active);
    if (!device) { device = createDevice(null); pendingDevices.set(identity,device); }
    if (device.closed) throw invalid();
    if (!device.pending) {
      const issuer = authority.authority.checkpoints.at(-1), { incoming } = await verifiedCertificateContext(identity);
      const path = await request(identity.url,'/api/registry/path/' + identity.commitment);
      const body = { version:2,suite:'x25519+ml-kem768/ed25519+ml-dsa87',server_identity:authority.server_identity,
        tenant:issuer.tenant,audience:issuer.audience,purpose:'annex-device-ownership',trust_epoch:authority.trust_epoch,
        issuer_key_id:authority.issuer_key_id,authority_checkpoint_sha256:authority.authority_checkpoint_sha256,
        topic:identity.topic,pseudonym_id:identity.pseudonym,device_id:sha256(strictHex(device.public.x25519_pub_hex)),
        ...device.public,root_hex:fieldHex(path.rootHex),commitment_hex:identity.commitment,nullifier_hex:nullifier(identity),
        generation:device.previous ? device.previous.generation + 1 : 1,
        previous_certificate_sha256:device.previous ? certificateDigest(device.previous) : null };
      const proof = await provePath(identity,path,hex(BigInt('0x' + sha256(certificateBody(body))) % prime));
      checkContext(identity,context);
      if (proof.verifier.program_sha256 !== incoming.verifier.program_sha256
        || !await verifyMembership(proof.proof,proof.publicSignals,
          {signal:context.controller.signal,assertCurrent:() => checkContext(identity,context)})) throw invalid();
      const p = proof.proof, digest = proofDigest(p);
      const proofReference = {protocol:p.protocol,suite:p.suite,circuit:p.circuit,program_sha256:p.program_sha256,sha256:digest};
      const possession = canonical(['annex-device-possession-v2',sha256(certificateBody(body)),digest]);
      const draft = {...body,proof:proofReference,public_signals:proof.publicSignals.map(hex),
        signature_hex:Buffer.from(ed25519.sign(possession,device.ed)).toString('hex'),
        ml_dsa87_signature_hex:Buffer.from(ml_dsa87.sign(possession,device.ml)).toString('hex'),issuer_signature_hex:''};
      device.pending = {draft,membership_proof:p};
      device.publicProof = deepFreeze({proof:structuredClone(p),publicSignals:[...proof.publicSignals]});
    }
    const {draft,membership_proof} = device.pending;
    if (draft.trust_epoch !== authority.trust_epoch || draft.authority_checkpoint_sha256 !== authority.authority_checkpoint_sha256) throw invalid();
    const published = await request(identity.url,'/api/keys/me',{method:'PUT',token:context.token,
      body:{version:2,x25519_pub_hex:draft.x25519_pub_hex,ml_kem768_pub_hex:draft.ml_kem768_pub_hex,
        device_certificate:draft,membership_proof}});
    checkContext(identity,context);
    const certificate = published.device_certificate; exact(certificate,Object.keys(draft));
    if (device.closed || pendingDevices.get(identity) !== device || devices.get(identity) !== active
      || published.device_id !== draft.device_id || !isDeepStrictEqual({...certificate,issuer_signature_hex:''},draft)) throw invalid();
    requireCertificate(certificate,authority,identity);
    device.certificate = deepFreeze(certificate); device.pending = null;
    if (active) {
      active.retired = true; active.ed.fill(0); active.ml.fill(0);
      retainedDevices.set(identity,[...(retainedDevices.get(identity) ?? []),active]);
    }
    devices.set(identity,device); pendingDevices.delete(identity); rememberVerifiedProof(certificate);
    return deviceCapability(identity,context,device);
  })();
  deviceWork.set(identity,{promise:work,previousDigest});
  try { return await work; } finally { if (deviceWork.get(identity)?.promise === work) deviceWork.delete(identity); }
}


// Complete portable custody uses the same v3 envelope as recovery-envelope.ts.
// No scalar, device seed, signing key, CEK or recovery key is returned separately.
const RECOVERY_SUITE='xwing-mlkem768-x25519-hkdf-sha256-chacha20poly1305';
const RECOVERY_MAX=16*1024*1024;
function retainChannelKey(identity,bound,cek) {
  const key=[bound.authorityServer,identity.pseudonym,bound.channelId,'current',bound.epoch,bound.keyId];
  let entries=retainedChannelKeys.get(identity);
  if(!entries){entries=new Map();retainedChannelKeys.set(identity,entries);}
  const id=JSON.stringify(key),prior=entries.get(id);
  if(prior){if(!Buffer.from(prior.value.cek).equals(cek))throw invalid();return;}
  if(entries.size>=10000)throw new Error('Complete channel custody exceeds its recovery record bound');
  entries.set(id,{store:'channel_keyring_v3',key,value:{authorityServer:bound.authorityServer,
    epoch:bound.epoch,keyId:bound.keyId,cek:new Uint8Array(cek),purpose:'current'}});
}
function recoveryPortable(value,depth=0) {
  if(depth>32)throw invalid();
  if(value instanceof Uint8Array)return {$annexBytes:Buffer.from(value).toString('base64')};
  if(Array.isArray(value))return value.map(item=>recoveryPortable(item,depth+1));
  if(value&&typeof value==='object'){
    if(Object.getPrototypeOf(value)!==Object.prototype&&Object.getPrototypeOf(value)!==null)throw invalid();
    return Object.fromEntries(Object.keys(value).sort().map(key=>{
      if(['$annexBytes','__proto__','constructor','prototype'].includes(key))throw invalid();
      return [key,recoveryPortable(value[key],depth+1)];
    }));
  }
  if(value===null||typeof value==='string'||typeof value==='boolean'||typeof value==='number'&&Number.isFinite(value))return value;
  throw invalid();
}
function recoveryRecords(identity) {
  if(pendingDevices.has(identity)||deviceWork.has(identity))throw new Error('Complete device publication before exporting its recovery custody');
  const records=[],active=devices.get(identity),all=[...(retainedDevices.get(identity)??[]),...(active?[active]:[])],seen=new Set();
  for(const device of all){
    const certificate=device.certificate;
    if(device.closed||!certificate||certificate.pseudonym_id!==identity.pseudonym
      ||certificate.server_identity!==identity.server_identity||seen.has(certificate.device_id))throw invalid();
    seen.add(certificate.device_id);
    const key=[identity.server_identity,identity.pseudonym,certificate.device_id];
    records.push({store:'device_keys_v3',key,value:device.hybrid});
    records.push({store:'device_certificates_v2',key,value:certificate});
    // Retired signing material was intentionally erased at replacement. Its
    // encryption seed and original issued certificate remain recoverable.
    if(!device.retired){
      if(device!==active||Buffer.from(ed25519.getPublicKey(device.ed)).toString('hex')!==certificate.ed25519_pub_hex)throw invalid();
      records.push({store:'device_signing_keys_v3',key,value:{secret:device.ed,mlDsaSecret:device.ml,
        mlDsaPublic:strictHex(certificate.ml_dsa87_pub_hex,2592),previousCertificate:device.previous}});
    }
  }
  if(active)records.push({store:'active_devices_v3',key:[identity.server_identity,identity.pseudonym],value:active.certificate.device_id});
  for(const record of retainedChannelKeys.get(identity)?.values()??[])records.push(record);
  if(records.length>10000)throw invalid();
  records.sort((left,right)=>JSON.stringify([left.store,left.key]).localeCompare(JSON.stringify([right.store,right.key]),'en'));
  return records;
}
function recoveryMetadata(h) {
  return canonical(['annex-recovery-archive-v3',h.version,h.suite,h.purpose,h.archiveId,h.createdAt,
    h.identityId,h.pseudonymId,h.serverSlug,h.recipientSha256]);
}
function recoverySeal(key,plaintext,aad) {
  const nonce=randomBytes(12),cipher=createCipheriv('chacha20-poly1305',key,nonce,{authTagLength:16});
  cipher.setAAD(aad,{plaintextLength:plaintext.length});
  return Buffer.concat([nonce,cipher.update(plaintext),cipher.final(),cipher.getAuthTag()]);
}
function recoveryOpen(key,wire,aad) {
  if(wire.length<28)throw invalid();
  const decipher=createDecipheriv('chacha20-poly1305',key,wire.subarray(0,12),{authTagLength:16});
  decipher.setAAD(aad,{plaintextLength:wire.length-28});decipher.setAuthTag(wire.subarray(-16));
  let provisional,final;
  try{provisional=decipher.update(wire.subarray(12,-16));final=decipher.final();return Buffer.concat([provisional,final]);}
  finally{provisional?.fill(0);final?.fill(0);}
}
function createRecoveryArchive(plaintext,scope) {
  if(plaintext.length<1||plaintext.length>RECOVERY_MAX)throw new Error('Complete custody exceeds the 16 MiB recovery limit');
  const seed=randomBytes(32),dek=randomBytes(32);
  let pair,kem,kek,restoredShared,restoredKek,restoredDek,restored,restoredPair;
  try{
    pair=ml_kem768_x25519.keygen(seed);
    if(pair.publicKey.length!==1216||pair.secretKey.length!==32)throw invalid();
    const header={format:'annex.recovery-archive',version:3,suite:RECOVERY_SUITE,purpose:'identity-and-channel-custody',
      archiveId:randomUUID(),createdAt:new Date().toISOString(),...scope,recipientSha256:sha256(pair.publicKey)};
    kem=ml_kem768_x25519.encapsulate(pair.publicKey);
    if(kem.cipherText.length!==1120)throw invalid();
    const aad=Buffer.concat([recoveryMetadata(header),kem.cipherText]);
    kek=Buffer.from(hkdfSync('sha256',kem.sharedSecret,strictHex(sha256(aad)),Buffer.from('annex-recovery-dek-v3/'+RECOVERY_SUITE),32));
    const wrapped=recoverySeal(kek,dek,aad),ciphertext=recoverySeal(dek,plaintext,Buffer.concat([aad,wrapped]));
    const archive=JSON.stringify({...header,kemCiphertext:Buffer.from(kem.cipherText).toString('base64'),
      wrappedKey:wrapped.toString('base64'),ciphertext:ciphertext.toString('base64')});
    const keyBytes=canonical({format:'annex.recovery-key',version:3,suite:RECOVERY_SUITE,archiveId:header.archiveId,
      recipientSha256:header.recipientSha256,seed:Buffer.from(pair.secretKey).toString('base64')});
    try{
      // Restore from the exact serialized artifacts before releasing either.
      const serialized=JSON.parse(archive),recovery=JSON.parse(keyBytes.toString('utf8'));
      const restoredSeed=Buffer.from(recovery.seed,'base64');
      try{
        restoredPair=ml_kem768_x25519.keygen(restoredSeed);
        if(sha256(restoredPair.publicKey)!==serialized.recipientSha256||recovery.archiveId!==serialized.archiveId)throw invalid();
        const restoredKem=Buffer.from(serialized.kemCiphertext,'base64'),restoredWrapped=Buffer.from(serialized.wrappedKey,'base64');
        const restoredAad=Buffer.concat([recoveryMetadata(serialized),restoredKem]);
        restoredShared=ml_kem768_x25519.decapsulate(restoredKem,restoredSeed);
        restoredKek=Buffer.from(hkdfSync('sha256',restoredShared,strictHex(sha256(restoredAad)),
          Buffer.from('annex-recovery-dek-v3/'+RECOVERY_SUITE),32));
        restoredDek=recoveryOpen(restoredKek,restoredWrapped,restoredAad);
        if(restoredDek.length!==32)throw invalid();
        restored=recoveryOpen(restoredDek,Buffer.from(serialized.ciphertext,'base64'),Buffer.concat([restoredAad,restoredWrapped]));
        if(!restored.equals(plaintext))throw invalid();
      }finally{restoredSeed.fill(0);}
      return {archive,keyBytes,archiveId:header.archiveId};
    }catch(error){keyBytes.fill(0);throw error;}
  }finally{
    seed.fill(0);dek.fill(0);pair?.secretKey.fill(0);kem?.sharedSecret.fill(0);kek?.fill(0);
    restoredPair?.secretKey.fill(0);restoredShared?.fill(0);restoredKek?.fill(0);restoredDek?.fill(0);restored?.fill(0);
  }
}
function recoveryPath(file) {
  if(typeof file!=='string'||!path.isAbsolute(file)||path.normalize(file)!==file||/[\0\r\n]/.test(file))throw invalid();
  const directory=path.dirname(file);
  for(let at=directory;;at=path.dirname(at)){
    const stat=fs.lstatSync(at);
    if(!stat.isDirectory()||stat.isSymbolicLink())throw invalid();
    if(path.dirname(at)===at)break;
  }
  assertPrivateSdkRuntimePath(directory,true);
  return directory;
}
function syncRecoveryDirectory(directory) {
  if(process.platform==='win32')return;
  const fd=fs.openSync(directory,fs.constants.O_RDONLY|(fs.constants.O_DIRECTORY||0));
  try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
}
function publishedRecoveryKey(file,expectedSha256,current) {
  recoveryPath(file);assertPrivateSdkRuntimePath(file);
  const stat=fs.lstatSync(file);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1||stat.size<1||stat.size>4096)throw invalid();
  const fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0));
  let bytes;
  try{
    current();const opened=fs.fstatSync(fd);
    if(opened.dev!==stat.dev||opened.ino!==stat.ino||opened.size!==stat.size)throw invalid();
    bytes=Buffer.alloc(stat.size);let offset=0;
    while(offset<bytes.length){current();const count=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);if(!count)throw invalid();offset+=count;}
    const named=fs.lstatSync(file),after=fs.fstatSync(fd);
    if(named.dev!==opened.dev||named.ino!==opened.ino||after.size!==opened.size
      ||after.mtimeMs!==opened.mtimeMs||after.ctimeMs!==opened.ctimeMs||sha256(bytes)!==expectedSha256)throw invalid();
    assertPrivateSdkRuntimePath(file);current();
  }finally{bytes?.fill(0);fs.closeSync(fd);}
}
function publishRecoveryKey(file,entry,current) {
  const directory=recoveryPath(file);
  if(!entry.keyBytes){publishedRecoveryKey(file,entry.keySha256,current);return;}
  const temporary=path.join(directory,'.annex-recovery-'+randomBytes(16).toString('hex'));
  let fd,linked=false;
  try{
    current();fd=fs.openSync(temporary,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|(fs.constants.O_NOFOLLOW||0),0o600);
    protectCreatedSdkRuntimePath(temporary);assertPrivateSdkRuntimePath(temporary);
    let offset=0;
    while(offset<entry.keyBytes.length){current();const count=fs.writeSync(fd,entry.keyBytes,offset,entry.keyBytes.length-offset);if(!count)throw invalid();offset+=count;}
    fs.fsyncSync(fd);fs.closeSync(fd);fd=undefined;current();recoveryPath(file);
    try{fs.linkSync(temporary,file);linked=true;}catch(error){if(error.code!=='EEXIST')throw error;}
    fs.unlinkSync(temporary);syncRecoveryDirectory(directory);
    publishedRecoveryKey(file,entry.keySha256,current);
    entry.keyBytes.fill(0);entry.keyBytes=undefined;
  }finally{
    if(fd!==undefined)fs.closeSync(fd);
    try{fs.unlinkSync(temporary);}catch(error){if(error.code!=='ENOENT')throw error;}
    if(linked)syncRecoveryDirectory(directory);
  }
}
/** Publish the separate key to protected owner custody; return encrypted archive only. */
export async function encryptBackup(identity,{recoveryKeyFile,serverSlug}={}) {
  const state=privateState(identity),context=contextFor(identity);
  textValue(serverSlug,256);
  if(identity.topic!=='annex:server:'+serverSlug+':v2')throw new Error('The recovery identity must match the selected server membership scope');
  recoveryPath(recoveryKeyFile);
  const authority=await verifiedAuthority(identity,'annex-device-ownership');
  const current=()=>{assertHybridRuntime();checkContext(identity,context);assertAuthorityCurrent(authority);};
  current();
  const records=recoveryRecords(identity);
  const snapshot={version:3,purpose:'identity-and-channel-custody',identity:{
    sk:state.secret.toString('hex'),roleCode:identity.roleCode,nodeId:identity.nodeId,commitmentHex:identity.commitment,
    pseudonymId:identity.pseudonym,serverSlug,createdAt:state.createdAt},records};
  const plaintext=canonical(recoveryPortable(snapshot));let entry;
  try{
    if(plaintext.length>RECOVERY_MAX)throw new Error('Complete custody exceeds the 16 MiB recovery limit');
    const snapshotSha256=sha256(plaintext);
    let archives=recoveryArchives.get(identity);if(!archives){archives=new Map();recoveryArchives.set(identity,archives);}
    entry=archives.get(recoveryKeyFile);
    if(entry&&entry.snapshotSha256!==snapshotSha256)throw new Error('Changed custody requires a new separate recovery-key destination');
    if(!entry){
      if(archives.size>=8)throw new Error('Recovery custody publication limit exceeded');
      const sealed=createRecoveryArchive(plaintext,{identityId:state.identityId,pseudonymId:identity.pseudonym,serverSlug});
      entry={...sealed,keySha256:sha256(sealed.keyBytes),snapshotSha256,records:records.length};archives.set(recoveryKeyFile,entry);
    }
    current();publishRecoveryKey(recoveryKeyFile,entry,current);current();
    return Object.freeze({archive:entry.archive,archiveId:entry.archiveId,records:entry.records});
  }finally{plaintext.fill(0);}
}
