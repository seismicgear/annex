/** Public fixed host statements; callers supply the independent owner pin. */
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes,bytesToHex,utf8ToBytes } from '@noble/hashes/utils.js';
export interface HostTrust {readonly hostId:string;readonly rootSha256:string;readonly epoch:bigint;readonly checkpointSha256:string}
export interface HostCheckpoint {
  readonly trust:HostTrust;readonly notBefore:number;readonly expiresAt:number;readonly operation:number;readonly capabilities:bigint;
  readonly previousSha256:string;readonly root:Uint8Array;readonly leaf:Uint8Array;readonly bytes:Uint8Array;
}
export const HELLO_BYTES=2048,WELCOME_BYTES=47104,CHECKPOINT_BYTES=40960,TRANSITION_BYTES=75776;
export const INTRODUCTION_DOMAIN=utf8ToBytes('annex-host-introduction-v3');
export const checkpointDigest=(value:Uint8Array):string=>bytesToHex(sha256(value));
export function hex32(value:string):Uint8Array{
  if(typeof value!=='string'||!/^[0-9a-f]{64}$/.test(value))throw new Error('Invalid host owner pin');
  return Uint8Array.from(value.match(/../g)!,x=>Number.parseInt(x,16));
}
export function number(bytes:Uint8Array,at:number):bigint{return new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength).getBigUint64(at,false);}
export function header(kind:number,role:number):Uint8Array{
  const value=new Uint8Array(16);value.set(utf8ToBytes('ANXHST3\0'));
  const view=new DataView(value.buffer);view.setUint16(8,3,false);view.setUint16(10,1,false);value[12]=kind;value[13]=role;return value;
}
const equal=(left:Uint8Array,right:Uint8Array):boolean=>left.length===right.length&&left.every((x,i)=>x===right[i]);
export function requireHeader(value:Uint8Array,length:number,kind:number,role:number):void{
  if(!(value instanceof Uint8Array)||value.length!==length||!equal(value.subarray(0,16),header(kind,role)))throw new Error('Unsupported host introduction');
}
export function verifyHostDual(publicKey:Uint8Array,input:Uint8Array,signature:Uint8Array):void{
  if(publicKey.length!==2624||signature.length!==4691)throw new Error('Both current host signatures are required');
  const bytes=new Uint8Array(input);
  try{
    const classical=ed25519.verify(signature.subarray(0,64),bytes,publicKey.subarray(0,32),{zip215:false});
    const quantum=ml_dsa87.verify(signature.subarray(64),bytes,publicKey.subarray(32));
    if(!classical||!quantum)throw new Error('Host introduction signatures failed');
  }finally{bytes.fill(0);}
}
function verifyTriple(publicKey:Uint8Array,input:Uint8Array,signature:Uint8Array):void{
  if(publicKey.length!==2688||signature.length!==34483)throw new Error('All three offline host signatures are required');
  const bytes=new Uint8Array(input);
  try{
    verifyHostDual(publicKey.subarray(0,2624),bytes,signature.subarray(0,4691));
    if(!slh_dsa_sha2_256s.verify(signature.subarray(4691),bytes,publicKey.subarray(2624)))throw new Error('Offline host signature failed');
  }finally{bytes.fill(0);}
}
function clock(value:bigint):number{if(value<=0n||value>BigInt(Number.MAX_SAFE_INTEGER))throw new Error('Invalid host authority time');return Number(value);}
export function verifyCheckpointStatement(raw:Uint8Array,trust:HostTrust):HostCheckpoint{
  const bytes=new Uint8Array(raw);requireHeader(bytes,CHECKPOINT_BYTES,3,0);
  hex32(trust.hostId);hex32(trust.rootSha256);hex32(trust.checkpointSha256);
  if(trust.epoch<=0n||trust.epoch>0xffffffffffffffffn||bytesToHex(bytes.subarray(16,48))!==trust.hostId
    ||checkpointDigest(bytes)!==trust.checkpointSha256
    ||checkpointDigest(concatBytes(utf8ToBytes('annex-host-root-v3'),bytes.subarray(48,2736)))!==trust.rootSha256
    ||number(bytes,2736)!==trust.epoch||bytes.subarray(2793,2800).some(x=>x!==0)
    ||bytes.subarray(5464,5488).some(x=>x!==0)||bytes.subarray(39971).some(x=>x!==0))throw new Error('Host checkpoint does not match its independent owner pin');
  const operation=bytes[2792],notBefore=clock(number(bytes,2776)),expiresAt=clock(number(bytes,2784)),capabilities=number(bytes,5424);
  const previousSha256=bytesToHex(bytes.subarray(2744,2776));
  if(operation<1||operation>4||expiresAt<=notBefore||expiresAt-notBefore>31*86400||(capabilities&~3n)!==0n
    ||(operation===3?capabilities!==0n:(capabilities&1n)===0n)
    ||(trust.epoch===1n?(operation!==1||previousSha256!=='0'.repeat(64)):(operation===1||previousSha256==='0'.repeat(64))))throw new Error('Invalid host checkpoint lifecycle');
  const root=bytes.slice(48,2736),leaf=bytes.slice(2800,5424);
  verifyTriple(root,concatBytes(utf8ToBytes('annex-host-checkpoint-v3'),bytes.subarray(0,5488),bytes.subarray(39971)),bytes.subarray(5488,39971));
  return Object.freeze({trust:Object.freeze({...trust}),notBefore,expiresAt,operation,capabilities,previousSha256,root,leaf,bytes});
}
export function requireActive(checkpoint:HostCheckpoint,now=Math.floor(Date.now()/1000),direct=false):void{
  if(checkpoint.operation===3||(checkpoint.capabilities&1n)===0n||now<checkpoint.notBefore||now>=checkpoint.expiresAt
    ||(direct&&(checkpoint.capabilities&2n)===0n))throw new Error('Host authority is expired, revoked, or outside its delegated purpose');
}
export function verifyCheckpoint(raw:Uint8Array,trust:HostTrust):HostCheckpoint{
  const checkpoint=verifyCheckpointStatement(raw,trust);requireActive(checkpoint);return checkpoint;
}
export function requireSuccessor(previous:HostCheckpoint,next:HostCheckpoint):void{
  if(previous.trust.hostId!==next.trust.hostId||previous.trust.epoch+1n!==next.trust.epoch
    ||previous.trust.checkpointSha256!==next.previousSha256||next.notBefore<previous.notBefore||next.expiresAt<previous.expiresAt
    ||(previous.operation===3?next.operation!==4:next.operation===4)||(next.operation!==3&&equal(previous.leaf,next.leaf)))throw new Error('Host authority requires an exact monotone successor');
}
export function verifyRootTransition(raw:Uint8Array,previous:HostCheckpoint,next:HostCheckpoint):void{
  const bytes=new Uint8Array(raw);requireHeader(bytes,TRANSITION_BYTES,4,0);requireSuccessor(previous,next);
  const now=Math.floor(Date.now()/1000),notBefore=clock(number(bytes,5504)),expiresAt=clock(number(bytes,5512));
  if(previous.trust.rootSha256===next.trust.rootSha256||bytesToHex(bytes.subarray(16,48))!==previous.trust.hostId
    ||!equal(bytes.subarray(48,2736),previous.root)||!equal(bytes.subarray(2736,5424),next.root)
    ||number(bytes,5424)!==previous.trust.epoch||number(bytes,5432)!==next.trust.epoch
    ||bytesToHex(bytes.subarray(5440,5472))!==previous.trust.checkpointSha256
    ||bytesToHex(bytes.subarray(5472,5504))!==next.trust.checkpointSha256
    ||notBefore>now||expiresAt<=now||expiresAt<=notBefore||expiresAt-notBefore>86400
    ||bytes.subarray(5552,5584).some(x=>x!==0)||bytes.subarray(74550).some(x=>x!==0))throw new Error('Host root transition does not match both owner pins');
  const input=concatBytes(utf8ToBytes('annex-host-root-transition-v3'),bytes.subarray(0,5584),bytes.subarray(74550));
  verifyTriple(previous.root,input,bytes.subarray(5584,40067));verifyTriple(next.root,input,bytes.subarray(40067,74550));requireActive(next);
}
