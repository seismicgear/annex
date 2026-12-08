/** Independent owner URL pins and durable per-host current authority. */
import { openDB,type DBSchema } from 'idb';
import { HostWorker } from './host-worker-client';
import { type HostTrust,type HostCheckpoint,requireActive,CHECKPOINT_BYTES,TRANSITION_BYTES } from './host-checkpoint';
export type {HostTrust,HostCheckpoint} from './host-checkpoint';
export interface HostOwnerLink{
  readonly url:string;readonly origin:string;readonly basePath:string;readonly hostId:string;readonly trust:HostTrust;
  readonly deviceRootSha256:string;readonly deviceMinimumEpoch:bigint;
}
const PIN=/^\/host\/([0-9a-f]{64})\/pq\/([0-9a-f]{64})\/([0-9a-f]{16})\/([0-9a-f]{64})\/authority\/([0-9a-f]{64})\/([0-9a-f]{16})(\/.*)?$/;
export function parseHostedOwnerUrl(value:string):{owner:HostOwnerLink;path:string}{
  const url=new URL(value),match=PIN.exec(url.pathname);
  if(!['https:','wss:'].includes(url.protocol)||url.port||url.username||url.password||url.hash
    ||!['monolithannex.com','www.monolithannex.com'].includes(url.hostname)||!match)
    throw new Error('Import a current owner invitation containing both independent authority pins');
  const epoch=BigInt('0x'+match[3]),deviceMinimumEpoch=BigInt('0x'+match[6]);
  if(epoch===0n||deviceMinimumEpoch===0n)throw new Error('Invalid owner authority epoch');
  const basePath=url.pathname.slice(0,url.pathname.length-(match[7]?.length??0)),origin='https://'+url.host;
  const trust=Object.freeze({hostId:match[1],rootSha256:match[2],epoch,checkpointSha256:match[4]});
  return{owner:Object.freeze({url:origin+basePath,origin,basePath,hostId:match[1],trust,deviceRootSha256:match[5],deviceMinimumEpoch}),
    path:(match[7]||'/')+url.search};
}
export function parseHostOwnerLink(value:string):HostOwnerLink{
  const parsed=parseHostedOwnerUrl(value);
  if(parsed.path!=='/')throw new Error('An owner invitation must identify the host base URL');
  return parsed.owner;
}
interface Floor{
  version:3;hostId:string;origin:string;rootSha256:string;epoch:string;checkpointSha256:string;
  operation:number;notBefore:number;expiresAt:number;
}
interface Floors extends DBSchema{hosts:{key:string;value:Floor}}
const database=()=>openDB<Floors>('annex-host-authority-v3',1,{upgrade(db){db.createObjectStore('hosts',{keyPath:'hostId'});}});
const locks=():LockManager=>{if(!navigator.locks)throw new Error('Current host authority requires the browser lock service');return navigator.locks;};
const lockName=(host:string)=>'annex-host-authority-v3:'+host;
const same=(f:Floor,t:HostTrust,origin:string)=>f.origin===origin&&f.rootSha256===t.rootSha256&&f.epoch===t.epoch.toString(16).padStart(16,'0')&&f.checkpointSha256===t.checkpointSha256;
const current=new Map<string,Floor>();
const listeners=new Map<string,Set<()=>void>>();
const changes=typeof BroadcastChannel==='undefined'?null:new BroadcastChannel('annex-host-authority-v3');
function invalidate(host:string){current.delete(host);for(const close of [...(listeners.get(host)??[])])close();}
changes?.addEventListener('message',event=>{if(typeof event.data?.hostId==='string'&&/^[0-9a-f]{64}$/.test(event.data.hostId))invalidate(event.data.hostId);});
function publish(floor:Floor){invalidate(floor.hostId);current.set(floor.hostId,floor);changes?.postMessage({hostId:floor.hostId});}
async function verify(raw:Uint8Array,trust:HostTrust):Promise<HostCheckpoint>{
  if(!(raw instanceof Uint8Array)||raw.length!==CHECKPOINT_BYTES)throw new Error('Invalid host checkpoint file');
  const worker=new HostWorker();try{return await worker.call<HostCheckpoint>('checkpoint',{bytes:new Uint8Array(raw),trust:{...trust}});}finally{worker.close();}
}
function floorFor(owner:HostOwnerLink,checkpoint:HostCheckpoint):Floor{
  return{version:3,hostId:owner.hostId,origin:owner.origin,rootSha256:owner.trust.rootSha256,epoch:owner.trust.epoch.toString(16).padStart(16,'0'),
    checkpointSha256:owner.trust.checkpointSha256,operation:checkpoint.operation,notBefore:checkpoint.notBefore,expiresAt:checkpoint.expiresAt};
}
async function retain(owner:HostOwnerLink,checkpoint:HostCheckpoint,transitionFrom?:HostTrust):Promise<Floor>{
  const next=floorFor(owner,checkpoint);
  return locks().request(lockName(owner.hostId),{mode:'exclusive'},async()=>{
    const db=await database();
    try{
      const tx=db.transaction('hosts','readwrite'),prior=await tx.store.get(owner.hostId);
      if(prior&&same(prior,owner.trust,owner.origin)){await tx.done;const retained=current.get(owner.hostId);if(retained&&same(retained,owner.trust,owner.origin))return retained;current.set(owner.hostId,prior);return prior;}
      if(prior&&(prior.origin!==owner.origin||BigInt('0x'+prior.epoch)>=owner.trust.epoch
        ||(prior.rootSha256!==owner.trust.rootSha256&&(!transitionFrom||!same(prior,transitionFrom,owner.origin)))
        ||(prior.operation===3&&checkpoint.operation!==4))){tx.abort();throw new Error('Owner invitation would replace a root or roll back current authority');}
      if(transitionFrom&&(!prior||!same(prior,transitionFrom,owner.origin))){tx.abort();throw new Error('Import the previous owner pin before its approved transition');}
      await tx.store.put(next);await tx.done;publish(next);return next;
    }finally{db.close();}
  });
}
/** Explicit owner action. A revoked checkpoint advances the retained floor and
 * closes old sessions; it never creates a usable runtime lease. */
export async function installHostOwnerLink(input:{url:string;checkpoint:Uint8Array}):Promise<HostOwnerLink>{
  const owner=parseHostOwnerLink(input.url),checkpoint=await verify(input.checkpoint,owner.trust);
  await retain(owner,checkpoint);return owner;
}
export async function importHostRootTransition(input:{
  previousUrl:string;nextUrl:string;previousCheckpoint:Uint8Array;nextCheckpoint:Uint8Array;transition:Uint8Array;
}):Promise<string>{
  const previous=parseHostOwnerLink(input.previousUrl),next=parseHostOwnerLink(input.nextUrl);
  if(previous.hostId!==next.hostId||previous.origin!==next.origin||previous.deviceRootSha256!==next.deviceRootSha256
    ||next.deviceMinimumEpoch<previous.deviceMinimumEpoch||previous.trust.rootSha256===next.trust.rootSha256
    ||input.previousCheckpoint.length!==CHECKPOINT_BYTES||input.nextCheckpoint.length!==CHECKPOINT_BYTES||input.transition.length!==TRANSITION_BYTES)
    throw new Error('The transition must preserve host identity and its separate device authority');
  const worker=new HostWorker();let checked:{previous:HostCheckpoint;next:HostCheckpoint};
  try{checked=await worker.call('transition',{previousTrust:previous.trust,nextTrust:next.trust,
    previousBytes:new Uint8Array(input.previousCheckpoint),nextBytes:new Uint8Array(input.nextCheckpoint),bytes:new Uint8Array(input.transition)});}
  finally{worker.close();}
  await retain(next,checked.next,previous.trust);return next.url;
}
export interface HostPinLease{
  readonly signal:AbortSignal;
  assertCurrent():void;
  run<T>(effect:()=>T):Promise<T>;
  close():void;
}
export async function admitHostCheckpoint(owner:HostOwnerLink,raw:Uint8Array):Promise<HostPinLease>{
  const checkpoint=await verify(raw,owner.trust);requireActive(checkpoint);
  const floor=await retain(owner,checkpoint),controller=new AbortController();let closed=false;
  let timer:ReturnType<typeof setTimeout>;
  const close=()=>{if(closed)return;closed=true;clearTimeout(timer);listeners.get(owner.hostId)?.delete(close);controller.abort();};
  if(!listeners.has(owner.hostId))listeners.set(owner.hostId,new Set());listeners.get(owner.hostId)!.add(close);
  const assertCurrent=()=>{
    if(closed||current.get(owner.hostId)!==floor)throw new Error('Host authority changed');
    requireActive(checkpoint);
  };
  const expiry=()=>{try{assertCurrent();timer=setTimeout(expiry,Math.min(86400000,Math.max(1,checkpoint.expiresAt*1000-Date.now())));}catch{close();}};expiry();
  return Object.freeze({signal:controller.signal,assertCurrent,close,
    async run<T>(effect:()=>T):Promise<T>{
      assertCurrent();
      return locks().request(lockName(owner.hostId),{mode:'shared'},async()=>{
        const db=await database();try{
          const selected=await db.get('hosts',owner.hostId);
          if(!selected||!same(selected,owner.trust,owner.origin)||selected.operation===3){close();throw new Error('Host authority was retired');}
          assertCurrent();const result=effect();
          if(result&&typeof (result as {then?:unknown}).then==='function')throw new Error('A host effect lease cannot enclose an asynchronous operation');
          assertCurrent();return result;
        }finally{db.close();}
      });
    },
  });
}
