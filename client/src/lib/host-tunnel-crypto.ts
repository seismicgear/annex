/** Bounded worker façade; no KEM seed or traffic key leaves its worker. */
import { HostWorker } from './host-worker-client';
import { admitHostCheckpoint,type HostOwnerLink,type HostCheckpoint,type HostPinLease } from './host-authority';
export interface SealedPacket{sequence:number;data:string}
export function toBase64(value:Uint8Array):string{let raw='';for(const byte of value)raw+=String.fromCharCode(byte);return btoa(raw);}
export function fromBase64(value:string):Uint8Array{
  if(typeof value!=='string'||value.length>12*1024*1024||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))throw new Error('Invalid tunnel encoding');
  const bytes=Uint8Array.from(atob(value),x=>x.charCodeAt(0));if(toBase64(bytes)!==value)throw new Error('Noncanonical tunnel encoding');return bytes;
}
export interface TunnelCipher{
  readonly checkpoint:HostCheckpoint;readonly signal:AbortSignal;
  seal(value:unknown):Promise<SealedPacket[]>;open(packet:SealedPacket):Promise<unknown|undefined>;
  effect<T>(effect:()=>T):Promise<T>;destroy():void;
}
export async function clientHello(owner:HostOwnerLink){
  const worker=new HostWorker();let consumed=false,closed=false,lease:HostPinLease|undefined;
  const destroy=()=>{if(closed)return;closed=true;lease?.close();worker.close();};
  try{
    const {hello}=await worker.call<{hello:string}>('begin',{trust:owner.trust});
    return Object.freeze({hello,destroy,
      async finish(welcome:string):Promise<TunnelCipher>{
        if(consumed||closed)throw new Error('Host introduction already consumed');consumed=true;
        try{
          const {checkpoint}=await worker.call<{checkpoint:HostCheckpoint}>('finish',{welcome});
          lease=await admitHostCheckpoint(owner,checkpoint.bytes);
          if(closed){lease.close();throw new Error('Host introduction ended');}
          lease.signal.addEventListener('abort',destroy,{once:true});
          const current=lease;
          return Object.freeze({checkpoint,signal:current.signal,destroy,
            async seal(value:unknown):Promise<SealedPacket[]>{
              current.assertCurrent();const json=JSON.stringify(value);
              if(typeof json!=='string'||new TextEncoder().encode(json).length>8*1024*1024)throw new Error('Host record exceeds its bound');
              const packets=await worker.call<SealedPacket[]>('seal',{json});current.assertCurrent();return packets;
            },
            async open(packet:SealedPacket):Promise<unknown|undefined>{
              current.assertCurrent();const value=await worker.call<unknown>('open',{packet:{sequence:packet.sequence,data:packet.data}});
              current.assertCurrent();return value;
            },
            effect<T>(effect:()=>T):Promise<T>{return current.run(effect);},
          });
        }catch(error){destroy();throw error;}
      },
    });
  }catch(error){destroy();throw error;}
}
