/// <reference lib="webworker" />
import { beginHostHandshake } from './host-tunnel-core';
import { verifyCheckpointStatement,verifyRootTransition,type HostTrust } from './host-checkpoint';
let handshake:ReturnType<typeof beginHostHandshake>|undefined;
let cipher:ReturnType<ReturnType<typeof beginHostHandshake>['finish']>|undefined;
let closed=false;
function destroy(){closed=true;handshake?.destroy();cipher?.destroy();handshake=undefined;cipher=undefined;}
self.addEventListener('message',(event:MessageEvent)=>{
  const value=event.data;
  if(closed)return;
  try{
    if(!value||!Number.isSafeInteger(value.id)||value.id<1)throw new Error('Invalid host worker request');
    let result:unknown;
    switch(value.operation){
      case 'begin':
        if(handshake||cipher)throw new Error('Host worker already admitted');
        handshake=beginHostHandshake(value.trust as HostTrust);result={hello:handshake.hello};break;
      case 'finish':
        if(!handshake||cipher||typeof value.welcome!=='string'||value.welcome.length>62808)throw new Error('Invalid host worker introduction');
        cipher=handshake.finish(value.welcome);handshake=undefined;result={checkpoint:cipher.checkpoint};break;
      case 'seal':
        if(!cipher||typeof value.json!=='string'||new TextEncoder().encode(value.json).length>8*1024*1024)throw new Error('Invalid host record');
        result=cipher.seal(JSON.parse(value.json));break;
      case 'open':
        if(!cipher||!value.packet||typeof value.packet.data!=='string'||value.packet.data.length>66000)throw new Error('Invalid host packet');
        result=cipher.open(value.packet);break;
      case 'checkpoint':
        if(handshake||cipher)throw new Error('Dedicated public authority worker required');
        result=verifyCheckpointStatement(value.bytes,value.trust);break;
      case 'transition':{
        if(handshake||cipher)throw new Error('Dedicated public authority worker required');
        const previous=verifyCheckpointStatement(value.previousBytes,value.previousTrust);
        const next=verifyCheckpointStatement(value.nextBytes,value.nextTrust);
        verifyRootTransition(value.bytes,previous,next);result={previous,next};break;
      }
      case 'close':destroy();result=null;break;
      default:throw new Error('Unsupported host worker operation');
    }
    self.postMessage({id:value.id,result});
  }catch{
    destroy();self.postMessage({id:value?.id,error:'Host authority or encrypted record was refused'});
  }
});
