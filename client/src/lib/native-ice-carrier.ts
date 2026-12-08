import { invoke } from '@tauri-apps/api/core';
import { authHeaders,getCredentialContext,isCredentialContextCurrent,request,subscribeCredentialContext } from '@/api/core';
import { nativeHttpAvailable } from '@/api/native-http';
import { hostedRoute,transportSocket,type AppSocket } from './host-tunnel';

type Action={type:'answer';sdp:string}|{type:'candidate';candidate:RTCIceCandidateInit}|{type:'read'}|
  {type:'write';packet:{data:string;revision:number|null}}|{type:'intent';kind:number;revision:number;enabled:boolean}|{type:'keepalive'}|{type:'close'};
type CarrierEvent={type:'candidate';candidate:RTCIceCandidateInit}|{type:'state';state:RTCPeerConnectionState}|{type:'open'}|{type:'record';data:string};
type Reply={resolve:(value:unknown)=>void;reject:(error:Error)=>void;timer:ReturnType<typeof setTimeout>};
const MAX_RECORD=18432;
function base64(bytes:Uint8Array):string{let s='';for(const b of bytes)s+=String.fromCharCode(b);return btoa(s);}
function decode(value:string):Uint8Array{
  if(value.length>MAX_RECORD/3*4+4||!/^[A-Za-z0-9+/]*={0,2}$/.test(value))throw new Error('Native carrier encoding bound');
  const s=atob(value),v=Uint8Array.from(s,c=>c.charCodeAt(0));
  if(!v.length||v.length>MAX_RECORD||base64(v)!==value)throw new Error('Native carrier encoding differs');return v;
}
/** Uses the native ICE implementation for configured relay routes. The browser
 * never gives a TURN username or credential to RTCPeerConnection. */
export class NativeIceCarrier {
  connectionState:RTCPeerConnectionState='new';
  onconnectionstatechange:((event:Event)=>void)|null=null;
  onNativeChannel:((port:MessagePort)=>void)|null=null;
  onIceCandidate:((candidate:RTCIceCandidateInit)=>void)|null=null;
  private readonly context=getCredentialContext();private readonly abort=new AbortController();private readonly unsubscribe:()=>void;
  private readonly leavePage=()=>this.close();
  private stopped=false;private id:string|null=null;private socket:AppSocket|null=null;private start:Promise<void>|null=null;
  private answer:string|null=null;private port:MessagePort|null=null;private opened=false;private writing=Promise.resolve();
  private incoming=0;private pendingBytes=0;private nextWrite=1;private nextCall=1;private pending=new Map<number,Reply>();
  private heartbeat:ReturnType<typeof setInterval>|undefined;private readonly desktop=nativeHttpAvailable();
  private readonly intents=[{revision:0,enabled:false},{revision:0,enabled:false},{revision:0,enabled:false}];
  constructor(private readonly servers:RTCIceServer[],private readonly channelId:string){
    if(!this.context.pseudonymId||!channelId||new TextEncoder().encode(channelId).length>128)throw new Error('Native carrier scope differs');
    if(!this.desktop&&!hostedRoute(this.context.baseUrl+'/'))throw new Error('Configured relay requires the desktop native carrier or an authenticated host invitation');
    this.unsubscribe=subscribeCredentialContext(()=>{if(!isCredentialContextCurrent(this.context))this.close();});
    globalThis.addEventListener('pagehide',this.leavePage);
  }
  static required(servers:RTCIceServer[]):boolean{
    if(!Array.isArray(servers)||servers.length>16)throw new Error('ICE route bound');
    let required=false;
    for(const server of servers){
      const urls=typeof server.urls==='string'?[server.urls]:server.urls;
      if(!Array.isArray(urls)||!urls.length||urls.length>8||urls.some(url=>typeof url!=='string'||url.length>4096||/[\s@#]/.test(url)))throw new Error('Invalid ICE route');
      if(urls.some(url=>!/^stun:[^?]+(?:\?transport=udp)?$/i.test(url))||server.username!==undefined||server.credential!==undefined)required=true;
      if(server.credential!==undefined&&typeof server.credential!=='string')throw new Error('Native relay requires the configured password credential');
    }
    return required;
  }
  private current():void{if(this.stopped||!isCredentialContextCurrent(this.context))throw new Error('Native carrier context retired');}
  private fail():void{
    if(this.stopped)return;this.connectionState='failed';this.onconnectionstatechange?.(new Event('connectionstatechange'));this.close();
  }
  private async open():Promise<void>{
    this.current();
    if(this.desktop){
      const servers=this.servers.map(s=>({urls:typeof s.urls==='string'?[s.urls]:s.urls,username:s.username??'',credential:s.credential??''}));
      const id=await invoke<string>('native_carrier_open',{servers});
      if(this.stopped||!isCredentialContextCurrent(this.context)){void invoke('native_carrier_command',{id,action:{type:'close'}}).catch(()=>{});throw new Error('Native carrier retired during creation');}
      this.id=id;void this.poll();
    }else{
      const path='/api/channels/'+encodeURIComponent(this.channelId)+'/voice/carrier';
      const ticket=await request<{ticket:string}>(path,{method:'POST',headers:authHeaders(this.context.pseudonymId!),body:'{}',signal:this.abort.signal},10_000,4096);
      this.current();
      if(!ticket||typeof ticket.ticket!=='string'||!/^[0-9a-f]{64}$/.test(ticket.ticket))throw new Error('Native carrier ticket differs');
      const url=new URL(this.context.baseUrl+path);url.protocol='wss:';
      if(!hostedRoute(url.href))throw new Error('Native carrier lost its host invitation');
      const socket=transportSocket(url.href,{headers:{'X-Annex-Carrier-Ticket':ticket.ticket}});ticket.ticket='';this.socket=socket;
      await new Promise<void>((resolve,reject)=>{
        const timer=setTimeout(()=>{socket.close();reject(new Error('Native carrier stream deadline'));},10_000);
        socket.onopen=()=>{clearTimeout(timer);try{this.current();resolve();}catch(error){reject(error);}};
        socket.onclose=()=>{clearTimeout(timer);reject(new Error('Native carrier stream ended'));this.fail();};
        socket.onerror=()=>{clearTimeout(timer);reject(new Error('Native carrier stream failed'));this.fail();};
        socket.onmessage=event=>{try{this.receive(event.data);}catch{this.fail();}};
      });
      this.current();this.heartbeat=setInterval(()=>{void this.command({type:'keepalive'}).catch(()=>this.fail());},5000);
    }
    this.current();this.connectionState='connecting';this.onconnectionstatechange?.(new Event('connectionstatechange'));
  }
  private async ensureOpen():Promise<void>{this.start??=this.open();await this.start;this.current();}
  private async command(action:Action):Promise<unknown>{
    this.current();
    if(this.desktop){
      if(!this.id)throw new Error('Native carrier is not initialized');
      const result=await invoke<unknown>('native_carrier_command',{id:this.id,action});this.current();return result;
    }
    if(!this.socket||this.socket.readyState!==WebSocket.OPEN||this.pending.size>=12)throw new Error('Native carrier command bound');
    const id=this.nextCall++;
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{this.pending.delete(id);reject(new Error('Native carrier command deadline'));this.fail();},10_000);
      this.pending.set(id,{resolve,reject,timer});
      try{this.socket!.send(JSON.stringify({id,action}));}catch(error){clearTimeout(timer);this.pending.delete(id);reject(error instanceof Error?error:new Error('Native carrier command failed'));}
    });
  }
  private receive(raw:unknown):void{
    this.current();
    if(typeof raw!=='string'||raw.length>2*1024*1024)throw new Error('Native carrier response bound');
    const value=JSON.parse(raw) as Record<string,unknown>;
    if(value.event){this.event(value.event as CarrierEvent);return;}
    if(!Number.isSafeInteger(value.id))throw new Error('Native carrier response id');
    const call=this.pending.get(value.id as number);if(!call)throw new Error('Unexpected native carrier response');
    this.pending.delete(value.id as number);clearTimeout(call.timer);
    if(typeof value.error==='string')call.reject(new Error('Native carrier refused the operation'));else call.resolve(value.value);
  }
  private async poll():Promise<void>{
    try{while(!this.stopped){const events=await this.command({type:'read'});if(!Array.isArray(events)||events.length>64)throw new Error('Native carrier read bound');for(const event of events)this.event(event as CarrierEvent);}}
    catch{this.fail();}
  }
  private event(value:CarrierEvent):void{
    this.current();
    if(value.type==='candidate'){this.onIceCandidate?.(value.candidate);return;}
    if(value.type==='state'){
      if(!['new','connecting','connected','disconnected','failed','closed'].includes(value.state))throw new Error('Native carrier state');
      this.connectionState=value.state;this.onconnectionstatechange?.(new Event('connectionstatechange'));return;
    }
    if(value.type==='open'){
      if(this.opened||!this.onNativeChannel)throw new Error('Unexpected native carrier channel');this.opened=true;
      const ports=new MessageChannel();this.port=ports.port1;
      this.port.onmessage=event=>{try{this.fromWorker(event.data as Record<string,unknown>);}catch{this.fail();}};
      this.port.onmessageerror=()=>this.fail();this.port.start();this.onNativeChannel(ports.port2);this.port.postMessage({type:'open'});return;
    }
    if(value.type==='record'){
      if(!this.port||this.incoming>=256)throw new Error('Native carrier receive queue');
      const bytes=decode(value.data);this.incoming++;this.port.postMessage({type:'record',data:bytes.buffer},[bytes.buffer]);return;
    }
    throw new Error('Native carrier event differs');
  }
  private fromWorker(value:Record<string,unknown>):void{
    this.current();
    if(value.type==='close'){this.close();return;}
    if(value.type==='received'){if(this.incoming<1)throw new Error('Native carrier receive acknowledgement');this.incoming--;return;}
    if(value.type==='intent'){
      if(![0,1,2].includes(value.kind as number)||!Number.isSafeInteger(value.revision)||typeof value.enabled!=='boolean')throw new Error('Native carrier intent');
      this.setIntent(value.kind as 0|1|2,value.revision as number,value.enabled);return;
    }
    if(value.type!=='record'||value.id!==this.nextWrite++||!(value.data instanceof ArrayBuffer)||!value.data.byteLength||value.data.byteLength>MAX_RECORD
      ||value.revision!==null&&(!Number.isSafeInteger(value.revision)||(value.revision as number)<0))throw new Error('Native carrier record bound');
    const bytes=new Uint8Array(value.data),id=value.id as number,revision=value.revision as number|null;
    this.pendingBytes+=bytes.length;if(this.pendingBytes>256*1024){bytes.fill(0);throw new Error('Native carrier send queue');}
    this.writing=this.writing.then(async()=>{
      try{this.current();await this.command({type:'write',packet:{data:base64(bytes),revision}});this.port?.postMessage({type:'ack',id});}
      finally{this.pendingBytes-=bytes.length;bytes.fill(0);}
    }).catch(()=>this.fail());
  }
  setIntent(kind:0|1|2,revision:number,enabled:boolean):void{
    this.current();if(![0,1,2].includes(kind)||!Number.isSafeInteger(revision)||revision<0||revision<this.intents[kind].revision
      ||revision===this.intents[kind].revision&&enabled!==this.intents[kind].enabled)throw new Error('Native carrier intent revision');
    if(revision===this.intents[kind].revision&&enabled===this.intents[kind].enabled)return;
    this.intents[kind]={revision,enabled};
    if(this.start)void this.start.then(()=>this.command({type:'intent',kind,revision,enabled})).catch(()=>this.fail());
  }
  async setRemoteDescription(value:RTCSessionDescriptionInit):Promise<void>{
    if(value.type!=='offer'||typeof value.sdp!=='string'||this.answer!==null)throw new Error('Native carrier requires the current server offer');
    await this.ensureOpen();
    for(let kind=0;kind<3;kind++){const intent=this.intents[kind];await this.command({type:'intent',kind,revision:intent.revision,enabled:intent.enabled});}
    const result=await this.command({type:'answer',sdp:value.sdp}) as {sdp?:unknown};
    if(typeof result?.sdp!=='string'||result.sdp.length>256*1024)throw new Error('Native carrier answer bound');this.answer=result.sdp;
  }
  async createAnswer():Promise<RTCSessionDescriptionInit>{this.current();if(this.answer===null)throw new Error('Native carrier has no answer');return{type:'answer',sdp:this.answer};}
  async setLocalDescription(value:RTCSessionDescriptionInit):Promise<void>{this.current();if(value.type!=='answer'||value.sdp!==this.answer)throw new Error('Native carrier answer changed');}
  async addIceCandidate(value:RTCIceCandidateInit):Promise<void>{await this.ensureOpen();await this.command({type:'candidate',candidate:value});}
  close():void{
    if(this.stopped)return;this.stopped=true;this.unsubscribe();globalThis.removeEventListener('pagehide',this.leavePage);this.abort.abort();clearInterval(this.heartbeat);
    this.port?.postMessage({type:'closed'});this.port?.close();this.port=null;
    for(const call of this.pending.values()){clearTimeout(call.timer);call.reject(new Error('Native carrier retired'));}this.pending.clear();
    this.socket?.close();this.socket=null;
    if(this.id){void invoke('native_carrier_command',{id:this.id,action:{type:'close'}}).catch(()=>{});this.id=null;}
    this.connectionState='closed';
  }
}
