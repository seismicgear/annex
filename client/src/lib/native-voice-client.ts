import { getCredentialContext,isCredentialContextCurrent,subscribeCredentialContext,request } from '@/api/core';
import { MAX_PROOF_WIRE_BYTES } from './membership-verification-input';
import { parseDeviceCertificate,type DeviceCertificate } from './device-certificate';
import type { NativeVoiceContext,NativeMediaOffer,NativeMediaAnswer } from './native-voice-authority';

export interface NativeVoiceEvents {
  connected(generation:number):void;renew():void;caption(speaker:string,text:string):void;
  audio(sender:string,generation:number,samples:Float32Array,timestampUs:number):void;
  video(sender:string,generation:number,kind:1|2,frame:VideoFrame):void;failure(error:Error):void;
}
type Pending={resolve:(value:unknown)=>void;reject:(error:Error)=>void;timer:ReturnType<typeof setTimeout>};
/** Public RPC and exact captured-context network broker. No private key or TLS
 * exporter crosses this boundary in either direction. */
export class NativeVoiceClient {
  private readonly context=getCredentialContext();private readonly abort=new AbortController();
  private readonly worker:Worker;
  private readonly pending=new Map<number,Pending>();private readonly unsubscribe:()=>void;
  private stopped=false;private nextId=1;private brokerCount=0;private audioInflight=0;private carrier=false;
  private readonly videoInflight=[0,0,0];
  private nativeCarrier:{setIntent(kind:0|1|2,revision:number,enabled:boolean):void;close():void}|null=null;
  private constructor(readonly certificate:DeviceCertificate,readonly channelId:string,private readonly events:NativeVoiceEvents){
    if(this.context.pseudonymId!==certificate.pseudonym_id)throw new Error('Native voice identity differs');
    if(typeof channelId!=='string'||channelId.length===0||new TextEncoder().encode(channelId).length>256)throw new Error('Native voice channel bound');
    this.worker=new Worker(new URL('./native-voice.worker.ts',import.meta.url),{type:'module',name:'annex-native-voice'});
    this.unsubscribe=subscribeCredentialContext(()=>{if(!isCredentialContextCurrent(this.context))this.close(new Error('Voice identity changed'));});
    this.worker.onerror=()=>this.close(new Error('Native voice worker failed'));
    this.worker.onmessage=event=>this.receive(event.data as Record<string,unknown>);
  }
  static async create(certificate:DeviceCertificate,channelId:string,events:NativeVoiceEvents,signal?:AbortSignal):Promise<NativeVoiceClient>{
    signal?.throwIfAborted();
    const value=new NativeVoiceClient(parseDeviceCertificate(certificate),channelId,events);
    const cancel=()=>value.close();signal?.addEventListener('abort',cancel,{once:true});
    try{signal?.throwIfAborted();await value.call('initialize',{certificate:value.certificate,channelId,pseudonym:value.certificate.pseudonym_id},180_000);signal?.throwIfAborted();return value;}
    catch(error){value.close();throw error;}
    finally{signal?.removeEventListener('abort',cancel);}
  }
  assertCurrent():void{if(this.stopped||!isCredentialContextCurrent(this.context))throw new Error('Native voice context retired');}
  private call(type:string,value:Record<string,unknown>,deadline=30_000,transfer:Transferable[]=[]):Promise<unknown>{
    this.assertCurrent();if(this.pending.size>=4)throw new Error('Native voice command queue bound');const id=this.nextId++;
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{this.pending.delete(id);reject(new Error('Native voice operation deadline'));this.close(new Error('Native voice operation deadline'));},deadline);
      this.pending.set(id,{resolve,reject,timer});
      try{this.worker.postMessage({type,id,...value},transfer);}catch(error){clearTimeout(timer);this.pending.delete(id);reject(error instanceof Error?error:new Error('Native voice transfer failed'));}
    });
  }
  async prepare(context:NativeVoiceContext):Promise<NativeMediaOffer>{return await this.call('prepare',{context})as NativeMediaOffer;}
  async accept(answer:NativeMediaAnswer):Promise<void>{await this.call('accept',{answer});}
  async attachCarrier(channel:RTCDataChannel):Promise<void>{
    if(this.carrier)throw new Error('Native voice already owns its carrier');this.carrier=true;
    try{await this.call('carrier',{channel},30_000,[channel as unknown as Transferable]);}
    catch(error){this.close();throw new Error(error instanceof Error?error.message:'This browser cannot transfer its native voice carrier');}
  }
  async attachNativeCarrier(port:MessagePort,control:{setIntent(kind:0|1|2,revision:number,enabled:boolean):void;close():void}):Promise<void>{
    if(this.carrier){port.close();throw new Error('Native voice already owns its carrier');}
    this.carrier=true;this.nativeCarrier=control;
    try{await this.call('native-carrier',{port},30_000,[port]);}
    catch(error){this.close();throw error;}
  }
  setIntent(kind:0|1|2,revision:number,enabled:boolean):void{this.assertCurrent();this.nativeCarrier?.setIntent(kind,revision,enabled);this.worker.postMessage({type:'intent',kind,revision,enabled});}
  pushAudio(samples:Float32Array,timestampUs:number,revision:number):void{
    this.assertCurrent();if(this.audioInflight>=4){samples.fill(0);return;}this.audioInflight++;
    try{this.worker.postMessage({type:'audio-input',samples,timestampUs,revision},[samples.buffer as ArrayBuffer]);}
    catch(error){this.audioInflight--;if(samples.byteLength)samples.fill(0);this.close(error instanceof Error?error:new Error('Native audio transfer failed'));}
  }
  attachVideo(kind:1|2,readable:ReadableStream<VideoFrame>,revision:number):void{
    this.assertCurrent();this.worker.postMessage({type:'video-input',kind,readable,revision},[readable]);
  }
  pushVideo(kind:1|2,frame:VideoFrame,revision:number):void{
    try{this.assertCurrent();}catch(error){frame.close();throw error;}
    if(this.videoInflight[kind]>=2){frame.close();return;}
    this.videoInflight[kind]++;
    try{this.worker.postMessage({type:'video-frame-input',kind,frame,revision},[frame]);}
    catch(error){this.videoInflight[kind]--;frame.close();this.close(error instanceof Error?error:new Error('Native video transfer failed'));}
  }
  restrictRemote(sender:string,generation:number,kind:0|1|2,enabled:boolean):void{
    this.assertCurrent();this.worker.postMessage({type:'remote-intent',sender,generation,kind,enabled});
  }
  private receive(value:Record<string,unknown>):void{
    if(this.stopped||!isCredentialContextCurrent(this.context)){
      if(typeof VideoFrame!=='undefined'&&value?.frame instanceof VideoFrame)value.frame.close();
      if(value?.samples instanceof Float32Array)value.samples.fill(0);
      this.close();return;
    }
    try{
      if(!value||typeof value.type!=='string')throw new Error('Native voice result');
      if(value.type==='result'){
        const pending=this.pending.get(value.id as number);if(!pending)return;this.pending.delete(value.id as number);clearTimeout(pending.timer);
        if(typeof value.error==='string')pending.reject(new Error(value.error));else pending.resolve(value.value);return;
      }
      if(value.type==='broker'){void this.broker(value);return;}
      if(value.type==='audio-consumed'){this.audioInflight=Math.max(0,this.audioInflight-1);return;}
      if(value.type==='video-consumed'&&[1,2].includes(value.kind as number)){
        const kind=value.kind as 1|2;this.videoInflight[kind]=Math.max(0,this.videoInflight[kind]-1);return;
      }
      if(value.type==='connected'&&Number.isSafeInteger(value.generation)&&(value.generation as number)>0){this.events.connected(value.generation as number);return;}
      if(value.type==='renew'){this.events.renew();return;}
      if(value.type==='caption'&&typeof value.speaker==='string'&&typeof value.text==='string'){this.events.caption(value.speaker,value.text);return;}
      if(value.type==='audio'&&typeof value.sender==='string'&&Number.isSafeInteger(value.generation)&&(value.generation as number)>0&&Number.isSafeInteger(value.timestampUs)&&(value.timestampUs as number)>=0&&value.samples instanceof Float32Array&&value.samples.length<=5760){this.events.audio(value.sender,value.generation as number,value.samples,value.timestampUs as number);return;}
      if(value.type==='video'&&typeof value.sender==='string'&&Number.isSafeInteger(value.generation)&&(value.generation as number)>0&&[1,2].includes(value.kind as number)&&typeof VideoFrame!=='undefined'&&value.frame instanceof VideoFrame){this.events.video(value.sender,value.generation as number,value.kind as 1|2,value.frame);return;}
      if(value.type==='failure')throw new Error(typeof value.message==='string'?value.message:'Native voice failed');
      throw new Error('Unexpected native voice result');
    }catch(error){
      if(typeof VideoFrame!=='undefined'&&value?.frame instanceof VideoFrame)value.frame.close();
      if(value?.samples instanceof Float32Array)value.samples.fill(0);
      this.close(error instanceof Error?error:new Error('Native voice result refused'));
    }
  }
  private async broker(value:Record<string,unknown>):Promise<void>{
    if(this.brokerCount>=4||!Number.isSafeInteger(value.id)){this.close(new Error('Native voice evidence queue bound'));return;}
    this.brokerCount++;
    try{
      this.assertCurrent();let result:unknown;
      if(value.operation==='authority'&&value.value===this.certificate.server_identity){
        result=await request<unknown>('/api/keys/authority/'+encodeURIComponent(this.certificate.server_identity),{signal:this.abort.signal},30_000,4*1024*1024);
      }else if(value.operation==='proof'&&value.value&&typeof value.value==='object'){
        const reference=value.value as Record<string,unknown>;
        if(reference.server_identity!==this.certificate.server_identity||reference.sha256!==this.certificate.proof.sha256)throw new Error('Native voice proof scope differs');
        result=JSON.stringify(await request<unknown>('/api/keys/proofs/'+this.certificate.proof.sha256,{signal:this.abort.signal},120_000,MAX_PROOF_WIRE_BYTES));
      }else throw new Error('Native voice public evidence scope refused');
      this.assertCurrent();this.worker.postMessage({type:'broker-result',id:value.id,value:result});
    }catch(error){if(!this.stopped)this.worker.postMessage({type:'broker-result',id:value.id,error:error instanceof Error?error.message:'Native voice evidence failed'});}
    finally{this.brokerCount--;}
  }
  close(error?:Error):void{
    if(this.stopped)return;this.stopped=true;this.unsubscribe();this.abort.abort();this.nativeCarrier?.close();this.nativeCarrier=null;
    try{this.worker.postMessage({type:'stop'});}finally{this.worker.terminate();}
    for(const pending of this.pending.values()){clearTimeout(pending.timer);pending.reject(error??new Error('Native voice retired'));}this.pending.clear();
    if(error)this.events.failure(error);
  }
}
