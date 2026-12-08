import { installDeviceAuthorityResolver, strictHex } from './device-authority';
import { installDeviceProofSource, type DeviceProofRequest } from './device-certificate';
import { NativeEnrollment, PreparedVoiceLeaf, NATIVE_VOICE_LABEL } from './native-voice-authority';
import { BrowserDtlsProvider } from './browser-dtls-provider';
import { prepareBrowserMedia } from './browser-media-provider';
import { NativeRecordPort, type RecordChannel } from './native-record-port';
import { NativeRecordSession } from './browser-record-transport';
import { NativeVoiceCodecs } from './native-voice-codecs';

const scope=globalThis as unknown as {postMessage(value:unknown,transfer?:Transferable[]):void;onmessage:((event:MessageEvent)=>void)|null;close():void};
let stopped=false,started=false,channelId='',subject='';
let enrollment:NativeEnrollment|null=null,leaf:PreparedVoiceLeaf|null=null,provider:BrowserDtlsProvider|null=null;
let nativePort:NativeRecordPort|null=null;
let records:NativeRecordSession|null=null,codecs:NativeVoiceCodecs|null=null,answerFingerprint:Uint8Array|null=null;
let calls=0;const broker=new Map<number,{resolve:(value:unknown)=>void;reject:(error:Error)=>void;timer:ReturnType<typeof setTimeout>}>();
let nextBroker=1;
const intents=[{revision:0,enabled:false},{revision:0,enabled:false},{revision:0,enabled:false}];
const waitingVideo=new Map<number,{readable:ReadableStream<VideoFrame>;revision:number}>();
const post=(value:unknown,transfer:Transferable[]=[])=>{if(!stopped)scope.postMessage(value,transfer);};
function request(operation:'authority'|'proof',value:string|DeviceProofRequest):Promise<unknown>{
  if(stopped||broker.size>=4)throw new Error('Native voice public evidence queue bound');
  const id=nextBroker++;
  return new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>{broker.delete(id);reject(new Error('Native voice public evidence deadline'));},operation==='proof'?150_000:30_000);
    broker.set(id,{resolve,reject,timer});post({type:'broker',id,operation,value});
  });
}
function close(error?:unknown):void{
  if(stopped)return;if(error)scope.postMessage({type:'failure',message:error instanceof Error?error.message:'Native voice failed'});
  stopped=true;codecs?.close();records?.close();nativePort?.close();leaf?.destroy();provider?.destroy();
  for(const value of waitingVideo.values())void value.readable.cancel().catch(()=>{});waitingVideo.clear();
  for(const value of broker.values()){clearTimeout(value.timer);value.reject(new Error('Native voice retired'));}broker.clear();scope.close();
}
async function call(value:Record<string,unknown>):Promise<unknown>{
  switch(value.type){
    case 'initialize':{
      if(started||typeof value.channelId!=='string'||!value.channelId||value.channelId.length>128||typeof value.pseudonym!=='string'||value.pseudonym.length>256)throw new Error('Native voice initialization scope');
      started=true;channelId=value.channelId;subject=value.pseudonym;
      installDeviceAuthorityResolver(identity=>request('authority',identity));
      installDeviceProofSource(async reference=>{const result=await request('proof',reference);if(typeof result!=='string')throw new Error('Native voice proof response');return result;});
      // The one-shot STARK worker terminates before allocating the DTLS/media
      // providers. It retains the same origin-wide proof-memory lease.
      enrollment=await NativeEnrollment.admit(value.certificate,subject);
      if(stopped)return;provider=await BrowserDtlsProvider.create();await prepareBrowserMedia();return {ready:true};
    }
    case 'prepare':{
      if(!enrollment||!provider||leaf)throw new Error('Native voice preparation phase');
      leaf=await enrollment.prepare(value.context,channelId,provider.certificateDer());if(stopped){leaf.destroy();return;}return leaf.offer;
    }
    case 'accept':{
      if(!leaf||answerFingerprint)throw new Error('Native voice answer phase');const answer=await leaf.accept(value.answer);
      if(stopped)return;answerFingerprint=strictHex(answer.server_dtls_sha256,32);return {accepted:true};
    }
    case 'carrier':
    case 'native-carrier':{
      let channel:RecordChannel;
      if(value.type==='native-carrier'){
        if(!(value.port instanceof MessagePort)||nativePort)throw new Error('Native voice port phase');
        nativePort=new NativeRecordPort(value.port);channel=nativePort;
        for(let kind=0;kind<3;kind++)nativePort.setIntent(kind as 0|1|2,intents[kind].revision,intents[kind].enabled);
      }else{channel=value.channel as RTCDataChannel;}
      if(!leaf||!provider||!answerFingerprint||records||!channel||channel.label!==NATIVE_VOICE_LABEL)throw new Error('Native voice carrier phase');
      records=await NativeRecordSession.create(provider,leaf,answerFingerprint,channel,{
        ready:()=>{
          if(!records){queueMicrotask(()=>activateCodecs());return;}activateCodecs();
        },
        data:(stream,isString,bytes)=>{
          if(!isString)throw new Error('Native voice control kind');
          const value:unknown=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
          if(!value||typeof value!=='object')throw new Error('Native voice control object');
          const record=value as Record<string,unknown>;
          if(stream===0&&Object.keys(record).length===2&&record.type==='renew-native-media'&&record.version===1){post({type:'renew'});return;}
          if(stream===1&&Object.keys(record).length===4&&record.type==='voice_transcription'&&record.channelId===channelId
            &&typeof record.speaker==='string'&&record.speaker.length<=256&&typeof record.text==='string'&&record.text.length<=32768){post({type:'caption',speaker:record.speaker,text:record.text});return;}
          throw new Error('Native voice control scope');
        },
        frame:(ssrc,_payloadType,_timestamp,bytes)=>{if(!codecs)throw new Error('Native voice decoder not admitted');codecs.receive(ssrc,bytes);},
        failure:error=>close(error),
      });return {attached:true};
    }
    default:throw new Error('Native voice command refused');
  }
}
function activateCodecs():void{
  if(stopped||!records||!leaf||codecs)return;
  codecs=new NativeVoiceCodecs(records,subject,leaf.context.scope.payload_epoch,{
    audio:(sender,generation,samples,timestampUs)=>post({type:'audio',sender,generation,samples,timestampUs},[samples.buffer as ArrayBuffer]),
    video:(sender,generation,kind,frame)=>post({type:'video',sender,generation,kind,frame},[frame]),
    error:error=>close(error),
  });
  for(let kind=0;kind<3;kind++)codecs.setIntent(kind as 0|1|2,intents[kind].revision,intents[kind].enabled);
  for(const[kind,value]of waitingVideo)codecs.attachVideo(kind as 1|2,value.readable,value.revision);waitingVideo.clear();
  post({type:'connected',generation:leaf.context.scope.payload_epoch});
}
scope.onmessage=event=>{
  if(stopped)return;const value=event.data as Record<string,unknown>;
  if(!value||typeof value!=='object'||typeof value.type!=='string'){close(new Error('Native voice command object'));return;}
  if(value.type==='stop'){close();return;}
  if(value.type==='broker-result'){
    if(!Number.isSafeInteger(value.id))return;const pending=broker.get(value.id as number);if(!pending)return;broker.delete(value.id as number);clearTimeout(pending.timer);
    if(typeof value.error==='string')pending.reject(new Error(value.error));else pending.resolve(value.value);return;
  }
  try{
    if(value.type==='intent'){
      const kind=value.kind as number,revision=value.revision as number;
      if(![0,1,2].includes(kind)||!Number.isSafeInteger(revision)||revision<0||typeof value.enabled!=='boolean')throw new Error('Native voice intent');
      if(revision<intents[kind].revision)return;intents[kind]={revision,enabled:value.enabled};nativePort?.setIntent(kind as 0|1|2,revision,value.enabled);codecs?.setIntent(kind as 0|1|2,revision,value.enabled);
      if(!value.enabled){const queued=waitingVideo.get(kind);if(queued){void queued.readable.cancel().catch(()=>{});waitingVideo.delete(kind);}}return;
    }
    if(value.type==='audio-input'){
      if(!(value.samples instanceof Float32Array)||value.samples.length!==960||!Number.isSafeInteger(value.timestampUs)||!Number.isSafeInteger(value.revision))throw new Error('Native PCM input bounds');
      if(codecs)codecs.pushAudio(value.samples,value.timestampUs as number,value.revision as number);else value.samples.fill(0);
      post({type:'audio-consumed'});return;
    }
    if(value.type==='video-input'){
      if(![1,2].includes(value.kind as number)||!Number.isSafeInteger(value.revision)||!(value.readable instanceof ReadableStream))throw new Error('Native video input bounds');
      const kind=value.kind as 1|2,revision=value.revision as number,readable=value.readable as ReadableStream<VideoFrame>;
      if(codecs)codecs.attachVideo(kind,readable,revision);else{const previous=waitingVideo.get(kind);if(previous)void previous.readable.cancel().catch(()=>{});waitingVideo.set(kind,{readable,revision});}return;
    }
    if(value.type==='video-frame-input'){
      if(![1,2].includes(value.kind as number)||!Number.isSafeInteger(value.revision)||!(value.frame instanceof VideoFrame)){
        if(value.frame instanceof VideoFrame)value.frame.close();throw new Error('Native video frame bounds');
      }
      if(codecs)codecs.pushVideo(value.kind as 1|2,value.frame,value.revision as number);else value.frame.close();
      post({type:'video-consumed',kind:value.kind});return;
    }
    if(value.type==='remote-intent'){
      if(typeof value.sender!=='string'||value.sender.length>256||!Number.isSafeInteger(value.generation)||![0,1,2].includes(value.kind as number)||typeof value.enabled!=='boolean')throw new Error('Remote media intent bounds');
      codecs?.restrictRemote(value.sender,value.generation as number,value.kind as 0|1|2,value.enabled);return;
    }
    if(!Number.isSafeInteger(value.id)||calls>=4)throw new Error('Native voice command queue bound');calls++;
    void call(value).then(result=>post({type:'result',id:value.id,value:result})).catch(error=>{post({type:'result',id:value.id,error:error instanceof Error?error.message:'Native voice command failed'});close(error);}).finally(()=>{calls--;});
  }catch(error){close(error);}
};
