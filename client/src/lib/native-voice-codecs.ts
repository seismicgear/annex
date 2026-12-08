import type { NativeRecordSession } from './browser-record-transport';
import { NativeVoiceFrames, type EncodedVoiceFrame } from './native-voice-frame';

interface AudioPacket { readonly byteLength:number;readonly timestamp:number;readonly duration:number|null;readonly type:'key'|'delta';copyTo(value:Uint8Array):void }
interface AudioSamples {readonly sampleRate:number;readonly numberOfFrames:number;readonly numberOfChannels:number;readonly timestamp:number;copyTo(value:Float32Array,options:{planeIndex:number;format:string}):void;close():void}
interface AudioEncoderInstance {readonly encodeQueueSize:number;readonly state:string;configure(value:object):void;encode(value:AudioSamples):void;reset():void;close():void}
interface AudioDecoderInstance {readonly decodeQueueSize:number;readonly state:string;configure(value:object):void;decode(value:AudioPacket):void;close():void}
interface AudioCodecs {
  AudioEncoder:new(options:{output:(chunk:AudioPacket)=>void;error:(error:DOMException)=>void})=>AudioEncoderInstance;
  AudioDecoder:new(options:{output:(audio:AudioSamples)=>void;error:(error:DOMException)=>void})=>AudioDecoderInstance;
  AudioData:new(options:{format:string;sampleRate:number;numberOfFrames:number;numberOfChannels:number;timestamp:number;data:Float32Array})=>AudioSamples;
  EncodedAudioChunk:new(options:{type:'key'|'delta';timestamp:number;duration:number;data:Uint8Array})=>AudioPacket;
}
interface Intent {revision:number;enabled:boolean}
interface VideoInput {reader:ReadableStreamDefaultReader<VideoFrame>;revision:number;active:boolean}
interface Remote {active:boolean;kind:0|1|2;sender:string;generation:number;lastTimestamp:number;
  metadata:Map<number,EncodedVoiceFrame>;audio?:AudioDecoderInstance;video?:VideoDecoder}
export interface VoiceCodecOutput {
  audio(sender:string,generation:number,samples:Float32Array,timestampUs:number):void;
  video(sender:string,generation:number,kind:1|2,frame:VideoFrame):void;
  error(error:Error):void;
}
const audio=globalThis as unknown as AudioCodecs;
/** WebCodecs operates on private frames in the worker. The outer peer never
 * receives an RTP track, and every queued encode/decode retains source intent. */
export class NativeVoiceCodecs {
  private readonly frames:NativeVoiceFrames;private closed=false;
  private intents:Intent[]=[{revision:0,enabled:false},{revision:0,enabled:false},{revision:0,enabled:false}];
  private audioEncoder:AudioEncoderInstance|null=null;private audioPending=new Map<number,{revision:number;duration:number}>();
  private videos=new Map<number,{encoder:VideoEncoder;width:number;height:number;pending:Map<number,{revision:number;duration:number}>;lastKey:number}>();
  private inputs=new Map<number,VideoInput>();private remote=new Map<string,Remote>();
  private remoteIntent=new Map<string,{generation:number;enabled:boolean}>();
  constructor(private readonly session:NativeRecordSession,subject:string,generation:number,private readonly output:VoiceCodecOutput){
    this.frames=new NativeVoiceFrames(session,subject,generation);
    if(typeof audio.AudioEncoder!=='function'||typeof audio.AudioDecoder!=='function'||typeof audio.AudioData!=='function'
      ||typeof audio.EncodedAudioChunk!=='function'||typeof VideoEncoder!=='function'||typeof VideoDecoder!=='function')throw new Error('This browser requires the native WebCodecs media provider');
  }
  private guard(kind:number,revision:number):boolean{return !this.closed&&this.intents[kind].enabled&&this.intents[kind].revision===revision;}
  setIntent(kind:0|1|2,revision:number,enabled:boolean):void {
    if(!Number.isSafeInteger(revision)||revision<0||revision<this.intents[kind].revision)throw new Error('Native source revision regressed');
    this.intents[kind]={revision,enabled};
    if(kind===0){this.audioPending.clear();if(this.audioEncoder){this.audioEncoder.close();this.audioEncoder=null;}}
    else{const encoder=this.videos.get(kind);encoder?.encoder.close();this.videos.delete(kind);}
    if(!enabled){const input=this.inputs.get(kind);if(input){input.active=false;void input.reader.cancel().catch(()=>{});this.inputs.delete(kind);}}
  }
  pushAudio(samples:Float32Array,timestampUs:number,revision:number):void{
    if(!this.guard(0,revision)||!this.session.available()){samples.fill(0);return;}
    if(samples.length!==960||!Number.isSafeInteger(timestampUs)||timestampUs<0)throw new Error('Native PCM frame bounds');
    if(!this.audioEncoder){
      this.audioEncoder=new audio.AudioEncoder({output:chunk=>{
        const pending=this.audioPending.get(chunk.timestamp);this.audioPending.delete(chunk.timestamp);
        if(!pending||!this.guard(0,pending.revision))return;
        const encoded=new Uint8Array(chunk.byteLength);chunk.copyTo(encoded);
        try{this.frames.send({kind:0,timestampUs:chunk.timestamp,durationUs:chunk.duration??pending.duration,keyFrame:true,encoded},()=>this.guard(0,pending.revision));}
        catch(error){this.fail(error);}finally{encoded.fill(0);}
      },error:error=>this.fail(error)});
      this.audioEncoder.configure({codec:'opus',sampleRate:48000,numberOfChannels:1,bitrate:64000});
    }
    if(this.audioEncoder.encodeQueueSize>=4||this.audioPending.size>=8){samples.fill(0);return;}
    const data=new audio.AudioData({format:'f32-planar',sampleRate:48000,numberOfFrames:960,numberOfChannels:1,timestamp:timestampUs,data:samples});
    try{this.audioPending.set(timestampUs,{revision,duration:20000});this.session.withCurrent(()=>{if(this.guard(0,revision))this.audioEncoder!.encode(data);});}
    finally{data.close();samples.fill(0);}
  }
  attachVideo(kind:1|2,readable:ReadableStream<VideoFrame>,revision:number):void{
    const prior=this.inputs.get(kind);if(prior){prior.active=false;void prior.reader.cancel().catch(()=>{});}
    const input:VideoInput={reader:readable.getReader(),revision,active:true};this.inputs.set(kind,input);
    void(async()=>{
      try{while(input.active&&!this.closed){const result=await input.reader.read();if(result.done)break;const frame=result.value;
        try{if(this.guard(kind,revision))this.encodeVideo(kind,frame,revision);}finally{frame.close();}}
      }catch(error){if(input.active&&!this.closed)this.fail(error);}
      finally{input.reader.releaseLock();if(this.inputs.get(kind)===input)this.inputs.delete(kind);}
    })();
  }
  pushVideo(kind:1|2,frame:VideoFrame,revision:number):void{
    try{if(this.guard(kind,revision))this.encodeVideo(kind,frame,revision);}finally{frame.close();}
  }
  private encodeVideo(kind:1|2,frame:VideoFrame,revision:number):void{
    if(!this.session.available())return;
    if(frame.codedWidth<1||frame.codedHeight<1||frame.codedWidth>3840||frame.codedHeight>2160)throw new Error('Native video dimensions exceed the bounded plan');
    let selected=this.videos.get(kind);
    if(!selected||selected.width!==frame.codedWidth||selected.height!==frame.codedHeight){
      selected?.encoder.close();const pending=new Map<number,{revision:number;duration:number}>();
      const encoder=new VideoEncoder({output:chunk=>{
        const context=pending.get(chunk.timestamp);pending.delete(chunk.timestamp);if(!context||!this.guard(kind,context.revision))return;
        const encoded=new Uint8Array(chunk.byteLength);chunk.copyTo(encoded);
        try{this.frames.send({kind,timestampUs:chunk.timestamp,durationUs:chunk.duration??context.duration,keyFrame:chunk.type==='key',encoded},()=>this.guard(kind,context.revision));}
        catch(error){this.fail(error);}finally{encoded.fill(0);}
      },error:error=>this.fail(error)});
      encoder.configure({codec:'vp8',width:frame.codedWidth,height:frame.codedHeight,bitrate:kind===2?3_000_000:2_000_000,
        framerate:30,latencyMode:'realtime',hardwareAcceleration:'prefer-hardware'});
      selected={encoder,width:frame.codedWidth,height:frame.codedHeight,pending,lastKey:-Infinity};this.videos.set(kind,selected);
    }
    if(selected.encoder.encodeQueueSize>=2||selected.pending.size>=8)return;
    const duration=frame.duration??33333,keyFrame=frame.timestamp-selected.lastKey>=2_000_000;
    if(keyFrame)selected.lastKey=frame.timestamp;
    selected.pending.set(frame.timestamp,{revision,duration});
    this.session.withCurrent(()=>{if(this.guard(kind,revision))selected!.encoder.encode(frame,{keyFrame});});
  }
  receive(ssrc:number,bytes:Uint8Array):void{
    const frame=this.frames.receive(ssrc,bytes),key=frame.sender+':'+frame.kind;
    const intent=this.remoteIntent.get(key);if(intent&&frame.generation<=intent.generation&&!intent.enabled)return;
    let remote=this.remote.get(key);
    if(remote&&frame.generation<remote.generation)return;
    if(!remote||remote.generation!==frame.generation){
      if(remote)this.retire(remote);
      if(this.remote.size>=192&&!this.remote.has(key))throw new Error('Native voice decoder capacity');
      remote={active:true,kind:frame.kind,sender:frame.sender,generation:frame.generation,lastTimestamp:-1,metadata:new Map()};this.remote.set(key,remote);
    }
    if(frame.timestampUs<=remote.lastTimestamp||remote.metadata.size>=8)return;
    const selected=remote;const metadata={...frame,encoded:new Uint8Array()};
    if(frame.kind===0){
      if(!selected.audio){selected.audio=new audio.AudioDecoder({output:decoded=>{
        try{const meta=selected.metadata.get(decoded.timestamp);selected.metadata.delete(decoded.timestamp);
          if(!meta||!selected.active||this.closed||!this.session.available()||decoded.sampleRate!==48000||decoded.numberOfChannels!==1||decoded.numberOfFrames>5760)return;
          const samples=new Float32Array(decoded.numberOfFrames);decoded.copyTo(samples,{planeIndex:0,format:'f32-planar'});
          this.session.withCurrent(()=>this.output.audio(selected.sender,selected.generation,samples,meta.timestampUs));
        }catch(error){this.fail(error);}finally{decoded.close();}
      },error:error=>this.fail(error)});selected.audio.configure({codec:'opus',sampleRate:48000,numberOfChannels:1});}
      if(selected.audio.decodeQueueSize>=8)return;
      selected.metadata.set(frame.timestampUs,metadata);selected.lastTimestamp=frame.timestampUs;
      this.session.withCurrent(()=>selected.audio!.decode(new audio.EncodedAudioChunk({type:'key',timestamp:frame.timestampUs,duration:frame.durationUs,data:frame.encoded})));
    }else{
      if(!selected.video){if(!frame.keyFrame)return;selected.video=new VideoDecoder({output:decoded=>{
        const meta=selected.metadata.get(decoded.timestamp);selected.metadata.delete(decoded.timestamp);
        if(!meta||!selected.active||this.closed||!this.session.available()){decoded.close();return;}
        try{this.session.withCurrent(()=>this.output.video(selected.sender,selected.generation,selected.kind as 1|2,decoded));}
        catch(error){decoded.close();this.fail(error);}
      },error:error=>this.fail(error)});selected.video.configure({codec:'vp8',hardwareAcceleration:'prefer-hardware',optimizeForLatency:true});}
      if(selected.video.decodeQueueSize>=8)return;
      selected.metadata.set(frame.timestampUs,metadata);selected.lastTimestamp=frame.timestampUs;
      this.session.withCurrent(()=>selected.video!.decode(new EncodedVideoChunk({type:frame.keyFrame?'key':'delta',timestamp:frame.timestampUs,duration:frame.durationUs,data:frame.encoded as Uint8Array<ArrayBuffer>})));
    }
  }
  restrictRemote(sender:string,generation:number,kind:0|1|2,enabled:boolean):void{
    const key=sender+':'+kind,previous=this.remoteIntent.get(key);
    if(previous&&generation<previous.generation)return;
    if(this.remoteIntent.size>=192&&!previous)throw new Error('Native voice intent capacity');
    this.remoteIntent.set(key,{generation,enabled});if(enabled)return;const remote=this.remote.get(key);
    if(remote&&remote.generation<=generation){this.retire(remote);this.remote.delete(sender+':'+kind);}
  }
  private retire(remote:Remote):void{remote.active=false;remote.metadata.clear();remote.audio?.close();remote.video?.close();}
  private fail(error:unknown):void{this.output.error(error instanceof Error?error:new Error('Native voice codec failed'));}
  close():void{
    if(this.closed)return;this.closed=true;this.audioEncoder?.close();this.audioEncoder=null;this.audioPending.clear();
    for(const value of this.videos.values())value.encoder.close();this.videos.clear();
    for(const input of this.inputs.values()){input.active=false;void input.reader.cancel().catch(()=>{});}this.inputs.clear();
    for(const value of this.remote.values())this.retire(value);this.remote.clear();this.remoteIntent.clear();
  }
}
