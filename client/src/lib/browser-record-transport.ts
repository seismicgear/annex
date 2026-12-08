import { sha512 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import type { RecordChannel } from './native-record-port';
import { BrowserDtlsProvider } from './browser-dtls-provider';
import { createBrowserMedia, prepareBrowserMedia, type BrowserMedia } from './browser-media-provider';
import { PreparedVoiceLeaf, VOICE_PLAN, authenticationContext, equal } from './native-voice-authority';

type Output = { bytes: Uint8Array; source?: () => boolean; created: number };
type ProofParts = { total: number; digest: Uint8Array; bytes: Uint8Array; seen: Set<number> };
type DataParts = { id: bigint; total: number; bytes: Uint8Array; offset: number; started: number };
type RtpPart = { sequence: number; descriptor: number; payloadType: number; content: Uint8Array };
type FrameParts = { ssrc: number; timestamp: number; started: number; bytes: number; first?: number; last?: number; parts: Map<number,RtpPart> };
export interface RecordCallbacks {
  ready(): void; data(stream: number, isString: boolean, bytes: Uint8Array): void;
  frame(ssrc: number, payloadType: number, timestamp: number, bytes: Uint8Array): void;
  failure(error: Error): void;
}
const prefix = (kind:number):Uint8Array => Uint8Array.of(75,73,80,81,1,kind,1,0);
const u32 = (value:number):Uint8Array => { const b=new Uint8Array(4);new DataView(b.buffer).setUint32(0,value);return b; };
function fail(): never { throw new Error('Native protected record was refused'); }

/** Actual inner DTLS plus canonical possession/ACK. Only the worker that owns
 * the transferred ordered RTCDataChannel can hand ciphertext to the carrier. */
export class NativeRecordSession {
  private media:BrowserMedia|null=null;private closed=false;private ready=false;private pumping=false;private requested=false;
  private paused=false;private started=performance.now();private connected=false;private timer:ReturnType<typeof setTimeout>|undefined;
  private incoming:Uint8Array[]=[];private incomingBytes=0;private output:Output[]=[];private outputBytes=0;
  private binding:Uint8Array|null=null;private localProof:Uint8Array|null=null;private remoteProof:ProofParts|null=null;
  private localDigest:Uint8Array|null=null;private expectedAck:Uint8Array|null=null;private receivedAck:Uint8Array|null=null;
  private ackSent=false;private responsePending=false;private nextProof=0;private retransmits=0;
  private data=new Map<number,DataParts>();private nextData=new Map<number,bigint>();
  private frames=new Map<string,FrameParts>();private frameBytes=0;private sequence=new Map<number,number>();
  private lastLease=performance.now();
  private constructor(private readonly provider:BrowserDtlsProvider,private readonly authority:PreparedVoiceLeaf,
    private readonly peerFingerprint:Uint8Array,private readonly channel:RecordChannel,private readonly callbacks:RecordCallbacks){}
  static async create(provider:BrowserDtlsProvider,authority:PreparedVoiceLeaf,peerFingerprint:Uint8Array,channel:RecordChannel,callbacks:RecordCallbacks):Promise<NativeRecordSession>{
    if(!channel.ordered||channel.maxRetransmits!==null||channel.maxPacketLifeTime!==null)fail();
    await prepareBrowserMedia();authority.current();
    const result=new NativeRecordSession(provider,authority,peerFingerprint.slice(),channel,callbacks);channel.binaryType='arraybuffer';
    channel.onmessage=event=>{
      if(!(event.data instanceof ArrayBuffer)){result.close(new Error('Native carrier requires binary records'));return;}
      const bytes=new Uint8Array(event.data);
      if(!bytes.length||bytes.length>18432||result.incoming.length>=256||result.incomingBytes+bytes.length>4*1024*1024){result.close(new Error('Native carrier input bound'));return;}
      result.incoming.push(bytes);result.incomingBytes+=bytes.length;result.drive();
    };
    channel.onclose=()=>result.close(new Error('Native media carrier closed'));channel.onerror=()=>result.close(new Error('Native media carrier failed'));
    channel.bufferedAmountLowThreshold=64*1024;channel.onbufferedamountlow=()=>result.drive();
    channel.onopen=()=>result.drive();result.drive();return result;
  }
  current():void{if(this.closed||!this.ready||this.paused)fail();this.authority.current();}
  available():boolean{try{this.current();return true;}catch{return false;}}
  withCurrent<T>(effect:()=>T):T{this.current();return this.authority.withCurrent(effect);}
  private enqueue(bytes:Uint8Array,source?:()=>boolean):void{
    if(!bytes.length||bytes.length>18432||this.output.length>=32768||this.outputBytes+bytes.length>16*1024*1024)fail();
    this.output.push({bytes,source,created:performance.now()});this.outputBytes+=bytes.length;
  }
  private drainNative():void{
    const output=this.authority.withCurrent(()=>this.provider.poll());
    for(const bytes of output.datagrams)this.enqueue(bytes);
    for(const bytes of output.records)this.control(bytes);
  }
  private control(bytes:Uint8Array):void{
    if(bytes.length<8||!equal(bytes.subarray(0,4),prefix(0).subarray(0,4))||bytes[4]!==1||bytes[6]!==2||bytes[7]!==0)fail();
    if(bytes[5]===4){if(!this.ready||bytes.length<=8||bytes.length>1100)fail();this.application(bytes.subarray(8));return;}
    if(bytes[5]===2){
      if(bytes.length!==72)fail();const ack=bytes.slice(8);if(this.receivedAck&&!equal(ack,this.receivedAck))fail();this.receivedAck=ack;
      if(this.expectedAck&&!equal(this.expectedAck,ack))fail();return;
    }
    if(bytes[5]!==1||bytes.length<81||bytes.length>1000||!this.binding||!this.localDigest)fail();
    const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.length),total=view.getUint32(8),offset=view.getUint32(12),digest=bytes.subarray(16,80);
    if(!total||total>16384||offset>=total||offset%920!==0||bytes.length-80!==Math.min(920,total-offset))fail();
    if(!this.remoteProof)this.remoteProof={total,digest:digest.slice(),bytes:new Uint8Array(total),seen:new Set()};
    const remote=this.remoteProof;if(total!==remote.total||!equal(digest,remote.digest))fail();
    if(remote.seen.has(offset)){if(!equal(remote.bytes.subarray(offset,offset+bytes.length-80),bytes.subarray(80)))fail();}
    else{remote.bytes.set(bytes.subarray(80),offset);remote.seen.add(offset);}
    if(remote.seen.size===Math.ceil(total/920)){
      if(!equal(sha512(remote.bytes),digest))fail();
      if(!this.expectedAck){
        this.authority.verifyProof(this.binding,remote.bytes);
        this.expectedAck=sha512(concatBytes(new TextEncoder().encode('KI-RTC-Peer-Authority-ACK-v1\0'),u32(this.binding.length),this.binding,this.localDigest,remote.digest));
        if(this.receivedAck&&!equal(this.expectedAck,this.receivedAck))fail();
      }
      this.responsePending=true;
    }
  }
  private proofFlight(now:number):void{
    if(!this.localProof||!this.localDigest)return;
    const retransmit=!this.ready&&now>=this.nextProof;
    if(!retransmit&&!this.responsePending)return;
    if(retransmit){
      if(this.retransmits++>=16)fail();
      for(let offset=0;offset<this.localProof.length;offset+=920){
        const record=concatBytes(prefix(1),u32(this.localProof.length),u32(offset),this.localDigest,this.localProof.subarray(offset,offset+920));
        this.authority.withCurrent(()=>this.provider.writeControl(record));this.drainNative();
      }
      this.nextProof=now+500;
    }
    if(this.expectedAck){this.authority.withCurrent(()=>this.provider.writeControl(concatBytes(prefix(2),this.expectedAck!)));this.drainNative();this.ackSent=true;}
    this.responsePending=false;
  }
  private async progress():Promise<void>{
    if(this.closed)return;
    const now=performance.now();
    if(!this.ready&&now-this.started>(this.connected?10_000:30_000))fail();
    if(this.ready&&now-this.lastLease>=30_000){
      this.paused=true;
      try{await this.authority.renewLease();this.lastLease=performance.now();}finally{this.paused=false;}
      if(this.closed)return;
    }
    this.authority.current();
    if(this.channel.readyState!=='open'){if(this.channel.readyState==='closed'||this.channel.readyState==='closing')fail();return;}
    if(!this.connected){this.authority.withCurrent(()=>this.provider.connect(this.peerFingerprint));this.connected=true;this.started=performance.now();}
    this.authority.withCurrent(()=>this.provider.timeout());
    const facts=this.authority.withCurrent(()=>this.provider.facts());
    if(facts&&!this.binding){
      const exporter=this.authority.withCurrent(()=>this.provider.export('EXPORTER-KI-RTC-Peer-Authentication-v1',authenticationContext(facts),64));
      try{this.binding=this.authority.binding(facts,exporter);this.localProof=this.authority.issueProof(this.binding);this.localDigest=sha512(this.localProof);}
      finally{exporter.fill(0);}
    }
    // An incoming handshake can make facts available; consume one datagram,
    // derive its binding, then parse the authenticated proof records it emitted.
    for(let count=0;count<256&&this.incoming.length;count++){
      const bytes=this.incoming.shift()!;this.incomingBytes-=bytes.length;
      if((bytes[0]&0xc0)===0x80){if(!this.ready)fail();this.rtp(bytes);continue;}
      this.authority.withCurrent(()=>this.provider.receive(bytes));
      const selected=this.authority.withCurrent(()=>this.provider.facts());
      if(selected&&!this.binding){
        const exporter=this.authority.withCurrent(()=>this.provider.export('EXPORTER-KI-RTC-Peer-Authentication-v1',authenticationContext(selected),64));
        try{this.binding=this.authority.binding(selected,exporter);this.localProof=this.authority.issueProof(this.binding);this.localDigest=sha512(this.localProof);}
        finally{exporter.fill(0);}
      }
      this.drainNative();this.proofFlight(performance.now());
      await this.activate();
    }
    this.drainNative();this.proofFlight(performance.now());await this.activate();
    this.flush();
    for(const value of this.data.values())if(performance.now()-value.started>=5000)fail();
    for(const[key,value]of this.frames)if(performance.now()-value.started>=2000){this.frames.delete(key);this.frameBytes-=value.bytes;}
  }
  private async activate():Promise<void>{
    if(this.ready||!this.binding||!this.ackSent||!this.expectedAck||!this.receivedAck)return;
    if(!equal(this.expectedAck,this.receivedAck))fail();
    const payload=this.authority.withCurrent(()=>this.provider.export('EXPORTER-KI-RTC-Payload-v1',this.binding!,64));
    const srtp=this.authority.withCurrent(()=>this.provider.export('EXTRACTOR-dtls_srtp',new Uint8Array(),88));
    try{
      const media=await createBrowserMedia(this.binding,payload,srtp,this.authority.context.scope.payload_epoch,this.authority.context.scope.trust_epoch,VOICE_PLAN);
      if(this.closed){media.destroy();media.free();return;}
      this.authority.current();this.media=media;this.ready=true;this.authority.withCurrent(()=>this.callbacks.ready());
    }finally{payload.fill(0);srtp.fill(0);}
  }
  private flush():void{
    if(this.paused||this.channel.readyState!=='open')return;
    for(let sent=0;sent<256&&this.output.length;sent++){
      const record=this.output[0];
      if(record.source&&!record.source()){this.output.shift();this.outputBytes-=record.bytes.length;record.bytes.fill(0);continue;}
      if(performance.now()-record.created>2000)fail();
      if(this.channel.bufferedAmount>256*1024)return;
      this.authority.withCurrent(()=>{if(record.source&&!record.source())return;this.channel.send(record.bytes as Uint8Array<ArrayBuffer>);});
      this.output.shift();this.outputBytes-=record.bytes.length;record.bytes.fill(0);
    }
  }
  private drive():void{
    if(this.closed)return;this.requested=true;if(this.pumping)return;this.pumping=true;
    void(async()=>{try{do{this.requested=false;await this.progress();}while(this.requested&&!this.closed);}
      catch(error){this.close(error instanceof Error?error:new Error('Native media failed'));}
      finally{this.pumping=false;if(!this.closed){clearTimeout(this.timer);this.timer=setTimeout(()=>this.drive(),10);}}})();
  }
  sendFrame(ssrc:number,payloadType:number,timestamp:number,plaintext:Uint8Array,source:()=>boolean):void{
    if(this.paused)return;this.current();if(!source())return;
    if(plaintext.length>8*1024*1024+284||this.outputBytes+plaintext.length+65536>16*1024*1024)return;
    const ciphertext=this.withCurrent(()=>this.media!.sealFrame(ssrc,plaintext));
    try{
      for(let offset=0;offset<ciphertext.length;offset+=1171){
        if(!source())break;const end=Math.min(offset+1171,ciphertext.length),sequence=this.sequence.get(ssrc)??0;
        this.sequence.set(ssrc,(sequence+1)&65535);
        const packet=new Uint8Array(13+end-offset),view=new DataView(packet.buffer);packet[0]=0x80;packet[1]=(end===ciphertext.length?0x80:0)|payloadType;
        view.setUint16(2,sequence);view.setUint32(4,timestamp);view.setUint32(8,ssrc);packet[12]=(offset===0?0x80:0)|(end===ciphertext.length?0x40:0);packet.set(ciphertext.subarray(offset,end),13);
        const sealed=this.withCurrent(()=>this.media!.protectRtp(packet));this.enqueue(sealed,source);packet.fill(0);
      }
    }finally{ciphertext.fill(0);}
    this.drive();
  }
  private application(fragment:Uint8Array):void{
    if(fragment.length<18||fragment.length>1092)fail();const view=new DataView(fragment.buffer,fragment.byteOffset,fragment.length);
    const stream=view.getUint16(0),id=view.getBigUint64(2),total=view.getUint32(10),offset=view.getUint32(14),expected=this.nextData.get(stream)??0n;
    if(![0,1].includes(stream)||id>0xffffffffffffffffn)fail();
    if(total===0){if(offset!==0||fragment.length!==18||id>expected)fail();if(id===expected){this.data.delete(stream);this.nextData.set(stream,id+1n);}return;}
    if(id!==expected||!total||total>65570||offset>=total||offset%1074||fragment.length-18!==Math.min(1074,total-offset))fail();
    if(!this.data.has(stream)){if(offset!==0)fail();this.data.set(stream,{id,total,bytes:new Uint8Array(total),offset:0,started:performance.now()});}
    const state=this.data.get(stream)!;if(state.id!==id||state.total!==total||state.offset!==offset)fail();state.bytes.set(fragment.subarray(18),offset);state.offset+=fragment.length-18;
    if(state.offset===state.total){this.data.delete(stream);this.nextData.set(stream,id+1n);
      const plaintext=this.withCurrent(()=>this.media!.openData(stream,state.bytes));state.bytes.fill(0);
      try{this.withCurrent(()=>this.callbacks.data(stream,plaintext[0]===1,plaintext.subarray(1)));}finally{plaintext.fill(0);}
    }
  }
  private rtp(bytes:Uint8Array):void{
    const kind=bytes[1];if(kind>=192&&kind<=223){this.withCurrent(()=>this.media!.unprotectRtcp(bytes)).fill(0);return;}
    const packet=this.withCurrent(()=>this.media!.unprotectRtp(bytes));
    try{
      if(packet.length<14||packet.length>1184||(packet[0]>>6)!==2)fail();const view=new DataView(packet.buffer,packet.byteOffset,packet.length);
      const sequence=view.getUint16(2),timestamp=view.getUint32(4),ssrc=view.getUint32(8),payloadType=packet[1]&127;
      let offset=12+4*(packet[0]&15);if(offset>packet.length)fail();
      if(packet[0]&0x10){if(offset+4>packet.length)fail();offset+=4+view.getUint16(offset+2)*4;}
      let end=packet.length;if(packet[0]&0x20){const pad=packet.at(-1)!;if(!pad||pad>end-offset)fail();end-=pad;}
      if(offset+1>=end)fail();const descriptor=packet[offset],content=packet.slice(offset+1,end);
      if(descriptor&0x20||(packet[1]&0x80)&&!(descriptor&0x40))fail();
      const key=ssrc+':'+timestamp;let frame=this.frames.get(key);
      if(!frame){if(this.frames.size>=32)fail();frame={ssrc,timestamp,started:performance.now(),bytes:0,parts:new Map()};this.frames.set(key,frame);}
      if(frame.parts.size>=32768||frame.parts.has(sequence))fail();
      if(descriptor&0x80){if(frame.first!==undefined)fail();frame.first=sequence;}
      if(descriptor&0x40){if(frame.last!==undefined)fail();frame.last=sequence;}
      frame.parts.set(sequence,{sequence,descriptor,payloadType,content});frame.bytes+=content.length;this.frameBytes+=content.length;
      if(frame.bytes>16*1024*1024+33||this.frameBytes>32*1024*1024)fail();
      if(frame.first===undefined||frame.last===undefined)return;
      const count=((frame.last-frame.first)&65535)+1;if(count>32768||frame.parts.size>count)fail();if(frame.parts.size!==count)return;
      const sealed=new Uint8Array(frame.bytes);let position=0;
      for(let index=0;index<count;index++){const part=frame.parts.get((frame.first+index)&65535);if(!part||part.payloadType!==payloadType||(part.descriptor&0xe0)!==((index===0?0x80:0)|(index+1===count?0x40:0)))fail();sealed.set(part.content,position);position+=part.content.length;}
      this.frames.delete(key);this.frameBytes-=frame.bytes;
      const plaintext=this.withCurrent(()=>this.media!.openFrame(ssrc,sealed));sealed.fill(0);
      try{this.withCurrent(()=>this.callbacks.frame(ssrc,payloadType,timestamp,plaintext));}finally{plaintext.fill(0);}
    }finally{packet.fill(0);}
  }
  close(error?:Error):void{
    if(this.closed)return;this.closed=true;clearTimeout(this.timer);
    this.channel.onmessage=null;this.channel.onclose=null;this.channel.onerror=null;this.channel.onopen=null;this.channel.onbufferedamountlow=null;
    try{this.channel.close();}catch{/* already closed */}
    this.provider.destroy();this.media?.destroy();this.media?.free();this.media=null;this.authority.destroy();
    for(const record of this.output)record.bytes.fill(0);for(const bytes of this.incoming)bytes.fill(0);for(const part of this.data.values())part.bytes.fill(0);
    this.output=[];this.incoming=[];this.data.clear();this.frames.clear();this.binding?.fill(0);this.localProof?.fill(0);this.remoteProof?.bytes.fill(0);
    if(error)this.callbacks.failure(error);
  }
}
