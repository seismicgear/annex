import { CLIENT_VOICE_SSRC, NATIVE_VOICE_LABEL } from './native-voice-authority';

export interface RecordChannel {
  readonly label:string; readonly ordered:boolean; readonly maxRetransmits:number|null;
  readonly maxPacketLifeTime:number|null; readonly readyState:RTCDataChannelState;
  readonly bufferedAmount:number; bufferedAmountLowThreshold:number; binaryType:BinaryType;
  onopen:((event:Event)=>void)|null; onclose:((event:Event)=>void)|null;
  onerror:((event:Event)=>void)|null; onmessage:((event:MessageEvent)=>void)|null;
  onbufferedamountlow:((event:Event)=>void)|null;
  send(bytes:Uint8Array<ArrayBuffer>):void; close():void;
}
/** Worker-owned endpoint of the native carrier bridge. Only already protected
 * records cross this port. The sender never exports its provider or leaf keys. */
export class NativeRecordPort implements RecordChannel {
  readonly label=NATIVE_VOICE_LABEL;readonly ordered=true;readonly maxRetransmits=null;readonly maxPacketLifeTime=null;
  readyState:RTCDataChannelState='connecting';bufferedAmountLowThreshold=0;binaryType:BinaryType='arraybuffer';
  onopen:((event:Event)=>void)|null=null;onclose:((event:Event)=>void)|null=null;
  onerror:((event:Event)=>void)|null=null;onmessage:((event:MessageEvent)=>void)|null=null;
  onbufferedamountlow:((event:Event)=>void)|null=null;
  private next=1;private pending=new Map<number,number>();private bytes=0;
  private readonly intents=[{revision:0,enabled:false},{revision:0,enabled:false},{revision:0,enabled:false}];
  constructor(private readonly port:MessagePort){
    port.onmessage=event=>{
      try{
        const value=event.data as Record<string,unknown>;
        if(!value||typeof value!=='object')throw new Error('Native record port frame');
        if(value.type==='open'&&this.readyState==='connecting'){this.readyState='open';this.onopen?.(new Event('open'));return;}
        if(value.type==='ack'&&Number.isSafeInteger(value.id)){
          const count=this.pending.get(value.id as number);if(count===undefined)throw new Error('Native record acknowledgement differs');
          this.pending.delete(value.id as number);this.bytes-=count;this.onbufferedamountlow?.(new Event('bufferedamountlow'));return;
        }
        if(value.type==='record'&&value.data instanceof ArrayBuffer&&value.data.byteLength>0&&value.data.byteLength<=18432){
          this.onmessage?.(new MessageEvent('message',{data:value.data}));port.postMessage({type:'received'});return;
        }
        if(value.type==='closed'){this.close();return;}
        throw new Error('Native record port frame was refused');
      }catch{this.onerror?.(new Event('error'));this.close();}
    };
    port.onmessageerror=()=>{this.onerror?.(new Event('error'));this.close();};port.start();
  }
  get bufferedAmount():number{return this.pending.size>=8?256*1024+1:this.bytes;}
  setIntent(kind:0|1|2,revision:number,enabled:boolean):void{
    if(![0,1,2].includes(kind)||!Number.isSafeInteger(revision)||revision<0||revision<this.intents[kind].revision
      ||revision===this.intents[kind].revision&&enabled!==this.intents[kind].enabled)throw new Error('Native carrier intent differs');
    this.intents[kind]={revision,enabled};this.port.postMessage({type:'intent',kind,revision,enabled});
  }
  send(bytes:Uint8Array<ArrayBuffer>):void{
    if(this.readyState!=='open'||!bytes.length||bytes.length>18432||this.pending.size>=8)throw new Error('Native record port capacity');
    let revision:number|null=null;
    if((bytes[0]&0xc0)===0x80){
      if(bytes.length<28)throw new Error('Native RTP record bound');
      const ssrc=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength).getUint32(8);
      const kind=(CLIENT_VOICE_SSRC as readonly number[]).indexOf(ssrc);
      if(kind<0||!this.intents[kind].enabled)return;
      revision=this.intents[kind].revision;
    }
    const id=this.next++,copy=bytes.slice();this.pending.set(id,copy.byteLength);this.bytes+=copy.byteLength;
    try{this.port.postMessage({type:'record',id,data:copy.buffer,revision},[copy.buffer]);}
    catch(error){this.pending.delete(id);this.bytes-=copy.byteLength;copy.fill(0);this.close();throw error;}
  }
  close():void{
    if(this.readyState==='closed')return;this.readyState='closed';this.pending.clear();this.bytes=0;
    try{this.port.postMessage({type:'close'});}finally{this.port.close();this.onclose?.(new Event('close'));}
  }
}
