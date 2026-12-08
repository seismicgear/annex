import { CLIENT_VOICE_SSRC, SERVER_VOICE_SSRC } from './native-voice-authority';
import type { NativeRecordSession } from './browser-record-transport';

export interface EncodedVoiceFrame { kind:0|1|2; generation:number; sender:string; timestampUs:number;
  durationUs:number; keyFrame:boolean; encoded:Uint8Array }
const utf8=new TextEncoder();const decoder=new TextDecoder('utf-8',{fatal:true});
export const NATIVE_VOICE_HEADER_BYTES=28;
export function encodeVoiceFrame(frame:EncodedVoiceFrame):Uint8Array {
  const sender=utf8.encode(frame.sender);
  if(!sender.length||sender.length>256||/[\u0000-\u001f\u007f]/.test(frame.sender)||![0,1,2].includes(frame.kind)
    ||!Number.isSafeInteger(frame.generation)||frame.generation<1||!Number.isSafeInteger(frame.timestampUs)||frame.timestampUs<0
    ||!Number.isSafeInteger(frame.durationUs)||frame.durationUs<1||frame.durationUs>1_000_000||!frame.encoded.length||frame.encoded.length>8*1024*1024
    ||frame.kind===0&&(frame.encoded.length>16384||frame.durationUs>120000||!frame.keyFrame))throw new Error('Protected voice frame bounds');
  const result=new Uint8Array(28+sender.length+frame.encoded.length),view=new DataView(result.buffer);
  result[0]=1;result[1]=frame.kind;view.setUint16(2,sender.length);view.setBigUint64(4,BigInt(frame.generation));
  view.setBigUint64(12,BigInt(frame.timestampUs));view.setUint32(20,frame.durationUs);result[24]=Number(frame.keyFrame);
  result.set(sender,28);result.set(frame.encoded,28+sender.length);return result;
}
export function decodeVoiceFrame(bytes:Uint8Array):EncodedVoiceFrame {
  if(bytes.length<30||bytes.length>8*1024*1024+284||bytes[0]!==1||bytes[1]>2||bytes[24]>1||bytes[25]||bytes[26]||bytes[27])throw new Error('Protected voice frame version');
  const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.length),length=view.getUint16(2);
  const generation=view.getBigUint64(4),timestamp=view.getBigUint64(12);
  if(!length||length>256||28+length>=bytes.length||generation>BigInt(Number.MAX_SAFE_INTEGER)||timestamp>BigInt(Number.MAX_SAFE_INTEGER))throw new Error('Protected voice frame range');
  const frame:EncodedVoiceFrame={kind:bytes[1]as 0|1|2,generation:Number(generation),sender:decoder.decode(bytes.subarray(28,28+length)),
    timestampUs:Number(timestamp),durationUs:view.getUint32(20),keyFrame:bytes[24]===1,encoded:bytes.subarray(28+length)};
  // Reuse exactly the sender's fixed limits without retaining a second copy.
  const checked=encodeVoiceFrame(frame);checked.fill(0);return frame;
}
export class NativeVoiceFrames {
  private timestamp=[0,0,0];
  constructor(private readonly session:NativeRecordSession,readonly subject:string,readonly generation:number){}
  send(frame:Omit<EncodedVoiceFrame,'sender'|'generation'>,source:()=>boolean):void {
    if(!source())return;
    if(this.timestamp[frame.kind]>0xffffffff)throw new Error('Protected voice RTP epoch exhausted');
    const bytes=encodeVoiceFrame({...frame,sender:this.subject,generation:this.generation});
    try{this.session.sendFrame(CLIENT_VOICE_SSRC[frame.kind],frame.kind===0?111:96,this.timestamp[frame.kind]++,bytes,source);}
    finally{bytes.fill(0);}
  }
  receive(ssrc:number,bytes:Uint8Array):EncodedVoiceFrame {
    const frame=decodeVoiceFrame(bytes);
    if(SERVER_VOICE_SSRC[frame.kind]!==ssrc)throw new Error('Protected voice plan differs');
    return frame;
  }
}
