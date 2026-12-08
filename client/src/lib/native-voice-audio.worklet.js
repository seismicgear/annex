/* Fixed bounded PCM bridge. Keys and encoded network records never enter it. */
class AnnexNativeVoiceAudio extends AudioWorkletProcessor {
  constructor(options) {
    super(); this.mode=options.processorOptions?.mode; this.closed=false; this.enabled=false;
    this.pending=new Float32Array(960);this.used=0;this.timestamp=0;this.revision=0;this.queue=[];this.queued=0;this.offset=0;
    this.port.onmessage=event=>{
      const value=event.data;
      if(value?.type==='stop'){this.closed=true;this.eraseQueue();this.pending.fill(0);return;}
      if(value?.type==='intent'&&Number.isSafeInteger(value.revision)){
        this.enabled=value.enabled===true;this.revision=value.revision;this.pending.fill(0);this.used=0;this.eraseQueue();return;
      }
      if(this.mode==='playback'&&value?.type==='pcm'&&value.samples instanceof Float32Array&&value.samples.length<=5760){
        if(!this.enabled||this.closed){value.samples.fill(0);return;}
        while(this.queued+value.samples.length>9600&&this.queue.length){const old=this.queue.shift();this.queued-=old.length-this.offset;old.fill(0);this.offset=0;}
        if(this.queued+value.samples.length<=9600){this.queue.push(value.samples);this.queued+=value.samples.length;}else value.samples.fill(0);
      }
    };
  }
  eraseQueue(){for(const samples of this.queue)samples.fill(0);this.queue=[];this.queued=0;this.offset=0;}
  process(inputs,outputs) {
    if(this.closed)return false;
    const out=outputs[0];if(out)for(const channel of out)channel.fill(0);
    if(!this.enabled)return true;
    if(this.mode==='capture'){
      const input=inputs[0];if(!input?.length)return true;const length=input[0].length;
      for(let frame=0;frame<length;frame++){
        let value=0;for(const channel of input)value+=channel[frame]||0;
        this.pending[this.used++]=value/input.length;
        if(this.used===960){const samples=this.pending;this.pending=new Float32Array(960);this.used=0;
          this.port.postMessage({type:'pcm',samples,timestampUs:this.timestamp,revision:this.revision},[samples.buffer]);this.timestamp+=20000;
        }
      }
    }else if(this.mode==='playback'&&out?.length){
      for(let frame=0;frame<out[0].length;frame++){
        if(!this.queue.length)break;const first=this.queue[0],value=first[this.offset++];this.queued--;
        for(const channel of out)channel[frame]=value;
        if(this.offset===first.length){first.fill(0);this.queue.shift();this.offset=0;}
      }
    }
    return true;
  }
}
registerProcessor('annex-native-voice-audio',AnnexNativeVoiceAudio);
