/** Bounded workers own the host KEM/session state; only public/record results return. */
let active=0;
const MAX_WORKERS=64;
export class HostWorker{
  private worker:Worker;private stopped=false;private serial=0;
  private pending=new Map<number,{resolve:(x:unknown)=>void;reject:(e:Error)=>void;timer:ReturnType<typeof setTimeout>}>();
  constructor(){
    if(active>=MAX_WORKERS)throw new Error('Too many active host cryptographic sessions');
    this.worker=new Worker(new URL('./host-tunnel-worker.ts',import.meta.url),{type:'module',name:'annex-host-v3'});active++;
    this.worker.onmessage=event=>{
      const value=event.data,request=this.pending.get(value?.id);if(!request){this.close();return;}
      clearTimeout(request.timer);this.pending.delete(value.id);
      if(value.error){request.reject(new Error('Host authority or encrypted record was refused'));this.close();}
      else request.resolve(value.result);
    };
    this.worker.onerror=()=>this.close();
    this.worker.onmessageerror=()=>this.close();
  }
  call<T>(operation:string,fields:Record<string,unknown>={}):Promise<T>{
    if(this.stopped||this.pending.size>=4)return Promise.reject(new Error('Host worker is closed or full'));
    const id=++this.serial;
    return new Promise<T>((resolve,reject)=>{
      const timer=setTimeout(()=>{this.close();},30_000);
      this.pending.set(id,{resolve:x=>resolve(x as T),reject,timer});
      try{this.worker.postMessage({id,operation,...fields});}catch{this.close();}
    });
  }
  close():void{
    if(this.stopped)return;this.stopped=true;active--;
    try{this.worker.postMessage({id:++this.serial,operation:'close'});}finally{this.worker.terminate();}
    for(const request of this.pending.values()){clearTimeout(request.timer);request.reject(new Error('Host cryptographic session ended'));}
    this.pending.clear();
  }
}
