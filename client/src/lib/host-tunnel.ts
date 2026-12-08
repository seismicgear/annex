import { clientHello,fromBase64,toBase64,type TunnelCipher } from './host-tunnel-crypto';
import { parseHostedOwnerUrl,type HostOwnerLink } from './host-authority';
import { openDirectChannel } from './direct-peer';
export interface HostedRoute{socket:string;host:string;path:string;owner:HostOwnerLink}
export function hostedRoute(value:string):HostedRoute|null{
  let url:URL;try{url=new URL(value);}catch{return null;}
  if(!['monolithannex.com','www.monolithannex.com'].includes(url.hostname)||!url.pathname.startsWith('/host/'))return null;
  // A recognized old or malformed invitation is an upgrade error before any
  // credential-bearing fetch/WebSocket fallback can run.
  const {owner,path}=parseHostedOwnerUrl(value);
  return{socket:'wss://'+url.host+'/host/'+owner.hostId+'/__tunnel',host:owner.hostId,path,owner};
}
export type AppSocket=Pick<WebSocket,'readyState'|'send'|'close'|'onopen'|'onclose'|'onerror'|'onmessage'>;
/** Every application frame remains encrypted independently of the outer RTC
 * carrier, and its enqueue/publication retains the exact current owner floor. */
export class HostTunnel implements AppSocket{
  readyState:number=WebSocket.CONNECTING;
  onopen:WebSocket['onopen']=null;onclose:WebSocket['onclose']=null;
  onerror:WebSocket['onerror']=null;onmessage:WebSocket['onmessage']=null;
  private socket?:RTCDataChannel;private hello?:Awaited<ReturnType<typeof clientHello>>;
  private cipher?:TunnelCipher;private timeout:ReturnType<typeof setTimeout>;private closeCode=0;
  private incoming=Promise.resolve();private outgoing=Promise.resolve();private incomingCount=0;private queuedBytes=0;
  constructor(route:HostedRoute){this.timeout=setTimeout(()=>this.fail(),30_000);void this.initialize(route).catch(()=>this.fail());}
  private async initialize(route:HostedRoute):Promise<void>{
    const hello=await clientHello(route.owner);this.hello=hello;
    if(this.readyState>=WebSocket.CLOSING){hello.destroy();return;}
    const socket=await openDirectChannel(route.socket,route.owner);
    if(this.readyState>=WebSocket.CLOSING){socket.close();hello.destroy();return;}
    this.socket=socket;
    socket.onmessage=event=>{
      if(this.readyState>=WebSocket.CLOSING)return;
      if(typeof event.data!=='string'||event.data.length>64*1024||++this.incomingCount>128){this.fail();return;}
      const text=event.data;
      this.incoming=this.incoming.then(async()=>{
        if(this.readyState>=WebSocket.CLOSING)return;
        const packet=JSON.parse(text);
        if(!this.cipher&&packet.type==='tunnel_hello'){
          const cipher=await hello.finish(packet.hello);
          if(this.readyState>=WebSocket.CLOSING){cipher.destroy();return;}
          this.cipher=cipher;cipher.signal.addEventListener('abort',()=>this.fail(),{once:true});
          clearTimeout(this.timeout);this.readyState=WebSocket.OPEN;
          await cipher.effect(()=>{this.onopen?.call(this as unknown as WebSocket,new Event('open'));});
        }else if(this.cipher&&packet.type==='tunnel_data'){
          const value=await this.cipher.open(packet);
          if(value!==undefined)await this.cipher.effect(()=>{
            if(this.readyState===WebSocket.OPEN)this.onmessage?.call(this as unknown as WebSocket,new MessageEvent('message',{data:JSON.stringify(value)}));
          });
        }else throw new Error('Invalid host tunnel state');
      }).catch(()=>this.fail()).finally(()=>{this.incomingCount--;});
    };
    socket.onerror=()=>this.fail();
    socket.onclose=()=>{clearTimeout(this.timeout);this.hello?.destroy();this.cipher?.destroy();
      if(this.readyState===WebSocket.CLOSED)return;this.readyState=WebSocket.CLOSED;
      this.onclose?.call(this as unknown as WebSocket,new CloseEvent('close',{code:this.closeCode||1000,reason:this.closeCode?'Host connection interrupted':'',wasClean:!this.closeCode}));
    };
    socket.send(JSON.stringify({type:'tunnel_open',hello:hello.hello}));
  }
  send(data:string|ArrayBufferLike|Blob|ArrayBufferView):void{
    if(this.readyState!==WebSocket.OPEN||!this.cipher||!this.socket)throw new DOMException('Tunnel is not open','InvalidStateError');
    if(typeof data!=='string'){this.fail();throw new Error('Host records must be bounded JSON text');}
    const bytes=new TextEncoder().encode(data).length;
    if(bytes>8*1024*1024||this.queuedBytes+bytes>8*1024*1024||this.socket.bufferedAmount>8*1024*1024){this.fail();throw new Error('Host tunnel capacity exceeded');}
    const value=JSON.parse(data),cipher=this.cipher,socket=this.socket;this.queuedBytes+=bytes;
    this.outgoing=this.outgoing.then(async()=>{
      if(this.readyState!==WebSocket.OPEN)throw new Error('Host tunnel closed');
      for(const packet of await cipher.seal(value))await cipher.effect(()=>{
        if(this.readyState!==WebSocket.OPEN||socket.readyState!=='open'||socket.bufferedAmount>8*1024*1024)throw new Error('Host carrier unavailable');
        socket.send(JSON.stringify({type:'tunnel_data',...packet}));
      });
    }).catch(()=>this.fail()).finally(()=>{this.queuedBytes-=bytes;});
  }
  close(code=1000,reason=''):void{
    if(this.readyState>=WebSocket.CLOSING)return;this.readyState=WebSocket.CLOSING;clearTimeout(this.timeout);
    this.hello?.destroy();this.cipher?.destroy();
    if(this.socket)this.socket.close();else{this.readyState=WebSocket.CLOSED;
      this.onclose?.call(this as unknown as WebSocket,new CloseEvent('close',{code:this.closeCode||code,reason,wasClean:!this.closeCode}));}
  }
  private fail(){if(this.readyState>=WebSocket.CLOSING)return;this.closeCode=1011;this.onerror?.call(this as unknown as WebSocket,new Event('error'));this.close();}
}
class HostedAppSocket implements AppSocket {
  readyState: number = WebSocket.CONNECTING;
  onopen: WebSocket['onopen'] = null;
  onclose: WebSocket['onclose'] = null;
  onerror: WebSocket['onerror'] = null;
  onmessage: WebSocket['onmessage'] = null;
  private tunnel: HostTunnel;
  private upstreamClose = false;
  constructor(route: HostedRoute, headers: Record<string,string>) {
    this.tunnel = new HostTunnel(route);
    this.tunnel.onopen = () => this.tunnel.send(JSON.stringify({ type: 'ws_open', path: route.path, headers }));
    this.tunnel.onerror = event => this.onerror?.call(this as unknown as WebSocket, event);
    this.tunnel.onclose = event => {
      this.readyState = WebSocket.CLOSED;
      if (!this.upstreamClose) this.onclose?.call(this as unknown as WebSocket, event);
    };
    this.tunnel.onmessage = event => {
      try {
        const frame = JSON.parse(String(event.data));
        if (frame.type === 'ws_ready' && this.readyState === WebSocket.CONNECTING) {
          this.readyState = WebSocket.OPEN; this.onopen?.call(this as unknown as WebSocket, new Event('open'));
        } else if (frame.type === 'ws_data' && this.readyState === WebSocket.OPEN) {
          const bytes = fromBase64(frame.data);
          const data = frame.binary ? new Blob([new Uint8Array(bytes)]) : new TextDecoder('utf-8', { fatal: true }).decode(bytes);
          this.onmessage?.call(this as unknown as WebSocket, new MessageEvent('message', { data }));
        } else if (frame.type === 'ws_close') {
          this.upstreamClose = true; this.readyState = WebSocket.CLOSED;
          this.onclose?.call(this as unknown as WebSocket, new CloseEvent('close', { code: frame.code || 1000, reason: frame.reason || '', wasClean: true }));
          this.tunnel.close();
        } else if (frame.type === 'error') throw new Error('Host rejected connection');
      } catch { this.tunnel.close(); }
    };
  }
  send(data: string | ArrayBufferLike | Blob | ArrayBufferView) {
    if (this.readyState !== WebSocket.OPEN) throw new DOMException('Socket is not open', 'InvalidStateError');
    if (typeof data !== 'string') throw new TypeError('Annex application frames must be text');
    this.tunnel.send(JSON.stringify({ type: 'ws_data', binary: false, data: toBase64(new TextEncoder().encode(data)) }));
  }
  close(code = 1000, reason = '') {
    if (this.readyState >= WebSocket.CLOSING) return;
    this.readyState = WebSocket.CLOSING;
    if (this.tunnel.readyState === WebSocket.OPEN) this.tunnel.send(JSON.stringify({ type: 'ws_close' }));
    this.tunnel.close(code, reason);
  }
}

export function transportSocket(url:string,options:{headers?:Record<string,string>}={}):AppSocket{
  const route=hostedRoute(url),headers=options.headers??{};
  if(!route){if(Object.keys(headers).length)throw new Error('Browser WebSocket cannot silently discard admission headers');return new WebSocket(url);}
  if(Object.keys(headers).length>32||Object.entries(headers).some(([name,value])=>
    !/^[A-Za-z0-9-]{1,128}$/.test(name)||typeof value!=='string'||value.length>8192||/[\r\n\0]/.test(value))
    ||new TextEncoder().encode(JSON.stringify(headers)).length>32*1024)throw new Error('Invalid hosted WebSocket headers');
  return new HostedAppSocket(route,{...headers});
}
