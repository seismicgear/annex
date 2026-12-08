/** Loaded only by the bounded host worker; ephemeral KEM/session keys stay here. */
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes,randomBytes,utf8ToBytes } from '@noble/hashes/utils.js';
import { xwingKeyPair,decapsulateHybrid } from './post-quantum';
import { type HostTrust,type HostCheckpoint,HELLO_BYTES,WELCOME_BYTES,header,hex32,requireHeader,
  verifyCheckpoint,requireActive,verifyHostDual,INTRODUCTION_DOMAIN } from './host-checkpoint';
const DOMAIN=INTRODUCTION_DOMAIN,CHUNK=32*1024,MAX_CHUNK=48*1024,MAX_FRAME=8*1024*1024;
export interface SealedPacket{sequence:number;data:string}
export function toBase64(value:Uint8Array):string{let raw='';for(const byte of value)raw+=String.fromCharCode(byte);return btoa(raw);}
export function fromBase64(value:string,maximum=MAX_FRAME):Uint8Array{
  if(typeof value!=='string'||value.length>Math.ceil(maximum/3)*4||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))throw new Error('Invalid tunnel encoding');
  const bytes=Uint8Array.from(atob(value),x=>x.charCodeAt(0));if(bytes.length>maximum||toBase64(bytes)!==value)throw new Error('Invalid tunnel encoding');return bytes;
}
export function beginHostHandshake(trust:HostTrust){
  hex32(trust.hostId);hex32(trust.rootSha256);hex32(trust.checkpointSha256);
  if(trust.epoch<=0n||trust.epoch>0xffffffffffffffffn)throw new Error('Invalid current owner epoch');
  const pair=xwingKeyPair(),hello=new Uint8Array(HELLO_BYTES);
  hello.set(header(1,1));hello.set(hex32(trust.hostId),16);hello.set(hex32(trust.rootSha256),48);
  new DataView(hello.buffer).setBigUint64(80,trust.epoch,false);hello.set(hex32(trust.checkpointSha256),88);
  hello.set(randomBytes(32),120);hello.set(pair.publicKey,152);
  let consumed=false;
  return{
    hello:toBase64(hello),
    finish(welcome:string):HostCipherCore{
      if(consumed)throw new Error('Host introduction already consumed');consumed=true;
      try{
        const bytes=fromBase64(welcome,WELCOME_BYTES);requireHeader(bytes,WELCOME_BYTES,2,2);
        if(bytes.subarray(46819).some(x=>x!==0)||bytes.subarray(40976,41008).every(x=>x===0))throw new Error('Invalid host introduction');
        const checkpoint=verifyCheckpoint(bytes.slice(16,40976),trust);
        verifyHostDual(checkpoint.leaf,concatBytes(DOMAIN,hello,bytes.subarray(0,42128),bytes.subarray(46819)),bytes.subarray(42128,46819));
        const shared=decapsulateHybrid(bytes.slice(41008,42128),pair.secretKey);
        return new HostCipherCore(shared,sha256(concatBytes(DOMAIN,hello,bytes)),false,checkpoint);
      }finally{pair.secretKey.fill(0);}
    },
    destroy(){consumed=true;pair.secretKey.fill(0);},
  };
}
class HostCipherCore {
  private outbound: Uint8Array;
  private inbound: Uint8Array;
  private sent = 0;
  private received = 0;
  private fragments: Uint8Array[] = [];
  private size = 0;
  private destroyed = false;
  constructor(shared: Uint8Array, private transcript: Uint8Array, host: boolean, readonly checkpoint: HostCheckpoint) {
    const c2h = hkdf(sha256, shared, transcript, concatBytes(DOMAIN, utf8ToBytes('/client-to-host')), 32);
    const h2c = hkdf(sha256, shared, transcript, concatBytes(DOMAIN, utf8ToBytes('/host-to-client')), 32);
    shared.fill(0);
    this.outbound = host ? h2c : c2h; this.inbound = host ? c2h : h2c;
  }
  private nonce(sequence: number): Uint8Array {
    const nonce = new Uint8Array(12);
    new DataView(nonce.buffer).setUint32(8, sequence, false);
    return nonce;
  }
  seal(value: unknown): SealedPacket[] {
    requireActive(this.checkpoint);
    if (this.destroyed) throw new Error('Tunnel is closed');
    const bytes = utf8ToBytes(JSON.stringify(value));
    if (bytes.length > MAX_FRAME) throw new Error('Tunnel frame exceeds its limit');
    const packets: SealedPacket[] = [];
    for (let offset = 0; offset < bytes.length; offset += CHUNK) {
      if (this.sent > 0xffffffff) { this.destroy(); throw new Error('Tunnel key exhausted'); }
      const chunk = bytes.subarray(offset, offset + CHUNK);
      const padded = new Uint8Array(Math.ceil((chunk.length + 5) / 256) * 256);
      padded[0] = offset + chunk.length === bytes.length ? 1 : 0;
      new DataView(padded.buffer).setUint32(1, chunk.length, false); padded.set(chunk, 5);
      const sequence = this.sent++, nonce = this.nonce(sequence);
      packets.push({ sequence, data: toBase64(chacha20poly1305(this.outbound, nonce, concatBytes(this.transcript, nonce)).encrypt(padded)) });
      padded.fill(0);
    }
    bytes.fill(0); return packets;
  }
  open(packet: SealedPacket): unknown | undefined {
    try {
      requireActive(this.checkpoint);
      if (this.destroyed || packet.sequence !== this.received || this.received > 0xffffffff) throw new Error('Tunnel replay or missing packet');
      const sealed = fromBase64(packet.data);
      if (sealed.length < 272 || sealed.length > MAX_CHUNK + 272) throw new Error('Invalid tunnel packet length');
      const nonce = this.nonce(packet.sequence);
      const plain = chacha20poly1305(this.inbound, nonce, concatBytes(this.transcript, nonce)).decrypt(sealed);
      const length = new DataView(plain.buffer, plain.byteOffset, plain.byteLength).getUint32(1, false);
      if (plain[0] > 1 || length > MAX_CHUNK || length + 5 > plain.length || plain.length % 256
        || plain.subarray(length + 5).some(byte => byte !== 0)) throw new Error('Invalid tunnel framing');
      this.received++;
      this.size += length;
      if (this.size > MAX_FRAME) throw new Error('Tunnel reassembly exceeds its limit');
      this.fragments.push(plain.slice(5, length + 5));
      const last = plain[0] === 1; plain.fill(0);
      if (!last) return undefined;
      const body = concatBytes(...this.fragments);
      for (const fragment of this.fragments) fragment.fill(0);
      this.fragments = []; this.size = 0;
      try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body)); }
      finally { body.fill(0); }
    } catch (error) { this.destroy(); throw error; }
  }
  destroy() {
    this.destroyed = true; this.outbound.fill(0); this.inbound.fill(0);
    for (const fragment of this.fragments) fragment.fill(0);
    this.fragments = []; this.size = 0;
  }
}
