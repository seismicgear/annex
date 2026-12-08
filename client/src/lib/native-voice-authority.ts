import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes } from '@noble/hashes/utils.js';
import { currentDeviceAuthority, acquireDeviceAuthorityEffectLease, strictHex, verifyDual,
  type CurrentDeviceAuthority, type DeviceAuthorityEffectLease } from './device-authority';
import { certificateDigest, parseDeviceCertificate, verifyDeviceCertificate, type DeviceCertificate } from './device-certificate';
import { getDeviceSigningMaterial } from './e2e-keyring-v2';
import type { MediaPlanEntry } from './browser-media-provider';
import type { DtlsFacts } from './browser-dtls-provider';

const utf8 = new TextEncoder();
export const CLIENT_VOICE_SSRC = [0x41584301, 0x41584302, 0x41584303] as const;
export const SERVER_VOICE_SSRC = [0x41585301, 0x41585302, 0x41585303] as const;
export const NATIVE_VOICE_LABEL = 'annex-protected-voice-v1';
export const VOICE_PLAN: readonly MediaPlanEntry[] = Object.freeze(([0, 1] as const).flatMap(sender =>
  (['microphone', 'camera', 'screen'] as const).map((track, index) => Object.freeze({ sender, stream_id: 'annex-voice',
    track_id: track, ssrc: (sender === 0 ? CLIENT_VOICE_SSRC : SERVER_VOICE_SSRC)[index],
    codec: index === 0 ? 'audio/opus' : 'video/vp8', mode: 0 as const })))
  .sort((a, b) => a.sender - b.sender || (a.track_id < b.track_id ? -1 : a.track_id > b.track_id ? 1 : 0)));
export interface MediaLeafScope {
  server_identity: string; transport: 'voice'; channel_id: string; session_id: string;
  tenant: string; audience: 'annex-native-media/voice'; subject: string; role: 'client' | 'server';
  device_certificate_sha256: string | null; roster_sha512: string; media_manifest_sha512: string;
  payload_epoch: number; trust_epoch: number; not_before: number; expires_at: number;
}
export interface NativeVoiceContext { schema: 'annex-native-voice-context-v1'; scope: MediaLeafScope;
  issuer_key_id: string; authority_checkpoint_sha256: string; preparation_expires_at: number; signature_hex: string }
export interface NativeMediaOffer { schema: 'annex-native-media-offer-v1'; context: NativeVoiceContext; public_hex: string;
  possession: { device_signature_hex: string; leaf_signature_hex: string }; dtls_certificate_sha256: string }
export interface MediaLeaf { version: 1; suite: 'ed25519+ml-dsa87'; purpose: 'annex-native-media'; scope: MediaLeafScope;
  leaf_public_hex: string; leaf_id: string; issuer_key_id: string; authority_checkpoint_sha256: string;
  leaf_possession_hex: string; device_possession_hex: string | null; device_certificate: DeviceCertificate | null; signature_hex: string }
export interface NativeMediaAnswer { schema: 'annex-native-media-answer-v1'; client_leaf: MediaLeaf; server_leaf: MediaLeaf;
  client_dtls_sha256: string; server_dtls_sha256: string; server_certificate_der_hex: string }
function canonical(value: unknown): Uint8Array { return utf8.encode(JSON.stringify(value)); }
function refuse(): never { throw new Error('Current native media authority refused'); }
function exact(value: unknown, keys: readonly string[]): asserts value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== keys.length
    || keys.some(key => !Object.hasOwn(value, key))) refuse();
}
function number(value: unknown, positive = true): asserts value is number { if (!Number.isSafeInteger(value) || (value as number) < (positive ? 1 : 0)) refuse(); }
function text(value: unknown, maximum: number): asserts value is string {
  if (typeof value !== 'string' || !value || utf8.encode(value).length > maximum || /[\u0000-\u001f\u007f]/.test(value)) refuse();
}
export function scopeFields(s: MediaLeafScope): unknown[] { return [s.server_identity, s.transport, s.channel_id, s.session_id,
  s.tenant, s.audience, s.subject, s.role, s.device_certificate_sha256, s.roster_sha512, s.media_manifest_sha512,
  s.payload_epoch, s.trust_epoch, s.not_before, s.expires_at]; }
function parseScope(value: unknown): MediaLeafScope {
  exact(value, ['server_identity','transport','channel_id','session_id','tenant','audience','subject','role',
    'device_certificate_sha256','roster_sha512','media_manifest_sha512','payload_epoch','trust_epoch','not_before','expires_at']);
  const s = structuredClone(value) as unknown as MediaLeafScope;
  if (!/^annex-server:[a-f0-9]{64}$/.test(s.server_identity) || s.transport !== 'voice' || s.audience !== 'annex-native-media/voice'
    || !['client','server'].includes(s.role)) refuse();
  text(s.channel_id, 128); text(s.tenant, 256); text(s.subject, 256);
  strictHex(s.session_id, 32); strictHex(s.roster_sha512, 64); strictHex(s.media_manifest_sha512, 64);
  for (const value of [s.payload_epoch,s.trust_epoch,s.not_before,s.expires_at]) number(value);
  if (s.expires_at <= s.not_before || s.expires_at - s.not_before > 300) refuse();
  if (s.role === 'client') strictHex(s.device_certificate_sha256, 32);
  else if (s.device_certificate_sha256 !== null || s.subject !== s.server_identity) refuse();
  return s;
}
export function contextBytes(c: NativeVoiceContext): Uint8Array { return canonical(['annex-native-voice-context-v1',1,
  scopeFields(c.scope),c.issuer_key_id,c.authority_checkpoint_sha256,c.preparation_expires_at]); }
export function mediaLeafRequest(s: MediaLeafScope, publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== 2624) refuse();
  return canonical(['annex-native-media-leaf-request-v1',1,'annex-native-media',...scopeFields(s),bytesToHex(publicKey),bytesToHex(sha256(publicKey))]);
}
function leafBytes(leaf: MediaLeaf): Uint8Array { return canonical(['annex-native-media-leaf-v1',leaf.version,leaf.suite,leaf.purpose,
  bytesToHex(mediaLeafRequest(leaf.scope,strictHex(leaf.leaf_public_hex,2624))),leaf.leaf_id,leaf.issuer_key_id,
  leaf.authority_checkpoint_sha256,leaf.leaf_possession_hex,leaf.device_possession_hex]); }
function rawDevice(certificate: DeviceCertificate): Uint8Array {
  return concatBytes(strictHex(certificate.ed25519_pub_hex,32),strictHex(certificate.ml_dsa87_pub_hex,2592));
}
class Writer {
  private chunks: Uint8Array[] = []; private length = 0;
  constructor(domain?: string, kind?: number) { if (domain) this.raw(utf8.encode(domain)); if (kind !== undefined) this.raw(Uint8Array.of(kind)); }
  raw(value: Uint8Array): this { this.length += value.length; if (this.length > 65536) refuse(); this.chunks.push(value); return this; }
  u16(value: number): this { const b=new Uint8Array(2);new DataView(b.buffer).setUint16(0,value);return this.raw(b); }
  u32(value: number): this { const b=new Uint8Array(4);new DataView(b.buffer).setUint32(0,value);return this.raw(b); }
  integer(value: number): this { number(value,false);const b=new Uint8Array(8);new DataView(b.buffer).setBigUint64(0,BigInt(value));return this.raw(b); }
  field(value: Uint8Array): this { return this.u32(value.length).raw(value); }
  id(value: string): this { text(value,256);return this.field(utf8.encode(value)); }
  finish(): Uint8Array { return concatBytes(...this.chunks); }
}
class Reader {
  private offset=0;
  constructor(private readonly bytes:Uint8Array,kind:number){
    const prefix=concatBytes(utf8.encode('ki.webrtc.authority.v1\0'),Uint8Array.of(kind));
    if(bytes.length>16384||!equal(this.take(prefix.length),prefix))refuse();
  }
  take(length:number):Uint8Array{if(length<0||this.offset+length>this.bytes.length)refuse();const result=this.bytes.subarray(this.offset,this.offset+length);this.offset+=length;return result;}
  field(maximum:number):Uint8Array{const bytes=this.take(4),length=new DataView(bytes.buffer,bytes.byteOffset,4).getUint32(0);if(length>maximum)refuse();return this.take(length);}
  integer():number{const bytes=this.take(8),value=new DataView(bytes.buffer,bytes.byteOffset,8).getBigUint64(0);if(value>BigInt(Number.MAX_SAFE_INTEGER))refuse();return Number(value);}
  id():string{const value=new TextDecoder('utf-8',{fatal:true}).decode(this.field(256));text(value,256);return value;}
  end():void{if(this.offset!==this.bytes.length)refuse();}
}
export function equal(a:Uint8Array,b:Uint8Array):boolean { if(a.length!==b.length)return false;let difference=0;for(let i=0;i<a.length;i++)difference|=a[i]^b[i];return difference===0; }
export function voicePlanDigest():Uint8Array {
  const out=new Writer('KI WebRTC media protection plan v1\0').field(utf8.encode('draft-ietf-avtcore-rtp-sframe-03')).u16(5).u32(VOICE_PLAN.length);
  for(const e of VOICE_PLAN)out.raw(Uint8Array.of(e.sender)).field(utf8.encode(e.stream_id)).field(utf8.encode(e.track_id)).u32(e.ssrc).field(utf8.encode(e.codec)).raw(Uint8Array.of(e.mode));
  return sha512(out.finish());
}
export function authenticationContext(facts:DtlsFacts):Uint8Array {
  return new Writer('ki.rtc.channel.v1\0').u16(0xfefc).u16(0x11ec).u16(8).raw(facts.clientCertificate).raw(facts.serverCertificate).finish();
}

/** An independently verified current certificate, kept inside the media worker. */
export class NativeEnrollment {
  private constructor(readonly certificate:DeviceCertificate,private readonly authority:CurrentDeviceAuthority){}
  static async admit(value:unknown,pseudonym:string):Promise<NativeEnrollment>{
    const c=parseDeviceCertificate(value);if(c.pseudonym_id!==pseudonym)refuse();
    const certificate=await verifyDeviceCertificate(c,{serverIdentity:c.server_identity,pseudonym,deviceId:c.device_id,publicKeyHex:c.x25519_pub_hex,mlKemPublicKeyHex:c.ml_kem768_pub_hex});
    const authority=await currentDeviceAuthority(c.server_identity);
    if(!authority.authority.checkpoints.at(-1)?.authorized_purposes.includes('annex-native-media'))refuse();
    return new NativeEnrollment(certificate,authority);
  }
  async prepare(value:unknown,channel:string,dtlsCertificate:Uint8Array):Promise<PreparedVoiceLeaf>{
    exact(value,['schema','scope','issuer_key_id','authority_checkpoint_sha256','preparation_expires_at','signature_hex']);
    const context=structuredClone(value)as unknown as NativeVoiceContext;context.scope=parseScope(context.scope);
    const s=context.scope,authority=await currentDeviceAuthority(this.certificate.server_identity),head=authority.authority.checkpoints.at(-1)!;
    const now=Math.floor(Date.now()/1000);number(context.preparation_expires_at);
    if(context.schema!=='annex-native-voice-context-v1'||s.role!=='client'||s.server_identity!==this.certificate.server_identity||s.channel_id!==channel
      ||s.subject!==this.certificate.pseudonym_id||s.device_certificate_sha256!==certificateDigest(this.certificate)||s.tenant!==head.tenant
      ||s.trust_epoch!==authority.trust_epoch||context.issuer_key_id!==authority.issuer_key_id||context.authority_checkpoint_sha256!==authority.authority_checkpoint_sha256
      ||authority.root_public_hex!==this.authority.root_public_hex||s.not_before>now||s.expires_at<=now||s.not_before<head.not_before||s.expires_at>head.expires_at
      ||context.preparation_expires_at<=now||context.preparation_expires_at>s.not_before+30||s.media_manifest_sha512!==bytesToHex(voicePlanDigest())
      ||!head.authorized_purposes.includes('annex-native-media')||head.revoked_certificates.includes(certificateDigest(this.certificate))
      ||!verifyDual(strictHex(head.issuer_public_hex,2624),contextBytes(context),strictHex(context.signature_hex,4691)))refuse();
    const leaf=await PreparedVoiceLeaf.create(this.certificate,context,dtlsCertificate);
    return leaf;
  }
}
export class PreparedVoiceLeaf {
  readonly offer:NativeMediaOffer;
  private answer:NativeMediaAnswer|null=null;private lease:DeviceAuthorityEffectLease|null=null;private closed=false;
  private constructor(private readonly certificate:DeviceCertificate,readonly context:NativeVoiceContext,
    private readonly edSecret:Uint8Array,private readonly mlSecret:Uint8Array,publicKey:Uint8Array,
    deviceSignature:Uint8Array,leafSignature:Uint8Array,certificateDer:Uint8Array){
    this.offer=Object.freeze({schema:'annex-native-media-offer-v1',context,public_hex:bytesToHex(publicKey),
      possession:Object.freeze({device_signature_hex:bytesToHex(deviceSignature),leaf_signature_hex:bytesToHex(leafSignature)}),
      dtls_certificate_sha256:bytesToHex(sha256(certificateDer))});
  }
  static async create(certificate:DeviceCertificate,context:NativeVoiceContext,certificateDer:Uint8Array):Promise<PreparedVoiceLeaf>{
    const ed=crypto.getRandomValues(new Uint8Array(32)),ml=ml_dsa87.keygen();let material:Awaited<ReturnType<typeof getDeviceSigningMaterial>>|undefined;
    try{
      material=await getDeviceSigningMaterial(certificate.server_identity,certificate.pseudonym_id,certificate.device_id);
      if(!equal(ed25519.getPublicKey(material.secret),strictHex(certificate.ed25519_pub_hex,32))||!equal(material.mlDsaPublic,strictHex(certificate.ml_dsa87_pub_hex,2592)))refuse();
      const publicKey=concatBytes(ed25519.getPublicKey(ed),ml.publicKey),input=mediaLeafRequest(context.scope,publicKey);
      const leafSignature=concatBytes(ed25519.sign(input,ed),ml_dsa87.sign(input,ml.secretKey));
      const deviceSignature=concatBytes(ed25519.sign(input,material.secret),ml_dsa87.sign(input,material.mlDsaSecret));
      return new PreparedVoiceLeaf(certificate,context,ed,ml.secretKey,publicKey,deviceSignature,leafSignature,certificateDer);
    }catch(error){ed.fill(0);ml.secretKey.fill(0);throw error;}
    finally{material?.secret.fill(0);material?.mlDsaSecret.fill(0);}
  }
  async accept(value:unknown):Promise<NativeMediaAnswer>{
    if(this.closed||this.answer)refuse();
    exact(value,['schema','client_leaf','server_leaf','client_dtls_sha256','server_dtls_sha256','server_certificate_der_hex']);
    const answer=structuredClone(value)as unknown as NativeMediaAnswer;
    if(answer.schema!=='annex-native-media-answer-v1'||answer.client_dtls_sha256!==this.offer.dtls_certificate_sha256)refuse();
    strictHex(answer.server_dtls_sha256,32);const serverDer=strictHex(answer.server_certificate_der_hex,answer.server_certificate_der_hex.length/2);
    if(!serverDer.length||serverDer.length>65536||bytesToHex(sha256(serverDer))!==answer.server_dtls_sha256)refuse();
    const authority=await currentDeviceAuthority(this.certificate.server_identity),head=authority.authority.checkpoints.at(-1)!;
    for(const [role,leaf]of [['client',answer.client_leaf],['server',answer.server_leaf]]as const){
      exact(leaf,['version','suite','purpose','scope','leaf_public_hex','leaf_id','issuer_key_id','authority_checkpoint_sha256','leaf_possession_hex','device_possession_hex','device_certificate','signature_hex']);
      leaf.scope=parseScope(leaf.scope);const expected={...this.context.scope,role,
        subject:role==='client'?this.certificate.pseudonym_id:this.certificate.server_identity,
        device_certificate_sha256:role==='client'?certificateDigest(this.certificate):null};
      if(leaf.version!==1||leaf.suite!=='ed25519+ml-dsa87'||leaf.purpose!=='annex-native-media'||JSON.stringify(scopeFields(leaf.scope))!==JSON.stringify(scopeFields(expected))
        ||leaf.issuer_key_id!==authority.issuer_key_id||leaf.authority_checkpoint_sha256!==authority.authority_checkpoint_sha256
        ||authority.trust_epoch!==this.context.scope.trust_epoch||authority.authority_checkpoint_sha256!==this.context.authority_checkpoint_sha256)refuse();
      const publicKey=strictHex(leaf.leaf_public_hex,2624),input=mediaLeafRequest(leaf.scope,publicKey);
      if(bytesToHex(sha256(publicKey))!==leaf.leaf_id||leaf.leaf_public_hex===head.issuer_public_hex
        ||!verifyDual(publicKey,input,strictHex(leaf.leaf_possession_hex,4691))
        ||!verifyDual(strictHex(head.issuer_public_hex,2624),leafBytes(leaf),strictHex(leaf.signature_hex,4691)))refuse();
      if(role==='client'){
        if(!leaf.device_certificate||certificateDigest(parseDeviceCertificate(leaf.device_certificate))!==certificateDigest(this.certificate)
          ||leaf.leaf_public_hex!==this.offer.public_hex||leaf.device_possession_hex!==this.offer.possession.device_signature_hex
          ||leaf.leaf_possession_hex!==this.offer.possession.leaf_signature_hex||!verifyDual(rawDevice(this.certificate),input,strictHex(leaf.device_possession_hex,4691)))refuse();
      }else if(leaf.device_certificate!==null||leaf.device_possession_hex!==null)refuse();
    }
    this.answer=answer;await this.renewLease();return answer;
  }
  async renewLease():Promise<void>{
    if(this.closed||!this.answer)refuse();this.lease?.close();this.lease=null;
    const authority=await currentDeviceAuthority(this.certificate.server_identity),head=authority.authority.checkpoints.at(-1)!;
    if(this.closed||head.revoked_certificates.includes(certificateDigest(this.certificate))||!head.accepted_epochs.includes(this.certificate.trust_epoch))refuse();
    const lease=await acquireDeviceAuthorityEffectLease(this.certificate.server_identity,{purpose:'annex-native-media',trustEpoch:this.context.scope.trust_epoch,checkpointSha256:this.context.authority_checkpoint_sha256});
    if(this.closed){lease.close();refuse();}this.lease=lease;this.current();
  }
  current():void{if(this.closed||!this.answer||!this.lease||Date.now()>=this.context.scope.expires_at*1000)refuse();this.lease.assertCurrent();}
  withCurrent<T>(effect:()=>T):T{this.current();return this.lease!.withCurrent(effect);}
  binding(facts:DtlsFacts,authenticationExporter:Uint8Array):Uint8Array{
    this.current();const answer=this.answer!;if(authenticationExporter.length!==64||bytesToHex(facts.clientCertificate)!==answer.client_dtls_sha256||bytesToHex(facts.serverCertificate)!==answer.server_dtls_sha256)refuse();
    const s=this.context.scope;return new Writer('ki.webrtc.authority.v1\0',1)
      .id('DTLS1.3/X25519MLKEM768').id('webrtc-peer-session').integer(1).field(strictHex(s.session_id,32)).id(s.tenant).id(s.audience)
      .field(strictHex(s.roster_sha512,64)).field(strictHex(s.media_manifest_sha512,64))
      .id(answer.client_leaf.issuer_key_id).id(answer.client_leaf.scope.subject).id(answer.server_leaf.issuer_key_id).id(answer.server_leaf.scope.subject)
      .integer(s.payload_epoch).integer(s.trust_epoch).field(facts.clientCertificate).field(facts.serverCertificate).field(sha512(authenticationExporter)).finish();
  }
  issueProof(binding:Uint8Array):Uint8Array{return this.withCurrent(()=>{
    const leaf=this.answer!.client_leaf,now=Math.floor(Date.now()/1000),expires=Math.min(now+300,leaf.scope.expires_at);
    const statement=new Writer('ki.webrtc.authority.v1\0',2).id('webrtc-hybrid-channel-possession').integer(1)
      .id(leaf.issuer_key_id).id(leaf.scope.subject).id(leaf.leaf_id+'/ed25519').id(leaf.leaf_id+'/ml-dsa-87')
      .id('Ed25519').id('ML-DSA-87').integer(1).integer(now).integer(expires).field(binding).finish();
    const ed=ed25519.sign(statement,this.edSecret),ml=ml_dsa87.sign(statement,this.mlSecret);
    return new Writer('ki.webrtc.authority.v1\0',3).field(statement).field(ed).field(ml).finish();
  });}
  verifyProof(binding:Uint8Array,wire:Uint8Array):void{this.withCurrent(()=>{
    const leaf=this.answer!.server_leaf,outer=new Reader(wire,3),statement=outer.field(16384),ed=outer.field(64),ml=outer.field(4627);outer.end();
    const input=new Reader(statement,2);if(input.id()!=='webrtc-hybrid-channel-possession'||input.integer()!==1||input.id()!==leaf.issuer_key_id
      ||input.id()!==leaf.scope.subject||input.id()!==leaf.leaf_id+'/ed25519'||input.id()!==leaf.leaf_id+'/ml-dsa-87'||input.id()!=='Ed25519'||input.id()!=='ML-DSA-87'||input.integer()!==2)refuse();
    const issued=input.integer(),expires=input.integer(),now=Math.floor(Date.now()/1000);
    if(issued>now||expires<=now||expires<=issued||expires-issued>300||issued<leaf.scope.not_before||expires>leaf.scope.expires_at
      ||!equal(input.field(16384),binding)||!verifyDual(strictHex(leaf.leaf_public_hex,2624),statement,concatBytes(ed,ml)))refuse();input.end();
  });}
  destroy():void{if(this.closed)return;this.closed=true;this.lease?.close();this.lease=null;this.edSecret.fill(0);this.mlSecret.fill(0);this.answer=null;}
}
