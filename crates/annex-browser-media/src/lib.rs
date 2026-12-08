//! Browser binding of the same maintained SFrame/SRTP providers as native RTC.
//! The dedicated worker creates this state only after the canonical native DTLS
//! facts, bilateral leaf possession and ACK have admitted both exporters.
use serde::Deserialize;
use sha2::{Digest,Sha512};
use sframe::{CipherSuite,frame::{EncryptedFrameView,MediaFrameView,MonotonicCounter},
    frame::validation::{ReplayAttackProtection,Tolerance},header::SframeHeader,key::{DecryptionKey,EncryptionKey}};
use srtp::{context::Context,protection_profile::ProtectionProfile,
    option::{srtp_replay_protection,srtcp_replay_protection}};
use std::collections::{BTreeMap,BTreeSet};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;
const MAX_FRAME:usize=16*1024*1024;
const MAX_DATA:usize=65536;
const SUITE:CipherSuite=CipherSuite::AesGcm256Sha512;
const PROFILE:&[u8]=b"draft-ietf-avtcore-rtp-sframe-03";
type Result<T>=std::result::Result<T,JsValue>;
fn refused()->JsValue{JsValue::from_str("native media provider refused")}
fn field(out:&mut Vec<u8>,bytes:&[u8]){out.extend_from_slice(&(bytes.len()as u32).to_be_bytes());out.extend_from_slice(bytes);}

#[derive(Clone,Deserialize,PartialEq,Eq,PartialOrd,Ord)]
#[serde(deny_unknown_fields)]
struct Entry {sender:u8,stream_id:String,track_id:String,ssrc:u32,codec:String,mode:u8}
fn plan(json:&str)->Result<(Vec<Entry>,[u8;64])>{
    if json.len()>131072{return Err(refused());}
    let mut entries:Vec<Entry>=serde_json::from_str(json).map_err(|_|refused())?;
    if entries.len()>256{return Err(refused());}
    let mut seen=BTreeSet::new();
    for value in &mut entries {
        if value.sender>1||value.mode>1||!seen.insert((value.sender,value.ssrc))
            ||[(&value.stream_id,256),(&value.track_id,256),(&value.codec,128)].iter().any(|(v,max)|v.is_empty()||v.len()> *max||v.chars().any(char::is_control))
            ||!value.codec.is_ascii()||!value.codec.contains('/') {return Err(refused());}
        value.codec.make_ascii_lowercase();
    }
    entries.sort();let mut canonical=b"KI WebRTC media protection plan v1\0".to_vec();
    field(&mut canonical,PROFILE);canonical.extend_from_slice(&5u16.to_be_bytes());canonical.extend_from_slice(&(entries.len()as u32).to_be_bytes());
    for entry in &entries {canonical.push(entry.sender);field(&mut canonical,entry.stream_id.as_bytes());field(&mut canonical,entry.track_id.as_bytes());canonical.extend_from_slice(&entry.ssrc.to_be_bytes());field(&mut canonical,entry.codec.as_bytes());canonical.push(entry.mode);}
    Ok((entries,Sha512::digest(canonical).into()))
}
struct Send {key:EncryptionKey,counter:MonotonicCounter,bytes:u64}
struct Receive {key:DecryptionKey,replay:ReplayAttackProtection,bytes:u64}
struct State {
    client:bool,epoch:u64,trust:u64,binding:Vec<u8>,plan:Vec<Entry>,plan_sha512:[u8;64],
    send_base:Zeroizing<[u8;32]>,receive_base:Zeroizing<[u8;32]>,send:BTreeMap<u64,Send>,receive:BTreeMap<u64,Receive>,
    local_srtp:Context,remote_srtp:Context,
}
#[wasm_bindgen]
pub struct BrowserMedia {state:Option<State>}
#[wasm_bindgen]
pub fn descriptor()->String{
    serde_json::json!({"schema":"annex-browser-media-provider-v1","sframe":"2.1.0","sframe_suite":5,
        "srtp":"rtc-srtp-0.20.0-beta.2","srtp_profile":8,"rtp_profile":"draft-ietf-avtcore-rtp-sframe-03",
        "dtls_protocol":65276,"group":4588,"cipher":4866,"max_frame":MAX_FRAME,"max_data":MAX_DATA}).to_string()
}
#[wasm_bindgen]
impl BrowserMedia {
    #[wasm_bindgen(constructor)]
    pub fn new(binding:&[u8],payload_exporter:&[u8],srtp_exporter:&[u8],client:bool,payload_epoch:u64,trust_epoch:u64,media_plan_json:&str)->Result<BrowserMedia>{
        if binding.is_empty()||binding.len()>4096||payload_exporter.len()!=64||srtp_exporter.len()!=88||payload_epoch==0||trust_epoch==0
            ||payload_exporter.iter().all(|b|*b==0)||srtp_exporter.iter().all(|b|*b==0){return Err(refused());}
        let (entries,digest)=plan(media_plan_json)?;
        let mut send_base=Zeroizing::new([0;32]);let mut receive_base=Zeroizing::new([0;32]);
        let (local,remote,local_salt,remote_salt)=if client{send_base.copy_from_slice(&payload_exporter[..32]);receive_base.copy_from_slice(&payload_exporter[32..]);
            (&srtp_exporter[..32],&srtp_exporter[32..64],&srtp_exporter[64..76],&srtp_exporter[76..88])}
            else{send_base.copy_from_slice(&payload_exporter[32..]);receive_base.copy_from_slice(&payload_exporter[..32]);
            (&srtp_exporter[32..64],&srtp_exporter[..32],&srtp_exporter[76..88],&srtp_exporter[64..76])};
        Ok(BrowserMedia{state:Some(State{client,epoch:payload_epoch,trust:trust_epoch,binding:binding.to_vec(),plan:entries,plan_sha512:digest,
            send_base,receive_base,send:BTreeMap::new(),receive:BTreeMap::new(),
            local_srtp:Context::new(local,local_salt,ProtectionProfile::AeadAes256Gcm,None,None).map_err(|_|refused())?,
            remote_srtp:Context::new(remote,remote_salt,ProtectionProfile::AeadAes256Gcm,Some(srtp_replay_protection(4096)),Some(srtcp_replay_protection(4096))).map_err(|_|refused())?})})
    }
    #[wasm_bindgen(js_name=planDigest)] pub fn plan_digest(&self)->Result<Vec<u8>>{Ok(self.state.as_ref().ok_or_else(refused)?.plan_sha512.to_vec())}
    #[wasm_bindgen(js_name=sealData)] pub fn seal_data(&mut self,stream:u16,is_string:bool,bytes:&[u8])->Result<Vec<u8>>{
        if bytes.len()>MAX_DATA||is_string&&std::str::from_utf8(bytes).is_err(){return Err(refused());}
        let state=self.state.as_mut().ok_or_else(refused)?;let sender=u8::from(!state.client);
        let mut metadata=common(state);metadata.extend_from_slice(&[2,sender]);metadata.extend_from_slice(&stream.to_be_bytes());
        let mut plaintext=Zeroizing::new(Vec::with_capacity(bytes.len()+1));plaintext.push(u8::from(is_string));plaintext.extend_from_slice(bytes);
        seal(state,0x1_0000_0000|u64::from(stream),&metadata,&plaintext,true)
    }
    /// Returns authenticated kind (0/1) followed by plaintext, inside the worker.
    #[wasm_bindgen(js_name=openData)] pub fn open_data(&mut self,stream:u16,bytes:&[u8])->Result<Vec<u8>>{
        if bytes.len()>MAX_DATA+34{return Err(refused());}
        let state=self.state.as_mut().ok_or_else(refused)?;let sender=u8::from(state.client);
        let mut metadata=common(state);metadata.extend_from_slice(&[2,sender]);metadata.extend_from_slice(&stream.to_be_bytes());
        let plaintext=open(state,0x1_0000_0000|u64::from(stream),&metadata,bytes,true)?;
        if plaintext.is_empty()||plaintext.len()>MAX_DATA+1||plaintext[0]>1||plaintext[0]==1&&std::str::from_utf8(&plaintext[1..]).is_err(){return Err(refused());}Ok(plaintext)
    }
    #[wasm_bindgen(js_name=sealFrame)] pub fn seal_frame(&mut self,ssrc:u32,bytes:&[u8])->Result<Vec<u8>>{self.media(true,ssrc,0,bytes)}
    #[wasm_bindgen(js_name=openFrame)] pub fn open_frame(&mut self,ssrc:u32,bytes:&[u8])->Result<Vec<u8>>{self.media(false,ssrc,0,bytes)}
    #[wasm_bindgen(js_name=sealRtpPayload)] pub fn seal_rtp_payload(&mut self,ssrc:u32,bytes:&[u8])->Result<Vec<u8>>{self.media(true,ssrc,1,bytes)}
    #[wasm_bindgen(js_name=openRtpPayload)] pub fn open_rtp_payload(&mut self,ssrc:u32,bytes:&[u8])->Result<Vec<u8>>{self.media(false,ssrc,1,bytes)}
    #[wasm_bindgen(js_name=protectRtp)] pub fn protect_rtp(&mut self,bytes:&[u8])->Result<Vec<u8>>{
        if bytes.len()<12||bytes.len()>1184{return Err(refused());}let state=self.state.as_mut().ok_or_else(refused)?;
        let ssrc=u32::from_be_bytes(bytes[8..12].try_into().map_err(|_|refused())?);
        if !state.plan.iter().any(|e|e.sender==u8::from(!state.client)&&e.ssrc==ssrc){return Err(refused());}
        Ok(state.local_srtp.encrypt_rtp(bytes).map_err(|_|refused())?.to_vec())
    }
    #[wasm_bindgen(js_name=unprotectRtp)] pub fn unprotect_rtp(&mut self,bytes:&[u8])->Result<Vec<u8>>{
        if bytes.len()<28||bytes.len()>1200{return Err(refused());}let state=self.state.as_mut().ok_or_else(refused)?;
        let ssrc=u32::from_be_bytes(bytes[8..12].try_into().map_err(|_|refused())?);
        if !state.plan.iter().any(|e|e.sender==u8::from(state.client)&&e.ssrc==ssrc){return Err(refused());}
        Ok(state.remote_srtp.decrypt_rtp(bytes).map_err(|_|refused())?.to_vec())
    }
    #[wasm_bindgen(js_name=protectRtcp)] pub fn protect_rtcp(&mut self,bytes:&[u8])->Result<Vec<u8>>{
        if bytes.len()<8||bytes.len()>1180||!shared::util::is_rtcp(bytes){return Err(refused());}
        Ok(self.state.as_mut().ok_or_else(refused)?.local_srtp.encrypt_rtcp(bytes).map_err(|_|refused())?.to_vec())
    }
    #[wasm_bindgen(js_name=unprotectRtcp)] pub fn unprotect_rtcp(&mut self,bytes:&[u8])->Result<Vec<u8>>{
        if bytes.len()<28||bytes.len()>1200||!shared::util::is_rtcp(bytes){return Err(refused());}
        Ok(self.state.as_mut().ok_or_else(refused)?.remote_srtp.decrypt_rtcp(bytes).map_err(|_|refused())?.to_vec())
    }
    pub fn destroy(&mut self){self.state=None;}
}
impl BrowserMedia {
    fn media(&mut self,sending:bool,ssrc:u32,mode:u8,bytes:&[u8])->Result<Vec<u8>>{
        if bytes.len()>MAX_FRAME+if sending{0}else{33}{return Err(refused());}
        let state=self.state.as_mut().ok_or_else(refused)?;let sender=u8::from(state.client!=sending);
        let (index,entry)=state.plan.iter().enumerate().find(|(_,e)|e.sender==sender&&e.ssrc==ssrc&&e.mode==mode).ok_or_else(refused)?;
        let kid=1+index as u64;let mut context=vec![sender,mode];field(&mut context,PROFILE);
        field(&mut context,entry.stream_id.as_bytes());field(&mut context,entry.track_id.as_bytes());context.extend_from_slice(&ssrc.to_be_bytes());field(&mut context,entry.codec.as_bytes());
        let mut metadata=common(state);metadata.push(1);field(&mut metadata,&context);
        if sending{seal(state,kid,&metadata,bytes,false)}else{open(state,kid,&metadata,bytes,false)}
    }
}
fn common(state:&State)->Vec<u8>{let mut bytes=b"KI WebRTC SFrame metadata v1\0".to_vec();bytes.extend_from_slice(&5u16.to_be_bytes());bytes.extend_from_slice(&state.epoch.to_be_bytes());bytes.extend_from_slice(&state.trust.to_be_bytes());field(&mut bytes,&state.binding);bytes}
fn seal(state:&mut State,kid:u64,metadata:&[u8],bytes:&[u8],data:bool)->Result<Vec<u8>>{
    if !state.send.contains_key(&kid){if state.send.len()>=512{return Err(refused());}state.send.insert(kid,Send{key:EncryptionKey::derive_from(SUITE,kid,&state.send_base[..]).map_err(|_|refused())?,counter:MonotonicCounter::new(if data{65535}else{(1<<24)-1}),bytes:0});}
    let context=state.send.get_mut(&kid).ok_or_else(refused)?;
    if context.bytes.saturating_add(bytes.len()as u64)>1<<36||context.counter.is_exhausted(){return Err(refused());}
    let frame=MediaFrameView::try_with_meta_data(&mut context.counter,bytes,metadata).map_err(|_|refused())?;
    let mut output=Zeroizing::new(Vec::new());
    let encrypted=frame.encrypt_into(&context.key,&mut*output).map_err(|_|refused())?;
    let result=encrypted.sframe_cipher_text().to_vec();context.bytes+=bytes.len()as u64;Ok(result)
}
fn open(state:&mut State,kid:u64,metadata:&[u8],bytes:&[u8],data:bool)->Result<Vec<u8>>{
    let header=SframeHeader::deserialize(bytes).map_err(|_|refused())?;
    let canonical=SframeHeader::new(header.key_id(),header.counter());let mut encoded=[0u8;17];
    canonical.serialize(&mut encoded[..canonical.len()]).map_err(|_|refused())?;
    if header.key_id()!=kid||header.len()!=canonical.len()||bytes.get(..canonical.len())!=Some(&encoded[..canonical.len()])
        ||header.counter()>if data{65535}else{(1<<24)-1}{return Err(refused());}
    if !state.receive.contains_key(&kid){if state.receive.len()>=512{return Err(refused());}
        let tolerance=Tolerance::try_new(if data{65536}else{4096}).map_err(|_|refused())?;
        state.receive.insert(kid,Receive{key:DecryptionKey::derive_from(SUITE,kid,&state.receive_base[..]).map_err(|_|refused())?,replay:ReplayAttackProtection::new(kid,tolerance),bytes:0});}
    let context=state.receive.get_mut(&kid).ok_or_else(refused)?;
    if context.bytes.saturating_add(bytes.len()as u64)>(1<<36)+33{return Err(refused());}
    let frame=EncryptedFrameView::try_with_meta_data(bytes,metadata).map_err(|_|refused())?;
    let mut output=Zeroizing::new(Vec::new());
    let plaintext=frame.validated_decrypt_into(&context.key,&mut*output,&mut context.replay).map_err(|_|refused())?;
    let result=plaintext.payload().to_vec();context.bytes+=result.len()as u64;Ok(result)
}
