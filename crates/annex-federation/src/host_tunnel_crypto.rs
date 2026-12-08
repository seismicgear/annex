//! Current fixed-size host introduction and endpoint-only record encryption.
//! XWing requires ML-KEM-768 and contributory X25519; both host signatures cover
//! the identical complete introduction. Owner pins are never taken from a reply.
use base64::{engine::general_purpose::STANDARD,Engine};
use chacha20poly1305::{aead::{Aead,KeyInit,Payload},ChaCha20Poly1305,Nonce};
use hkdf::Hkdf;
use hpke::{kem::{Kem,XWingRejectNonContrib},Deserializable,Serializable};
use serde::{Deserialize,Serialize};
use sha2_11::{Digest,Sha256};
use zeroize::Zeroize;
use std::sync::Arc;
use crate::{host_checkpoint::{self as wire,HostCheckpoint,HostTrust},host_custody::{HostIdentity,HostConnectionAuthority,now}};
const DOMAIN:&[u8]=b"annex-host-introduction-v3";
const SIGNATURE_START:usize=42128;
const SIGNATURE_END:usize=46819;
const CHUNK:usize=32*1024;
const MAX_CHUNK:usize=48*1024;
const MAX_FRAME:usize=8*1024*1024;
type XWing=XWingRejectNonContrib;
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Packet{pub sequence:u64,pub data:String}
pub struct Cipher{
    outbound:[u8;32],inbound:[u8;32],transcript:[u8;32],sent:u64,received:u64,fragments:Vec<u8>,failed:bool,
    checkpoint:HostCheckpoint,connection:Option<HostConnectionAuthority>,
}
impl Drop for Cipher{
    fn drop(&mut self){self.outbound.zeroize();self.inbound.zeroize();self.fragments.zeroize();
        if let Some(connection)=&self.connection{connection.close();}}
}
fn decode(value:&str,length:usize)->Result<Vec<u8>,String>{
    if value.len()!=length.div_ceil(3)*4{return Err("Invalid fixed host introduction size".into());}
    let bytes=STANDARD.decode(value).map_err(|_|"Invalid host encoding")?;
    if bytes.len()!=length||STANDARD.encode(&bytes)!=value{return Err("Invalid host encoding".into());}Ok(bytes)
}
fn introduction(hello:&[u8],welcome:&[u8])->Vec<u8>{
    [DOMAIN,hello,&welcome[..SIGNATURE_START],&welcome[SIGNATURE_END..]].concat()
}
fn transcript(hello:&[u8],welcome:&[u8])->[u8;32]{Sha256::digest([DOMAIN,hello,welcome].concat()).into()}
impl Cipher{
    fn new(mut shared:[u8;32],transcript:[u8;32],host:bool,checkpoint:HostCheckpoint,connection:Option<HostConnectionAuthority>)->Result<Self,String>{
        if shared==[0;32]{return Err("Invalid hybrid shared secret".into());}
        let hk=Hkdf::<Sha256>::new(Some(&transcript),&shared);
        let mut c2h=[0u8;32];let mut h2c=[0u8;32];
        let result=(||{
            hk.expand(&[DOMAIN,b"/client-to-host"].concat(),&mut c2h).map_err(|_|"Invalid host key derivation")?;
            hk.expand(&[DOMAIN,b"/host-to-client"].concat(),&mut h2c).map_err(|_|"Invalid host key derivation")?;
            Ok::<(),String>(())
        })();shared.zeroize();result?;
        let (outbound,inbound)=if host{(h2c,c2h)}else{(c2h,h2c)};c2h.zeroize();h2c.zeroize();
        Ok(Self{outbound,inbound,transcript,sent:0,received:0,fragments:Vec::new(),failed:false,checkpoint,connection})
    }
    pub fn accept(identity:&Arc<HostIdentity>,hello:&str)->Result<(Self,String),String>{
        let hello=decode(hello,wire::HELLO_BYTES)?;
        wire::require_header(&hello,wire::HELLO_BYTES,1,1)?;
        let trust=identity.trust();
        if hello[16..48]!=wire::hex32(&trust.host_id)?||hello[48..80]!=wire::hex32(&trust.root_sha256)?
            ||wire::number(&hello,80)!=trust.epoch||hello[88..120]!=wire::hex32(&trust.checkpoint_sha256)?
            ||hello[1368..].iter().any(|x|*x!=0)||hello[120..152].iter().all(|x|*x==0){
            return Err("Host introduction does not match current owner authority".into());
        }
        identity.with_current(||{
            let public=<XWing as Kem>::PublicKey::from_bytes(&hello[152..1368]).map_err(|_|"Invalid XWing public key")?;
            let (shared,encapsulation)=XWing::encap(&public,None).map_err(|_|"XWing encapsulation failed")?;
            let mut welcome=vec![0u8;wire::WELCOME_BYTES];welcome[..16].copy_from_slice(&wire::header(2,2));
            welcome[16..40976].copy_from_slice(identity.checkpoint().bytes());
            getrandom_04::fill(&mut welcome[40976..41008]).map_err(|_|"System entropy unavailable")?;
            welcome[41008..SIGNATURE_START].copy_from_slice(encapsulation.to_bytes().as_slice());
            let signature=identity.sign_introduction(&introduction(&hello,&welcome))?;
            welcome[SIGNATURE_START..SIGNATURE_END].copy_from_slice(&signature);
            let mut secret=[0u8;32];secret.copy_from_slice(shared.0.as_slice());
            let connection=HostConnectionAuthority::admitted(identity.clone());
            let cipher=Self::new(secret,transcript(&hello,&welcome),true,identity.checkpoint().clone(),Some(connection))?;
            secret.zeroize();Ok((cipher,STANDARD.encode(&welcome)))
        })
    }
    pub fn host_checkpoint(&self)->HostCheckpoint{self.checkpoint.clone()}
    pub fn connection_authority(&self)->Result<HostConnectionAuthority,String>{
        self.check_current()?;self.connection.clone().ok_or_else(||"Only the accepting endpoint owns a forwarding capability".into())
    }
    pub fn check_current(&self)->Result<(),String>{
        if self.failed{return Err("Host connection is closed".into());}
        self.checkpoint.check_active(now()?)?;
        if let Some(connection)=&self.connection{connection.check_current()?;}Ok(())
    }
    fn nonce(sequence: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&sequence.to_be_bytes());
        nonce
    }

    pub fn seal(&mut self, value: &serde_json::Value) -> Result<Vec<Packet>, String> {
        self.check_current()?;
        let mut bytes = serde_json::to_vec(value).map_err(|_| "Invalid tunnel JSON")?;
        if bytes.len() > MAX_FRAME {
            return Err("Tunnel frame exceeds its limit".into());
        }
        let mut packets = Vec::new();
        for (index, chunk) in bytes.chunks(CHUNK).enumerate() {
            if self.sent > u32::MAX as u64 {
                self.failed = true;
                return Err("Tunnel key exhausted".into());
            }
            let mut padded = vec![0u8; (chunk.len() + 5).div_ceil(256) * 256];
            padded[0] = u8::from((index + 1) * CHUNK >= bytes.len());
            padded[1..5].copy_from_slice(&(chunk.len() as u32).to_be_bytes());
            padded[5..5 + chunk.len()].copy_from_slice(chunk);
            let sequence = self.sent;
            self.sent += 1;
            let nonce = Self::nonce(sequence);
            let aad = [self.transcript.as_slice(), nonce.as_slice()].concat();
            let sealed = ChaCha20Poly1305::new((&self.outbound).into())
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &padded,
                        aad: &aad,
                    },
                )
                .map_err(|_| "Tunnel encryption failed")?;
            padded.zeroize();
            packets.push(Packet {
                sequence,
                data: STANDARD.encode(sealed),
            });
        }
        bytes.zeroize();
        Ok(packets)
    }

    pub fn open(&mut self, packet: &Packet) -> Result<Option<serde_json::Value>, String> {
        let result = self.open_inner(packet);
        if result.is_err() {
            self.failed = true;
            self.fragments.zeroize();
        }
        result
    }

    fn open_inner(&mut self, packet: &Packet) -> Result<Option<serde_json::Value>, String> {
        self.check_current()?;
        if self.failed || packet.sequence != self.received || self.received > u32::MAX as u64 {
            return Err("Tunnel replay or missing packet".into());
        }
        let sealed = STANDARD
            .decode(&packet.data)
            .map_err(|_| "Invalid tunnel encoding")?;
        if sealed.len() < 272
            || sealed.len() > MAX_CHUNK + 272
            || STANDARD.encode(&sealed) != packet.data
        {
            return Err("Invalid tunnel packet length".into());
        }
        let nonce = Self::nonce(packet.sequence);
        let aad = [self.transcript.as_slice(), nonce.as_slice()].concat();
        let mut plain = ChaCha20Poly1305::new((&self.inbound).into())
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| "Tunnel authentication failed")?;
        let length = u32::from_be_bytes(
            plain[1..5]
                .try_into()
                .map_err(|_| "Invalid tunnel framing")?,
        ) as usize;
        if plain[0] > 1
            || length > MAX_CHUNK
            || length + 5 > plain.len()
            || plain.len() % 256 != 0
            || plain[length + 5..].iter().any(|b| *b != 0)
        {
            return Err("Invalid tunnel framing".into());
        }
        self.received += 1;
        if self.fragments.len() + length > MAX_FRAME {
            return Err("Tunnel reassembly exceeds its limit".into());
        }
        self.fragments.extend_from_slice(&plain[5..5 + length]);
        let last = plain[0] == 1;
        plain.zeroize();
        if !last {
            return Ok(None);
        }
        let value = serde_json::from_slice(&self.fragments).map_err(|_| "Invalid tunnel JSON");
        self.fragments.zeroize();
        self.fragments.clear();
        value.map(Some).map_err(Into::into)
    }
}


pub struct ClientHandshake{
    secret:<XWing as Kem>::PrivateKey,hello:Vec<u8>,trust:HostTrust,
}
impl ClientHandshake{
    pub fn new(trust:&HostTrust)->Result<Self,String>{
        wire::hex32(&trust.host_id)?;wire::hex32(&trust.root_sha256)?;wire::hex32(&trust.checkpoint_sha256)?;
        if trust.epoch==0{return Err("Host owner epoch must be positive".into());}
        let (secret,public)=XWing::gen_keypair();
        let mut hello=vec![0u8;wire::HELLO_BYTES];hello[..16].copy_from_slice(&wire::header(1,1));
        hello[16..48].copy_from_slice(&wire::hex32(&trust.host_id)?);hello[48..80].copy_from_slice(&wire::hex32(&trust.root_sha256)?);
        hello[80..88].copy_from_slice(&trust.epoch.to_be_bytes());hello[88..120].copy_from_slice(&wire::hex32(&trust.checkpoint_sha256)?);
        getrandom_04::fill(&mut hello[120..152]).map_err(|_|"System entropy unavailable")?;
        hello[152..1368].copy_from_slice(public.to_bytes().as_slice());Ok(Self{secret,hello,trust:trust.clone()})
    }
    pub fn hello(&self)->String{STANDARD.encode(&self.hello)}
    pub fn finish(self,welcome:&str)->Result<Cipher,String>{
        let bytes=decode(welcome,wire::WELCOME_BYTES)?;
        wire::require_header(&bytes,wire::WELCOME_BYTES,2,2)?;
        if bytes[SIGNATURE_END..].iter().any(|x|*x!=0)||bytes[40976..41008].iter().all(|x|*x==0){
            return Err("Invalid current host introduction".into());
        }
        let checkpoint=HostCheckpoint::verify(&bytes[16..40976],&self.trust,now()?)?;
        checkpoint.leaf.verify(&introduction(&self.hello,&bytes),&bytes[SIGNATURE_START..SIGNATURE_END]).map_err(|_|"Both current host signatures are required")?;
        let encapsulation=<XWing as Kem>::EncappedKey::from_bytes(&bytes[41008..SIGNATURE_START]).map_err(|_|"Invalid XWing encapsulation")?;
        let shared=XWing::decap(&self.secret,None,&encapsulation).map_err(|_|"Hybrid host key establishment failed")?;
        let mut secret=[0u8;32];secret.copy_from_slice(shared.0.as_slice());
        let result=Cipher::new(secret,transcript(&self.hello,&bytes),false,checkpoint,None);
        secret.zeroize();result
    }
}

// Original v2 fixtures retain their original meaning under the explicit
// migration-only source feature. They are never a current handshake fallback.
#[cfg(all(test,feature="legacy-host-v2-migration"))]
#[path="host_tunnel_legacy.rs"]
mod legacy;
