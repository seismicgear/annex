//! A ciphertext carrier for the canonical native DTLS, bilateral peer proof,
//! SFrame and SRTP providers. The outer channel never supplies peer authority.
use super::authority::{AuthorityProvider, PeerAuthenticator, PeerRole};
use super::engine::{authority_error, EngineAuthenticator};
use super::payload::{PayloadSession, MediaProtectionPlan, MediaProtection, MediaSender,
    MediaProtectionEntry, RtpFrameReassembler, DATA_OVERHEAD, MAX_FRAME_BYTES};
use crate::error::{Error, Result};
use bytes::Bytes;
use openssl::{asn1::Asn1Time, bn::{BigNum, MsbOption}, hash::MessageDigest,
    pkey::PKey, x509::{X509, X509NameBuilder}};
use rtc::dtls::native::NativeIdentity;
use rtc::peer_connection::record_transport::{NativeRecordTransport, RecordIoAuthority, RecordMedia};
use std::{collections::{BTreeMap, VecDeque}, sync::{Arc, Mutex}, time::{Duration, Instant}};
use zeroize::Zeroizing;

pub const CARRIER_LABEL: &str = "annex-protected-records-v1";
pub const MAX_DATA_BYTES: usize = 65_536;
pub const DATA_FRAGMENT_HEADER: usize = 18;
pub const DATA_FRAGMENT_BYTES: usize = 1074;
pub const FRAME_FRAGMENT_BYTES: usize = 1171;
const MAX_PENDING: usize = 256;
const MAX_PENDING_BYTES: usize = 32 * 1024 * 1024;
const MAX_STREAMS: usize = 256;
fn refused() -> Error { Error::Other("protected record admission refused".into()) }

/// Volatile transport key. It is distinct from every enrolled signing key.
#[derive(Clone)]
pub struct RecordIdentity { native: Arc<NativeIdentity>, certificate: Arc<Vec<u8>>, fingerprint: [u8;32] }
impl RecordIdentity {
    pub fn generate() -> Result<Self> {
        let _provider = AuthorityProvider::new().map_err(authority_error)?;
        let key = PKey::generate_ed25519().map_err(|_| refused())?;
        let mut name = X509NameBuilder::new().map_err(|_| refused())?;
        name.append_entry_by_text("CN", "Annex native ephemeral transport").map_err(|_| refused())?;
        let name = name.build();
        let mut certificate = X509::builder().map_err(|_| refused())?;
        certificate.set_version(2).map_err(|_| refused())?;
        let mut serial = BigNum::new().map_err(|_| refused())?;
        serial.rand(128, MsbOption::MAYBE_ZERO, false).map_err(|_| refused())?;
        let serial = serial.to_asn1_integer().map_err(|_| refused())?;
        certificate.set_serial_number(&serial).map_err(|_| refused())?;
        certificate.set_subject_name(&name).map_err(|_| refused())?;
        certificate.set_issuer_name(&name).map_err(|_| refused())?;
        certificate.set_pubkey(&key).map_err(|_| refused())?;
        let before = Asn1Time::days_from_now(0).map_err(|_| refused())?;
        let after = Asn1Time::days_from_now(1).map_err(|_| refused())?;
        certificate.set_not_before(&before).map_err(|_| refused())?;
        certificate.set_not_after(&after).map_err(|_| refused())?;
        certificate.sign(&key, MessageDigest::null()).map_err(|_| refused())?;
        let der = certificate.build().to_der().map_err(|_| refused())?;
        let private = Zeroizing::new(key.private_key_to_pkcs8().map_err(|_| refused())?);
        Self::from_der(der, &private)
    }
    pub fn from_der(certificate: Vec<u8>, private_key: &[u8]) -> Result<Self> {
        if certificate.is_empty() || certificate.len() > 65_536 || private_key.len() > 16_384 { return Err(refused()); }
        let native = NativeIdentity::from_der(&[certificate.clone()], private_key)?;
        let fingerprint = openssl::sha::sha256(&certificate);
        Ok(Self { native: Arc::new(native), certificate: Arc::new(certificate), fingerprint })
    }
    pub fn certificate_der(&self) -> &[u8] { &self.certificate }
    pub fn fingerprint(&self) -> [u8;32] { self.fingerprint }
}

/// A source privacy/membership lease additional to the current peer authority.
/// A callback must be synchronous and cannot reenter this session or its
/// authority. This is retained on each deferred fragment, not just encoding.
pub trait RecordSourceFence: Send + Sync {
    fn with_current(&self, effect: &mut dyn FnMut() -> Result<()>) -> Result<()>;
}
struct IoAuthority { payload: PayloadSession, authority: Arc<PeerAuthenticator>, generation: u64 }
impl RecordIoAuthority for IoAuthority {
    fn with_current(&self, authenticated: bool, effect: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        if authenticated { self.payload.with_authorized_generation(self.generation, effect)? }
        else { self.payload.with_enrolled_generation(self.generation, &self.authority, effect)? }
    }
}
struct Cancellation { canceled: bool, data: Option<(u16,u64)> }
struct Ticket {
    state: Mutex<Cancellation>, cancellations: Arc<Mutex<VecDeque<(u16,u64)>>>,
    source: Option<Arc<dyn RecordSourceFence>>, source_receipt: Option<RecordReceipt>, payload: PayloadSession,
}
impl Ticket {
    fn cancel(&self) {
        let mut overflow = false;
        let mut state = match self.state.lock() { Ok(value)=>value, Err(value)=>value.into_inner() };
        if state.canceled { return; } state.canceled = true;
        if let Some(id) = state.data {
            let mut queue = match self.cancellations.lock() { Ok(value)=>value,Err(value)=>value.into_inner() };
            if queue.len() >= MAX_PENDING { overflow = true; } else { queue.push_back(id); }
        }
        drop(state);
        if overflow { self.payload.shutdown(); }
    }
    fn canceled(&self) -> bool { self.state.lock().map(|state| state.canceled).unwrap_or(true) }
}
#[derive(Clone)]
pub struct RecordSend { ticket: Arc<Ticket> }
impl RecordSend { pub fn cancel(&self) { self.ticket.cancel(); } }

/// Ciphertext and the exact generation that authorized it. The callback is the
/// actual synchronous carrier handoff/poll. It must not call back into the peer.
pub struct RecordDelivery {
    bytes: Vec<u8>, payload: PayloadSession, authority: Arc<PeerAuthenticator>,
    generation: u64, authenticated: bool, ticket: Option<Arc<Ticket>>,
}
impl RecordDelivery {
    pub fn with_current<T>(&self, effect: impl FnOnce(&[u8]) -> T) -> Result<T> {
        if let Some(source) = self.ticket.as_ref().and_then(|ticket|ticket.source_receipt.as_ref()) {
            source.with_delivery(self,effect)
        } else { self.with_direct_current(effect) }
    }
    fn with_ticket<T>(&self,effect:impl FnOnce(&[u8])->T)->Result<T> {
        let ticket_guard = self.ticket.as_ref().map(|ticket| ticket.state.lock().map_err(|_| refused())).transpose()?;
        if ticket_guard.as_ref().is_some_and(|state| state.canceled) { return Err(refused()); }
        let mut effect = Some(effect); let mut result = None;
        let mut call = || { result = Some(effect.take().ok_or_else(refused)?(&self.bytes)); Ok(()) };
        if let Some(source) = self.ticket.as_ref().and_then(|ticket| ticket.source.as_ref()) { source.with_current(&mut call)?; }
        else { call()?; }
        result.ok_or_else(refused)
    }
    fn with_direct_current<T>(&self,effect:impl FnOnce(&[u8])->T)->Result<T> {
        let run = || -> Result<T> {
            self.with_ticket(effect)
        };
        if self.authenticated { self.payload.with_authorized_generation(self.generation, run)? }
        else { self.payload.with_enrolled_generation(self.generation, &self.authority, run)? }
    }
    pub fn cancel(&self) { if let Some(ticket) = &self.ticket { ticket.cancel(); } }
    pub fn canceled(&self) -> bool { self.ticket.as_ref().is_some_and(|ticket| ticket.canceled()) }
}

pub enum RecordMessage {
    Data { stream: u16, is_string: bool, bytes: Bytes },
    Frame { ssrc: u32, payload_type: u8, timestamp: u32, bytes: Bytes },
    Rtp(rtc::rtp::Packet),
    Rtcp(Bytes),
}
/// Plaintext may be used only under this retained generation. Cloning a receipt
/// retains the capability; it does not extend the authority or its expiry.
#[derive(Clone)]
pub struct RecordReceipt { message: Arc<RecordMessage>, payload: PayloadSession, generation: u64 }
impl RecordReceipt {
    pub fn with_current<T>(&self, effect: impl FnOnce(&RecordMessage) -> T) -> Result<T> {
        self.payload.with_authorized_generation(self.generation, || effect(&self.message))
    }
    pub fn authorizes_delivery(&self, delivery: &RecordDelivery) -> bool {
        delivery.authenticated && self.generation == delivery.generation && self.payload.same_slot(&delivery.payload)
    }
    /// Same-session delivery uses one lease. A relay between distinct sessions
    /// acquires their immutable slots in the same total order in both directions.
    pub fn with_delivery<T>(&self, delivery: &RecordDelivery, effect: impl FnOnce(&[u8]) -> T) -> Result<T> {
        if !delivery.authenticated { return Err(refused()); }
        if self.authorizes_delivery(delivery) { return self.with_current(|_|delivery.with_ticket(effect))?; }
        if self.payload.same_slot(&delivery.payload) {return Err(refused());}
        if self.payload.slot_order()<delivery.payload.slot_order() {
            self.with_current(|_|delivery.with_direct_current(effect))?
        } else {delivery.with_direct_current(|bytes|self.with_current(|_|effect(bytes)))?}
    }
}

enum Pending {
    Data {stream:u16,id:u64,bytes:Bytes,offset:usize,ticket:Arc<Ticket>},
    Frame {ssrc:u32,payload_type:u8,timestamp:u32,bytes:Bytes,offset:usize,ticket:Arc<Ticket>},
    Rtp {packet:rtc::rtp::Packet,ticket:Arc<Ticket>},
    Rtcp {bytes:Bytes,ticket:Arc<Ticket>},
}
impl Pending {
    fn length(&self)->usize {match self {Self::Data{bytes,..}|Self::Frame{bytes,..}|Self::Rtcp{bytes,..}=>bytes.len(),Self::Rtp{packet,..}=>packet.payload.len()+128}}
    fn ticket(&self)->&Arc<Ticket> {match self {Self::Data{ticket,..}|Self::Frame{ticket,..}|Self::Rtp{ticket,..}|Self::Rtcp{ticket,..}=>ticket}}
}
struct Incoming { id:u64,total:usize,bytes:Vec<u8>,created:Instant }
struct Driver {
    core: NativeRecordTransport, pending:VecDeque<Pending>, pending_bytes:usize,
    output_ticket:Option<Arc<Ticket>>, next_send:BTreeMap<u16,u64>, next_receive:BTreeMap<u16,u64>,
    incoming:BTreeMap<u16,Incoming>, incoming_bytes:usize, frames:RtpFrameReassembler,
    sequence:BTreeMap<u32,u16>, receipts:VecDeque<RecordReceipt>, receipt_bytes:usize,
}
struct Session {
    driver:Mutex<Driver>, payload:PayloadSession, authority:Arc<PeerAuthenticator>,
    generation:u64, plan:MediaProtectionPlan, cancellations:Arc<Mutex<VecDeque<(u16,u64)>>>,
    handshake_deadline:Instant,
}
impl Drop for Session {fn drop(&mut self){self.payload.shutdown();if let Ok(driver)=self.driver.get_mut(){driver.core.close(Instant::now());}}}
#[derive(Clone)]
pub struct ProtectedRecordSession { inner:Arc<Session> }
impl ProtectedRecordSession {
    pub fn new(identity:&RecordIdentity,peer_fingerprint:[u8;32],authority:Arc<PeerAuthenticator>,plan:MediaProtectionPlan)->Result<Self> {
        if peer_fingerprint.iter().all(|byte|*byte==0) || authority.expected().media_manifest_sha512!=plan.digest() {return Err(refused());}
        let client=authority.local_role()==PeerRole::Client;
        let payload=PayloadSession::pending_with_plan(plan.clone(),client);
        let generation=payload.generation()?;
        let engine=Arc::new(EngineAuthenticator::new(authority.clone(),payload.clone())?);
        let io=Arc::new(IoAuthority{payload:payload.clone(),authority:authority.clone(),generation});
        let core=NativeRecordTransport::new(&identity.native,client,peer_fingerprint,engine,io,Instant::now())?;
        Ok(Self{inner:Arc::new(Session{driver:Mutex::new(Driver{core,pending:VecDeque::new(),pending_bytes:0,
            output_ticket:None,next_send:BTreeMap::new(),next_receive:BTreeMap::new(),incoming:BTreeMap::new(),incoming_bytes:0,
            frames:RtpFrameReassembler::default(),sequence:BTreeMap::new(),receipts:VecDeque::new(),receipt_bytes:0}),
            payload,authority,generation,plan,cancellations:Arc::new(Mutex::new(VecDeque::new())),handshake_deadline:Instant::now()+Duration::from_secs(10)})})
    }
    pub fn current(&self)->Result<()> {self.inner.payload.authorize_generation(self.inner.generation)}
    pub fn admitted(&self)->bool {self.current().is_ok()}
    pub fn timeout(&self)->Option<Instant> {
        let driver=self.inner.driver.lock().ok()?;
        driver.core.timeout().into_iter()
            .chain((!driver.core.is_ready()).then_some(self.inner.handshake_deadline))
            .chain(driver.incoming.values().map(|value|value.created+Duration::from_secs(5))).min()
    }
    pub fn close(&self) {
        // Driver -> payload is the same order as every native operation. The
        // current-effect callbacks cannot reenter this method.
        let mut driver=match self.inner.driver.lock(){Ok(value)=>value,Err(value)=>value.into_inner()};
        self.inner.payload.shutdown();driver.core.close(Instant::now());
        driver.pending.clear();driver.receipts.clear();driver.incoming.clear();
        driver.pending_bytes=0;driver.receipt_bytes=0;driver.incoming_bytes=0;driver.output_ticket=None;
    }
    pub fn receive(&self,datagram:&[u8],now:Instant)->Result<()> {
        let result=(||{let mut driver=self.inner.driver.lock().map_err(|_|refused())?;if !driver.core.is_ready()&&now>=self.inner.handshake_deadline{return Err(refused());}driver.core.receive(datagram,now)?;self.collect(&mut driver)})();
        if result.is_err(){self.close();}result
    }
    pub fn tick(&self,now:Instant)->Result<()> {
        let result=(||{let mut driver=self.inner.driver.lock().map_err(|_|refused())?;if !driver.core.is_ready()&&now>=self.inner.handshake_deadline{return Err(refused());}driver.core.advance(now)?;self.collect(&mut driver)})();
        if result.is_err(){self.close();}result
    }
    fn ticket(&self,data:Option<(u16,u64)>,source:Option<Arc<dyn RecordSourceFence>>,source_receipt:Option<RecordReceipt>)->Arc<Ticket> {
        Arc::new(Ticket{state:Mutex::new(Cancellation{canceled:false,data}),cancellations:self.inner.cancellations.clone(),source,source_receipt,payload:self.inner.payload.clone()})
    }
    fn enqueue(&self,driver:&mut Driver,pending:Pending)->Result<RecordSend> {
        if driver.pending.len()>=MAX_PENDING || driver.pending_bytes+pending.length()>MAX_PENDING_BYTES {return Err(refused());}
        let ticket=pending.ticket().clone();driver.pending_bytes+=pending.length();driver.pending.push_back(pending);Ok(RecordSend{ticket})
    }
    pub fn send_data(&self,stream:u16,is_string:bool,bytes:&[u8])->Result<RecordSend> {self.send_data_with_fence(stream,is_string,bytes,None)}
    pub fn send_data_with_fence(&self,stream:u16,is_string:bool,bytes:&[u8],source:Option<Arc<dyn RecordSourceFence>>)->Result<RecordSend> {
        self.send_data_inner(stream,is_string,bytes,source,None)
    }
    pub fn send_data_from(&self,receipt:&RecordReceipt,stream:u16,is_string:bool,bytes:&[u8],source:Option<Arc<dyn RecordSourceFence>>)->Result<RecordSend> {
        receipt.with_current(|_|())?;self.send_data_inner(stream,is_string,bytes,source,Some(receipt.clone()))
    }
    fn send_data_inner(&self,stream:u16,is_string:bool,bytes:&[u8],source:Option<Arc<dyn RecordSourceFence>>,receipt:Option<RecordReceipt>)->Result<RecordSend> {
        let mut driver=self.inner.driver.lock().map_err(|_|refused())?;
        if bytes.len()>MAX_DATA_BYTES || driver.pending.len()>=MAX_PENDING || driver.pending_bytes+bytes.len()+DATA_OVERHEAD>MAX_PENDING_BYTES
            || !driver.next_send.contains_key(&stream)&&driver.next_send.len()>=MAX_STREAMS {return Err(refused());}
        let id=*driver.next_send.get(&stream).unwrap_or(&0);
        let next=id.checked_add(1).ok_or_else(refused)?;
        let ciphertext=self.inner.payload.seal_data_for_generation(self.inner.generation,stream,is_string,bytes,MAX_DATA_BYTES)?.freeze();
        let ticket=self.ticket(Some((stream,id)),source,receipt);
        let result=self.enqueue(&mut driver,Pending::Data{stream,id,bytes:ciphertext,offset:0,ticket})?;
        driver.next_send.insert(stream,next);Ok(result)
    }
    fn local_media(&self,ssrc:u32)->Result<MediaProtectionEntry> {
        let sender=if self.inner.authority.local_role()==PeerRole::Client{MediaSender::Client}else{MediaSender::Server};
        self.inner.plan.entries().iter().find(|entry|entry.sender==sender&&entry.ssrc==ssrc).cloned().ok_or_else(refused)
    }
    pub fn send_frame(&self,ssrc:u32,payload_type:u8,timestamp:u32,bytes:&[u8])->Result<RecordSend> {self.send_frame_with_fence(ssrc,payload_type,timestamp,bytes,None)}
    pub fn send_frame_with_fence(&self,ssrc:u32,payload_type:u8,timestamp:u32,bytes:&[u8],source:Option<Arc<dyn RecordSourceFence>>)->Result<RecordSend> {
        self.send_frame_inner(ssrc,payload_type,timestamp,bytes,source,None)
    }
    pub fn send_frame_from(&self,receipt:&RecordReceipt,ssrc:u32,payload_type:u8,timestamp:u32,bytes:&[u8],source:Option<Arc<dyn RecordSourceFence>>)->Result<RecordSend> {
        receipt.with_current(|_|())?;self.send_frame_inner(ssrc,payload_type,timestamp,bytes,source,Some(receipt.clone()))
    }
    fn send_frame_inner(&self,ssrc:u32,payload_type:u8,timestamp:u32,bytes:&[u8],source:Option<Arc<dyn RecordSourceFence>>,receipt:Option<RecordReceipt>)->Result<RecordSend> {
        let mut driver=self.inner.driver.lock().map_err(|_|refused())?;
        if payload_type>127 || bytes.len()>MAX_FRAME_BYTES || driver.pending.len()>=MAX_PENDING || driver.pending_bytes+bytes.len()+33>MAX_PENDING_BYTES {return Err(refused());}
        let entry=self.local_media(ssrc)?;
        let ciphertext=self.inner.payload.seal_frame(&entry.stream_id,&entry.track_id,ssrc,&entry.codec,bytes)?;
        let ticket=self.ticket(None,source,receipt);self.enqueue(&mut driver,Pending::Frame{ssrc,payload_type,timestamp,bytes:ciphertext,offset:0,ticket})
    }
    pub fn send_rtp(&self,packet:&rtc::rtp::Packet)->Result<RecordSend> {
        let mut driver=self.inner.driver.lock().map_err(|_|refused())?;
        let entry=self.local_media(packet.header.ssrc)?;let mut packet=packet.clone();
        self.inner.payload.seal_rtp(&entry.stream_id,&entry.track_id,&mut packet)?;
        let ticket=self.ticket(None,None,None);self.enqueue(&mut driver,Pending::Rtp{packet,ticket})
    }
    pub fn send_rtcp(&self,bytes:&[u8])->Result<RecordSend> {
        self.current()?;if bytes.len()>1180{return Err(refused());}
        let mut driver=self.inner.driver.lock().map_err(|_|refused())?;let ticket=self.ticket(None,None,None);
        self.enqueue(&mut driver,Pending::Rtcp{bytes:Bytes::copy_from_slice(bytes),ticket})
    }
    pub fn poll_output(&self)->Result<Option<RecordDelivery>> {
        let result=self.poll_output_inner();if result.is_err(){self.close();}result
    }
    fn poll_output_inner(&self)->Result<Option<RecordDelivery>> {
        let mut driver=self.inner.driver.lock().map_err(|_|refused())?;
        if let Some(bytes)=driver.core.poll_datagram(){return Ok(Some(self.delivery(bytes,driver.core.is_ready(),driver.output_ticket.clone())));}
        driver.output_ticket=None;
        let cancel_count=self.inner.cancellations.lock().map_err(|_|refused())?.len();
        for _ in 0..cancel_count {
            let id=self.inner.cancellations.lock().map_err(|_|refused())?.pop_front().ok_or_else(refused)?;
            if driver.pending.iter().any(|pending|matches!(pending,Pending::Data{stream,id:earlier,..} if *stream==id.0&&*earlier<id.1)) {
                self.inner.cancellations.lock().map_err(|_|refused())?.push_back(id);continue;
            }
            let mut removed=0;driver.pending.retain(|pending|{let keep=!matches!(pending,Pending::Data{stream,id:pending_id,..} if *stream==id.0&&*pending_id==id.1);if !keep{removed+=pending.length();}keep});driver.pending_bytes-=removed;
            let mut tombstone=[0;DATA_FRAGMENT_HEADER];tombstone[..2].copy_from_slice(&id.0.to_be_bytes());tombstone[2..10].copy_from_slice(&id.1.to_be_bytes());
            driver.core.send_application(&tombstone,Instant::now())?;
            if let Some(bytes)=driver.core.poll_datagram(){return Ok(Some(self.delivery(bytes,true,None)));}
        }
        while let Some(mut pending)=driver.pending.pop_front() {
            driver.pending_bytes-=pending.length();
            if pending.ticket().canceled(){continue;}
            let ticket=pending.ticket().clone();let mut complete=true;
            match &mut pending {
                Pending::Data{stream,id,bytes,offset,..}=>{
                    let end=(*offset+DATA_FRAGMENT_BYTES).min(bytes.len());let mut fragment=Vec::with_capacity(DATA_FRAGMENT_HEADER+end-*offset);
                    fragment.extend_from_slice(&stream.to_be_bytes());fragment.extend_from_slice(&id.to_be_bytes());
                    fragment.extend_from_slice(&(bytes.len() as u32).to_be_bytes());fragment.extend_from_slice(&(*offset as u32).to_be_bytes());fragment.extend_from_slice(&bytes[*offset..end]);
                    driver.core.send_application(&fragment,Instant::now())?;*offset=end;complete=end==bytes.len();
                },
                Pending::Frame{ssrc,payload_type,timestamp,bytes,offset,..}=>{
                    let end=(*offset+FRAME_FRAGMENT_BYTES).min(bytes.len());let mut payload=Vec::with_capacity(1+end-*offset);
                    payload.push((u8::from(*offset==0)<<7)|(u8::from(end==bytes.len())<<6));payload.extend_from_slice(&bytes[*offset..end]);
                    let sequence=*driver.sequence.get(ssrc).unwrap_or(&0);driver.sequence.insert(*ssrc,sequence.wrapping_add(1));
                    let packet=rtc::rtp::Packet{header:rtc::rtp::header::Header{version:2,marker:end==bytes.len(),payload_type:*payload_type,sequence_number:sequence,timestamp:*timestamp,ssrc:*ssrc,..Default::default()},payload:Bytes::from(payload)};
                    driver.core.send_rtp(&packet)?;*offset=end;complete=end==bytes.len();
                },
                Pending::Rtp{packet,..}=>driver.core.send_rtp(packet)?,
                Pending::Rtcp{bytes,..}=>driver.core.send_rtcp(bytes)?,
            }
            if !complete{driver.pending_bytes+=pending.length();driver.pending.push_front(pending);}
            driver.output_ticket=Some(ticket);
            if let Some(bytes)=driver.core.poll_datagram(){return Ok(Some(self.delivery(bytes,true,driver.output_ticket.clone())));}
            break;
        }
        Ok(None)
    }
    fn delivery(&self,bytes:Vec<u8>,authenticated:bool,ticket:Option<Arc<Ticket>>)->RecordDelivery {
        RecordDelivery{bytes,payload:self.inner.payload.clone(),authority:self.inner.authority.clone(),generation:self.inner.generation,authenticated,ticket}
    }
    fn push_receipt(&self,driver:&mut Driver,message:RecordMessage)->Result<()> {
        let size=message_size(&message);
        if driver.receipts.len()>=MAX_PENDING || driver.receipt_bytes+size>MAX_PENDING_BYTES{return Err(refused());}
        driver.receipt_bytes+=size;driver.receipts.push_back(RecordReceipt{message:Arc::new(message),payload:self.inner.payload.clone(),generation:self.inner.generation});Ok(())
    }
    fn collect(&self,driver:&mut Driver)->Result<()> {
        if driver.incoming.values().any(|value|value.created.elapsed()>=Duration::from_secs(5)){return Err(refused());}
        while let Some(fragment)=driver.core.poll_application() {
            if fragment.len()<DATA_FRAGMENT_HEADER || fragment.len()>DATA_FRAGMENT_HEADER+DATA_FRAGMENT_BYTES{return Err(refused());}
            let stream=u16::from_be_bytes(fragment[..2].try_into().map_err(|_|refused())?);
            let id=u64::from_be_bytes(fragment[2..10].try_into().map_err(|_|refused())?);
            let total=u32::from_be_bytes(fragment[10..14].try_into().map_err(|_|refused())?) as usize;
            let offset=u32::from_be_bytes(fragment[14..18].try_into().map_err(|_|refused())?) as usize;
            if !driver.next_receive.contains_key(&stream)&&driver.next_receive.len()>=MAX_STREAMS{return Err(refused());}
            let expected=*driver.next_receive.get(&stream).unwrap_or(&0);
            if total==0 {
                if offset!=0 || fragment.len()!=DATA_FRAGMENT_HEADER || id>expected{return Err(refused());}
                // Cancellation is idempotent after the exact message retired.
                if id==expected{if let Some(old)=driver.incoming.remove(&stream){driver.incoming_bytes-=old.bytes.len();}driver.next_receive.insert(stream,id.checked_add(1).ok_or_else(refused)?);}
                continue;
            }
            if id!=expected || total>MAX_DATA_BYTES+DATA_OVERHEAD || offset>=total || fragment.len()==DATA_FRAGMENT_HEADER{return Err(refused());}
            let content=&fragment[DATA_FRAGMENT_HEADER..];
            if content.len()!=(total-offset).min(DATA_FRAGMENT_BYTES) || offset%DATA_FRAGMENT_BYTES!=0{return Err(refused());}
            if !driver.incoming.contains_key(&stream){if offset!=0||driver.incoming.len()>=MAX_PENDING{return Err(refused());}driver.incoming.insert(stream,Incoming{id,total,bytes:Vec::new(),created:Instant::now()});}
            let incoming=driver.incoming.get_mut(&stream).ok_or_else(refused)?;
            if incoming.id!=id||incoming.total!=total||incoming.bytes.len()!=offset||driver.incoming_bytes+content.len()>MAX_PENDING_BYTES{return Err(refused());}
            incoming.bytes.extend_from_slice(content);driver.incoming_bytes+=content.len();
            if incoming.bytes.len()==total {
                let incoming=driver.incoming.remove(&stream).ok_or_else(refused)?;driver.incoming_bytes-=incoming.bytes.len();
                let (is_string,bytes)=self.inner.payload.open_data(stream,&incoming.bytes,MAX_DATA_BYTES)?;
                driver.next_receive.insert(stream,id.checked_add(1).ok_or_else(refused)?);
                self.push_receipt(driver,RecordMessage::Data{stream,is_string,bytes:bytes.freeze()})?;
            }
        }
        while let Some(media)=driver.core.poll_media(){match media {
            RecordMedia::Rtcp(bytes)=>self.push_receipt(driver,RecordMessage::Rtcp(Bytes::from(bytes)))?,
            RecordMedia::Rtp(mut packet)=>{
                let entry=self.inner.payload.remote_media(packet.header.ssrc)?;
                match entry.mode {
                    MediaProtection::RtpPayload=>{self.inner.payload.open_rtp(&entry.stream_id,&entry.track_id,&mut packet)?;self.push_receipt(driver,RecordMessage::Rtp(packet))?;},
                    MediaProtection::EncodedFrame=>if let Some((header,ciphertext))=driver.frames.push(self.inner.payload.epoch()?,packet)?{
                        let bytes=self.inner.payload.open_frame(&entry.stream_id,&entry.track_id,entry.ssrc,&entry.codec,&ciphertext)?;
                        self.push_receipt(driver,RecordMessage::Frame{ssrc:header.ssrc,payload_type:header.payload_type,timestamp:header.timestamp,bytes})?;
                    },
                }
            }
        }}
        Ok(())
    }
    pub fn poll_input(&self)->Result<Option<RecordReceipt>> {
        let mut driver=self.inner.driver.lock().map_err(|_|refused())?;
        let Some(receipt)=driver.receipts.pop_front()else{return Ok(None)};
        driver.receipt_bytes-=message_size(&receipt.message);self.current()?;Ok(Some(receipt))
    }
}
fn message_size(message:&RecordMessage)->usize {match message {RecordMessage::Data{bytes,..}|RecordMessage::Frame{bytes,..}|RecordMessage::Rtcp(bytes)=>bytes.len(),RecordMessage::Rtp(packet)=>packet.payload.len()+128}}
