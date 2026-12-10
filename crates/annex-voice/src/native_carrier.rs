//! A data-only outer ICE carrier. Native hybrid TURN admits the relay socket;
//! application data remains the independently admitted inner DTLS/SFrame/SRTP
//! records owned by the browser media worker.
use crate::{config::IceServer, error::VoiceError, native_frame};
use annex_pq::transport::TransportEffectGuard;
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use futures_util::future::poll_fn;
use serde::{Deserialize, Serialize};
use std::{cell::RefCell, future::Future, io, sync::{Arc, Mutex, RwLock,
    atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering}}, task::Poll, time::{Duration, Instant}};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Semaphore};
use untrusted_webrtc_carrier as webrtc;
use webrtc::{api::{APIBuilder, setting_engine::SettingEngine}, data_channel::{RTCDataChannel,
    data_channel_state::RTCDataChannelState}, ice_transport::{ice_candidate::RTCIceCandidateInit,
    ice_server::RTCIceServer}, peer_connection::{RTCPeerConnection, configuration::RTCConfiguration,
    peer_connection_state::RTCPeerConnectionState, offer_answer_options::RTCOfferOptions, sdp::session_description::RTCSessionDescription}};

const MAX_RECORD: usize = 18_432;
const IDLE: Duration = Duration::from_secs(20);
fn refused() -> VoiceError { VoiceError::WebRtc("native record carrier is unavailable".into()) }
fn denied() -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, "native record carrier retired") }

/// Retains the caller's actual current authority across a single synchronous
/// effect. Implementations must never hold a guard across await.
pub trait CarrierAuthority: Send + Sync {
    fn with_current(&self, effect: &mut dyn FnMut()) -> io::Result<()>;
}
thread_local! { static EFFECTS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) }; }
struct Effect(usize);
impl Drop for Effect {
    fn drop(&mut self) { EFFECTS.with(|v| { let mut v=v.borrow_mut(); if let Some(i)=v.iter().rposition(|x|*x==self.0){v.remove(i);} }); }
}
struct Life {
    authority: Arc<dyn CarrierAuthority>, barrier: RwLock<Instant>, stopped: AtomicBool,
    revision: [AtomicU64;3], enabled: [AtomicBool;3],
}
impl Life {
    fn new(authority: Arc<dyn CarrierAuthority>) -> Self {
        Self { authority, barrier:RwLock::new(Instant::now()+Duration::from_secs(60)), stopped:AtomicBool::new(false),
            revision:std::array::from_fn(|_|AtomicU64::new(0)), enabled:std::array::from_fn(|_|AtomicBool::new(false)) }
    }
    fn stop(&self) {
        let key=std::ptr::from_ref(self) as usize;
        if EFFECTS.with(|v|v.borrow().contains(&key)) { self.stopped.store(true,Ordering::Release); return; }
        let _held=self.barrier.write(); self.stopped.store(true,Ordering::Release);
    }
    fn touch(&self) -> io::Result<()> {
        let mut result=None;
        self.authority.with_current(&mut || { result=Some((||{
            let mut deadline=self.barrier.write().map_err(|_|denied())?;
            if self.stopped.load(Ordering::Acquire)||Instant::now()>=*deadline{return Err(denied());}
            *deadline=Instant::now()+IDLE;Ok(())
        })()); })?;
        result.ok_or_else(denied)?
    }
    fn intent(&self,kind:u8,revision:u64,enabled:bool)->io::Result<()> {
        if kind>2||revision>9_007_199_254_740_991{return Err(denied());}
        let mut result=None;
        self.authority.with_current(&mut || { result=Some((||{
            let deadline=self.barrier.write().map_err(|_|denied())?;
            if self.stopped.load(Ordering::Acquire)||Instant::now()>=*deadline{return Err(denied());}
            let k=usize::from(kind);let previous=self.revision[k].load(Ordering::Acquire);
            if revision<previous||(revision==previous&&enabled!=self.enabled[k].load(Ordering::Acquire)){return Err(denied());}
            self.revision[k].store(revision,Ordering::Release);self.enabled[k].store(enabled,Ordering::Release);Ok(())
        })()); })?;
        result.ok_or_else(denied)?
    }
    fn packet(&self,kind:Option<usize>,revision:Option<u64>)->bool {
        kind.map_or(revision.is_none(),|k|revision==Some(self.revision[k].load(Ordering::Acquire))&&self.enabled[k].load(Ordering::Acquire))
    }
}
impl TransportEffectGuard for Life {
    fn with_current(&self,effect:&mut dyn FnMut())->io::Result<()> {
        let key=std::ptr::from_ref(self) as usize;
        if EFFECTS.with(|v|v.borrow().contains(&key)) {
            if self.stopped.load(Ordering::Acquire){return Err(denied());}effect();return Ok(());
        }
        let mut result=None;
        self.authority.with_current(&mut || {
            result=Some((|| {
                let deadline=self.barrier.read().map_err(|_|denied())?;
                if self.stopped.load(Ordering::Acquire)||Instant::now()>=*deadline{return Err(denied());}
                EFFECTS.with(|v|v.borrow_mut().push(key));let _scope=Effect(key);
                effect();Ok(())
            })());
        })?;
        result.ok_or_else(denied)?
    }
}

#[derive(Serialize)]
#[serde(tag="type",rename_all="kebab-case")]
pub enum CarrierEvent {
    Candidate { candidate:RTCIceCandidateInit },
    State { state:String },
    Open,
    Record { data:String },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarrierPacket { pub data:String, pub revision:Option<u64> }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierRole { Offerer, Answerer }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordRole { Client, Server }
fn packet_kind(bytes:&[u8],sender:bool,role:RecordRole)->Result<Option<usize>,VoiceError> {
    if bytes.is_empty()||bytes.len()>MAX_RECORD{return Err(refused());}
    if bytes[0]&0xc0==0x80 {
        if bytes.len()<28{return Err(refused());}
        let ssrc=u32::from_be_bytes(bytes[8..12].try_into().map_err(|_|refused())?);
        let client=matches!(role,RecordRole::Client)==sender;
        let sources=if client{native_frame::CLIENT_SSRC}else{native_frame::SERVER_SSRC};
        return sources.iter().position(|v|*v==ssrc).map(Some).ok_or_else(refused);
    }
    if bytes.len()<13||!(20..=63).contains(&bytes[0])||bytes[1]!=0xfe||![0xfd,0xff].contains(&bytes[2]){return Err(refused());}
    Ok(None)
}
pub struct NativeCarrier {
    pc:Arc<RTCPeerConnection>, life:Arc<Life>, runtime:tokio::runtime::Handle,
    channel:Mutex<Option<Arc<RTCDataChannel>>>, events:mpsc::Sender<CarrierEvent>,
    incoming:AsyncMutex<mpsc::Receiver<CarrierEvent>>, writes:AsyncMutex<()>, signaling:Semaphore,
    carrier_role:CarrierRole, record_role:RecordRole, negotiation:AtomicU8,
    shutdown:Mutex<Option<tokio::task::JoinHandle<()>>>, watchdog:Mutex<Option<tokio::task::JoinHandle<()>>>,
    shutdown_started:AtomicBool, closing:AsyncMutex<()>,
    _relay:native_ice::relay_authority::RelayAuthorityScope,
}
impl NativeCarrier {
    pub async fn open(servers:Vec<IceServer>,authority:Arc<dyn CarrierAuthority>)->Result<Arc<Self>,VoiceError>{
        Self::open_with_roles(servers,authority,CarrierRole::Answerer,RecordRole::Client).await
    }
    pub async fn open_with_roles(
        servers:Vec<IceServer>,authority:Arc<dyn CarrierAuthority>,carrier_role:CarrierRole,record_role:RecordRole,
    )->Result<Arc<Self>,VoiceError>{
        if servers.len()>16||servers.iter().any(|s|s.urls.is_empty()||s.urls.len()>8||s.username.len()>1024||s.credential.len()>1024
            ||s.urls.iter().any(|u|u.len()>4096||u.chars().any(char::is_control))){return Err(refused());}
        let life=Arc::new(Life::new(authority));
        let relay=native_ice::relay_authority::register(life.clone()).map_err(|_|refused())?;
        let mut settings=SettingEngine::default();
        // Fresh random ICE credentials bind this exact agent to its retained
        // callback. They are never a static identity or a network trust root.
        settings.set_ice_credentials(relay.ufrag().into(),format!("{}{}",uuid::Uuid::new_v4().simple(),uuid::Uuid::new_v4().simple()));
        let api=APIBuilder::new().with_setting_engine(settings).build();
        let config=RTCConfiguration{ice_servers:servers.into_iter().map(|s|RTCIceServer{
            urls:s.urls,username:s.username,credential:s.credential,..Default::default()}).collect(),..Default::default()};
        life.with_current(&mut||{}).map_err(|_|refused())?;
        let pc=Arc::new(tokio::time::timeout(Duration::from_secs(10),api.new_peer_connection(config)).await.map_err(|_|refused())?.map_err(|_|refused())?);
        if life.with_current(&mut||{}).is_err(){
            life.stop();let _=tokio::time::timeout(Duration::from_secs(5),pc.close()).await;return Err(refused());
        }
        let (events,incoming)=mpsc::channel(256);
        let this=Arc::new(Self{pc,life,runtime:tokio::runtime::Handle::current(),channel:Mutex::new(None),events,incoming:AsyncMutex::new(incoming),
            writes:AsyncMutex::new(()),signaling:Semaphore::new(1),carrier_role,record_role,negotiation:AtomicU8::new(0),shutdown:Mutex::new(None),watchdog:Mutex::new(None),
            shutdown_started:AtomicBool::new(false),closing:AsyncMutex::new(()),_relay:relay});
        this.callbacks();
        let weak=Arc::downgrade(&this);
        let watchdog=this.runtime.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Some(value)=weak.upgrade()else{break};
                if value.life.with_current(&mut||{}).is_err(){value.stop();break;}
            }
        });
        *this.watchdog.lock().map_err(|_|refused())?=Some(watchdog);
        Ok(this)
    }
    fn emit(&self,event:CarrierEvent) {
        let mut event=Some(event);let mut sent=false;
        let result=self.life.with_current(&mut||{if let Some(event)=event.take(){sent=self.events.try_send(event).is_ok();}});
        if result.is_err()||!sent{self.stop();}
    }
    fn callbacks(self:&Arc<Self>){
        let weak=Arc::downgrade(self);self.pc.on_ice_candidate(Box::new(move|candidate|{
            let weak=weak.clone();Box::pin(async move{if let (Some(value),Some(candidate))=(weak.upgrade(),candidate){
                match candidate.to_json(){Ok(candidate)=>value.emit(CarrierEvent::Candidate{candidate}),Err(_)=>value.stop()}
            }})
        }));
        let weak=Arc::downgrade(self);self.pc.on_peer_connection_state_change(Box::new(move|state|{
            let weak=weak.clone();Box::pin(async move{if let Some(value)=weak.upgrade(){
                if matches!(state,RTCPeerConnectionState::Failed|RTCPeerConnectionState::Closed){value.stop();}
                else{value.emit(CarrierEvent::State{state:state.to_string()});}
            }})
        }));
        let weak=Arc::downgrade(self);self.pc.on_track(Box::new(move|_,_,_|{
            let weak=weak.clone();Box::pin(async move{if let Some(value)=weak.upgrade(){value.stop();}})
        }));
        let weak=Arc::downgrade(self);self.pc.on_data_channel(Box::new(move|channel|{
            let weak=weak.clone();Box::pin(async move{
                let Some(value)=weak.upgrade()else{let _=channel.close().await;return;};
                if value.carrier_role!=CarrierRole::Answerer||value.bind_channel(channel.clone()).is_err(){
                    value.stop();let _=channel.close().await;
                }
            })
        }));
    }
    fn bind_channel(self:&Arc<Self>,channel:Arc<RTCDataChannel>)->Result<(),VoiceError>{
        if channel.label()!=native_frame::LABEL||!channel.ordered()||channel.negotiated()
            ||!channel.protocol().is_empty()||channel.max_retransmits()!=0||channel.max_packet_lifetime()!=0{
            return Err(refused());
        }
        let mut accepted=false;
        self.life.with_current(&mut||{
            if let Ok(mut slot)=self.channel.lock(){
                if slot.is_none(){*slot=Some(channel.clone());accepted=true;}
            }
        }).map_err(|_|refused())?;
        if !accepted{return Err(refused());}
        let weak=Arc::downgrade(self);channel.on_open(Box::new(move||{let weak=weak.clone();Box::pin(async move{
            if let Some(value)=weak.upgrade(){value.emit(CarrierEvent::Open);}
        })}));
        let weak=Arc::downgrade(self);channel.on_close(Box::new(move||{let weak=weak.clone();Box::pin(async move{
            if let Some(value)=weak.upgrade(){value.stop();}
        })}));
        let weak=Arc::downgrade(self);channel.on_message(Box::new(move|message|{let weak=weak.clone();Box::pin(async move{
            if let Some(value)=weak.upgrade(){
                if message.is_string||packet_kind(&message.data,false,value.record_role).is_err(){value.stop();return;}
                value.emit(CarrierEvent::Record{data:STANDARD.encode(&message.data)});
            }
        })}));
        Ok(())
    }
    async fn operation<T>(&self,future:impl Future<Output=webrtc::error::Result<T>>)->Result<T,VoiceError>{
        tokio::pin!(future);
        let run=poll_fn(|cx|{let mut result=None;
            match self.life.with_current(&mut||{result=Some(future.as_mut().poll(cx));}){
                Err(_)=>Poll::Ready(Err(refused())),
                Ok(())=>match result{Some(Poll::Ready(Ok(value)))=>Poll::Ready(Ok(value)),Some(Poll::Ready(Err(_)))=>Poll::Ready(Err(refused())),Some(Poll::Pending)=>Poll::Pending,None=>Poll::Ready(Err(refused()))},
            }
        });
        tokio::time::timeout(Duration::from_secs(10),run).await.map_err(|_|refused())?
    }
    pub async fn offer(self:&Arc<Self>)->Result<String,VoiceError>{
        let _permit=self.signaling.try_acquire().map_err(|_|refused())?;
        if self.carrier_role!=CarrierRole::Offerer||self.negotiation.compare_exchange(0,1,Ordering::AcqRel,Ordering::Acquire).is_err(){
            return Err(refused());
        }
        let result=async{
            self.life.touch().map_err(|_|refused())?;
            let channel=self.operation(self.pc.create_data_channel(native_frame::LABEL,None)).await?;
            self.bind_channel(channel)?;
            let offer=self.operation(self.pc.create_offer(None)).await?;
            self.operation(self.pc.set_local_description(offer.clone())).await?;
            if offer.sdp.len()>256*1024||!offer.sdp.starts_with("v=0\r\n"){return Err(refused());}
            self.life.with_current(&mut||{}).map_err(|_|refused())?;
            Ok(offer.sdp)
        }.await;
        if result.is_err(){self.stop();}result
    }
    /// Re-negotiate this same ordered carrier with fresh native ICE credentials.
    /// The protected record session and its current authority are unchanged.
    pub async fn restart_offer(&self)->Result<String,VoiceError>{
        let _permit=self.signaling.try_acquire().map_err(|_|refused())?;
        if self.carrier_role!=CarrierRole::Offerer
            ||self.negotiation.compare_exchange(2,1,Ordering::AcqRel,Ordering::Acquire).is_err(){return Err(refused());}
        let result=async{
            self.life.touch().map_err(|_|refused())?;
            let offer=self.operation(self.pc.create_offer(Some(RTCOfferOptions{ice_restart:true,..Default::default()}))).await?;
            self.operation(self.pc.set_local_description(offer.clone())).await?;
            if offer.sdp.len()>256*1024||!offer.sdp.starts_with("v=0\r\n"){return Err(refused());}
            self.life.with_current(&mut||{}).map_err(|_|refused())?;Ok(offer.sdp)
        }.await;
        if result.is_err(){self.stop();}result
    }
    pub async fn answer(&self,sdp:String)->Result<String,VoiceError>{
        let _permit=self.signaling.try_acquire().map_err(|_|refused())?;
        if self.carrier_role!=CarrierRole::Answerer||sdp.len()>256*1024||!sdp.starts_with("v=0\r\n")
            ||!matches!(self.negotiation.load(Ordering::Acquire),0|2){return Err(refused());}
        self.negotiation.store(2,Ordering::Release);
        let result=async{
            self.life.touch().map_err(|_|refused())?;
            self.operation(self.pc.set_remote_description(RTCSessionDescription::offer(sdp).map_err(|_|refused())?)).await?;
            let answer=self.operation(self.pc.create_answer(None)).await?;
            self.operation(self.pc.set_local_description(answer.clone())).await?;
            if answer.sdp.len()>256*1024||!answer.sdp.starts_with("v=0\r\n"){return Err(refused());}
            self.life.with_current(&mut||{}).map_err(|_|refused())?;
            Ok(answer.sdp)
        }.await;
        if result.is_err(){self.stop();}result
    }
    pub async fn set_remote_answer(&self,sdp:String)->Result<(),VoiceError>{
        let _permit=self.signaling.try_acquire().map_err(|_|refused())?;
        if self.carrier_role!=CarrierRole::Offerer||sdp.len()>256*1024||!sdp.starts_with("v=0\r\n")
            ||self.negotiation.compare_exchange(1,2,Ordering::AcqRel,Ordering::Acquire).is_err(){return Err(refused());}
        let result=async{
            self.life.touch().map_err(|_|refused())?;
            self.operation(self.pc.set_remote_description(RTCSessionDescription::answer(sdp).map_err(|_|refused())?)).await?;
            self.life.with_current(&mut||{}).map_err(|_|refused())
        }.await;
        if result.is_err(){self.stop();}result
    }
    pub async fn candidate(&self,candidate:RTCIceCandidateInit)->Result<(),VoiceError>{
        if candidate.candidate.len()>8192||candidate.sdp_mid.as_ref().is_some_and(|s|s.len()>256)
            ||candidate.username_fragment.as_ref().is_some_and(|s|s.len()>256){return Err(refused());}
        let _permit=self.signaling.try_acquire().map_err(|_|refused())?;
        self.operation(self.pc.add_ice_candidate(candidate)).await
    }
    pub fn intent(&self,kind:u8,revision:u64,enabled:bool)->Result<(),VoiceError>{self.life.intent(kind,revision,enabled).map_err(|_|refused())}
    pub async fn write(&self,packet:CarrierPacket)->Result<bool,VoiceError>{
        if packet.data.len()>MAX_RECORD.div_ceil(3)*4{return Err(refused());}
        let bytes=STANDARD.decode(&packet.data).map_err(|_|refused())?;
        if STANDARD.encode(&bytes)!=packet.data{return Err(refused());}
        let kind=packet_kind(&bytes,true,self.record_role)?;
        let _writer=self.writes.try_lock().map_err(|_|refused())?;
        let channel=self.channel.lock().map_err(|_|refused())?.clone().ok_or_else(refused)?;
        if channel.ready_state()!=RTCDataChannelState::Open{return Err(refused());}
        let bytes=Bytes::from(bytes);let send=channel.send(&bytes);tokio::pin!(send);let mut handed_off=false;
        let work=async {
            while channel.buffered_amount().await>64*1024 {
                self.life.with_current(&mut||{}).map_err(|_|refused())?;
                if !self.life.packet(kind,packet.revision){return Ok(false);}
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            poll_fn(|cx|{let mut result=None;
                let current=self.life.with_current(&mut||{
                    // Cancelling a partially handed-off SCTP message retires
                    // the carrier; a later message cannot inherit its prefix.
                    result=Some(if !self.life.packet(kind,packet.revision){Poll::Ready(if handed_off{Err(refused())}else{Ok(false)})}
                        else{handed_off=true;match send.as_mut().poll(cx){Poll::Ready(Ok(written)) if written==bytes.len()=>Poll::Ready(Ok(true)),Poll::Ready(_)=>Poll::Ready(Err(refused())),Poll::Pending=>Poll::Pending}});
                });
                if current.is_err(){Poll::Ready(Err(refused()))}else{result.unwrap_or(Poll::Ready(Err(refused())))}
            }).await
        };
        match tokio::time::timeout(Duration::from_secs(2),work).await {
            Ok(Ok(value))=>Ok(value),Ok(Err(error))=>{self.stop();Err(error)},Err(_)=>{self.stop();Err(refused())}
        }
    }
    pub fn heartbeat(&self)->Result<(),VoiceError>{self.life.touch().map_err(|_|refused())}
    pub async fn read(&self)->Result<Vec<CarrierEvent>,VoiceError>{
        self.life.with_current(&mut||{}).map_err(|_|refused())?;
        let mut input=self.incoming.try_lock().map_err(|_|refused())?;
        let first=tokio::time::timeout(Duration::from_secs(1),input.recv()).await;
        let mut values=match first{Ok(Some(value))=>vec![value],Ok(None)=>return Err(refused()),Err(_)=>Vec::new()};
        for _ in values.len()..64{match input.try_recv(){Ok(value)=>values.push(value),Err(_)=>break;}}
        self.life.with_current(&mut||{}).map_err(|_|refused())?;Ok(values)
    }
    pub fn stop(&self){
        self.life.stop();
        let mut shutdown=self.shutdown.lock().unwrap_or_else(|e|e.into_inner());
        if self.shutdown_started.swap(true,Ordering::AcqRel){return;}
        let pc=self.pc.clone();
        *shutdown=Some(self.runtime.spawn(async move{
            let _=tokio::time::timeout(Duration::from_secs(5),pc.close()).await;
        }));
    }
    /// The host retains this future until the carrier's owned cleanup settles.
    pub async fn close(&self){
        self.stop();
        let _closing=self.closing.lock().await;
        let watchdog=self.watchdog.lock().unwrap_or_else(|e|e.into_inner()).take();
        if let Some(handle)=watchdog{handle.abort();let _=handle.await;}
        let shutdown=self.shutdown.lock().unwrap_or_else(|e|e.into_inner()).take();
        if let Some(mut handle)=shutdown{
            if tokio::time::timeout(Duration::from_secs(6),&mut handle).await.is_err(){
                handle.abort();let _=handle.await;
            }
        }
        let mut input=self.incoming.lock().await;input.close();
        while input.try_recv().is_ok(){}
    }
    pub fn current(&self)->bool{self.life.with_current(&mut||{}).is_ok()}
}
impl Drop for NativeCarrier{fn drop(&mut self){self.stop();}}
