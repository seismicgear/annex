//! SFU routing over the admitted inner native media transport. The existing
//! WebRTC implementation is used only for ICE and an ordered ciphertext channel.
use crate::{config::{IceServer,WebRtcConfig},error::VoiceError,
    media_state::{MediaState,MediaStateEvent,PublicationState},native_frame::{self,Frame}};
use bytes::Bytes;
use dashmap::DashMap;
use futures_util::future::poll_fn;
use opusic_c::{Channels as OpusChannels,Decoder as OpusDecoder,SampleRate as OpusSampleRate};
use protected_webrtc::security::{authority::{PeerAuthenticator,PeerRole},record_transport::{
    ProtectedRecordSession,RecordIdentity,RecordMessage,RecordReceipt,RecordSourceFence}};
use std::{cell::RefCell,future::Future,sync::{Arc,Weak,Mutex,RwLock,atomic::{AtomicBool,AtomicU64,Ordering}},task::Poll,time::{Duration,Instant}};
use tokio::sync::{broadcast,mpsc,Notify};
use zeroize::Zeroize;

thread_local! {static RUNTIME_LEASES:RefCell<Vec<usize>>=const{RefCell::new(Vec::new())};}
struct RuntimeLease(usize);
impl Drop for RuntimeLease{fn drop(&mut self){RUNTIME_LEASES.with(|leases|{let mut leases=leases.borrow_mut();if let Some(index)=leases.iter().rposition(|value|*value==self.0){leases.remove(index);}});}}

use untrusted_webrtc_carrier as webrtc;
use webrtc::{api::{API,APIBuilder},data_channel::{RTCDataChannel,data_channel_state::RTCDataChannelState},
    ice_transport::{ice_candidate::RTCIceCandidateInit,ice_server::RTCIceServer},peer_connection::{RTCPeerConnection,
    configuration::RTCConfiguration,sdp::session_description::RTCSessionDescription,peer_connection_state::RTCPeerConnectionState}};

fn refused()->VoiceError{VoiceError::WebRtc("current protected voice admission is required".into())}
fn crypto_error(_:impl std::fmt::Display)->VoiceError{refused()}
#[derive(Debug,Clone)] pub struct RoomInfo{pub name:String}
#[derive(Clone)] pub struct SttTapFrame{pub channel_id:String,pub speaker_pseudonym:String,pub pcm_s16le:Vec<u8>,pub authority:VoiceSource}
impl Drop for SttTapFrame{fn drop(&mut self){self.pcm_s16le.zeroize();}}
impl std::fmt::Debug for SttTapFrame{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.debug_struct("SttTapFrame").field("channel_id",&self.channel_id).field("speaker_pseudonym",&self.speaker_pseudonym).finish_non_exhaustive()}}
#[derive(Debug,Clone)] pub struct RenegotiateEvent{pub channel_id:String,pub peer_id:String,pub sdp:String}
#[derive(Debug,Clone)] pub struct IceCandidateEvent{pub channel_id:String,pub peer_id:String,pub candidate:RTCIceCandidateInit}

/// A retained original receipt plus its publication revision. It authorizes one
/// synchronous speech/recording/caption effect, and is never a raw signer or key.
#[derive(Clone)]
pub struct VoiceSource {
    #[cfg(not(test))]
    receipt:RecordReceipt,
    #[cfg(test)]
    receipt:Option<RecordReceipt>,
    fence:Arc<dyn RecordSourceFence>,generation:u64,revision:u64,channel:Arc<str>,speaker:Arc<str>
}
impl std::fmt::Debug for VoiceSource{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.debug_struct("VoiceSource").field("generation",&self.generation).finish_non_exhaustive()}}
impl VoiceSource {
    pub fn generation(&self)->u64{self.generation}
    #[cfg(not(test))] fn receipt(&self)->Option<&RecordReceipt>{Some(&self.receipt)}
    #[cfg(test)] fn receipt(&self)->Option<&RecordReceipt>{self.receipt.as_ref()}
    pub fn matches(&self,channel:&str,speaker:&str)->bool{&*self.channel==channel&&&*self.speaker==speaker}
    pub fn same_publication(&self,other:&Self)->bool{self.generation==other.generation&&self.revision==other.revision&&self.channel==other.channel&&self.speaker==other.speaker}
    pub fn with_current<T>(&self,effect:impl FnOnce()->T)->Result<T,VoiceError>{
        let run_fence = |effect: Box<dyn FnOnce()->T>| -> Result<T, protected_webrtc::error::Error> {
            let mut effect=Some(effect);let mut result=None;
            self.fence.with_current(&mut||{result=Some((effect.take().ok_or_else(||protected_webrtc::error::Error::Other("repeated voice effect".into()))?)());Ok(())})?;
            result.ok_or_else(||protected_webrtc::error::Error::Other("missing voice effect".into()))
        };
        #[cfg(not(test))]
        {
            self.receipt.with_current(|_| run_fence(Box::new(effect))).map_err(crypto_error)?.map_err(crypto_error)
        }
        #[cfg(test)]
        {
            match &self.receipt {
                Some(receipt) => receipt.with_current(|_| run_fence(Box::new(effect))).map_err(crypto_error)?.map_err(crypto_error),
                None => run_fence(Box::new(effect)).map_err(crypto_error),
            }
        }
    }
    pub fn current(&self)->bool{self.with_current(||()).is_ok()}
    #[cfg(test)]
    pub(crate) fn for_test(channel:&str,speaker:&str)->Self{
        struct AlwaysCurrentFence;
        impl RecordSourceFence for AlwaysCurrentFence {
            fn with_current(&self, effect:&mut dyn FnMut()->Result<(), protected_webrtc::error::Error>)->Result<(), protected_webrtc::error::Error>{
                effect()
            }
        }
        Self{receipt:None,fence:Arc::new(AlwaysCurrentFence),generation:1,revision:1,channel:Arc::from(channel),speaker:Arc::from(speaker)}
    }
}

/// Constructed by the server's independent device/leaf adapter after the actual
/// membership and join-grant gate. The transport checks its fixed voice plan.
pub struct VoiceMediaAdmission {
    identity:RecordIdentity,peer_fingerprint:[u8;32],authority:Arc<PeerAuthenticator>,
    generation:u64,expires_at:u64,started:AtomicBool,
}
impl VoiceMediaAdmission {
    pub fn new(identity:RecordIdentity,peer_fingerprint:[u8;32],authority:Arc<PeerAuthenticator>,generation:u64,expires_at:u64)->Result<Arc<Self>,VoiceError>{
        let expected=authority.expected();
        if generation==0||authority.local_role()!=PeerRole::Server||expected.payload_epoch!=generation
            ||expected.audience!="annex-native-media/voice"||expected.media_manifest_sha512!=native_frame::plan()?.digest()
            ||peer_fingerprint.iter().all(|byte|*byte==0){return Err(refused());}
        authority.check().map_err(crypto_error)?;
        Ok(Arc::new(Self{identity,peer_fingerprint,authority,generation,expires_at,started:AtomicBool::new(false)}))
    }
    pub fn generation(&self)->u64{self.generation}
    pub fn current(&self)->Result<(),VoiceError>{self.authority.check().map_err(crypto_error)}
    pub fn subject(&self)->&str{&self.authority.expected().client.subject}
    fn start(&self)->Result<ProtectedRecordSession,VoiceError>{
        if self.started.swap(true,Ordering::AcqRel){return Err(refused());}
        ProtectedRecordSession::new(&self.identity,self.peer_fingerprint,self.authority.clone(),native_frame::plan()?).map_err(crypto_error)
    }
}
pub(crate) struct PeerSession {
    pc:Arc<RTCPeerConnection>,native:Arc<NativePeer>,
    pub(crate) generation:u64,pub(crate) media_state:RwLock<PublicationState>,stopped:AtomicBool,
}
struct OuterCarrierAuthority { peer:Weak<PeerSession> }
impl crate::native_carrier::CarrierAuthority for OuterCarrierAuthority {
    fn with_current(&self,effect:&mut dyn FnMut())->std::io::Result<()> {
        let peer=self.peer.upgrade().ok_or_else(||std::io::Error::other("voice carrier retired"))?;
        peer.native.admission.authority.with_enrolled(|| {
            let _held=peer.media_state.read().map_err(|_|std::io::Error::other("voice publication unavailable"))?;
            if peer.stopped.load(Ordering::Acquire)||peer.native.stopped.load(Ordering::Acquire) {
                return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied,"voice carrier retired"));
            }
            effect();Ok(())
        }).map_err(|_|std::io::Error::new(std::io::ErrorKind::PermissionDenied,"voice authority retired"))?
    }
}
impl PeerSession {
    fn stop(&self){
        {let mut state=self.media_state.write().unwrap_or_else(|p|p.into_inner());self.stopped.store(true,Ordering::Release);state.revision=state.revision.saturating_add(1);state.state=Some(MediaState{microphone:false,camera:false,screen_share:false});}
        self.native.stop();
    }
}
struct PublicationFence {peer:Weak<PeerSession>,revision:u64,kind:u8}
impl RecordSourceFence for PublicationFence {
    fn with_current(&self,effect:&mut dyn FnMut()->protected_webrtc::error::Result<()>)->protected_webrtc::error::Result<()>{
        let peer=self.peer.upgrade().ok_or_else(||protected_webrtc::error::Error::ErrDataChannelClosed)?;
        let state=peer.media_state.read().map_err(|_|protected_webrtc::error::Error::ErrDataChannelClosed)?;
        let enabled=state.state.is_some_and(|state|match self.kind{0=>state.microphone,1=>state.camera,2=>state.screen_share,_=>false});
        if peer.stopped.load(Ordering::Acquire)||state.revision!=self.revision||!enabled{return Err(protected_webrtc::error::Error::ErrDataChannelClosed);}
        effect()
    }
}
struct AgentPublication {authority:Arc<dyn RecordSourceFence>,active:RwLock<bool>,generation:u64,timestamp:AtomicU64}
struct AgentFence {publication:Arc<AgentPublication>}
impl RecordSourceFence for AgentFence{
    fn with_current(&self,effect:&mut dyn FnMut()->protected_webrtc::error::Result<()>)->protected_webrtc::error::Result<()>{
        self.publication.authority.with_current(&mut||{
            let active=self.publication.active.read().map_err(|_|protected_webrtc::error::Error::ErrDataChannelClosed)?;
            if !*active{return Err(protected_webrtc::error::Error::ErrDataChannelClosed);}effect()
        })
    }
}
/// A single admitted agent publisher. Replacement never grants an old handle
/// access to the next generation's speech or audio queue.
#[derive(Clone)]
pub struct AgentVoiceSource {publication:Arc<AgentPublication>,channel:Arc<str>,subject:Arc<str>}
impl std::fmt::Debug for AgentVoiceSource{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.debug_struct("AgentVoiceSource").field("generation",&self.publication.generation).finish_non_exhaustive()
    }
}
impl AgentVoiceSource{
    pub fn with_current<T>(&self,effect:impl FnOnce()->T)->Result<T,VoiceError>{
        let mut effect=Some(effect);let mut result=None;
        AgentFence{publication:self.publication.clone()}.with_current(&mut||{
            result=Some(effect.take().ok_or(protected_webrtc::error::Error::ErrDataChannelClosed)?());Ok(())
        }).map_err(crypto_error)?;
        result.ok_or_else(refused)
    }
    pub fn current(&self)->bool{self.with_current(||()).is_ok()}
    pub fn retire(&self){*self.publication.active.write().unwrap_or_else(|p|p.into_inner())=false;}
    pub async fn until_retired<T>(&self,future:impl Future<Output=Result<T,VoiceError>>)->Result<T,VoiceError>{
        let mut future=Box::pin(future);
        let admitted=poll_fn(|cx|match self.with_current(||future.as_mut().poll(cx)){
            Ok(value)=>value,Err(error)=>Poll::Ready(Err(error))
        });
        tokio::pin!(admitted);
        let mut retirement=tokio::time::interval(Duration::from_millis(20));
        retirement.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop{tokio::select!{
            result=&mut admitted=>{self.with_current(||())?;return result;},
            _=retirement.tick()=>{self.with_current(||())?;}
        }}
    }
}
pub(crate) struct Room {pub(crate) peers:DashMap<String,Arc<PeerSession>>,agents:DashMap<String,Arc<AgentPublication>>}
struct NativePeer {
    admission:Arc<VoiceMediaAdmission>,records:Mutex<Option<ProtectedRecordSession>>,wake:Notify,opened:Notify,stopped:AtomicBool,
    outgoing_timestamp:[AtomicU64;3],decoder:Mutex<SttOpusDecoder>,task:Mutex<Option<tokio::task::JoinHandle<()>>>,
}
impl NativePeer {
    fn new(admission:Arc<VoiceMediaAdmission>)->Arc<Self>{Arc::new(Self{admission,records:Mutex::new(None),wake:Notify::new(),opened:Notify::new(),stopped:AtomicBool::new(false),outgoing_timestamp:std::array::from_fn(|_|AtomicU64::new(0)),decoder:Mutex::new(SttOpusDecoder::default()),task:Mutex::new(None)})}
    fn records(&self)->Result<ProtectedRecordSession,VoiceError>{self.records.lock().map_err(|_|refused())?.clone().ok_or_else(refused)}
    fn stop(&self){self.stopped.store(true,Ordering::Release);self.wake.notify_waiters();self.opened.notify_waiters();if let Ok(records)=self.records.lock(){if let Some(records)=&*records{records.close();}}}
    fn timestamp(&self,kind:u8)->Result<u32,VoiceError>{let value=self.outgoing_timestamp[usize::from(kind)].fetch_add(1,Ordering::AcqRel);u32::try_from(value).map_err(|_|refused())}
    fn queue_frame(&self,source:Option<&VoiceSource>,kind:u8,bytes:&[u8],fence:Arc<dyn RecordSourceFence>)->Result<(),VoiceError>{
        if self.stopped.load(Ordering::Acquire){return Err(refused());}let records=self.records()?;let stamp=self.timestamp(kind)?;
        let payload_type=if kind==0{111}else{96};
        if let Some(receipt)=source.and_then(|s|s.receipt()){records.send_frame_from(receipt,native_frame::SERVER_SSRC[usize::from(kind)],payload_type,stamp,bytes,Some(fence)).map_err(crypto_error)?;}
        else{records.send_frame_with_fence(native_frame::SERVER_SSRC[usize::from(kind)],payload_type,stamp,bytes,Some(fence)).map_err(crypto_error)?;}
        self.wake.notify_one();Ok(())
    }
    fn bind(self:&Arc<Self>,service:Weak<VoiceService>,peer:Weak<PeerSession>,channel:String,pid:String,dc:Arc<RTCDataChannel>){
        let (input,mut incoming)=mpsc::channel::<Bytes>(64);
        let weak=Arc::downgrade(self);dc.on_open(Box::new(move||{let weak=weak.clone();Box::pin(async move{if let Some(this)=weak.upgrade(){this.opened.notify_one();}})}));
        let weak=Arc::downgrade(self);dc.on_close(Box::new(move||{let weak=weak.clone();Box::pin(async move{if let Some(this)=weak.upgrade(){this.stop();}})}));
        let weak=Arc::downgrade(self);dc.on_message(Box::new(move|message|{let weak=weak.clone();let input=input.clone();Box::pin(async move{
            if let Some(this)=weak.upgrade(){if message.is_string||message.data.is_empty()||message.data.len()>18_432||input.try_send(message.data).is_err(){this.stop();}}
        })}));
        let weak=Arc::downgrade(self);
        let task=tokio::spawn(async move{
            let Some(this)=weak.upgrade()else{return};
            let result=async{
                if dc.ready_state()!=RTCDataChannelState::Open{tokio::time::timeout(Duration::from_secs(30),this.opened.notified()).await.map_err(|_|refused())?;}
                if this.stopped.load(Ordering::Acquire)||dc.ready_state()!=RTCDataChannelState::Open{return Err(refused());}
                let records=this.admission.start()?;*this.records.lock().map_err(|_|refused())?=Some(records.clone());
                let mut renew_sent=false;
                let mut was_admitted=false;
                loop{
                    if this.stopped.load(Ordering::Acquire){break;}
                    this.admission.current()?;
                    let now=Instant::now();records.tick(now).map_err(crypto_error)?;
                    was_admitted|=records.admitted();
                    for _ in 0..64 {
                        let Some(delivery)=records.poll_output().map_err(crypto_error)?else{break};
                        if delivery.canceled(){continue;}
                        let bytes=match delivery.with_current(|bytes|Bytes::copy_from_slice(bytes)){Ok(bytes)=>bytes,Err(_)=>{delivery.cancel();this.admission.current()?;if was_admitted{records.current().map_err(crypto_error)?;}continue;}};
                        let send=async{
                            while dc.buffered_amount().await>256*1024 {
                                if delivery.with_current(|_|()).is_err(){return Ok(false);}
                                if this.stopped.load(Ordering::Acquire){return Err(refused());}
                                tokio::time::sleep(Duration::from_millis(5)).await;
                            }
                            let future=dc.send(&bytes);tokio::pin!(future);
                            poll_fn(|cx|match delivery.with_current(|_|future.as_mut().poll(cx)){
                                Ok(Poll::Ready(Ok(_)))=>Poll::Ready(Ok(true)),Ok(Poll::Ready(Err(_)))=>Poll::Ready(Err(refused())),Err(_)=>Poll::Ready(Ok(false)),Ok(Poll::Pending)=>Poll::Pending,
                            }).await
                        };
                        if !tokio::time::timeout(Duration::from_secs(2),send).await.map_err(|_|refused())??{
                            delivery.cancel();this.admission.current()?;
                            if was_admitted{records.current().map_err(crypto_error)?;}
                        }
                    }
                    while let Some(receipt)=records.poll_input().map_err(crypto_error)?{
                        let Some(service)=service.upgrade()else{return Err(refused())};let Some(peer)=peer.upgrade()else{return Err(refused())};
                        service.receive_native(&channel,&pid,&peer,receipt)?;
                    }
                    let unix=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|refused())?.as_secs();
                    if !renew_sent&&records.admitted()&&unix.saturating_add(60)>=this.admission.expires_at{
                        records.send_data(0,true,b"{\"type\":\"renew-native-media\",\"version\":1}").map_err(crypto_error)?;renew_sent=true;this.wake.notify_one();
                    }
                    let deadline=records.timeout().unwrap_or_else(||Instant::now()+Duration::from_millis(100));
                    tokio::select!{
                        message=incoming.recv()=>{let Some(message)=message else{break};records.receive(&message,Instant::now()).map_err(crypto_error)?;},
                        _=this.wake.notified()=>{},
                        _=tokio::time::sleep_until(deadline.into())=>{},
                    }
                }
                Ok::<(),VoiceError>(())
            }.await;
            let _=result;this.stop();let _=dc.close().await;
            if let Some(service)=service.upgrade(){service.drop_peer_if_generation(&channel,&pid,this.admission.generation);}
        });
        if let Ok(mut slot)=self.task.lock(){*slot=Some(task);}
    }
}
impl Drop for NativePeer{fn drop(&mut self){self.stop();if let Ok(task)=self.task.get_mut(){if let Some(task)=task{task.abort();}}}}

pub struct VoiceService {
    config:WebRtcConfig,api:API,pub(crate) rooms:DashMap<String,Arc<Room>>,peer_generation:AtomicU64,
    runtime_public_url:RwLock<String>,runtime_disabled:RwLock<bool>,stt_tap_tx:broadcast::Sender<SttTapFrame>,
    ice_candidate_tx:broadcast::Sender<IceCandidateEvent>,renegotiate_tx:broadcast::Sender<RenegotiateEvent>,pub(crate) media_state_tx:broadcast::Sender<MediaStateEvent>,
}
impl std::fmt::Debug for VoiceService{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.debug_struct("VoiceService").field("rooms",&self.rooms.len()).finish_non_exhaustive()}}
impl VoiceService {
    pub fn new(config:WebRtcConfig)->Self{
        let(stt_tap_tx,_)=broadcast::channel(1024);let(ice_candidate_tx,_)=broadcast::channel(1024);let(renegotiate_tx,_)=broadcast::channel(256);let(media_state_tx,_)=broadcast::channel(1024);
        Self{config,api:APIBuilder::new().build(),rooms:DashMap::new(),peer_generation:AtomicU64::new(1),runtime_public_url:RwLock::new(String::new()),runtime_disabled:RwLock::new(false),stt_tap_tx,ice_candidate_tx,renegotiate_tx,media_state_tx}
    }
    pub fn reserve_generation(&self)->Result<u64,VoiceError>{self.peer_generation.fetch_update(Ordering::AcqRel,Ordering::Acquire,|v|v.checked_add(1)).map_err(|_|refused())}
    pub fn is_enabled(&self)->bool{!*self.runtime_disabled.read().unwrap_or_else(|p|p.into_inner())&&!self.config.url.is_empty()}
    /// The synchronous native effect holds the runtime policy read lease.
    /// Same-service nesting reuses it; a waiting Stop writer cannot deadlock
    /// source and destination delivery in this one thread.
    pub fn with_runtime_current<T>(&self,effect:impl FnOnce()->T)->Result<T,VoiceError>{
        let key=self as *const Self as usize;
        if RUNTIME_LEASES.with(|leases|leases.borrow().contains(&key)){return Ok(effect());}
        let disabled=self.runtime_disabled.read().map_err(|_|refused())?;
        if *disabled||self.config.url.is_empty(){return Err(refused());}
        RUNTIME_LEASES.with(|leases|leases.borrow_mut().push(key));let _lease=RuntimeLease(key);
        Ok(effect())
    }
    pub fn set_runtime_disabled(&self,disabled:bool){
        *self.runtime_disabled.write().unwrap_or_else(|p|p.into_inner())=disabled;
        if disabled{
            let peers:Vec<_>=self.rooms.iter().flat_map(|room|room.peers.iter().map(|p|p.value().clone()).collect::<Vec<_>>()).collect();
            let agents:Vec<_>=self.rooms.iter().flat_map(|room|room.agents.iter().map(|a|a.value().clone()).collect::<Vec<_>>()).collect();
            for agent in agents{*agent.active.write().unwrap_or_else(|p|p.into_inner())=false;}
            for peer in peers{peer.stop();}
        }
    }
    pub fn get_url(&self)->&str{&self.config.url}pub fn api_key(&self)->&str{&self.config.api_key}pub fn api_secret(&self)->&str{&self.config.api_secret}
    pub fn get_url_for_local_client(&self)->String{let runtime=self.runtime_public_url.read().unwrap_or_else(|p|p.into_inner());if !runtime.is_empty(){runtime.clone()}else if !self.config.public_url.is_empty(){self.config.public_url.clone()}else{self.config.url.clone()}}
    pub fn get_public_url(&self)->String{let url=self.get_url_for_local_client();let address=url.trim_start_matches("wss://").trim_start_matches("ws://").trim_start_matches("https://").trim_start_matches("http://");let host=address.split('/').next().unwrap_or("");if host=="localhost"||host.starts_with("localhost:")||host=="127.0.0.1"||host.starts_with("127.0.0.1:")||host.starts_with("[::1]"){String::new()}else{url}}
    pub fn set_public_url(&self,url:String){*self.runtime_public_url.write().unwrap_or_else(|p|p.into_inner())=url;}
    pub fn ice_servers(&self)->&[IceServer]{&self.config.ice_servers}
    fn room(&self,id:&str)->Result<Arc<Room>,VoiceError>{if id.is_empty()||id.len()>128{return Err(refused());}if self.rooms.len()>=256&&!self.rooms.contains_key(id){return Err(refused());}Ok(self.rooms.entry(id.to_owned()).or_insert_with(||Arc::new(Room{peers:DashMap::new(),agents:DashMap::new()})).clone())}
    pub async fn create_room(&self,name:&str)->Result<RoomInfo,VoiceError>{self.room(name)?;Ok(RoomInfo{name:name.into()})}
    pub async fn delete_room(&self,name:&str)->Result<(),VoiceError>{let Some((_,room))=self.rooms.remove(name)else{return Ok(())};let peers:Vec<_>=room.peers.iter().map(|p|p.value().clone()).collect();room.peers.clear();for agent in room.agents.iter(){*agent.active.write().unwrap_or_else(|p|p.into_inner())=false;}room.agents.clear();for peer in peers{peer.stop();let _=peer.pc.close().await;}Ok(())}
    pub async fn close_all_rooms(&self)->Result<(),VoiceError>{let ids:Vec<_>=self.rooms.iter().map(|v|v.key().clone()).collect();for id in ids{self.delete_room(&id).await?;}Ok(())}
    pub fn generate_join_token(&self,room:&str,identity:&str,_name:&str,secret:&[u8;32],ttl:u64)->Result<String,VoiceError>{crate::token::generate_join_token(room,identity,secret,ttl).map_err(|e|VoiceError::Config(format!("voice token: {e}")))}
    pub async fn participant_ids(&self,id:&str)->Vec<String>{let mut ids=self.rooms.get(id).map(|room|room.peers.iter().map(|p|p.key().clone()).chain(room.agents.iter().map(|a|a.key().clone())).collect::<Vec<_>>()).unwrap_or_default();ids.sort();ids.dedup();ids}
    pub async fn participant_count(&self,id:&str)->Result<u32,VoiceError>{Ok(self.participant_ids(id).await.len()as u32)}
    pub fn has_peer(&self,channel:&str,pid:&str)->bool{self.rooms.get(channel).is_some_and(|room|room.peers.get(pid).is_some_and(|peer|!peer.stopped.load(Ordering::Acquire)))}
    fn drop_peer_if_generation(&self,channel:&str,pid:&str,generation:u64){let peer=self.rooms.get(channel).and_then(|room|room.peers.remove_if(pid,|_,p|p.generation==generation).map(|(_,p)|p));if let Some(peer)=peer{peer.stop();let _=self.media_state_tx.send(MediaStateEvent{channel_id:channel.into(),peer_id:pid.into(),generation,revision:u64::MAX,present:false,state:None});}self.rooms.remove_if(channel,|_,r|r.peers.is_empty()&&r.agents.is_empty());}
    pub async fn remove_participant(&self,channel:&str,pid:&str)->Result<(),VoiceError>{let peer=self.rooms.get(channel).and_then(|room|room.peers.get(pid).map(|p|p.value().clone()));if let Some(peer)=peer{self.drop_peer_if_generation(channel,pid,peer.generation);let _=peer.pc.close().await;}if let Some(room)=self.rooms.get(channel){if let Some((_,agent))=room.agents.remove(pid){*agent.active.write().unwrap_or_else(|p|p.into_inner())=false;}}self.rooms.remove_if(channel,|_,r|r.peers.is_empty()&&r.agents.is_empty());Ok(())}
    pub async fn remove_participant_everywhere(&self,pid:&str)->Vec<String>{let ids:Vec<_>=self.rooms.iter().filter(|room|room.peers.contains_key(pid)||room.agents.contains_key(pid)).map(|room|room.key().clone()).collect();for id in &ids{let _=self.remove_participant(id,pid).await;}ids}
    pub fn subscribe_stt_taps(&self)->broadcast::Receiver<SttTapFrame>{self.stt_tap_tx.subscribe()}
    #[cfg(test)]
    pub(crate) fn emit_stt_tap_for_test(&self,frame:SttTapFrame){let _=self.stt_tap_tx.send(frame);}
    pub fn subscribe_ice_candidates(&self)->broadcast::Receiver<IceCandidateEvent>{self.ice_candidate_tx.subscribe()}
    pub fn subscribe_renegotiations(&self)->broadcast::Receiver<RenegotiateEvent>{self.renegotiate_tx.subscribe()}
    pub async fn handle_sdp_offer(self:&Arc<Self>,_:&str,_:&str,_:&str)->Result<RTCSessionDescription,VoiceError>{Err(refused())}
    pub async fn initiate_connection(self:&Arc<Self>,_:&str,_:&str)->Result<RTCSessionDescription,VoiceError>{Err(refused())}
    pub async fn initiate_connection_admitted(self:&Arc<Self>,channel:&str,pid:&str,admission:Arc<VoiceMediaAdmission>,offer:Option<&str>)->Result<RTCSessionDescription,VoiceError>{
        if admission.subject()!=pid||!self.is_enabled(){return Err(refused());}admission.current()?;
        let room=self.room(channel)?;if room.peers.len()>=64&&!room.peers.contains_key(pid){return Err(refused());}
        let pc=Arc::new(self.api.new_peer_connection(self.rtc_config()).await.map_err(crypto_error)?);
        let native=NativePeer::new(admission.clone());let peer=Arc::new(PeerSession{pc:pc.clone(),native:native.clone(),generation:admission.generation,
            media_state:RwLock::new(PublicationState{revision:0,state:Some(MediaState{microphone:false,camera:false,screen_share:false})}),stopped:AtomicBool::new(false)});
        let candidates=self.ice_candidate_tx.clone();let cid=channel.to_owned();let subject=pid.to_owned();let weak=Arc::downgrade(&peer);
        pc.on_ice_candidate(Box::new(move|candidate|{let candidates=candidates.clone();let cid=cid.clone();let subject=subject.clone();let weak=weak.clone();Box::pin(async move{if let(Some(peer),Some(candidate))=(weak.upgrade(),candidate){if !peer.stopped.load(Ordering::Acquire)&&peer.native.admission.current().is_ok(){if let Ok(candidate)=candidate.to_json(){let _=candidates.send(IceCandidateEvent{channel_id:cid,peer_id:subject,candidate});}}}})}));
        let weak=Arc::downgrade(&peer);pc.on_track(Box::new(move|_,_,_|{let weak=weak.clone();Box::pin(async move{if let Some(peer)=weak.upgrade(){peer.stop();let _=peer.pc.close().await;}})}));
        let weak=Arc::downgrade(self);let cid=channel.to_owned();let subject=pid.to_owned();let generation=admission.generation;
        pc.on_peer_connection_state_change(Box::new(move|state|{let weak=weak.clone();let cid=cid.clone();let subject=subject.clone();Box::pin(async move{if matches!(state,RTCPeerConnectionState::Closed|RTCPeerConnectionState::Failed){if let Some(service)=weak.upgrade(){service.drop_peer_if_generation(&cid,&subject,generation);}}})}));
        // The server remains the outer offerer. A client offer is refused before
        // installing application callbacks, preserving one fixed channel owner.
        if offer.is_some(){peer.stop();let _=pc.close().await;return Err(refused());}
        let dc=pc.create_data_channel(native_frame::LABEL,None).await.map_err(crypto_error)?;
        native.bind(Arc::downgrade(self),Arc::downgrade(&peer),channel.into(),pid.into(),dc);
        let response=pc.create_offer(None).await.map_err(crypto_error)?;pc.set_local_description(response.clone()).await.map_err(crypto_error)?;
        admission.current()?;
        if let Some(old)=room.peers.insert(pid.into(),peer){old.stop();let _=old.pc.close().await;}
        for event in self.media_states(channel){let _=self.media_state_tx.send(event);}Ok(response)
    }
    /// A hosted browser may use this native outer carrier only after the
    /// independently admitted voice offer installed this exact current peer.
    pub fn native_carrier_binding(&self,channel:&str,pid:&str)->Result<(Arc<dyn crate::native_carrier::CarrierAuthority>,Vec<IceServer>),VoiceError>{
        let peer=self.rooms.get(channel).and_then(|room|room.peers.get(pid).map(|value|value.value().clone())).ok_or_else(refused)?;
        if peer.stopped.load(Ordering::Acquire){return Err(refused());}
        peer.native.admission.current()?;
        let authority:Arc<dyn crate::native_carrier::CarrierAuthority>=Arc::new(OuterCarrierAuthority{peer:Arc::downgrade(&peer)});
        Ok((authority,self.config.ice_servers.clone()))
    }
    fn rtc_config(&self)->RTCConfiguration{let mut ice_servers:Vec<_>=self.config.ice_servers.iter().map(|s|RTCIceServer{urls:s.urls.clone(),username:s.username.clone(),credential:s.credential.clone(),..Default::default()}).collect();if ice_servers.is_empty(){ice_servers.push(RTCIceServer{urls:vec!["stun:stun.l.google.com:19302".into()],..Default::default()});}RTCConfiguration{ice_servers,..Default::default()}}
    pub async fn handle_renegotiation_answer(&self,channel:&str,pid:&str,sdp:&str)->Result<(),VoiceError>{let peer=self.rooms.get(channel).and_then(|room|room.peers.get(pid).map(|p|p.value().clone())).ok_or_else(refused)?;peer.native.admission.current()?;if sdp.len()>65536{return Err(refused());}peer.pc.set_remote_description(RTCSessionDescription::answer(sdp.into()).map_err(crypto_error)?).await.map_err(crypto_error)?;peer.native.admission.current()}
    pub async fn complete_initial_negotiation(&self,_:&str,_:&str){}
    pub async fn add_ice_candidate(&self,channel:&str,pid:&str,candidate:RTCIceCandidateInit)->Result<(),VoiceError>{let peer=self.rooms.get(channel).and_then(|room|room.peers.get(pid).map(|p|p.value().clone())).ok_or_else(refused)?;peer.native.admission.current()?;peer.pc.add_ice_candidate(candidate).await.map_err(crypto_error)?;peer.native.admission.current()}
    fn receive_native(&self,channel:&str,pid:&str,peer:&Arc<PeerSession>,receipt:RecordReceipt)->Result<(),VoiceError>{
        let(frame_bytes,ssrc)=receipt.with_current(|message|match message{RecordMessage::Frame{ssrc,bytes,..}=>Some((bytes.clone(),*ssrc)),_=>None}).map_err(crypto_error)?.ok_or_else(refused)?;
        let frame=Frame::parse(&frame_bytes)?;
        if frame.sender!=pid||frame.generation!=peer.generation||native_frame::CLIENT_SSRC[usize::from(frame.kind)]!=ssrc{return Err(refused());}
        let revision=peer.media_state.read().map_err(|_|refused())?.revision;
        let fence:Arc<dyn RecordSourceFence>=Arc::new(PublicationFence{peer:Arc::downgrade(peer),revision,kind:frame.kind});
        #[cfg(not(test))]
        let source=VoiceSource{receipt,generation:peer.generation,revision,channel:Arc::from(channel),speaker:Arc::from(pid),fence:fence.clone()};
        #[cfg(test)]
        let source=VoiceSource{receipt:Some(receipt),generation:peer.generation,revision,channel:Arc::from(channel),speaker:Arc::from(pid),fence:fence.clone()};
        if !source.current(){return Ok(());}
        let peers:Vec<_>=self.rooms.get(channel).map(|room|room.peers.iter().filter(|p|p.key()!=pid).map(|p|p.value().clone()).collect()).unwrap_or_default();
        for destination in peers{let _=destination.native.queue_frame(Some(&source),frame.kind,&frame_bytes,fence.clone());}
        if frame.kind==0{
            let raw=source.with_current(||peer.native.decoder.lock().map_err(|_|refused())?.decode(frame.encoded))??;
            source.with_current(||{let _=self.stt_tap_tx.send(SttTapFrame{channel_id:channel.into(),speaker_pseudonym:pid.into(),pcm_s16le:raw,authority:source.clone()});})?;
        }Ok(())
    }
    pub fn publish_caption(&self,channel:&str,speaker:&str,text:&str,source:&VoiceSource)->Result<(),VoiceError>{
        if text.len()>32768||!source.matches(channel,speaker){return Err(refused());}let bytes=serde_json::to_vec(&serde_json::json!({"type":"voice_transcription","channelId":channel,"speaker":speaker,"text":text})).map_err(crypto_error)?;
        let peers:Vec<_>=self.rooms.get(channel).map(|room|room.peers.iter().map(|p|p.value().clone()).collect()).unwrap_or_default();
        for peer in peers{if let Ok(records)=peer.native.records(){if let Some(receipt)=source.receipt(){if records.send_data_from(receipt,1,true,&bytes,Some(source.fence.clone())).is_ok(){peer.native.wake.notify_one();}}}}Ok(())
    }
    /// The actual server caller installs a current identity/policy authority.
    /// A legacy join token alone cannot become an ongoing audio capability.
    pub fn admit_agent(&self,channel:&str,id:&str,authority:Arc<dyn RecordSourceFence>)->Result<(),VoiceError>{
        let mut result=None;
        authority.with_current(&mut||{
            result=Some((||{
                let room=self.room(channel)?;
                if id.is_empty()||id.len()>256||(room.agents.len()>=64&&!room.agents.contains_key(id)){return Err(refused());}
                let publication=Arc::new(AgentPublication{authority:authority.clone(),active:RwLock::new(true),
                    generation:self.reserve_generation()?,timestamp:AtomicU64::new(0)});
                if let Some(old)=room.agents.insert(id.into(),publication){*old.active.write().unwrap_or_else(|p|p.into_inner())=false;}
                Ok(())
            })());Ok(())
        }).map_err(crypto_error)?;
        result.ok_or_else(refused)?
    }
    pub fn agent_source(&self,channel:&str,id:&str)->Result<AgentVoiceSource,VoiceError>{
        let publication=self.rooms.get(channel).and_then(|room|room.agents.get(id).map(|a|a.value().clone())).ok_or_else(refused)?;
        let source=AgentVoiceSource{publication,channel:Arc::from(channel),subject:Arc::from(id)};
        source.with_current(||())?;Ok(source)
    }
    pub async fn add_agent(&self,channel:&str,id:&str)->Result<(),VoiceError>{self.agent_source(channel,id).map(|_|())}
    pub async fn inject_agent_opus_authorized(&self,source:&AgentVoiceSource,opus:&[u8],duration:Duration)->Result<(),VoiceError>{
        let room=self.rooms.get(&*source.channel).map(|r|r.value().clone()).ok_or_else(refused)?;
        let publication=room.agents.get(&*source.subject).map(|a|a.value().clone()).ok_or_else(refused)?;
        if !Arc::ptr_eq(&publication,&source.publication){return Err(refused());}
        let bytes=source.with_current(||{
            let micros=u32::try_from(duration.as_micros()).map_err(|_|refused())?;
            let timestamp=publication.timestamp.fetch_add(u64::from(micros),Ordering::AcqRel);
            Frame{kind:0,generation:publication.generation,sender:&source.subject,timestamp_us:timestamp,
                duration_us:micros,key_frame:true,encoded:opus}.encode()
        })??;
        let fence:Arc<dyn RecordSourceFence>=Arc::new(AgentFence{publication});
        let peers:Vec<_>=room.peers.iter().map(|p|p.value().clone()).collect();drop(room);
        for peer in peers{peer.native.queue_frame(None,0,&bytes,fence.clone())?;}Ok(())
    }
    pub async fn inject_agent_opus(&self,_channel:&str,_id:&str,_opus:&[u8],_duration:Duration)->Result<(),VoiceError>{
        Err(refused())
    }
}

#[derive(Default)]struct SttOpusDecoder{decoder:Option<OpusDecoder>}
impl SttOpusDecoder{
    fn decode(&mut self,payload:&[u8])->Result<Vec<u8>,VoiceError>{
        if payload.is_empty(){return Err(refused());}
        if self.decoder.is_none(){self.decoder=Some(OpusDecoder::new(OpusChannels::Mono,OpusSampleRate::Hz48000).map_err(|e|VoiceError::Codec(format!("{e:?}")))?);}
        let mut pcm=vec![0.0;5760];let count=self.decoder.as_mut().ok_or_else(refused)?.decode_float_to_slice(payload,&mut pcm,false).map_err(|e|VoiceError::Codec(format!("{e:?}")))?;
        let mut bytes=Vec::with_capacity(count*2);for sample in &pcm[..count]{let value=(*sample*i16::MAX as f32).round().clamp(i16::MIN as f32,i16::MAX as f32)as i16;bytes.extend_from_slice(&value.to_le_bytes());}Ok(bytes)
    }
}
