//! Native telephone audio over the enrolled hybrid DTLS/SRTP and SFrame peer.
//! Browser descriptions select codecs only; provider signaling and owner
//! enrollment independently fix the remote endpoint and proof relation.
use crate::{error::VoiceError,native_carrier::CarrierAuthority};
use super::{native_voice_authority::Enrollment,native_voice_codec::VoiceCodecs,native_voice_wire as wire};
use base64::{engine::general_purpose::STANDARD,Engine};
use bytes::Bytes;
use protected_rtc::{
    media_stream::MediaStreamTrack,
    peer_connection::configuration::{RTCAnswerOptions,RTCOfferOptions},
    rtp::{Packet,header::Header},
    rtp_transceiver::{RTCRtpTransceiverDirection,RTCRtpTransceiverInit,
        rtp_sender::{RTCRtpCodingParameters,RTCRtpEncodingParameters,RTCRtpParameters,RtpCodecKind}},
    statistics::StatsSelector,
};
use protected_webrtc::{
    media_stream::{Track,track_local::{TrackLocal,static_rtp::TrackLocalStaticRTP},
        track_remote::{TrackRemote,TrackRemoteEvent}},
    peer_connection::{MediaEngine,NoopInterceptor,PeerConnection,PeerConnectionBuilder,
        PeerConnectionEventHandler,RTCIceCandidateInit,RTCIceConnectionState,
        RTCIceGatheringState,RTCPeerConnectionState,RTCSignalingState,
        RTCPeerConnectionIceEvent,RTCPeerConnectionIceErrorEvent},
    rtp_transceiver::RtpTransceiver,
    security::payload::MediaProtectionEntry,
};
use serde_json::{Value,json};
use std::{collections::{BTreeMap,BTreeSet},future::Future,io,
    sync::{Arc,Mutex,Weak,atomic::{AtomicBool,AtomicU64,Ordering}},
    time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
use tokio::{sync::{mpsc,Mutex as AsyncMutex,Notify,Semaphore},task::JoinHandle};
use zeroize::{Zeroize,Zeroizing};

pub type VoiceResult<T> = Result<T,VoiceError>;
pub(super) fn refused()->VoiceError{VoiceError::WebRtc("native telephone peer is unavailable".into())}
const CONTROL:Duration=Duration::from_secs(10);
const HANDSHAKE:Duration=Duration::from_secs(30);
const MAX_EVENTS:usize=128;
const MAX_SAFE:u64=9_007_199_254_740_991;

/// Supplied by the actual authenticated host/product connection, never JSON.
pub trait NativeVoiceAuthority:CarrierAuthority {
    fn deadline_unix_ms(&self)->io::Result<u64>;
}
/// Constructed only from the provider's received, TLS-admitted signaling frame.
pub struct ProviderSdp {pub call_sid:String,pub sdp:String}

fn now_ms()->VoiceResult<u64>{
    SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|refused())?
        .as_millis().try_into().map_err(|_|refused())
}
fn named(value:&str)->bool{
    !value.is_empty()&&value.len()<=256&&!value.chars().any(char::is_control)
}
fn direction(value:&str)->VoiceResult<RTCRtpTransceiverDirection>{
    if !matches!(value,"sendrecv"|"sendonly"|"recvonly"|"inactive"){return Err(refused());}
    Ok(value.into())
}
#[derive(Clone)]
struct View {
    signaling:String,connection:String,ice:String,gathering:String,
    local_candidates:Vec<Value>,remote_candidates:Vec<Value>,remote_track:bool,
    tone_buffer:String,tone_duration:u64,tone_gap:u64,
}
struct Shared {
    view:Mutex<View>,owner:Mutex<Weak<NativeVoicePeer>>,pending:Mutex<Vec<Value>>,wake:Notify,
}
impl Shared {
    fn owner(&self)->Option<Arc<NativeVoicePeer>>{self.owner.lock().ok()?.upgrade()}
    fn queue(&self,event:Value){
        let accepted=self.pending.lock().map(|mut values|{
            if values.len()>=128{return false;}
            values.push(event);true
        }).unwrap_or(false);
        if !accepted{if let Some(peer)=self.owner(){peer.stop();}}
        self.wake.notify_one();
    }
    fn update(&self,change:impl FnOnce(&mut View)){
        match self.view.lock(){Ok(mut view)=>change(&mut view),Err(_)=>{if let Some(p)=self.owner(){p.stop();}}}
        self.wake.notify_one();
    }
}
#[async_trait::async_trait]
impl PeerConnectionEventHandler for Shared {
    async fn on_negotiation_needed(&self){self.wake.notify_one();}
    async fn on_ice_candidate(&self,event:RTCPeerConnectionIceEvent){
        let candidate=match event.candidate.to_json().and_then(|v|
            serde_json::to_value(v).map_err(|_|protected_rtc::shared::error::Error::Other("candidate".into()))){
            Ok(value)=>value,Err(_)=>{if let Some(p)=self.owner(){p.stop();}return;}
        };
        self.update(|v|{if v.local_candidates.len()<128&&!v.local_candidates.contains(&candidate){
            v.local_candidates.push(candidate.clone());
        }});
        self.queue(json!({"type":"candidate","candidate":candidate}));
    }
    async fn on_ice_candidate_error(&self,_event:RTCPeerConnectionIceErrorEvent){
        // A failed candidate is not a fabricated peer failure; the maintained
        // ICE state machine decides whether another admitted pair succeeds.
        self.wake.notify_one();
    }
    async fn on_signaling_state_change(&self,state:RTCSignalingState){
        self.update(|v|v.signaling=state.to_string());
    }
    async fn on_ice_connection_state_change(&self,state:RTCIceConnectionState){
        self.update(|v|v.ice=state.to_string());
    }
    async fn on_ice_gathering_state_change(&self,state:RTCIceGatheringState){
        self.update(|v|v.gathering=state.to_string());
        if state.to_string()=="complete"{self.queue(json!({"type":"candidate","candidate":null}));}
    }
    async fn on_connection_state_change(&self,state:RTCPeerConnectionState){
        self.update(|v|v.connection=state.to_string());
    }
    async fn on_track(&self,track:Arc<dyn TrackRemote>){
        if let Some(p)=self.owner(){p.receive(track);}
    }
}
struct Input {
    current:Option<wire::Input>,revision:u64,last_timestamp:Option<u64>,
    sequence:u16,timestamp:u32,dtmf_sequence:u16,dtmf_timestamp:u32,
}
pub struct NativeVoicePeer {
    pc:Arc<dyn PeerConnection>,track:Arc<TrackLocalStaticRTP>,transceiver:Arc<dyn RtpTransceiver>,
    enrollment:Enrollment,authority:Arc<dyn NativeVoiceAuthority>,
    audio:MediaProtectionEntry,dtmf:Option<MediaProtectionEntry>,
    remote:BTreeMap<u32,MediaProtectionEntry>,shared:Arc<Shared>,
    input:Mutex<Input>,codecs:Mutex<VoiceCodecs>,call_sid:Mutex<Option<String>>,
    generated_local:Mutex<Vec<Value>>,applied_local:Mutex<Option<String>>,announced:AtomicBool,
    handshake:Mutex<Option<Instant>>,closed:AtomicBool,finished:AtomicBool,revision:AtomicU64,
    control:AsyncMutex<()>,snapshot:AsyncMutex<()>,closing:AsyncMutex<()>,captures:Semaphore,
    sender:mpsc::Sender<Value>,events:AsyncMutex<mpsc::Receiver<Value>>,
    tasks:Mutex<Vec<JoinHandle<()>>>,dtmf_task:AsyncMutex<Option<JoinHandle<()>>>,
    stop_notice:Notify,
}
impl NativeVoicePeer {
    pub async fn open(scope_sha512:[u8;64],configuration:Value,
        authority:Arc<dyn NativeVoiceAuthority>)->VoiceResult<Arc<Self>>
    {
        wire::bounded(&configuration,32*1024)?;
        let enrollment=Enrollment::open(scope_sha512,authority.clone())?;
        enrollment.current()?;
        let config=wire::configuration(&enrollment.configuration,&configuration)?;
        let mut local=enrollment.plan.entries().iter().filter(|m|m.sender==enrollment.local).cloned().collect::<Vec<_>>();
        // One audio coding is selected independently for this session; an
        // optional telephone-event coding uses its own enrolled SSRC.
        local.sort_by_key(|m|m.codec=="audio/telephone-event");
        if local.is_empty()||local.len()>2||local[0].codec=="audio/telephone-event"
            ||local.iter().filter(|m|m.codec!="audio/telephone-event").count()!=1{return Err(refused());}
        let audio=local[0].clone();
        let dtmf=local.get(1).cloned();
        if local.iter().any(|m|m.stream_id!=audio.stream_id||m.track_id!=audio.track_id){return Err(refused());}
        let remote: BTreeMap<_,_>=enrollment.plan.entries().iter().filter(|m|m.sender!=enrollment.local)
            .map(|m|(m.ssrc,m.clone())).collect();
        if remote.is_empty()||remote.len()>2||remote.values().filter(|m|m.codec!="audio/telephone-event").count()!=1
            ||remote.values().any(|m|m.codec!="audio/telephone-event"&&m.codec!=audio.codec){return Err(refused());}
        let shared=Arc::new(Shared{view:Mutex::new(View{
            signaling:RTCSignalingState::Stable.to_string(),
            connection:RTCPeerConnectionState::New.to_string(),
            ice:RTCIceConnectionState::New.to_string(),gathering:RTCIceGatheringState::New.to_string(),
            local_candidates:vec![],remote_candidates:vec![],remote_track:false,
            tone_buffer:String::new(),tone_duration:100,tone_gap:70,
        }),owner:Mutex::new(Weak::new()),pending:Mutex::new(vec![]),wake:Notify::new()});
        let mut engine=MediaEngine::default();let mut registered=BTreeSet::new();
        for entry in enrollment.plan.entries(){
            if registered.insert(entry.codec.clone()){
                engine.register_codec(wire::codec(&entry.codec)?,RtpCodecKind::Audio).map_err(|_|refused())?;
            }
        }
        let pc:Arc<dyn PeerConnection>=Arc::new(tokio::time::timeout(CONTROL,
            PeerConnectionBuilder::<&'static str,NoopInterceptor>::new()
                .with_configuration(config).with_media_engine(engine)
                .with_peer_authenticator(enrollment.authenticator.clone())
                .with_media_protection_plan(enrollment.plan.clone()).with_handler(shared.clone())
                .with_udp_addrs(vec!["0.0.0.0:0"]).build()
        ).await.map_err(|_|refused())?.map_err(|_|refused())?);
        let mut encodings=Vec::with_capacity(local.len());
        for entry in &local{encodings.push(RTCRtpEncodingParameters{
            rtp_coding_parameters:RTCRtpCodingParameters{ssrc:Some(entry.ssrc),..Default::default()},
            active:true,codec:wire::codec(&entry.codec)?.rtp_codec,max_bitrate:if entry.codec=="audio/opus"{64_000}else{0},
            ..Default::default()
        });}
        let track=Arc::new(TrackLocalStaticRTP::new(MediaStreamTrack::new(
            audio.stream_id.clone(),audio.track_id.clone(),"Native authorized telephone audio".into(),
            RtpCodecKind::Audio,encodings.clone())));
        track.set_enabled(false).await;
        let transceiver=match tokio::time::timeout(CONTROL,pc.add_transceiver_from_track(track.clone(),Some(RTCRtpTransceiverInit{
            direction:RTCRtpTransceiverDirection::Sendrecv,streams:vec![audio.stream_id.clone()],send_encodings:encodings,
        }))).await {
            Ok(Ok(value))=>value,_=>{let _=tokio::time::timeout(CONTROL,pc.close()).await;return Err(refused());}
        };
        let mut random=[0u8;12];
        if getrandom_04::fill(&mut random).is_err(){let _=tokio::time::timeout(CONTROL,pc.close()).await;return Err(refused());}
        let codecs=match VoiceCodecs::new(){Ok(v)=>v,Err(e)=>{let _=tokio::time::timeout(CONTROL,pc.close()).await;return Err(e);}};
        let (sender,events)=mpsc::channel(MAX_EVENTS);
        let peer=Arc::new(Self{pc,track,transceiver,enrollment,authority,audio,dtmf,remote,shared:shared.clone(),
            input:Mutex::new(Input{current:None,revision:0,last_timestamp:None,
                sequence:u16::from_le_bytes([random[0],random[1]]),
                timestamp:u32::from_le_bytes(random[2..6].try_into().map_err(|_|refused())?),
                dtmf_sequence:u16::from_le_bytes([random[6],random[7]]),
                dtmf_timestamp:u32::from_le_bytes(random[8..12].try_into().map_err(|_|refused())?)}),
            codecs:Mutex::new(codecs),call_sid:Mutex::new(None),generated_local:Mutex::new(vec![]),
            applied_local:Mutex::new(None),announced:AtomicBool::new(false),handshake:Mutex::new(None),
            closed:AtomicBool::new(false),finished:AtomicBool::new(false),revision:AtomicU64::new(0),
            control:AsyncMutex::new(()),snapshot:AsyncMutex::new(()),closing:AsyncMutex::new(()),captures:Semaphore::new(4),
            sender,events:AsyncMutex::new(events),tasks:Mutex::new(vec![]),
            dtmf_task:AsyncMutex::new(None),stop_notice:Notify::new(),
        });
        random.zeroize();
        *shared.owner.lock().map_err(|_|refused())?=Arc::downgrade(&peer);
        if let Err(e)=peer.check_current(){peer.close().await;return Err(e);}
        peer.start_watchdog()?;
        Ok(peer)
    }
    pub fn check_current(&self)->VoiceResult<()>{
        if self.closed.load(Ordering::Acquire){return Err(refused());}
        let result=(||{
            self.enrollment.current()?;
            if self.authority.deadline_unix_ms().map_err(|_|refused())?<=now_ms()?{return Err(refused());}
            Ok(())
        })();
        if result.is_err(){self.stop();}result
    }
    pub fn stop(&self){
        if !self.closed.swap(true,Ordering::AcqRel){
            self.enrollment.stop();self.stop_notice.notify_waiters();self.shared.wake.notify_waiters();
        }
    }
    pub async fn close(&self){
        self.stop();
        let _closing=self.closing.lock().await;
        if self.finished.load(Ordering::Acquire){return;}
        let handles=self.tasks.lock().map(|mut tasks|std::mem::take(&mut *tasks)).unwrap_or_default();
        for handle in &handles{handle.abort();}
        for handle in handles{let _=handle.await;}
        if let Some(handle)=self.dtmf_task.lock().await.take(){handle.abort();let _=handle.await;}
        let _=tokio::time::timeout(CONTROL,self.pc.close()).await;
        if let Ok(mut codecs)=self.codecs.lock(){codecs.reset();}
        let mut events=self.events.lock().await;events.close();
        while events.try_recv().is_ok(){}
        self.finished.store(true,Ordering::Release);
    }
    pub async fn read(&self)->Option<Value>{
        if self.closed.load(Ordering::Acquire){return None;}
        let mut events=self.events.lock().await;
        if self.closed.load(Ordering::Acquire){return None;}
        tokio::select!{biased;
            _=self.stop_notice.notified()=>None,
            value=events.recv()=>value,
        }
    }
    async fn bounded<F,T>(&self,future:F)->VoiceResult<T>
    where F:Future<Output=VoiceResult<T>> {
        self.check_current()?;
        let value=tokio::select!{biased;
            _=self.stop_notice.notified()=>Err(refused()),
            value=tokio::time::timeout(CONTROL,future)=>value.map_err(|_|refused())?,
        };
        if value.is_err(){self.stop();return value;}
        self.check_current()?;value
    }
    fn emit(&self,value:Value,payload:bool)->VoiceResult<()>{
        self.check_current()?;wire::bounded(&value,1024*1024)?;
        let mut result=Err(refused());let mut value=Some(value);
        let mut effect=||{result=match value.take(){Some(value)=>self.sender.try_send(value).map_err(|_|refused()),None=>Err(refused())};};
        if payload{self.pc.with_authorized_payload(&mut effect).map_err(|_|refused())?;}
        else{self.enrollment.authenticator.with_enrolled(||effect()).map_err(|_|refused())?;}
        if result.is_err(){self.stop();}result
    }
    fn retain_task(&self,handle:JoinHandle<()>)->VoiceResult<()>{
        let mut tasks=self.tasks.lock().map_err(|_|refused())?;
        if tasks.len()>=4{handle.abort();self.stop();return Err(refused());}
        tasks.push(handle);Ok(())
    }
    fn start_watchdog(self:&Arc<Self>)->VoiceResult<()>{
        let weak=Arc::downgrade(self);let shared=self.shared.clone();
        self.retain_task(tokio::spawn(async move{
            let mut tick=tokio::time::interval(Duration::from_millis(100));
            let mut last=Instant::now();
            loop{
                tokio::select!{_=tick.tick()=>{},_=shared.wake.notified()=>{}}
                let Some(peer)=weak.upgrade()else{break};
                let failed=peer.check_current().is_err()
                    ||peer.handshake.lock().map(|d|d.is_some_and(|d|Instant::now()>=d)
                        &&peer.pc.with_authorized_payload(&mut||{}).is_err()).unwrap_or(true)
                    ||peer.shared.view.lock().map(|v|matches!(v.connection.as_str(),"failed"|"closed")
                        ||matches!(v.ice.as_str(),"failed"|"closed")).unwrap_or(true);
                if failed{
                    peer.stop();let pc=peer.pc.clone();drop(peer);
                    let _=tokio::time::timeout(CONTROL,pc.close()).await;break;
                }
                if peer.announced.load(Ordering::Acquire){
                    let pending=peer.shared.pending.lock().map(|mut v|std::mem::take(&mut *v)).unwrap_or_default();
                    for event in pending{if peer.emit(event,false).is_err(){peer.stop();break;}}
                }
                if peer.announced.load(Ordering::Acquire)&&last.elapsed()>=Duration::from_millis(500){
                    if peer.publish_state().await.is_err(){peer.stop();}
                    last=Instant::now();
                }
            }
        }))
    }
    async fn records(&self)->VoiceResult<Vec<Value>>{
        let report=self.pc.get_stats(Instant::now(),StatsSelector::None).await;
        wire::stats(&report)
    }
    async fn snapshot_inner(&self)->VoiceResult<Value>{
        self.check_current()?;
        let local=self.pc.local_description().await;
        let remote=self.pc.remote_description().await;
        let trickle=self.pc.can_trickle_ice_candidates().await;
        let mid=self.transceiver.mid().await.map_err(|_|refused())?;
        let direction=self.transceiver.direction().await.map_err(|_|refused())?.to_string();
        let actual=self.transceiver.current_direction().await.map_err(|_|refused())?;
        let current=if actual==RTCRtpTransceiverDirection::Unspecified{Value::Null}else{json!(actual.to_string())};
        let sender=self.transceiver.sender().await.map_err(|_|refused())?.ok_or_else(refused)?;
        let mut send=sender.get_parameters().await.map_err(|_|refused())?;
        send.encodings.sort_by_key(|e|e.rtp_coding_parameters.ssrc!=Some(self.audio.ssrc));
        if send.encodings.len()>2||send.encodings.iter().enumerate().any(|(i,e)|
            e.rtp_coding_parameters.ssrc!=if i==0{Some(self.audio.ssrc)}else{self.dtmf.as_ref().map(|d|d.ssrc)}){
            return Err(refused());
        }
        let receive=match self.transceiver.receiver().await.map_err(|_|refused())?{
            Some(receiver)=>wire::parameters(&receiver.get_parameters().await.map_err(|_|refused())?.rtp_parameters),
            None=>wire::parameters(&RTCRtpParameters::default()),
        };
        let records=self.records().await?;
        let transport=records.iter().find(|v|v["type"]=="transport");
        let dtls=transport.and_then(|v|v["dtlsState"].as_str()).unwrap_or("new");
        let role=transport.and_then(|v|v["iceRole"].as_str()).unwrap_or("unknown");
        if !matches!(role,"unknown"|"controlling"|"controlled")
            ||!matches!(dtls,"new"|"connecting"|"connected"|"closed"|"failed"){return Err(refused());}
        let mut certificates=Vec::new();let mut seen=BTreeSet::new();
        let mut cert=transport.and_then(|v|v["remoteCertificateId"].as_str()).map(str::to_owned);
        while let Some(id)=cert{
            if !seen.insert(id.clone())||seen.len()>8{return Err(refused());}
            let entry=records.iter().find(|v|v["type"]=="certificate"&&v["id"]==id).ok_or_else(refused)?;
            let encoded=entry["base64Certificate"].as_str().ok_or_else(refused)?;
            if encoded.len()>24*1024||STANDARD.decode(encoded).map_err(|_|refused())?.len()>16*1024{return Err(refused());}
            certificates.push(encoded.to_owned());
            cert=entry["issuerCertificateId"].as_str().filter(|v|!v.is_empty()).map(str::to_owned);
        }
        let view=self.shared.view.lock().map_err(|_|refused())?.clone();
        let ready=self.pc.with_authorized_payload(&mut||{}).is_ok();
        let revision=self.revision.fetch_add(1,Ordering::AcqRel).checked_add(1).filter(|v|*v<=MAX_SAFE).ok_or_else(refused)?;
        let value=json!({
            "revision":revision,"mediaAuthorized":ready,"localDescription":local,"remoteDescription":remote,
            "signalingState":view.signaling,"connectionState":view.connection,
            "iceConnectionState":view.ice,"iceGatheringState":view.gathering,
            "canTrickleIceCandidates":trickle,
            "transceiver":{"mid":mid,"direction":direction,"currentDirection":current},
            "senderParameters":wire::sender_parameters(&send),"receiverParameters":receive,
            "dtmf":{"canInsertDTMF":self.dtmf.is_some()&&ready&&actual.has_send(),
                "toneBuffer":view.tone_buffer,"duration":view.tone_duration,"interToneGap":view.tone_gap},
            "dtls":{"state":dtls,"remoteCertificates":certificates},
            "ice":{"role":role,"state":view.ice,"gatheringState":view.gathering,
                "localCandidates":view.local_candidates,"remoteCandidates":view.remote_candidates,
                "selectedPair":wire::selected_pair(&records,&view.local_candidates,&view.remote_candidates)},
            "remoteTrack":view.remote_track
        });
        wire::bounded(&value,1024*1024)?;self.check_current()?;Ok(value)
    }
    pub async fn state(&self)->VoiceResult<Value>{
        let value=self.bounded(async{let _hold=self.snapshot.lock().await;self.snapshot_inner().await}).await?;
        self.announced.store(true,Ordering::Release);Ok(value)
    }
    async fn publish_state(&self)->VoiceResult<()>{
        self.bounded(async{
            let _hold=self.snapshot.lock().await;
            let state=self.snapshot_inner().await?;
            self.emit(json!({"type":"state","state":state}),false)
        }).await
    }
    fn retain_local(&self,description:Value)->VoiceResult<Value>{
        let mut generated=self.generated_local.lock().map_err(|_|refused())?;
        generated.clear();
        generated.push(description.clone());Ok(description)
    }
    /// Admit outgoing signaling against this peer's actual local negotiation.
    pub async fn validate_local_sdp(&self,sdp:&str)->VoiceResult<()>{
        self.check_current()?;
        if sdp.len()>128*1024{return Err(refused());}
        let current=match tokio::time::timeout(CONTROL,self.pc.local_description()).await{
            Ok(value)=>value,Err(_)=>{self.stop();return Err(refused());}
        };
        self.check_current()?;
        if current.as_ref().is_some_and(|value|wire::same_signaling_facts(&value.sdp,sdp).is_ok()){return Ok(());}
        let applied=self.applied_local.lock().map_err(|_|refused())?;
        // An SDP mismatch is a pure lookup miss. The host selects a unique
        // peer; it retires its scope if none or several match.
        wire::same_signaling_facts(applied.as_ref().ok_or_else(refused)?,sdp)
    }
    fn negotiating(&self)->VoiceResult<()>{
        let mut deadline=self.handshake.lock().map_err(|_|refused())?;
        if deadline.is_none(){*deadline=Some(Instant::now()+HANDSHAKE);}Ok(())
    }
    pub async fn command(self:&Arc<Self>,operation:Value,provider_sdp:Option<ProviderSdp>)->VoiceResult<Value>{
        wire::bounded(&operation,256*1024)?;
        let command:wire::Operation=serde_json::from_value(operation).map_err(|_|refused())?;
        if matches!(&command,wire::Operation::Close){self.close().await;return Ok(Value::Null);}
        self.check_current()?;
        if let wire::Operation::Capture{samples_base64,timestamp_us,revision}=command{
            return self.bounded(self.capture(samples_base64,timestamp_us,revision)).await;
        }
        self.bounded(async{
            let _hold=self.control.lock().await;
            let value=match command{
                wire::Operation::CreateOffer{options}=>{
                    wire::bounded(&options,4096)?;wire::exact_keys(&options,&["iceRestart","offerToReceiveAudio","offerToReceiveVideo","voiceActivityDetection"])?;
                    if options.get("offerToReceiveVideo").is_some_and(|v|v!=false){return Err(refused());}
                    let restart=options.get("iceRestart").map(|v|v.as_bool().ok_or_else(refused)).transpose()?.unwrap_or(false);
                    let value=serde_json::to_value(self.pc.create_offer(Some(RTCOfferOptions{ice_restart:restart,..Default::default()}))
                        .await.map_err(|_|refused())?).map_err(|_|refused())?;
                    self.retain_local(value)?
                }
                wire::Operation::CreateAnswer{options}=>{
                    wire::bounded(&options,4096)?;wire::exact_keys(&options,&["voiceActivityDetection"])?;
                    let vad=options.get("voiceActivityDetection").map(|v|v.as_bool().ok_or_else(refused)).transpose()?.unwrap_or(true);
                    let value=serde_json::to_value(self.pc.create_answer(Some(RTCAnswerOptions{voice_activity_detection:vad,..Default::default()}))
                        .await.map_err(|_|refused())?).map_err(|_|refused())?;
                    self.retain_local(value)?
                }
                wire::Operation::SetLocalDescription{description}=>{
                    let selected=wire::description(&description)?;
                    if description["type"]!="rollback"{
                        let generated=self.generated_local.lock().map_err(|_|refused())?;
                        if !generated.iter().rev().any(|value|value["type"]==description["type"]
                            &&value["sdp"].as_str().is_some_and(|native|wire::same_signaling_facts(native,&selected.sdp).is_ok())){
                            return Err(refused());
                        }
                    }
                    let applied=if description["type"]=="rollback"{None}else{Some(selected.sdp.clone())};
                    self.pc.set_local_description(selected).await.map_err(|_|refused())?;
                    *self.applied_local.lock().map_err(|_|refused())?=applied;
                    self.generated_local.lock().map_err(|_|refused())?.clear();
                    if self.pc.remote_description().await.is_some(){self.negotiating()?;}
                    Value::Null
                }
                wire::Operation::SetRemoteDescription{description}=>{
                    let observed=provider_sdp.ok_or_else(refused)?;
                    if observed.call_sid.len()!=34||!observed.call_sid.starts_with("CA")
                        ||!observed.call_sid[2..].bytes().all(|b|b.is_ascii_hexdigit()){return Err(refused());}
                    let selected=wire::description(&description)?;
                    wire::same_signaling_facts(&observed.sdp,&selected.sdp)?;
                    {
                        let mut call=self.call_sid.lock().map_err(|_|refused())?;
                        if call.as_ref().is_some_and(|id|id!=&observed.call_sid){return Err(refused());}
                        *call=Some(observed.call_sid);
                    }
                    let candidates=wire::ice_from_sdp(&selected.sdp);
                    self.pc.set_remote_description(selected).await.map_err(|_|refused())?;
                    self.shared.update(|v|v.remote_candidates=candidates);
                    if self.pc.local_description().await.is_some(){self.negotiating()?;}
                    Value::Null
                }
                wire::Operation::Candidate{candidate}=>{
                    let candidate=if candidate.is_null(){json!({"candidate":"","sdpMid":null,"sdpMLineIndex":null,"usernameFragment":null})}else{candidate};
                    wire::bounded(&candidate,4096)?;wire::exact_keys(&candidate,&["candidate","sdpMid","sdpMLineIndex","usernameFragment"])?;
                    let init:RTCIceCandidateInit=serde_json::from_value(candidate.clone()).map_err(|_|refused())?;
                    if init.candidate.len()>2048{return Err(refused());}
                    // Trickle candidates must already exist in authenticated
                    // provider signaling supplied for this exact call.
                    if !init.candidate.is_empty(){
                        let observed=provider_sdp.ok_or_else(refused)?;
                        if self.call_sid.lock().map_err(|_|refused())?.as_ref()!=Some(&observed.call_sid)
                            ||!wire::ice_from_sdp(&observed.sdp).iter().any(|v|v["candidate"]==init.candidate){return Err(refused());}
                    }
                    self.pc.add_ice_candidate(init).await.map_err(|_|refused())?;
                    self.shared.update(|v|{if !candidate["candidate"].as_str().unwrap_or("").is_empty()
                        &&!v.remote_candidates.contains(&candidate)&&v.remote_candidates.len()<128{v.remote_candidates.push(candidate);}});
                    Value::Null
                }
                wire::Operation::Codecs{codecs}=>{
                    if codecs.is_empty()||codecs.len()>3{return Err(refused());}
                    let mut selected=Vec::new();let mut seen=BTreeSet::new();
                    for value in codecs{
                        wire::bounded(&value,4096)?;wire::exact_keys(&value,&["mimeType","clockRate","channels","sdpFmtpLine","payloadType"])?;
                        let mime=value["mimeType"].as_str().ok_or_else(refused)?.to_ascii_lowercase();
                        let codec=wire::codec(&mime)?;
                        if !seen.insert(mime.clone())||value["clockRate"].as_u64()!=Some(codec.rtp_codec.clock_rate as u64)
                            ||value.get("channels").is_some_and(|v|v.as_u64()!=Some(codec.rtp_codec.channels as u64)){return Err(refused());}
                        if mime==self.audio.codec||self.dtmf.as_ref().is_some_and(|d|d.codec==mime){selected.push(codec);}
                    }
                    if !selected.iter().any(|v|v.rtp_codec.mime_type==self.audio.codec){return Err(refused());}
                    self.transceiver.set_codec_preferences(selected).await.map_err(|_|refused())?;Value::Null
                }
                wire::Operation::Direction{direction:value}=>{
                    self.transceiver.set_direction(direction(&value)?).await.map_err(|_|refused())?;Value::Null
                }
                wire::Operation::Input{input}=>{
                    if let Some(value)=&input{
                        if !named(&value.trackId)||value.streamIds.len()>4||value.streamIds.iter().any(|v|!named(v)){return Err(refused());}
                    }
                    self.track.set_enabled(input.is_some()).await;
                    let revision={let mut current=self.input.lock().map_err(|_|refused())?;
                        current.current=input;current.revision=current.revision.checked_add(1).filter(|v|*v<=MAX_SAFE).ok_or_else(refused)?;
                        current.last_timestamp=None;current.revision};
                    self.codecs.lock().map_err(|_|refused())?.reset();json!({"inputRevision":revision})
                }
                wire::Operation::Parameters{parameters}=>{
                    let sender=self.transceiver.sender().await.map_err(|_|refused())?.ok_or_else(refused)?;
                    let mut current=sender.get_parameters().await.map_err(|_|refused())?;
                    current.encodings.sort_by_key(|e|e.rtp_coding_parameters.ssrc!=Some(self.audio.ssrc));
                    wire::update_sender(&parameters,&mut current)?;
                    if let Some(primary)=current.encodings.first(){if primary.max_bitrate!=0{
                        self.codecs.lock().map_err(|_|refused())?.set_bitrate(primary.max_bitrate)?;
                    }}
                    sender.set_parameters(current,None).await.map_err(|_|refused())?;Value::Null
                }
                wire::Operation::Dtmf{tones,duration,inter_tone_gap}=>{
                    self.start_dtmf(tones,duration,inter_tone_gap).await?;Value::Null
                }
                wire::Operation::Stats=>return Ok(json!(self.records().await?)),
                wire::Operation::RestartIce=>{
                    self.pc.restart_ice().await.map_err(|_|refused())?;
                    *self.handshake.lock().map_err(|_|refused())?=Some(Instant::now()+HANDSHAKE);Value::Null
                }
                wire::Operation::Capture{..}|wire::Operation::Close=>return Err(refused()),
            };
            self.publish_state().await?;Ok(value)
        }).await
    }
    async fn capture(&self,encoded:String,timestamp_us:u64,revision:u64)->VoiceResult<Value>{
        let _slot=self.captures.try_acquire().map_err(|_|refused())?;
        let _control=self.control.lock().await;
        self.check_current()?;
        if encoded.len()!=5120||timestamp_us>MAX_SAFE||revision>MAX_SAFE{return Err(refused());}
        let raw=Zeroizing::new(STANDARD.decode(&encoded).map_err(|_|refused())?);
        if raw.len()!=3840||STANDARD.encode(&*raw)!=encoded{return Err(refused());}
        let pcm=Zeroizing::new(raw.chunks_exact(4).map(|v|f32::from_le_bytes([v[0],v[1],v[2],v[3]])).collect::<Vec<_>>());
        if pcm.iter().any(|v|!v.is_finite()||!(-1.0..=1.0).contains(v)){return Err(refused());}
        self.pc.with_authorized_payload(&mut||{}).map_err(|_|refused())?;
        let sending=self.transceiver.current_direction().await.map_err(|_|refused())?.has_send();
        let sender=self.transceiver.sender().await.map_err(|_|refused())?.ok_or_else(refused)?;
        let parameters=sender.get_parameters().await.map_err(|_|refused())?;
        if !sending||!parameters.encodings.iter().any(|e|e.active&&e.rtp_coding_parameters.ssrc==Some(self.audio.ssrc)){
            return Err(refused());
        }
        let codec=wire::codec(&self.audio.codec)?;
        let (sequence,timestamp)={
            let mut input=self.input.lock().map_err(|_|refused())?;
            if input.current.is_none()||input.revision!=revision||input.last_timestamp.is_some_and(|v|timestamp_us<=v){return Err(refused());}
            input.last_timestamp=Some(timestamp_us);
            let seq=input.sequence;let ts=input.timestamp;
            input.sequence=input.sequence.wrapping_add(1);
            input.timestamp=input.timestamp.wrapping_add(codec.rtp_codec.clock_rate/50);(seq,ts)
        };
        let payload=Zeroizing::new(self.codecs.lock().map_err(|_|refused())?.encode(&self.audio.codec,&pcm)?);
        if payload.len()>1100{return Err(refused());}
        self.check_current()?;
        // TrackLocalStaticRTP performs the actual SFrame epoch fence and the
        // native DTLS/SRTP write. Do not reenter it inside its payload lock.
        self.track.write_rtp(Packet{header:Header{version:2,marker:false,payload_type:codec.payload_type,
            sequence_number:sequence,timestamp,ssrc:self.audio.ssrc,..Default::default()},
            payload:Bytes::copy_from_slice(&payload)}).await.map_err(|_|refused())?;
        self.check_current()?;Ok(Value::Null)
    }
    async fn start_dtmf(self:&Arc<Self>,tones:String,duration:u64,gap:u64)->VoiceResult<()>{
        if self.dtmf.is_none()||tones.len()>1024||!tones.bytes().all(|b|b"0123456789ABCDabcd*#,".contains(&b))
            ||!(40..=6000).contains(&duration)||!(30..=6000).contains(&gap){return Err(refused());}
        self.pc.with_authorized_payload(&mut||{}).map_err(|_|refused())?;
        let mut task=self.dtmf_task.lock().await;
        if let Some(previous)=task.take(){previous.abort();let _=previous.await;}
        self.shared.update(|v|{v.tone_buffer=tones.to_ascii_uppercase();v.tone_duration=duration;v.tone_gap=gap;});
        if tones.is_empty(){self.emit(json!({"type":"tone","tone":""}),true)?;return Ok(());}
        let weak=Arc::downgrade(self);
        *task=Some(tokio::spawn(async move{
            for tone in tones.to_ascii_uppercase().chars(){
                let Some(peer)=weak.upgrade()else{return};
                if peer.send_tone(tone,duration,gap).await.is_err(){peer.stop();return;}
                peer.shared.update(|v|{if !v.tone_buffer.is_empty(){v.tone_buffer.remove(0);}});
                if peer.publish_state().await.is_err(){peer.stop();return;}
            }
            if let Some(peer)=weak.upgrade(){let _=peer.emit(json!({"type":"tone","tone":""}),true);}
        }));Ok(())
    }
    async fn send_tone(&self,tone:char,duration:u64,gap:u64)->VoiceResult<()>{
        if tone==','{
            return tokio::select!{_=self.stop_notice.notified()=>Err(refused()),_=tokio::time::sleep(Duration::from_secs(2))=>self.check_current()};
        }
        let event=match tone{'0'..='9'=>tone as u8-b'0','*'=>10,'#'=>11,'A'..='D'=>12+tone as u8-b'A',_=>return Err(refused())};
        let entry=self.dtmf.as_ref().ok_or_else(refused)?;let codec=wire::codec("audio/telephone-event")?;
        if !self.transceiver.current_direction().await.map_err(|_|refused())?.has_send(){return Err(refused());}
        self.emit(json!({"type":"tone","tone":tone.to_string()}),true)?;
        let timestamp={let mut input=self.input.lock().map_err(|_|refused())?;
            let value=input.dtmf_timestamp;input.dtmf_timestamp=input.dtmf_timestamp.wrapping_add(((duration+gap)*8)as u32);value};
        let started=Instant::now();let mut elapsed=0u64;let mut first=true;
        while elapsed<duration{
            self.check_current()?;
            elapsed=started.elapsed().as_millis().min(duration as u128)as u64;
            let ticks=(elapsed.max(1)*8)as u16;
            self.tone_packet(entry.ssrc,codec.payload_type,event,false,first,timestamp,ticks).await?;
            first=false;
            tokio::select!{_=self.stop_notice.notified()=>return Err(refused()),_=tokio::time::sleep(Duration::from_millis(20))=>{}}
        }
        for _ in 0..3{
            self.tone_packet(entry.ssrc,codec.payload_type,event,true,false,timestamp,(duration*8)as u16).await?;
            tokio::select!{_=self.stop_notice.notified()=>return Err(refused()),_=tokio::time::sleep(Duration::from_millis(20))=>{}}
        }
        tokio::select!{_=self.stop_notice.notified()=>Err(refused()),_=tokio::time::sleep(Duration::from_millis(gap))=>self.check_current()}
    }
    async fn tone_packet(&self,ssrc:u32,pt:u8,event:u8,end:bool,marker:bool,timestamp:u32,duration:u16)->VoiceResult<()>{
        self.check_current()?;
        let sequence={let mut input=self.input.lock().map_err(|_|refused())?;
            let value=input.dtmf_sequence;input.dtmf_sequence=input.dtmf_sequence.wrapping_add(1);value};
        let bytes=duration.to_be_bytes();
        self.bounded(async{
            self.track.write_rtp(Packet{header:Header{version:2,marker,payload_type:pt,sequence_number:sequence,
                timestamp,ssrc,..Default::default()},payload:Bytes::from(vec![event,if end{0x80|10}else{10},bytes[0],bytes[1]])})
                .await.map_err(|_|refused())?;self.check_current()
        }).await
    }
    fn receive(self:&Arc<Self>,track:Arc<dyn TrackRemote>){
        let weak=Arc::downgrade(self);
        let handle=tokio::spawn(async move{
            let mut sequences:BTreeMap<u32,u16>=BTreeMap::new();
            loop{
                let event=track.poll().await;
                let Some(peer)=weak.upgrade()else{break};
                if peer.check_current().is_err(){break;}
                match event{
                    Some(TrackRemoteEvent::OnRtpPacket(packet))=>{
                        let Some(entry)=peer.remote.get(&packet.header.ssrc)else{peer.stop();break};
                        // Keep only forward authenticated RTP deliveries. The
                        // native SRTP replay window remains authoritative.
                        if let Some(previous)=sequences.get(&packet.header.ssrc){
                            let advance=packet.header.sequence_number.wrapping_sub(*previous);
                            if advance==0||advance>=0x8000{continue;}
                        }
                        sequences.insert(packet.header.ssrc,packet.header.sequence_number);
                        if entry.codec=="audio/telephone-event"{continue;}
                        let mut decoded=match peer.codecs.lock().map_err(|_|refused())
                            .and_then(|mut c|c.decode(&entry.codec,&packet.payload)){Ok(v)=>Zeroizing::new(v),Err(_)=>{peer.stop();break;}};
                        let mut raw=Zeroizing::new(Vec::with_capacity(decoded.len()*4));
                        for sample in decoded.iter(){raw.extend_from_slice(&sample.to_le_bytes());}
                        decoded.zeroize();
                        let deadline=match peer.authority.deadline_unix_ms(){Ok(v)=>v.min(now_ms().unwrap_or(0).saturating_add(250)),Err(_)=>{peer.stop();break}};
                        if peer.emit(json!({"type":"audio","samplesBase64":STANDARD.encode(&*raw),"deadlineAt":deadline}),true).is_err(){peer.stop();break;}
                        peer.shared.update(|v|v.remote_track=true);
                    }
                    Some(TrackRemoteEvent::OnOpen(_))=>peer.shared.update(|v|v.remote_track=true),
                    Some(TrackRemoteEvent::OnEnded)|Some(TrackRemoteEvent::OnEnding)|None=>{
                        peer.shared.update(|v|v.remote_track=false);break;
                    }
                    Some(TrackRemoteEvent::OnError)=>{peer.stop();break;}
                    Some(TrackRemoteEvent::OnMute)|Some(TrackRemoteEvent::OnUnmute)|Some(TrackRemoteEvent::OnRtcpPacket(_))=>{}
                }
            }
        });
        if self.retain_task(handle).is_err(){self.stop();}
    }
}
impl Drop for NativeVoicePeer {
    fn drop(&mut self){
        self.stop();
        if let Ok(tasks)=self.tasks.get_mut(){for task in tasks.drain(..){task.abort();}}
        if let Some(task)=self.dtmf_task.get_mut().take(){task.abort();}
    }
}
