//! Hosted-browser access to the same native data-only ICE carrier used by the
//! desktop. The real host cipher creates the opaque request Extension. HTTP
//! headers, forwarded addresses and caller JSON cannot manufacture that lease.
use crate::{AppState,middleware::IdentityContext};
use annex_federation::host_custody::HostConnectionAuthority;
use annex_voice::{IceServer,RTCIceCandidateInit,native_carrier::{CarrierAuthority,CarrierPacket,NativeCarrier}};
use axum::{body::Bytes,extract::{Extension,Path,WebSocketUpgrade,ws::{WebSocket,Message}},
    http::{HeaderMap,StatusCode},response::{IntoResponse,Response},Json};
use futures_util::{SinkExt,StreamExt,future::poll_fn};
use serde::Deserialize;
use std::{collections::HashMap,future::Future,io,sync::{Arc,Mutex,OnceLock,Weak},task::Poll,time::{Duration,Instant}};

const MAX_FRAME:usize=384*1024;
struct Pending{
    state:Weak<AppState>,channel:String,subject:String,expires:Instant,
    host:String,checkpoint:String,voice:Arc<dyn CarrierAuthority>,servers:Vec<IceServer>,
}
fn pending()->&'static Mutex<HashMap<String,Pending>>{
    static VALUE:OnceLock<Mutex<HashMap<String,Pending>>>=OnceLock::new();VALUE.get_or_init(||Mutex::new(HashMap::new()))
}
fn capacities()->&'static Mutex<HashMap<String,usize>>{
    static VALUE:OnceLock<Mutex<HashMap<String,usize>>>=OnceLock::new();VALUE.get_or_init(||Mutex::new(HashMap::new()))
}
struct Slot(String);
impl Slot{
    fn acquire(state:&Arc<AppState>,channel:&str,subject:&str)->Result<Self,StatusCode>{
        let key=format!("{:p}/{channel}/{subject}",Arc::as_ptr(state));
        let mut values=capacities().lock().map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        if values.values().sum::<usize>()>=64||values.get(&key).copied().unwrap_or(0)>=2{return Err(StatusCode::TOO_MANY_REQUESTS);}
        *values.entry(key.clone()).or_default()+=1;Ok(Self(key))
    }
}
impl Drop for Slot{fn drop(&mut self){if let Ok(mut values)=capacities().lock(){if let Some(count)=values.get_mut(&self.0){*count-=1;if *count==0{values.remove(&self.0);}}}}}
struct HostedAuthority{host:HostConnectionAuthority,voice:Arc<dyn CarrierAuthority>}
impl CarrierAuthority for HostedAuthority{
    fn with_current(&self,effect:&mut dyn FnMut())->io::Result<()>{
        self.host.gate().with_current(||self.voice.with_current(effect).map_err(|_|"voice carrier authority retired".to_owned()))
            .map_err(|_|io::Error::new(io::ErrorKind::PermissionDenied,"host carrier authority retired"))
    }
}
pub async fn issue_handler(
    Extension(state):Extension<Arc<AppState>>,Extension(IdentityContext(identity)):Extension<IdentityContext>,
    host:Option<Extension<HostConnectionAuthority>>,Path(channel):Path<String>,body:Bytes,
)->Result<Response,StatusCode>{
    let host=host.ok_or(StatusCode::FORBIDDEN)?.0;
    if channel.is_empty()||channel.len()>128||body.len()>16||serde_json::from_slice::<serde_json::Value>(&body).ok()!=Some(serde_json::json!({})){return Err(StatusCode::BAD_REQUEST);}
    host.check_current().map_err(|_|StatusCode::FORBIDDEN)?;
    let (voice,servers)=state.voice_service.native_carrier_binding(&channel,&identity.pseudonym_id).map_err(|_|StatusCode::FORBIDDEN)?;
    let gate=HostedAuthority{host:host.clone(),voice:voice.clone()};
    let mut outcome=None;
    gate.with_current(&mut||{
        outcome=Some((||{
            let mut values=pending().lock().map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
            let now=Instant::now();values.retain(|_,v|v.expires>now&&v.state.strong_count()>0);
            if values.len()>=128||values.values().filter(|v|Weak::ptr_eq(&v.state,&Arc::downgrade(&state))&&v.subject==identity.pseudonym_id&&v.channel==channel).count()>=2{return Err(StatusCode::TOO_MANY_REQUESTS);}
            // This bearer capability exists only in this process for ten seconds.
            // It is sent inside encrypted ws_open headers, never any URL/log.
            let ticket=format!("{}{}",uuid::Uuid::new_v4().simple(),uuid::Uuid::new_v4().simple());
            values.insert(ticket.clone(),Pending{state:Arc::downgrade(&state),channel:channel.clone(),
                subject:identity.pseudonym_id.clone(),expires:now+Duration::from_secs(10),
                host:host.trust().host_id.clone(),checkpoint:host.trust().checkpoint_sha256.clone(),voice:voice.clone(),servers:servers.clone()});
            Ok(([(axum::http::header::CACHE_CONTROL,"no-store")],Json(serde_json::json!({"ticket":ticket}))).into_response())
        })());
    }).map_err(|_|StatusCode::FORBIDDEN)?;
    outcome.ok_or(StatusCode::SERVICE_UNAVAILABLE)?
}
pub async fn upgrade_handler(
    Extension(state):Extension<Arc<AppState>>,host:Option<Extension<HostConnectionAuthority>>,
    Path(channel):Path<String>,headers:HeaderMap,ws:WebSocketUpgrade,
)->Response{
    let Some(Extension(host))=host else{return StatusCode::FORBIDDEN.into_response();};
    if channel.is_empty()||channel.len()>128||headers.get_all("x-annex-carrier-ticket").iter().count()!=1{return StatusCode::BAD_REQUEST.into_response();}
    let Some(ticket)=headers.get("x-annex-carrier-ticket").and_then(|v|v.to_str().ok())
        .filter(|v|v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))
        else{return StatusCode::UNAUTHORIZED.into_response();};
    if host.check_current().is_err(){return StatusCode::FORBIDDEN.into_response();}
    let value=pending().lock().ok().and_then(|mut values|values.remove(ticket));
    let Some(value)=value else{return StatusCode::UNAUTHORIZED.into_response();};
    if value.expires<=Instant::now()||value.channel!=channel||!Weak::ptr_eq(&value.state,&Arc::downgrade(&state))
        ||value.host!=host.trust().host_id||value.checkpoint!=host.trust().checkpoint_sha256{return StatusCode::UNAUTHORIZED.into_response();}
    let authority=Arc::new(HostedAuthority{host,voice:value.voice});
    if authority.with_current(&mut||{}).is_err(){return StatusCode::FORBIDDEN.into_response();}
    let slot=match Slot::acquire(&state,&channel,&value.subject){Ok(v)=>v,Err(code)=>return code.into_response()};
    let Some(connection)=state.connection_manager.try_admit()else{return StatusCode::SERVICE_UNAVAILABLE.into_response();};
    ws.max_message_size(MAX_FRAME).max_frame_size(MAX_FRAME).on_upgrade(move|socket|async move{
        let _slot=slot;let _connection=connection;run(socket,state,authority,value.servers).await;
    }).into_response()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command{id:u64,action:Action}
#[derive(Deserialize)]
#[serde(tag="type",rename_all="kebab-case",deny_unknown_fields)]
enum Action{Answer{sdp:String},Candidate{candidate:RTCIceCandidateInit},Write{packet:CarrierPacket},
    Intent{kind:u8,revision:u64,enabled:bool},Keepalive,Close}
async fn guarded<F:Future>(authority:&dyn CarrierAuthority,future:F)->Result<F::Output,()>{
    tokio::pin!(future);
    poll_fn(|cx|{
        let mut value=None;
        if authority.with_current(&mut||{value=Some(future.as_mut().poll(cx));}).is_err(){return Poll::Ready(Err(()));}
        match value{Some(Poll::Ready(value))=>Poll::Ready(Ok(value)),Some(Poll::Pending)=>Poll::Pending,None=>Poll::Ready(Err(()))}
    }).await
}
// A voice stream owns only its carrier. The accepted host cipher owns the
// broader HostConnectionAuthority lifetime shared by the other host streams.
struct Running{carrier:Arc<NativeCarrier>}
impl Drop for Running{fn drop(&mut self){self.carrier.stop();}}
async fn run(socket:WebSocket,state:Arc<AppState>,authority:Arc<HostedAuthority>,servers:Vec<IceServer>){
    let carrier=match NativeCarrier::open(servers,authority.clone()).await{Ok(value)=>value,Err(_)=>return};
    let _running=Running{carrier:carrier.clone()};
    let (mut sender,mut receiver)=socket.split();
    let (output,mut outgoing)=tokio::sync::mpsc::channel::<String>(128);
    let sender_authority=authority.clone();
    let writer=async move{
        while let Some(bytes)=outgoing.recv().await{
            if bytes.len()>2*1024*1024{return;}
            if !matches!(tokio::time::timeout(Duration::from_secs(2),guarded(sender_authority.as_ref(),sender.send(Message::Text(bytes.into())))).await,Ok(Ok(Ok(())))){return;}
        }
    };
    let input_carrier=carrier.clone();let input_output=output.clone();
    let events=async move{
        loop{
            let batch=match input_carrier.read().await{Ok(value)=>value,Err(_)=>return};
            for event in batch{
                let bytes=match serde_json::to_string(&serde_json::json!({"event":event})){Ok(value)=>value,Err(_)=>return};
                if !matches!(tokio::time::timeout(Duration::from_secs(2),input_output.send(bytes)).await,Ok(Ok(()))){return;}
            }
        }
    };
    let commands=async{
        let mut next=1u64;let mut tasks=tokio::task::JoinSet::new();
        loop{
            tokio::select!{
                biased;
                _=state.shutdown.cancelled()=>break,
                completed=tasks.join_next(),if !tasks.is_empty()=>{if !matches!(completed,Some(Ok(Ok(())))){break;}},
                message=guarded(authority.as_ref(),receiver.next())=>{
                    let Ok(Some(Ok(Message::Text(text))))=message else{break;};
                    if text.len()>MAX_FRAME{break;}
                    let request:Command=match serde_json::from_str(&text){Ok(value)=>value,Err(_)=>break};
                    if request.id!=next||next>=9_007_199_254_740_991||tasks.len()>=12{break;}next+=1;
                    if carrier.heartbeat().is_err(){break;}
                    if matches!(request.action,Action::Close){break;}
                    let carrier=carrier.clone();let output=output.clone();let authority=authority.clone();
                    tasks.spawn(async move{
                        let result=match request.action{
                            Action::Answer{sdp}=>carrier.answer(sdp).await.map(|sdp|serde_json::json!({"sdp":sdp})),
                            Action::Candidate{candidate}=>carrier.candidate(candidate).await.map(|_|serde_json::json!({"accepted":true})),
                            Action::Write{packet}=>carrier.write(packet).await.map(|sent|serde_json::json!({"sent":sent})),
                            Action::Intent{kind,revision,enabled}=>carrier.intent(kind,revision,enabled).map(|_|serde_json::json!({"accepted":true})),
                            Action::Keepalive=>carrier.heartbeat().map(|_|serde_json::json!({"alive":true})),
                            Action::Close=>return Err(()),
                        };
                        let value=result.map_err(|_|())?;authority.with_current(&mut||{}).map_err(|_|())?;
                        let wire=serde_json::to_string(&serde_json::json!({"id":request.id,"value":value})).map_err(|_|())?;
                        tokio::time::timeout(Duration::from_secs(2),output.send(wire)).await.map_err(|_|())?.map_err(|_|())?;
                        Ok::<_,()>(())
                    });
                }
            }
        }
        tasks.abort_all();
    };
    tokio::select!{_=writer=>{},_=events=>{},_=commands=>{}}
}
