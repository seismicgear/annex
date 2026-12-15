//! Product-scoped native transport carried only inside an admitted host cipher.
//! The owner-selected attachment and accepted native release remain independent
//! of browser capabilities and are retained across every socket/media effect.
use crate::{AppState, tablerock_provider::Provider};
use annex_federation::host_custody::HostConnectionAuthority;
use annex_pq::{custody::{AtomicFile, HeldFile}, release::{InstalledNativeRelease, ReleaseAuthority},
    transport::{connect_https_guarded, TransportEffectGuard}};
use annex_voice::{IceServer, RTCIceCandidateInit,
    native_carrier::{CarrierAuthority, CarrierPacket, CarrierRole, NativeCarrier, RecordRole},
    native_voice::{NativeVoiceAuthority, NativeVoicePeer}};
use axum::{body::Bytes, extract::{Extension, WebSocketUpgrade, ws::{Message, WebSocket}},
    http::{header, Request, StatusCode}, response::{IntoResponse, Response}};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::{future::poll_fn, SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, future::Future, io, path::PathBuf,
    sync::{Arc, Mutex, OnceLock, RwLock, atomic::{AtomicBool, Ordering}},
    task::Poll, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const MAX_COMMAND: usize = 1536 * 1024;
const MAX_OUTPUT: usize = 8 * 1024 * 1024;
const MAX_POLICY: usize = 128 * 1024;
const MAX_RESPONSE: usize = 64 * 1024;
const MAX_SAFE: u64 = 9_007_199_254_740_991;
const ROUTE: &str = "/api/native/transport";
fn refused() -> anyhow::Error { anyhow::anyhow!("native attachment unavailable") }
fn denied() -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, "native attachment retired") }
fn now() -> anyhow::Result<u64> { Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()) }
fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn uuid(value: &str) -> bool { uuid::Uuid::parse_str(value).is_ok_and(|id| id.to_string() == value) }
fn bounded_url(value: &str, scheme: &str) -> anyhow::Result<url::Url> {
    let url = url::Url::parse(value)?;
    if value.len() > 2048 || url.as_str() != value || url.scheme() != scheme || url.host_str().is_none()
        || !url.username().is_empty() || url.password().is_some() || url.fragment().is_some()
        || url.query().is_some() { return Err(refused()); }
    Ok(url)
}
#[derive(Deserialize)]
#[serde(rename_all="camelCase", deny_unknown_fields)]
struct ReleaseSelection {
    configuration_file: PathBuf, root_sha256: String, platform: String,
    artifact_name: String, native_name: String,
}
#[derive(Deserialize)]
#[serde(rename_all="camelCase", deny_unknown_fields)]
struct VoiceEndpoint { url: String, profile: String }
#[derive(Deserialize)]
#[serde(rename_all="camelCase", deny_unknown_fields)]
struct Configuration {
    schema: String, version: u8, attachment_id: String, origin: String,
    host_id: String, checkpoint_sha256: String, policy_sha512: String,
    publication_lock_file: PathBuf, credential_file: PathBuf, credential_sha256: String,
    not_before: u64, expires_at: u64, realtime_endpoints: Vec<String>,
    voice_endpoints: Vec<VoiceEndpoint>, release: ReleaseSelection,
}
struct Owner {
    host: HostConnectionAuthority, file: AtomicFile, expected: [u8;32],
    selection: PathBuf, selection_hash: String, config: Configuration,
    secret: HeldFile, release: InstalledNativeRelease,
}
impl Owner {
    fn open(host: HostConnectionAuthority) -> anyhow::Result<Arc<Self>> {
        let selection = PathBuf::from(std::env::var("ANNEX_TABLEROCK_ATTACHMENT_CONFIG")?);
        let selection_hash = std::env::var("ANNEX_TABLEROCK_ATTACHMENT_CONFIG_SHA256")?;
        if !selection.is_absolute() || !is_hex(&selection_hash,64) { return Err(refused()); }
        let held = HeldFile::open(&selection, MAX_POLICY, false)?;
        let raw = held.bytes()?;
        if hex::encode(Sha256::digest(&raw)) != selection_hash { return Err(refused()); }
        let value: Value = serde_json::from_slice(&raw)?;
        if serde_json::to_vec(&value)?.as_slice() != raw.as_slice() { return Err(refused()); }
        let config: Configuration = serde_json::from_value(value)?;
        if config.schema != "ki.tablerock.native-host.v1" || config.version != 1
            || !uuid(&config.attachment_id) || !is_hex(&config.host_id,64)
            || !is_hex(&config.checkpoint_sha256,64) || !is_hex(&config.policy_sha512,128)
            || !is_hex(&config.credential_sha256,64) || config.not_before == 0
            || config.expires_at <= config.not_before || config.expires_at - config.not_before > 31*86400
            || config.expires_at > MAX_SAFE || config.realtime_endpoints.len() > 8
            || config.voice_endpoints.len() > 32 || !config.publication_lock_file.is_absolute()
            || !config.credential_file.is_absolute() || config.credential_file == selection
            || config.publication_lock_file == config.credential_file { return Err(refused()); }
        let origin = bounded_url(&config.origin,"https")?;
        if origin.path() != "/" || origin.origin().ascii_serialization() != config.origin.trim_end_matches('/')
            || config.host_id != host.trust().host_id
            || config.checkpoint_sha256 != host.trust().checkpoint_sha256 { return Err(refused()); }
        for endpoint in &config.realtime_endpoints {
            if bounded_url(endpoint,"wss")?.path() != "/realtime/v1/websocket" { return Err(refused()); }
        }
        for endpoint in &config.voice_endpoints {
            let scheme = match endpoint.profile.as_str() {
                "twilio-voice-signaling-v1" => "wss", "twilio-voice-insights-v1" => "https",
                _ => return Err(refused()),
            };
            let url = bounded_url(&endpoint.url,scheme)?;
            if !url.host_str().is_some_and(|host| host.ends_with(".twilio.com")) { return Err(refused()); }
        }
        let expected: [u8;32] = hex::decode(&selection_hash)?.try_into().map_err(|_|refused())?;
        let file = AtomicFile::open(&selection,&config.publication_lock_file,MAX_POLICY)?;
        file.with_current(Some(&expected),|_|Ok(()))?;
        let secret = HeldFile::open(&config.credential_file,32,true)?;
        if secret.len() != 32 || hex::encode(secret.sha256()?) != config.credential_sha256 { return Err(refused()); }
        let authority = ReleaseAuthority::open(&config.release.configuration_file,&config.release.root_sha256)?;
        let release = authority.admit_running_native(&config.release.platform,
            &config.release.artifact_name,&config.release.native_name)?;
        held.check()?;
        let owner = Arc::new(Self {host,file,expected,selection,selection_hash,config,secret,release});
        owner.with_current(&mut || {})?;
        Ok(owner)
    }
    fn with_current(&self, effect: &mut dyn FnMut()) -> io::Result<()> {
        if std::env::var_os("ANNEX_TABLEROCK_ATTACHMENT_CONFIG").as_deref() != Some(self.selection.as_os_str())
            || std::env::var("ANNEX_TABLEROCK_ATTACHMENT_CONFIG_SHA256").ok().as_deref() != Some(self.selection_hash.as_str())
            || now().map_or(true,|at| at < self.config.not_before || at >= self.config.expires_at) {
            return Err(denied());
        }
        self.host.gate().with_current(|| {
            self.file.with_current(Some(&self.expected), |_| self.release.with_current(|| {
                self.secret.check()?; effect(); self.secret.check()
            })).map_err(|_|"native owner custody retired".to_owned())
        }).map_err(|_|denied())
    }
    fn permits(&self, admission: &Admission) -> bool {
        match admission.kind.as_str() {
            "carrier" => admission.endpoint.is_none() && admission.profile.is_none()
                && admission.local_client.is_some() && admission.participant_id.as_deref().is_some_and(uuid)
                && admission.peer_id.as_deref().is_some_and(uuid) && admission.principal_id.is_none()
                && !admission.ice_servers.is_empty() && admission.ice_servers.len() <= 16,
            "realtime" => is_admitted_realtime_profile(admission.profile.as_deref())
                && admission.endpoint.as_ref().is_some_and(|url| self.config.realtime_endpoints.contains(url))
                && admission.local_client.is_none() && admission.participant_id.is_none()
                && admission.peer_id.is_none() && admission.ice_servers.is_empty(),
            "voice-signaling" | "voice-http" => admission.endpoint.as_ref().is_some_and(|url|
                self.config.voice_endpoints.iter().any(|v| v.url == *url && Some(v.profile.as_str()) == admission.profile.as_deref()))
                && admission.profile.as_deref() == Some(if admission.kind == "voice-http" {
                    "twilio-voice-insights-v1"
                } else { "twilio-voice-signaling-v1" })
                && admission.local_client.is_none() && admission.participant_id.is_none()
                && admission.peer_id.is_none() && admission.ice_servers.is_empty()
                && admission.principal_id.as_deref().is_some_and(uuid),
            _ => false,
        }
    }
}
struct CallbackGuard { owner: Arc<Owner>, deadline: Instant }
impl TransportEffectGuard for CallbackGuard {
    fn with_current(&self, effect: &mut dyn FnMut()) -> io::Result<()> {
        if Instant::now() >= self.deadline { return Err(denied()); }
        self.owner.with_current(effect)
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all="camelCase", deny_unknown_fields)]
struct Admission {
    schema: String, version: u8, attachment_id: String, policy_sha512: String,
    origin: String, host_nonce: String, kind: String, profile: Option<String>,
    scope_sha512: String, expires_at: u64, ice_servers: Vec<IceServer>,
    endpoint: Option<String>, local_client: Option<bool>, participant_id: Option<String>,
    peer_id: Option<String>, principal_id: Option<String>,
}
impl Admission {
    fn immutable(&self) -> Value {
        json!({"attachmentId":self.attachment_id,"policySha512":self.policy_sha512,
            "origin":self.origin,"hostNonce":self.host_nonce,"kind":self.kind,"profile":self.profile,
            "scopeSha512":self.scope_sha512,"iceServers":self.ice_servers,"endpoint":self.endpoint,
            "localClient":self.local_client,"participantId":self.participant_id,"peerId":self.peer_id})
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckedResponse { ok: bool, data: Admission }
#[derive(Clone)]
struct Proof { capability: Value, token: Option<Zeroizing<String>>, kind: String, origin: String, endpoint: Option<String> }
struct Live { admission: Option<Admission>, until: Instant }
struct Gate {
    owner: Arc<Owner>, nonce: String, live: RwLock<Live>, stopped: AtomicBool,
    cancellation: CancellationToken, renew: AsyncMutex<()>, proof: Mutex<Option<Proof>>,
}
impl Gate {
    fn new(owner: Arc<Owner>) -> Arc<Self> {
        Arc::new(Self {owner,nonce:format!("{}{}",uuid::Uuid::new_v4().simple(),uuid::Uuid::new_v4().simple()),
            live:RwLock::new(Live{admission:None,until:Instant::now()+Duration::from_secs(30)}),
            stopped:AtomicBool::new(false),cancellation:CancellationToken::new(),
            renew:AsyncMutex::new(()),proof:Mutex::new(None)})
    }
    fn current(&self, allow_initial: bool, effect: &mut dyn FnMut()) -> io::Result<()> {
        self.owner.with_current(&mut || {})?;
        let live = self.live.read().map_err(|_|denied())?;
        if self.stopped.load(Ordering::Acquire) || Instant::now() >= live.until
            || (!allow_initial && live.admission.is_none())
            || live.admission.as_ref().is_some_and(|a| now().map_or(true,|v|v >= a.expires_at)) {
            return Err(denied());
        }
        self.owner.with_current(effect)
    }
    fn check(&self) -> anyhow::Result<()> { self.current(false,&mut || {}).map_err(|_|refused()) }
    fn stop(&self) {
        self.stopped.store(true,Ordering::Release);
        let _fence=self.live.write();
        self.cancellation.cancel();
    }
    fn admission(&self) -> anyhow::Result<Admission> {
        self.check()?;self.live.read().map_err(|_|refused())?.admission.clone().ok_or_else(refused)
    }
    fn token(&self) -> anyhow::Result<Zeroizing<String>> {
        self.check()?;
        self.proof.lock().map_err(|_|refused())?.as_ref().and_then(|p|p.token.clone()).ok_or_else(refused)
    }
    async fn refresh(&self, capability: Option<Value>, token: Option<String>, initial: Option<Proof>) -> anyhow::Result<Admission> {
        let _renew = self.renew.lock().await;
        self.current(initial.is_some(),&mut || {})?;
        let mut proof = match initial {
            Some(value) => {
                if self.proof.lock().map_err(|_|refused())?.is_some() { return Err(refused()); }
                value
            },
            None => self.proof.lock().map_err(|_|refused())?.clone().ok_or_else(refused)?,
        };
        if let Some(value) = capability { proof.capability = value; }
        if let Some(value) = token {
            if proof.kind == "carrier" || value.is_empty() || value.len()>12000
                || value.bytes().any(|b| b <= 32 || b == 127) { return Err(refused()); }
            proof.token = Some(Zeroizing::new(value));
        }
        let next = check_product(self.owner.clone(),&self.nonce,&proof).await?;
        let now = now()?;
        if next.schema != "ki.tablerock.native-host-admission.v1" || next.version != 1
            || next.attachment_id != self.owner.config.attachment_id || next.policy_sha512 != self.owner.config.policy_sha512
            || next.host_nonce != self.nonce || next.kind != proof.kind || next.origin != proof.origin
            || next.endpoint != proof.endpoint || !is_hex(&next.scope_sha512,128)
            || next.expires_at <= now || next.expires_at > now+10
            || next.principal_id.as_deref().is_some_and(|id| !uuid(id))
            || !self.owner.permits(&next) { return Err(refused()); }
        self.owner.with_current(&mut || {})?;
        {
            let mut live = self.live.write().map_err(|_|refused())?;
            if self.stopped.load(Ordering::Acquire) || Instant::now() >= live.until { return Err(refused()); }
            if let Some(previous) = &live.admission {
                if previous.immutable() != next.immutable()
                    || previous.principal_id.is_some() && previous.principal_id != next.principal_id {
                    return Err(refused());
                }
            }
            live.until = Instant::now()+Duration::from_secs(next.expires_at-now);
            live.admission=Some(next.clone());
            *self.proof.lock().map_err(|_|refused())?=Some(proof);
        }
        self.check()?;Ok(next)
    }
}
impl TransportEffectGuard for Gate {
    fn with_current(&self,effect:&mut dyn FnMut())->io::Result<()> { self.current(false,effect) }
}
impl CarrierAuthority for Gate {
    fn with_current(&self,effect:&mut dyn FnMut())->io::Result<()> { self.current(false,effect) }
}
impl NativeVoiceAuthority for Gate {
    fn deadline_unix_ms(&self)->io::Result<u64> {
        self.current(false,&mut || {})?;
        let live=self.live.read().map_err(|_|denied())?;
        let wall=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|denied())?.as_millis() as u64;
        Ok(live.admission.as_ref().ok_or_else(denied)?.expires_at.saturating_mul(1000)
            .min(wall.saturating_add(live.until.saturating_duration_since(Instant::now()).as_millis() as u64)))
    }
}
async fn check_product(owner: Arc<Owner>, nonce:&str, proof:&Proof) -> anyhow::Result<Admission> {
    let mut connection_task=None;
    let result=tokio::time::timeout(Duration::from_secs(8),async {
        owner.with_current(&mut || {})?;
        let mut endpoint=url::Url::parse(&owner.config.origin)?;
        endpoint.set_path(ROUTE);endpoint.set_query(None);endpoint.set_fragment(None);
        let guard=Arc::new(CallbackGuard{owner:owner.clone(),deadline:Instant::now()+Duration::from_secs(8)});
        // No credential or HTTP request byte exists on the socket before the
        // maintained connector verifies the actual TLS 1.3 hybrid handshake.
        let stream=connect_https_guarded(endpoint.as_str(),guard.clone()).await?;
        let (mut sender,connection)=hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        connection_task=Some(tokio::spawn(async move {let _=connection.await;}));
        let mut payload=json!({"action":"check","capability":proof.capability,"hostNonce":nonce});
        if let Some(token)=&proof.token {payload["accessToken"]=Value::String(token.to_string());}
        let body=Zeroizing::new(serde_json::to_vec(&payload)?);
        if body.len()>256*1024 {return Err(refused());}
        let secret=owner.secret.bytes()?;
        let authorization=Zeroizing::new(format!("Bearer {}",hex::encode(&*secret)));
        let host=endpoint[url::Position::BeforeHost..url::Position::AfterPort].to_string();
        let request=Request::builder().method("POST").uri(ROUTE)
            .header(header::HOST,host).header(header::CONTENT_TYPE,"application/json")
            .header(header::AUTHORIZATION,authorization.as_str()).header(header::CACHE_CONTROL,"no-store")
            .header(header::CONTENT_LENGTH,body.len()).header(header::CONNECTION,"close")
            .body(Full::new(Bytes::copy_from_slice(&body)))?;
        let response=sender.send_request(request).await?;
        if response.status()!=StatusCode::OK
            || !response.headers().get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok()).is_some_and(|v|v.starts_with("application/json"))
            || response.headers().get(header::CONTENT_LENGTH).is_some_and(|v|v.to_str().ok().and_then(|s|s.parse::<usize>().ok()).map_or(true,|v|v>MAX_RESPONSE)) {
            return Err(refused());
        }
        let mut body=response.into_body();let mut bytes=Vec::new();
        while let Some(frame)=body.frame().await {
            guard.with_current(&mut || {})?;
            if let Ok(data)=frame?.into_data() {
                if bytes.len()+data.len()>MAX_RESPONSE{return Err(refused());}bytes.extend_from_slice(&data);
            }
        }
        let result:CheckedResponse=serde_json::from_slice(&bytes)?;
        if !result.ok{return Err(refused());}
        guard.with_current(&mut || {})?;Ok(result.data)
    }).await;
    if let Some(task)=connection_task {task.abort();let _=task.await;}
    result.map_err(|_|refused())?
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command { id: u64, action: Action }
#[derive(Deserialize)]
#[serde(tag="type",rename_all="kebab-case",deny_unknown_fields)]
enum Action {
    Init { kind:String, #[serde(rename="attachmentId")] attachment_id:String,
        origin:String,capability:Value,endpoint:Option<String> },
    Authorize { #[serde(rename="accessToken")] access_token:String },
    Refresh { capability:Value },
    Upgrade { url:String },
    Http { method:String,headers:Vec<(String,String)>,body:String },
    Offer, Answer { sdp:String }, SetRemoteAnswer { sdp:String }, Restart,
    Candidate { candidate:RTCIceCandidateInit },
    Write { #[serde(rename="dataBase64")] data_base64:Option<String>,packet:Option<CarrierPacket> },
    Intent { kind:u8,revision:u64,enabled:bool },
    VoiceOpen { configuration:Value },
    Voice { #[serde(rename="peerId")] peer_id:String,operation:Value },
    Keepalive, Close,
}
struct Frame { bytes:String, _permit:tokio::sync::OwnedSemaphorePermit }
#[derive(Clone)]
struct Output { channel:mpsc::Sender<Frame>, budget:Arc<tokio::sync::Semaphore>, gate:Arc<Gate> }
impl Output {
    async fn send(&self, value:Value) -> anyhow::Result<()> {
        self.gate.current(true,&mut || {})?;
        let bytes=serde_json::to_string(&value)?;
        if bytes.len()>MAX_OUTPUT{return Err(refused());}
        let permit=tokio::time::timeout(Duration::from_secs(2),
            self.budget.clone().acquire_many_owned(bytes.len().max(1) as u32)).await??;
        tokio::time::timeout(Duration::from_secs(2),
            self.channel.send(Frame{bytes,_permit:permit})).await.map_err(|_|refused())?.map_err(|_|refused())?;
        self.gate.current(true,&mut || {})?;Ok(())
    }
    async fn event(&self,event:Value)->anyhow::Result<()> {self.send(json!({"event":event})).await}
}
enum AfterAck {
    Carrier(Arc<NativeCarrier>),
    Provider(mpsc::Receiver<Value>),
    Voice { id:String, peer:Arc<NativeVoicePeer>, revision:u64 },
}
struct Session {
    gate:Arc<Gate>,output:Output,carrier:Option<Arc<NativeCarrier>>,
    provider:Option<Provider>,upgraded:bool,used_http:bool,
    peers:HashMap<String,Arc<NativeVoicePeer>>,peer_calls:HashMap<String,String>,peer_sdp:HashMap<String,String>,
    event_tasks:Vec<tokio::task::JoinHandle<()>>,closing_tasks:Vec<tokio::task::JoinHandle<()>>,
}
impl Session {
    fn new(gate:Arc<Gate>,output:Output)->Self {
        Self {gate,output,carrier:None,provider:None,upgraded:false,used_http:false,
            peers:HashMap::new(),peer_calls:HashMap::new(),peer_sdp:HashMap::new(),event_tasks:Vec::new(),closing_tasks:Vec::new()}
    }
    async fn command(&mut self,action:Action)->anyhow::Result<(Value,Option<AfterAck>)> {
        if let Action::Init{kind,attachment_id,origin,capability,endpoint}=action {
            if attachment_id!=self.gate.owner.config.attachment_id || self.carrier.is_some() || self.provider.is_some()
                || !["carrier","realtime","voice-signaling","voice-http"].contains(&kind.as_str())
                || origin.len()>2048 || serde_json::to_vec(&capability)?.len()>256*1024 {return Err(refused());}
            let origin_url=url::Url::parse(&origin)?;
            if origin_url.scheme()!="https"||origin_url.origin().ascii_serialization()!=origin {return Err(refused());}
            let admission=self.gate.refresh(None,None,Some(Proof{capability,token:None,kind,origin,endpoint})).await?;
            if admission.kind=="carrier" {
                let client=admission.local_client.ok_or_else(refused)?;
                let carrier=NativeCarrier::open_with_roles(admission.ice_servers,self.gate.clone(),
                    if client{CarrierRole::Offerer}else{CarrierRole::Answerer},
                    if client{RecordRole::Client}else{RecordRole::Server}).await?;
                self.gate.check()?;self.carrier=Some(carrier.clone());
                return Ok((json!({"ready":true}),Some(AfterAck::Carrier(carrier))));
            }
            let endpoint=admission.endpoint.as_deref().ok_or_else(refused)?;
            let profile=admission.profile.as_deref().ok_or_else(refused)?;
            let provider=Provider::admit(endpoint,profile,self.gate.clone()).await?;
            self.gate.check()?;self.provider=Some(provider);
            return Ok((json!({"ready":true}),None));
        }
        self.gate.check()?;
        let result=match action {
            Action::Authorize{access_token}=>{
                let admitted=self.gate.refresh(None,Some(access_token),None).await?;
                if admitted.principal_id.is_none(){return Err(refused());}
                (json!({"principalId":admitted.principal_id}),None)
            },
            Action::Refresh{capability}=>{
                self.gate.refresh(Some(capability),None,None).await?;(json!({"current":true}),None)
            },
            Action::Upgrade{url}=>{
                if self.upgraded||self.used_http||self.carrier.is_some(){return Err(refused());}
                let token=self.gate.token()?;
                let (events,incoming)=mpsc::channel(8);
                self.provider.as_mut().ok_or_else(refused)?.upgrade(&url,&token,events).await?;
                self.upgraded=true;(json!({"open":true}),Some(AfterAck::Provider(incoming)))
            },
            Action::Http{method,headers,body}=>{
                if method!="POST"||self.used_http||self.upgraded||headers.len()>16||body.len()>349_528{return Err(refused());}
                let bytes=STANDARD.decode(&body)?;
                if bytes.len()>256*1024||STANDARD.encode(&bytes)!=body{return Err(refused());}
                let token=self.gate.token()?;
                self.used_http=true;
                let value=self.provider.as_mut().ok_or_else(refused)?.http(headers,bytes,&token).await?;
                (value,None)
            },
            Action::Offer=>{
                let sdp=self.carrier.as_ref().ok_or_else(refused)?.offer().await?;(json!({"sdp":sdp}),None)
            },
            Action::Answer{sdp}=>{
                if sdp.len()>256*1024{return Err(refused());}
                let sdp=self.carrier.as_ref().ok_or_else(refused)?.answer(sdp).await?;(json!({"sdp":sdp}),None)
            },
            Action::SetRemoteAnswer{sdp}=>{
                if sdp.len()>256*1024{return Err(refused());}
                self.carrier.as_ref().ok_or_else(refused)?.set_remote_answer(sdp).await?;(json!({"accepted":true}),None)
            },
            Action::Restart=>{
                let sdp=self.carrier.as_ref().ok_or_else(refused)?.restart_offer().await?;(json!({"sdp":sdp}),None)
            },
            Action::Candidate{candidate}=>{
                if serde_json::to_vec(&candidate)?.len()>4096{return Err(refused());}
                self.carrier.as_ref().ok_or_else(refused)?.candidate(candidate).await?;(json!({"accepted":true}),None)
            },
            Action::Write{data_base64,packet}=>{
                match (data_base64,packet) {
                    (Some(encoded),None) if self.upgraded=>{
                        if encoded.len()>1_398_104{return Err(refused());}
                        let bytes=STANDARD.decode(&encoded)?;
                        if bytes.len()>1024*1024||STANDARD.encode(&bytes)!=encoded{return Err(refused());}
                        let data=String::from_utf8(bytes)?;
                        if self.gate.admission()?.kind=="voice-signaling" && data!="\n" {
                            let message:Value=serde_json::from_str(&data)?;
                            if ["invite","answer","reinvite"].contains(&message.get("type").and_then(Value::as_str).unwrap_or("")) {
                                if let Some(sdp)=message.get("payload").and_then(|v|v.get("sdp")).and_then(Value::as_str) {
                                    if sdp.len()>128*1024{return Err(refused());}
                                    let mut admitted=0;
                                    for peer in self.peers.values() {
                                        if peer.validate_local_sdp(sdp).await.is_ok(){admitted+=1;}
                                    }
                                    if admitted!=1{return Err(refused());}
                                }
                            }
                        }
                        let token=self.gate.token()?;
                        self.provider.as_ref().ok_or_else(refused)?.write(&data,&token).await?;
                        (json!({"sent":true}),None)
                    },
                    (None,Some(packet)) if self.carrier.is_some()=>{
                        let sent=self.carrier.as_ref().ok_or_else(refused)?.write(packet).await?;
                        (json!({"sent":sent}),None)
                    },
                    _=>return Err(refused()),
                }
            },
            Action::Intent{kind,revision,enabled}=>{
                if revision>MAX_SAFE{return Err(refused());}
                self.carrier.as_ref().ok_or_else(refused)?.intent(kind,revision,enabled)?;(json!({"accepted":true}),None)
            },
            Action::VoiceOpen{configuration}=>{
                let admission=self.gate.admission()?;
                if !self.upgraded||admission.kind!="voice-signaling"||admission.principal_id.is_none()
                    || self.peers.len()>=2||serde_json::to_vec(&configuration)?.len()>32768{return Err(refused());}
                let digest:[u8;64]=hex::decode(&admission.scope_sha512)?.try_into().map_err(|_|refused())?;
                self.closing_tasks.retain(|task|!task.is_finished());
                if self.peers.len()+self.closing_tasks.len()>=2{return Err(refused());}
                let peer=NativeVoicePeer::open(digest,configuration,self.gate.clone()).await?;
                let id=uuid::Uuid::new_v4().to_string();
                self.peers.insert(id.clone(),peer.clone());
                let state=peer.state().await?;
                let revision=state.get("revision").and_then(Value::as_u64).ok_or_else(refused)?;
                if revision==0||revision>MAX_SAFE||serde_json::to_vec(&state)?.len()>1024*1024 {
                    peer.stop();return Err(refused());
                }
                (json!({"peerId":id,"state":state}),Some(AfterAck::Voice{id,peer,revision}))
            },
            Action::Voice{peer_id,operation}=>{
                if !uuid(&peer_id)||serde_json::to_vec(&operation)?.len()>160*1024{return Err(refused());}
                let peer=self.peers.get(&peer_id).ok_or_else(refused)?.clone();
                if operation.get("type").and_then(Value::as_str)==Some("close") {
                    peer.stop();self.peers.remove(&peer_id);self.peer_calls.remove(&peer_id);self.peer_sdp.remove(&peer_id);
                    self.closing_tasks.push(tokio::spawn(async move {peer.close().await;}));
                    (json!({"closed":true}),None)
                }else{
                    let provider_sdp=if operation.get("type").and_then(Value::as_str)==Some("set-remote-description") {
                        let sdp=operation.get("description").and_then(|v|v.get("sdp")).and_then(Value::as_str).ok_or_else(refused)?;
                        if sdp.len()>128*1024{return Err(refused());}
                        let retained=self.provider.as_ref().ok_or_else(refused)?.provider_sdp(sdp)?;
                        if self.peer_calls.get(&peer_id).is_some_and(|call|call!=&retained.call_sid)
                            || self.peer_calls.iter().any(|(id,call)|id!=&peer_id&&call==&retained.call_sid) {
                            return Err(refused());
                        }
                        self.peer_calls.insert(peer_id.clone(),retained.call_sid.clone());
                        self.peer_sdp.insert(peer_id.clone(),retained.sdp.clone());Some(retained)
                    }else if operation.get("type").and_then(Value::as_str)==Some("candidate")
                        && !operation.get("candidate").map_or(true,Value::is_null) {
                        let retained=self.provider.as_ref().ok_or_else(refused)?.provider_sdp(
                            self.peer_sdp.get(&peer_id).ok_or_else(refused)?)?;
                        if self.peer_calls.get(&peer_id)!=Some(&retained.call_sid){return Err(refused());}
                        Some(retained)
                    }else{None};
                    (peer.command(operation,provider_sdp).await?,None)
                }
            },
            Action::Keepalive=>{
                if let Some(carrier)=&self.carrier{carrier.heartbeat()?;}
                (json!({"alive":true}),None)
            },
            Action::Init{..}|Action::Close=>return Err(refused()),
        };
        self.gate.check()?;Ok(result)
    }
    fn after_ack(&mut self,next:AfterAck) {
        let output=self.output.clone();let gate=self.gate.clone();
        self.event_tasks.retain(|task|!task.is_finished());
        self.event_tasks.push(tokio::spawn(async move {
            let result: anyhow::Result<()> = async {
                match next {
                    AfterAck::Carrier(carrier)=>{
                        output.event(json!({"type":"carrier-ready"})).await?;
                        loop {
                            let events=carrier.read().await?;
                            gate.check()?;
                            for event in events{output.event(serde_json::to_value(event)?).await?;}
                        }
                    },
                    AfterAck::Provider(mut events)=>{
                        while let Some(event)=events.recv().await{gate.check()?;output.event(event).await?;}
                        Err(refused())
                    },
                    AfterAck::Voice{id,peer,revision}=>{
                        while let Some(event)=peer.read().await {
                            gate.check()?;
                            if event.get("type").and_then(Value::as_str)==Some("state")
                                && event.get("state").and_then(|v|v.get("revision")).and_then(Value::as_u64).is_some_and(|v|v<=revision) {
                                continue;
                            }
                            if serde_json::to_vec(&event)?.len()>1024*1024{return Err(refused());}
                            output.event(json!({"type":"voice","peerId":id,"event":event})).await?;
                        }
                        if peer.check_current().is_err(){return Ok(());}
                        Err(refused())
                    },
                }
            }.await;
            if result.is_err(){gate.stop();}
        }));
    }
    async fn close(&mut self) {
        self.gate.stop();
        if let Some(carrier)=&self.carrier{carrier.stop();}
        for peer in self.peers.values(){peer.stop();}
        for task in &self.event_tasks{task.abort();}
        for task in self.event_tasks.drain(..){let _=task.await;}
        if let Some(provider)=&mut self.provider {provider.close().await;}
        if let Some(carrier)=self.carrier.take(){carrier.close().await;}
        for (_,peer) in self.peers.drain(){peer.close().await;}
        for task in self.closing_tasks.drain(..){let _=task.await;}
    }
}
fn capacities()->&'static Mutex<HashMap<String,usize>> {
    static VALUE:OnceLock<Mutex<HashMap<String,usize>>>=OnceLock::new();
    VALUE.get_or_init(||Mutex::new(HashMap::new()))
}
struct Slot(String);
impl Slot {
    fn acquire(owner:&Owner)->anyhow::Result<Self> {
        let key=format!("{}/{}",owner.config.host_id,owner.config.attachment_id);
        let mut values=capacities().lock().map_err(|_|refused())?;
        if values.values().sum::<usize>()>=64||values.get(&key).copied().unwrap_or(0)>=32{return Err(refused());}
        *values.entry(key.clone()).or_default()+=1;Ok(Self(key))
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut values)=capacities().lock() {
            if let Some(count)=values.get_mut(&self.0){*count-=1;if *count==0{values.remove(&self.0);}}
        }
    }
}
pub async fn upgrade_handler(
    Extension(state):Extension<Arc<AppState>>, host:Option<Extension<HostConnectionAuthority>>,
    ws:WebSocketUpgrade,
)->Response {
    let Some(Extension(host))=host else{return StatusCode::FORBIDDEN.into_response();};
    let owner=match Owner::open(host){Ok(value)=>value,Err(_)=>return StatusCode::FORBIDDEN.into_response()};
    let slot=match Slot::acquire(&owner){Ok(value)=>value,Err(_)=>return StatusCode::TOO_MANY_REQUESTS.into_response()};
    let Some(connection)=state.connection_manager.try_admit()else{return StatusCode::SERVICE_UNAVAILABLE.into_response();};
    ws.max_message_size(MAX_COMMAND).max_frame_size(MAX_COMMAND).on_upgrade(move|socket|async move{
        let _slot=slot;let _connection=connection;run(socket,state,Gate::new(owner)).await;
    }).into_response()
}
async fn guarded<F:Future>(gate:&Gate,initial:bool,future:F)->Result<F::Output,()> {
    tokio::pin!(future);
    poll_fn(|cx|{
        let mut value=None;
        if gate.current(initial,&mut ||{value=Some(future.as_mut().poll(cx));}).is_err(){return Poll::Ready(Err(()));}
        match value{Some(Poll::Ready(value))=>Poll::Ready(Ok(value)),Some(Poll::Pending)=>Poll::Pending,None=>Poll::Ready(Err(()))}
    }).await
}
async fn run(socket:WebSocket,state:Arc<AppState>,gate:Arc<Gate>) {
    let (mut sender,mut incoming)=socket.split();
    let (channel,mut outgoing)=mpsc::channel::<Frame>(32);
    let output=Output{channel,budget:Arc::new(tokio::sync::Semaphore::new(MAX_OUTPUT)),gate:gate.clone()};
    let writer_gate=gate.clone();
    let writer=tokio::spawn(async move{
        while let Some(frame)=outgoing.recv().await {
            if !matches!(tokio::time::timeout(Duration::from_secs(2),
                guarded(&writer_gate,true,sender.send(Message::Text(frame.bytes.into())))).await,Ok(Ok(Ok(())))) {
                writer_gate.stop();return;
            }
        }
        writer_gate.stop();
    });
    let current_gate=gate.clone();
    let monitor=tokio::spawn(async move{
        let mut tick=tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select!{
                _=current_gate.cancellation.cancelled()=>break,
                _=tick.tick()=>{
                    let active=current_gate.proof.lock().map(|v|v.is_some()).unwrap_or(false);
                    let result=if active{current_gate.refresh(None,None,None).await.map(|_|())}
                        else{current_gate.current(true,&mut ||{}).map_err(|_|refused())};
                    if result.is_err(){current_gate.stop();break;}
                }
            }
        }
    });
    let mut session=Session::new(gate.clone(),output.clone());
    let result:anyhow::Result<()>=async {
        let body=gate.owner.release.body();
        output.event(json!({"type":"attached","hostNonce":gate.nonce,"attachmentId":gate.owner.config.attachment_id,
            "hostId":gate.owner.config.host_id,"checkpointSha256":gate.owner.config.checkpoint_sha256,
            "policySha512":gate.owner.config.policy_sha512,"build":{"sourceCommit":body.source_commit,
                "sourceTree":body.source_tree,"sourceAdmissionSha256":body.source_admission_sha256,
                "releaseSha256":body.sha256()?,"releaseSequence":body.release_sequence}})).await?;
        let mut next=1u64;
        loop {
            let message=tokio::select!{
                _=state.shutdown.cancelled()=>return Err(refused()),
                _=gate.cancellation.cancelled()=>return Err(refused()),
                value=tokio::time::timeout(Duration::from_secs(30),guarded(&gate,true,incoming.next()))=>value,
            };
            let Ok(Ok(Some(Ok(Message::Text(text)))))=message else{return Err(refused());};
            if text.len()>MAX_COMMAND{return Err(refused());}
            let command:Command=serde_json::from_str(&text)?;
            if command.id!=next||next>=MAX_SAFE{return Err(refused());}next+=1;
            if matches!(command.action,Action::Close){return Ok(());}
            let (value,after)=tokio::select!{
                _=state.shutdown.cancelled()=>return Err(refused()),
                _=gate.cancellation.cancelled()=>return Err(refused()),
                value=tokio::time::timeout(Duration::from_secs(30),session.command(command.action))=>value.map_err(|_|refused())??,
            };
            output.send(json!({"id":command.id,"value":value})).await?;
            if let Some(after)=after{session.after_ack(after);}
        }
    }.await;
    let _=result;
    gate.stop();writer.abort();monitor.abort();
    let _=writer.await;let _=monitor.await;
    session.close().await;
}

fn is_admitted_realtime_profile(profile: Option<&str>) -> bool {
    matches!(profile, Some("supabase-realtime-v1" | "ki-control-realtime-v1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realtime_transport_admits_supabase_and_ki_control_profiles() {
        assert!(is_admitted_realtime_profile(Some("supabase-realtime-v1")));
        assert!(is_admitted_realtime_profile(Some("ki-control-realtime-v1")));
        assert!(!is_admitted_realtime_profile(Some("twilio-voice-signaling-v1")));
        assert!(!is_admitted_realtime_profile(Some("arbitrary-profile")));
        assert!(!is_admitted_realtime_profile(None));
    }
}
