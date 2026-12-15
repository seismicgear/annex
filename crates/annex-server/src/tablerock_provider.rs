use std::{
    collections::{BTreeSet, VecDeque},
    io,
    sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}},
    time::Duration,
};

use annex_pq::transport::{
    admit_wss_guarded, connect_https_guarded, AdmittedWss, HybridTlsStream,
    HybridWebSocket, TransportEffectGuard,
};
use annex_voice::native_voice::ProviderSdp;
use anyhow::{anyhow, bail, ensure, Result};
use axum::body::Bytes;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::{client::conn::http1, header, Request};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{timeout, timeout_at, Instant},
};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

const HTTP_BYTES: usize = 256 * 1024;
const TWILIO_BYTES: usize = 256 * 1024;
const REALTIME_BYTES: usize = 1024 * 1024;
const SDP_BYTES: usize = 128 * 1024;
const IO_DEADLINE: Duration = Duration::from_secs(8);
type TokenDigest = [u8; 64];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile { Realtime, Voice, Insights }
impl Profile {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "supabase-realtime-v1" | "ki-control-realtime-v1" => Ok(Self::Realtime),
            "twilio-voice-signaling-v1" => Ok(Self::Voice),
            "twilio-voice-insights-v1" => Ok(Self::Insights),
            _ => bail!("provider_profile"),
        }
    }
    fn bound(self) -> usize {
        if self == Self::Realtime { REALTIME_BYTES } else { TWILIO_BYTES }
    }
}
fn token_digest(token: &str) -> Result<TokenDigest> {
    ensure!(!token.is_empty() && token.len() <= 16 * 1024
        && token.bytes().all(|byte| byte.is_ascii_graphic()), "provider_token");
    Ok(Sha512::digest(token.as_bytes()).into())
}
struct EffectState { retired: bool, authorized: Option<TokenDigest>, sending: Option<TokenDigest> }
struct EffectGate { owner: Arc<dyn TransportEffectGuard>, state: Mutex<EffectState> }
impl EffectGate {
    fn new(owner: Arc<dyn TransportEffectGuard>) -> Self {
        Self { owner, state: Mutex::new(EffectState { retired: false, authorized: None, sending: None }) }
    }
    fn check(&self) -> Result<()> {
        self.with_current(&mut || {}).map_err(|_| anyhow!("provider_current"))
    }
    /// The caller has already performed its token-specific product admission.
    /// Only its supplied current token may occur in credential-bearing controls.
    fn authorize(&self, token: &str) -> Result<TokenDigest> {
        let digest = token_digest(token)?;
        let mut state = self.state.lock().map_err(|_| anyhow!("provider_current"))?;
        ensure!(!state.retired, "provider_retired");
        self.owner.with_current(&mut || {}).map_err(|_| anyhow!("provider_current"))?;
        state.authorized = Some(digest);
        Ok(digest)
    }
    fn begin(&self, expected: TokenDigest) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| anyhow!("provider_current"))?;
        ensure!(!state.retired && state.sending.is_none()
            && state.authorized == Some(expected), "provider_token_changed");
        state.sending = Some(expected);
        Ok(())
    }
    fn end(&self) {
        if let Ok(mut state) = self.state.lock() { state.sending = None; }
    }
    fn retire(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.retired = true;
            if let Some(value) = state.authorized.as_mut() { value.zeroize(); }
            if let Some(value) = state.sending.as_mut() { value.zeroize(); }
            state.authorized = None; state.sending = None;
        }
    }
}
impl TransportEffectGuard for EffectGate {
    fn with_current(&self, effect: &mut dyn FnMut()) -> io::Result<()> {
        let state = self.state.lock()
            .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "provider current state"))?;
        if state.retired || state.sending.is_some() && state.sending != state.authorized {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "provider current state"));
        }
        // Keep the token generation and product authority unchanged through
        // this actual TLS read/write poll, not merely through queue admission.
        self.owner.with_current(effect)
    }
}
struct OwnedTask<T>(Option<JoinHandle<T>>);
impl<T> OwnedTask<T> {
    async fn abort_join(&mut self) {
        if let Some(task) = self.0.take() { task.abort(); let _ = task.await; }
    }
}
impl<T> Drop for OwnedTask<T> {
    fn drop(&mut self) { if let Some(task) = self.0.as_ref() { task.abort(); } }
}
enum Admission { WebSocket(AdmittedWss), Http(HybridTlsStream) }
enum SocketCommand {
    Text { data: Zeroizing<String>, authorized: TokenDigest, complete: oneshot::Sender<Result<()>> },
}

pub(crate) struct Provider {
    endpoint: Url,
    profile: Profile,
    gate: Arc<EffectGate>,
    admission: Option<Admission>,
    deadline: Instant,
    commands: Option<mpsc::Sender<SocketCommand>>,
    task: OwnedTask<()>,
    cancel: CancellationToken,
    live: Arc<AtomicBool>,
    retained_sdp: Arc<Mutex<VecDeque<RetainedSdp>>>,
}
impl Provider {
    pub(crate) async fn admit(endpoint: &str, profile: &str, owner: Arc<dyn TransportEffectGuard>) -> Result<Self> {
        let profile = Profile::parse(profile)?;
        ensure!(endpoint.len() <= 8192, "provider_endpoint");
        let selected = Url::parse(endpoint).map_err(|_| anyhow!("provider_endpoint"))?;
        ensure!(selected.host_str().is_some() && selected.username().is_empty()
            && selected.password().is_none() && selected.query().is_none()
            && selected.fragment().is_none(), "provider_endpoint");
        ensure!(selected.scheme() == if profile == Profile::Insights { "https" } else { "wss" }, "provider_scheme");
        if profile == Profile::Realtime {
            ensure!(selected.path() == "/realtime/v1/websocket", "provider_realtime_path");
        }
        let gate = Arc::new(EffectGate::new(owner));
        gate.check()?;
        let deadline = Instant::now() + if profile == Profile::Insights { IO_DEADLINE } else { Duration::from_secs(30) };
        let guard: Arc<dyn TransportEffectGuard> = gate.clone();
        let admission = if profile == Profile::Insights {
            Admission::Http(timeout_at(deadline, connect_https_guarded(selected.as_str(), guard))
                .await.map_err(|_| anyhow!("provider_deadline"))?.map_err(|_| anyhow!("provider_tls"))?)
        } else {
            Admission::WebSocket(timeout_at(deadline, admit_wss_guarded(selected.as_str(), guard))
                .await.map_err(|_| anyhow!("provider_deadline"))?.map_err(|_| anyhow!("provider_tls"))?)
        };
        gate.check()?;
        Ok(Self {
            endpoint: selected, profile, gate, admission: Some(admission), deadline,
            commands: None, task: OwnedTask(None), cancel: CancellationToken::new(),
            live: Arc::new(AtomicBool::new(false)),
            retained_sdp: Arc::new(Mutex::new(VecDeque::new())),
        })
    }

    pub(crate) async fn upgrade(&mut self, url: &str, token: &str, events: mpsc::Sender<Value>) -> Result<()> {
        ensure!(self.profile != Profile::Insights && self.commands.is_none()
            && !self.cancel.is_cancelled(), "provider_upgrade_state");
        let selected = self.upgrade_target(url)?;
        let authorized = self.gate.authorize(token)?;
        self.gate.begin(authorized)?;
        let admitted = match self.admission.take() {
            Some(Admission::WebSocket(value)) => value,
            _ => { self.gate.end(); bail!("provider_admission_consumed"); }
        };
        let result = timeout_at(self.deadline, admitted.upgrade_bounded(selected.as_str(), self.profile.bound())).await;
        self.gate.end();
        let socket = match result {
            Ok(Ok((socket, _response))) => socket,
            _ => { self.gate.retire(); self.cancel.cancel(); bail!("provider_upgrade"); }
        };
        self.gate.check()?;
        let (commands, receiver) = mpsc::channel(8);
        self.live.store(true, Ordering::Release);
        let gate = self.gate.clone();
        let cancel = self.cancel.clone();
        let live = self.live.clone();
        let history = self.retained_sdp.clone();
        let profile = self.profile;
        self.task = OwnedTask(Some(tokio::spawn(async move {
            let _ = socket_loop(socket, profile, receiver, events.clone(), gate.clone(), cancel, history).await;
            live.store(false, Ordering::Release); gate.retire();
            let _ = events.try_send(json!({ "type": "closed" }));
        })));
        self.commands = Some(commands);
        Ok(())
    }

    fn upgrade_target(&self, value: &str) -> Result<Url> {
        ensure!(value.len() <= 8192, "provider_upgrade_url");
        let target = Url::parse(value).map_err(|_| anyhow!("provider_upgrade_url"))?;
        ensure!(target.scheme() == self.endpoint.scheme()
            && target.host_str() == self.endpoint.host_str()
            && target.port_or_known_default() == self.endpoint.port_or_known_default()
            && target.path() == self.endpoint.path() && target.username().is_empty()
            && target.password().is_none() && target.fragment().is_none(), "provider_upgrade_route");
        if self.profile == Profile::Realtime {
            let mut keys = BTreeSet::new();
            for (name, value) in target.query_pairs() {
                ensure!(keys.insert(name.to_string()), "provider_query_duplicate");
                match name.as_ref() {
                    "apikey" => ensure!(!value.is_empty() && value.len() <= 16384
                        && value.bytes().all(|byte| byte.is_ascii_graphic()), "provider_apikey"),
                    // The actual product wrapper selects the maintained SDK's
                    // JSON protocol explicitly; no binary conversion occurs.
                    "vsn" => ensure!(value == "1.0.0", "provider_realtime_version"),
                    _ => bail!("provider_query"),
                }
            }
            ensure!(keys.len() == 2 && keys.contains("apikey") && keys.contains("vsn"), "provider_query");
        } else {
            ensure!(target.query() == self.endpoint.query(), "provider_voice_query");
        }
        Ok(target)
    }

    pub(crate) async fn write(&self, data: &str, token: &str) -> Result<()> {
        ensure!(self.profile != Profile::Insights && data.len() <= self.profile.bound()
            && self.live.load(Ordering::Acquire) && !self.cancel.is_cancelled(), "provider_write_state");
        validate_control(self.profile, data, token)?;
        let authorized = self.gate.authorize(token)?;
        let commands = self.commands.as_ref().ok_or_else(|| anyhow!("provider_socket"))?;
        let (complete, completed) = oneshot::channel();
        let request = SocketCommand::Text { data: Zeroizing::new(data.to_owned()), authorized, complete };
        let send = async {
            commands.send(request).await.map_err(|_| anyhow!("provider_socket_closed"))?;
            completed.await.map_err(|_| anyhow!("provider_write_unconfirmed"))?
        };
        match timeout(IO_DEADLINE, send).await {
            Ok(result) => result,
            Err(_) => {
                self.gate.retire(); self.cancel.cancel();
                bail!("provider_write_unconfirmed")
            }
        }
    }

    pub(crate) async fn http(&mut self, headers: Vec<(String, String)>, body: Vec<u8>, token: &str) -> Result<Value> {
        ensure!(self.profile == Profile::Insights && body.len() <= HTTP_BYTES
            && Instant::now() < self.deadline && !self.cancel.is_cancelled(), "provider_http_state");
        let accepted = http_headers(headers, token)?;
        serde_json::from_slice::<Value>(&body).map_err(|_| anyhow!("provider_http_json"))?;
        let authorized = self.gate.authorize(token)?;
        self.gate.begin(authorized)?;
        let stream = match self.admission.take() {
            Some(Admission::Http(value)) => value,
            _ => { self.gate.end(); bail!("provider_admission_consumed"); }
        };
        let result = http_exchange(stream, &self.endpoint, accepted, body, self.deadline, self.gate.clone()).await;
        self.gate.end(); self.gate.retire(); self.cancel.cancel();
        result
    }

    /// Only the native TLS receive task can populate this retained provider
    /// history. Browser SDP can select a matching entry, never create one.
    pub(crate) fn provider_sdp(&self, munged: &str) -> Result<ProviderSdp> {
        ensure!(self.profile == Profile::Voice && self.live.load(Ordering::Acquire), "provider_sdp_state");
        self.gate.check()?;
        let wanted = SdpIdentity::parse(munged)?;
        let history = self.retained_sdp.lock().map_err(|_| anyhow!("provider_sdp_state"))?;
        let mut found: Option<&RetainedSdp> = None;
        for entry in history.iter().rev().filter(|entry| entry.identity == wanted) {
            if let Some(previous) = found {
                ensure!(previous.call_sid == entry.call_sid, "provider_sdp_ambiguous");
            } else { found = Some(entry); }
        }
        let found = found.ok_or_else(|| anyhow!("provider_sdp_not_received"))?;
        let original = ProviderSdp { call_sid: found.call_sid.clone(), sdp: found.sdp.to_string() };
        drop(history); self.gate.check()?;
        Ok(original)
    }

    pub(crate) async fn close(&mut self) {
        self.gate.retire(); self.cancel.cancel();
        self.admission = None; self.commands = None;
        self.task.abort_join().await;
        self.live.store(false, Ordering::Release);
        if let Ok(mut retained) = self.retained_sdp.lock() { retained.clear(); }
    }
}
impl Drop for Provider {
    fn drop(&mut self) {
        self.gate.retire(); self.cancel.cancel(); self.live.store(false, Ordering::Release);
        self.commands = None; self.admission = None;
        if let Some(task) = self.task.0.as_ref() { task.abort(); }
        if let Ok(mut retained) = self.retained_sdp.lock() { retained.clear(); }
    }
}

fn validate_control(profile: Profile, data: &str, token: &str) -> Result<()> {
    token_digest(token)?;
    if profile == Profile::Voice && data == "\n" { return Ok(()); }
    let parsed: Value = serde_json::from_str(data).map_err(|_| anyhow!("provider_control_json"))?;
    if profile == Profile::Voice {
        let object = parsed.as_object().ok_or_else(|| anyhow!("provider_voice_control"))?;
        let kind = object.get("type").and_then(Value::as_str).ok_or_else(|| anyhow!("provider_voice_control"))?;
        ensure!(!kind.is_empty() && kind.len() <= 64
            && object.get("version").and_then(Value::as_str) == Some("1.6"), "provider_voice_control");
        let payload = object.get("payload").and_then(Value::as_object).ok_or_else(|| anyhow!("provider_voice_control"))?;
        if kind == "listen" || payload.contains_key("token") {
            ensure!(payload.get("token").and_then(Value::as_str) == Some(token), "provider_token_replacement");
        }
    } else {
        let object = parsed.as_object().ok_or_else(|| anyhow!("provider_realtime_control"))?;
        let event = object.get("event").and_then(Value::as_str).ok_or_else(|| anyhow!("provider_realtime_control"))?;
        let topic = object.get("topic").and_then(Value::as_str).ok_or_else(|| anyhow!("provider_realtime_control"))?;
        ensure!(!event.is_empty() && event.len() <= 128 && !topic.is_empty() && topic.len() <= 512, "provider_realtime_control");
        let payload = object.get("payload").and_then(Value::as_object).ok_or_else(|| anyhow!("provider_realtime_control"))?;
        if event == "phx_join" || event == "access_token" || payload.contains_key("access_token") {
            ensure!(payload.get("access_token").and_then(Value::as_str) == Some(token), "provider_token_replacement");
        }
    }
    Ok(())
}

async fn socket_loop(
    socket: HybridWebSocket, profile: Profile, mut commands: mpsc::Receiver<SocketCommand>,
    events: mpsc::Sender<Value>, gate: Arc<EffectGate>, cancel: CancellationToken,
    history: Arc<Mutex<VecDeque<RetainedSdp>>>,
) -> Result<()> {
    let (mut writer, mut reader) = socket.split();
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            command = commands.recv() => {
                let Some(SocketCommand::Text { data, authorized, complete }) = command else { break };
                if gate.begin(authorized).is_err() {
                    let _ = complete.send(Err(anyhow!("provider_token_changed"))); break;
                }
                let sent = timeout(IO_DEADLINE, writer.send(Message::Text(data.to_string().into()))).await;
                gate.end();
                let success = matches!(sent, Ok(Ok(())));
                let _ = complete.send(if success { Ok(()) } else { Err(anyhow!("provider_write_unconfirmed")) });
                if !success { break; }
            }
            incoming = reader.next() => {
                let Some(Ok(message)) = incoming else { break };
                gate.check()?;
                match message {
                    Message::Text(data) => {
                        ensure!(data.len() <= profile.bound(), "provider_receive_bound");
                        if profile == Profile::Voice { retain_sdp(&history, &data)?; }
                        timeout(Duration::from_secs(2), events.send(json!({"type":"text","data":data.as_str()})))
                            .await.map_err(|_| anyhow!("provider_event_backpressure"))?
                            .map_err(|_| anyhow!("provider_event_closed"))?;
                    }
                    Message::Ping(_) | Message::Pong(_) => {}
                    Message::Close(_) => break,
                    Message::Binary(_) | Message::Frame(_) => bail!("provider_receive_type"),
                }
            }
        }
    }
    Ok(())
}

fn http_headers(headers: Vec<(String, String)>, token: &str) -> Result<Vec<(String, String)>> {
    token_digest(token)?;
    ensure!(headers.len() == 2, "provider_http_headers");
    let mut names = BTreeSet::new();
    for (name, value) in &headers {
        let lower = name.to_ascii_lowercase();
        ensure!(name.len() <= 64 && value.len() <= 16384 && names.insert(lower.clone())
            && value.bytes().all(|byte| byte != b'\r' && byte != b'\n'), "provider_http_headers");
        match lower.as_str() {
            "content-type" => ensure!(value.eq_ignore_ascii_case("application/json"), "provider_http_content_type"),
            "x-twilio-token" => ensure!(value == token, "provider_token_replacement"),
            _ => bail!("provider_http_header"),
        }
    }
    ensure!(names.contains("content-type") && names.contains("x-twilio-token"), "provider_http_headers");
    Ok(headers)
}

async fn http_exchange(
    stream: HybridTlsStream, endpoint: &Url, headers: Vec<(String, String)>, body: Vec<u8>,
    deadline: Instant, gate: Arc<EffectGate>,
) -> Result<Value> {
    let mut builder = http1::Builder::new();
    builder.max_headers(32).max_buf_size(64 * 1024);
    let (mut sender, connection) = timeout_at(deadline, builder.handshake::<_, Full<Bytes>>(TokioIo::new(stream)))
        .await.map_err(|_| anyhow!("provider_http_deadline"))?
        .map_err(|_| anyhow!("provider_http_connection"))?;
    let mut task = OwnedTask(Some(tokio::spawn(async move { let _ = connection.await; })));
    let request = async {
        gate.check()?;
        let authority = &endpoint[url::Position::BeforeHost..url::Position::AfterPort];
        let mut request = Request::builder().method("POST").uri(endpoint.path())
            .header(header::HOST, authority)
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::CONNECTION, "close")
            .header(header::CONTENT_LENGTH, body.len());
        for (name, value) in headers {
            let name = header::HeaderName::from_bytes(name.as_bytes()).map_err(|_| anyhow!("provider_http_header"))?;
            let mut value = header::HeaderValue::from_str(&value).map_err(|_| anyhow!("provider_http_header"))?;
            if name.as_str() == "x-twilio-token" { value.set_sensitive(true); }
            request = request.header(name, value);
        }
        let request = request.body(Full::new(Bytes::from(body))).map_err(|_| anyhow!("provider_http_request"))?;
        let mut response = sender.send_request(request).await.map_err(|_| anyhow!("provider_http_unconfirmed"))?;
        ensure!(!response.status().is_redirection(), "provider_http_redirect");
        let status = response.status().as_u16();
        let mut output_headers = Vec::new(); let mut header_bytes = 0usize;
        for (name, value) in response.headers() {
            let value = value.to_str().map_err(|_| anyhow!("provider_http_response_header"))?;
            header_bytes = header_bytes.checked_add(name.as_str().len() + value.len()).ok_or_else(|| anyhow!("provider_http_header_bound"))?;
            ensure!(output_headers.len() < 32 && header_bytes <= 16 * 1024 && value.len() <= 4096, "provider_http_header_bound");
            if name.as_str() == "content-encoding" {
                ensure!(value.eq_ignore_ascii_case("identity"), "provider_http_encoding");
            }
            if name.as_str() == "content-length" {
                ensure!(value.parse::<usize>().ok().is_some_and(|length| length <= HTTP_BYTES), "provider_http_response_bound");
            }
            if !matches!(name.as_str(), "set-cookie" | "connection" | "transfer-encoding" | "keep-alive") {
                output_headers.push((name.as_str().to_owned(), value.to_owned()));
            }
        }
        let mut output = Zeroizing::new(Vec::new());
        while let Some(frame) = response.body_mut().frame().await {
            let frame = frame.map_err(|_| anyhow!("provider_http_body"))?;
            if let Some(chunk) = frame.data_ref() {
                ensure!(output.len().checked_add(chunk.len()).is_some_and(|size| size <= HTTP_BYTES), "provider_http_response_bound");
                output.extend_from_slice(chunk);
            }
        }
        gate.check()?;
        Ok(json!({"status":status,"headers":output_headers,"body":BASE64.encode(&output[..])}))
    };
    let result = match timeout_at(deadline, request).await {
        Ok(result) => result,
        Err(_) => Err(anyhow!("provider_http_unconfirmed")),
    };
    drop(sender); task.abort_join().await;
    result
}

#[derive(Clone, PartialEq, Eq)]
struct IceIdentity { fingerprints: Vec<String>, ufrag: Option<String>, pwd: Option<String> }
impl IceIdentity {
    fn empty() -> Self { Self { fingerprints: Vec::new(), ufrag: None, pwd: None } }
    fn attribute(&mut self, line: &str) -> Result<()> {
        if let Some(value) = line.strip_prefix("a=fingerprint:") {
            ensure!(self.fingerprints.len() < 3, "provider_sdp_fingerprint");
            let (algorithm, encoded) = value.split_once(' ').ok_or_else(|| anyhow!("provider_sdp_fingerprint"))?;
            let count = match algorithm.to_ascii_lowercase().as_str() {
                "sha-256" => 32, "sha-384" => 48, "sha-512" => 64, _ => bail!("provider_sdp_fingerprint"),
            };
            ensure!(encoded.len() == count * 3 - 1 && encoded.split(':').all(|part|
                part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_hexdigit())), "provider_sdp_fingerprint");
            let normalized = format!("{} {}", algorithm.to_ascii_lowercase(), encoded.to_ascii_uppercase());
            ensure!(!self.fingerprints.contains(&normalized), "provider_sdp_fingerprint");
            self.fingerprints.push(normalized); self.fingerprints.sort();
        } else if let Some(value) = line.strip_prefix("a=ice-ufrag:") {
            ensure!(self.ufrag.is_none() && (4..=256).contains(&value.len())
                && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')), "provider_sdp_ice");
            self.ufrag = Some(value.to_owned());
        } else if let Some(value) = line.strip_prefix("a=ice-pwd:") {
            ensure!(self.pwd.is_none() && (22..=256).contains(&value.len())
                && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')), "provider_sdp_ice");
            self.pwd = Some(value.to_owned());
        }
        Ok(())
    }
    fn inherit(&mut self, session: &Self) -> Result<()> {
        if self.fingerprints.is_empty() { self.fingerprints = session.fingerprints.clone(); }
        if self.ufrag.is_none() { self.ufrag = session.ufrag.clone(); }
        if self.pwd.is_none() { self.pwd = session.pwd.clone(); }
        ensure!(!self.fingerprints.is_empty() && self.ufrag.is_some() && self.pwd.is_some(), "provider_sdp_identity");
        Ok(())
    }
}
impl Drop for IceIdentity {
    fn drop(&mut self) {
        for value in &mut self.fingerprints { value.zeroize(); }
        if let Some(value) = self.ufrag.as_mut() { value.zeroize(); }
        if let Some(value) = self.pwd.as_mut() { value.zeroize(); }
    }
}
#[derive(Clone, PartialEq, Eq)]
struct MediaIdentity { kind: String, protocol: String, mid: Option<String>, ice: IceIdentity }
#[derive(Clone, PartialEq, Eq)]
struct SdpIdentity { media: Vec<MediaIdentity> }
impl SdpIdentity {
    fn parse(sdp: &str) -> Result<Self> {
        ensure!(!sdp.is_empty() && sdp.len() <= SDP_BYTES && !sdp.contains('\0'), "provider_sdp_bound");
        let mut session = IceIdentity::empty();
        let mut media: Vec<MediaIdentity> = Vec::new();
        let mut lines = 0usize;
        for raw in sdp.lines() {
            lines += 1; ensure!(lines <= 2048 && raw.len() <= 4096, "provider_sdp_bound");
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if lines == 1 { ensure!(line == "v=0", "provider_sdp_version"); }
            if let Some(value) = line.strip_prefix("m=") {
                ensure!(media.len() < 8, "provider_sdp_media");
                let fields: Vec<_> = value.split_ascii_whitespace().collect();
                ensure!(fields.len() >= 4 && fields[0].len() <= 32 && fields[2].len() <= 64, "provider_sdp_media");
                media.push(MediaIdentity { kind: fields[0].to_owned(), protocol: fields[2].to_owned(), mid: None, ice: IceIdentity::empty() });
            } else if let Some(current) = media.last_mut() {
                if let Some(value) = line.strip_prefix("a=mid:") {
                    ensure!(current.mid.is_none() && !value.is_empty() && value.len() <= 128
                        && value.bytes().all(|byte| byte.is_ascii_graphic()), "provider_sdp_mid");
                    current.mid = Some(value.to_owned());
                } else { current.ice.attribute(line)?; }
            } else { session.attribute(line)?; }
        }
        ensure!(!media.is_empty() && media.iter().any(|entry| entry.kind == "audio"), "provider_sdp_audio");
        let mut mids = BTreeSet::new();
        for entry in &mut media {
            if let Some(mid) = &entry.mid { ensure!(mids.insert(mid.clone()), "provider_sdp_mid"); }
            entry.ice.inherit(&session)?;
        }
        Ok(Self { media })
    }
}
struct RetainedSdp { call_sid: String, sdp: Zeroizing<String>, identity: SdpIdentity }
fn retain_sdp(history: &Mutex<VecDeque<RetainedSdp>>, data: &str) -> Result<()> {
    if data == "\n" { return Ok(()); }
    let parsed: Value = serde_json::from_str(data).map_err(|_| anyhow!("provider_message_json"))?;
    let Some(kind) = parsed.get("type").and_then(Value::as_str) else { return Ok(()) };
    if !matches!(kind, "invite" | "answer" | "ringing" | "reinvite") { return Ok(()); }
    let Some(payload) = parsed.get("payload") else { return Ok(()) };
    let Some(sdp) = payload.get("sdp").and_then(Value::as_str) else { return Ok(()) };
    let call_sid = payload.get("callsid").and_then(Value::as_str).ok_or_else(|| anyhow!("provider_call_sid"))?;
    ensure!(call_sid.len() == 34 && call_sid.starts_with("CA")
        && call_sid.as_bytes()[2..].iter().all(|byte| byte.is_ascii_hexdigit()), "provider_call_sid");
    let identity = SdpIdentity::parse(sdp)?;
    let mut retained = history.lock().map_err(|_| anyhow!("provider_sdp_state"))?;
    if retained.iter().any(|entry| entry.call_sid == call_sid && entry.sdp.as_str() == sdp) { return Ok(()); }
    while retained.len() >= 8 { retained.pop_front(); }
    retained.push_back(RetainedSdp { call_sid: call_sid.to_owned(), sdp: Zeroizing::new(sdp.to_owned()), identity });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_supabase_and_ki_control_realtime_profiles() {
        assert_eq!(Profile::parse("supabase-realtime-v1").unwrap(), Profile::Realtime);
        assert_eq!(Profile::parse("ki-control-realtime-v1").unwrap(), Profile::Realtime);
        assert_eq!(Profile::parse("twilio-voice-signaling-v1").unwrap(), Profile::Voice);
        assert_eq!(Profile::parse("twilio-voice-insights-v1").unwrap(), Profile::Insights);
        assert_eq!(Profile::Realtime.bound(), REALTIME_BYTES);
        assert!(Profile::parse("unknown-realtime-v1").is_err());
        assert!(Profile::parse("").is_err());
    }
}
