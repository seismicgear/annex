//! Bounded webview HTTP over the maintained, socket-admitted reqwest provider.
//! The guard is retained by the actual origin/proxy I/O driver, including
//! detached connection work. Cancellation drains its synchronous effect lease.
use std::{collections::HashMap, io, sync::{Arc, Mutex}, time::{Duration, Instant}};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::{StreamExt, stream};
use reqwest::{header::{HeaderMap, HeaderName, HeaderValue}, Method};
use serde::{Deserialize, Serialize};
use tauri::{State, WebviewWindow};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use tokio_util::sync::CancellationToken;

const MAX_REQUESTS: usize = 16;
const CHUNK: usize = 64 * 1024;
const MAX_REQUEST_BODY: usize = 50 * 1024 * 1024;
const MAX_RESPONSE_BODY: usize = 64 * 1024 * 1024;
const MAX_HEADERS: usize = 64 * 1024;

struct Life { closed: bool, deadline: Instant, request_bytes: usize }
struct Guard { life: Mutex<Life>, stop: CancellationToken }
impl Guard {
    fn effect<T>(&self, effect: impl FnOnce(&mut Life) -> T) -> io::Result<T> {
        let mut life = self.life.lock().map_err(|_| io::Error::other("HTTP authority unavailable"))?;
        if life.closed || self.stop.is_cancelled() || Instant::now() >= life.deadline {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "HTTP request retired"));
        }
        Ok(effect(&mut life))
    }
    fn retire(&self) {
        if let Ok(mut life) = self.life.lock() { life.closed = true; }
        self.stop.cancel();
    }
}
impl reqwest::TransportEffectGuard for Guard {
    fn with_current(&self, effect: &mut dyn FnMut()) -> io::Result<()> { self.effect(|_| effect()) }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResponseHead { status: u16, headers: Vec<(String, String)> }
enum Output { Data(Vec<u8>), Done }
struct Request {
    owner: String,
    guard: Arc<Guard>,
    input: AsyncMutex<Option<mpsc::Sender<Vec<u8>>>>,
    head: AsyncMutex<Option<oneshot::Receiver<ResponseHead>>>,
    output: AsyncMutex<mpsc::Receiver<Output>>,
}
#[derive(Clone, Default)]
pub struct NativeHttpState { requests: Arc<Mutex<HashMap<String, Arc<Request>>>> }
impl NativeHttpState {
    fn get(&self, window: &WebviewWindow, id: &str) -> Result<Arc<Request>, String> {
        trusted_window(window)?;
        let requests = self.requests.lock().map_err(|_| refused())?;
        let request = requests.get(id).filter(|r| r.owner == window.label()).ok_or_else(refused)?.clone();
        request.guard.effect(|_| ()).map_err(|_| refused())?;
        Ok(request)
    }
    fn remove(&self, id: &str) {
        let request = self.requests.lock().ok().and_then(|mut entries| entries.remove(id));
        if let Some(request) = request { request.guard.retire(); }
    }
    pub fn shutdown(&self) {
        let requests = self.requests.lock().map(|mut entries| entries.drain().map(|(_,r)|r).collect::<Vec<_>>()).unwrap_or_default();
        for request in requests { request.guard.retire(); }
    }
}
fn refused() -> String { "The native HTTP request could not continue.".into() }
fn trusted_window(window: &WebviewWindow) -> Result<(), String> {
    if window.label() != "main" { return Err(refused()); }
    let url = window.url().map_err(|_| refused())?;
    let packaged = (url.scheme() == "tauri" && url.host_str() == Some("localhost"))
        || (url.scheme() == "https" && url.host_str() == Some("tauri.localhost"));
    let development = cfg!(debug_assertions) && url.scheme() == "http"
        && matches!(url.host_str(), Some("localhost" | "127.0.0.1")) && url.port() == Some(5173);
    if !packaged && !development { return Err(refused()); }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OpenRequest { url: String, method: String, headers: Vec<(String,String)>, timeout_ms: u64, has_body: bool }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadChunk { data: String, done: bool }

#[tauri::command]
pub async fn native_http_open(window: WebviewWindow, state: State<'_, NativeHttpState>, request: OpenRequest) -> Result<String,String> {
    trusted_window(&window)?;
    if request.url.len() > 8192 || request.headers.len() > 64 || request.method.len() > 16
        || !(1..=240_000).contains(&request.timeout_ms) { return Err(refused()); }
    let url = url::Url::parse(&request.url).map_err(|_| refused())?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some()
        || url.fragment().is_some() || url.host_str().is_none() { return Err(refused()); }
    let method = Method::from_bytes(request.method.as_bytes()).map_err(|_| refused())?;
    if !["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].contains(&method.as_str())
        || request.has_body && ["GET", "HEAD"].contains(&method.as_str()) {
        return Err(refused());
    }
    let mut headers = HeaderMap::new(); let mut header_bytes = 0usize;
    for (name,value) in request.headers {
        header_bytes = header_bytes.checked_add(name.len()+value.len()).ok_or_else(refused)?;
        if header_bytes > MAX_HEADERS || name.len() > 128 || value.len() > 16384 { return Err(refused()); }
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| refused())?;
        if matches!(name.as_str(), "host" | "connection" | "proxy-authorization" | "proxy-connection"
            | "content-length" | "transfer-encoding" | "upgrade" | "te" | "trailer") { return Err(refused()); }
        let mut value = HeaderValue::from_str(&value).map_err(|_| refused())?;
        if matches!(name.as_str(), "authorization" | "cookie" | "x-annex-zk-proof" | "x-annex-session") { value.set_sensitive(true); }
        if headers.contains_key(&name) { return Err(refused()); }
        headers.insert(name,value);
    }
    let timeout = Duration::from_millis(request.timeout_ms);
    let deadline = Instant::now()+timeout;
    let guard = Arc::new(Guard { life: Mutex::new(Life { closed:false, deadline, request_bytes:0 }),
        stop: CancellationToken::new() });
    let client = reqwest::Client::builder().https_only(true).redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(30)).timeout(timeout).pool_max_idle_per_host(0)
        .transport_effect_guard(guard.clone()).build().map_err(|_| refused())?;
    let (input,input_receiver) = mpsc::channel::<Vec<u8>>(4);
    let (head,head_receiver) = oneshot::channel();
    let (output,output_receiver) = mpsc::channel(4);
    let entry = Arc::new(Request { owner:window.label().into(),guard:guard.clone(),input:AsyncMutex::new(if request.has_body {Some(input)} else {None}),
        head:AsyncMutex::new(Some(head_receiver)),output:AsyncMutex::new(output_receiver) });
    let id = uuid::Uuid::new_v4().to_string();
    {
        let mut requests = state.requests.lock().map_err(|_| refused())?;
        if requests.len() >= MAX_REQUESTS { return Err("The native HTTP request limit was reached.".into()); }
        requests.insert(id.clone(),entry);
    }
    let state = state.inner().clone(); let key = id.clone();
    tokio::spawn(async move {
        let operation = async {
            let body = stream::unfold(input_receiver, |mut receiver| async {
                receiver.recv().await.map(|chunk| (Ok::<_,io::Error>(chunk), receiver))
            });
            let outgoing = client.request(method,url).headers(headers);
            let outgoing = if request.has_body { outgoing.body(reqwest::Body::wrap_stream(body)) } else { outgoing };
            let response = outgoing.send().await?;
            let mut response_headers = Vec::new(); let mut size = 0;
            for (name,value) in response.headers() {
                if matches!(name.as_str(), "set-cookie" | "set-cookie2" | "connection" | "transfer-encoding") { continue; }
                let value = value.to_str().map_err(|_| io::Error::other("invalid HTTP response header"))?;
                size += name.as_str().len()+value.len();
                if size > MAX_HEADERS || response_headers.len() >= 128 { return Err(io::Error::other("HTTP response headers exceed bound").into()); }
                response_headers.push((name.as_str().into(),value.into()));
            }
            guard.effect(|_| head.send(ResponseHead { status:response.status().as_u16(),headers:response_headers }))
                .map_err(|_| io::Error::other("HTTP request retired"))?.map_err(|_| io::Error::other("HTTP response abandoned"))?;
            let mut body = response.bytes_stream(); let mut total = 0usize;
            while let Some(chunk) = body.next().await {
                let chunk = chunk?; total = total.checked_add(chunk.len()).ok_or_else(|| io::Error::other("HTTP response overflow"))?;
                if total > MAX_RESPONSE_BODY { return Err(io::Error::other("HTTP response exceeds bound").into()); }
                for chunk in chunk.chunks(CHUNK) {
                    guard.effect(|_| ())?;
                    output.send(Output::Data(chunk.to_vec())).await.map_err(|_| io::Error::other("HTTP response abandoned"))?;
                }
            }
            guard.effect(|_| ())?;
            output.send(Output::Done).await.map_err(|_| io::Error::other("HTTP response abandoned"))?;
            Ok::<(),Box<dyn std::error::Error + Send + Sync>>(())
        };
        tokio::select! {
            _ = guard.stop.cancelled() => {},
            _ = tokio::time::sleep(timeout) => {},
            result = operation => {
                if result.is_ok() {
                    // A completed socket read may still have bounded response
                    // chunks in private IPC. Keep current cancellation/deadline
                    // admission until the webview consumes or abandons them.
                    tokio::select! {
                        _ = guard.stop.cancelled() => {},
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {},
                    }
                }
            }
        }
        state.remove(&key);
    });
    Ok(id)
}

#[tauri::command]
pub async fn native_http_write(window: WebviewWindow, state: State<'_,NativeHttpState>, request_id: String, data: String) -> Result<(),String> {
    if data.len() > CHUNK.div_ceil(3)*4 { return Err(refused()); }
    let bytes = STANDARD.decode(&data).map_err(|_|refused())?;
    if bytes.is_empty() || bytes.len() > CHUNK || STANDARD.encode(&bytes) != data { return Err(refused()); }
    let request = state.get(&window,&request_id)?;
    let input = request.input.lock().await;
    let sender = input.as_ref().ok_or_else(refused)?;
    let permitted = request.guard.effect(|life| {
        life.request_bytes = life.request_bytes.checked_add(bytes.len()).unwrap_or(usize::MAX);
        if life.request_bytes > MAX_REQUEST_BODY { life.closed = true; return false; }
        true
    }).map_err(|_|refused())?;
    if !permitted { request.guard.stop.cancel(); return Err(refused()); }
    tokio::select! {
        result = sender.send(bytes) => result.map_err(|_|refused()),
        _ = request.guard.stop.cancelled() => Err(refused()),
    }
}
#[tauri::command]
pub async fn native_http_finish(window: WebviewWindow, state: State<'_,NativeHttpState>, request_id: String) -> Result<(),String> {
    let request = state.get(&window,&request_id)?;
    request.input.lock().await.take();
    request.guard.effect(|_|()).map_err(|_|refused())
}
#[tauri::command]
pub async fn native_http_headers(window: WebviewWindow, state: State<'_,NativeHttpState>, request_id: String) -> Result<ResponseHead,String> {
    let request = state.get(&window,&request_id)?;
    let receiver = request.head.lock().await.take().ok_or_else(refused)?;
    let head = tokio::select! {
        result = receiver => result.map_err(|_|refused())?,
        _ = request.guard.stop.cancelled() => return Err(refused()),
    };
    request.guard.effect(|_|head).map_err(|_|refused())
}
#[tauri::command]
pub async fn native_http_read(window: WebviewWindow, state: State<'_,NativeHttpState>, request_id: String) -> Result<ReadChunk,String> {
    let request = state.get(&window,&request_id)?;
    let mut output = request.output.lock().await;
    let chunk = tokio::select! {
        chunk = output.recv() => chunk.ok_or_else(refused)?,
        _ = request.guard.stop.cancelled() => return Err(refused()),
    };
    let result = request.guard.effect(|_|match chunk {
        Output::Data(bytes)=>ReadChunk { data:STANDARD.encode(bytes),done:false },
        Output::Done=>ReadChunk { data:String::new(),done:true },
    }).map_err(|_|refused())?;
    if result.done { state.remove(&request_id); }
    Ok(result)
}
#[tauri::command]
pub fn native_http_cancel(window: WebviewWindow, state: State<'_,NativeHttpState>, request_id: String) -> Result<(),String> {
    trusted_window(&window)?;
    let owned = state.requests.lock().map_err(|_|refused())?.get(&request_id).is_none_or(|r|r.owner==window.label());
    if !owned { return Err(refused()); }
    state.remove(&request_id);
    Ok(())
}

