//! Application transport over direct authenticated peer channels.
//! Monolith introduces peers; only the peer can address the embedded listener.

use annex_federation::{host_tunnel_crypto::{Cipher,Packet},host_custody::{HostIdentity,HostConnectionAuthority}};
use crate::host_bridge::HostBridge;
use axum::{body::Body,http::HeaderMap};
use http_body_util::BodyExt;
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_STREAMS: usize = 64;
const TRANSFER_WINDOW: usize = 32;

pub(crate) struct Transport {
    pub(crate) public_url: String,
    pub(crate) connected: watch::Receiver<bool>,
    pub(crate) stop: CancellationToken,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Frame {
    Http {
        id: String,
        method: String,
        path: String,
        headers: HashMap<String, String>,
        body: String,
    },
    HttpOpen {
        id: String,
        method: String,
        path: String,
        headers: HashMap<String, String>,
    },
    HttpData {
        id: String,
        data: String,
    },
    HttpEnd {
        id: String,
    },
    ResponseAck {
        id: String,
    },
    WsOpen {
        id: String,
        path: String,
        headers: HashMap<String, String>,
    },
    WsData {
        id: String,
        data: String,
        binary: bool,
    },
    WsClose {
        id: String,
    },
    Cancel {
        id: String,
    },
}

pub(crate) fn start(bridge:HostBridge,identity:Arc<HostIdentity>,public_url:String)->Result<Transport,String>{
    identity.with_current(||Ok(()))?;
    let route=annex_federation::public_host::HostedRoute::parse_checked(&public_url)?.ok_or("Invalid approved host invitation")?;
    if &route.trust!=identity.trust(){return Err("Owner invitation differs from installed host authority".into());}
    let socket_url=format!("{}/api/host/connect",identity.gateway_origin().replacen("https://","wss://",1));
    let(status,connected)=watch::channel(false);let stop=CancellationToken::new();let task_stop=stop.clone();
    tokio::spawn(crate::direct_host::run(socket_url,bridge,public_url.clone(),identity,status,task_stop,Duration::from_secs(450)));
    Ok(Transport{public_url,connected,stop})
}
fn valid_path(path: &str) -> bool {
    let pathname = path.split('?').next().unwrap_or_default();
    path.len() <= 8192
        && !path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        && (pathname.starts_with("/api/")
            || pathname.starts_with("/uploads/")
            || matches!(pathname, "/ws" | "/health" | "/ready"))
        && !pathname.contains('%')
        && !pathname.contains("/.")
        && !pathname.contains("//")
        && !path.contains('#')
}

fn allowed_header(name: &str) -> bool {
    matches!(
        name,
        "authorization"
            | "content-type"
            | "accept"
            | "accept-encoding"
            | "origin"
            | "range"
            | "if-none-match"
            | "if-modified-since"
    ) || name.starts_with("x-annex-")
}

async fn send(out: &mpsc::Sender<Value>, value: Value) -> Result<(), String> {
    tokio::time::timeout(Duration::from_secs(10), out.send(value))
        .await
        .map_err(|_| "Public host transport is congested")?
        .map_err(|_| "Public host transport disconnected".into())
}

pub(crate) async fn serve_direct_channel(
    mut channel: annex_federation::direct_peer::DirectChannel,
    bridge: &HostBridge,
    key: &Arc<HostIdentity>,
    stop: &CancellationToken,
) -> Result<(), String> {
    channel.bind_gate(key.gate())?;
    let channel_id = uuid::Uuid::new_v4().to_string();
    let writer = channel.sender();
    let (output, mut outgoing) = mpsc::channel::<Value>(64);
    let ciphers: Arc<Mutex<HashMap<String, Cipher>>> = Arc::new(Mutex::new(HashMap::new()));
    let writer_ciphers = ciphers.clone();
    let session_stop = stop.child_token();
    let _cancel_on_drop = session_stop.clone().drop_guard();
    let writer_stop = session_stop.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = writer_stop.cancelled() => break,
                value = outgoing.recv() => match value {
                    Some(value) => {
                        let wire = if matches!(value.get("type").and_then(Value::as_str), Some("tunnel_hello" | "tunnel_error")) {
                            Ok(vec![value])
                        } else if let Some(id) = value.get("id").and_then(Value::as_str) {
                            writer_ciphers.lock().map_err(|_| "Tunnel lock failed".to_string()).and_then(|mut sessions| {
                                let Some(cipher) = sessions.get_mut(id) else { return Ok(Vec::new()); };
                                cipher.seal(&value).map(|packets| packets.into_iter().map(|packet| json!({"type":"tunnel_data", "id":id, "sequence":packet.sequence, "data":packet.data})).collect())
                            })
                        } else { Err("Missing tunnel address".into()) };
                        let Ok(packets) = wire else { break; };
                        let mut failed = false;
                        for packet in packets {
                            if writer.send(packet).await.is_err() { failed = true; break; }
                        }
                        if failed { break; }
                    },
                    None => break,
                }
            }
        }
        writer_stop.cancel();
    });
    let mut streams: HashMap<String, (CancellationToken, Option<mpsc::Sender<Message>>)> =
        HashMap::new();
    let mut uploads: HashMap<String, (mpsc::Sender<Vec<u8>>, usize)> = HashMap::new();
    let mut downloads: HashMap<String, mpsc::Sender<()>> = HashMap::new();
    let (finished, mut completed) = mpsc::unbounded_channel::<String>();
    let disconnect = "Direct peer channel ended".to_string();
    loop {
        tokio::select! {
            _ = session_stop.cancelled() => break,
            Some(id) = completed.recv() => { streams.remove(&id); uploads.remove(&id); downloads.remove(&id); },
            incoming = channel.receive() => {
                let Ok(wire) = incoming else { break; };
                let id = channel_id.clone();
                let frame = match wire.get("type").and_then(Value::as_str) {
                    Some("tunnel_open") => {
                        let accepted = {
                            let mut sessions = ciphers.lock().map_err(|_| "Tunnel lock failed")?;
                            if sessions.len() >= MAX_STREAMS || sessions.contains_key(&id) { None }
                            else {
                                wire.get("hello").and_then(Value::as_str).and_then(|hello| Cipher::accept(key, hello).ok()).map(|(cipher, hello)| {
                                    sessions.insert(id.clone(), cipher); hello
                                })
                            }
                        };
                        let response = match accepted { Some(hello) => json!({"type":"tunnel_hello", "id":id, "hello":hello}), None => json!({"type":"tunnel_error", "id":id}) };
                        if let Some(cipher)=ciphers.lock().map_err(|_|"Tunnel lock failed")?.get(&id){channel.bind_gate(cipher.connection_authority()?.gate())?;}
                        send(&output, response).await?; continue;
                    },
                    Some("tunnel_close") => {
                        ciphers.lock().map_err(|_| "Tunnel lock failed")?.remove(&id);
                        uploads.remove(&id); downloads.remove(&id); if let Some((cancel, _)) = streams.remove(&id) { cancel.cancel(); }
                        continue;
                    },
                    Some("tunnel_data") => {
                        let opened = {
                            let mut sessions = ciphers.lock().map_err(|_| "Tunnel lock failed")?;
                            let Some(cipher) = sessions.get_mut(&id) else { continue; };
                            serde_json::from_value::<Packet>(wire).map_err(|_| "Invalid encrypted packet".to_string()).and_then(|packet| cipher.open(&packet))
                        };
                        match opened {
                            Ok(Some(mut value)) => {
                                if let Some(object) = value.as_object_mut() {
                                    // Only the authenticated outer connection selects a stream.
                                    object.insert("id".into(), Value::String(id.clone()));
                                    serde_json::from_value::<Frame>(value).ok()
                                } else { None }
                            },
                            Ok(None) => continue,
                            Err(_) => {
                                ciphers.lock().map_err(|_| "Tunnel lock failed")?.remove(&id);
                                uploads.remove(&id); downloads.remove(&id); if let Some((cancel, _)) = streams.remove(&id) { cancel.cancel(); }
                                send(&output, json!({"type":"tunnel_error", "id":id})).await?; continue;
                            }
                        }
                    },
                    _ => None,
                };
                let frame = match frame {
                    None => {
                        ciphers.lock().map_err(|_| "Tunnel lock failed")?.remove(&id);
                        uploads.remove(&id); downloads.remove(&id); if let Some((cancel, _)) = streams.remove(&id) { cancel.cancel(); }
                        send(&output, json!({"type":"tunnel_error", "id":id})).await?; continue;
                    },
                    Some(frame) => frame,
                };
                if matches!(&frame, Frame::HttpOpen { .. } | Frame::Http { .. } | Frame::WsOpen { .. }) && streams.contains_key(&id) {
                    // A client may only open one operation on its tunnel. Its
                    // protocol violation must not disconnect other clients.
                    ciphers.lock().map_err(|_| "Tunnel lock failed")?.remove(&id);
                    uploads.remove(&id); downloads.remove(&id); if let Some((cancel, _)) = streams.remove(&id) { cancel.cancel(); }
                    send(&output, json!({"type":"tunnel_error", "id":id})).await?; continue;
                }
                let authority=ciphers.lock().map_err(|_|"Tunnel lock failed")?.get(&id).ok_or("Host cipher retired")?.connection_authority()?;
                match frame {
                    Frame::HttpOpen { id, method, path, headers } => {
                        if streams.len() >= MAX_STREAMS || !valid_path(&path) || !matches!(method.as_str(), "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS") {
                            let _ = send(&output, json!({"type":"error", "id":id})).await; continue;
                        }
                        let cancel = session_stop.child_token();
                        let (input, receiver) = mpsc::channel::<Vec<u8>>(TRANSFER_WINDOW);
                        uploads.insert(id.clone(), (input, 0)); streams.insert(id.clone(), (cancel.clone(), None));
                        let (acknowledge, acknowledgements) = mpsc::channel(TRANSFER_WINDOW);
                        downloads.insert(id.clone(), acknowledge);
                        let out = output.clone(); let bridge = bridge.clone(); let authority=authority.clone(); let done = finished.clone();
                        tokio::spawn(async move {
                            let ack_out = out.clone(); let ack_id = id.clone();
                            let body = futures_util::stream::unfold((receiver, ack_out, ack_id), |(mut receiver, out, id)| async move {
                                let bytes = receiver.recv().await?;
                                if send(&out, json!({"type":"request_ack", "id":id})).await.is_err() { return None; }
                                Some((Ok::<_, std::io::Error>(bytes), (receiver, out, id)))
                            });
                            let result = tokio::select! {
                                _ = cancel.cancelled() => Ok(()),
                                result = async {
                                    send(&out, json!({"type":"request_ready", "id":id, "window":TRANSFER_WINDOW})).await?;
                                    proxy_http_body(&bridge, authority, &id, RequestHead { method, path, headers }, Body::from_stream(body), &out, acknowledgements).await
                                } => result,
                            };
                            if result.is_err() { let _ = send(&out, json!({"type":"error", "id":id})).await; }
                            let _ = done.send(id);
                        });
                    },
                    Frame::HttpData { id, data } => {
                        if let Some((input, total)) = uploads.get_mut(&id) {
                            let bytes = STANDARD.decode(data).ok();
                            let valid = bytes.as_ref().is_some_and(|bytes| bytes.len() <= 64 * 1024 && *total + bytes.len() <= 50 * 1024 * 1024 + 64 * 1024);
                            if valid {
                                let bytes = bytes.unwrap(); *total += bytes.len();
                                if input.try_send(bytes).is_ok() { continue; }
                            }
                            if let Some((cancel, _)) = streams.get(&id) { cancel.cancel(); }
                            uploads.remove(&id);
                            let _ = send(&output, json!({"type":"error", "id":id})).await;
                        }
                    },
                    Frame::HttpEnd { id } => { uploads.remove(&id); },
                    Frame::ResponseAck { id } => {
                        if let Some(input) = downloads.get(&id) {
                            if input.try_send(()).is_err() {
                                if let Some((cancel, _)) = streams.get(&id) { cancel.cancel(); }
                            }
                        }
                    },
                    Frame::Http { id, method, path, headers, body } => {
                        if streams.len() >= MAX_STREAMS || !valid_path(&path) { let _ = send(&output, json!({"type":"error", "id":id})).await; continue; }
                        let cancel = session_stop.child_token(); streams.insert(id.clone(), (cancel.clone(), None));
                        let (acknowledge, acknowledgements) = mpsc::channel(TRANSFER_WINDOW);
                        downloads.insert(id.clone(), acknowledge);
                        let out = output.clone(); let bridge = bridge.clone(); let authority=authority.clone(); let done = finished.clone();
                        tokio::spawn(async move {
                            let result = tokio::select! { _ = cancel.cancelled() => Ok(()), result = proxy_http(&bridge, authority, &id, RequestHead { method, path, headers }, body, &out, acknowledgements) => result };
                            if result.is_err() { let _ = send(&out, json!({"type":"error", "id":id})).await; }
                            let _ = done.send(id);
                        });
                    },
                    Frame::WsOpen { id, path, headers } => {
                        if streams.len() >= MAX_STREAMS || !valid_path(&path) || !websocket_path(&path) {
                            let _ = send(&output, json!({"type":"error", "id":id})).await; continue;
                        }
                        let cancel = session_stop.child_token(); let (input, incoming) = mpsc::channel(32);
                        streams.insert(id.clone(), (cancel.clone(), Some(input)));
                        let out = output.clone(); let bridge=bridge.clone(); let authority=authority.clone(); let done = finished.clone();
                        tokio::spawn(async move {
                            let _ = tokio::select! { _ = cancel.cancelled() => Ok(()), result = proxy_socket(&bridge, authority, &id, path, headers, incoming, &out) => result };
                            let _ = send(&out, json!({"type":"ws_close", "id":id})).await;
                            let _ = done.send(id);
                        });
                    },
                    Frame::WsData { id, data, binary } => {
                        if let Some((cancel, Some(input))) = streams.get(&id) {
                            let message = STANDARD.decode(data).ok().and_then(|bytes| {
                                if bytes.len() > MAX_BODY { return None; }
                                if binary { Some(Message::Binary(bytes.into())) } else { String::from_utf8(bytes).ok().map(|s| Message::Text(s.into())) }
                            });
                            if message.is_none_or(|message| input.try_send(message).is_err()) { cancel.cancel(); }
                        }
                    },
                    Frame::WsClose { id } | Frame::Cancel { id } => { uploads.remove(&id); downloads.remove(&id); if let Some((cancel, _)) = streams.remove(&id) { cancel.cancel(); } },
                }
            }
        }
    }
    session_stop.cancel();
    for (cancel, _) in streams.values() {
        cancel.cancel();
    }
    writer_task.abort();
    let _ = writer_task.await;
    Err(disconnect)
}

struct RequestHead {
    method: String,
    path: String,
    headers: HashMap<String, String>,
}

async fn proxy_http(
    bridge: &HostBridge,
    authority: HostConnectionAuthority,
    id: &str,
    head: RequestHead,
    body: String,
    out: &mpsc::Sender<Value>,
    acknowledgements: mpsc::Receiver<()>,
) -> Result<(), String> {
    if !matches!(
        head.method.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) {
        return Err("Unsupported method".into());
    }
    let bytes = STANDARD.decode(body).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_BODY {
        return Err("Request too large".into());
    }
    proxy_http_body(bridge, authority, id, head, Body::from(bytes), out, acknowledgements).await
}

async fn proxy_http_body(
    bridge: &HostBridge,
    authority: HostConnectionAuthority,
    id: &str,
    head: RequestHead,
    body: Body,
    out: &mpsc::Sender<Value>,
    mut acknowledgements: mpsc::Receiver<()>,
) -> Result<(), String> {
    let headers=forward_headers(head.headers)?;
    let response=bridge.request(authority.clone(),head.method.parse().map_err(|_|"Invalid host method")?,&head.path,headers,body).await?;
    let headers: HashMap<_, _> = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.to_string(), value.to_string()))
        })
        .collect();
    send(
        out,
        json!({"type":"response", "id":id, "status":response.status().as_u16(), "headers":headers, "window":TRANSFER_WINDOW}),
    )
    .await?;
    let mut body = response.into_body().into_data_stream();
    let mut total=0usize;
    let mut pending = 0usize;
    while let Some(bytes) = body.next().await {
        let bytes = bytes.map_err(|_|"Private host response ended")?;
        total=total.checked_add(bytes.len()).ok_or("Hosted response size overflow")?;
        if total>64*1024*1024{return Err("Hosted response exceeds its bound".into());}
        authority.check_current()?;
        for chunk in bytes.chunks(64 * 1024) {
            if pending == TRANSFER_WINDOW {
                tokio::time::timeout(Duration::from_secs(30), acknowledgements.recv())
                    .await
                    .map_err(|_| "Download recipient stopped acknowledging")?
                    .ok_or("Download recipient disconnected")?;
                pending -= 1;
            }
            while acknowledgements.try_recv().is_ok() {
                pending = pending
                    .checked_sub(1)
                    .ok_or("Unexpected download acknowledgement")?;
            }
            send(
                out,
                json!({"type":"data", "id":id, "data":STANDARD.encode(chunk)}),
            )
            .await?;
            pending += 1;
        }
    }
    send(out, json!({"type":"end", "id":id})).await
}

async fn proxy_socket(
    bridge: &HostBridge,
    authority: HostConnectionAuthority,
    id: &str,
    path: String,
    headers: HashMap<String, String>,
    mut input: mpsc::Receiver<Message>,
    out: &mpsc::Sender<Value>,
) -> Result<(), String> {
    let mut socket=tokio::time::timeout(Duration::from_secs(10),bridge.socket(authority.clone(),&path,forward_headers(headers)?))
        .await.map_err(|_|"Hosted WebSocket timed out")??;
    send(out, json!({"type":"ws_ready", "id":id})).await?;
    loop {
        tokio::select! {
            message = input.recv() => { let Some(message) = message else { break; }; socket.send(message).await.map_err(|e| e.to_string())?; },
            message = socket.next() => {
                let Some(Ok(message)) = message else { break; };
                let binary = message.is_binary();
                if message.is_text() || binary {
                    if message.len() > MAX_BODY { return Err("Hosted websocket frame too large".into()); }
                    send(out, json!({"type":"ws_data", "id":id, "data":STANDARD.encode(message.into_data()), "binary":binary})).await?;
                } else if let Message::Close(frame) = message {
                    if let Some(frame) = frame {
                        send(out, json!({"type":"ws_close", "id":id, "code":u16::from(frame.code), "reason":frame.reason.as_str()})).await?;
                    }
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Exercise the real public path using the same pinned endpoint authentication
/// as a remote app. A route registration alone is not successful provisioning.
pub(crate) async fn verify_public_summary(public_url: &str) -> Result<Value, String> {
    let target = format!("{public_url}/api/public/server/summary");
    let route = annex_federation::public_host::HostedRoute::parse(&target)
        .ok_or("Invalid public introduction address")?;
    let response =
        annex_federation::public_host::request(&route, "GET", HashMap::new(), &[], 1024 * 1024)
            .await?;
    if response.status != 200 {
        return Err("Direct peer did not return its server summary".into());
    }
    serde_json::from_slice(&response.body).map_err(|_| "Invalid direct server summary".into())
}


fn websocket_path(path:&str)->bool{
    let path=path.split('?').next().unwrap_or_default();
    if matches!(path,"/ws"|"/api/ws"){return true;}
    let parts=path.split('/').collect::<Vec<_>>();
    parts.len()==6&&parts[1]=="api"&&parts[2]=="channels"&&parts[3].len()<=128&&!parts[3].is_empty()
        &&parts[3].bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'))
        &&parts[4]=="voice"&&parts[5]=="carrier"
}
fn forward_headers(headers:HashMap<String,String>)->Result<HeaderMap,String>{
    if headers.len()>64{return Err("Too many host headers".into());}
    let mut result=HeaderMap::new();let mut total=0usize;
    for(name,value)in headers{
        total=total.checked_add(name.len()+value.len()).ok_or("Host header size overflow")?;
        if total>64*1024||value.len()>16384||value.bytes().any(|b|matches!(b,b'\r'|b'\n'|0)){return Err("Invalid host headers".into());}
        let name=name.to_ascii_lowercase();
        if allowed_header(&name){
            result.insert(name.parse::<axum::http::HeaderName>().map_err(|_|"Invalid host header name")?,
                value.parse().map_err(|_|"Invalid host header value")?);
        }
    }
    Ok(result)
}
