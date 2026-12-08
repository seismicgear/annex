//! Endpoint-authenticated direct connections discovered through an invite.
//! No request path, credential or application payload reaches the introducer.
use crate::host_tunnel_crypto::{Cipher, ClientHandshake, Packet};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{collections::HashMap, time::Duration};

#[derive(Clone,Debug)]
pub struct HostedRoute {
    pub socket:String,pub host:String,pub path:String,pub trust:crate::host_checkpoint::HostTrust,
}
impl HostedRoute{
    pub fn parse_checked(value:&str)->Result<Option<Self>,String>{
        let url=match url::Url::parse(value){Ok(x)=>x,Err(_)=>return Ok(None)};
        if !matches!(url.host_str(),Some("monolithannex.com"|"www.monolithannex.com"))||!url.path().starts_with("/host/"){return Ok(None);}
        if url.scheme()!="https"||url.port().is_some()||!url.username().is_empty()||url.password().is_some()||url.fragment().is_some(){
            return Err("Invalid current host invitation".into());
        }
        let components=url.path().split('/').collect::<Vec<_>>();
        if components.len()<10||components[1]!="host"||components[3]!="pq"||components[7]!="authority"{
            return Err("Import the current owner invitation before sending credentials".into());
        }
        let host=components[2].to_owned();crate::host_checkpoint::hex32(&host)?;
        let root=components[4].to_owned();crate::host_checkpoint::hex32(&root)?;
        let epoch=Self::epoch(components[5])?;let head=components[6].to_owned();crate::host_checkpoint::hex32(&head)?;
        crate::host_checkpoint::hex32(components[8])?;Self::epoch(components[9])?;
        let path=format!("/{}{}",components[10..].join("/"),url.query().map(|x|format!("?{x}")).unwrap_or_default());
        let socket=format!("wss://{}/host/{host}/__tunnel",url.host_str().ok_or("Missing host gateway")?);
        Ok(Some(Self{socket,host:host.clone(),path,trust:crate::host_checkpoint::HostTrust{host_id:host,root_sha256:root,epoch,checkpoint_sha256:head}}))
    }
    fn epoch(value:&str)->Result<u64,String>{
        if value.len()!=16||!value.bytes().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(&x)){return Err("Invalid current host epoch".into());}
        let epoch=u64::from_str_radix(value,16).map_err(|_|"Invalid current host epoch")?;
        if epoch==0{return Err("Invalid current host epoch".into());}Ok(epoch)
    }
    pub fn parse(value:&str)->Option<Self>{Self::parse_checked(value).ok().flatten()}
}
pub use crate::host_authority::EffectGate;

pub struct Connection {
    channel: crate::direct_peer::DirectChannel,
    cipher: Cipher,
    effect: Option<EffectGate>,
}
impl Connection {
    pub async fn connect(route: &HostedRoute) -> Result<Self, String> {
        tokio::time::timeout(Duration::from_secs(30), async {
            let mut channel = crate::direct_peer::connect(&route.socket, &route.trust).await?;
            let handshake = ClientHandshake::new(&route.trust)?;
            channel
                .send(json!({"type":"tunnel_open", "hello":handshake.hello()}))
                .await?;
            let welcome = channel.receive().await?;
            if welcome["type"] != "tunnel_hello" {
                return Err("Host rejected direct connection".into());
            }
            let cipher = handshake.finish(
                welcome["hello"]
                    .as_str()
                    .ok_or("Missing host authentication")?,
            )?;
            Ok(Self { channel, cipher, effect:None })
        })
        .await
        .map_err(|_| "Direct connection timed out".to_string())?
    }
    pub async fn connect_guarded(route:&HostedRoute,effect:EffectGate)->Result<Self,String>{
        let mut connection=effect.run(Self::connect(route)).await??;
        connection.channel.bind_gate(effect.clone())?;connection.effect=Some(effect);Ok(connection)
    }
    pub fn bind_gate(&mut self,effect:EffectGate)->Result<(),String>{
        self.channel.bind_gate(effect.clone())?;
        self.effect=Some(match self.effect.take(){Some(previous)=>previous.and(effect),None=>effect});Ok(())
    }
    pub async fn send(&mut self, value: &Value) -> Result<(), String> {
        if self.effect.is_none(){
            match value.get("type").and_then(Value::as_str){
                Some("http_open") if value.get("method").and_then(Value::as_str)==Some("GET")
                    &&value.get("path").and_then(Value::as_str)==Some("/api/public/server/summary")
                    &&value.get("headers").and_then(Value::as_object).is_some_and(|x|x.is_empty())=>{},
                Some("http_end"|"response_ack")=>{},
                _=>return Err("Protected hosted requests require the current caller authority".into()),
            }
        }
        let packets=match self.effect.clone(){Some(gate)=>gate.with_current(||self.cipher.seal(value))?,None=>self.cipher.seal(value)?};
        for packet in packets {
            self.channel
                .send(json!({"type":"tunnel_data", "sequence":packet.sequence, "data":packet.data}))
                .await?;
        }
        Ok(())
    }
    pub async fn receive(&mut self) -> Result<Value, String> {
        loop {
            let wire = self.channel.receive().await?;
            if wire["type"] != "tunnel_data" {
                return Err("Direct connection interrupted".into());
            }
            let packet: Packet =
                serde_json::from_value(wire).map_err(|_| "Invalid encrypted packet")?;
            let value=match self.effect.clone(){Some(gate)=>gate.with_current(||self.cipher.open(&packet))?,None=>self.cipher.open(&packet)?};
            if let Some(value)=value{return Ok(value);}
        }
    }
    pub async fn close(&mut self) {
        self.channel.close();
    }
}

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}
/// Streaming requests preserve the existing federation size bounds. An
/// interrupted mutation is never retried here or downgraded to readable HTTP.
pub async fn request(route:&HostedRoute,method:&str,headers:HashMap<String,String>,body:&[u8],max_response:usize)->Result<Response,String>{
    if method!="GET"||route.path!="/api/public/server/summary"||!headers.is_empty()||!body.is_empty()||max_response>1024*1024{
        return Err("Current caller authority is required for protected hosted requests".into());
    }
    request_inner(route,method,headers,body,max_response,None).await
}
pub async fn request_guarded(route:&HostedRoute,method:&str,headers:HashMap<String,String>,body:&[u8],max_response:usize,gate:EffectGate)->Result<Response,String>{
    request_inner(route,method,headers,body,max_response,Some(gate)).await
}
async fn request_inner(route:&HostedRoute,method:&str,headers:HashMap<String,String>,body:&[u8],max_response:usize,gate:Option<EffectGate>)->Result<Response,String>{
    if body.len() > 50 * 1024 * 1024 {
        return Err("Hosted request exceeds its limit".into());
    }
    tokio::time::timeout(Duration::from_secs(240), async {
        let mut connection = match gate{Some(gate)=>Connection::connect_guarded(route,gate).await?,None=>Connection::connect(route).await?};
        connection
            .send(
                &json!({"type":"http_open", "method":method, "path":route.path, "headers":headers}),
            )
            .await?;
        let mut chunks = body.chunks(64 * 1024);
        let mut ready = false;
        let mut ended = false;
        let mut in_flight = 0usize;
        let mut window = 1usize;
        let mut status = 0;
        let mut bytes = Vec::new();
        let result = async {
            loop {
                let frame = connection.receive().await?;
                match frame["type"].as_str() {
                    Some("request_ready") if !ready => {
                        ready = true;
                        window = frame["window"]
                            .as_u64()
                            .filter(|v| (1..=32).contains(v))
                            .unwrap_or(1) as usize;
                    }
                    Some("request_ack") if ready && in_flight > 0 => {
                        in_flight -= 1;
                    }
                    Some("response") if status == 0 => {
                        status = frame["status"]
                            .as_u64()
                            .filter(|s| (200..=599).contains(s))
                            .ok_or("Invalid hosted response status")?
                            as u16;
                    }
                    Some("data") if status != 0 => {
                        let chunk = STANDARD
                            .decode(frame["data"].as_str().ok_or("Invalid response bytes")?)
                            .map_err(|_| "Invalid response bytes")?;
                        if bytes.len() + chunk.len() > max_response {
                            return Err("Hosted response exceeds its limit".into());
                        }
                        bytes.extend(chunk);
                        connection.send(&json!({"type":"response_ack"})).await?;
                    }
                    Some("end") if status != 0 => {
                        return Ok(Response {
                            status,
                            body: bytes,
                        })
                    }
                    _ => return Err("The host could not complete the request".into()),
                }
                if ready && !ended {
                    while in_flight < window {
                        if let Some(chunk) = chunks.next() {
                            connection
                                .send(&json!({"type":"http_data", "data":STANDARD.encode(chunk)}))
                                .await?;
                            in_flight += 1;
                        } else {
                            ended = true;
                            connection.send(&json!({"type":"http_end"})).await?;
                            break;
                        }
                    }
                }
            }
        }
        .await;
        connection.close().await;
        result
    })
    .await
    .map_err(|_| "Hosted request timed out; outcome may be unknown".to_string())?
}

