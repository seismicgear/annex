//! Current dual-signed application admission shared by HTTP, hosted and native carriers.
use crate::{AppState,device_authority,device_authority_peer,federation_authority};
use annex_federation::host_authority::{EffectGate,HostAuthorityFence};
use annex_federation::transport::ApplicationError;
use anyhow::{bail,Context,Result};
use base64::{engine::general_purpose::STANDARD,Engine};
use rusqlite::{Connection,OptionalExtension,params};
use serde::{Serialize,Deserialize};
use sha2::{Digest,Sha256};
use std::{sync::Arc,cell::RefCell,rc::Rc,future::Future};
use axum::{Extension,http::{StatusCode,Uri},body::{Body,Bytes},response::{IntoResponse,Response}};
const PURPOSE:&str="annex-federation";
const SUITE:&str="ed25519+ml-dsa87";
pub const MAX_PLAIN_REQUEST:usize=20*1024*1024;
pub const MAX_PLAIN_RESPONSE:usize=20*1024*1024;
#[derive(Debug,thiserror::Error)]
#[error("{0}")]
pub struct AdmissionError(pub String);
impl From<anyhow::Error> for AdmissionError{fn from(error:anyhow::Error)->Self{Self(error.to_string())}}
impl From<AdmissionError> for String{fn from(error:AdmissionError)->Self{error.to_string()}}
impl From<AdmissionError> for crate::api::ApiError{fn from(_:AdmissionError)->Self{Self::Unauthorized("current federation application admission is required".into())}}
impl IntoResponse for AdmissionError{fn into_response(self)->Response{(StatusCode::FORBIDDEN,axum::Json(serde_json::json!({"error":self.0}))).into_response()}}
pub fn allowed_endpoint(endpoint:&str)->bool{
    matches!(endpoint,"/api/federation/handshake"|"/api/federation/root"|"/api/federation/attest-membership"
        |"/api/federation/messages"|"/api/federation/edits"|"/api/federation/redactions"|"/api/federation/rtx"
        |"/api/federation/catch-up"|"/api/federation/attachments/chunk"|"/api/federation/device-proofs/chunk"
        |"/api/federation/author-head"|"/api/federation/content-migration"
        |"/api/federation/channel-authority/read-permit"|"/api/federation/channel-authority/operations"
        |"/api/federation/channel-authority/directory"|"/api/federation/channel-authority/catch-up"
        |"/api/federation/channel-authority/manifest"|"/api/federation/human-membership")
        ||join_channel(endpoint).is_some()
}
pub fn join_channel(endpoint:&str)->Option<&str>{
    let id=endpoint.strip_prefix("/api/federation/channels/")?.strip_suffix("/join")?;
    if id.is_empty()||id.len()>128||id.bytes().any(|b|!b.is_ascii_alphanumeric()&&!b"-_".contains(&b)){None}else{Some(id)}
}
pub fn plain_request_limit(endpoint:&str)->usize{
    if endpoint=="/api/federation/attest-membership"{annex_identity::zk::MAX_PROOF_WIRE_BYTES+65536}else{MAX_PLAIN_REQUEST}
}
pub fn wire_request_limit(endpoint:&str)->usize{plain_request_limit(endpoint).div_ceil(3)*4+32768}
pub fn wire_response_limit()->usize{MAX_PLAIN_RESPONSE.div_ceil(3)*4+32768}
fn public_endpoint(endpoint:&str)->bool{matches!(endpoint,"/api/federation/handshake"|"/api/federation/root"|"/api/federation/device-proofs/chunk"|"/api/federation/author-head")}
fn hash(bytes:&[u8])->String{hex::encode(Sha256::digest(bytes))}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope{
    pub version:u8,pub suite:String,pub kind:String,pub issuer:String,pub recipient:String,pub endpoint:String,pub nonce:String,
    pub issued_at:u64,pub expires_at:u64,pub request_sha256:Option<String>,pub status:Option<u16>,
    pub body_sha256:String,pub body_bytes:usize,pub body_b64:String,pub authority:String,
}
impl Envelope{
    fn canonical(&self)->Vec<u8>{serde_json::json!(["annex-federation-application-v3",3,self.suite,self.kind,self.issuer,
        self.recipient,self.endpoint,self.nonce,self.issued_at,self.expires_at,self.request_sha256,self.status,self.body_sha256,self.body_bytes]).to_string().into_bytes()}
    pub fn request_digest(&self)->String{hash(serde_json::json!(["annex-federation-application-request-v3",hex::encode(self.canonical()),self.authority]).to_string().as_bytes())}
    fn body(&self,maximum:usize)->Result<Vec<u8>>{
        if self.body_bytes>maximum||self.body_b64.len()>maximum.div_ceil(3)*4{bail!("federation application body exceeds its bound");}
        let bytes=STANDARD.decode(&self.body_b64)?;
        if bytes.len()!=self.body_bytes||STANDARD.encode(&bytes)!=self.body_b64||hash(&bytes)!=self.body_sha256{bail!("federation application body binding mismatch");}
        Ok(bytes)
    }
    fn fresh(&self)->Result<()>{
        let now=device_authority::now()?;
        if self.version!=3||self.suite!=SUITE||!allowed_endpoint(&self.endpoint)||self.nonce.len()!=64
            ||self.nonce.bytes().any(|b|!b.is_ascii_digit()&&!(b'a'..=b'f').contains(&b))
            ||self.issued_at>now.saturating_add(5)||self.expires_at<=now||self.expires_at<=self.issued_at
            ||self.expires_at>self.issued_at.saturating_add(120){bail!("federation application scope or lifetime is invalid");}
        Ok(())
    }
}
#[derive(Clone)]
pub struct Peer{
    pub id:i64,pub url:String,pub routing_key:String,pub identity:String,
    source:Arc<device_authority_peer::PeerAuthority>,state:Arc<AppState>,endpoint:String,
}
impl Peer{
    fn check_db(&self,conn:&Connection)->Result<()>{
        if self.state.shutdown.is_cancelled(){bail!("federation was stopped");}
        let row:Option<(String,String,String)>=conn.query_row("SELECT base_url,public_key,status FROM instances WHERE id=?1",[self.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        if row.as_ref()!=Some(&(self.url.clone(),self.routing_key.clone(),"ACTIVE".into())){bail!("federation peer routing or status changed");}
        let policy:String=conn.query_row("SELECT policy_json FROM servers WHERE id=?1",[self.state.server_id],|r|r.get(0))?;
        if !serde_json::from_str::<annex_types::ServerPolicy>(&policy)?.federation_enabled{bail!("federation policy is disabled");}
        if !public_endpoint(&self.endpoint){
            let active:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM federation_agreements WHERE remote_instance_id=?1 AND local_server_id=?2 AND active=1 AND transfer_scope<>'NO_TRANSFER')",
                params![self.id,self.state.server_id],|r|r.get(0))?;
            if !active{bail!("federation agreement is unavailable");}
        }
        Ok(())
    }
    pub fn check_current(&self)->Result<()>{
        self.source.with_current(|lease|{
            lease.require_purpose(PURPOSE)?;
            if lease.server_identity()!=self.identity||self.source.base_url().trim_end_matches('/')!=self.url.trim_end_matches('/'){bail!("independent federation peer scope changed");}
            with_effect_connection(&self.state,|conn|self.check_db(conn))
        })
    }
    pub fn check_current_on(&self,conn:&Connection)->Result<()>{
        self.source.with_current(|lease|{
            lease.require_purpose(PURPOSE)?;
            if lease.server_identity()!=self.identity||self.source.base_url().trim_end_matches('/')!=self.url.trim_end_matches('/'){bail!("independent federation peer scope changed");}
            self.check_db(conn)
        })
    }
    pub fn gate(&self,not_after:u64)->EffectGate{EffectGate::from_fence(Arc::new(self.clone()),not_after)}
}
impl HostAuthorityFence for Peer{
    fn with_current(&self,effect:&mut dyn FnMut()->std::result::Result<(),String>)->std::result::Result<(),String>{
        federation_authority::with_transaction(&self.state,||self.source.with_current(|lease|{
            lease.require_purpose(PURPOSE)?;
            with_effect_database(&self.state,|conn|{
                self.check_db(conn)?;effect().map_err(anyhow::Error::msg)?;
                self.check_db(conn)?;federation_authority::before_commit(&self.state)
            })
        })).map_err(|e|e.to_string())
    }
}
pub fn peer(state:Arc<AppState>,id:i64,endpoint:&str)->Result<Peer>{
    if !allowed_endpoint(endpoint){bail!("unsupported federation application endpoint");}
    let row:(String,String)={
        let conn=state.pool.get()?;conn.query_row("SELECT base_url,public_key FROM instances WHERE id=?1 AND status='ACTIVE'",[id],|r|Ok((r.get(0)?,r.get(1)?)))?
    };
    let identity=crate::services::channel_authority::server_identity(&row.1)?;
    let source=device_authority_peer::for_identity(&state,&identity,PURPOSE)?;
    let result=Peer{id,url:row.0,routing_key:row.1,identity,source,state,endpoint:endpoint.into()};
    result.check_current()?;Ok(result)
}
pub fn make_request(state:Arc<AppState>,peer_id:i64,endpoint:&str,body:&str)->Result<(Peer,Envelope)>{
    make_request_guarded(state,peer_id,endpoint,body,None)
}
/// The same independent peer and request-subject leases protect the outer
/// application signature and the later carrier I/O. No caller gate is sampled
/// and dropped before the statement is issued.
pub fn make_request_guarded(state:Arc<AppState>,peer_id:i64,endpoint:&str,body:&str,extra:Option<EffectGate>)->Result<(Peer,Envelope)>{
    if body.len()>plain_request_limit(endpoint){bail!("federation request exceeds its bound");}
    let peer=peer(state.clone(),peer_id,endpoint)?;
    let local=device_authority::current(&state)?;
    let deadline=device_authority::now()?.checked_add(120).context("application clock overflow")?;
    let gate=peer.gate(deadline);let gate=if let Some(extra)=extra{gate.and(extra)}else{gate};
    let envelope=gate.with_current(||local.with_current(|lease|{
        lease.require_purpose(PURPOSE)?;let now=device_authority::now()?;
        let mut request=Envelope{version:3,suite:SUITE.into(),kind:"request".into(),issuer:lease.server_identity().into(),
            recipient:peer.identity.clone(),endpoint:endpoint.into(),nonce:format!("{}{}",uuid::Uuid::new_v4().simple(),uuid::Uuid::new_v4().simple()),
            issued_at:now,expires_at:now.saturating_add(120).min(lease.checkpoint().expires_at),request_sha256:None,status:None,
            body_sha256:hash(body.as_bytes()),body_bytes:body.len(),body_b64:STANDARD.encode(body.as_bytes()),authority:String::new()};
        request.fresh()?;request.authority=federation_authority::sign(&state,PURPOSE,&request.canonical())?;Ok(request)
    }).map_err(|error|error.to_string())).map_err(anyhow::Error::msg)?;
    Ok((peer,envelope))
}
pub fn open_response(state:&AppState,peer:&Peer,request:&Envelope,wire:&str)->Result<(u16,String)>{
    if wire.len()>wire_response_limit(){bail!("federation response exceeds its bound");}
    request.fresh()?;peer.check_current()?;
    let response:Envelope=serde_json::from_str(wire)?;response.fresh()?;
    if response.kind!="response"||response.issuer!=peer.identity||response.recipient!=request.issuer
        ||response.endpoint!=request.endpoint||response.nonce!=request.nonce||response.request_sha256.as_deref()!=Some(request.request_digest().as_str())
        ||response.expires_at>request.expires_at||response.status.is_none_or(|value|!(200..=599).contains(&value)){
        bail!("federation response is not bound to the exact admitted request");
    }
    federation_authority::verify_current(state,&peer.identity,PURPOSE,&response.canonical(),&response.authority)?;
    let body=response.body(MAX_PLAIN_RESPONSE)?;peer.check_current()?;Ok((response.status.context("missing status")?,String::from_utf8(body)?))
}
#[derive(Clone)]
pub struct RequestAdmission{pub peer:Peer,pub envelope:Envelope}
impl RequestAdmission{
    fn check(&self,state:&AppState)->Result<()>{
        if !std::ptr::eq(state,self.peer.state.as_ref()){bail!("federation request changed its local process");}
        self.envelope.fresh()?;self.peer.check_current()?;
        federation_authority::verify_current(state,&self.peer.identity,PURPOSE,&self.envelope.canonical(),&self.envelope.authority)
    }
    fn check_on(&self,state:&AppState,conn:&Connection)->Result<()>{
        if !std::ptr::eq(state,self.peer.state.as_ref()){bail!("federation request changed its local process");}
        self.envelope.fresh()?;self.peer.check_current_on(conn)?;
        federation_authority::verify_current(state,&self.peer.identity,PURPOSE,&self.envelope.canonical(),&self.envelope.authority)
    }
}
tokio::task_local!{static REQUEST:Arc<RequestAdmission>;}
thread_local!{
    static ACTIVE:RefCell<Vec<Arc<RequestAdmission>>>=const{RefCell::new(Vec::new())};
    static DATABASE:RefCell<Vec<(usize,Rc<r2d2::PooledConnection<annex_db::DbConnectionManager>>)>>=const{RefCell::new(Vec::new())};
}
struct ActiveScope;
impl Drop for ActiveScope{fn drop(&mut self){ACTIVE.with(|value|{value.borrow_mut().pop();});}}
struct DatabaseScope{connection:Rc<r2d2::PooledConnection<annex_db::DbConnectionManager>>}
impl Drop for DatabaseScope{fn drop(&mut self){let _=self.connection.execute_batch("ROLLBACK");DATABASE.with(|value|{value.borrow_mut().pop();});}}
fn connection(state:&AppState)->Option<Rc<r2d2::PooledConnection<annex_db::DbConnectionManager>>>{
    let key=std::ptr::from_ref(state) as usize;DATABASE.with(|value|value.borrow().iter().rev().find(|(id,_)|*id==key).map(|(_,conn)|conn.clone()))
}
pub fn with_effect_connection<T>(state:&AppState,effect:impl FnOnce(&Connection)->Result<T>)->Result<T>{
    if let Some(conn)=connection(state){effect(&conn)}else{let conn=state.pool.get()?;effect(&conn)}
}
/// One short writer reservation shared by composed transport/subject fences.
pub fn with_effect_database<T>(state:&AppState,effect:impl FnOnce(&Connection)->Result<T>)->Result<T>{
    if let Some(conn)=connection(state){return effect(&conn);}
    let conn=Rc::new(state.pool.get()?);conn.execute_batch("BEGIN IMMEDIATE")?;
    DATABASE.with(|value|value.borrow_mut().push((std::ptr::from_ref(state) as usize,conn.clone())));
    let scope=DatabaseScope{connection:conn.clone()};let result=effect(&conn)?;
    conn.execute_batch("COMMIT")?;drop(scope);Ok(result)
}
pub fn check_active(state:&AppState)->Result<()>{
    annex_federation::host_custody::check_current_request().map_err(anyhow::Error::msg)?;
    let request=ACTIVE.with(|value|value.borrow().last().cloned()).or_else(||REQUEST.try_with(Clone::clone).ok());
    if let Some(request)=request{request.check(state)?;}Ok(())
}
pub fn check_active_on(state:&AppState,conn:&Connection)->Result<()>{
    annex_federation::host_custody::check_current_request().map_err(anyhow::Error::msg)?;
    let request=ACTIVE.with(|value|value.borrow().last().cloned()).or_else(||REQUEST.try_with(Clone::clone).ok());
    if let Some(request)=request{request.check_on(state,conn)?;}Ok(())
}
pub fn admitted_peer(state:&AppState)->Result<Peer>{
    let request=ACTIVE.with(|value|value.borrow().last().cloned()).or_else(||REQUEST.try_with(Clone::clone).ok())
        .context("current federation application context is missing")?;
    request.check(state)?;Ok(request.peer.clone())
}
pub fn spawn_blocking<T,E,F>(state:Arc<AppState>,effect:F)->tokio::task::JoinHandle<std::result::Result<T,E>>
where T:Send+'static,E:From<AdmissionError>+Send+'static,F:FnOnce()->std::result::Result<T,E>+Send+'static{
    let request=REQUEST.try_with(Clone::clone).ok().or_else(||ACTIVE.with(|value|value.borrow().last().cloned()));
    let host=annex_federation::host_custody::current_connection();
    tokio::task::spawn_blocking(move||annex_federation::host_custody::with_connection_context(host,||{
        let _scope=request.map(|request|{ACTIVE.with(|value|value.borrow_mut().push(request));ActiveScope});
        if let Err(error)=check_active(&state){return Err(E::from(AdmissionError(error.to_string())));}
        effect()
    }))
}
pub fn spawn_transaction<T,E,F>(state:Arc<AppState>,effect:F)->tokio::task::JoinHandle<std::result::Result<T,E>>
where T:Send+'static,E:From<AdmissionError>+From<anyhow::Error>+Send+'static,
    F:FnOnce()->std::result::Result<T,E>+Send+'static{
    spawn_blocking(state.clone(),move||federation_authority::with_transaction_result(&state,effect))
}
pub async fn receive(state:Arc<AppState>,routing_key:Option<&str>,endpoint:&str,wire:&str)->std::result::Result<String,ApplicationError>{
    let run=async{
        if !allowed_endpoint(endpoint)||wire.len()>wire_request_limit(endpoint){bail!("federation application endpoint or request bound is invalid");}
        let envelope:Envelope=serde_json::from_str(wire)?;envelope.fresh()?;
        if envelope.kind!="request"||envelope.endpoint!=endpoint||envelope.request_sha256.is_some()||envelope.status.is_some()
            ||envelope.recipient!=crate::device_certificates::server_identity(&state){bail!("federation request recipient or route mismatch");}
        let id={
            let conn=state.pool.get()?;let mut stmt=conn.prepare("SELECT id,public_key FROM instances WHERE status='ACTIVE'")?;
            let rows=stmt.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?)))?.collect::<std::result::Result<Vec<_>,_>>()?;
            let mut found=None;
            for(id,key)in rows{
                if crate::services::channel_authority::server_identity(&key)?==envelope.issuer{
                    if found.is_some()||routing_key.is_some_and(|actual|actual!=key){bail!("ambiguous or mismatched native peer");}
                    found=Some(id);
                }
            }found.context("independently configured peer is absent")?
        };
        let peer=peer(state.clone(),id,endpoint)?;
        federation_authority::verify_current(&state,&peer.identity,PURPOSE,&envelope.canonical(),&envelope.authority)?;
        let body=String::from_utf8(envelope.body(plain_request_limit(endpoint))?)?;
        let admission=Arc::new(RequestAdmission{peer,envelope});
        federation_authority::with_transaction(&state,||{
            admission.check(&state)?;let mut conn=state.pool.get()?;let tx=conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            admission.peer.check_db(&tx)?;
            tx.execute("DELETE FROM pq_federation_application_nonces WHERE server_id=?1 AND expires_at<?2",params![state.server_id,i64::try_from(device_authority::now()?)?])?;
            tx.execute("INSERT INTO pq_federation_application_nonces(server_id,issuer,nonce,request_sha256,expires_at) VALUES(?1,?2,?3,?4,?5)",
                params![state.server_id,admission.envelope.issuer,admission.envelope.nonce,admission.envelope.request_digest(),i64::try_from(admission.envelope.expires_at)?])?;
            federation_authority::before_commit(&state)?;tx.commit()?;Ok(())
        })?;
        let result=REQUEST.scope(admission.clone(),crate::services::federation_delivery::receive_plain(state.clone(),&admission.peer.routing_key,endpoint,&body)).await;
        let (status,body)=match result{Ok(body)=>(200,body),Err(error)=>(error.status,serde_json::json!({"error":error.message}).to_string())};
        if body.len()>MAX_PLAIN_RESPONSE{bail!("federation response exceeds its bound");}
        admission.check(&state)?;
        let response=device_authority::current(&state)?.with_current(|lease|{
            let now=device_authority::now()?;let mut response=Envelope{version:3,suite:SUITE.into(),kind:"response".into(),
                issuer:lease.server_identity().into(),recipient:admission.peer.identity.clone(),endpoint:endpoint.into(),nonce:admission.envelope.nonce.clone(),
                issued_at:now,expires_at:now.saturating_add(120).min(admission.envelope.expires_at).min(lease.checkpoint().expires_at),
                request_sha256:Some(admission.envelope.request_digest()),status:Some(status),body_sha256:hash(body.as_bytes()),body_bytes:body.len(),
                body_b64:STANDARD.encode(body.as_bytes()),authority:String::new()};
            response.fresh()?;response.authority=federation_authority::sign(&state,PURPOSE,&response.canonical())?;Ok(response)
        })?;
        Ok::<_,anyhow::Error>(serde_json::to_string(&response)?)
    };run.await.map_err(|error|ApplicationError::new(403,error.to_string()))
}
pub async fn http_receive(Extension(state):Extension<Arc<AppState>>,uri:Uri,body:Bytes)->Response{
    let result=receive(state,None,uri.path(),match std::str::from_utf8(&body){Ok(body)=>body,Err(_)=>return(StatusCode::BAD_REQUEST,"federation request must be UTF-8").into_response()}).await;
    match result{Ok(body)=>(StatusCode::OK,[(axum::http::header::CONTENT_TYPE,"application/json")],body).into_response(),
        Err(error)=>(StatusCode::from_u16(error.status).unwrap_or(StatusCode::FORBIDDEN),axum::Json(serde_json::json!({"error":error.message}))).into_response()}
}

