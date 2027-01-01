//! Current application authority is identical over every available carrier.
use super::FederationService;
use crate::{AppState,federation_application as application};
use annex_federation::{host_authority::{EffectGate,HostAuthorityFence},transport::{ApplicationError,TransportError}};
use axum::response::IntoResponse;
use std::{sync::Arc,time::Duration};
#[derive(Debug,thiserror::Error)]
pub enum DeliveryError{
    #[error("{0}")]Remote(ApplicationError),
    #[error("{0}")]Unavailable(String),
}
impl From<String> for DeliveryError{fn from(value:String)->Self{Self::Unavailable(value)}}
impl From<&str> for DeliveryError{fn from(value:&str)->Self{Self::Unavailable(value.into())}}
fn rejection(error:impl std::fmt::Display+IntoResponse)->ApplicationError{
    let message=error.to_string();let status=error.into_response().status().as_u16();
    ApplicationError::new(status,if status>=500{"receiver internal error".into()}else{message})
}
fn malformed(error:impl std::fmt::Display)->ApplicationError{ApplicationError::new(400,error.to_string())}
struct HttpFence(EffectGate);
impl reqwest::TransportEffectGuard for HttpFence{
    fn with_current(&self,effect:&mut dyn FnMut())->std::io::Result<()>{
        self.0.with_current(||{effect();Ok(())}).map_err(std::io::Error::other)
    }
}
struct Deadline{state:Arc<AppState>,expires_at:u64}
impl HostAuthorityFence for Deadline{
    fn with_current(&self,effect:&mut dyn FnMut()->Result<(),String>)->Result<(),String>{
        if self.state.shutdown.is_cancelled()||crate::device_authority::now().map_err(|e|e.to_string())?>=self.expires_at{
            return Err("federation request expired or was stopped".into());
        }effect()
    }
}
pub async fn request_typed(state:Arc<AppState>,peer_id:i64,endpoint:&str,body:&str)->Result<String,DeliveryError>{
    request_inner(state,peer_id,endpoint,body,None).await
}
pub async fn request_typed_guarded(state:Arc<AppState>,peer_id:i64,endpoint:&str,body:&str,extra:EffectGate)->Result<String,DeliveryError>{
    request_inner(state,peer_id,endpoint,body,Some(extra)).await
}
pub async fn request_public_authority(state:Arc<AppState>,peer_id:i64,endpoint:&str,body:&str)->Result<String,DeliveryError>{
    if !matches!(endpoint,"/api/federation/root"|"/api/federation/device-proofs/chunk"|"/api/federation/author-head"){
        return Err("unsupported public authority operation".into());
    }request_typed(state,peer_id,endpoint,body).await
}
pub async fn request_root(state:Arc<AppState>,peer_id:i64)->Result<crate::api::GetRootResponse,String>{
    let raw=request_public_authority(state,peer_id,"/api/federation/root","{}").await.map_err(|e|e.to_string())?;
    serde_json::from_str(&raw).map_err(|e|e.to_string())
}
async fn request_inner(state:Arc<AppState>,peer_id:i64,endpoint:&str,body:&str,extra:Option<EffectGate>)->Result<String,DeliveryError>{
    let mut extra=extra;
    if endpoint=="/api/federation/rtx"{
        if body.len()>application::plain_request_limit(endpoint){return Err("RTX request exceeds its bound".into());}
        let envelope:annex_federation::FederatedRtxEnvelope=serde_json::from_str(body).map_err(|e|e.to_string())?;
        Box::pin(crate::rtx_authority::refresh_for_delivery(state.clone(),&envelope.bundle)).await.map_err(|e|e.to_string())?;
        let author=crate::rtx_authority::author_effect_gate(state.clone(),&envelope.bundle).map_err(|e|e.to_string())?;
        extra=Some(match extra{Some(existing)=>existing.and(author),None=>author});
    }
    let(peer,request)=application::make_request_guarded(state.clone(),peer_id,endpoint,body,extra.clone()).map_err(|e|e.to_string())?;
    if crate::api_link_preview::is_peer_url_disallowed(&peer.url,state.federation_config.allow_private_peer_addresses){
        return Err("independently admitted peer URL is not permitted by network policy".into());
    }
    let wire=serde_json::to_string(&request).map_err(|e|e.to_string())?;
    let full=if let Some(extra)=extra.clone(){peer.gate(request.expires_at).and(extra)}else{peer.gate(request.expires_at)};
    let native_extra=EffectGate::from_fence(Arc::new(Deadline{state:state.clone(),expires_at:request.expires_at}),request.expires_at);
    let native_extra=if let Some(extra)=extra{native_extra.and(extra)}else{native_extra};
    let public=matches!(endpoint,"/api/federation/handshake"|"/api/federation/root"|"/api/federation/device-proofs/chunk"|"/api/federation/author-head"|"/api/federation/attest-membership");
    let response=if !public&&state.federation_transport.get().is_some(){
        // The canonical record source owns local/peer enrollment leases. The
        // extra gate carries only request lifetime and caller-specific authority.
        state.federation_transport.get().ok_or("native transport disappeared")?
            .request_guarded(&peer.url,&peer.routing_key,endpoint,&wire,native_extra).await
            .map_err(|error|match error{TransportError::RemoteRejected(error)=>DeliveryError::Remote(error),other=>DeliveryError::Unavailable(other.to_string())})?
    }else{
        let endpoint_url=format!("{}{endpoint}",peer.url.trim_end_matches('/'));
        if let Some(route)=annex_federation::public_host::HostedRoute::parse_checked(&endpoint_url).map_err(|e|e.to_string())?{
            let response=annex_federation::public_host::request_guarded(&route,"POST",
                [("content-type".into(),"application/json".into())].into(),wire.as_bytes(),application::wire_response_limit(),full).await?;
            if response.status!=200{return Err(DeliveryError::Remote(ApplicationError::new(response.status,"federation transport refused the request")));}
            String::from_utf8(response.body).map_err(|_|"federation response is not UTF-8")?
        }else{
            let client=reqwest::Client::builder().https_only(true).redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(120))
                .transport_effect_guard(Arc::new(HttpFence(full))).build().map_err(|e|e.to_string())?;
            let mut response=client.post(&endpoint_url).header("content-type","application/json").body(wire).send().await.map_err(|e|e.to_string())?;
            if response.status().as_u16()!=200{return Err(DeliveryError::Remote(ApplicationError::new(response.status().as_u16(),"federation transport refused the request")));}
            let mut bytes=Vec::new();
            while let Some(chunk)=response.chunk().await.map_err(|e|e.to_string())?{
                if bytes.len().saturating_add(chunk.len())>application::wire_response_limit(){return Err("federation response exceeds its bound".into());}
                bytes.extend_from_slice(&chunk);
            }
            String::from_utf8(bytes).map_err(|_|"federation response is not UTF-8")?
        }
    };
    let(status,body)=application::open_response(&state,&peer,&request,&response).map_err(|e|e.to_string())?;
    if !(200..300).contains(&status){return Err(DeliveryError::Remote(ApplicationError::new(status,body)));}
    Ok(body)
}
pub async fn request(state:Arc<AppState>,peer_id:i64,endpoint:&str,body:&str)->Result<String,String>{
    request_typed(state,peer_id,endpoint,body).await.map_err(|e|e.to_string())
}
pub async fn receive(state:Arc<AppState>,peer_key:&str,endpoint:&str,body:&str)->Result<String,ApplicationError>{
    application::receive(state,Some(peer_key),endpoint,body).await
}
pub(crate) async fn receive_plain(state:Arc<AppState>,peer_key:&str,endpoint:&str,body:&str)->Result<String,ApplicationError>{
    application::check_active(&state).map_err(|e|ApplicationError::new(403,e.to_string()))?;
    if body.len()>application::plain_request_limit(endpoint){return Err(ApplicationError::new(400,"federation body exceeds its bound"));}
    let value:serde_json::Value=serde_json::from_str(body).map_err(malformed)?;
    let admitted=application::admitted_peer(&state).map_err(|e|ApplicationError::new(403,e.to_string()))?;
    if admitted.routing_key!=peer_key{return Err(ApplicationError::new(403,"federation carrier peer changed"));}
    let origin_field=match endpoint{"/api/federation/catch-up"|"/api/federation/attachments/chunk"=>"requesting_server",
        "/api/federation/rtx"=>"relaying_server","/api/federation/handshake"=>"base_url",_=>"originating_server"};
    if value.get(origin_field).and_then(serde_json::Value::as_str).is_some_and(|origin|origin.trim_end_matches('/')!=admitted.url.trim_end_matches('/')){
        return Err(ApplicationError::new(403,"federation body origin differs from the admitted issuer"));
    }
    let service = FederationService::new(state.clone());
    let output = match endpoint {
        "/api/federation/content-migration" => serde_json::to_value(
            super::content_migration::receive(state,serde_json::from_value(value).map_err(malformed)?).await.map_err(rejection)?
        ).map_err(malformed)?,
        "/api/federation/handshake"=>serde_json::to_value(service.process_handshake(serde_json::from_value(value).map_err(malformed)?).await.map_err(rejection)?).map_err(malformed)?,
        "/api/federation/root"=>serde_json::to_value(service.current_vrp_root().await.map_err(rejection)?).map_err(malformed)?,
        "/api/federation/attest-membership"=>{
            let pseudonym=service.attest_membership(serde_json::from_value(value).map_err(malformed)?).await.map_err(rejection)?;
            serde_json::json!({"ok":true,"pseudonymId":pseudonym})
        }
        "/api/federation/device-proofs/chunk"=>serde_json::to_value(
            crate::device_proof_transfer::receive(state,serde_json::from_value(value).map_err(malformed)?).await.map_err(rejection)?
        ).map_err(malformed)?,
        "/api/federation/author-head"=>{
            let request:crate::rtx_authority::AuthorHeadRequest=serde_json::from_value(value).map_err(malformed)?;
            let response=application::spawn_transaction(state.clone(),move||
                crate::rtx_authority::author_head(&state,&request).map_err(super::channel_authority::AuthorityError::from))
                .await.map_err(|_|ApplicationError::new(503,"author head reader stopped"))?.map_err(rejection)?;
            serde_json::to_value(response).map_err(malformed)?
        }
        endpoint if crate::federation_application::join_channel(endpoint).is_some()=>{
            let channel=crate::federation_application::join_channel(endpoint).ok_or_else(||ApplicationError::new(400,"invalid federation channel"))?;
            service.join_federated_channel(channel.into(),serde_json::from_value(value).map_err(malformed)?).await.map_err(rejection)?;
            serde_json::json!({"status":"joined"})
        }
        "/api/federation/messages" => {
            service
                .receive_federated_message(serde_json::from_value(value).map_err(malformed)?)
                .await
                .map_err(rejection)?;
            serde_json::json!({"status":"received","transport":"webrtc"})
        }
        "/api/federation/edits" => {
            let applied = service
                .receive_federated_edit(serde_json::from_value(value).map_err(malformed)?)
                .await
                .map_err(rejection)?;
            serde_json::json!({"status":"received","applied":applied.is_some(),"transport":"webrtc"})
        }
        "/api/federation/redactions" => {
            let applied = service
                .receive_federated_redaction(serde_json::from_value(value).map_err(malformed)?)
                .await
                .map_err(rejection)?;
            serde_json::json!({"status":"received","applied":applied.is_some(),"transport":"webrtc"})
        }
        "/api/federation/rtx" => {
            let (id, delivered) = service
                .receive_federated_rtx(serde_json::from_value(value).map_err(malformed)?)
                .await
                .map_err(rejection)?;
            serde_json::json!({"ok":true,"bundleId":id,"delivered_to":delivered,"transport":"webrtc"})
        }
        "/api/federation/catch-up" => serde_json::to_value(
            super::federation_catchup::serve(
                state,
                serde_json::from_value(value).map_err(malformed)?,
            )
            .await
            .map_err(rejection)?,
        )
        .map_err(|e| e.to_string())?,
        "/api/federation/attachments/chunk" => serde_json::to_value(
            super::federated_upload_service::serve_chunk(
                state,
                serde_json::from_value(value).map_err(malformed)?,
            )
            .await
            .map_err(rejection)?,
        )
        .map_err(|e| e.to_string())?,
        "/api/federation/channel-authority/read-permit" => serde_json::to_value(
            super::channel_authority::receive_read_permit(
                state,
                serde_json::from_value(value).map_err(malformed)?,
            )
            .await
            .map_err(rejection)?,
        )
        .map_err(|e| e.to_string())?,
        "/api/federation/channel-authority/operations" => serde_json::to_value(
            super::channel_authority::receive_operation(
                state,
                serde_json::from_value(value).map_err(malformed)?,
            )
            .await
            .map_err(rejection)?,
        )
        .map_err(|e| e.to_string())?,
        "/api/federation/channel-authority/catch-up" => serde_json::to_value(
            super::channel_authority::receive_catchup(
                state,
                serde_json::from_value(value).map_err(malformed)?,
            )
            .await
            .map_err(rejection)?,
        )
        .map_err(|e| e.to_string())?,
        "/api/federation/human-membership" => serde_json::to_value(
            super::human_federation::receive(
                state,
                serde_json::from_value(value).map_err(malformed)?,
            )
            .await
            .map_err(rejection)?,
        )
        .map_err(|e| e.to_string())?,
        "/api/federation/channel-authority/directory" => serde_json::to_value(
            super::authority_directory::receive(
                state,
                serde_json::from_value(value).map_err(malformed)?,
            )
            .await
            .map_err(rejection)?,
        )
        .map_err(|e| e.to_string())?,
        _ => {
            return Err(ApplicationError::new(
                404,
                "unsupported federation operation",
            ))
        }
    };
    serde_json::to_string(&output).map_err(|e| ApplicationError::new(500, e.to_string()))
}

