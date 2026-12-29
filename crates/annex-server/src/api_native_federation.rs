//! Authenticated local producers for the existing native federation operations.
//! The local subject remains reserved through signing and each actual I/O poll.
use crate::{AppState,api::ApiError,api_ws,device_authority,federation_application as application,
    federation_authority,middleware::IdentityContext,services::{federation_delivery,federation_service}};
use annex_federation::{AttestationRequest,host_authority::{EffectGate,HostAuthorityFence}};
use annex_identity::{PlatformIdentity,RoleCode,zk};
use anyhow::{bail,Context,Result};
use axum::{Extension,Json,extract::Path,http::HeaderMap};
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value,json};
use std::sync::Arc;

pub const ATTEST_REQUEST_BYTES:usize=zk::MAX_PROOF_WIRE_BYTES+65536;
pub const MAX_MEMBERSHIP_REQUEST:usize=ATTEST_REQUEST_BYTES;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestOutgoingRequest{
    pub peer_id:i64,pub topic:String,pub proof:Value,pub public_signals:Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinOutgoingRequest{pub peer_id:i64}
#[derive(Clone)]
struct Membership{topic:String,commitment:String,nullifier:String,root:Option<String>}
#[derive(Clone)]
enum Operation{Moderator,Attest,Join(String)}
#[derive(Clone)]
struct SubjectFence{
    state:Arc<AppState>,subject:PlatformIdentity,headers:HeaderMap,peer_id:i64,
    origin:String,expires_at:u64,membership:Membership,operation:Operation,
}
fn refusal()->ApiError{ApiError::Forbidden("current local subject and native federation authority are required".into())}
fn malformed()->ApiError{ApiError::BadRequest("membership attestation is not bound to the authenticated local identity".into())}
fn bearer(state:&AppState,headers:&HeaderMap)->Result<api_ws::VerifiedToken>{
    let value=headers.get(axum::http::header::AUTHORIZATION).context("bearer is required")?.to_str()?;
    if value.len()>1031{bail!("bearer exceeds its bound");}
    let token=value.strip_prefix("Bearer ").context("bearer is required")?;
    api_ws::verify_ws_token_for_auth(token,&state.ws_token_secret).map_err(|_|anyhow::anyhow!("session is retired"))
}
fn registration(conn:&Connection,pid:&str)->Result<Membership>{
    let mut statement=conn.prepare("SELECT topic,commitment_hex,nullifier_hex FROM zk_nullifiers
        WHERE pseudonym_id=?1 AND commitment_hex IS NOT NULL ORDER BY topic LIMIT 2")?;
    let rows=statement.query_map([pid],|r|Ok(Membership{topic:r.get(0)?,commitment:r.get(1)?,nullifier:r.get(2)?,root:None}))?
        .collect::<std::result::Result<Vec<_>,_>>()?;
    if rows.len()!=1{bail!("local membership registration is ambiguous or absent");}
    Ok(rows.into_iter().next().context("local membership is absent")?)
}
impl SubjectFence{
    fn check(&self,conn:&Connection)->Result<()>{
        if self.state.shutdown.is_cancelled()||device_authority::now()?>=self.expires_at
            ||self.state.get_public_url()!=self.origin{bail!("subject effect expired or was stopped");}
        let token=bearer(&self.state,&self.headers)?;
        let current=annex_identity::get_platform_identity(conn,self.state.server_id,&self.subject.pseudonym_id)?;
        if !current.active||current.id!=self.subject.id||current.server_id!=self.state.server_id
            ||current.participant_type!=self.subject.participant_type||current.token_epoch!=self.subject.token_epoch
            ||token.epoch!=current.token_epoch||token.pseudonym!=current.pseudonym_id||token.expires<self.expires_at{
            bail!("local identity or session changed");
        }
        let actual=registration(conn,&current.pseudonym_id)?;
        if actual.topic!=self.membership.topic||actual.commitment!=self.membership.commitment||actual.nullifier!=self.membership.nullifier{
            bail!("local membership changed");
        }
        let active:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM instances WHERE id=?1 AND status='ACTIVE')",
            [self.peer_id],|r|r.get(0))?;
        if !active{bail!("selected peer is not active");}
        // This verifies the retained mathematical receipt, token and current root,
        // without re-running STARK work in a writer or transport poll.
        crate::proof_assertions::check_reference_with_connection(conn,&self.state,&self.headers,&self.membership.commitment)
            .map_err(|_|anyhow::anyhow!("current membership assertion was refused"))?;
        if let Some(root)=&self.membership.root{
            if !annex_identity::merkle::is_root_acceptable(conn,root)?{bail!("attested root was retired");}
        }
        match &self.operation{
            Operation::Moderator=>if !current.can_moderate{bail!("current moderator is required");},
            Operation::Attest=>if matches!(current.participant_type,RoleCode::Human){bail!("human status is not federated by this producer");},
            Operation::Join(channel)=>{
                if matches!(current.participant_type,RoleCode::Human){bail!("human membership uses its distinct authority protocol");}
                crate::services::e2e_service::require_member(conn,&self.state,channel,&current.pseudonym_id)?;
                let selected=annex_channels::get_channel(conn,channel)?;
                if !matches!(selected.federation_scope,annex_types::FederationScope::Federated){bail!("channel is not federated");}
                crate::services::channel_policy::check_join_policy(conn,self.state.server_id,&selected,&current)
                    .map_err(|_|anyhow::anyhow!("current channel join policy refused the subject"))?;
            }
        }
        Ok(())
    }
}
impl HostAuthorityFence for SubjectFence{
    fn with_current(&self,effect:&mut dyn FnMut()->std::result::Result<(),String>)->std::result::Result<(),String>{
        // The transport's mandatory local/peer fence runs first. This gate adds
        // only the request subject and reuses its same-state short DB reservation.
        application::with_effect_database(&self.state,|conn|{
            self.check(conn)?;effect().map_err(anyhow::Error::msg)?;self.check(conn)
        }).map_err(|_|"current local subject was retired before the federation effect".into())
    }
}
fn subject_gate(state:Arc<AppState>,subject:PlatformIdentity,headers:&HeaderMap,peer_id:i64,
    operation:Operation,expected:Option<Membership>)->Result<EffectGate>{
    if peer_id<=0||!state.enforce_zk_proofs||subject.server_id!=state.server_id||!subject.active{bail!("current local identity is required");}
    let token=bearer(&state,headers)?;
    if token.pseudonym!=subject.pseudonym_id||token.epoch!=subject.token_epoch{bail!("session identity changed");}
    let mut retained=HeaderMap::new();
    for name in ["authorization","x-annex-zk-proof"]{
        let value=headers.get(name).context("current bearer and proof reference are required")?;
        let maximum=if name=="authorization"{1031}else{68};
        if value.as_bytes().len()>maximum{bail!("credential header exceeds its bound");}
        retained.insert(name,value.clone());
    }
    let membership={
        let conn=state.pool.get()?;let actual=registration(&conn,&subject.pseudonym_id)?;
        if let Some(expected)=expected{
            if actual.topic!=expected.topic||actual.commitment!=expected.commitment||actual.nullifier!=expected.nullifier{bail!("proof names another local identity");}
            expected
        }else{actual}
    };
    let expires_at=token.expires.min(device_authority::now()?.checked_add(120).context("subject clock overflow")?);
    let fence=SubjectFence{origin:state.get_public_url(),state:state.clone(),subject,headers:retained,peer_id,
        expires_at,membership,operation};
    // Initial admission and signing use native authority before the DB writer.
    federation_authority::with_transaction(&state,||application::with_effect_database(&state,|conn|fence.check(conn)))?;
    Ok(EffectGate::from_fence(Arc::new(fence),expires_at))
}
pub(crate) fn moderator_gate(state:Arc<AppState>,identity:PlatformIdentity,headers:&HeaderMap,peer_id:i64)->Result<EffectGate>{
    subject_gate(state,identity,headers,peer_id,Operation::Moderator,None)
}
fn delivery(error:federation_delivery::DeliveryError)->ApiError{
    match error{federation_delivery::DeliveryError::Remote(error)=>ApiError::Remote(error),
        federation_delivery::DeliveryError::Unavailable(_)=>ApiError::ServiceUnavailable("current federation delivery was not acknowledged".into())}
}
fn sign_body(state:Arc<AppState>,peer_id:i64,endpoint:&str,subject:&EffectGate,input:&[u8])
    ->std::result::Result<String,ApiError>{
    let peer=application::peer(state.clone(),peer_id,endpoint).map_err(|_|refusal())?;
    let deadline=device_authority::now().map_err(|_|refusal())?.checked_add(120).ok_or_else(refusal)?;
    peer.gate(deadline).and(subject.clone()).with_current(||
        federation_authority::sign(&state,"annex-federation",input)
            .map_err(|_|"current issuer refused the statement".into())).map_err(|_|refusal())
}
fn finish_response(state:Arc<AppState>,peer_id:i64,endpoint:&str,subject:EffectGate,value:Value)
    ->std::result::Result<Json<Value>,ApiError>{
    let peer=application::peer(state.clone(),peer_id,endpoint).map_err(|_|refusal())?;
    let deadline=device_authority::now().map_err(|_|refusal())?.checked_add(120).ok_or_else(refusal)?;
    peer.gate(deadline).and(subject).with_current(||Ok(Json(value))).map_err(|_|refusal())
}
pub async fn attest_outgoing(
    Extension(state):Extension<Arc<AppState>>,Extension(IdentityContext(identity)):Extension<IdentityContext>,
    headers:HeaderMap,Json(request):Json<AttestOutgoingRequest>,
)->std::result::Result<Json<Value>,ApiError>{
    if request.peer_id<=0||request.topic.is_empty()||request.topic.len()>256||request.topic.chars().any(char::is_control)
        ||request.public_signals.len()!=5||serde_json::to_vec(&request.proof).map_err(|_|malformed())?.len()>zk::MAX_PROOF_WIRE_BYTES{
        return Err(malformed());
    }
    if matches!(identity.participant_type,RoleCode::Human){return Err(refusal());}
    let peer_id=request.peer_id;
    let working=state.clone();let captured_identity=identity.clone();let captured_headers=headers.clone();
    let (mut outgoing,gate)=application::spawn_blocking(state.clone(),move||{
        let fields=request.public_signals.iter().map(|s|zk::parse_fr(s)).collect::<Result<Vec<_>,_>>().map_err(|_|malformed())?;
        if fields.len()!=5||fields.iter().zip(&request.public_signals).any(|(field,text)|field.to_string()!=*text)
            ||fields[3]!=zk::topic_hash_for_v2(&request.topic).map_err(|_|malformed())?{return Err(malformed());}
        let root=zk::fr_to_canonical_hex(fields[0]);
        let commitment=zk::fr_to_canonical_hex(fields[1]);
        let nullifier=zk::fr_to_canonical_hex(fields[2]);
        let topic_hash=zk::fr_to_canonical_hex(fields[3]);
        if annex_identity::derive_pseudonym_id(&request.topic,&nullifier).map_err(|_|malformed())?!=captured_identity.pseudonym_id{
            return Err(malformed());
        }
        let membership=Membership{topic:request.topic.clone(),commitment:commitment.clone(),nullifier:nullifier.clone(),root:Some(root)};
        let initial=subject_gate(working.clone(),captured_identity.clone(),&captured_headers,request.peer_id,Operation::Attest,Some(membership.clone()))
            .map_err(|_|refusal())?;
        drop(initial);
        // Full maintained proof mathematics runs before any signing writer.
        if !zk::verify_stark_proof(&request.proof,&request.public_signals,annex_membership_proof::Circuit::MembershipV2)
            .map_err(|_|malformed())?{return Err(malformed());}
        let gate=subject_gate(working.clone(),captured_identity.clone(),&captured_headers,request.peer_id,Operation::Attest,Some(membership))
            .map_err(|_|refusal())?;
        let outgoing=AttestationRequest{originating_server:working.get_public_url(),topic:request.topic,commitment,
            proof:request.proof,participant_type:captured_identity.participant_type.label().into(),signature:String::new(),
            protocol_version:Some("v2".into()),public_signals:Some(request.public_signals),
            nullifier_hex:Some(nullifier),topic_hash_hex:Some(topic_hash)};
        // The gate is already tied to this exact caller, root and destination.
        Ok::<_,ApiError>((outgoing,gate))
    }).await.map_err(|_|ApiError::InternalServerError("membership worker stopped".into()))??;
    let input=federation_service::attestation_signing_bytes(&outgoing).map_err(|_|malformed())?;
    outgoing.signature=sign_body(state.clone(),peer_id,"/api/federation/attest-membership",&gate,&input)?;
    let body=serde_json::to_string(&outgoing).map_err(|_|malformed())?;
    let response=federation_delivery::request_typed_guarded(state.clone(),peer_id,"/api/federation/attest-membership",&body,gate.clone())
        .await.map_err(delivery)?;
    let value:Value=serde_json::from_str(&response).map_err(|_|ApiError::ServiceUnavailable("invalid current attestation response".into()))?;
    if value.as_object().is_none_or(|o|o.len()!=2)||value["ok"]!=true||value["pseudonymId"]!=identity.pseudonym_id{
        return Err(ApiError::ServiceUnavailable("attestation response identifies another subject".into()));
    }
    finish_response(state,peer_id,"/api/federation/attest-membership",gate,value)
}
pub async fn join_outgoing(
    Extension(state):Extension<Arc<AppState>>,Extension(IdentityContext(identity)):Extension<IdentityContext>,
    Path(channel):Path<String>,headers:HeaderMap,Json(request):Json<JoinOutgoingRequest>,
)->std::result::Result<Json<Value>,ApiError>{
    let endpoint=format!("/api/federation/channels/{channel}/join");
    if application::join_channel(&endpoint)!=Some(channel.as_str()){return Err(ApiError::BadRequest("invalid channel identity".into()));}
    let gate=subject_gate(state.clone(),identity.clone(),&headers,request.peer_id,Operation::Join(channel.clone()),None).map_err(|_|refusal())?;
    let mut outgoing=federation_service::JoinFederatedChannelRequest{originating_server:state.get_public_url(),
        pseudonym_id:identity.pseudonym_id.clone(),signature:String::new()};
    outgoing.signature=sign_body(state.clone(),request.peer_id,&endpoint,&gate,&federation_service::join_signing_bytes(&channel,&outgoing))?;
    let body=serde_json::to_string(&outgoing).map_err(|_|malformed())?;
    let response=federation_delivery::request_typed_guarded(state.clone(),request.peer_id,&endpoint,&body,gate.clone()).await.map_err(delivery)?;
    let value:Value=serde_json::from_str(&response).map_err(|_|ApiError::ServiceUnavailable("invalid current join response".into()))?;
    if value!=json!({"status":"joined"}){return Err(ApiError::ServiceUnavailable("join response is not an acknowledgement".into()));}
    finish_response(state,request.peer_id,&endpoint,gate,value)
}
