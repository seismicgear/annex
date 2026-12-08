//! Actual bounded HTTP producers for explicit retained ciphertext migration.
use crate::{AppState,middleware::IdentityContext,services::{content_migration as migration,content_migration_attachments as attachments,e2e_service::E2eError}};
use annex_identity::PlatformIdentity;
use axum::{body::{Body,Bytes},extract::{Extension,Path,Query},http::{header,HeaderValue},response::{IntoResponse,Response},Json};
use base64::{engine::general_purpose::STANDARD,Engine};
use serde_json::Value;
use std::sync::Arc;
pub async fn page(Extension(state):Extension<Arc<AppState>>,Extension(IdentityContext(identity)):Extension<IdentityContext>,
    Path(channel):Path<String>,Query(query):Query<migration::PageQuery>)->Result<Response,E2eError>{
    Ok(Json(migration::perform(state,identity,channel,migration::Operation::Page{query}).await?).into_response())
}
pub async fn commit(Extension(state):Extension<Arc<AppState>>,Extension(IdentityContext(identity)):Extension<IdentityContext>,
    Path(channel):Path<String>,Json(request):Json<migration::CommitRequest>)->Result<Response,E2eError>{
    Ok(Json(migration::perform(state,identity,channel,migration::Operation::Commit{request}).await?).into_response())
}
pub async fn receipt(Extension(state):Extension<Arc<AppState>>,Extension(IdentityContext(identity)):Extension<IdentityContext>,
    Path(channel):Path<String>,Query(query):Query<migration::ReceiptQuery>)->Result<Response,E2eError>{
    Ok(Json(migration::perform(state,identity,channel,migration::Operation::Receipt{query}).await?).into_response())
}
pub async fn finish_get(Extension(state):Extension<Arc<AppState>>,Extension(IdentityContext(identity)):Extension<IdentityContext>,
    Path(channel):Path<String>,Query(query):Query<migration::FinishQuery>)->Result<Response,E2eError>{
    Ok(Json(migration::perform(state,identity,channel,migration::Operation::Finish{query,request:None}).await?).into_response())
}
pub async fn finish_post(Extension(state):Extension<Arc<AppState>>,Extension(IdentityContext(identity)):Extension<IdentityContext>,
    Path(channel):Path<String>,Json(request):Json<migration::FinishRequest>)->Result<Response,E2eError>{
    let query=migration::FinishQuery{purpose:request.purpose.clone(),device_id:request.device_id.clone()};
    Ok(Json(migration::perform(state,identity,channel,migration::Operation::Finish{query,request:Some(request)}).await?).into_response())
}
struct AttachmentStream{state:Arc<AppState>,identity:PlatformIdentity,channel:String,id:String,query:attachments::Query,offset:u64,total:u64}
pub async fn attachment_get(Extension(state):Extension<Arc<AppState>>,Extension(IdentityContext(identity)):Extension<IdentityContext>,
    Path((channel,id)):Path<(String,String)>,Query(query):Query<attachments::Query>)->Result<Response,E2eError>{
    if query.receipt.is_some(){
        return Ok(Json(migration::perform(state,identity,channel,migration::Operation::AttachmentReceipt{attachment_id:id,query}).await?).into_response());
    }
    // Metadata is admitted first. Each response chunk independently re-enters
    // current membership/native/peer authority after any preceding await.
    let first=migration::perform(state.clone(),identity.clone(),channel.clone(),
        migration::Operation::AttachmentRead{attachment_id:id.clone(),query:query.clone(),offset:0,maximum_bytes:1}).await?;
    let total=first["ciphertext_bytes"].as_u64().filter(|value|*value<=attachments::MAX_CIPHERTEXT_BYTES)
        .ok_or_else(||migration::denied("retained ciphertext length is invalid"))?;
    let source=AttachmentStream{state,identity,channel,id,query,offset:0,total};
    let stream=futures_util::stream::try_unfold(source,|mut current|async move{
        if current.offset==current.total{return Ok::<_,E2eError>(None);}
        let value=migration::perform(current.state.clone(),current.identity.clone(),current.channel.clone(),
            migration::Operation::AttachmentRead{attachment_id:current.id.clone(),query:current.query.clone(),offset:current.offset,maximum_bytes:attachments::CHUNK_BYTES}).await?;
        if value["offset"].as_u64()!=Some(current.offset)||value["ciphertext_bytes"].as_u64()!=Some(current.total)
            ||value["source_sha256"].as_str()!=Some(&current.query.source_sha256){return Err(migration::denied("retained attachment stream context changed"));}
        let encoded=value["data_b64"].as_str().ok_or_else(||migration::denied("retained attachment chunk absent"))?;
        let bytes=STANDARD.decode(encoded).map_err(migration::mapped)?;
        if bytes.is_empty()||bytes.len()>attachments::CHUNK_BYTES||STANDARD.encode(&bytes)!=encoded
            ||current.offset+bytes.len() as u64>current.total{return Err(migration::denied("retained attachment chunk is invalid"));}
        current.offset+=bytes.len() as u64;
        Ok(Some((Bytes::from(bytes),current)))
    });
    let mut response=Response::new(Body::from_stream(stream));
    response.headers_mut().insert(header::CONTENT_TYPE,HeaderValue::from_static("application/octet-stream"));
    response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));
    response.headers_mut().insert(header::CONTENT_LENGTH,HeaderValue::from_str(&total.to_string()).map_err(migration::mapped)?);
    Ok(response)
}
pub async fn attachment_put(Extension(state):Extension<Arc<AppState>>,Extension(IdentityContext(identity)):Extension<IdentityContext>,
    Path((channel,id)):Path<(String,String)>,Query(query):Query<attachments::Query>,bytes:Bytes)->Result<Response,E2eError>{
    if query.receipt.is_some()||bytes.len()<28||bytes.len() as u64>attachments::MAX_CIPHERTEXT_BYTES
        ||query.target_sha256.as_deref()!=Some(&migration::sha(&bytes)){
        return Err(migration::bad("bounded ciphertext and exact declared target digest are required"));
    }
    let stage_id=migration::sha(uuid::Uuid::new_v4().as_bytes());
    let total=bytes.len() as u64;let mut offset=0u64;let mut reserved=false;let mut result=Value::Null;
    while offset<total{
        let end=(offset as usize+attachments::CHUNK_BYTES).min(bytes.len());
        let value=migration::perform(state.clone(),identity.clone(),channel.clone(),migration::Operation::AttachmentStage{
            attachment_id:id.clone(),query:query.clone(),stage_id:stage_id.clone(),offset,total_bytes:total,
            data_b64:STANDARD.encode(&bytes[offset as usize..end]),
        }).await?;
        if value["stage_id"].as_str()!=Some(&stage_id)||value["target_sha256"]!=query.target_sha256.as_deref().map(Value::from).unwrap_or(Value::Null)
            ||value["ciphertext_bytes"].as_u64()!=Some(total){return Err(migration::denied("staging reply changed its bound object"));}
        let next=value["next_offset"].as_u64().ok_or_else(||migration::denied("staging continuation absent"))?;
        if value["reserved"]==true{
            if reserved||offset!=0||next!=0{return Err(migration::denied("staging reservation repeated"));}
            reserved=true;continue;
        }
        if next<=offset||next!=end as u64{return Err(migration::denied("staging continuation is inconsistent"));}
        offset=next;result=value;
    }
    if result["complete"]!=true{return Err(migration::denied("staged ciphertext is not durably complete"));}
    Ok(Json(result).into_response())
}

