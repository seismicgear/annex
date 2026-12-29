//! Explicit, current-device-signed retained ciphertext migration.
//! The blind server authorizes exact source/target CAS; plaintext and file keys remain client-side.
use super::{channel_authority as authority,channel_manifest as manifest,channel_replication as replication,
    e2e_service::{self as e2e,E2eError},content_migration_attachments as attachments};
use crate::{AppState,device_authority as native,device_certificates,federation_application as application};
use annex_federation::host_authority::{EffectGate,HostAuthorityFence};
use annex_identity::PlatformIdentity;
use base64::{engine::general_purpose::{STANDARD,URL_SAFE_NO_PAD},Engine};
use rusqlite::{params,Connection,OptionalExtension,Transaction,TransactionBehavior};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::BTreeSet,sync::Arc};

pub const PURPOSE:&str="post-quantum-migration";
pub const ENDPOINT:&str="/api/federation/content-migration";
pub const MAX_REQUEST_BYTES:usize=2*1024*1024;
pub const MAX_ITEMS:usize=8;
const MAX_CONTAINER_BYTES:usize=16*1024*1024;
const KINDS:[&str;4]=["authority","edit","message","outbox"];
pub(crate) fn bad(message:&str)->E2eError{E2eError::BadRequest(message.into())}
pub(crate) fn denied(message:&str)->E2eError{E2eError::Forbidden(message.into())}
pub(crate) fn mapped(error:impl std::fmt::Display)->E2eError{denied(&error.to_string())}
pub(crate) fn sha(bytes:&[u8])->String{hex::encode(Sha256::digest(bytes))}
pub(crate) fn canonical(value:&Value)->Vec<u8>{authority::canonical_json(value).into_bytes()}
pub fn legacy(body:&str)->bool{body.starts_with("e2e1:")||body.starts_with("e2e2:")||body.starts_with("annex.message.v1:")||body.starts_with("annex.message.v2:")}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageQuery{
    pub purpose:String,pub device_id:String,pub after_kind:Option<String>,pub after_id:Option<String>,pub limit:Option<usize>,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item{
    pub object_kind:String,pub object_id:String,pub source_sha256:String,pub target_sha256:String,
    pub target_body:String,pub target_epoch:i64,pub target_key_id:String,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitRequest{
    pub version:u8,pub purpose:String,pub device_id:String,pub certificate_sha256:String,pub trust_epoch:u64,
    pub manifest_seq:i64,pub manifest_hash:String,pub items:Vec<Item>,pub signature_hex:String,pub ml_dsa87_signature_hex:String,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinishRequest{
    pub version:u8,pub purpose:String,pub device_id:String,pub certificate_sha256:String,pub trust_epoch:u64,
    pub manifest_seq:i64,pub manifest_hash:String,pub inventory_sha256:String,pub target_epoch:i64,pub target_key_id:String,
    pub signature_hex:String,pub ml_dsa87_signature_hex:String,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinishQuery{pub purpose:String,pub device_id:String}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptQuery{
    pub purpose:String,pub device_id:String,pub object_kind:String,pub object_id:String,pub source_sha256:String,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(tag="operation",rename_all="snake_case",deny_unknown_fields)]
pub enum Operation{
    Page{query:PageQuery},
    Commit{request:CommitRequest},
    Finish{query:FinishQuery,request:Option<FinishRequest>},
    Receipt{query:ReceiptQuery},
    AttachmentRead{attachment_id:String,query:attachments::Query,offset:u64,maximum_bytes:usize},
    AttachmentReceipt{attachment_id:String,query:attachments::Query},
    AttachmentStage{attachment_id:String,query:attachments::Query,stage_id:String,offset:u64,total_bytes:u64,data_b64:String},
}
impl Operation{
    fn device(&self)->&str{match self{
        Self::Page{query}=>&query.device_id,Self::Commit{request}=>&request.device_id,Self::Finish{query,..}=>&query.device_id,
        Self::Receipt{query}=>&query.device_id,
        Self::AttachmentRead{query,..}|Self::AttachmentReceipt{query,..}|Self::AttachmentStage{query,..}=>&query.device_id,
    }}
}
pub fn item_tuple(item:&Item)->Value{json!([item.object_kind,item.object_id,item.source_sha256,item.target_sha256,
    item.target_epoch,item.target_key_id,sha(item.target_body.as_bytes())])}
pub fn signing_input(identity:&str,channel:&str,request:&CommitRequest)->Vec<u8>{
    canonical(&json!(["annex-content-migration-v3",3,identity,channel,request.manifest_seq,request.manifest_hash,
        request.trust_epoch,request.device_id,request.certificate_sha256,request.items.iter().map(item_tuple).collect::<Vec<_>>()]))
}
fn authorization(identity:&str,channel:&str,request:&CommitRequest)->Value{
    json!({"version":3,"purpose":PURPOSE,"authority_identity":identity,"channel_id":channel,
        "manifest_seq":request.manifest_seq,"manifest_hash":request.manifest_hash,"trust_epoch":request.trust_epoch,
        "device_id":request.device_id,"certificate_sha256":request.certificate_sha256,
        "tuples":request.items.iter().map(item_tuple).collect::<Vec<_>>(),
        "signature_hex":request.signature_hex,"ml_dsa87_signature_hex":request.ml_dsa87_signature_hex})
}
pub fn finish_signing_input(identity:&str,channel:&str,request:&FinishRequest)->Vec<u8>{
    canonical(&json!(["annex-content-migration-finish-v3",3,identity,channel,request.manifest_seq,request.manifest_hash,
        request.trust_epoch,request.device_id,request.certificate_sha256,request.inventory_sha256,request.target_epoch,request.target_key_id]))
}
pub(crate) fn current_device(conn:&Connection,state:&AppState,channel:&str,pid:&str,device:&str,moderator:bool)
    ->Result<(manifest::ManifestProjection,device_certificates::DeviceCertificate),E2eError>{
    if state.shutdown.is_cancelled()||state.storage_health.writes_blocked(){return Err(denied("current migration authority or storage is unavailable"));}
    e2e::require_member(conn,state,channel,pid)?;
    let projection=manifest::projection(conn,state,channel)?.ok_or_else(||denied("migration requires a current signed manifest"))?;
    let certificate=manifest::require_certified_device(conn,state,pid,device)?;
    if projection.admitted(pid,device).is_none()||moderator&&!projection.moderator(pid){return Err(denied("migration requires the admitted current device and moderator scope"));}
    Ok((projection,certificate))
}
fn verify_device(certificate:&device_certificates::DeviceCertificate,ed:&str,ml:&str,bytes:&[u8])->Result<(),E2eError>{
    let public=native::decode_hex(&(certificate.ed25519_pub_hex.clone()+&certificate.ml_dsa87_pub_hex),2624).map_err(mapped)?;
    let signature=native::decode_hex(&(ed.to_owned()+ml),4691).map_err(mapped)?;
    annex_pq::signatures::DualPublic::from_bytes(&public).and_then(|key|key.verify(bytes,&signature)).map_err(mapped)
}
fn subject(conn:&Connection,state:&AppState,identity:&PlatformIdentity)->Result<(),E2eError>{
    let epoch:Option<i64>=conn.query_row("SELECT token_epoch FROM platform_identities WHERE server_id=?1 AND pseudonym_id=?2 AND active=1",
        params![state.server_id,identity.pseudonym_id],|r|r.get(0)).optional()?;
    if epoch!=Some(identity.token_epoch){return Err(denied("migration session was revoked"));}Ok(())
}
#[derive(Clone)]
struct ReaderFence{state:Arc<AppState>,identity:PlatformIdentity,channel:String,device:String}
impl HostAuthorityFence for ReaderFence{
    fn with_current(&self,effect:&mut dyn FnMut()->Result<(),String>)->Result<(),String>{
        application::with_effect_database(&self.state,|conn|{
            subject(conn,&self.state,&self.identity)?;
            current_device(conn,&self.state,&self.channel,&self.identity.pseudonym_id,&self.device,false)?;
            effect().map_err(anyhow::Error::msg)?;subject(conn,&self.state,&self.identity)?;Ok(())
        }).map_err(|e|e.to_string())
    }
}
pub async fn perform(state:Arc<AppState>,identity:PlatformIdentity,channel:String,operation:Operation)->Result<Value,E2eError>{
    if serde_json::to_vec(&operation).map_err(mapped)?.len()>MAX_REQUEST_BYTES+65536{return Err(bad("migration operation exceeds its bound"));}
    let bound={let conn=state.pool.get().map_err(mapped)?;subject(&conn,&state,&identity)?;replication::remote_binding(&conn,&state,&channel).map_err(mapped)?};
    if let Some(bound)=bound{
        let reader={let conn=state.pool.get().map_err(mapped)?;replication::reader_for_request(&conn,&state,&identity,&channel,Some(operation.device())).map_err(mapped)?};
        replication::attest_human(state.clone(),&bound,&reader).await.map_err(mapped)?;
        let peer={let conn=state.pool.get().map_err(mapped)?;replication::current_peer(&conn,&state,&bound).map_err(mapped)?};
        let request=replication::signed_request(&state,&bound,&reader,&format!("migration:{}",uuid::Uuid::new_v4()),
            json!({"kind":"content_migration","operation":operation})).map_err(mapped)?;
        let gate=EffectGate::from_fence(Arc::new(ReaderFence{state:state.clone(),identity,channel:channel.clone(),device:reader.device_id}),native::now().map_err(mapped)?+120);
        let raw=super::federation_delivery::request_typed_guarded(state.clone(),peer,ENDPOINT,
            &serde_json::to_string(&request).map_err(mapped)?,gate).await.map_err(mapped)?;
        let reply:Reply=serde_json::from_str(&raw).map_err(mapped)?;
        if reply.version!=3||reply.authority_identity!=bound.authority_identity||reply.channel_id!=channel
            ||reply.request_sha256!=authority::digest(&request.signing_value()){return Err(denied("migration reply context changed"));}
        crate::federation_authority::verify_current(&state,&bound.authority_identity,"annex-channel-authority",&reply.signing_bytes(),&reply.signature).map_err(mapped)?;
        return Ok(reply.value);
    }
    let working=state.clone();
    application::spawn_transaction(state,move||{
        let mut conn=working.pool.get().map_err(mapped)?;let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        subject(&tx,&working,&identity)?;
        let value=dispatch(&tx,&working,&channel,&identity.pseudonym_id,&operation)?;
        crate::federation_authority::before_commit(&working).map_err(mapped)?;tx.commit()?;Ok::<_,E2eError>(value)
    }).await.map_err(mapped)?
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply{pub version:u8,pub authority_identity:String,pub channel_id:String,pub request_sha256:String,pub value:Value,pub signature:String}
impl Reply{fn signing_bytes(&self)->Vec<u8>{canonical(&json!(["annex-content-migration-reply-v3",3,self.authority_identity,self.channel_id,self.request_sha256,self.value]))}}
pub async fn receive(state:Arc<AppState>,request:authority::SignedRequest)->Result<Reply,authority::AuthorityError>{
    if request.operation["kind"]!="content_migration"{return Err(authority::AuthorityError::Forbidden("explicit migration operation required".into()));}
    let operation:Operation=serde_json::from_value(request.operation["operation"].clone()).map_err(|e|authority::AuthorityError::BadRequest(e.to_string()))?;
    if request.device_id.as_deref()!=Some(operation.device())||canonical(&request.operation).len()>MAX_REQUEST_BYTES+65536{
        return Err(authority::AuthorityError::Forbidden("migration device or operation bound changed".into()));
    }
    let working=state.clone();
    application::spawn_transaction(state,move||{
        let mut conn=working.pool.get().map_err(|e|authority::AuthorityError::Internal(e.to_string()))?;
        let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let principal=authority::authenticate_request(&tx,&working,&request)?;
        let value=dispatch(&tx,&working,&request.channel_id,&principal.pseudonym_id,&operation)?;
        let mut reply=Reply{version:3,authority_identity:request.authority_identity.clone(),channel_id:request.channel_id.clone(),
            request_sha256:authority::digest(&request.signing_value()),value,signature:String::new()};
        reply.signature=crate::federation_authority::sign(&working,"annex-channel-authority",&reply.signing_bytes())?;
        crate::federation_authority::before_commit(&working)?;tx.commit()?;Ok::<_,authority::AuthorityError>(reply)
    }).await.map_err(|e|authority::AuthorityError::Internal(e.to_string()))?
}
fn dispatch(tx:&Transaction<'_>,state:&AppState,channel:&str,pid:&str,operation:&Operation)->Result<Value,E2eError>{
    if manifest::authority_identity(tx,state,channel)?!=device_certificates::server_identity(state){return Err(denied("migration must execute at the original channel authority"));}
    match operation{
        Operation::Page{query}=>page(tx,state,channel,pid,query),
        Operation::Commit{request}=>commit(tx,state,channel,pid,request),
        Operation::Finish{query,request}=>finish(tx,state,channel,pid,query,request.as_ref()),
        Operation::Receipt{query}=>{
            if query.purpose!=PURPOSE||(!KINDS.contains(&query.object_kind.as_str())&&query.object_kind!="attachment")
                ||query.object_id.len()>2112||!e2e::lower_hex(&query.source_sha256){return Err(bad("invalid explicit receipt query"));}
            current_device(tx,state,channel,pid,&query.device_id,false)?;
            if query.object_kind=="attachment"{
                let id=uuid::Uuid::parse_str(&query.object_id).map_err(|_|bad("invalid attachment receipt identity"))?;
                if id.to_string()!=query.object_id{return Err(bad("attachment receipt identity must be canonical"));}
            }else{parse_id(&query.object_id)?;}
            migration_receipt(tx,state,channel,&query.object_kind,&query.object_id,&query.source_sha256)?
                .map(|receipt|fresh_receipt(state,receipt)).transpose().map(|value|value.unwrap_or(Value::Null))
        }
        Operation::AttachmentRead{attachment_id,query,offset,maximum_bytes}=>attachments::read(tx,state,channel,pid,attachment_id,query,*offset,*maximum_bytes),
        Operation::AttachmentReceipt{attachment_id,query}=>attachments::receipt(tx,state,channel,pid,attachment_id,query),
        Operation::AttachmentStage{attachment_id,query,stage_id,offset,total_bytes,data_b64}=>attachments::stage(tx,state,channel,pid,attachment_id,query,stage_id,*offset,*total_bytes,data_b64),
    }
}
#[derive(Clone)]
struct Container{kind:String,id:i64,body:Value,provenance:Value,message_id:Option<String>}
fn object_id(id:i64,pointer:&str)->String{format!("{id:020}:{}",URL_SAFE_NO_PAD.encode(pointer.as_bytes()))}
fn parse_id(value:&str)->Result<(i64,String),E2eError>{
    let (number,pointer)=value.split_once(':').ok_or_else(||bad("invalid migration object id"))?;
    if number.len()!=20||!number.bytes().all(|b|b.is_ascii_digit())||pointer.len()>2048{return Err(bad("invalid migration object id"));}
    let number=number.parse::<i64>().map_err(mapped)?;
    let raw=URL_SAFE_NO_PAD.decode(pointer).map_err(mapped)?;
    if number<1||URL_SAFE_NO_PAD.encode(&raw)!=pointer{return Err(bad("noncanonical migration object id"));}
    Ok((number,String::from_utf8(raw).map_err(mapped)?))
}
// '~' is outside the canonical base64url alphabet. It is an opaque completed-row
// cursor, never an object ID. Row zero denotes the start of the next phase.
fn cursor_row(value:&str)->Result<i64,E2eError>{
    if let Some(number)=value.strip_suffix(":~"){
        if number.len()!=20||!number.bytes().all(|b|b.is_ascii_digit()){return Err(bad("invalid migration row cursor"));}
        let number=number.parse::<i64>().map_err(mapped)?;
        if number<0{return Err(bad("invalid migration row cursor"));}Ok(number.max(1))
    }else{parse_id(value).map(|(row,_)|row)}
}
fn body_strings(value:&Value,pointer:&str,depth:usize,out:&mut Vec<(String,String)>)->Result<(),E2eError>{
    if depth>24||out.len()>4096{return Err(bad("retained object nesting or body count exceeds migration bounds"));}
    match value{
        Value::String(body) if legacy(body)=>{if body.len()>MAX_REQUEST_BYTES/2{return Err(bad("retained body requires bounded migration chunks"));}out.push((pointer.into(),body.clone()));}
        Value::Array(values)=>for(i,value)in values.iter().enumerate(){body_strings(value,&format!("{pointer}/{i}"),depth+1,out)?;},
        Value::Object(values)=>for(key,value)in values{let key=key.replace('~',"~0").replace('/',"~1");body_strings(value,&format!("{pointer}/{key}"),depth+1,out)?;},
        _=>{},
    }Ok(())
}
fn decrypted(state:&AppState,raw:&str)->Result<String,E2eError>{state.message_cipher().decrypt(raw).map_err(mapped)}
fn load(conn:&Connection,state:&AppState,channel:&str,kind:&str,id:i64)->Result<Container,E2eError>{
    let (raw,mut provenance,message_id):(String,Value,Option<String>)=match kind{
        "message"=>conn.query_row("SELECT content,message_id,sender_pseudonym,reply_to_message_id,created_at,expires_at,edited_at FROM messages WHERE server_id=?1 AND channel_id=?2 AND id=?3 AND deleted_at IS NULL AND (expires_at IS NULL OR datetime(expires_at)>datetime('now'))",
            params![state.server_id,channel,id],|r|Ok((r.get(0)?,json!({"message_id":r.get::<_,String>(1)?,"sender_pseudonym":r.get::<_,String>(2)?,
                "reply_to_message_id":r.get::<_,Option<String>>(3)?,"created_at":r.get::<_,String>(4)?,"expires_at":r.get::<_,Option<String>>(5)?,"edited_at":r.get::<_,Option<String>>(6)?}),Some(r.get(1)?))))?,
        "edit"=>conn.query_row("SELECT e.old_content,e.message_id,e.edited_at,m.sender_pseudonym,m.created_at FROM message_edits e JOIN messages m ON m.message_id=e.message_id WHERE m.server_id=?1 AND m.channel_id=?2 AND e.id=?3 AND m.deleted_at IS NULL AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now'))",
            params![state.server_id,channel,id],|r|Ok((r.get(0)?,json!({"message_id":r.get::<_,String>(1)?,"edited_at":r.get::<_,String>(2)?,"sender_pseudonym":r.get::<_,String>(3)?,"created_at":r.get::<_,String>(4)?}),Some(r.get(1)?))))?,
        "authority"|"outbox"=>{
            let replacement:Option<(String,String,Option<String>)>=conn.query_row("SELECT payload_json,provenance_json,source_message_id FROM pq_payload_replacements WHERE server_id=?1 AND channel_id=?2 AND object_kind=?3 AND object_row=?4",
                params![state.server_id,channel,kind,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
            if let Some((raw,provenance,message))=replacement{(raw,serde_json::from_str(&provenance).map_err(mapped)?,message)}
            else if kind=="authority"{conn.query_row("SELECT payload_json,header_json,event_hash,message_id,signature FROM channel_authority_events WHERE server_id=?1 AND channel_id=?2 AND event_seq=?3 AND payload_json IS NOT NULL",
                params![state.server_id,channel,id],|r|Ok((r.get(0)?,json!({"authority_event_seq":id,"header_json":r.get::<_,String>(1)?,"authority_event_hash":r.get::<_,String>(2)?,"signature":r.get::<_,String>(4)?}),r.get(3)?)))?}
            else{conn.query_row("SELECT envelope_json,source_message_id,peer_instance_id,message_id,status,created_at FROM federation_outbox WHERE channel_id=?1 AND id=?2 AND envelope_json<>'' AND removed_reason IS NULL AND EXISTS(SELECT 1 FROM instances i WHERE i.id=federation_outbox.peer_instance_id)",
                params![channel,id],|r|Ok((r.get(0)?,json!({"outbox_id":id,"source_message_id":r.get::<_,Option<String>>(1)?,"peer_instance_id":r.get::<_,i64>(2)?,
                    "delivery_id":r.get::<_,String>(3)?,"original_status":r.get::<_,String>(4)?,"created_at":r.get::<_,String>(5)?}),r.get(1)?)))?}
        }
        _=>return Err(bad("unsupported migration object kind")),
    };
    if raw.len()>MAX_CONTAINER_BYTES*2{return Err(bad("retained custody exceeds its bound"));}
    let clear=decrypted(state,&raw)?;
    if clear.len()>MAX_CONTAINER_BYTES{return Err(bad("retained object exceeds its bound"));}
    let body=if matches!(kind,"message"|"edit"){Value::String(clear)}else{serde_json::from_str(&clear).map_err(mapped)?};
    if kind=="authority"{
        provenance["message_id"]=json!(message_id);
        if let Some(message)=body.get("message").and_then(Value::as_object){
            let mut retained=message.clone();retained.remove("content");retained.remove("body");
            provenance["message_metadata"]=Value::Object(retained);
        }
    }
    Ok(Container{kind:kind.into(),id,body,provenance,message_id})
}
fn rows(conn:&Connection,state:&AppState,channel:&str,kind:&str,after:i64,maximum:usize)->Result<Vec<i64>,E2eError>{
    let sql=match kind{
        "message"=>"SELECT id FROM messages WHERE server_id=?1 AND channel_id=?2 AND id>=?3 AND deleted_at IS NULL AND (expires_at IS NULL OR datetime(expires_at)>datetime('now')) ORDER BY id LIMIT ?4",
        "edit"=>"SELECT e.id FROM message_edits e JOIN messages m ON m.message_id=e.message_id WHERE m.server_id=?1 AND m.channel_id=?2 AND e.id>=?3 AND m.deleted_at IS NULL AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now')) ORDER BY e.id LIMIT ?4",
        "authority"=>"SELECT event_seq FROM channel_authority_events WHERE server_id=?1 AND channel_id=?2 AND event_seq>=?3 AND payload_json IS NOT NULL UNION SELECT object_row FROM pq_payload_replacements WHERE server_id=?1 AND channel_id=?2 AND object_kind='authority' AND object_row>=?3 ORDER BY 1 LIMIT ?4",
        "outbox"=>"SELECT id FROM federation_outbox WHERE channel_id=?2 AND id>=?3 AND envelope_json<>'' AND removed_reason IS NULL AND EXISTS(SELECT 1 FROM instances WHERE id=federation_outbox.peer_instance_id) UNION SELECT object_row FROM pq_payload_replacements WHERE server_id=?1 AND channel_id=?2 AND object_kind='outbox' AND object_row>=?3 ORDER BY 1 LIMIT ?4",
        _=>return Err(bad("unknown migration phase")),
    };
    let mut stmt=conn.prepare(sql)?;
    let result=stmt.query_map(params![state.server_id,channel,after,i64::try_from(maximum).map_err(mapped)?],|r|r.get(0))?.collect::<Result<Vec<_>,_>>()?;Ok(result)
}
fn page(conn:&Connection,state:&AppState,channel:&str,pid:&str,query:&PageQuery)->Result<Value,E2eError>{
    if query.purpose!=PURPOSE||query.after_kind.is_some()!=query.after_id.is_some(){return Err(bad("explicit bounded migration cursor is required"));}
    let limit=query.limit.unwrap_or(MAX_ITEMS);if limit==0||limit>MAX_ITEMS{return Err(bad("migration page limit is at most8"));}
    let (projection,certificate)=current_device(conn,state,channel,pid,&query.device_id,false)?;
    let start=query.after_kind.as_deref().unwrap_or(KINDS[0]);
    if !KINDS.contains(&start){return Err(bad("invalid migration cursor phase"));}
    let mut items=Vec::new();let mut size=0;let mut cursor=None;let mut scanned=0;
    'phases:for kind in KINDS.into_iter().filter(|kind|*kind>=start){
        let after=if kind==start{query.after_id.as_deref().unwrap_or("")}else{""};
        let first=if after.is_empty(){1}else{cursor_row(after)?};
        let ids=rows(conn,state,channel,kind,first,128)?;
        for id in &ids{
            let container=load(conn,state,channel,kind,*id)?;let mut bodies=Vec::new();body_strings(&container.body,"",0,&mut bodies)?;
            let mut candidates=bodies.into_iter().map(|(pointer,body)|(object_id(*id,&pointer),body)).collect::<Vec<_>>();candidates.sort_by(|a,b|a.0.cmp(&b.0));
            for (object_id,body) in candidates{
                if kind==start&&object_id.as_str()<=after{continue;}
                let item=json!({"object_kind":kind,"object_id":object_id,"source_sha256":sha(body.as_bytes()),"body":body,"provenance":container.provenance});
                let bytes=serde_json::to_vec(&item).map_err(mapped)?.len();
                if items.len()==limit||size+bytes>MAX_REQUEST_BYTES-65536{
                    if items.is_empty(){return Err(bad("the first retained item exceeds the bounded migration page"));}
                    break 'phases;
                }
                size+=bytes;cursor=Some(json!({"object_kind":kind,"object_id":object_id}));items.push(item);
            }
            scanned+=1;
            if scanned>=128{cursor=Some(json!({"object_kind":kind,"object_id":format!("{id:020}:~")}));break 'phases;}
        }
        if ids.len()==128{if let Some(last)=ids.last(){cursor=Some(json!({"object_kind":kind,"object_id":format!("{last:020}:~")}));}break;}
        cursor=if kind==KINDS[3]{None}else{Some(json!({"object_kind":KINDS[KINDS.iter().position(|k|*k==kind).unwrap()+1],"object_id":"00000000000000000000:~"}))};
    }
    Ok(json!({"version":3,"purpose":PURPOSE,"server_identity":device_certificates::server_identity(state),"authority_identity":projection.authority_identity,
        "channel_id":channel,"manifest_seq":projection.head_seq,"manifest_hash":projection.head_hash,"trust_epoch":certificate.trust_epoch,
        "items":items,"next_cursor":cursor}))
}
fn save_container(tx:&Transaction<'_>,state:&AppState,channel:&str,container:&Container)->Result<(),E2eError>{
    let clear=if matches!(container.kind.as_str(),"message"|"edit"){container.body.as_str().ok_or_else(||bad("body shape changed"))?.to_owned()}
        else{authority::canonical_json(&container.body)};
    let stored=state.message_cipher().encrypt(&clear).map_err(mapped)?;
    match container.kind.as_str(){
        "message"=>{tx.execute("UPDATE messages SET content=?4 WHERE server_id=?1 AND channel_id=?2 AND id=?3",params![state.server_id,channel,container.id,stored])?;}
        "edit"=>{tx.execute("UPDATE message_edits SET old_content=?2 WHERE id=?1",params![container.id,stored])?;}
        "authority"|"outbox"=>{
            tx.execute("INSERT INTO pq_payload_replacements(server_id,channel_id,object_kind,object_row,payload_json,provenance_json,source_message_id) VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(server_id,channel_id,object_kind,object_row) DO UPDATE SET payload_json=excluded.payload_json",
                params![state.server_id,channel,container.kind,container.id,stored,serde_json::to_string(&container.provenance).map_err(mapped)?,container.message_id])?;
            if container.kind=="authority"{tx.execute("UPDATE channel_authority_events SET payload_json=NULL,removed_reason='post_quantum_migration' WHERE server_id=?1 AND channel_id=?2 AND event_seq=?3 AND payload_json IS NOT NULL",params![state.server_id,channel,container.id])?;}
            else{tx.execute("UPDATE federation_outbox SET envelope_json='',removed_reason='post_quantum_migration',status='paused',updated_at=datetime('now') WHERE id=?1 AND channel_id=?2",params![container.id,channel])?;}
        }
        _=>return Err(bad("unsupported retained container")),
    }Ok(())
}
fn request_current(conn:&Connection,state:&AppState,channel:&str,pid:&str,request:&CommitRequest)
    ->Result<(manifest::ManifestProjection,device_certificates::DeviceCertificate),E2eError>{
    if request.version!=3||request.purpose!=PURPOSE||request.items.is_empty()||request.items.len()>MAX_ITEMS
        ||serde_json::to_vec(request).map_err(mapped)?.len()>MAX_REQUEST_BYTES{return Err(bad("migration request bound or purpose is invalid"));}
    let (projection,certificate)=current_device(conn,state,channel,pid,&request.device_id,true)?;
    if request.certificate_sha256!=device_certificates::certificate_digest(&certificate)||request.trust_epoch!=certificate.trust_epoch
        ||request.manifest_seq!=projection.head_seq||request.manifest_hash!=projection.head_hash{return Err(denied("migration manifest or signer changed"));}
    let mut previous=None;
    for item in &request.items{
        let key=(&item.object_kind,&item.object_id);
        if previous.as_ref().is_some_and(|old|old>=&key)||item.object_id.len()>2112||!e2e::lower_hex(&item.source_sha256)
            ||!e2e::lower_hex(&item.target_sha256)||!e2e::lower_hex(&item.target_key_id){return Err(bad("migration items must be sorted, unique and bounded"));}
        previous=Some(key);e2e::require_migration_epoch(conn,state,channel,pid,item.target_epoch,&item.target_key_id)?;
        if item.object_kind!="attachment"{
            if !KINDS.contains(&item.object_kind.as_str())||sha(item.target_body.as_bytes())!=item.target_sha256
                ||e2e::parse_message_body(&item.target_body)?!=(item.target_epoch,item.target_key_id.clone()){return Err(bad("migration target is not its exact current PQ body"));}
        }
    }
    verify_device(&certificate,&request.signature_hex,&request.ml_dsa87_signature_hex,&signing_input(&projection.authority_identity,channel,request))?;
    Ok((projection,certificate))
}
fn commit(tx:&Transaction<'_>,state:&AppState,channel:&str,pid:&str,request:&CommitRequest)->Result<Value,E2eError>{
    let (projection,certificate)=request_current(tx,state,channel,pid,request)?;
    let authorization=authorization(&projection.authority_identity,channel,request);
    let authorization_sha256=sha(&canonical(&authorization));let mut committed=Vec::new();
    for item in &request.items{
        let prior:Option<(String,String)>=tx.query_row("SELECT target_sha256,receipt_json FROM pq_content_migrations WHERE server_id=?1 AND channel_id=?2 AND object_kind=?3 AND object_id=?4 AND source_sha256=?5",
            params![state.server_id,channel,item.object_kind,item.object_id,item.source_sha256],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((target,raw))=prior{
            let receipt:Value=serde_json::from_str(&raw).map_err(mapped)?;
            if target!=item.target_sha256||receipt["item"]!=serde_json::to_value(item).map_err(mapped)?{return Err(denied("migration source already has another committed target"));}
            committed.push(item_tuple(item));continue;
        }
        let provenance=if item.object_kind=="attachment"{attachments::commit(tx,state,channel,pid,item)?}
            else{
                let(id,pointer)=parse_id(&item.object_id)?;let mut container=load(tx,state,channel,&item.object_kind,id)?;
                let body=container.body.pointer(&pointer).and_then(Value::as_str).ok_or_else(||denied("retained source body is absent"))?;
                if !legacy(body)||sha(body.as_bytes())!=item.source_sha256{return Err(denied("retained source changed before migration CAS"));}
                *container.body.pointer_mut(&pointer).ok_or_else(||denied("retained source pointer changed"))?=Value::String(item.target_body.clone());
                save_container(tx,state,channel,&container)?;
                container.provenance
            };
        let receipt=json!({"version":3,"authority_identity":projection.authority_identity,"channel_id":channel,
            "authorization_sha256":authorization_sha256,"item":item,"provenance":provenance,
            "certificate":certificate,"request":authorization});
        tx.execute("INSERT INTO pq_content_migrations(server_id,channel_id,object_kind,object_id,source_sha256,target_sha256,target_epoch,authorization_sha256,target_body_sha256,request_json,receipt_json,source_message_id) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![state.server_id,channel,item.object_kind,item.object_id,item.source_sha256,item.target_sha256,item.target_epoch,authorization_sha256,
                sha(item.target_body.as_bytes()),serde_json::to_string(&authorization).map_err(mapped)?,serde_json::to_string(&receipt).map_err(mapped)?,provenance["message_id"].as_str()])?;
        if authority::binding(tx,state,channel).is_ok(){
            let event=authority::append_event(tx,state,channel,authority::EventKind::ContentMigrated,
                json!({"migration":receipt,"message":{"message_id":provenance["message_id"]}})).map_err(mapped)?;
            if item.object_kind=="attachment"{attachments::publish(tx,state,&event,item,&provenance,pid,&request.device_id)?;}
            if item.object_kind=="authority"{let(id,_)=parse_id(&item.object_id)?;
                tx.execute("UPDATE channel_authority_events SET removal_event_seq=COALESCE(removal_event_seq,?4) WHERE server_id=?1 AND channel_id=?2 AND event_seq=?3 AND removed_reason='post_quantum_migration'",
                    params![state.server_id,channel,id,event.header.seq])?;
            }
        }
        committed.push(item_tuple(item));
    }
    Ok(json!({"version":3,"purpose":PURPOSE,"authority_identity":projection.authority_identity,"channel_id":channel,"committed":committed}))
}
pub(crate) fn fresh_receipt(state:&AppState,receipt:Value)->Result<Value,E2eError>{
    let issued=native::now().map_err(mapped)?;let request=&receipt["request"];let item=&receipt["item"];let certificate=&receipt["certificate"];
    let expires=native::current(state).map_err(mapped)?.with_current(|lease|{
        lease.require_purpose("annex-channel-authority")?;Ok((issued+30).min(lease.checkpoint().expires_at))
    }).map_err(mapped)?;
    let public=json!({"version":3,"purpose":"annex-content-migration-receipt","authority_identity":receipt["authority_identity"],
        "channel_id":receipt["channel_id"],"request_sha256":sha(&canonical(request)),"item_sha256":sha(&canonical(item)),
        "certificate_sha256":sha(&canonical(certificate)),"receipt_sha256":sha(&canonical(&receipt)),
        "issued_at":issued,"expires_at":expires});
    let token=crate::federation_authority::sign(state,"annex-channel-authority",&canonical(&public)).map_err(mapped)?;
    Ok(json!({"request":request,"item":item,"certificate":certificate,"receipt":receipt,"current_attestation":{"statement":public,"authority":token}}))
}
pub(crate) fn migration_receipt(conn:&Connection,state:&AppState,channel:&str,kind:&str,id:&str,source:&str)->Result<Option<Value>,E2eError>{
    let raw:Option<String>=conn.query_row("SELECT receipt_json FROM pq_content_migrations WHERE server_id=?1 AND channel_id=?2 AND object_kind=?3 AND object_id=?4 AND source_sha256=?5",
        params![state.server_id,channel,kind,id,source],|r|r.get(0)).optional()?;
    raw.map(|raw|serde_json::from_str(&raw).map_err(mapped)).transpose()
}

const CENSUS_KINDS:[&str;8]=["authority","edit","message","outbox","capsule_current","capsule_legacy","capsule_v1","attachment"];
fn old_capsules(value:&Value,pointer:&str,depth:usize,out:&mut Vec<(String,String)>)->Result<(),E2eError>{
    old_capsules_scoped(value,pointer,depth,false,out)
}
fn old_capsules_scoped(value:&Value,pointer:&str,depth:usize,legacy_key:bool,out:&mut Vec<(String,String)>)->Result<(),E2eError>{
    if depth>24||out.len()>4096{return Err(bad("retained capsule nesting exceeds migration bounds"));}
    match value{
        Value::Array(values)=>for(index,value)in values.iter().enumerate(){old_capsules_scoped(value,&format!("{pointer}/{index}"),depth+1,legacy_key,out)?;},
        Value::Object(values)=>{let legacy_key=legacy_key||matches!(values.get("table").and_then(Value::as_str),Some("channel_key_wraps"|"channel_legacy_device_wraps"))
            ||values.get("operation").and_then(Value::as_str)==Some("admit_legacy");
          for(key,value)in values{
            let next=format!("{pointer}/{}",key.replace('~',"~0").replace('/',"~1"));
            if key=="wrapped_key_b64"{
                if let Some(bytes)=value.as_str(){
                    if bytes.len()>65536{return Err(bad("retained capsule exceeds its bound"));}
                    let raw=STANDARD.decode(bytes).map_err(mapped)?;
                    if STANDARD.encode(&raw)!=bytes{return Err(denied("retained capsule encoding changed"));}
                    if legacy_key||!raw.starts_with(b"ANXWRP3\0"){out.push((next,sha(bytes.as_bytes())));}
                }
            }else{old_capsules_scoped(value,&next,depth+1,legacy_key,out)?;}
        }},
        _=>{}
    }Ok(())
}
fn census_ids(conn:&Connection,state:&AppState,channel:&str,kind:&str,after:i64)->Result<Vec<i64>,E2eError>{
    if KINDS.contains(&kind){return rows(conn,state,channel,kind,after.saturating_add(1),64);}
    let sql=match kind{
        "capsule_current"=>"SELECT rowid FROM channel_device_key_wraps WHERE server_id=?1 AND channel_id=?2 AND crypto_version=2 AND rowid>?3 ORDER BY rowid LIMIT 64",
        "capsule_legacy"=>"SELECT rowid FROM channel_legacy_device_wraps WHERE server_id=?1 AND channel_id=?2 AND rowid>?3 ORDER BY rowid LIMIT 64",
        "capsule_v1"=>"SELECT rowid FROM channel_key_wraps WHERE server_id=?1 AND channel_id=?2 AND rowid>?3 ORDER BY rowid LIMIT 64",
        "attachment"=>"SELECT rowid FROM uploads WHERE server_id=?1 AND channel_id=?2 AND encrypted=1 AND crypto_version=1 AND rowid>?3 ORDER BY rowid LIMIT 64",
        _=>return Err(bad("invalid migration census phase")),
    };
    let mut stmt=conn.prepare(sql)?;
    let values=stmt.query_map(params![state.server_id,channel,after],|r|r.get(0))?.collect::<Result<Vec<_>,_>>()?;Ok(values)
}
fn capsule_table(kind:&str)->Result<&'static str,E2eError>{
    match kind{"capsule_current"=>Ok("channel_device_key_wraps"),"capsule_legacy"=>Ok("channel_legacy_device_wraps"),"capsule_v1"=>Ok("channel_key_wraps"),_=>Err(bad("invalid retained capsule kind"))}
}
fn capsule_value(conn:&Connection,state:&AppState,channel:&str,kind:&str,id:i64)->Result<String,E2eError>{
    let table=capsule_table(kind)?;
    conn.query_row(&format!("SELECT wrapped_key_b64 FROM {table} WHERE server_id=?1 AND channel_id=?2 AND rowid=?3"),
        params![state.server_id,channel,id],|r|r.get(0)).map_err(E2eError::from)
}
fn generation(conn:&Connection,state:&AppState,channel:&str)->Result<i64,E2eError>{
    conn.query_row("SELECT COALESCE((SELECT generation FROM pq_content_generation WHERE server_id=?1 AND channel_id=?2),0)",
        params![state.server_id,channel],|r|r.get(0)).map_err(E2eError::from)
}
#[derive(Clone)]
struct Inventory{digest:String,remaining:i64,capsules:i64,pending:bool,cleanup:i64}
fn inventory(tx:&Transaction<'_>,state:&AppState,channel:&str)->Result<Inventory,E2eError>{
    let current=generation(tx,state,channel)?;
    let prior:Option<(i64,i64,i64,bool)>=tx.query_row("SELECT generation,phase,row_cursor,complete FROM pq_content_census WHERE server_id=?1 AND channel_id=?2",
        params![state.server_id,channel],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    let prior=match prior{Some((g,p,a,c))=>Some((g,usize::try_from(p).map_err(mapped)?,a,c)),None=>None};
    let (mut phase,mut after,mut complete)=match prior{
        Some((same,phase,after,complete))if same==current=>(phase,after,complete),
        _=>{
            tx.execute("DELETE FROM pq_content_census_rows WHERE server_id=?1 AND channel_id=?2",params![state.server_id,channel])?;
            tx.execute("INSERT INTO pq_content_census(server_id,channel_id,generation,phase,row_cursor,complete) VALUES(?1,?2,?3,0,0,0) ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=excluded.generation,phase=0,row_cursor=0,complete=0",
                params![state.server_id,channel,current])?;(0,0,false)
        }
    };
    if phase>CENSUS_KINDS.len(){return Err(denied("retained census phase is invalid"));}
    let mut work=0usize;let mut read_bytes=0usize;
    while !complete&&work<64&&read_bytes<MAX_REQUEST_BYTES{
        if phase==CENSUS_KINDS.len(){complete=true;break;}
        let kind=CENSUS_KINDS[phase];let ids=census_ids(tx,state,channel,kind,after)?;
        if ids.is_empty(){phase+=1;after=0;continue;}
        for id in ids{
            let(source,remaining,capsules)=if KINDS.contains(&kind){
                let object=load(tx,state,channel,kind,id)?;let bytes=canonical(&object.body);read_bytes=read_bytes.saturating_add(bytes.len());
                let mut bodies=Vec::new();body_strings(&object.body,"",0,&mut bodies)?;
                let mut capsules=Vec::new();old_capsules(&object.body,"",0,&mut capsules)?;
                (sha(&bytes),bodies.len() as i64,capsules)
            }else if kind=="attachment"{
                let value:Value=tx.query_row("SELECT upload_id,storage_path,size_bytes,ciphertext_sha256,lifecycle FROM uploads WHERE server_id=?1 AND channel_id=?2 AND rowid=?3",
                    params![state.server_id,channel,id],|r|Ok(json!([r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,i64>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,String>(4)?])))?;
                (sha(&canonical(&value)),1,Vec::new())
            }else{
                let bytes=capsule_value(tx,state,channel,kind,id)?;
                if bytes.len()>65536{return Err(denied("retained key capsule exceeds its bound"));}
                (sha(bytes.as_bytes()),0,vec![(String::new(),sha(bytes.as_bytes()))])
            };
            tx.execute("INSERT OR REPLACE INTO pq_content_census_rows(server_id,channel_id,object_kind,object_row,source_sha256,remaining,capsule_count,capsules_json) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![state.server_id,channel,kind,id,source,remaining,i64::try_from(capsules.len()).map_err(mapped)?,serde_json::to_string(&capsules).map_err(mapped)?])?;
            after=id;work+=1;if work>=64||read_bytes>=MAX_REQUEST_BYTES{break;}
        }
    }
    if phase==CENSUS_KINDS.len(){complete=true;}
    tx.execute("UPDATE pq_content_census SET phase=?3,row_cursor=?4,complete=?5 WHERE server_id=?1 AND channel_id=?2",
        params![state.server_id,channel,i64::try_from(phase).map_err(mapped)?,after,complete])?;
    let (remaining,capsules):(i64,i64)=tx.query_row("SELECT COALESCE(SUM(remaining),0),COALESCE(SUM(capsule_count),0) FROM pq_content_census_rows WHERE server_id=?1 AND channel_id=?2",
        params![state.server_id,channel],|r|Ok((r.get(0)?,r.get(1)?)))?;
    let cleanup:i64=tx.query_row("SELECT COUNT(*) FROM pq_migration_cleanup WHERE server_id=?1 AND channel_id=?2",params![state.server_id,channel],|r|r.get(0))?;
    let mut hash=Sha256::new();hash.update(b"annex-content-census-v3\0");hash.update(canonical(&json!([state.server_id,channel,current,complete])));
    let mut stmt=tx.prepare("SELECT object_kind,object_row,source_sha256,remaining,capsule_count FROM pq_content_census_rows WHERE server_id=?1 AND channel_id=?2 ORDER BY object_kind,object_row")?;
    let mut values=stmt.query(params![state.server_id,channel])?;
    while let Some(row)=values.next()?{
        let bytes=canonical(&json!([row.get::<_,String>(0)?,row.get::<_,i64>(1)?,row.get::<_,String>(2)?,row.get::<_,i64>(3)?,row.get::<_,i64>(4)?]));
        hash.update((bytes.len() as u64).to_be_bytes());hash.update(bytes);
    }
    Ok(Inventory{digest:hex::encode(hash.finalize()),remaining,capsules,pending:!complete,cleanup})
}
fn inventory_response(identity:&str,channel:&str,projection:&manifest::ManifestProjection,certificate:&device_certificates::DeviceCertificate,value:&Inventory)->Value{
    json!({"version":3,"purpose":PURPOSE,"authority_identity":identity,"channel_id":channel,"manifest_seq":projection.head_seq,
        "manifest_hash":projection.head_hash,"trust_epoch":certificate.trust_epoch,"inventory_sha256":value.digest,
        "remaining":value.remaining,"remaining_capsules":value.capsules,"inventory_pending":value.pending,
        "cleanup_pending":value.cleanup>0,"complete":!value.pending&&value.remaining==0&&value.capsules==0&&value.cleanup==0})
}
fn cleanup_files(tx:&Transaction<'_>,state:&AppState,channel:&str)->Result<(),E2eError>{
    let mut stmt=tx.prepare("SELECT relative_path FROM pq_migration_cleanup WHERE server_id=?1 AND channel_id=?2 ORDER BY relative_path LIMIT 32")?;
    let paths=stmt.query_map(params![state.server_id,channel],|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>,_>>()?;
    for relative in paths{
        let live:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM uploads WHERE server_id=?1 AND (storage_path=?2 OR staging_path=?2))",
            params![state.server_id,relative],|r|r.get(0))?;
        if live{return Err(denied("cleanup cannot remove a currently published attachment"));}
        let path=super::upload_service::confined_path(std::path::Path::new(&state.upload_dir),&relative,false).map_err(mapped)?;
        match std::fs::remove_file(&path){
            Ok(())=>{},
            Err(error)if error.kind()==std::io::ErrorKind::NotFound=>{},
            Err(_)=>continue,
        }
        tx.execute("DELETE FROM upload_deletion_queue WHERE server_id=?1 AND relative_path=?2",params![state.server_id,relative])?;
        tx.execute("DELETE FROM pq_migration_cleanup WHERE server_id=?1 AND channel_id=?2 AND relative_path=?3",params![state.server_id,channel,relative])?;
    }Ok(())
}
fn retire_capsules(tx:&Transaction<'_>,state:&AppState,channel:&str)->Result<Vec<Value>,E2eError>{
    let mut stmt=tx.prepare("SELECT object_kind,object_row,source_sha256,capsules_json FROM pq_content_census_rows WHERE server_id=?1 AND channel_id=?2 AND capsule_count>0 ORDER BY object_kind,object_row LIMIT 32")?;
    let rows=stmt.query_map(params![state.server_id,channel],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?)))?.collect::<Result<Vec<_>,_>>()?;
    let mut retired=Vec::new();
    for(kind,id,source,raw)in rows{
        let capsules:Vec<(String,String)>=serde_json::from_str(&raw).map_err(mapped)?;
        if capsules.len()>4096{return Err(denied("retained capsule inventory exceeds its bound"));}
        let context=if KINDS.contains(&kind.as_str()){
            let mut container=load(tx,state,channel,&kind,id)?;
            if sha(&canonical(&container.body))!=source{return Err(denied("retained capsule source changed"));}
            for(pointer,digest)in &capsules{
                let value=container.body.pointer_mut(pointer).ok_or_else(||denied("retained capsule pointer changed"))?;
                if value.as_str().is_none_or(|value|sha(value.as_bytes())!=*digest){return Err(denied("retained capsule content changed"));}
                *value=Value::Null;
            }
            save_container(tx,state,channel,&container)?;
            Value::Null
        }else{
            if sha(capsule_value(tx,state,channel,&kind,id)?.as_bytes())!=source{return Err(denied("retained wrapped key changed"));}
            let table=capsule_table(&kind)?;
            let sql=if kind=="capsule_v1"{format!("SELECT key_epoch,recipient_pseudonym_id,NULL,NULL FROM {table} WHERE server_id=?1 AND channel_id=?2 AND rowid=?3")}
                else{format!("SELECT epoch,recipient_pseudonym_id,recipient_device_id,key_id FROM {table} WHERE server_id=?1 AND channel_id=?2 AND rowid=?3")};
            let context:Value=tx.query_row(&sql,params![state.server_id,channel,id],|r|Ok(json!({"epoch":r.get::<_,i64>(0)?,"recipient_pseudonym_id":r.get::<_,String>(1)?,"recipient_device_id":r.get::<_,Option<String>>(2)?,"key_id":r.get::<_,Option<String>>(3)?})))?;
            tx.execute(&format!("DELETE FROM {table} WHERE server_id=?1 AND channel_id=?2 AND rowid=?3"),params![state.server_id,channel,id])?;
            context
        };
        retired.push(json!({"object_kind":kind,"object_row":id,"source_sha256":source,"capsules":capsules,"context":context}));
    }Ok(retired)
}
fn finish(tx:&Transaction<'_>,state:&AppState,channel:&str,pid:&str,query:&FinishQuery,request:Option<&FinishRequest>)->Result<Value,E2eError>{
    if query.purpose!=PURPOSE{return Err(bad("explicit migration completion purpose is required"));}
    let (projection,certificate)=current_device(tx,state,channel,pid,&query.device_id,true)?;
    // Expired messages follow the existing authority removal journal. No
    // expired ciphertext is presented as a current archival restoration.
    tx.execute("DELETE FROM messages WHERE server_id=?1 AND channel_id=?2 AND id IN(SELECT id FROM messages WHERE server_id=?1 AND channel_id=?2 AND expires_at IS NOT NULL AND (datetime(expires_at) IS NULL OR datetime(expires_at)<=datetime('now')) ORDER BY id LIMIT 32)",params![state.server_id,channel])?;
    authority::drain_pending_removals(tx,state,channel).map_err(mapped)?;
    attachments::cleanup(tx,state,channel)?;
    cleanup_files(tx,state,channel)?;
    let prior=inventory(tx,state,channel)?;
    let mut response=inventory_response(&projection.authority_identity,channel,&projection,&certificate,&prior);
    let Some(request)=request else{return Ok(response)};
    if request.version!=3||request.purpose!=PURPOSE||request.device_id!=query.device_id||request.certificate_sha256!=device_certificates::certificate_digest(&certificate)
        ||request.trust_epoch!=certificate.trust_epoch||request.manifest_seq!=projection.head_seq||request.manifest_hash!=projection.head_hash
        ||!e2e::lower_hex(&request.inventory_sha256){return Err(denied("migration completion signer or manifest changed"));}
    verify_device(&certificate,&request.signature_hex,&request.ml_dsa87_signature_hex,&finish_signing_input(&projection.authority_identity,channel,request))?;
    e2e::require_migration_epoch(tx,state,channel,pid,request.target_epoch,&request.target_key_id)?;
    if prior.pending||prior.digest!=request.inventory_sha256{
        response["refresh_required"]=json!(true);return Ok(response);
    }
    if prior.remaining!=0{return Ok(response);}
    let retired=retire_capsules(tx,state,channel)?;
    if !retired.is_empty(){
        let receipt=json!({"version":3,"purpose":PURPOSE,"authority_identity":projection.authority_identity,"channel_id":channel,
            "request":request,"certificate":certificate,"inventory_sha256":prior.digest,"retired":retired});
        tx.execute("INSERT OR IGNORE INTO pq_content_retirements(server_id,channel_id,inventory_sha256,request_json,receipt_json) VALUES(?1,?2,?3,?4,?5)",
            params![state.server_id,channel,prior.digest,serde_json::to_string(request).map_err(mapped)?,serde_json::to_string(&receipt).map_err(mapped)?])?;
        let event=authority::append_event(tx,state,channel,authority::EventKind::KeysRetired,json!({"retirement":receipt})).map_err(mapped)?;
        for retired in &retired{if retired["object_kind"]=="authority"{
            tx.execute("UPDATE channel_authority_events SET removal_event_seq=COALESCE(removal_event_seq,?4) WHERE server_id=?1 AND channel_id=?2 AND event_seq=?3 AND removed_reason='post_quantum_migration'",
                params![state.server_id,channel,retired["object_row"].as_i64(),event.header.seq])?;
        }}
        response["complete"]=json!(false);response["refresh_required"]=json!(true);response["retired_objects"]=json!(retired.len());
    }
    // Remaining rows and physical cleanup are authoritative. A successful
    // authorization is never reported as completion of unfinished disk work.
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedAuthorization{
    version:u8,purpose:String,authority_identity:String,channel_id:String,manifest_seq:i64,manifest_hash:String,trust_epoch:u64,
    device_id:String,certificate_sha256:String,tuples:Vec<Value>,signature_hex:String,ml_dsa87_signature_hex:String,
}
fn retained_certificate(tx:&Transaction<'_>,state:&AppState,event:&authority::AuthorityEvent,certificate:&device_certificates::DeviceCertificate)
    ->Result<Option<crate::authority_history::HistoricalRecord>,E2eError>{
    let history=crate::authority_history::for_record(state,&authority::EventRecord::Present(event.clone())).map_err(mapped)?;
    if let Some(history)=&history{
        device_certificates::verify_historical_certificate_proof(tx,state,certificate,&certificate.pseudonym_id,history)?;
    }else{device_certificates::verify_published_certificate(tx,state,certificate,&certificate.pseudonym_id)?;}
    Ok(history)
}
fn retained_policy(tx:&Transaction<'_>,state:&AppState,event:&authority::AuthorityEvent,certificate:&device_certificates::DeviceCertificate,
    sequence:i64,hash:&str,history:Option<&crate::authority_history::HistoricalRecord>)->Result<(),E2eError>{
    let projection=manifest::projection(tx,state,&event.header.channel_id)?.ok_or_else(||denied("retained migration manifest is absent"))?;
    if projection.authority_identity!=event.header.authority_identity||projection.head_seq!=sequence||projection.head_hash!=hash
        ||!projection.moderator(&certificate.pseudonym_id)||projection.admitted(&certificate.pseudonym_id,&certificate.device_id).is_none(){
        return Err(denied("retained migration did not have its exact moderator manifest"));
    }
    if let Some(history)=history{history.check_current(state).map_err(mapped)?;}Ok(())
}
fn store_retained_receipt(tx:&Transaction<'_>,state:&AppState,event:&authority::AuthorityEvent,receipt:&Value,item:&Item)->Result<(),E2eError>{
    let authorization=&receipt["request"];let digest=sha(&canonical(authorization));
    if receipt["authorization_sha256"]!=digest{return Err(denied("retained migration authorization digest changed"));}
    let old:Option<String>=tx.query_row("SELECT receipt_json FROM pq_content_migrations WHERE server_id=?1 AND channel_id=?2 AND object_kind=?3 AND object_id=?4 AND source_sha256=?5",
        params![state.server_id,event.header.channel_id,item.object_kind,item.object_id,item.source_sha256],|r|r.get(0)).optional()?;
    let encoded=serde_json::to_string(receipt).map_err(mapped)?;
    if let Some(old)=old{
        if canonical(&serde_json::from_str(&old).map_err(mapped)?)!=canonical(receipt){return Err(denied("retained migration receipt fork"));}return Ok(());
    }
    tx.execute("INSERT INTO pq_content_migrations(server_id,channel_id,object_kind,object_id,source_sha256,target_sha256,target_epoch,authorization_sha256,target_body_sha256,request_json,receipt_json,source_message_id) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        params![state.server_id,event.header.channel_id,item.object_kind,item.object_id,item.source_sha256,item.target_sha256,item.target_epoch,digest,sha(item.target_body.as_bytes()),
            serde_json::to_string(authorization).map_err(mapped)?,encoded,receipt["provenance"]["message_id"].as_str()])?;Ok(())
}
fn message_target(tx:&Transaction<'_>,state:&AppState,channel:&str,item:&Item,provenance:&Value)->Result<(),E2eError>{
    let metadata=if item.object_kind=="authority"{&provenance["message_metadata"]}else{provenance};
    let Some(id)=metadata["message_id"].as_str().or_else(||provenance["message_id"].as_str())else{return Ok(())};
    if id.is_empty()||id.len()>128{return Err(denied("retained migration message identity is invalid"));}
    let prior:Option<(String,Option<String>)>=tx.query_row("SELECT content,deleted_at FROM messages WHERE server_id=?1 AND channel_id=?2 AND message_id=?3",
        params![state.server_id,channel,id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    if let Some((stored,deleted))=prior{
        if deleted.is_some(){return Ok(());}
        let clear=decrypted(state,&stored)?;
        if sha(clear.as_bytes())==item.target_sha256{return Ok(());}
        if sha(clear.as_bytes())==item.source_sha256{
            let encrypted=state.message_cipher().encrypt(&item.target_body).map_err(mapped)?;
            tx.execute("UPDATE messages SET content=?4 WHERE server_id=?1 AND channel_id=?2 AND message_id=?3",params![state.server_id,channel,id,encrypted])?;
        }
        // An earlier authority-archive body can differ from the later live edit.
        // Its independently retained replacement is still preserved below.
        return Ok(());
    }
    let sender=metadata["sender_pseudonym"].as_str().ok_or_else(||denied("retained migration author provenance is absent"))?;
    let created=metadata["created_at"].as_str().ok_or_else(||denied("retained migration authorship time is absent"))?;
    let expires=metadata["expires_at"].as_str();let deleted=metadata["deleted_at"].as_str();
    let valid:bool=tx.query_row("SELECT datetime(?1) IS NOT NULL AND (?2 IS NULL OR datetime(?2)>datetime('now')) AND ?3 IS NULL",
        params![created,expires,deleted],|r|r.get(0))?;
    if !valid{return Ok(());}
    let stored=state.message_cipher().encrypt(&item.target_body).map_err(mapped)?;
    tx.execute("INSERT INTO messages(server_id,channel_id,message_id,sender_pseudonym,content,reply_to_message_id,created_at,expires_at,edited_at,deleted_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,NULL)",
        params![state.server_id,channel,id,sender,stored,metadata["reply_to_message_id"].as_str(),created,expires,metadata["edited_at"].as_str()])?;Ok(())
}
/// Replayed only inside an authenticated current head/batch capability or a
/// current authority operation. Old certificate mathematics cannot admit a new
/// migration write; the typed history identifies this exact accepted record.
pub(crate) fn materialize(tx:&Transaction<'_>,state:&AppState,event:&authority::AuthorityEvent,fetch_member:&str,fetch_device:&str)->Result<(),authority::AuthorityError>{
    let receipt=&event.payload["migration"];
    if receipt["version"]!=3||receipt["authority_identity"]!=event.header.authority_identity||receipt["channel_id"]!=event.header.channel_id
        ||canonical(receipt).len()>MAX_REQUEST_BYTES+128*1024{return Err(denied("retained migration receipt scope or size is invalid").into());}
    let item:Item=serde_json::from_value(receipt["item"].clone()).map_err(mapped)?;
    let request:RetainedAuthorization=serde_json::from_value(receipt["request"].clone()).map_err(mapped)?;
    let certificate:device_certificates::DeviceCertificate=serde_json::from_value(receipt["certificate"].clone()).map_err(mapped)?;
    if request.version!=3||request.purpose!=PURPOSE||request.authority_identity!=event.header.authority_identity||request.channel_id!=event.header.channel_id
        ||request.device_id!=certificate.device_id||request.certificate_sha256!=device_certificates::certificate_digest(&certificate)
        ||request.trust_epoch!=certificate.trust_epoch||request.tuples.is_empty()||request.tuples.len()>MAX_ITEMS
        ||!request.tuples.contains(&item_tuple(&item))||!e2e::lower_hex(&item.source_sha256)||!e2e::lower_hex(&item.target_sha256){
        return Err(denied("retained migration did not bind its exact issued device and item").into());
    }
    let history=retained_certificate(tx,state,event,&certificate)?;
    retained_policy(tx,state,event,&certificate,request.manifest_seq,&request.manifest_hash,history.as_ref())?;
    let input=canonical(&json!(["annex-content-migration-v3",3,request.authority_identity,request.channel_id,request.manifest_seq,request.manifest_hash,
        request.trust_epoch,request.device_id,request.certificate_sha256,request.tuples]));
    verify_device(&certificate,&request.signature_hex,&request.ml_dsa87_signature_hex,&input)?;
    let channel=&event.header.channel_id;
    // The immutable receipt is staged in this same transaction before any
    // replica-cache reinstatement. The upload reservation trigger can then
    // require the exact accepted migration rather than reusing an old UUID.
    store_retained_receipt(tx,state,event,receipt,&item)?;
    if item.object_kind=="attachment"{
        attachments::materialize(tx,state,event,&item,&receipt["provenance"],fetch_member,fetch_device)?;
    }else{
        if !KINDS.contains(&item.object_kind.as_str())||sha(item.target_body.as_bytes())!=item.target_sha256
            ||e2e::parse_message_body(&item.target_body)?!=(item.target_epoch,item.target_key_id.clone()){return Err(bad("retained migration target body changed").into());}
        let (_,pointer)=parse_id(&item.object_id)?;
        if item.object_kind=="message"||item.object_kind=="authority"&&matches!(pointer.as_str(),"/message/content"|"/message/body"){
            message_target(tx,state,channel,&item,&receipt["provenance"])?;
        }else if item.object_kind=="edit"{
            let provenance=&receipt["provenance"];let id=provenance["message_id"].as_str().ok_or_else(||denied("retained edit parent is absent"))?;
            let edited=provenance["edited_at"].as_str().ok_or_else(||denied("retained edit time is absent"))?;
            let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM messages WHERE server_id=?1 AND channel_id=?2 AND message_id=?3 AND deleted_at IS NULL AND (expires_at IS NULL OR datetime(expires_at)>datetime('now')))",
                params![state.server_id,channel,id],|r|r.get(0))?;
            if exists{
                let mut stmt=tx.prepare("SELECT id,old_content FROM message_edits WHERE message_id=?1 AND edited_at=?2 ORDER BY id LIMIT 128")?;
                let edits=stmt.query_map(params![id,edited],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?)))?.collect::<Result<Vec<_>,_>>()?;
                let mut matched=false;
                for(row,old)in edits{
                    let hash=sha(decrypted(state,&old)?.as_bytes());
                    if hash==item.target_sha256{matched=true;break;}
                    if hash==item.source_sha256{
                        tx.execute("UPDATE message_edits SET old_content=?2 WHERE id=?1",params![row,state.message_cipher().encrypt(&item.target_body).map_err(mapped)?])?;
                        matched=true;break;
                    }
                }
                if !matched{tx.execute("INSERT INTO message_edits(message_id,old_content,edited_at) VALUES(?1,?2,?3)",
                    params![id,state.message_cipher().encrypt(&item.target_body).map_err(mapped)?,edited])?;}
            }
        }
        // Current replacement ciphertext and source provenance remain retained
        // in the signed receipt even if its old container was already removed.
    }
    if let Some(history)=history{history.check_current(state).map_err(mapped)?;}Ok(())
}
pub(crate) fn materialize_retirement(tx:&Transaction<'_>,state:&AppState,event:&authority::AuthorityEvent)->Result<(),authority::AuthorityError>{
    let value=&event.payload["retirement"];
    if value["version"]!=3||value["purpose"]!=PURPOSE||value["authority_identity"]!=event.header.authority_identity||value["channel_id"]!=event.header.channel_id{
        return Err(denied("retained capsule retirement scope changed").into());
    }
    let request:FinishRequest=serde_json::from_value(value["request"].clone()).map_err(mapped)?;
    let certificate:device_certificates::DeviceCertificate=serde_json::from_value(value["certificate"].clone()).map_err(mapped)?;
    if request.version!=3||request.purpose!=PURPOSE||request.device_id!=certificate.device_id||request.certificate_sha256!=device_certificates::certificate_digest(&certificate)
        ||request.trust_epoch!=certificate.trust_epoch||value["inventory_sha256"]!=request.inventory_sha256{
        return Err(denied("retained retirement signer changed").into());
    }
    let history=retained_certificate(tx,state,event,&certificate)?;
    retained_policy(tx,state,event,&certificate,request.manifest_seq,&request.manifest_hash,history.as_ref())?;
    verify_device(&certificate,&request.signature_hex,&request.ml_dsa87_signature_hex,&finish_signing_input(&event.header.authority_identity,&event.header.channel_id,&request))?;
    let retired=value["retired"].as_array().filter(|v|v.len()<=32).ok_or_else(||denied("retirement batch exceeds its bound"))?;
    for record in retired{
        let kind=record["object_kind"].as_str().ok_or_else(||bad("retirement kind absent"))?;
        if kind.starts_with("capsule_"){
            let table=capsule_table(kind)?;let context=&record["context"];
            let epoch=context["epoch"].as_i64().ok_or_else(||bad("retirement epoch absent"))?;
            let pid=context["recipient_pseudonym_id"].as_str().ok_or_else(||bad("retirement recipient absent"))?;
            let sql=if kind=="capsule_v1"{format!("SELECT rowid,wrapped_key_b64 FROM {table} WHERE server_id=?1 AND channel_id=?2 AND key_epoch=?3 AND recipient_pseudonym_id=?4")}
                else{format!("SELECT rowid,wrapped_key_b64 FROM {table} WHERE server_id=?1 AND channel_id=?2 AND epoch=?3 AND recipient_pseudonym_id=?4 AND recipient_device_id=?5 AND key_id=?6")};
            let row:Option<(i64,String)>=if kind=="capsule_v1"{tx.query_row(&sql,params![state.server_id,event.header.channel_id,epoch,pid],|r|Ok((r.get(0)?,r.get(1)?))).optional()?}
                else{tx.query_row(&sql,params![state.server_id,event.header.channel_id,epoch,pid,context["recipient_device_id"].as_str(),context["key_id"].as_str()],|r|Ok((r.get(0)?,r.get(1)?))).optional()?};
            if let Some((id,bytes))=row{
                if record["source_sha256"]!=sha(bytes.as_bytes()){return Err(denied("retired replica capsule changed").into());}
                tx.execute(&format!("DELETE FROM {table} WHERE server_id=?1 AND channel_id=?2 AND rowid=?3"),params![state.server_id,event.header.channel_id,id])?;
            }
        }else if kind=="authority"{
            let id=record["object_row"].as_i64().ok_or_else(||bad("retired authority row absent"))?;
            let present:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM channel_authority_events WHERE server_id=?1 AND channel_id=?2 AND event_seq=?3 AND payload_json IS NOT NULL)",
                params![state.server_id,event.header.channel_id,id],|r|r.get(0))?;
            if present{
                let mut container=load(tx,state,&event.header.channel_id,kind,id)?;
                if record["source_sha256"]!=sha(&canonical(&container.body)){return Err(denied("retired authority capsule source changed").into());}
                let capsules:Vec<(String,String)>=serde_json::from_value(record["capsules"].clone()).map_err(mapped)?;
                if capsules.len()>4096{return Err(bad("retired capsule count exceeds its bound").into());}
                for(pointer,hash)in capsules{
                    let value=container.body.pointer_mut(&pointer).ok_or_else(||bad("retired capsule pointer absent"))?;
                    if value.as_str().is_none_or(|value|sha(value.as_bytes())!=hash){return Err(denied("retired capsule digest changed").into());}
                    *value=Value::Null;
                }save_container(tx,state,&event.header.channel_id,&container)?;
                tx.execute("UPDATE channel_authority_events SET removal_event_seq=?4 WHERE server_id=?1 AND channel_id=?2 AND event_seq=?3",params![state.server_id,event.header.channel_id,id,event.header.seq])?;
            }
        }else if kind!="outbox"{return Err(bad("retirement kind is invalid").into());}
    }
    tx.execute("INSERT OR IGNORE INTO pq_content_retirements(server_id,channel_id,inventory_sha256,request_json,receipt_json) VALUES(?1,?2,?3,?4,?5)",
        params![state.server_id,event.header.channel_id,request.inventory_sha256,serde_json::to_string(&request).map_err(mapped)?,serde_json::to_string(value).map_err(mapped)?])?;
    if let Some(history)=history{history.check_current(state).map_err(mapped)?;}Ok(())
}



