//! Explicit root-approved replacement of a retained v1 manifest by a v2 genesis.
//! Legacy math is private to the optional migration feature; ordinary reads never invoke it.
use super::{channel_manifest as manifest,e2e_service::{self as e2e,E2eError}};
use crate::{AppState,device_authority as authority,device_certificates};
use annex_pq::custody::HeldFile;
use rusqlite::{params,Connection,OptionalExtension};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,VecDeque},path::PathBuf,sync::{Arc,Mutex,OnceLock}};

#[cfg(feature="legacy-manifest-migration")]
#[path="manifest_legacy.rs"]
mod legacy;

pub const MAX_REQUEST_BYTES:usize=16*1024*1024;
const MAX_ARCHIVE_BYTES:usize=64*1024*1024;
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {pub pseudonym_id:String,pub role:manifest::Role,pub certificates:Vec<device_certificates::DeviceCertificate>}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub legacy_head_seq:i64,pub legacy_head_hash:String,pub legacy_genesis_hash:String,pub legacy_records_sha256:String,
    pub join_policy:manifest::JoinPolicy,pub history_policy:String,pub enabled:bool,pub members:Vec<Member>,
    pub revoked_devices:Vec<(String,String)>,pub trust_epoch:u64,pub issuer_key_id:String,
    pub authority_checkpoint_sha256:String,pub root_signature_hex:String,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {pub version:u8,pub purpose:String,pub event:manifest::SignedManifestEvent}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRequest {pub version:u8,pub purpose:String,pub authority_identity:String,pub channel_id:String,pub operation:Snapshot}
fn request_scope(request:&Request,channel:&str,pid:&str)->Result<(),E2eError>{
    if request.version!=3||request.purpose!="post-quantum-migration"||request.event.channel_id!=channel
        ||request.event.signer_pseudonym_id!=pid||!matches!(request.event.operation,manifest::Operation::MigrateManifest(_))
        ||serde_json::to_vec(request).map_err(map)?.len()>MAX_REQUEST_BYTES{
        return Err(denied("explicit manifest migration request is invalid"));
    }Ok(())
}
fn current_subject(conn:&Connection,state:&AppState,identity:&annex_identity::PlatformIdentity,channel:&str)->Result<(),E2eError>{
    let epoch:Option<i64>=conn.query_row("SELECT token_epoch FROM platform_identities WHERE server_id=?1 AND pseudonym_id=?2 AND active=1",
        params![state.server_id,identity.pseudonym_id],|r|r.get(0)).optional()?;
    if epoch!=Some(identity.token_epoch){return Err(denied("migration session is inactive or revoked"));}
    e2e::require_member(conn,state,channel,&identity.pseudonym_id)
}
fn prepare_event(state:&AppState,event:&manifest::SignedManifestEvent)->Result<(),E2eError>{
    let conn=state.pool.get().map_err(map)?;
    let first:Option<String>=conn.query_row("SELECT event_json FROM channel_manifest_events WHERE server_id=?1 AND channel_id=?2 AND event_seq=1",
        params![state.server_id,event.channel_id],|r|r.get(0)).optional()?;
    if let Some(raw)=first{
        if serde_json::from_str::<Value>(&raw).map_err(map)?["version"]==2{
            let prior:manifest::SignedManifestEvent=serde_json::from_str(&raw).map_err(map)?;
            if prior.event_hash==event.event_hash&&prior.signature_hex==event.signature_hex&&prior.ml_dsa87_signature_hex==event.ml_dsa87_signature_hex{return Ok(());}
            return Err(denied("current manifest already has a different genesis"));
        }
    }
    drop(conn);prepare_legacy(state,&event.channel_id)?;Ok(())
}
/// Only this explicit owner-approved route can request retained classical math.
pub async fn submit(state:Arc<AppState>,identity:annex_identity::PlatformIdentity,channel:String,request:Request)->Result<Value,E2eError>{
    request_scope(&request,&channel,&identity.pseudonym_id)?;
    if let Some(result)=super::channel_replication::maybe_forward(state.clone(),&identity,&channel,
        Some(&request.event.signer_device_id),Some(&request.event.event_hash),
        json!({"kind":"manifest_migration","version":3,"purpose":"post-quantum-migration","event":request.event}))
        .await.map_err(map)?{
        return super::channel_replication::result_value(&state,&channel,&result).map_err(map);
    }
    let pre_state=state.clone();let pre_identity=identity.clone();let pre_channel=channel.clone();let pre_event=request.event.clone();
    crate::federation_application::spawn_blocking(state.clone(),move||{
        crate::federation_authority::with_transaction_result(&pre_state,||{
            let conn=pre_state.pool.get().map_err(map)?;current_subject(&conn,&pre_state,&pre_identity,&pre_channel)
        })?;
        prepare_event(&pre_state,&pre_event)
    }).await.map_err(map)??;
    let working=state.clone();let id=channel.clone();
    let result=crate::federation_application::spawn_transaction(state.clone(),move||{
        let mut conn=working.pool.get().map_err(map)?;
        let tx=conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        current_subject(&tx,&working,&identity,&id)?;
        let value=manifest::append_migration(&tx,&working,&id,&identity.pseudonym_id,&request.event)?;
        super::channel_authority::record_local_manifest(&tx,&working,&id,&identity.pseudonym_id,&request.event,&value).map_err(map)?;
        crate::federation_authority::before_commit(&working).map_err(map)?;tx.commit()?;Ok::<_,E2eError>(value)
    }).await.map_err(map)??;
    if let Err(error)=e2e::notify_channel(state,channel).await{tracing::warn!(%error,"committed migration notification deferred");}
    Ok(result)
}
/// The preview is public lineage for an authenticated member; the original
/// moderator and exact roster are checked again when the signed snapshot commits.
pub async fn preview(state:Arc<AppState>,identity:annex_identity::PlatformIdentity,channel:String,purpose:String)->Result<Value,E2eError>{
    if purpose!="post-quantum-migration"{return Err(denied("explicit migration purpose is required"));}
    let working=state.clone();
    crate::federation_application::spawn_blocking(state,move||{
        crate::federation_authority::with_transaction_result(&working,||{
            let conn=working.pool.get().map_err(map)?;current_subject(&conn,&working,&identity,&channel)?;
            if manifest::authority_identity(&conn,&working,&channel)?!=device_certificates::server_identity(&working){
                return Err(denied("prepare the offline migration on the original channel authority"));
            }Ok::<_,E2eError>(())
        })?;
        let value=prepare_legacy(&working,&channel)?;
        crate::federation_authority::with_transaction_result(&working,||{
            let conn=working.pool.get().map_err(map)?;current_subject(&conn,&working,&identity,&channel)?;Ok::<_,E2eError>(value)
        })
    }).await.map_err(map)?
}
pub(crate) async fn prepare_remote(state:Arc<AppState>,request:&super::channel_authority::SignedRequest)->Result<(),super::channel_authority::AuthorityError>{
    let super::channel_authority::AuthorityOperation::ManifestMigration{version,purpose,event}=serde_json::from_value(request.operation.clone())
        .map_err(|e|super::channel_authority::AuthorityError::BadRequest(e.to_string()))? else{return Ok(())};
    request_scope(&Request{version,purpose,event:(*event).clone()},&request.channel_id,&request.pseudonym_id)?;
    let working=state.clone();let request=request.clone();let event=*event;
    let peer=crate::federation_application::spawn_transaction(state.clone(),move||{
        let mut conn=working.pool.get().map_err(|e|super::channel_authority::AuthorityError::Internal(e.to_string()))?;
        let tx=conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let principal=super::channel_authority::authenticate_request(&tx,&working,&request)?;
        e2e::require_member(&tx,&working,&request.channel_id,&request.pseudonym_id)?;
        if principal.device_id.as_deref()!=Some(event.signer_device_id.as_str()){
            return Err(super::channel_authority::AuthorityError::Forbidden("migration signer differs from admitted device".into()));
        }
        crate::federation_authority::before_commit(&working)?;tx.rollback()?;
        Ok::<_,super::channel_authority::AuthorityError>((principal.peer_id,event))
    }).await.map_err(|e|super::channel_authority::AuthorityError::Internal(e.to_string()))??;
    crate::device_proof_transfer::retain_payload_proofs(state.clone(),peer.0,&serde_json::to_value(&peer.1)
        .map_err(|e|super::channel_authority::AuthorityError::BadRequest(e.to_string()))?).await?;
    let working=state.clone();
    crate::federation_application::spawn_blocking(state,move||prepare_event(&working,&peer.1).map_err(super::channel_authority::AuthorityError::from))
        .await.map_err(|e|super::channel_authority::AuthorityError::Internal(e.to_string()))?
}
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyVerifier {version:u8,verifier_file:PathBuf,verifier_sha256:String}
#[derive(Clone)]
struct Source {records:Vec<(i64,String,String,Option<String>)>,projection:String,sha256:String}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq,PartialOrd,Ord)]
struct Identity {server_identity:String,topic:String,commitment_hex:String,nullifier_hex:String}
#[derive(Clone,Serialize,Deserialize)]
struct PriorMember {pseudonym_id:String,role:manifest::Role,identities:Vec<Identity>}
#[derive(Clone,Serialize,Deserialize)]
struct Prior {
    authority_identity:String,channel_id:String,head_seq:i64,head_hash:String,genesis_hash:String,
    join_policy:manifest::JoinPolicy,history_policy:String,enabled:bool,members:Vec<PriorMember>,revoked_devices:Vec<(String,String)>,
}
static PREPARED:OnceLock<Mutex<VecDeque<(String,String,Prior)>>>=OnceLock::new();
fn denied(message:&str)->E2eError{E2eError::Forbidden(message.into())}
fn map(error:impl std::fmt::Display)->E2eError{denied(&error.to_string())}
fn hash(bytes:&[u8])->String{hex::encode(Sha256::digest(bytes))}
fn canonical(value:&Value)->Vec<u8>{super::channel_authority::canonical_json(value).into_bytes()}
pub fn approval_input(identity:&str,channel:&str,snapshot:&Snapshot)->Vec<u8>{
    canonical(&json!(["annex-channel-manifest-migration-v3",3,manifest::SUITE,identity,channel,
        snapshot.legacy_head_seq,snapshot.legacy_head_hash,snapshot.legacy_genesis_hash,snapshot.legacy_records_sha256,
        {"join_policy":snapshot.join_policy,"history_policy":snapshot.history_policy,"enabled":snapshot.enabled,
         "members":snapshot.members,"revoked_devices":snapshot.revoked_devices},
        snapshot.trust_epoch,snapshot.issuer_key_id,snapshot.authority_checkpoint_sha256]))
}
pub fn validate_shape(identity:&str,channel:&str,snapshot:&Snapshot)->Result<(),E2eError>{
    if !identity.starts_with("annex-server:")||!e2e::lower_hex(&identity[13..])||channel.is_empty()||channel.len()>128
        ||channel.chars().any(char::is_control)||!(1..=e2e::MAX_SAFE_INTEGER).contains(&snapshot.legacy_head_seq)
        ||snapshot.history_policy!="all_members"||snapshot.trust_epoch==0||snapshot.trust_epoch>e2e::MAX_SAFE_INTEGER as u64
        ||snapshot.members.is_empty()||snapshot.members.len()>10_000||snapshot.revoked_devices.len()>100_000
        ||approval_input(identity,channel,snapshot).len()>MAX_REQUEST_BYTES{
        return Err(denied("manifest migration scope or bound is invalid"));
    }
    for digest in [&snapshot.legacy_head_hash,&snapshot.legacy_genesis_hash,&snapshot.legacy_records_sha256,
        &snapshot.issuer_key_id,&snapshot.authority_checkpoint_sha256]{
        if !e2e::lower_hex(digest){return Err(denied("manifest migration digest is not canonical"));}
    }
    let mut previous="";
    for member in &snapshot.members{
        if !e2e::lower_hex(&member.pseudonym_id)||member.pseudonym_id.as_str()<=previous||member.certificates.len()>64{
            return Err(denied("migration roster must be sorted, unique and bounded"));
        }
        previous=&member.pseudonym_id;let mut device="";
        for certificate in &member.certificates{
            if certificate.pseudonym_id!=member.pseudonym_id||certificate.device_id.as_str()<=device
                ||snapshot.revoked_devices.contains(&(member.pseudonym_id.clone(),certificate.device_id.clone())){
                return Err(denied("migration certificate is duplicate, revoked, or belongs to another member"));
            }device=&certificate.device_id;
        }
    }
    if !snapshot.members.iter().any(|m|m.role==manifest::Role::Moderator)
        ||snapshot.revoked_devices.windows(2).any(|v|v[0]>=v[1])
        ||snapshot.revoked_devices.iter().any(|(pid,id)|!e2e::lower_hex(pid)||!e2e::lower_hex(id)){
        return Err(denied("migration moderator or revocation set is invalid"));
    }Ok(())
}
pub fn validate_approval_scope(identity:&str,channel:&str,snapshot:&Snapshot,checkpoint:&authority::DeviceCheckpoint)->Result<(),E2eError>{
    validate_shape(identity,channel,snapshot)?;
    if checkpoint.server_identity!=identity||checkpoint.trust_epoch!=snapshot.trust_epoch
        ||checkpoint.issuer_key_id!=snapshot.issuer_key_id||authority::checkpoint_digest(checkpoint)!=snapshot.authority_checkpoint_sha256
        ||!checkpoint.authorized_purposes.iter().any(|p|p=="annex-channel-authority"){
        return Err(denied("manifest migration names another independently admitted issuer"));
    }Ok(())
}
fn source(conn:&Connection,state:&AppState,channel:&str)->Result<Source,E2eError>{
    let projection:String=conn.query_row("SELECT projection_json FROM channel_manifest_state WHERE server_id=?1 AND channel_id=?2",
        params![state.server_id,channel],|r|r.get(0)).optional()?.ok_or_else(||denied("retained v1 manifest is absent"))?;
    let identity=manifest::authority_identity(conn,state,channel)?;
    let mut records=Vec::new();let mut total=projection.len();
    let mut stmt=conn.prepare("SELECT event_seq,event_hash,event_json,response_json FROM channel_manifest_events WHERE server_id=?1 AND channel_id=?2 ORDER BY event_seq")?;
    let mut rows=stmt.query(params![state.server_id,channel])?;
    while let Some(row)=rows.next()?{
        let record:(i64,String,String,Option<String>)=(row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?);
        total=total.checked_add(record.2.len()+record.3.as_ref().map_or(0,String::len)).ok_or_else(||denied("legacy archive size overflow"))?;
        if records.len()>=100_000||total>MAX_ARCHIVE_BYTES||record.2.len()>256*1024||record.3.as_ref().is_some_and(|v|v.len()>MAX_REQUEST_BYTES){
            return Err(denied("legacy manifest archive exceeds the bounded migration source"));
        }
        records.push(record);
    }
    if records.is_empty(){return Err(denied("legacy manifest history is empty"));}
    let sha256=hash(&canonical(&json!(["annex-legacy-manifest-records-v1",identity,channel,records])));
    Ok(Source{records,projection,sha256})
}
fn verifier()->Result<(HeldFile,HeldFile,LegacyVerifier),E2eError>{
    let path=std::env::var_os("ANNEX_LEGACY_MANIFEST_VERIFIER_CONFIG").ok_or_else(||denied("explicit owner-selected legacy verifier configuration is required"))?;
    let config=HeldFile::open(std::path::Path::new(&path),64*1024,false).map_err(map)?;
    let parsed:LegacyVerifier=serde_json::from_slice(&config.bytes().map_err(map)?).map_err(map)?;
    if parsed.version!=1||!parsed.verifier_file.is_absolute()||!e2e::lower_hex(&parsed.verifier_sha256){return Err(denied("legacy verifier selection is invalid"));}
    let held=HeldFile::open(&parsed.verifier_file,4*1024*1024,false).map_err(map)?;
    if hex::encode(held.sha256().map_err(map)?)!=parsed.verifier_sha256{return Err(denied("legacy verifier differs from its independent owner pin"));}
    Ok((config,held,parsed))
}
#[cfg(feature="legacy-manifest-migration")]
fn reconstruct(source:&Source,verifier_file:&HeldFile)->Result<Prior,E2eError>{
    let raw=verifier_file.bytes().map_err(map)?;
    let key=annex_identity::zk::legacy::parse_verification_key(std::str::from_utf8(&raw).map_err(map)?).map_err(map)?;
    let mut projection=None;let mut identities:BTreeMap<String,Vec<Identity>>=BTreeMap::new();
    for(seq,digest,raw,_)in &source.records{
        let event:legacy::SignedManifestEvent=serde_json::from_str(raw).map_err(map)?;
        if event.seq!=*seq||event.event_hash!=*digest{return Err(denied("legacy event row differs from its retained signed bytes"));}
        let next=legacy::verify_transition(projection.as_ref(),&event,&key)?;
        let value=serde_json::to_value(&next).map_err(map)?;
        for member in value["members"].as_array().ok_or_else(||denied("legacy roster missing"))?{
            let pid=member["pseudonym_id"].as_str().ok_or_else(||denied("legacy member missing"))?.to_string();
            for device in member["devices"].as_array().ok_or_else(||denied("legacy devices missing"))?{
                let c=&device["certificate"];
                let identity=Identity{server_identity:c["server_identity"].as_str().ok_or_else(||denied("legacy issuer missing"))?.into(),
                    topic:c["topic"].as_str().ok_or_else(||denied("legacy topic missing"))?.into(),
                    commitment_hex:c["commitment_hex"].as_str().ok_or_else(||denied("legacy commitment missing"))?.into(),
                    nullifier_hex:c["nullifier_hex"].as_str().ok_or_else(||denied("legacy nullifier missing"))?.into()};
                let list=identities.entry(pid.clone()).or_default();if !list.contains(&identity){list.push(identity);}
            }
        }
        projection=Some(next);
    }
    let projection=projection.ok_or_else(||denied("legacy history is empty"))?;
    let rebuilt=serde_json::to_value(&projection).map_err(map)?;
    let stored:Value=serde_json::from_str(&source.projection).map_err(map)?;
    if rebuilt!=stored{return Err(denied("retained legacy projection differs from its complete signed ancestry"));}
    let mut members=Vec::new();
    for member in &projection.members{
        let mut identity=identities.remove(&member.pseudonym_id).ok_or_else(||denied("legacy member has no retained identity proof"))?;
        identity.sort();identity.dedup();
        members.push(PriorMember{pseudonym_id:member.pseudonym_id.clone(),
            role:serde_json::from_value(serde_json::to_value(&member.role).map_err(map)?).map_err(map)?,identities:identity});
    }
    Ok(Prior{authority_identity:projection.authority_identity,channel_id:projection.channel_id,head_seq:projection.head_seq,
        head_hash:projection.head_hash,genesis_hash:projection.genesis_hash,
        join_policy:serde_json::from_value(serde_json::to_value(projection.join_policy).map_err(map)?).map_err(map)?,
        history_policy:projection.history_policy,enabled:projection.e2e_enabled,members,revoked_devices:projection.revoked_devices})
}
#[cfg(not(feature="legacy-manifest-migration"))]
fn reconstruct(_: &Source,_:&HeldFile)->Result<Prior,E2eError>{
    Err(denied("explicit legacy-manifest-migration support is not enabled in this runtime"))
}
/// The caller invokes this bounded mathematical preflight before taking its
/// writer transaction. The writer rehashes the exact source and rechecks the
/// protected verifier selection, current root, device proofs and snapshot.
pub fn prepare_legacy(state:&AppState,channel:&str)->Result<Value,E2eError>{
    let conn=state.pool.get().map_err(map)?;let tx=annex_db::read_transaction(&conn)?;
    let source=source(&tx,state,channel)?;let(config,held,selected)=verifier()?;
    let prior=reconstruct(&source,&held)?;
    config.check().map_err(map)?;held.check().map_err(map)?;tx.commit()?;
    let mut cache=PREPARED.get_or_init(||Mutex::new(VecDeque::new())).lock().map_err(map)?;
    cache.retain(|(digest,verifier,_)|digest!=&source.sha256||verifier!=&selected.verifier_sha256);
    if cache.len()>=8{cache.pop_front();}
    cache.push_back((source.sha256.clone(),selected.verifier_sha256,prior.clone()));
    Ok(json!({"version":3,"purpose":"post-quantum-migration","authority_identity":prior.authority_identity,
        "channel_id":prior.channel_id,"legacy_head_seq":prior.head_seq,"legacy_head_hash":prior.head_hash,
        "legacy_genesis_hash":prior.genesis_hash,"legacy_records_sha256":source.sha256,
        "join_policy":prior.join_policy,"history_policy":prior.history_policy,"enabled":prior.enabled,
        "members":prior.members.iter().map(|member|json!({"pseudonym_id":member.pseudonym_id,"role":member.role,"certificates":[]})).collect::<Vec<_>>(),
        "revoked_devices":prior.revoked_devices}))
}
fn cached(source:&Source)->Result<Prior,E2eError>{
    let(config,held,selected)=verifier()?;
    let prior=PREPARED.get_or_init(||Mutex::new(VecDeque::new())).lock().map_err(map)?.iter()
        .find(|(digest,verifier,_)|digest==&source.sha256&&verifier==&selected.verifier_sha256).map(|(_,_,prior)|prior.clone())
        .ok_or_else(||denied("migration requires the unchanged bounded legacy preflight before its writer"))?;
    config.check().map_err(map)?;held.check().map_err(map)?;Ok(prior)
}
fn compare_prior(prior:&Prior,snapshot:&Snapshot,pid:&str)->Result<(),E2eError>{
    if prior.head_seq!=snapshot.legacy_head_seq||prior.head_hash!=snapshot.legacy_head_hash||prior.genesis_hash!=snapshot.legacy_genesis_hash
        ||prior.join_policy!=snapshot.join_policy||prior.history_policy!=snapshot.history_policy||prior.enabled!=snapshot.enabled
        ||prior.revoked_devices!=snapshot.revoked_devices||prior.members.len()!=snapshot.members.len(){
        return Err(denied("migration changes the original roster, roles, policy, revocations or ancestry"));
    }
    if !prior.members.iter().any(|m|m.pseudonym_id==pid&&m.role==manifest::Role::Moderator){return Err(denied("migration signer was not an original moderator"));}
    for(old,new)in prior.members.iter().zip(&snapshot.members){
        if old.pseudonym_id!=new.pseudonym_id||old.role!=new.role{return Err(denied("migration roster or role changed"));}
        for c in &new.certificates{
            let identity=Identity{server_identity:c.server_identity.clone(),topic:c.topic.clone(),commitment_hex:c.commitment_hex.clone(),nullifier_hex:c.nullifier_hex.clone()};
            if !old.identities.contains(&identity){return Err(denied("PQ device does not prove the member's original identity relation"));}
        }
    }Ok(())
}
pub(crate) fn verify_root(state:&AppState,identity:&str,channel:&str,snapshot:&Snapshot,
    history:Option<&crate::authority_history::HistoricalRecord>)->Result<(),E2eError>{
    validate_shape(identity,channel,snapshot)?;
    let input=approval_input(identity,channel,snapshot);
    let signature=authority::decode_hex(&snapshot.root_signature_hex,34483).map_err(map)?;
    if let Some(history)=history{history.check_current(state).map_err(map)?;}
    let local=authority::current(state).map_err(map)?;
    if local.server_identity()==identity{
        local.with_current(|lease|{
            lease.require_purpose("annex-channel-authority")?;
            let checkpoint=lease.chain().checkpoints.iter().find(|c|c.trust_epoch==snapshot.trust_epoch)
                .ok_or_else(||anyhow::anyhow!("migration checkpoint is not retained"))?;
            validate_approval_scope(identity,channel,snapshot,checkpoint).map_err(anyhow::Error::from)?;
            if history.is_none()&&snapshot.trust_epoch!=lease.epoch(){anyhow::bail!("new migration requires the current authority epoch");}
            authority::root_for_checkpoint(&local.trust()?,lease.chain(),snapshot.trust_epoch,&snapshot.authority_checkpoint_sha256)?.verify(&input,&signature)?;
            lease.check()
        }).map_err(map)?;
    }else{
        crate::device_authority_peer::for_identity(state,identity,"annex-channel-authority").map_err(map)?.with_current(|lease|{
            let checkpoint=lease.chain().checkpoints.iter().find(|c|c.trust_epoch==snapshot.trust_epoch)
                .ok_or_else(||anyhow::anyhow!("remote migration checkpoint is not retained"))?;
            validate_approval_scope(identity,channel,snapshot,checkpoint).map_err(anyhow::Error::from)?;
            if history.is_none()&&snapshot.trust_epoch!=lease.epoch(){anyhow::bail!("new remote migration requires current authority");}
            let trust=authority::DeviceAuthorityTrust::new(identity.into(),lease.root_public_hex().into(),lease.root_sha256().into(),1)?;
            authority::root_for_checkpoint(&trust,lease.chain(),snapshot.trust_epoch,&snapshot.authority_checkpoint_sha256)?.verify(&input,&signature)?;
            lease.check()
        }).map_err(map)?;
    }
    if let Some(history)=history{history.check_current(state).map_err(map)?;}Ok(())
}
pub(crate) fn projection(conn:&Connection,state:&AppState,event:&manifest::SignedManifestEvent,snapshot:&Snapshot,
    history:Option<&crate::authority_history::HistoricalRecord>)->Result<manifest::ManifestProjection,E2eError>{
    if event.seq!=1||!event.previous_hash.is_empty(){return Err(denied("migration is an explicit new v2 genesis"));}
    verify_root(state,&event.authority_identity,&event.channel_id,snapshot,history)?;
    let mut members=Vec::new();
    for member in &snapshot.members{
        let mut devices=Vec::new();
        for certificate in &member.certificates{
            if let Some(history)=history{device_certificates::verify_historical_certificate_proof(conn,state,certificate,&member.pseudonym_id,history)?;}
            else{device_certificates::verify_published_certificate(conn,state,certificate,&member.pseudonym_id)?;}
            devices.push(manifest::ManifestDevice{device_id:certificate.device_id.clone(),
                certificate_sha256:device_certificates::certificate_digest(certificate),certificate:certificate.clone()});
        }
        members.push(manifest::ManifestMember{pseudonym_id:member.pseudonym_id.clone(),role:member.role.clone(),devices});
    }
    let result=manifest::ManifestProjection{authority_identity:event.authority_identity.clone(),channel_id:event.channel_id.clone(),
        head_seq:0,head_hash:String::new(),genesis_hash:event.event_hash.clone(),join_policy:snapshot.join_policy.clone(),
        history_policy:snapshot.history_policy.clone(),e2e_enabled:snapshot.enabled,members,revoked_devices:snapshot.revoked_devices.clone()};
    if !result.moderator(&event.signer_pseudonym_id)||result.admitted(&event.signer_pseudonym_id,&event.signer_device_id).is_none(){
        return Err(denied("migration requires the original moderator's current admitted PQ signing device"));
    }Ok(result)
}
pub(crate) fn archive_local(conn:&Connection,state:&AppState,event:&manifest::SignedManifestEvent,pid:&str)->Result<bool,E2eError>{
    let manifest::Operation::MigrateManifest(snapshot)=&event.operation else{return Ok(false)};
    if conn.is_autocommit(){return Err(denied("manifest migration requires the actual authenticated writer"));}
    let first:Option<String>=conn.query_row("SELECT event_json FROM channel_manifest_events WHERE server_id=?1 AND channel_id=?2 AND event_seq=1",
        params![state.server_id,event.channel_id],|r|r.get(0)).optional()?;
    if first.as_ref().is_some_and(|raw|serde_json::from_str::<Value>(raw).ok().and_then(|v|v["version"].as_u64())==Some(2)){return Ok(false);}
    if event.authority_identity!=device_certificates::server_identity(state){return Err(denied("only the original channel authority may activate local migration"));}
    let source=source(conn,state,&event.channel_id)?;let prior=cached(&source)?;
    if source.sha256!=snapshot.legacy_records_sha256||prior.authority_identity!=event.authority_identity||prior.channel_id!=event.channel_id{
        return Err(denied("legacy source changed since independent approval"));
    }
    compare_prior(&prior,snapshot,pid)?;verify_root(state,&event.authority_identity,&event.channel_id,snapshot,None)?;
    // Verify every new current device before moving the old public lineage.
    projection(conn,state,event,snapshot,None)?;
    archive(conn,state,event,snapshot,&source)?;
    Ok(true)
}
fn archive(conn:&Connection,state:&AppState,event:&manifest::SignedManifestEvent,snapshot:&Snapshot,source:&Source)->Result<(),E2eError>{
    conn.execute("INSERT INTO pq_legacy_manifest_archives(server_id,channel_id,legacy_records_sha256,legacy_head_seq,legacy_head_hash,legacy_genesis_hash,projection_json,migration_event_hash,approval_json) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![state.server_id,event.channel_id,source.sha256,snapshot.legacy_head_seq,snapshot.legacy_head_hash,snapshot.legacy_genesis_hash,
            source.projection,event.event_hash,serde_json::to_string(snapshot).map_err(map)?])?;
    for(seq,digest,raw,response)in &source.records{
        conn.execute("INSERT INTO pq_legacy_manifest_events(server_id,channel_id,legacy_records_sha256,event_seq,event_hash,event_json,response_json) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![state.server_id,event.channel_id,source.sha256,seq,digest,raw,response])?;
    }
    conn.execute("DELETE FROM channel_manifest_events WHERE server_id=?1 AND channel_id=?2",params![state.server_id,event.channel_id])?;
    conn.execute("DELETE FROM channel_manifest_state WHERE server_id=?1 AND channel_id=?2",params![state.server_id,event.channel_id])?;
    Ok(())
}
