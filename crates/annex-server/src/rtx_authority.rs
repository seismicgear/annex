//! Independently enrolled RTX authors and durable current-generation effect leases.
//! Author signatures retain the original content relation; a relay signature never
//! substitutes for author possession or the originating registry's current head.
use crate::{AppState, device_authority as authority, device_authority_peer, device_certificates,
    federation_application as application, federation_authority,
    services::federation_delivery};
use annex_federation::host_authority::{EffectGate, HostAuthorityFence};
use annex_pq::{custody::{AtomicFile, AtomicLease, create_owner_directory}, signatures::DualPublic};
use annex_rtx::{ReflectionSummaryBundle, author::{AuthorContext, AuthorEnrollment, AuthorEnvelope,
    AuthorRegistration, AuthorSignatures, AUTHOR_PURPOSE, AUTHOR_SUITE, canonical_hex}};
use anyhow::{anyhow, bail, Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{cell::RefCell, collections::BTreeMap, path::PathBuf, sync::Arc};

const MAX_FLOOR: usize = 262_144;
const MAX_HEAD: usize = 32_768;
const MAX_AUTHORS_PER_TRANSACTION: usize = 256;
const HEAD_SECONDS: u64 = 30;
pub const AUTHOR_HEAD_ENDPOINT: &str = "/api/federation/author-head";
fn hash(bytes: &[u8]) -> String { hex::encode(Sha256::digest(bytes)) }
fn now() -> Result<u64> { authority::now() }
fn exact_hash(value: &str) -> Result<[u8;32]> {
    authority::decode_hex(value,32)?.try_into().map_err(|_|anyhow!("invalid authority digest"))
}
fn origin(value: &str) -> Result<String> {
    let url=url::Url::parse(value)?;
    if !matches!(url.scheme(),"https"|"http") || url.host_str().is_none()
        || !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        bail!("invalid author source origin");
    }
    Ok(url.to_string().trim_end_matches('/').to_string())
}

struct AuthorTransaction { state: usize, floors: BTreeMap<PathBuf, AtomicLease>, expires_at:u64 }
thread_local! { static TRANSACTION: RefCell<Option<AuthorTransaction>> = const { RefCell::new(None) }; }
struct TransactionScope;
impl Drop for TransactionScope { fn drop(&mut self) { TRANSACTION.with(|slot|{slot.borrow_mut().take();}); } }
/// Called inside the existing native/peer transaction, before taking a SQLite
/// writer. Every author floor touched below remains leased through its COMMIT.
pub fn with_transaction<T>(state:&AppState,effect:impl FnOnce()->Result<T>)->Result<T> {
    let id=std::ptr::from_ref(state) as usize;
    if let Some(previous)=TRANSACTION.with(|slot|slot.borrow().as_ref().map(|tx|tx.state)) {
        if previous!=id { bail!("author transaction changed its local state"); }
        let value=effect(); before_commit(state)?; return value;
    }
    TRANSACTION.with(|slot|{*slot.borrow_mut()=Some(AuthorTransaction{state:id,floors:BTreeMap::new(),expires_at:u64::MAX});});
    let _scope=TransactionScope; let value=effect(); before_commit(state)?; value
}
pub fn before_commit(state:&AppState)->Result<()> {
    if state.shutdown.is_cancelled() { bail!("author authority was stopped"); }
    TRANSACTION.with(|slot|{
        let slot=slot.borrow(); let tx=slot.as_ref().context("author transaction lease is required")?;
        if tx.state!=std::ptr::from_ref(state) as usize { bail!("author transaction scope changed"); }
        if now()? >= tx.expires_at { bail!("author transaction lease expired before commit"); }
        for lease in tx.floors.values() { lease.check()?; }
        Ok(())
    })
}
fn retain_deadline(state:&AppState,expires_at:u64)->Result<()> {
    before_commit(state)?;
    TRANSACTION.with(|slot| { if let Some(tx)=slot.borrow_mut().as_mut() {tx.expires_at=tx.expires_at.min(expires_at);} });
    before_commit(state)
}
// This verifies the immutable protected rollback record, not an active author.
// Active use separately requires a currently delegated enrollment/head below.
fn verify_floor_evidence(state:&AppState,bytes:&[u8],encoded:&str)->Result<()> {
    let token=federation_authority::parse_token(encoded)?;
    let local=authority::current(state)?;
    if token.issuer!=local.server_identity() || token.purpose!=AUTHOR_PURPOSE || token.audience!=AUTHOR_PURPOSE
        || token.payload_bytes!=bytes.len() || token.payload_sha512!=hex::encode(sha2::Sha512::digest(bytes)) {
        bail!("protected author floor signature binding changed");
    }
    local.with_current(|lease| {
        lease.require_purpose(AUTHOR_PURPOSE)?;
        let original=lease.chain().checkpoints.iter().find(|value|value.trust_epoch==token.trust_epoch
            &&authority::checkpoint_digest(value)==token.checkpoint_sha256).context("original author floor issuer is not retained")?;
        if original.issuer_key_id!=token.key_id || original.tenant!=token.tenant
            || !original.authorized_purposes.iter().any(|purpose|purpose==AUTHOR_PURPOSE) {bail!("author floor issuer scope changed");}
        DualPublic::from_bytes(&authority::decode_hex(&original.issuer_public_hex,2624)?)?
            .verify(&token.canonical(),&authority::decode_hex(&token.signature_hex,4691)?)?;
        lease.check()
    })
}
fn retained_bytes(state:&AppState,file:&AtomicFile,expected:Option<&[u8;32]>)->Result<Vec<u8>> {
    before_commit(state)?;
    let retained=TRANSACTION.with(|slot|slot.borrow().as_ref().and_then(|tx|tx.floors.get(file.file()).map(|held|held.bytes().to_vec())));
    if let Some(bytes)=retained {
        if expected.is_some_and(|digest|digest!=&<[u8;32]>::from(Sha256::digest(&bytes))) { bail!("author generation was replaced"); }
        return Ok(bytes);
    }
    let held=file.lease(expected)?; let bytes=held.bytes().to_vec();
    TRANSACTION.with(|slot|->Result<()> {
        let mut slot=slot.borrow_mut(); let tx=slot.as_mut().context("author transaction lease is required")?;
        if tx.floors.len()>=MAX_AUTHORS_PER_TRANSACTION { bail!("author transaction exceeds its floor bound"); }
        tx.floors.insert(file.file().to_path_buf(),held); Ok(())
    })?;
    Ok(bytes)
}
fn release_for_publication(state:&AppState,file:&AtomicFile)->Result<()> {
    before_commit(state)?;
    TRANSACTION.with(|slot|{
        if let Some(tx)=slot.borrow_mut().as_mut() { tx.floors.remove(file.file()); }
    });
    Ok(())
}
fn floor_file(state:&AppState,issuer:&str,subject:&str,initialize:bool)->Result<AtomicFile> {
    if !canonical_hex(subject,32) { bail!("invalid RTX author subject"); }
    let local=authority::current(state)?;
    let parent=local.authority_floor_path().parent().context("independent authority floor directory absent")?;
    let directory=parent.join("rtx-authors-v2");
    if initialize { create_owner_directory(&directory)?; }
    let key=hash(json!(["annex-rtx-author-floor-path-v2",local.server_identity(),issuer,subject]).to_string().as_bytes());
    let file=directory.join(format!("{key}.json")); let lock=directory.join(format!("{key}.lock"));
    Ok(if initialize { AtomicFile::initialize(&file,&lock,MAX_FLOOR)? }
       else { AtomicFile::open(&file,&lock,MAX_FLOOR)? })
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalFloor {
    version:u8, issuer:String, subject:String, generation:u64, status:String,
    enrollment:AuthorEnrollment, enrollment_sha256:String, previous_floor_sha256:Option<String>,
    registration_sha256:String, accepted_handshake_id:i64, accepted_report_json:String, token_epoch:i64, updated_at:u64, signature:String,
}
impl LocalFloor {
    fn canonical(&self)->Vec<u8> {
        json!(["annex-rtx-author-floor-v2",self.version,self.issuer,self.subject,self.generation,self.status,
            self.enrollment_sha256,self.previous_floor_sha256,self.registration_sha256,
            self.accepted_handshake_id,hash(self.accepted_report_json.as_bytes()),self.token_epoch,self.updated_at]).to_string().into_bytes()
    }
    fn validate(&self,state:&AppState)->Result<()> {
        if self.version!=2 || self.issuer!=device_certificates::server_identity(state)
            || self.subject!=self.enrollment.subject || self.enrollment.context.server_identity!=self.issuer
            || self.generation<self.enrollment.generation || self.generation>9_007_199_254_740_991
            || !matches!(self.status.as_str(),"active"|"revoked") || self.accepted_handshake_id<=0 || self.token_epoch<0
            || self.accepted_report_json.is_empty() || self.accepted_report_json.len()>65536
            || self.enrollment.digest().map_err(anyhow::Error::msg)?!=self.enrollment_sha256
            || !canonical_hex(&self.registration_sha256,32)
            || self.previous_floor_sha256.as_ref().is_some_and(|v|!canonical_hex(v,32)) {
            bail!("protected author floor binding is invalid");
        }
        verify_floor_evidence(state,&self.canonical(),&self.signature)
    }
}
fn local_floor(state:&AppState,subject:&str)->Result<(AtomicFile,LocalFloor,String)> {
    let file=floor_file(state,&device_certificates::server_identity(state),subject,false)?;
    let bytes=retained_bytes(state,&file,None)?;
    let floor:LocalFloor=serde_json::from_slice(&bytes)?; floor.validate(state)?;
    Ok((file,floor,hash(&bytes)))
}
fn publish_local_floor(state:&AppState,file:&AtomicFile,expected:Option<&[u8;32]>,mut floor:LocalFloor)->Result<String> {
    floor.signature=federation_authority::sign(state,AUTHOR_PURPOSE,&floor.canonical())?;
    floor.validate(state)?;
    let bytes=serde_json::to_vec(&floor)?;
    release_for_publication(state,file)?;
    file.publish(expected,&bytes)?;
    let digest=Sha256::digest(&bytes).into();
    retained_bytes(state,file,Some(&digest))?;
    Ok(hash(&bytes))
}
fn certificate(enrollment:&AuthorEnrollment)->Result<device_certificates::DeviceCertificate> {
    let certificate:device_certificates::DeviceCertificate=serde_json::from_value(enrollment.device_certificate.clone())?;
    if certificate.server_identity!=enrollment.context.server_identity || certificate.pseudonym_id!=enrollment.subject
        || device_certificates::certificate_digest(&certificate)!=enrollment.device_certificate_sha256 {
        bail!("author device certificate scope changed");
    }
    Ok(certificate)
}
fn current_issuer(state:&AppState,enrollment:&AuthorEnrollment)->Result<()> {
    enrollment.validate().map_err(anyhow::Error::msg)?;
    let verify=|issuer:&authority::DeviceCheckpoint|->Result<()> {
        let context=&enrollment.context;
        if context.server_identity!=issuer.server_identity || context.tenant!=issuer.tenant
            || context.audience!=issuer.audience || context.trust_epoch!=issuer.trust_epoch
            || context.issuer_key_id!=issuer.issuer_key_id
            || context.authority_checkpoint_sha256!=authority::checkpoint_digest(issuer)
            || !issuer.authorized_purposes.iter().any(|purpose|purpose==AUTHOR_PURPOSE) {
            bail!("author enrollment issuer scope differs");
        }
        DualPublic::from_bytes(&authority::decode_hex(&issuer.issuer_public_hex,2624)?)?
            .verify(&enrollment.canonical().map_err(anyhow::Error::msg)?,&authority::decode_hex(&enrollment.signature_hex,4691)?)?;
        Ok(())
    };
    let local=authority::current(state)?;
    if local.server_identity()==enrollment.context.server_identity {
        if origin(&enrollment.context.source_server)?!=origin(&state.get_public_url())? { bail!("author source server changed"); }
        local.with_current(|lease|{
            lease.require_purpose(AUTHOR_PURPOSE)?;
            if !lease.checkpoint().accepted_epochs.contains(&enrollment.context.trust_epoch) { bail!("author issuer epoch is retired"); }
            let issuer=lease.chain().checkpoints.iter().find(|entry|entry.trust_epoch==enrollment.context.trust_epoch)
                .context("author issuer checkpoint is not retained")?;
            verify(issuer)?; lease.check()
        })
    } else {
        let peer=device_authority_peer::for_identity(state,&enrollment.context.server_identity,AUTHOR_PURPOSE)?;
        if origin(peer.base_url())?!=origin(&enrollment.context.source_server)? { bail!("author source differs from its independently selected peer"); }
        peer.with_current(|lease|{
            let issuer=lease.issuer_for(enrollment.context.trust_epoch,&enrollment.context.authority_checkpoint_sha256,AUTHOR_PURPOSE,false)?;
            verify(issuer)?; lease.check()
        })
    }
}
fn validate_time(enrollment:&AuthorEnrollment)->Result<()> {
    let time=now()?;
    if enrollment.status!="active" || time<enrollment.not_before || time>=enrollment.expires_at { bail!("author enrollment is not current"); }
    Ok(())
}
fn local_database(conn:&Connection,state:&AppState,floor:&LocalFloor,digest:&str)->Result<()> {
    if floor.status!="active" { bail!("author enrollment was revoked"); }
    validate_time(&floor.enrollment)?; retain_deadline(state,floor.enrollment.expires_at)?;
    let row:Option<(String,String,i64,i64,String,String,String)>=conn.query_row(
        "SELECT a.status,a.enrollment_sha256,a.generation,a.token_epoch,a.floor_sha256,a.device_certificate_sha256,a.accepted_handshake_ref
         FROM pq_rtx_authors a JOIN platform_identities p ON p.server_id=a.server_id AND p.pseudonym_id=a.subject
         JOIN agent_registrations r ON r.server_id=a.server_id AND r.pseudonym_id=a.subject
         JOIN vrp_handshake_log h ON h.id=r.current_handshake_id AND h.server_id=r.server_id AND h.peer_pseudonym=r.pseudonym_id
         WHERE a.server_id=?1 AND a.subject=?2 AND p.active=1 AND p.participant_type='AI_AGENT'
           AND p.token_epoch=a.token_epoch AND r.active=1 AND r.current_handshake_id=a.accepted_handshake_id
           AND h.peer_type='AI_AGENT' AND h.alignment_status IN ('ALIGNED','PARTIAL')",
        params![state.server_id,floor.subject],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional()?;
    if row.as_ref()!=Some(&("active".into(),floor.enrollment_sha256.clone(),i64::try_from(floor.generation)?,floor.token_epoch,
        digest.into(),floor.enrollment.device_certificate_sha256.clone(),floor.enrollment.accepted_handshake_ref.clone())) {
        bail!("current author registration, session, or accepted handshake changed");
    }
    device_certificates::verify_published_certificate(conn,state,&certificate(&floor.enrollment)?,&floor.subject)?;
    Ok(())
}
fn bundle_math(conn:&Connection,state:&AppState,bundle:&ReflectionSummaryBundle)->Result<AuthorEnvelope> {
    let envelope=AuthorEnvelope::decode(&bundle.signature).map_err(anyhow::Error::msg)?;
    current_issuer(state,&envelope.enrollment)?; validate_time(&envelope.enrollment)?;
    device_certificates::verify_published_certificate(conn,state,&certificate(&envelope.enrollment)?,&envelope.enrollment.subject)?;
    DualPublic::from_bytes(&envelope.enrollment.public_keys.bytes().map_err(anyhow::Error::msg)?)?
        .verify(&envelope.signing_bytes(bundle).map_err(anyhow::Error::msg)?,&envelope.signatures.bytes().map_err(anyhow::Error::msg)?)?;
    Ok(envelope)
}
pub fn verify_local_bundle(conn:&Connection,state:&AppState,bundle:&ReflectionSummaryBundle,accepted_handshake_id:i64)->Result<()> {
    let envelope=bundle_math(conn,state,bundle)?;
    if envelope.enrollment.context.server_identity!=device_certificates::server_identity(state)
        || envelope.reasoning_present!=bundle.reasoning_chain.is_some()
        || envelope.enrollment.accepted_handshake_ref!=crate::api_vrp::accepted_handshake_ref(state.server_id,accepted_handshake_id) {
        bail!("fresh publication differs from its enrolled author or accepted handshake");
    }
    let(_,floor,digest)=local_floor(state,&bundle.source_pseudonym)?;
    if floor.enrollment_sha256!=envelope.enrollment.digest().map_err(anyhow::Error::msg)? || floor.accepted_handshake_id!=accepted_handshake_id {
        bail!("RTX author enrollment is no longer the current generation");
    }
    local_database(conn,state,&floor,&digest)
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorHeadRequest {
    pub version:u8, pub authority_identity:String, pub requester:String,
    pub subject:String, pub enrollment_sha256:String, pub nonce:String,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorHead {
    pub version:u8, pub purpose:String, pub issuer:String, pub requester:String, pub subject:String,
    pub requested_enrollment_sha256:String, pub enrollment_sha256:String, pub floor_sha256:String,
    pub generation:u64, pub status:String, pub device_certificate_sha256:String,
    pub nonce:String, pub not_before:u64, pub expires_at:u64, pub signature:String,
}
impl AuthorHead {
    fn canonical(&self)->Vec<u8> {
        json!(["annex-rtx-author-head-v2",self.version,self.purpose,self.issuer,self.requester,self.subject,
            self.requested_enrollment_sha256,self.enrollment_sha256,self.floor_sha256,self.generation,self.status,
            self.device_certificate_sha256,self.nonce,self.not_before,self.expires_at]).to_string().into_bytes()
    }
    fn fresh(&self)->Result<()> {
        let time=now()?;
        if self.version!=2 || self.purpose!="annex-rtx-author-head" || self.generation==0
            || self.generation>9_007_199_254_740_991 || !matches!(self.status.as_str(),"active"|"revoked"|"retired")
            || self.not_before>time.saturating_add(5) || self.expires_at<=time
            || self.expires_at<=self.not_before || self.expires_at-self.not_before>HEAD_SECONDS {
            bail!("author head is outside its current bounded lease");
        }
        for digest in [&self.subject,&self.requested_enrollment_sha256,&self.enrollment_sha256,&self.floor_sha256,&self.device_certificate_sha256,&self.nonce] {
            exact_hash(digest)?;
        }
        Ok(())
    }
}
pub fn author_head(state:&AppState,request:&AuthorHeadRequest)->Result<AuthorHead> {
    if serde_json::to_vec(request)?.len()>MAX_HEAD || request.version!=2
        || request.authority_identity!=device_certificates::server_identity(state) { bail!("invalid author-head request"); }
    exact_hash(&request.subject)?; exact_hash(&request.enrollment_sha256)?; exact_hash(&request.nonce)?;
    let peer=application::admitted_peer(state)?;
    if peer.identity!=request.requester { bail!("author-head requester differs from its authenticated peer"); }
    federation_authority::with_transaction(state,||{
        let(_,floor,digest)=local_floor(state,&request.subject)?;
        let current=application::with_effect_database(state,|conn|{
            Ok(local_database(conn,state,&floor,&digest).is_ok())
        })?;
        let time=now()?;
        let mut head=AuthorHead{version:2,purpose:"annex-rtx-author-head".into(),issuer:request.authority_identity.clone(),
            requester:request.requester.clone(),subject:request.subject.clone(),requested_enrollment_sha256:request.enrollment_sha256.clone(),
            enrollment_sha256:floor.enrollment_sha256.clone(),floor_sha256:digest,generation:floor.generation,
            status:if floor.status=="revoked" {"revoked"} else if current&&floor.enrollment_sha256==request.enrollment_sha256 {"active"}else{"retired"}.into(),
            device_certificate_sha256:floor.enrollment.device_certificate_sha256.clone(),nonce:request.nonce.clone(),
            not_before:time,expires_at:time.saturating_add(HEAD_SECONDS),signature:String::new()};
        head.expires_at=head.expires_at.min(authority::current(state)?.checkpoint().expires_at);
        head.fresh()?; head.signature=federation_authority::sign(state,AUTHOR_PURPOSE,&head.canonical())?;
        before_commit(state)?; Ok(head)
    })
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteFloor { version:u8, local_identity:String, head:AuthorHead, signature:String }
impl RemoteFloor {
    fn canonical(&self)->Result<Vec<u8>> {
        Ok(json!(["annex-rtx-remote-author-floor-v2",self.version,self.local_identity,hash(&serde_json::to_vec(&self.head)?)]).to_string().into_bytes())
    }
    fn check(&self,state:&AppState)->Result<()> {
        if self.version!=2 || self.local_identity!=device_certificates::server_identity(state) { bail!("remote author floor scope changed"); }
        verify_floor_evidence(state,&self.canonical()?,&self.signature)
    }
}
fn remote_head(state:&AppState,enrollment:&AuthorEnrollment)->Result<AuthorHead> {
    let file=floor_file(state,&enrollment.context.server_identity,&enrollment.subject,false)?;
    let bytes=retained_bytes(state,&file,None)?; let floor:RemoteFloor=serde_json::from_slice(&bytes)?;
    floor.check(state)?; let head=floor.head; head.fresh()?;
    if head.issuer!=enrollment.context.server_identity || head.requester!=device_certificates::server_identity(state)
        || head.subject!=enrollment.subject || head.status!="active" || head.generation!=enrollment.generation
        || head.requested_enrollment_sha256!=enrollment.digest().map_err(anyhow::Error::msg)?
        || head.enrollment_sha256!=head.requested_enrollment_sha256
        || head.device_certificate_sha256!=enrollment.device_certificate_sha256 {
        bail!("origin no longer admits this author enrollment");
    }
    federation_authority::verify_current(state,&head.issuer,AUTHOR_PURPOSE,&head.canonical(),&head.signature)?;
    retain_deadline(state,head.expires_at)?; Ok(head)
}
pub fn verify_remote_bundle(conn:&Connection,state:&AppState,bundle:&ReflectionSummaryBundle)->Result<()> {
    let envelope=bundle_math(conn,state,bundle)?;
    if envelope.enrollment.context.server_identity==device_certificates::server_identity(state) {
        let(_,floor,digest)=local_floor(state,&envelope.enrollment.subject)?;
        if floor.enrollment_sha256!=envelope.enrollment.digest().map_err(anyhow::Error::msg)? { bail!("local relay author generation retired"); }
        local_database(conn,state,&floor,&digest)
    } else { remote_head(state,&envelope.enrollment).map(|_|()) }
}
fn selected_origin(state:&AppState,identity:&str,preferred:Option<i64>)->Result<i64> {
    let conn=state.pool.get()?; let mut statement=conn.prepare("SELECT id,public_key FROM instances WHERE status='ACTIVE'")?;
    let entries=statement.query_map([],|row|Ok((row.get::<_,i64>(0)?,row.get::<_,String>(1)?)))?
        .collect::<std::result::Result<Vec<_>,_>>()?;
    if entries.len()>256 { bail!("independent origin population exceeds its bound"); }
    let mut selected=None;
    for(id,key)in entries {
        if crate::services::channel_authority::server_identity(&key)?==identity {
            if selected.is_some() { bail!("ambiguous independently admitted RTX origin"); }
            selected=Some(id);
        }
    }
    let selected=selected.context("RTX origin is not an ACTIVE independently enrolled instance")?;
    if preferred.is_some_and(|id|id!=selected) { bail!("RTX origin differs from the selected issuer"); }
    Ok(selected)
}
pub async fn refresh_remote_bundle(state:Arc<AppState>,origin_peer_id:i64,bundle:&ReflectionSummaryBundle)->Result<()> {
    let envelope=AuthorEnvelope::decode(&bundle.signature).map_err(anyhow::Error::msg)?;
    current_issuer(&state,&envelope.enrollment)?;
    if envelope.enrollment.context.server_identity==device_certificates::server_identity(&state) {
        return federation_authority::with_transaction(&state,||{
            let conn=state.pool.get()?; verify_remote_bundle(&conn,&state,bundle)
        });
    }
    let peer_id=selected_origin(&state,&envelope.enrollment.context.server_identity,Some(origin_peer_id))?;
    crate::device_proof_transfer::retain_payload_proofs(state.clone(),peer_id,&envelope.enrollment.device_certificate).await?;
    let request=AuthorHeadRequest{version:2,authority_identity:envelope.enrollment.context.server_identity.clone(),
        requester:device_certificates::server_identity(&state),subject:envelope.enrollment.subject.clone(),
        enrollment_sha256:envelope.enrollment.digest().map_err(anyhow::Error::msg)?,
        nonce:format!("{}{}",uuid::Uuid::new_v4().simple(),uuid::Uuid::new_v4().simple())};
    let wire=federation_delivery::request_public_authority(state.clone(),peer_id,AUTHOR_HEAD_ENDPOINT,&serde_json::to_string(&request)?).await?;
    if wire.len()>MAX_HEAD { bail!("author-head response exceeds its bound"); }
    let head:AuthorHead=serde_json::from_str(&wire)?; head.fresh()?;
    if head.issuer!=request.authority_identity || head.requester!=request.requester || head.subject!=request.subject
        || head.requested_enrollment_sha256!=request.enrollment_sha256 || head.nonce!=request.nonce { bail!("author-head response is not bound to its nonce and subject"); }
    federation_authority::verify_current(&state,&head.issuer,AUTHOR_PURPOSE,&head.canonical(),&head.signature)?;
    federation_authority::with_transaction(&state,||{
        let file=floor_file(&state,&head.issuer,&head.subject,true)?;
        let previous=retained_bytes(&state,&file,None)?; let expected=if previous.is_empty(){None}else{Some(<[u8;32]>::from(Sha256::digest(&previous)))};
        if !previous.is_empty() {
            let previous:RemoteFloor=serde_json::from_slice(&previous)?; previous.check(&state)?;
            if head.generation<previous.head.generation
                || head.generation==previous.head.generation&&head.enrollment_sha256!=previous.head.enrollment_sha256
                || head.generation==previous.head.generation&&previous.head.status=="revoked"&&head.status!="revoked"
                || head.not_before<previous.head.not_before {
                bail!("remote author head rollback refused");
            }
        }
        let mut floor=RemoteFloor{version:2,local_identity:device_certificates::server_identity(&state),head:head.clone(),signature:String::new()};
        floor.signature=federation_authority::sign(&state,AUTHOR_PURPOSE,&floor.canonical()?)?;
        release_for_publication(&state,&file)?; file.publish(expected.as_ref(),&serde_json::to_vec(&floor)?)?;
        retained_bytes(&state,&file,None)?;
        let conn=state.pool.get()?; verify_remote_bundle(&conn,&state,bundle)
    })
}
pub async fn refresh_for_delivery(state:Arc<AppState>,bundle:&ReflectionSummaryBundle)->Result<()> {
    let envelope=AuthorEnvelope::decode(&bundle.signature).map_err(anyhow::Error::msg)?;
    if envelope.enrollment.context.server_identity==device_certificates::server_identity(&state) {
        return federation_authority::with_transaction(&state,||{let conn=state.pool.get()?;verify_remote_bundle(&conn,&state,bundle)});
    }
    let origin=selected_origin(&state,&envelope.enrollment.context.server_identity,None)?;
    refresh_remote_bundle(state,origin,bundle).await
}
struct AuthorFence { state:Arc<AppState>, bundle:ReflectionSummaryBundle, floor_sha256:[u8;32], issuer:String, subject:String,
    expires_at:u64, origin:Option<Arc<device_authority_peer::PeerAuthority>> }
impl HostAuthorityFence for AuthorFence {
    fn with_current(&self,effect:&mut dyn FnMut()->std::result::Result<(),String>)->std::result::Result<(),String> {
        let mut operation=||->Result<()> {
            if self.state.shutdown.is_cancelled()||now()?>=self.expires_at { bail!("queued author authority expired"); }
            with_transaction(&self.state,||{
                let file=floor_file(&self.state,&self.issuer,&self.subject,false)?;
                retained_bytes(&self.state,&file,Some(&self.floor_sha256))?;
                application::with_effect_database(&self.state,|conn|{
                    verify_remote_bundle(conn,&self.state,&self.bundle)?;
                    effect().map_err(anyhow::Error::msg)?; before_commit(&self.state)
                })
            })
        };
        let result=if let Some(origin)=&self.origin {origin.with_current(|lease|{lease.require_purpose(AUTHOR_PURPOSE)?;operation()})}
            else {operation()};
        result.map_err(|_|"current RTX author authority is required".into())
    }
}
pub fn author_effect_gate(state:Arc<AppState>,bundle:&ReflectionSummaryBundle)->Result<EffectGate> {
    federation_authority::with_transaction(&state,||{
        let conn=state.pool.get()?; verify_remote_bundle(&conn,&state,bundle)?;
        let envelope=AuthorEnvelope::decode(&bundle.signature).map_err(anyhow::Error::msg)?;
        let issuer=envelope.enrollment.context.server_identity.clone(); let subject=envelope.enrollment.subject.clone();
        let file=floor_file(&state,&issuer,&subject,false)?; let bytes=retained_bytes(&state,&file,None)?;
        let expires_at=if issuer==device_certificates::server_identity(&state){envelope.enrollment.expires_at}
            else{remote_head(&state,&envelope.enrollment)?.expires_at};
        let origin=if issuer==device_certificates::server_identity(&state){None}
            else{Some(device_authority_peer::for_identity(&state,&issuer,AUTHOR_PURPOSE)?)};
        Ok(EffectGate::from_fence(Arc::new(AuthorFence{state:state.clone(),bundle:bundle.clone(),
            floor_sha256:Sha256::digest(&bytes).into(),issuer,subject,expires_at,origin}),expires_at))
    })
}

fn same_current_context(state:&AppState,context:&AuthorContext)->Result<()> {
    context.validate().map_err(anyhow::Error::msg)?;
    authority::current(state)?.with_current(|lease|{
        lease.require_purpose(AUTHOR_PURPOSE)?; let issuer=lease.checkpoint();
        if context.server_identity!=lease.server_identity() || context.audience!=issuer.audience
            || context.tenant!=issuer.tenant || context.trust_epoch!=lease.epoch()
            || context.issuer_key_id!=issuer.issuer_key_id
            || context.authority_checkpoint_sha256!=authority::checkpoint_digest(issuer)
            || origin(&context.source_server)?!=origin(&state.get_public_url())? {
            bail!("author registration differs from the current independently admitted issuer");
        }
        Ok(())
    })
}
fn verify_dual(public:&[u8],bytes:&[u8],signature:&AuthorSignatures)->Result<()> {
    DualPublic::from_bytes(public)?.verify(bytes,&signature.bytes().map_err(anyhow::Error::msg)?)?; Ok(())
}
fn store_author(conn:&Connection,state:&AppState,floor:&LocalFloor,digest:&str)->Result<()> {
    let certificate=certificate(&floor.enrollment)?;
    conn.execute("INSERT INTO pq_rtx_authors(server_id,subject,generation,status,enrollment_sha256,enrollment_json,
        registration_sha256,device_id,device_certificate_sha256,accepted_handshake_id,accepted_handshake_ref,token_epoch,floor_sha256)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
        ON CONFLICT(server_id,subject) DO UPDATE SET generation=excluded.generation,status=excluded.status,
        enrollment_sha256=excluded.enrollment_sha256,enrollment_json=excluded.enrollment_json,
        registration_sha256=excluded.registration_sha256,device_id=excluded.device_id,
        device_certificate_sha256=excluded.device_certificate_sha256,accepted_handshake_id=excluded.accepted_handshake_id,
        accepted_handshake_ref=excluded.accepted_handshake_ref,token_epoch=excluded.token_epoch,
        floor_sha256=excluded.floor_sha256,updated_at=datetime('now')",
        params![state.server_id,floor.subject,i64::try_from(floor.generation)?,floor.status,floor.enrollment_sha256,
            serde_json::to_string(&floor.enrollment)?,floor.registration_sha256,certificate.device_id,
            floor.enrollment.device_certificate_sha256,floor.accepted_handshake_id,floor.enrollment.accepted_handshake_ref,
            floor.token_epoch,digest])?;
    Ok(())
}
/// Only the accepted VRP writer calls this producer. Both current device and
/// author keys prove possession of the exact handshake, nonce and enrollment.
pub fn activate_registration(conn:&Connection,state:&AppState,subject:&str,
    handshake:&annex_vrp::VrpFederationHandshake,accepted_handshake_id:i64,
    request:&AuthorRegistration,token_epoch:i64)->Result<AuthorEnrollment> {
    before_commit(state)?;
    request.validate().map_err(anyhow::Error::msg)?; same_current_context(state,&request.context)?;
    let time=now()?;
    if request.subject!=subject || request.not_before>time.saturating_add(5)
        || request.not_before.saturating_add(300)<time || request.expires_at<=time
        || request.expires_at>authority::current(state)?.checkpoint().expires_at
        || serde_json::from_str::<Value>(&request.handshake_json)?!=serde_json::to_value(handshake)? {
        bail!("author registration is not bound to this current accepted handshake");
    }
    let session:Option<(i64,i64)>=conn.query_row(
        "SELECT p.token_epoch,r.current_handshake_id FROM platform_identities p
         JOIN agent_registrations r ON r.server_id=p.server_id AND r.pseudonym_id=p.pseudonym_id
         JOIN vrp_handshake_log h ON h.id=r.current_handshake_id AND h.server_id=p.server_id AND h.peer_pseudonym=p.pseudonym_id
         WHERE p.server_id=?1 AND p.pseudonym_id=?2 AND p.active=1 AND p.participant_type='AI_AGENT' AND r.active=1
         AND h.peer_type='AI_AGENT' AND h.alignment_status IN ('ALIGNED','PARTIAL')",
        params![state.server_id,subject],|row|Ok((row.get(0)?,row.get(1)?))).optional()?;
    if session!=Some((token_epoch,accepted_handshake_id)) { bail!("author session or accepted VRP changed"); }
    let device:device_certificates::DeviceCertificate=serde_json::from_value(request.device_certificate.clone())?;
    if device.server_identity!=request.context.server_identity || device.pseudonym_id!=subject
        || device_certificates::verify_published_certificate(conn,state,&device,subject)?!=request.device_certificate_sha256 {
        bail!("author registration device is not currently published");
    }
    let statement=request.possession_bytes().map_err(anyhow::Error::msg)?;
    let mut device_public=authority::decode_hex(&device.ed25519_pub_hex,32)?;
    device_public.extend(authority::decode_hex(&device.ml_dsa87_pub_hex,2592)?);
    verify_dual(&device_public,&statement,&request.device_signatures)?;
    verify_dual(&request.public_keys.bytes().map_err(anyhow::Error::msg)?,&statement,&request.author_signatures)?;

    let file=floor_file(state,&request.context.server_identity,subject,true)?;
    let prior_bytes=retained_bytes(state,&file,None)?;
    let prior=if prior_bytes.is_empty(){None}else{
        let prior:LocalFloor=serde_json::from_slice(&prior_bytes)?; prior.validate(state)?; Some(prior)
    };
    let prior_sha=if prior_bytes.is_empty(){None}else{Some(hash(&prior_bytes))};
    let persisted:Option<(String,String)>=conn.query_row(
        "SELECT enrollment_sha256,floor_sha256 FROM pq_rtx_authors WHERE server_id=?1 AND subject=?2",
        params![state.server_id,subject],|row|Ok((row.get(0)?,row.get(1)?))).optional()?;
    let registration=request.digest().map_err(anyhow::Error::msg)?;

    // A crash after the floor publication cannot reactivate its predecessor.
    // The identical prepared operation may repair its matching SQL row only
    // when its original accepted handshake and token epoch still exist.
    if let Some(prior)=&prior {
        if prior.registration_sha256==registration && prior.accepted_handshake_id==accepted_handshake_id
            && prior.token_epoch==token_epoch && prior.enrollment.public_keys==request.public_keys
            && prior.generation==request.generation && prior.enrollment.generation==request.generation
            && prior.status==(if request.operation=="revoke"{"revoked"}else{"active"}) {
            store_author(conn,state,prior,prior_sha.as_deref().context("missing prepared author floor")?)?;
            return Ok(prior.enrollment.clone());
        }
    }
    match (&prior,request.operation.as_str()) {
        (None,"issue") if persisted.is_none() && request.generation==1 && request.previous_enrollment_sha256.is_none()
            && request.previous_floor_sha256.is_none() && request.previous_author_signatures.is_none()
            && request.recovery_signature_hex.is_none()=>{},
        (Some(prior),"rotate"|"revoke")=>{
            if prior.status!="active" || request.generation!=prior.generation.checked_add(1).context("author generation exhausted")?
                || request.previous_enrollment_sha256.as_deref()!=Some(prior.enrollment_sha256.as_str())
                || request.previous_floor_sha256!=prior_sha
                || persisted.as_ref()!=Some(&(prior.enrollment_sha256.clone(),prior_sha.clone().context("missing prior floor")?))
                || request.recovery_signature_hex.is_some() {
                bail!("author succession is not an exact active generation transition");
            }
            verify_dual(&prior.enrollment.public_keys.bytes().map_err(anyhow::Error::msg)?,&statement,
                request.previous_author_signatures.as_ref().context("the previous author must approve succession")?)?;
            if request.operation=="revoke" && (request.public_keys!=prior.enrollment.public_keys
                || request.device_certificate_sha256!=prior.enrollment.device_certificate_sha256) {
                bail!("author revocation cannot replace its keys or device");
            }
        },
        (None,"recover")=>{
            let (generation_i64,digest,old_floor,old_enrollment):(i64,String,String,String)=conn.query_row(
                "SELECT generation,enrollment_sha256,floor_sha256,enrollment_json FROM pq_rtx_authors WHERE server_id=?1 AND subject=?2",
                params![state.server_id,subject],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?;
            let generation=u64::try_from(generation_i64).context("invalid author generation")?;
            let original:AuthorEnrollment=serde_json::from_str(&old_enrollment)?;
            if request.generation!=generation.checked_add(1).context("author generation exhausted")?
                || request.previous_enrollment_sha256.as_deref()!=Some(digest.as_str())
                || request.previous_floor_sha256.as_deref()!=Some(old_floor.as_str())
                || original.digest().map_err(anyhow::Error::msg)?!=digest
                || original.subject!=subject || request.previous_author_signatures.is_some() {
                bail!("lost author-floor recovery differs from its explicit retained binding");
            }
            let approval=authority::decode_hex(request.recovery_signature_hex.as_deref()
                .context("lost author custody requires offline triple-root approval")?,34483)?;
            authority::current(state)?.with_current(|lease|
                lease.verify_root_approval(AUTHOR_PURPOSE,&request.recovery_bytes().map_err(anyhow::Error::msg)?,&approval))?;
        },
        (Some(prior),"recover")=>{
            if request.generation!=prior.generation.checked_add(1).context("author generation exhausted")?
                || request.previous_enrollment_sha256.as_deref()!=Some(prior.enrollment_sha256.as_str())
                || request.previous_floor_sha256!=prior_sha || request.previous_author_signatures.is_some() {
                bail!("author recovery does not bind the protected retained floor");
            }
            let approval=authority::decode_hex(request.recovery_signature_hex.as_deref()
                .context("offline triple-root approval is required for author recovery")?,34483)?;
            authority::current(state)?.with_current(|lease|
                lease.verify_root_approval(AUTHOR_PURPOSE,&request.recovery_bytes().map_err(anyhow::Error::msg)?,&approval))?;
        },
        _=>bail!("author enrollment requires explicit issue, succession, or root-approved recovery"),
    }
    let mut enrollment=AuthorEnrollment{version:2,suite:AUTHOR_SUITE.into(),purpose:AUTHOR_PURPOSE.into(),
        status:if request.operation=="revoke"{"revoked"}else{"active"}.into(),context:request.context.clone(),
        subject:subject.into(),generation:request.generation,previous_enrollment_sha256:request.previous_enrollment_sha256.clone(),
        key_id:request.public_keys.key_id().map_err(anyhow::Error::msg)?,public_keys:request.public_keys.clone(),
        device_certificate_sha256:request.device_certificate_sha256.clone(),device_certificate:request.device_certificate.clone(),
        accepted_handshake_ref:crate::api_vrp::accepted_handshake_ref(state.server_id,accepted_handshake_id),
        registration_sha256:registration.clone(),not_before:request.not_before,expires_at:request.expires_at,signature_hex:String::new()};
    enrollment.signature_hex=authority::current(state)?.with_current(|lease|
        Ok(hex::encode(lease.sign_for(AUTHOR_PURPOSE,&enrollment.canonical().map_err(anyhow::Error::msg)?)?)))?;
    let floor=LocalFloor{version:2,issuer:request.context.server_identity.clone(),subject:subject.into(),
        generation:request.generation,status:enrollment.status.clone(),enrollment_sha256:enrollment.digest().map_err(anyhow::Error::msg)?,
        enrollment:enrollment.clone(),previous_floor_sha256:request.previous_floor_sha256.clone(),registration_sha256:registration,
        accepted_handshake_id,accepted_report_json:conn.query_row("SELECT report_json FROM vrp_handshake_log WHERE id=?1 AND server_id=?2 AND peer_pseudonym=?3",
            params![accepted_handshake_id,state.server_id,subject],|row|row.get(0))?,token_epoch,updated_at:time,signature:String::new()};
    let expected=prior_sha.as_deref().map(exact_hash).transpose()?;
    let digest=publish_local_floor(state,&file,expected.as_ref(),floor.clone())?;
    store_author(conn,state,&floor,&digest)?;
    if enrollment.status=="active" { local_database(conn,state,&floor,&digest)?; }
    before_commit(state)?; Ok(enrollment)
}
/// Used by authenticated session/device deactivation inside its existing writer.
pub fn retire_pseudonym(conn:&Connection,state:&AppState,subject:&str)->Result<()> {
    let row:Option<String>=conn.query_row("SELECT enrollment_sha256 FROM pq_rtx_authors WHERE server_id=?1 AND subject=?2",
        params![state.server_id,subject],|row|row.get(0)).optional()?;
    let Some(enrollment)=row else { return Ok(()); };
    let(file,mut floor,digest)=local_floor(state,subject)?;
    if floor.enrollment_sha256!=enrollment { bail!("author database differs from its protected floor"); }
    if floor.status=="revoked" {
        store_author(conn,state,&floor,&digest)?;return Ok(());
    }
    floor.previous_floor_sha256=Some(digest.clone());
    floor.generation=floor.generation.checked_add(1).context("author generation exhausted")?;
    floor.status="revoked".into(); floor.updated_at=now()?;
    let next=publish_local_floor(state,&file,Some(&exact_hash(&digest)?),floor.clone())?;
    store_author(conn,state,&floor,&next)?;before_commit(state)
}
pub fn retire_device(conn:&Connection,state:&AppState,subject:&str,device_id:&str)->Result<()> {
    let author_device:Option<String>=conn.query_row("SELECT device_id FROM pq_rtx_authors WHERE server_id=?1 AND subject=?2",
        params![state.server_id,subject],|row|row.get(0)).optional()?;
    if author_device.as_deref()==Some(device_id) { retire_pseudonym(conn,state,subject)?; } Ok(())
}
/// Public context is selected by the authenticated local subject; it carries no
/// signing material and never changes a receiver's independent root selection.
pub fn registration_context(conn:&Connection,state:&AppState,subject:&str,token_epoch:i64,nonce:&str)->Result<Value> {
    exact_hash(nonce)?;
    let valid:bool=conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM platform_identities WHERE server_id=?1 AND pseudonym_id=?2
        AND participant_type='AI_AGENT' AND active=1 AND token_epoch=?3)",
        params![state.server_id,subject,token_epoch],|row|row.get(0))?;
    if !valid { bail!("current authenticated agent identity is required"); }
    let authority=authority::current(state)?;
    let context=authority.with_current(|lease|{
        lease.require_purpose(AUTHOR_PURPOSE)?;let checkpoint=lease.checkpoint();
        Ok(AuthorContext{server_identity:lease.server_identity().into(),source_server:state.get_public_url(),
            tenant:checkpoint.tenant.clone(),audience:checkpoint.audience.clone(),trust_epoch:lease.epoch(),
            issuer_key_id:checkpoint.issuer_key_id.clone(),authority_checkpoint_sha256:authority::checkpoint_digest(checkpoint)})
    })?;
    let directory=authority.authority_floor_path().parent().context("authority custody directory absent")?.join("rtx-authors-v2");
    let key=hash(json!(["annex-rtx-author-floor-path-v2",authority.server_identity(),authority.server_identity(),subject]).to_string().as_bytes());
    let exists=directory.join(format!("{key}.json")).try_exists()?;
    let (current,floor)=if exists {
        let(_,current,digest)=local_floor(state,subject)?;
        (Some(current.enrollment.clone()),Some(json!({"generation":current.generation,"status":current.status,
            "sha256":digest,"enrollment_sha256":current.enrollment_sha256})))
    }else{
        let retained:Option<(String,i64,String,String)>=conn.query_row(
            "SELECT enrollment_json,generation,floor_sha256,enrollment_sha256 FROM pq_rtx_authors WHERE server_id=?1 AND subject=?2",
            params![state.server_id,subject],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).optional()?;
        let retained=match retained{Some((e,g,f,ed))=>Some((e,u64::try_from(g).context("invalid retained author generation")?,f,ed)),None=>None};
        if let Some((enrollment,generation,digest,enrollment_digest))=retained {
            let retained:AuthorEnrollment=serde_json::from_str(&enrollment)?;
            if retained.subject!=subject || retained.context.server_identity!=context.server_identity
                || retained.digest().map_err(anyhow::Error::msg)?!=enrollment_digest {bail!("retained recovery evidence is invalid");}
            // Public recovery evidence grants no online authority. activate_registration
            // admits this branch only with an exact offline triple-root approval.
            (Some(retained),Some(json!({"generation":generation,"status":"missing","sha256":digest,
                "enrollment_sha256":enrollment_digest})))
        } else {(None,None)}
    };
    let time=now()?;
    let expires_at=time.saturating_add(HEAD_SECONDS).min(authority.checkpoint().expires_at);
    let current_digest=current.as_ref().map(AuthorEnrollment::digest).transpose().map_err(anyhow::Error::msg)?;
    let floor_value=floor.as_ref().map(|value|json!([value["generation"],value["status"],value["sha256"],value["enrollment_sha256"]]));
    let statement=json!(["annex-rtx-author-context-v2",2,
        [context.server_identity,context.source_server,context.tenant,context.audience,context.trust_epoch,
            context.issuer_key_id,context.authority_checkpoint_sha256],subject,current_digest,floor_value,
        nonce,time,expires_at]).to_string().into_bytes();
    let signature=federation_authority::sign(state,AUTHOR_PURPOSE,&statement)?;
    before_commit(state)?;
    Ok(json!({"version":2,"context":context,"subject":subject,"current":current,"floor":floor,
        "nonce":nonce,"not_before":time,"expires_at":expires_at,"authority":signature}))
}

/// Replays only the exact prepared public enrollment after a crash between its
/// protected floor publication and SQL COMMIT. The original report and row ID
/// are retained in that signed floor; a changed policy verdict needs a fresh
/// explicit transition rather than rebinding old approval to a new decision.
pub fn prepared_handshake_id(conn:&Connection,state:&AppState,request:&AuthorRegistration,
    token_epoch:i64,report:&annex_vrp::VrpValidationReport)->Result<Option<i64>> {
    let authority=authority::current(state)?;
    let directory=authority.authority_floor_path().parent().context("authority floor directory absent")?.join("rtx-authors-v2");
    let key=hash(json!(["annex-rtx-author-floor-path-v2",authority.server_identity(),authority.server_identity(),request.subject]).to_string().as_bytes());
    if !directory.join(format!("{key}.json")).try_exists()? { return Ok(None); }
    let(_,floor,_)=local_floor(state,&request.subject)?;
    if floor.registration_sha256!=request.digest().map_err(anyhow::Error::msg)?
        || floor.generation!=request.generation || floor.enrollment.generation!=request.generation
        || floor.status!=(if request.operation=="revoke"{"revoked"}else{"active"}) { return Ok(None); }
    if floor.token_epoch!=token_epoch || serde_json::from_str::<Value>(&floor.accepted_report_json)?!=serde_json::to_value(report)? {
        bail!("prepared author decision changed; explicit root recovery is required");
    }
    let prior:Option<(i64,String,String,String)>=conn.query_row(
        "SELECT server_id,peer_pseudonym,peer_type,report_json FROM vrp_handshake_log WHERE id=?1",
        [floor.accepted_handshake_id],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).optional()?;
    if let Some((server,subject,kind,retained))=prior {
        if server!=state.server_id || subject!=floor.subject || kind!="AI_AGENT"
            || serde_json::from_str::<Value>(&retained)?!=serde_json::from_str::<Value>(&floor.accepted_report_json)? {
            bail!("prepared author handshake row was replaced");
        }
    } else {
        conn.execute("INSERT INTO vrp_handshake_log(id,server_id,peer_pseudonym,peer_type,alignment_status,report_json)
            VALUES(?1,?2,?3,'AI_AGENT',?4,?5)",
            params![floor.accepted_handshake_id,state.server_id,floor.subject,report.alignment_status.to_string(),floor.accepted_report_json])?;
    }
    Ok(Some(floor.accepted_handshake_id))
}



