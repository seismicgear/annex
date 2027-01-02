//! Current dual device certificates backed by the original maintained membership relation.
use annex_identity::zk::{self,Fr};
use annex_membership_proof::Circuit;
use annex_pq::signatures::DualPublic;
use rusqlite::{params,Connection,OptionalExtension};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{cell::RefCell,collections::VecDeque,sync::{Mutex,OnceLock}};
use crate::{AppState,device_authority as authority,services::e2e_service::{self,E2eError}};
pub const SUITE:&str="x25519+ml-kem768/ed25519+ml-dsa87";
pub const PURPOSE:&str="annex-device-ownership";
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct ProofReference {pub protocol:String,pub suite:String,pub circuit:String,pub program_sha256:String,pub sha256:String}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceCertificate {
    pub version:u8,pub suite:String,pub server_identity:String,pub tenant:String,pub audience:String,pub purpose:String,
    pub trust_epoch:u64,pub issuer_key_id:String,pub authority_checkpoint_sha256:String,pub topic:String,pub pseudonym_id:String,
    pub device_id:String,pub x25519_pub_hex:String,pub ml_kem768_pub_hex:String,pub ed25519_pub_hex:String,pub ml_dsa87_pub_hex:String,
    pub root_hex:String,pub commitment_hex:String,pub nullifier_hex:String,pub generation:u64,pub previous_certificate_sha256:Option<String>,
    pub proof:ProofReference,pub public_signals:Vec<String>,pub signature_hex:String,pub ml_dsa87_signature_hex:String,pub issuer_signature_hex:String,
}
fn invalid()->E2eError{E2eError::Forbidden("device ownership, current issuer, or membership proof was not admitted".into())}
fn mapped(_:impl std::fmt::Display)->E2eError{invalid()}
pub fn server_identity(state:&AppState)->String{format!("annex-server:{}",hex::encode(Sha256::digest(state.signing_key.verifying_key().to_bytes())))}
pub fn canonical_body(c:&DeviceCertificate)->Vec<u8>{
    json!(["annex-device-certificate-v2",c.version,c.suite,c.server_identity,c.tenant,c.audience,c.purpose,c.trust_epoch,c.issuer_key_id,
        c.authority_checkpoint_sha256,c.topic,c.pseudonym_id,c.device_id,c.x25519_pub_hex,c.ml_kem768_pub_hex,c.ed25519_pub_hex,c.ml_dsa87_pub_hex,
        c.root_hex,c.commitment_hex,c.nullifier_hex,c.generation,c.previous_certificate_sha256]).to_string().into_bytes()
}
pub fn body_digest(c:&DeviceCertificate)->String{hex::encode(Sha256::digest(canonical_body(c)))}
pub fn certificate_digest(c:&DeviceCertificate)->String{
    hex::encode(Sha256::digest(json!(["annex-device-certificate-digest-v2",body_digest(c),c.proof.sha256,c.signature_hex,c.ml_dsa87_signature_hex,c.issuer_signature_hex]).to_string().as_bytes()))
}
pub fn certificate_challenge(c:&DeviceCertificate)->Fr{
    Sha256::digest(canonical_body(c)).iter().fold(Fr::from(0u64),|value,byte|value*Fr::from(256u64)+Fr::from(u64::from(*byte)))
}
pub fn possession_payload(c:&DeviceCertificate)->Vec<u8>{json!(["annex-device-possession-v2",body_digest(c),c.proof.sha256]).to_string().into_bytes()}
pub fn issuance_payload(c:&DeviceCertificate)->Vec<u8>{json!(["annex-device-issuance-v2",body_digest(c),c.proof.sha256,c.signature_hex,c.ml_dsa87_signature_hex]).to_string().into_bytes()}
pub fn proof_digest(value:&Value)->Result<String,E2eError>{
    let proof:annex_membership_proof::Proof=serde_json::from_value(value.clone()).map_err(mapped)?;
    if serde_json::to_vec(value).map_err(mapped)?.len()>zk::MAX_PROOF_WIRE_BYTES{return Err(invalid());}
    Ok(hex::encode(Sha256::digest(json!(["annex-device-membership-proof-v3",proof.protocol,proof.suite,proof.circuit,proof.program_sha256,proof.proof]).to_string().as_bytes())))
}
fn structural(c:&DeviceCertificate,pid:&str)->Result<(),E2eError>{
    let descriptor=annex_membership_proof::descriptor(Circuit::MembershipV2).map_err(mapped)?;
    if c.version!=2||c.suite!=SUITE||c.purpose!=PURPOSE||c.audience!=c.server_identity||c.pseudonym_id!=pid
        ||c.topic.is_empty()||c.topic.len()>2048||c.topic.chars().any(char::is_control)||c.tenant.is_empty()||c.tenant.len()>256
        ||c.trust_epoch==0||c.trust_epoch>9_007_199_254_740_991||c.generation==0||c.generation>9_007_199_254_740_991
        ||(c.generation==1)!=c.previous_certificate_sha256.is_none()||c.public_signals.len()!=5
        ||c.proof.protocol!=descriptor.protocol||c.proof.suite!=descriptor.suite||serde_json::from_value::<Circuit>(json!(&c.proof.circuit)).ok()!=Some(descriptor.circuit)
        ||c.proof.program_sha256!=descriptor.program_sha256||serde_json::to_vec(c).map_err(mapped)?.len()>64*1024
    {return Err(invalid());}
    for(value,length)in [(&c.issuer_key_id,32),(&c.authority_checkpoint_sha256,32),(&c.device_id,32),(&c.pseudonym_id,32),
        (&c.x25519_pub_hex,32),(&c.ml_kem768_pub_hex,1184),(&c.ed25519_pub_hex,32),(&c.ml_dsa87_pub_hex,2592),
        (&c.signature_hex,64),(&c.ml_dsa87_signature_hex,4627),(&c.proof.sha256,32)]{authority::decode_hex(value,length).map_err(mapped)?;}
    if let Some(previous)=&c.previous_certificate_sha256{authority::decode_hex(previous,32).map_err(mapped)?;}
    if e2e_service::device_id(&c.x25519_pub_hex)?!=c.device_id
        ||annex_identity::derive_pseudonym_id(&c.topic,&c.nullifier_hex).map_err(mapped)?!=c.pseudonym_id{return Err(invalid());}
    let actual:Vec<Fr>=c.public_signals.iter().map(|value|zk::parse_canonical_fr_hex(value).map_err(mapped)).collect::<Result<_,_>>()?;
    let expected=[zk::parse_canonical_fr_hex(&c.root_hex).map_err(mapped)?,zk::parse_canonical_fr_hex(&c.commitment_hex).map_err(mapped)?,
        zk::parse_canonical_fr_hex(&c.nullifier_hex).map_err(mapped)?,zk::topic_hash_for_v2(&c.topic).map_err(mapped)?,certificate_challenge(c)];
    if actual.as_slice()!=expected{return Err(invalid());}
    let public=authority::decode_hex(&(c.ed25519_pub_hex.clone()+&c.ml_dsa87_pub_hex),2624).map_err(mapped)?;
    let signature=authority::decode_hex(&(c.signature_hex.clone()+&c.ml_dsa87_signature_hex),4691).map_err(mapped)?;
    DualPublic::from_bytes(&public).and_then(|key|key.verify(&possession_payload(c),&signature)).map_err(mapped)
}
// Only the immutable mathematical statement is cached. Current issuer/root,
// revocation, published-row and historical-capability admission remain outside
// this cache and are repeated at every use. The body digest binds the challenge;
// structural() independently binds all five public inputs before this function.
const PROOF_CACHE_ENTRIES:usize=256;
static PROOF_MATH:OnceLock<Mutex<VecDeque<(String,String)>>>=OnceLock::new();
static PROOF_VERIFY_LOCK:OnceLock<Mutex<()>>=OnceLock::new();
fn verify_full(c:&DeviceCertificate,value:&Value)->Result<(),E2eError>{
    if proof_digest(value)?!=c.proof.sha256{return Err(invalid());}
    let key=(body_digest(c),c.proof.sha256.clone());
    let cache=PROOF_MATH.get_or_init(||Mutex::new(VecDeque::new()));
    if cache.lock().map_err(mapped)?.contains(&key){return Ok(());}
    let _verify_guard=PROOF_VERIFY_LOCK.get_or_init(||Mutex::new(())).lock().unwrap_or_else(|e|e.into_inner());
    if cache.lock().map_err(mapped)?.contains(&key){return Ok(());}
    let signals=c.public_signals.iter().map(|value|zk::parse_canonical_fr_hex(value).map(|field|field.to_string()).map_err(mapped)).collect::<Result<Vec<_>,_>>()?;
    if !zk::verify_stark_proof(value,&signals,Circuit::MembershipV2).map_err(mapped)?{return Err(invalid());}
    let mut cache=cache.lock().map_err(mapped)?;
    if !cache.contains(&key){if cache.len()==PROOF_CACHE_ENTRIES{cache.pop_front();}cache.push_back(key);}
    Ok(())
}
fn stored_proof(conn:&Connection,state:&AppState,c:&DeviceCertificate)->Result<Value,E2eError>{
    let value:Option<String>=conn.query_row("SELECT proof_json FROM pq_device_proofs WHERE server_id=?1 AND proof_sha256=?2",
        params![state.server_id,c.proof.sha256],|row|row.get(0)).optional()?;
    let value=value.ok_or_else(invalid)?;
    if value.len()>zk::MAX_PROOF_WIRE_BYTES{return Err(invalid());}
    serde_json::from_str(&value).map_err(mapped)
}
fn issuer_math(c:&DeviceCertificate,issuer:&authority::DeviceCheckpoint)->Result<(),E2eError>{
    if issuer.server_identity!=c.server_identity||issuer.tenant!=c.tenant||issuer.audience!=c.audience||issuer.trust_epoch!=c.trust_epoch
        ||issuer.issuer_key_id!=c.issuer_key_id||authority::checkpoint_digest(issuer)!=c.authority_checkpoint_sha256
        ||!issuer.authorized_purposes.iter().any(|p|p==PURPOSE){return Err(invalid());}
    let public=authority::decode_hex(&issuer.issuer_public_hex,2624).map_err(mapped)?;
    let signature=authority::decode_hex(&c.issuer_signature_hex,4691).map_err(mapped)?;
    DualPublic::from_bytes(&public).and_then(|key|key.verify(&issuance_payload(c),&signature)).map_err(mapped)
}
fn admitted_issuer(state:&AppState,c:&DeviceCertificate,historical:bool)->Result<(),E2eError>{
    let local=authority::current(state).map_err(mapped)?;
    if local.server_identity()==c.server_identity {
        local.with_current(|lease|{
            lease.require_purpose(PURPOSE)?;
            let current=lease.checkpoint();
            if !historical&&(!current.accepted_epochs.contains(&c.trust_epoch)||current.revoked_certificates.contains(&certificate_digest(c))){anyhow::bail!("certificate is currently revoked");}
            let issuer=lease.chain().checkpoints.iter().find(|item|item.trust_epoch==c.trust_epoch)
                .ok_or_else(||anyhow::anyhow!("original issuer checkpoint is not retained"))?;
            issuer_math(c,issuer).map_err(anyhow::Error::from)?;lease.check()
        }).map_err(mapped)
    }else{
        crate::device_authority_peer::for_identity(state,&c.server_identity,PURPOSE).map_err(mapped)?.with_current(|lease|{
            if !historical&&(!lease.checkpoint().accepted_epochs.contains(&c.trust_epoch)
                ||lease.checkpoint().revoked_certificates.contains(&certificate_digest(c))){anyhow::bail!("remote certificate is currently revoked");}
            let issuer=lease.chain().checkpoints.iter().find(|item|item.trust_epoch==c.trust_epoch)
                .ok_or_else(||anyhow::anyhow!("original remote issuer checkpoint is not retained"))?;
            issuer_math(c,issuer).map_err(anyhow::Error::from)?;lease.check()
        }).map_err(mapped)
    }
}
/// Verify an immutable transferred proof before taking a database writer.
/// The subsequent cache publication still repeats current issuer/capability
/// admission and retains those leases through its actual COMMIT.
pub fn verify_transfer_proof(state:&AppState,c:&DeviceCertificate,proof:&Value,
    historical:Option<&crate::authority_history::HistoricalRecord>)->Result<(),E2eError>{
    if let Some(history)=historical{
        history.check_current(state).map_err(mapped)?;
        if !history.contains_certificate(c){return Err(invalid());}
    }
    structural(c,&c.pseudonym_id)?;
    admitted_issuer(state,c,historical.is_some())?;
    verify_full(c,proof)?;
    admitted_issuer(state,c,historical.is_some())?;
    if let Some(history)=historical{history.check_current(state).map_err(mapped)?;}
    Ok(())
}
/// A new local issuance draft has no issuer signature yet. This prepares only
/// its proof mathematics under the exact current issuer scope; authenticated
/// publication and the original registration/row checks remain transactional.
pub fn prepare_issuance_proof(state:&AppState,c:&DeviceCertificate,proof:&Value)->Result<(),E2eError>{
    structural(c,&c.pseudonym_id)?;
    if !c.issuer_signature_hex.is_empty(){return verify_transfer_proof(state,c,proof,None);}
    let local=authority::current(state).map_err(mapped)?;
    let current=||local.with_current(|lease|{
        lease.require_purpose(PURPOSE)?;let issuer=lease.checkpoint();
        if c.server_identity!=lease.server_identity()||c.trust_epoch!=issuer.trust_epoch||c.issuer_key_id!=issuer.issuer_key_id
            ||c.authority_checkpoint_sha256!=authority::checkpoint_digest(issuer)||c.tenant!=issuer.tenant||c.audience!=issuer.audience{
            anyhow::bail!("device draft issuer scope changed");
        }
        lease.check()
    }).map_err(mapped);
    current()?;verify_full(c,proof)?;current()
}
pub fn verify_published_certificate(conn:&Connection,state:&AppState,c:&DeviceCertificate,pid:&str)->Result<String,E2eError>{
    structural(c,pid)?;admitted_issuer(state,c,false)?;verify_full(c,&stored_proof(conn,state,c)?)?;
    let digest=certificate_digest(c);
    current_row(conn,state,c,&digest)?;
    admitted_issuer(state,c,false)?;Ok(digest)
}
fn current_row(conn:&Connection,state:&AppState,c:&DeviceCertificate,digest:&str)->Result<(),E2eError>{
    if c.server_identity==server_identity(state){
        let row:Option<(String,Option<String>)>=conn.query_row("SELECT certificate_sha256,revoked_at FROM member_device_keys WHERE server_id=?1 AND pseudonym_id=?2 AND device_id=?3 AND crypto_version=2 AND x25519_pub_hex=?4 AND ml_kem768_pub_hex=?5 AND device_certificate IS NOT NULL",
            params![state.server_id,c.pseudonym_id,c.device_id,c.x25519_pub_hex,c.ml_kem768_pub_hex],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if row.as_ref().is_none_or(|(current,revoked)|current!=digest||revoked.is_some()){return Err(invalid());}
    }else{
        let row:Option<(Option<String>,Option<String>)>=conn.query_row("SELECT certificate_sha256,revoked_at FROM member_device_keys WHERE server_id=?1 AND pseudonym_id=?2 AND device_id=?3",
            params![state.server_id,c.pseudonym_id,c.device_id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if row.as_ref().is_some_and(|(current,revoked)|current.as_deref()!=Some(digest)||revoked.is_some()){return Err(invalid());}
    }
    Ok(())
}
/// Immutable proof mathematics plus its exact certificate. The constructor is
/// the only path into this type; current authority is never cached in it.
#[derive(Clone)]
pub struct VerifiedDeviceOwnership{certificate:DeviceCertificate,digest:String}
impl std::fmt::Debug for VerifiedDeviceOwnership{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.debug_struct("VerifiedDeviceOwnership").field("certificate_sha256",&self.digest).finish_non_exhaustive()
    }
}
pub fn admit_device_ownership(state:&AppState,c:&DeviceCertificate)->Result<VerifiedDeviceOwnership,E2eError>{
    let conn=state.pool.get().map_err(mapped)?;
    let digest=verify_published_certificate(&conn,state,c,&c.pseudonym_id)?;
    Ok(VerifiedDeviceOwnership{certificate:c.clone(),digest})
}
impl VerifiedDeviceOwnership{
    pub fn certificate_sha256(&self)->&str{&self.digest}
    pub fn certificate(&self)->&DeviceCertificate{&self.certificate}
    pub(crate) fn check_current(&self,conn:&Connection,state:&AppState)->anyhow::Result<()>{
        if state.shutdown.is_cancelled(){anyhow::bail!("device ownership was stopped");}
        admitted_issuer(state,&self.certificate,false)?;
        current_row(conn,state,&self.certificate,&self.digest)?;
        Ok(())
    }
    pub fn with_current<T>(&self,state:&AppState,effect:impl FnOnce(&Connection)->anyhow::Result<T>)->anyhow::Result<T>{
        crate::device_authority_peer::with_transaction(state,||{
            // Hold the independent issuer floor before the writer reservation.
            admitted_issuer(state,&self.certificate,false)?;
            with_device_effect_connection(state,|conn|{
                self.check_current(conn,state)?;
                DEVICE_EFFECT.with(|slot|->anyhow::Result<()>{
                    let mut slot=slot.borrow_mut();let scope=slot.as_mut().ok_or_else(||anyhow::anyhow!("device effect scope absent"))?;
                    if !scope.ownerships.iter().any(|held|held.digest==self.digest){
                        if scope.ownerships.len()>=128{anyhow::bail!("too many independently admitted devices in one effect");}
                        scope.ownerships.push(self.clone());
                    }Ok(())
                })?;
                let result=effect(conn)?;self.check_current(conn,state)?;Ok(result)
            })
        })
    }
}
struct DeviceEffectScope{state:usize,ownerships:Vec<VerifiedDeviceOwnership>}
thread_local!{static DEVICE_EFFECT:RefCell<Option<DeviceEffectScope>>=const{RefCell::new(None)};}
struct DeviceEffectGuard;
impl Drop for DeviceEffectGuard{fn drop(&mut self){DEVICE_EFFECT.with(|slot|{slot.borrow_mut().take();});}}
fn check_device_effect(conn:&Connection,state:&AppState)->anyhow::Result<()>{
    let ownerships=DEVICE_EFFECT.with(|slot|->anyhow::Result<Vec<VerifiedDeviceOwnership>>{
        let slot=slot.borrow();let scope=slot.as_ref().ok_or_else(||anyhow::anyhow!("device effect scope absent"))?;
        if scope.state!=std::ptr::from_ref(state) as usize{anyhow::bail!("device effect changed its AppState");}
        Ok(scope.ownerships.clone())
    })?;
    for ownership in &ownerships{ownership.check_current(conn,state)?;}
    crate::device_authority_peer::check_transaction()?;
    if state.shutdown.is_cancelled(){anyhow::bail!("device effect was stopped");}Ok(())
}
/// One synchronous, same-process SQL reservation for the actual native effect.
/// Composed source/destination media leases reuse the same held connection.
/// Every admitted device is rechecked before the outer reservation commits;
/// no proof mathematics or connection reference escapes this callback.
pub fn with_device_effect_connection<T>(state:&AppState,effect:impl FnOnce(&Connection)->anyhow::Result<T>)->anyhow::Result<T>{
    crate::device_authority_peer::with_transaction(state,||{
        if state.shutdown.is_cancelled(){anyhow::bail!("device effect was stopped");}
        let state_id=std::ptr::from_ref(state) as usize;
        if let Some(existing)=DEVICE_EFFECT.with(|slot|slot.borrow().as_ref().map(|scope|scope.state)){
            if existing!=state_id{anyhow::bail!("nested device effect changed its AppState");}
            return crate::federation_application::with_effect_database(state,|conn|{
                let result=effect(conn)?;check_device_effect(conn,state)?;Ok(result)
            });
        }
        DEVICE_EFFECT.with(|slot|{*slot.borrow_mut()=Some(DeviceEffectScope{state:state_id,ownerships:Vec::new()});});
        let _scope=DeviceEffectGuard;
        crate::federation_application::with_effect_database(state,|conn|{
            let result=effect(conn)?;check_device_effect(conn,state)?;Ok(result)
        })
    })
}
pub(crate) fn verify_historical_certificate_proof(conn:&Connection,state:&AppState,c:&DeviceCertificate,pid:&str,
    history:&crate::authority_history::HistoricalRecord)->Result<String,E2eError>{
    history.check_current(state).map_err(mapped)?;
    if !history.contains_certificate(c){return Err(invalid());}
    structural(c,pid)?;admitted_issuer(state,c,true)?;verify_full(c,&stored_proof(conn,state,c)?)?;
    history.check_current(state).map_err(mapped)?;Ok(certificate_digest(c))
}
pub fn retain_proof(conn:&Connection,state:&AppState,c:&DeviceCertificate,proof:&Value)->Result<(),E2eError>{
    structural(c,&c.pseudonym_id)?;verify_full(c,proof)?;
    let encoded=serde_json::to_string(proof).map_err(mapped)?;
    let prior:Option<String>=conn.query_row("SELECT proof_json FROM pq_device_proofs WHERE server_id=?1 AND proof_sha256=?2",params![state.server_id,c.proof.sha256],|r|r.get(0)).optional()?;
    if let Some(prior)=prior{if proof_digest(&serde_json::from_str(&prior).map_err(mapped)?)?!=c.proof.sha256{return Err(invalid());}return Ok(());}
    conn.execute("INSERT INTO pq_device_proofs(server_id,proof_sha256,proof_json) VALUES(?1,?2,?3)",params![state.server_id,c.proof.sha256,encoded])?;
    Ok(())
}
fn publication_subject(conn:&Connection,state:&AppState,pid:&str,c:&DeviceCertificate)->Result<(),E2eError>{
    let registered:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM zk_nullifiers WHERE topic=?1 AND nullifier_hex=?2 AND pseudonym_id=?3 AND commitment_hex=?4)",
        params![c.topic,c.nullifier_hex,pid,c.commitment_hex],|r|r.get(0))?;
    let root:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM vrp_roots WHERE root_hex=?1)",[&c.root_hex],|r|r.get(0))?;
    if c.server_identity!=server_identity(state)||!registered||!root{return Err(invalid());}
    if let Some(previous)=&c.previous_certificate_sha256{
        let prior:Option<String>=conn.query_row("SELECT device_certificate FROM member_device_keys WHERE server_id=?1 AND pseudonym_id=?2 AND certificate_sha256=?3",
            params![state.server_id,pid,previous],|r|r.get(0)).optional()?;
        let prior:DeviceCertificate=serde_json::from_str(&prior.ok_or_else(invalid)?).map_err(mapped)?;
        if prior.generation.checked_add(1)!=Some(c.generation)||prior.device_id==c.device_id{return Err(invalid());}
    }
    Ok(())
}
/// The caller holds the actual authenticated writer transaction and current authority through COMMIT.
pub fn issue_and_publish(conn:&Connection,state:&AppState,pid:&str,draft:&DeviceCertificate,proof:Option<&Value>)->Result<(DeviceCertificate,bool),E2eError>{
    structural(draft,pid)?;publication_subject(conn,state,pid,draft)?;
    let existing:Option<(String,Option<String>)>=conn.query_row("SELECT device_certificate,revoked_at FROM member_device_keys WHERE server_id=?1 AND pseudonym_id=?2 AND device_id=?3 AND device_certificate IS NOT NULL",
        params![state.server_id,pid,draft.device_id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    if let Some((raw,revoked))=existing{
        if revoked.is_some(){return Err(invalid());}
        let c:DeviceCertificate=serde_json::from_str(&raw).map_err(mapped)?;
        let mut a=c.clone();let mut b=draft.clone();a.issuer_signature_hex.clear();b.issuer_signature_hex.clear();
        if a!=b{return Err(E2eError::Conflict{message:"certified device is immutable; explicitly replace it".into(),state:None});}
        verify_published_certificate(conn,state,&c,pid)?;return Ok((c,false));
    }
    let proof=proof.ok_or_else(invalid)?;retain_proof(conn,state,draft,proof)?;
    let local=authority::current(state).map_err(mapped)?;
    let mut c=draft.clone();
    if c.issuer_signature_hex.is_empty(){
        c.issuer_signature_hex=local.with_current(|lease|{
            lease.require_purpose(PURPOSE)?;let issuer=lease.checkpoint();
            if draft.trust_epoch!=issuer.trust_epoch||draft.issuer_key_id!=issuer.issuer_key_id||draft.authority_checkpoint_sha256!=authority::checkpoint_digest(issuer)
                ||draft.tenant!=issuer.tenant||draft.audience!=issuer.audience{anyhow::bail!("device request issuer scope changed");}
            Ok(hex::encode(lease.sign_for(PURPOSE,&issuance_payload(draft))?))
        }).map_err(mapped)?;
    }
    admitted_issuer(state,&c,false)?;
    let digest=certificate_digest(&c);
    let count:i64=conn.query_row("SELECT COUNT(*) FROM member_device_keys WHERE server_id=?1 AND pseudonym_id=?2 AND revoked_at IS NULL",params![state.server_id,pid],|r|r.get(0))?;
    if count>=64{return Err(E2eError::BadRequest("identity has reached the active device bound".into()));}
    let collision:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM member_device_keys WHERE server_id=?1 AND pseudonym_id=?2 AND device_id=?3)",params![state.server_id,pid,c.device_id],|r|r.get(0))?;
    if collision{return Err(invalid());}
    conn.execute("INSERT INTO member_device_keys(server_id,pseudonym_id,device_id,x25519_pub_hex,device_certificate,certificate_sha256,crypto_version,ml_kem768_pub_hex) VALUES(?1,?2,?3,?4,?5,?6,2,?7)",
        params![state.server_id,pid,c.device_id,c.x25519_pub_hex,serde_json::to_string(&c).map_err(mapped)?,digest,c.ml_kem768_pub_hex])?;
    Ok((c,true))
}
pub fn context(conn:&Connection,state:&AppState,pseudonym:&str)->Result<Value,E2eError>{
    let registration:Option<(String,String,String)>=conn.query_row("SELECT topic,commitment_hex,nullifier_hex FROM zk_nullifiers WHERE pseudonym_id=?1 AND commitment_hex IS NOT NULL",
        [pseudonym],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional()?;
    let(topic,commitment,nullifier)=registration.ok_or_else(invalid)?;
    let verifier=annex_membership_proof::descriptor(Circuit::MembershipV2).map_err(mapped)?;
    authority::current(state).map_err(mapped)?.with_current(|lease|{
        lease.require_purpose(PURPOSE)?;let checkpoint=lease.checkpoint();
        let server_key=hex::encode(state.signing_key.verifying_key().to_bytes());let checkpoint_sha256=authority::checkpoint_digest(checkpoint);
        let input=json!(["annex-device-context-v2",2,lease.server_identity(),server_key,topic,commitment,nullifier,lease.epoch(),
            checkpoint.issuer_key_id,checkpoint_sha256,[verifier.protocol,verifier.suite,verifier.circuit,verifier.program_sha256],lease.root_public_hex()]).to_string().into_bytes();
        Ok(json!({"version":2,"server_identity":lease.server_identity(),"server_ed25519_pub_hex":server_key,"topic":topic,
            "commitment_hex":commitment,"nullifier_hex":nullifier,"trust_epoch":lease.epoch(),"issuer_key_id":checkpoint.issuer_key_id,
            "authority_checkpoint_sha256":checkpoint_sha256,"verifier":verifier,"root_public_hex":lease.root_public_hex(),
            "authority":lease.chain(),"signature_hex":hex::encode(lease.sign_for(PURPOSE,&input)?)}))
    }).map_err(mapped)
}
