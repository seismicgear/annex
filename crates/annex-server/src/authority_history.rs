//! Private, exact-record historical admission anchored by a fresh current authority response.
use crate::{AppState,device_authority,device_authority_peer,federation_authority,
    device_certificates::DeviceCertificate,
    services::channel_authority::{self as a,AuthorityBinding,CatchupBatch,EventRecord,OperationReceipt,SignedRequest}};
use anyhow::{bail,Context,Result};
use serde_json::Value;
use std::{sync::{Arc,Mutex,OnceLock},cell::RefCell,collections::BTreeMap};
thread_local! {static ACTIVE:RefCell<Vec<HistoricalRecord>>=const{RefCell::new(Vec::new())};}
struct ActiveScope;
impl Drop for ActiveScope{fn drop(&mut self){ACTIVE.with(|active|{active.borrow_mut().pop();});}}


#[derive(Clone)]
enum CurrentIssuer {Local(Arc<device_authority::DeviceAuthority>),Peer(Arc<device_authority_peer::PeerAuthority>)}
#[derive(Clone)]
struct Endorsement {server_id:i64,identity:String,channel:String,signature:String,expires_at:u64,current:CurrentIssuer}
impl Endorsement {
    fn check(&self,state:&AppState)->Result<()>{
        if state.server_id!=self.server_id||device_authority::now()?>=self.expires_at{bail!("historical admission expired or changed its local scope");}
        let token=federation_authority::parse_token(&self.signature)?;
        match &self.current {
            CurrentIssuer::Local(authority)=>authority.with_current(|lease|{
                lease.require_purpose("annex-channel-authority")?;
                if lease.server_identity()!=self.identity||token.trust_epoch!=lease.epoch()
                    ||token.key_id!=lease.checkpoint().issuer_key_id||token.checkpoint_sha256!=device_authority::checkpoint_digest(lease.checkpoint()){
                    bail!("historical response was superseded");
                }
                annex_pq::signatures::DualPublic::from_bytes(&lease.public_key_bytes())?.verify(
                    &token.canonical(),&device_authority::decode_hex(&token.signature_hex,4691)?)?;lease.check()
            }),
            CurrentIssuer::Peer(authority)=>authority.with_current(|lease|{
                if lease.server_identity()!=self.identity||token.trust_epoch!=lease.epoch()
                    ||token.key_id!=lease.checkpoint().issuer_key_id||token.checkpoint_sha256!=device_authority::checkpoint_digest(lease.checkpoint()){
                    bail!("historical response was superseded");
                }
                lease.verify(token.trust_epoch,&token.checkpoint_sha256,"annex-channel-authority",&token.canonical(),
                    &device_authority::decode_hex(&token.signature_hex,4691)?,true)
            }),
        }
    }
}
/// No public constructor and no serde implementation. A stored JSON value cannot forge admission.
#[derive(Clone)]
pub(crate) struct HistoricalRecord {endorsement:Arc<Endorsement>,record:EventRecord,extra:Option<(Vec<u8>,String)>}
impl HistoricalRecord {
    pub(crate) fn check_current(&self,state:&AppState)->Result<()>{self.endorsement.check(state)}
    pub(crate) fn authority_identity(&self)->&str{&self.endorsement.identity}
    pub(crate) fn channel_id(&self)->&str{&self.endorsement.channel}
    pub(crate) fn record(&self)->&EventRecord{&self.record}
    pub(crate) fn with_scope<T>(&self,state:&AppState,effect:impl FnOnce()->Result<T>)->Result<T>{
        self.check_current(state)?;ACTIVE.with(|active|active.borrow_mut().push(self.clone()));let _scope=ActiveScope;
        let result=effect();self.check_current(state)?;result
    }
    pub(crate) fn matches_record(&self,record:&EventRecord)->bool{
        serde_json::to_value(record).ok()==serde_json::to_value(&self.record).ok()
    }
    pub(crate) fn contains_certificate(&self,certificate:&DeviceCertificate)->bool{
        let target=match serde_json::to_value(certificate){Ok(value)=>value,Err(_)=>return false};
        let value=match &self.record{EventRecord::Present(event)=>&event.payload,EventRecord::Removed(_)=>return false};
        let certificate_hash=crate::device_certificates::certificate_digest(certificate);
        fn contains(value:&Value,target:&Value,certificate_hash:&str,depth:usize,budget:&mut usize)->bool{
            if depth>64||*budget==0{return false;}*budget-=1;
            if value==target{return true;}
            match value{
                Value::Array(values)=>values.iter().any(|value|contains(value,target,certificate_hash,depth+1,budget)),
                Value::Object(values)=>values.iter().any(|(key,value)|{
                    (matches!(key.as_str(),"certificate_sha256"|"signer_certificate_sha256"|"sender_certificate_sha256"|"recipient_certificate_sha256")&&value.as_str()==Some(certificate_hash))
                        ||(key=="wrap_digests"&&value.as_array().is_some_and(|rows|rows.iter().any(|row|
                            row.as_array().is_some_and(|tuple|tuple.len()==4&&tuple[2].as_str()==Some(certificate_hash)))))
                        ||contains(value,target,certificate_hash,depth+1,budget)
                }),
                Value::String(value) if value.len()<=64*1024&&value.trim_start().starts_with('{')=>{
                    serde_json::from_str::<Value>(value).is_ok_and(|value|contains(&value,target,certificate_hash,depth+1,budget))
                }
                _=>false,
            }
        }
        contains(value,&target,&certificate_hash,0,&mut 100_000)
    }
    pub(crate) fn contains_manifest(&self,event:&crate::services::channel_manifest::SignedManifestEvent)->bool{
        let target=match serde_json::to_value(event){Ok(value)=>value,Err(_)=>return false};
        fn contains(value:&Value,target:&Value,depth:usize,budget:&mut usize)->bool{
            if depth>64||*budget==0{return false;}*budget-=1;if value==target{return true;}
            match value{Value::Array(values)=>values.iter().any(|value|contains(value,target,depth+1,budget)),
                Value::Object(values)=>values.values().any(|value|contains(value,target,depth+1,budget)),
                Value::String(value) if value.len()<=1024*1024&&value.trim_start().starts_with('{')=>serde_json::from_str::<Value>(value).is_ok_and(|value|contains(&value,target,depth+1,budget)),_=>false}
        }
        match &self.record{EventRecord::Present(record)=>contains(&record.payload,&target,0,&mut 100_000),_=>false}
    }
    pub(crate) fn permits_authority_signature(&self,bytes:&[u8],signature:&str)->bool{
        if self.extra.as_ref().is_some_and(|(payload,retained)|payload==bytes&&retained==signature){return true;}
        match &self.record{
            EventRecord::Present(event)=>event.signature==signature&&a::canonical_json(&event.header.signing_value()).as_bytes()==bytes,
            EventRecord::Removed(event)=>(event.signature==signature&&a::canonical_json(&event.header.signing_value()).as_bytes()==bytes)
                ||(event.removal_signature==signature&&a::canonical_json(&event.signing_value()).as_bytes()==bytes),
        }
    }
}
fn current(state:&AppState,identity:&str)->Result<CurrentIssuer>{
    let local=device_authority::current(state)?;
    if local.server_identity()==identity{Ok(CurrentIssuer::Local(local))}
    else{Ok(CurrentIssuer::Peer(device_authority_peer::for_identity(state,identity,"annex-channel-authority")?))}
}
fn record_structure(bound:&AuthorityBinding,record:&EventRecord)->Result<()>{
    let h=record.header();
    if h.version!=1||h.authority_identity!=bound.authority_identity||h.channel_id!=bound.channel_id||h.seq<=0
        ||h.seq>9_007_199_254_740_991||h.event_hash()!=record.hash(){bail!("historical record binding mismatch");}
    annex_types::clock::Timestamp::parse_rfc3339(&h.created_at)?;
    match record{
        EventRecord::Present(event)=>{
            if a::digest(&event.payload)!=h.payload_hash||a::canonical_json(&event.payload).len()>16*1024*1024{bail!("historical payload digest mismatch");}
            a::validate_snapshot_identifiers(&event.payload)?;
        }
        EventRecord::Removed(event)=>{
            if event.removal_seq<=h.seq||event.removal_seq>9_007_199_254_740_991
                ||!matches!(event.reason.as_str(),"deleted"|"retention"|"channel_deleted"|"post_quantum_migration"){
                bail!("historical removal record is invalid");
            }
            device_authority::decode_hex(&event.removal_hash,32)?;
        }
    }Ok(())
}
/// Called only for an actual fresh request/current signed response before its writer transaction.
pub(crate) fn admit_batch(state:&AppState,bound:&AuthorityBinding,request:&SignedRequest,batch:&CatchupBatch)->Result<Vec<HistoricalRecord>>{
    let timestamp=annex_types::clock::Timestamp::parse_rfc3339(&request.created_at)?.timestamp();
    let now=device_authority::now()?;
    if timestamp<0||now.saturating_sub(timestamp as u64)>120||(timestamp as u64)>now.saturating_add(15)
        ||request.nonce.len()<16||request.nonce.len()>256||request.authority_identity!=bound.authority_identity
        ||request.channel_id!=bound.channel_id||batch.version!=1||batch.authority_identity!=bound.authority_identity
        ||batch.channel_id!=bound.channel_id||batch.request_hash!=a::digest(&request.signing_value())
        ||batch.after_seq!=bound.head_seq||batch.records.len()>64||batch.head_seq<bound.head_seq
        ||batch.head_seq>9_007_199_254_740_991{bail!("historical batch does not match its fresh request and pinned scope");}
    let local=device_authority::current(state)?;
    if request.requesting_identity!=local.server_identity(){bail!("historical request was not made by this local authority");}
    federation_authority::verify_current(state,local.server_identity(),"annex-channel-authority",
        a::canonical_json(&request.signing_value()).as_bytes(),&request.signature)?;
    let payload=a::canonical_json(&batch.signing_value()).into_bytes();
    federation_authority::verify_current(state,&bound.authority_identity,"annex-channel-authority",&payload,&batch.signature)?;
    if batch.access_revoked&&(!batch.records.is_empty()||batch.more){bail!("revoked historical admission contains payloads");}
    let expires_at=(timestamp as u64).checked_add(120).context("historical deadline overflow")?;
    let endorsement=Arc::new(Endorsement{server_id:state.server_id,identity:bound.authority_identity.clone(),channel:bound.channel_id.clone(),
        signature:batch.signature.clone(),expires_at,current:current(state,&bound.authority_identity)?});
    let mut seq=bound.head_seq;let mut previous=bound.head_hash.as_str();let mut result=Vec::with_capacity(batch.records.len());
    for record in &batch.records{
        record_structure(bound,record)?;
        if record.header().seq!=seq+1||record.header().previous_hash!=previous{bail!("historical ancestry contains a gap or fork");}
        let history=HistoricalRecord{endorsement:endorsement.clone(),record:record.clone(),extra:None};
        match record{
            EventRecord::Present(event)=>federation_authority::verify_historical(state,&bound.authority_identity,
                a::canonical_json(&event.header.signing_value()).as_bytes(),&event.signature,&history)?,
            EventRecord::Removed(event)=>{
                federation_authority::verify_historical(state,&bound.authority_identity,
                    a::canonical_json(&event.header.signing_value()).as_bytes(),&event.signature,&history)?;
                federation_authority::verify_historical(state,&bound.authority_identity,
                    a::canonical_json(&event.signing_value()).as_bytes(),&event.removal_signature,&history)?;
            }
        }
        seq=record.header().seq;previous=record.hash();result.push(history);
    }
    if !batch.access_revoked&&(seq>batch.head_seq||batch.more!=(seq<batch.head_seq)||(seq==batch.head_seq&&previous!=batch.head_hash)){
        bail!("historical batch does not reach its declared current head");
    }
    endorsement.check(state)?;
    remember_head(state,bound,batch,endorsement)?;
    Ok(result)
}

pub(crate) fn for_record(state:&AppState,record:&EventRecord)->Result<Option<HistoricalRecord>>{
    let found=ACTIVE.with(|active|active.borrow().iter().rev().find(|history|history.matches_record(record)).cloned());
    if let Some(history)=&found{history.check_current(state)?;}Ok(found)
}
/// A retry may return a previously accepted record. Only this fresh, nonce-bound
/// current response can admit its exact historic bytes; a saved receipt cannot.
pub(crate) fn admit_receipt(state:&AppState,bound:&AuthorityBinding,request:&SignedRequest,receipt:&OperationReceipt)->Result<HistoricalRecord>{
    let timestamp=annex_types::clock::Timestamp::parse_rfc3339(&request.created_at)?.timestamp();
    let now=device_authority::now()?;
    if timestamp<0||now.saturating_sub(timestamp as u64)>120||(timestamp as u64)>now.saturating_add(15)
        ||request.nonce.len()<16||request.nonce.len()>256||request.authority_identity!=bound.authority_identity
        ||request.channel_id!=bound.channel_id||receipt.version!=1||receipt.authority_identity!=bound.authority_identity
        ||receipt.channel_id!=bound.channel_id||receipt.request_hash!=a::digest(&request.signing_value())
        ||receipt.operation_hash!=request.operation_hash()||receipt.accepted_seq!=receipt.record.header().seq
        ||receipt.accepted_hash!=receipt.record.hash(){bail!("historic receipt does not match a fresh request");}
    let local=device_authority::current(state)?;
    if request.requesting_identity!=local.server_identity(){bail!("receipt request belongs to another local authority");}
    federation_authority::verify_current(state,local.server_identity(),"annex-channel-authority",
        a::canonical_json(&request.signing_value()).as_bytes(),&request.signature)?;
    let payload=a::canonical_json(&receipt.signing_value()).into_bytes();
    federation_authority::verify_current(state,&bound.authority_identity,"annex-channel-authority",&payload,&receipt.signature)?;
    record_structure(bound,&receipt.record)?;
    let history=HistoricalRecord{endorsement:Arc::new(Endorsement{server_id:state.server_id,identity:bound.authority_identity.clone(),
        channel:bound.channel_id.clone(),signature:receipt.signature.clone(),expires_at:(timestamp as u64).checked_add(120).context("receipt expiry overflow")?,
        current:current(state,&bound.authority_identity)?}),record:receipt.record.clone(),extra:None};
    history.with_scope(state,||Ok(a::verify_record(state,bound,&receipt.record)?))?;
    Ok(history)
}
pub(crate) fn for_certificate(state:&AppState,certificate:&DeviceCertificate)->Result<Option<HistoricalRecord>>{
    let found=ACTIVE.with(|active|active.borrow().iter().rev().find(|history|history.contains_certificate(certificate)).cloned());
    if let Some(history)=&found{history.check_current(state)?;}Ok(found)
}
/// A local authoritative row may be freshly endorsed only under its actual current
/// writer/read admission; imported replicas cannot mint this capability.
pub(crate) fn admit_local_record(state:&AppState,conn:&rusqlite::Connection,bound:&AuthorityBinding,record:&EventRecord)->Result<HistoricalRecord>{
    if !bound.local_authority||bound.authority_identity!=crate::device_certificates::server_identity(state){bail!("local history capability requires the actual channel authority");}
    record_structure(bound,record)?;
    let recorded:(String,String)=conn.query_row("SELECT event_hash,header_json FROM channel_authority_events WHERE server_id=?1 AND channel_id=?2 AND event_seq=?3",
        rusqlite::params![state.server_id,bound.channel_id,record.header().seq],|row|Ok((row.get(0)?,row.get(1)?)))?;
    let header:crate::services::channel_authority::EventHeader=serde_json::from_str(&recorded.1)?;
    if recorded.0!=record.hash()||header.event_hash()!=record.header().event_hash()||record.header().seq>bound.head_seq{
        bail!("local historical record is not the retained authoritative row");
    }
    let payload=serde_json::json!(["annex-current-local-history-v3",bound.authority_identity,bound.channel_id,bound.head_seq,bound.head_hash,record]).to_string().into_bytes();
    let signature=federation_authority::sign(state,"annex-channel-authority",&payload)?;
    let history=HistoricalRecord{endorsement:Arc::new(Endorsement{server_id:state.server_id,identity:bound.authority_identity.clone(),
        channel:bound.channel_id.clone(),signature,expires_at:device_authority::now()?.saturating_add(60),current:current(state,&bound.authority_identity)?}),record:record.clone(),extra:None};
    match record{
        EventRecord::Present(event)=>federation_authority::verify_historical(state,&bound.authority_identity,
            a::canonical_json(&event.header.signing_value()).as_bytes(),&event.signature,&history)?,
        EventRecord::Removed(event)=>{
            federation_authority::verify_historical(state,&bound.authority_identity,
                a::canonical_json(&event.header.signing_value()).as_bytes(),&event.signature,&history)?;
            federation_authority::verify_historical(state,&bound.authority_identity,
                a::canonical_json(&event.signing_value()).as_bytes(),&event.removal_signature,&history)?;
        }
    }Ok(history)
}

#[derive(Clone)]
struct CurrentHead{endorsement:Arc<Endorsement>,seq:i64,hash:String}
static HEADS:OnceLock<Mutex<BTreeMap<(usize,String),CurrentHead>>>=OnceLock::new();
fn remember_head(state:&AppState,bound:&AuthorityBinding,batch:&CatchupBatch,endorsement:Arc<Endorsement>)->Result<()>{
    let key=(std::ptr::from_ref(state) as usize,bound.channel_id.clone());
    let mut heads=HEADS.get_or_init(||Mutex::new(BTreeMap::new())).lock().map_err(|_|anyhow::anyhow!("historical head cache poisoned"))?;
    if batch.access_revoked{heads.remove(&key);return Ok(());}
    if !batch.more{
        let now=device_authority::now()?;heads.retain(|_,head|head.endorsement.expires_at>now);
        if heads.len()>=128&&!heads.contains_key(&key){
            if let Some(old)=heads.iter().min_by_key(|(_,head)|head.endorsement.expires_at).map(|(key,_)|key.clone()){heads.remove(&old);}
        }
        heads.insert(key,CurrentHead{endorsement,seq:batch.head_seq,hash:batch.head_hash.clone()});
    }Ok(())
}
fn retained_head(state:&AppState,bound:&AuthorityBinding)->Result<CurrentHead>{
    let key=(std::ptr::from_ref(state) as usize,bound.channel_id.clone());
    let head=HEADS.get_or_init(||Mutex::new(BTreeMap::new())).lock().map_err(|_|anyhow::anyhow!("historical head cache poisoned"))?
        .get(&key).cloned().context("fresh independently signed authority head is required")?;
    head.endorsement.check(state)?;
    if head.endorsement.identity!=bound.authority_identity||head.endorsement.channel!=bound.channel_id{bail!("historical head scope changed");}
    Ok(head)
}
fn history_from_head(state:&AppState,bound:&AuthorityBinding,head:&CurrentHead,record:&EventRecord)->Result<HistoricalRecord>{
    record_structure(bound,record)?;
    let history=HistoricalRecord{endorsement:head.endorsement.clone(),record:record.clone(),extra:None};
    history.with_scope(state,||Ok(a::verify_record(state,bound,record)?))?;Ok(history)
}
/// Derive a read-only exact-record capability from current endorsed ancestry,
/// never from a saved JSON witness or an accepted-epoch bypass.
pub(crate) fn for_stored_record(state:&AppState,conn:&rusqlite::Connection,bound:&AuthorityBinding,record:&EventRecord)->Result<HistoricalRecord>{
    // During reconstruction the freshly endorsed exact child also authenticates
    // its retained predecessor chain. This cannot turn an unrelated stored row
    // into history: the entire path to that signed previous_hash is checked.
    let active=ACTIVE.with(|active|active.borrow().iter().rev().find(|history|
        history.authority_identity()==bound.authority_identity&&history.channel_id()==bound.channel_id
            &&history.record.header().seq>=record.header().seq).cloned());
    if let Some(history)=&active{
        history.check_current(state)?;
        if history.matches_record(record){return Ok(history.clone());}
    }
    let head=match active{Some(history)=>CurrentHead{endorsement:history.endorsement.clone(),
        seq:history.record.header().seq-1,hash:history.record.header().previous_hash.clone()},
        None=>retained_head(state,bound)?};
    if record.header().seq>head.seq||head.seq>bound.head_seq{bail!("stored history is outside the fresh signed head");}
    let mut stmt=conn.prepare("SELECT event_seq,event_hash,header_json FROM channel_authority_events WHERE server_id=?1 AND channel_id=?2 AND event_seq>=?3 AND event_seq<=?4 ORDER BY event_seq")?;
    let mut rows=stmt.query(rusqlite::params![state.server_id,bound.channel_id,record.header().seq,head.seq])?;
    let mut seq=record.header().seq;let mut previous=record.header().previous_hash.clone();let mut count=0usize;
    while let Some(row)=rows.next()?{
        count+=1;if count>1_000_000{bail!("historical ancestry exceeds the bounded read");}
        let row_seq:i64=row.get(0)?;let hash:String=row.get(1)?;let header:a::EventHeader=serde_json::from_str(&row.get::<_,String>(2)?)?;
        if row_seq!=seq||header.seq!=seq||header.authority_identity!=bound.authority_identity||header.channel_id!=bound.channel_id
            ||header.previous_hash!=previous||header.event_hash()!=hash||(seq==record.header().seq&&hash!=record.hash()){
            bail!("stored historical ancestry is incomplete or changed");
        }
        previous=hash;seq=seq.checked_add(1).context("historical sequence overflow")?;
    }
    if seq!=head.seq+1||previous!=head.hash{bail!("stored record does not reach the fresh current head");}
    history_from_head(state,bound,&head,record)
}
/// Historical receipt reconstruction resolves a manifest only through the
/// exact persisted authority record and its currently endorsed ancestry.
pub(crate) fn for_stored_manifest(state:&AppState,conn:&rusqlite::Connection,
    signed:&crate::services::channel_manifest::SignedManifestEvent)->Result<HistoricalRecord>{
    if let Some(history)=ACTIVE.with(|active|active.borrow().iter().rev().find(|history|history.contains_manifest(signed)).cloned()){
        history.check_current(state)?;return Ok(history);
    }
    let bound=a::binding(conn,state,&signed.channel_id)?;
    if bound.authority_identity!=signed.authority_identity{bail!("historical manifest authority changed");}
    let kinds=[serde_json::to_string(&a::EventKind::ManifestChanged)?,serde_json::to_string(&a::EventKind::ManifestHistoryImported)?];
    let mut stmt=conn.prepare("SELECT header_json,event_hash,signature,payload_json FROM channel_authority_events WHERE server_id=?1 AND channel_id=?2 AND event_kind IN(?3,?4) AND payload_json IS NOT NULL ORDER BY event_seq")?;
    let mut rows=stmt.query(rusqlite::params![state.server_id,signed.channel_id,kinds[0],kinds[1]])?;
    let target=serde_json::to_value(signed)?;let mut count=0usize;
    while let Some(row)=rows.next()?{
        count+=1;if count>1_000_000{bail!("manifest ancestry exceeds the bounded reconstruction");}
        let raw=state.message_cipher().decrypt(&row.get::<_,String>(3)?)?;
        let payload:Value=serde_json::from_str(&raw)?;
        if payload.get("manifest_event")!=Some(&target){continue;}
        let record=EventRecord::Present(a::AuthorityEvent{header:serde_json::from_str(&row.get::<_,String>(0)?)?,
            event_hash:row.get(1)?,signature:row.get(2)?,payload});
        let history=if bound.local_authority{admit_local_record(state,conn,&bound,&record)?}
            else{for_stored_record(state,conn,&bound,&record)?};
        if !history.contains_manifest(signed){bail!("retained manifest is outside the authenticated record");}
        history.check_current(state)?;return Ok(history);
    }
    bail!("historical manifest lacks its current-authority endorsed source record")
}
/// Bounded staged headers are checked once before any reconstruction mutation.
pub(crate) struct CompleteHistory{head:CurrentHead,hashes:BTreeMap<i64,String>}
pub(crate) fn complete_staged(state:&AppState,conn:&rusqlite::Connection,bound:&AuthorityBinding,request:&SignedRequest,batch:&CatchupBatch,operation:&str)->Result<CompleteHistory>{
    admit_batch(state,bound,request,batch)?;
    if !batch.records.is_empty()||batch.more||batch.access_revoked||batch.head_seq!=bound.head_seq||batch.head_hash!=bound.head_hash{
        bail!("reconstruction requires a fresh exact complete head");
    }
    let head=retained_head(state,bound)?;let mut hashes=BTreeMap::new();let mut seq=1i64;let mut previous=String::new();
    let mut stmt=conn.prepare("SELECT event_seq,event_hash,header_json FROM channel_reconciliation_records WHERE server_id=?1 AND channel_id=?2 AND operation_id=?3 ORDER BY event_seq")?;
    let mut rows=stmt.query(rusqlite::params![state.server_id,bound.channel_id,operation])?;
    while let Some(row)=rows.next()?{
        if hashes.len()>=1_000_000{bail!("staged historical record bound exceeded");}
        let row_seq:i64=row.get(0)?;let hash:String=row.get(1)?;let header:a::EventHeader=serde_json::from_str(&row.get::<_,String>(2)?)?;
        if row_seq!=seq||header.seq!=seq||header.authority_identity!=bound.authority_identity||header.channel_id!=bound.channel_id
            ||header.previous_hash!=previous||header.event_hash()!=hash{bail!("staged historical ancestry is incomplete or changed");}
        hashes.insert(seq,hash.clone());previous=hash;seq=seq.checked_add(1).context("historical sequence overflow")?;
    }
    if seq!=head.seq+1||previous!=head.hash{bail!("staged ancestry does not reach the current endorsed head");}
    head.endorsement.check(state)?;Ok(CompleteHistory{head,hashes})
}
impl CompleteHistory{
    pub(crate) fn record(&self,state:&AppState,bound:&AuthorityBinding,record:&EventRecord)->Result<HistoricalRecord>{
        if self.hashes.get(&record.header().seq).map(String::as_str)!=Some(record.hash()){bail!("record is outside the endorsed complete ancestry");}
        if let EventRecord::Removed(removed)=record{
            if self.hashes.get(&removed.removal_seq)!=Some(&removed.removal_hash){bail!("removal is outside the endorsed complete ancestry");}
        }
        history_from_head(state,bound,&self.head,record)
    }
    pub(crate) fn verify_saved_receipt(&self,state:&AppState,bound:&AuthorityBinding,request:&SignedRequest,receipt:&OperationReceipt)->Result<()>{
        let mut history=self.record(state,bound,&receipt.record)?;
        if receipt.version!=1||receipt.authority_identity!=bound.authority_identity||receipt.channel_id!=bound.channel_id
            ||receipt.request_hash!=a::digest(&request.signing_value())||receipt.operation_hash!=request.operation_hash()
            ||receipt.accepted_seq!=receipt.record.header().seq||receipt.accepted_hash!=receipt.record.hash(){
            bail!("saved receipt differs from the independently endorsed record or original intent");
        }
        let bytes=a::canonical_json(&receipt.signing_value()).into_bytes();
        history.extra=Some((bytes.clone(),receipt.signature.clone()));
        federation_authority::verify_historical(state,&bound.authority_identity,&bytes,&receipt.signature,&history)?;
        self.head.endorsement.check(state)
    }
}
