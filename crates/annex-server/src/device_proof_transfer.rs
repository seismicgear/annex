//! Immutable public proof transfer under the current bilateral application envelope.
//! Fetching happens before a replica's SQLite writer; the final cache publication
//! reacquires all authority leases and admits the exact certificate again.
use crate::{AppState,authority_history::HistoricalRecord,device_certificates::{self as certificates,DeviceCertificate},
    federation_application as application,federation_authority,services::{e2e_service::E2eError,federation_delivery}};
use anyhow::{bail,Context,Result};
use base64::{engine::general_purpose::STANDARD,Engine};
use rusqlite::{params,Connection,OptionalExtension,TransactionBehavior};
use serde::{Deserialize,Serialize};
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,sync::{Arc,OnceLock}};
use tokio::sync::Semaphore;

const CHUNK:usize=256*1024;
const MAX_CERTIFICATES:usize=64;
const MAX_TRANSFER_BYTES:usize=64*1024*1024;
fn bound()->usize{annex_identity::zk::MAX_PROOF_WIRE_BYTES}
fn hash(bytes:&[u8])->String{hex::encode(Sha256::digest(bytes))}
fn denied(error:impl std::fmt::Display)->E2eError{E2eError::Forbidden(error.to_string())}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofChunkRequest{pub version:u8,pub proof_sha256:String,pub offset:usize,pub maximum_bytes:usize}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofChunkResponse{
    pub version:u8,pub proof_sha256:String,pub offset:usize,pub total_bytes:usize,
    pub wire_sha256:String,pub data_b64:String,
}
pub(crate) fn proof_wire(conn:&Connection,state:&AppState,digest:&str)->std::result::Result<Vec<u8>,E2eError>{
    crate::device_authority::decode_hex(digest,32).map_err(denied)?;
    let raw:Option<String>=conn.query_row("SELECT proof_json FROM pq_device_proofs WHERE server_id=?1 AND proof_sha256=?2",
        params![state.server_id,digest],|row|row.get(0)).optional()?;
    let raw=raw.ok_or_else(||E2eError::NotFound("device membership proof not retained".into()))?;
    if raw.len()>bound(){return Err(denied("stored proof exceeds its bound"));}
    let value:Value=serde_json::from_str(&raw).map_err(denied)?;
    if certificates::proof_digest(&value)?!=digest{return Err(denied("stored immutable proof digest mismatch"));}
    let proof:annex_membership_proof::Proof=serde_json::from_value(value).map_err(denied)?;
    let wire=serde_json::to_vec(&proof).map_err(denied)?;
    if wire.len()>bound(){return Err(denied("stored proof exceeds its wire bound"));}Ok(wire)
}
pub async fn receive(state:Arc<AppState>,request:ProofChunkRequest)->std::result::Result<ProofChunkResponse,E2eError>{
    if request.version!=3||request.maximum_bytes==0||request.maximum_bytes>CHUNK||request.offset>bound(){
        return Err(E2eError::BadRequest("invalid bounded proof chunk request".into()));
    }
    crate::device_authority::decode_hex(&request.proof_sha256,32).map_err(denied)?;
    let callback=state.clone();
    application::spawn_blocking(state,move||{
        federation_authority::with_transaction(&callback,||{
            application::admitted_peer(&callback)?.check_current()?;
            let conn=callback.pool.get()?;let wire=proof_wire(&conn,&callback,&request.proof_sha256)?;
            if request.offset>=wire.len(){bail!("proof chunk offset is beyond the immutable wire");}
            let end=request.offset.saturating_add(request.maximum_bytes).min(wire.len());
            let result=ProofChunkResponse{version:3,proof_sha256:request.proof_sha256,offset:request.offset,
                total_bytes:wire.len(),wire_sha256:hash(&wire),data_b64:STANDARD.encode(&wire[request.offset..end])};
            application::admitted_peer(&callback)?.check_current()?;
            federation_authority::before_commit(&callback)?;Ok(result)
        }).map_err(application::AdmissionError::from)
    }).await.map_err(|_|E2eError::Internal("proof chunk task failed".into()))?.map_err(denied)
}
fn certificates_in(value:&Value)->Result<Vec<DeviceCertificate>>{
    fn visit(value:&Value,depth:usize,budget:&mut usize,result:&mut BTreeMap<String,DeviceCertificate>)->Result<()>{
        if depth>64||*budget==0{bail!("certificate payload traversal exceeded its bound");}*budget-=1;
        match value{
            Value::Object(values)=>{
                if values.get("purpose").and_then(Value::as_str)==Some("annex-device-ownership"){
                    // Legacy certificates may be retained as migration provenance.
                    // They are never enrollments and cannot initiate current proof transfer.
                    if values.get("version").and_then(Value::as_u64)!=Some(2){return Ok(());}
                    let certificate:DeviceCertificate=serde_json::from_value(value.clone())?;
                    let digest=certificates::certificate_digest(&certificate);
                    if result.len()>=MAX_CERTIFICATES&&!result.contains_key(&digest){bail!("certificate payload exceeds its batch bound");}
                    result.insert(digest,certificate);return Ok(());
                }
                for value in values.values(){visit(value,depth+1,budget,result)?;}
            },
            Value::Array(values)=>for value in values{visit(value,depth+1,budget,result)?;},
            Value::String(raw) if raw.len()<=1024*1024&&raw.trim_start().starts_with('{')=>{
                if let Ok(value)=serde_json::from_str::<Value>(raw){visit(&value,depth+1,budget,result)?;}
            },
            _=>{},
        }Ok(())
    }
    let mut result=BTreeMap::new();visit(value,0,&mut 100_000,&mut result)?;Ok(result.into_values().collect())
}
async fn fetch(state:Arc<AppState>,peer_id:i64,certificate:&DeviceCertificate,transferred:&mut usize)->Result<Value>{
    let digest=&certificate.proof.sha256;
    let cached={
        let conn=state.pool.get()?;
        let exists:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM pq_device_proofs WHERE server_id=?1 AND proof_sha256=?2)",
            params![state.server_id,digest],|row|row.get(0))?;
        if exists{Some(proof_wire(&conn,&state,digest)?)}else{None}
    };
    if let Some(wire)=cached{return Ok(serde_json::from_slice(&wire)?);}
    let mut bytes=Vec::new();let mut advertised:Option<(usize,String)>=None;
    loop{
        let request=ProofChunkRequest{version:3,proof_sha256:digest.clone(),offset:bytes.len(),maximum_bytes:CHUNK};
        let raw=federation_delivery::request_public_authority(state.clone(),peer_id,"/api/federation/device-proofs/chunk",&serde_json::to_string(&request)?).await?;
        if raw.len()>CHUNK*2{bail!("proof chunk response exceeds its wire bound");}
        let response:ProofChunkResponse=serde_json::from_str(&raw)?;
        crate::device_authority::decode_hex(&response.wire_sha256,32)?;
        if response.version!=3||response.proof_sha256!=*digest||response.offset!=bytes.len()
            ||response.total_bytes==0||response.total_bytes>bound(){bail!("proof chunk response scope differs from its request");}
        if let Some((total,hash))=&advertised{
            if *total!=response.total_bytes||*hash!=response.wire_sha256{bail!("immutable proof changed between chunks");}
        }else{
            if transferred.saturating_add(response.total_bytes)>MAX_TRANSFER_BYTES{bail!("proof transfer batch budget reached; retry the same idempotent request");}
            bytes.reserve(response.total_bytes);advertised=Some((response.total_bytes,response.wire_sha256.clone()));
        }
        let chunk=STANDARD.decode(&response.data_b64)?;
        if STANDARD.encode(&chunk)!=response.data_b64||chunk.is_empty()||chunk.len()>CHUNK
            ||bytes.len().saturating_add(chunk.len())>response.total_bytes{bail!("invalid canonical proof chunk");}
        *transferred=transferred.checked_add(chunk.len()).context("proof transfer budget overflow")?;
        bytes.extend_from_slice(&chunk);
        if bytes.len()==response.total_bytes{
            if hash(&bytes)!=response.wire_sha256{bail!("proof wire digest mismatch");}break;
        }
    }
    let proof:Value=serde_json::from_slice(&bytes)?;
    if certificates::proof_digest(&proof)?!=*digest{bail!("proof reference digest mismatch");}Ok(proof)
}
async fn retain(state:Arc<AppState>,peer_id:i64,value:&Value,historical:Option<&[HistoricalRecord]>)->Result<()>{
    static SERIAL:OnceLock<Semaphore>=OnceLock::new();
    let _permit=SERIAL.get_or_init(||Semaphore::new(1)).try_acquire()
        .map_err(|_|anyhow::anyhow!("device proof transfer is busy; retry the same idempotent request"))?;
    let certificates=certificates_in(value)?;let mut transferred=0usize;
    for certificate in certificates{
        let history=if let Some(records)=historical{
            let record=records.iter().find(|record|record.contains_certificate(&certificate))
                .context("historical proof is outside the exact freshly admitted records")?;
            record.check_current(&state)?;Some(record.clone())
        }else{None};
        let proof=fetch(state.clone(),peer_id,&certificate,&mut transferred).await?;
        if let Some(record)=&history{record.check_current(&state)?;}
        let callback=state.clone();
        application::spawn_blocking(state.clone(),move||{
            let operation=||->Result<()>{
                certificates::verify_transfer_proof(&callback,&certificate,&proof,history.as_ref())?;
                federation_authority::with_transaction(&callback,||{
                    if let Some(record)=&history{record.check_current(&callback)?;}
                    let mut conn=callback.pool.get()?;let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    certificates::retain_proof(&tx,&callback,&certificate,&proof)?;
                    if let Some(record)=&history{
                        certificates::verify_historical_certificate_proof(&tx,&callback,&certificate,&certificate.pseudonym_id,record)?;
                        record.check_current(&callback)?;
                    }else{certificates::verify_published_certificate(&tx,&callback,&certificate,&certificate.pseudonym_id)?;}
                    federation_authority::before_commit(&callback)?;tx.commit()?;Ok(())
                })
            };operation().map_err(application::AdmissionError::from)
        }).await.context("proof cache task failed")??;
    }Ok(())
}
pub async fn retain_payload_proofs(state:Arc<AppState>,peer_id:i64,value:&Value)->Result<()>{
    retain(state,peer_id,value,None).await
}
pub(crate) async fn retain_historical_payload_proofs(state:Arc<AppState>,peer_id:i64,value:&Value,records:&[HistoricalRecord])->Result<()>{
    retain(state,peer_id,value,Some(records)).await
}
