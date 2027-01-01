//! Explicit ciphertext migration under the channel's current device authority.
use super::{content_migration as migration,e2e_service::{self as e2e,E2eError},upload_service as uploads};
use crate::{device_authority as native,AppState};
use annex_pq::custody::{HeldFile,create_owner_directory,create_owner_file,open_owner_file};
use base64::{engine::general_purpose::STANDARD,Engine};
use rusqlite::{params,Connection,OptionalExtension,Transaction};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use std::{io::{Read,Seek,SeekFrom,Write},path::Path};
use migration::{bad,denied,mapped,sha,canonical,PURPOSE,Item};
pub const CHUNK_BYTES:usize=256*1024;
pub const MAX_CIPHERTEXT_BYTES:u64=50*1024*1024+28;
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query{
    pub purpose:String,pub source_sha256:String,pub device_id:String,
    pub target_epoch:Option<i64>,pub target_key_id:Option<String>,pub target_sha256:Option<String>,
    pub receipt:Option<String>,
}
#[derive(Clone)]
struct Source{
    id:String,path:String,bytes:u64,ciphertext_sha256:String,epoch:Option<i64>,key_id:Option<String>,
    uploader:String,origin_identity:String,originating_server:String,category:String,message_id:Option<String>,
}
fn query(query:&Query)->Result<(),E2eError>{
    if query.purpose!=PURPOSE||!e2e::lower_hex(&query.source_sha256)||!e2e::lower_hex(&query.device_id)
        ||query.target_sha256.as_ref().is_some_and(|value|!e2e::lower_hex(value))
        ||query.target_key_id.as_ref().is_some_and(|value|!e2e::lower_hex(value))
        ||query.receipt.as_deref().is_some_and(|value|!matches!(value,"1"|"true")){
        return Err(bad("explicit attachment migration context is invalid"));
    }Ok(())
}
fn source(conn:&Connection,state:&AppState,channel:&str,pid:&str,id:&str,expected:&str)->Result<Source,E2eError>{
    if !uploads::canonical_uuid(id){return Err(bad("attachment identifier is not canonical"));}
    let row:Option<(String,i64,Option<String>,Option<i64>,Option<String>,String,String,i64,String)>=conn.query_row(
        "SELECT storage_path,size_bytes,ciphertext_sha256,epoch,key_id,uploader_pseudonym,lifecycle,encrypted,category FROM uploads WHERE server_id=?1 AND channel_id=?2 AND upload_id=?3 AND purpose IN('chat','federated_chat')",
        params![state.server_id,channel,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?))).optional()?;
    let (path,bytes,digest,epoch,key_id,uploader,lifecycle,encrypted,category)=row.ok_or_else(||E2eError::NotFound("retained attachment is absent".into()))?;
    if bytes<28||bytes as u64>MAX_CIPHERTEXT_BYTES||encrypted!=1||!matches!(lifecycle.as_str(),"ready"|"legacy"){
        return Err(denied("attachment is not a retained bounded ciphertext object"));
    }
    // Retained publication is an exact message/attachment relation. A moderator
    // never acquires a foreign member's unrelated unpublished upload.
    let published:bool=conn.query_row("SELECT EXISTS(
        SELECT 1 FROM message_uploads a JOIN messages m ON m.server_id=a.server_id AND m.message_id=a.message_id
         WHERE a.server_id=?1 AND a.upload_id=?3 AND m.channel_id=?2 AND m.deleted_at IS NULL AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now'))
        UNION ALL
        SELECT 1 FROM pq_attachment_publications a JOIN messages m ON m.server_id=a.server_id AND m.message_id=a.message_id
         WHERE a.server_id=?1 AND a.upload_id=?3 AND a.channel_id=?2 AND m.deleted_at IS NULL AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now'))
        UNION ALL
        SELECT 1 FROM channel_authority_attachment_bindings a JOIN messages m ON m.server_id=a.server_id AND m.message_id=a.message_id
         WHERE a.server_id=?1 AND a.attachment_id=?3 AND a.channel_id=?2 AND a.removed_reason IS NULL AND m.deleted_at IS NULL AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now'))
        UNION ALL
        SELECT 1 FROM channel_authority_attachment_bindings a JOIN messages m ON m.server_id=a.server_id AND m.message_id=a.message_id
         WHERE a.server_id=?1 AND a.attachment_id=?3 AND a.channel_id=?2 AND a.removed_reason='detached' AND m.deleted_at IS NULL AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now'))
    )",params![state.server_id,channel,id],|r|r.get(0))?;
    if !published&&uploader!=pid{return Err(denied("attachment has no retained publication for this member"));}
    let root=super::channel_manifest::authority_identity(conn,state,channel)?;
    let descriptor:Option<String>=conn.query_row("SELECT descriptor_json FROM channel_authority_attachment_bindings WHERE server_id=?1 AND channel_id=?2 AND attachment_id=?3",
        params![state.server_id,channel,id],|r|r.get(0)).optional()?;
    let local_origin=state.get_public_url().trim_end_matches('/').to_owned();
    let (origin_identity,originating_server)=if let Some(raw)=descriptor{
        if raw.len()>64*1024{return Err(denied("retained attachment provenance exceeds its bound"));}
        let value:Value=serde_json::from_str(&raw).map_err(mapped)?;
        (value.get("origin_identity").or_else(||value.get("originIdentity")).and_then(Value::as_str).unwrap_or(&root).to_owned(),
         value.get("originating_server").or_else(||value.get("originatingServer")).and_then(Value::as_str).unwrap_or(&local_origin).to_owned())
    }else{(root,local_origin)};
    let held=HeldFile::open(&uploads::confined_path(Path::new(&state.upload_dir),&path,false).map_err(mapped)?,MAX_CIPHERTEXT_BYTES as usize,false).map_err(mapped)?;
    let actual=hex::encode(held.sha256().map_err(mapped)?);
    if held.len()!=bytes as u64||actual!=expected||digest.as_ref().is_some_and(|value|value!=&actual){return Err(denied("retained attachment bytes changed"));}
    held.check().map_err(mapped)?;
    let message_id:Option<String>=conn.query_row("SELECT message_id FROM channel_authority_attachment_bindings WHERE server_id=?1 AND channel_id=?2 AND attachment_id=?3 UNION SELECT message_id FROM pq_attachment_publications WHERE server_id=?1 AND channel_id=?2 AND upload_id=?3 ORDER BY message_id LIMIT 1",params![state.server_id,channel,id],|r|r.get(0)).optional()?;
    Ok(Source{id:id.into(),path,bytes:bytes as u64,ciphertext_sha256:actual,epoch,key_id,uploader,origin_identity,originating_server,category,message_id})
}
fn public_source(value:&Source)->Value{
    json!({"attachment_id":value.id,"source_sha256":value.ciphertext_sha256,"ciphertext_bytes":value.bytes,
        "epoch":value.epoch,"key_id":value.key_id,"uploader_pseudonym":value.uploader,
        "origin_identity":value.origin_identity,"originating_server":value.originating_server,"message_id":value.message_id,"category":value.category})
}
pub fn read(conn:&Connection,state:&AppState,channel:&str,pid:&str,id:&str,q:&Query,offset:u64,maximum:usize)->Result<Value,E2eError>{
    query(q)?;migration::current_device(conn,state,channel,pid,&q.device_id,false)?;
    if q.receipt.is_some()||maximum==0||maximum>CHUNK_BYTES{return Err(bad("attachment read chunk is invalid"));}
    let value=source(conn,state,channel,pid,id,&q.source_sha256)?;
    if offset>value.bytes{return Err(bad("attachment read offset is outside retained bytes"));}
    let held=HeldFile::open(&uploads::confined_path(Path::new(&state.upload_dir),&value.path,false).map_err(mapped)?,MAX_CIPHERTEXT_BYTES as usize,false).map_err(mapped)?;
    if held.len()!=value.bytes||hex::encode(held.sha256().map_err(mapped)?)!=value.ciphertext_sha256{return Err(denied("retained attachment changed before read"));}
    let mut file=held.try_clone_file().map_err(mapped)?;file.seek(SeekFrom::Start(offset)).map_err(mapped)?;
    let mut bytes=vec![0u8;maximum.min((value.bytes-offset) as usize)];file.read_exact(&mut bytes).map_err(mapped)?;held.check().map_err(mapped)?;
    let mut result=public_source(&value);result["version"]=json!(3);result["offset"]=json!(offset);result["data_b64"]=json!(STANDARD.encode(bytes));Ok(result)
}
pub fn receipt(conn:&Connection,state:&AppState,channel:&str,pid:&str,id:&str,q:&Query)->Result<Value,E2eError>{
    query(q)?;migration::current_device(conn,state,channel,pid,&q.device_id,false)?;
    let receipt=migration::migration_receipt(conn,state,channel,"attachment",id,&q.source_sha256)?;
    match receipt{
        None=>Ok(Value::Null),
        Some(value)=>{
            let target=value["item"]["target_sha256"].as_str().ok_or_else(||denied("attachment receipt target is absent"))?;
            let _=source(conn,state,channel,pid,id,target)?;
            migration::fresh_receipt(state,value)
        }
    }
}
#[derive(Clone)]
struct Stage{source:String,target:String,total:u64,received:u64,epoch:i64,key:String,filename:String,expires:u64,committed:bool,owner:String}
fn stage_row(conn:&Connection,state:&AppState,channel:&str,id:&str,stage:&str)->Result<Option<Stage>,E2eError>{
    conn.query_row("SELECT source_sha256,target_sha256,ciphertext_bytes,received_bytes,target_epoch,target_key_id,filename,expires_at,committed_at,staged_by FROM pq_attachment_migration_stages WHERE server_id=?1 AND channel_id=?2 AND attachment_id=?3 AND stage_id=?4",
        params![state.server_id,channel,id,stage],|r|Ok(Stage{source:r.get(0)?,target:r.get(1)?,total:u64::try_from(r.get::<_,i64>(2)?).map_err(|_|rusqlite::Error::IntegralValueOutOfRange(2,0))?,received:u64::try_from(r.get::<_,i64>(3)?).map_err(|_|rusqlite::Error::IntegralValueOutOfRange(3,0))?,epoch:r.get(4)?,key:r.get(5)?,filename:r.get(6)?,expires:u64::try_from(r.get::<_,i64>(7)?).map_err(|_|rusqlite::Error::IntegralValueOutOfRange(7,0))?,committed:r.get::<_,Option<String>>(8)?.is_some(),owner:r.get(9)?})).optional().map_err(E2eError::from)
}
fn stage_response(state:&AppState,id:&str,stage:&str,value:&Stage,reserved:bool,complete:bool,source:&Source)->Value{
    json!({"version":3,"stage_id":stage,"attachment_id":id,"source_sha256":value.source,"target_sha256":value.target,
        "ciphertext_bytes":value.total,"next_offset":value.received,"reserved":reserved,"complete":complete,
        "target_epoch":value.epoch,"target_key_id":value.key,
        "origin_identity":crate::device_certificates::server_identity(state),"originating_server":state.get_public_url().trim_end_matches('/'),
        "original_origin_identity":source.origin_identity,"original_originating_server":source.originating_server})
}
pub fn stage(tx:&Transaction<'_>,state:&AppState,channel:&str,pid:&str,id:&str,q:&Query,stage_id:&str,offset:u64,total:u64,data:&str)->Result<Value,E2eError>{
    query(q)?;migration::current_device(tx,state,channel,pid,&q.device_id,true)?;
    let epoch=q.target_epoch.ok_or_else(||bad("target epoch required"))?;let key=q.target_key_id.as_deref().ok_or_else(||bad("target key required"))?;
    let target=q.target_sha256.as_deref().ok_or_else(||bad("target ciphertext digest required"))?;
    e2e::require_migration_epoch(tx,state,channel,pid,epoch,key)?;
    if !e2e::lower_hex(stage_id)||total<28||total>MAX_CIPHERTEXT_BYTES||data.len()>CHUNK_BYTES.div_ceil(3)*4{
        return Err(bad("staged ciphertext size or identifier is invalid"));
    }
    let bytes=STANDARD.decode(data).map_err(mapped)?;
    if bytes.len()>CHUNK_BYTES||STANDARD.encode(&bytes)!=data||offset.checked_add(bytes.len() as u64).is_none_or(|end|end>total){return Err(bad("staged ciphertext chunk is invalid"));}
    let original=source(tx,state,channel,pid,id,&q.source_sha256)?;
    let now=native::now().map_err(mapped)?;
    let Some(mut current)=stage_row(tx,state,channel,id,stage_id)? else{
        if offset!=0{return Err(bad("a staged ciphertext starts at offset zero"));}
        let count:i64=tx.query_row("SELECT COUNT(*) FROM pq_attachment_migration_stages WHERE server_id=?1 AND committed_at IS NULL AND expires_at>?2",params![state.server_id,i64::try_from(now).map_err(mapped)?],|r|r.get(0))?;
        if count>=256{return Err(denied("retained staging capacity requires cleanup"));}
        let filename=format!("pq-migration/{stage_id}.bin");
        tx.execute("INSERT INTO pq_attachment_migration_stages(server_id,channel_id,stage_id,attachment_id,source_sha256,target_sha256,ciphertext_bytes,received_bytes,target_epoch,target_key_id,staged_by,filename,expires_at) VALUES(?1,?2,?3,?4,?5,?6,?7,0,?8,?9,?10,?11,?12)",
            params![state.server_id,channel,stage_id,id,q.source_sha256,target,i64::try_from(total).map_err(mapped)?,epoch,key,pid,filename,i64::try_from(now+3600).map_err(mapped)?])?;
        let current=Stage{source:q.source_sha256.clone(),target:target.into(),total,received:0,epoch,key:key.into(),filename,expires:now+3600,committed:false,owner:pid.into()};
        // This reply commits the intent before any file exists. The bounded
        // producer resends the same first chunk in a separate admitted call.
        return Ok(stage_response(state,id,stage_id,&current,true,false,&original));
    };
    if current.source!=q.source_sha256||current.target!=target||current.total!=total||current.epoch!=epoch||current.key!=key||current.owner!=pid||current.committed||current.expires<=now{
        return Err(denied("staged ciphertext scope changed or expired"));
    }
    if offset>current.received{return Err(bad("staged ciphertext chunk has a gap"));}
    let directory=uploads::confined_path(Path::new(&state.upload_dir),"pq-migration",false).map_err(mapped)?;
    create_owner_directory(&directory).map_err(mapped)?;
    let path=uploads::confined_path(Path::new(&state.upload_dir),&current.filename,false).map_err(mapped)?;
    if !path.try_exists().map_err(mapped)?{create_owner_file(&path,&[]).map_err(mapped)?;}
    let mut file=open_owner_file(&path,true,true).map_err(mapped)?;
    let length=file.metadata().map_err(mapped)?.len();
    let end=offset+bytes.len() as u64;
    if length<offset||length>current.total||length>current.received+CHUNK_BYTES as u64{return Err(denied("staged file length differs from its durable intent"));}
    let overlap=(length.saturating_sub(offset)).min(bytes.len() as u64) as usize;
    if overlap>0{
        file.seek(SeekFrom::Start(offset)).map_err(mapped)?;let mut old=vec![0;overlap];file.read_exact(&mut old).map_err(mapped)?;
        if old!=bytes[..overlap]{return Err(denied("staged retry changed ciphertext bytes"));}
    }
    if end>length{
        file.seek(SeekFrom::Start(offset+overlap as u64)).map_err(mapped)?;file.write_all(&bytes[overlap..]).map_err(mapped)?;file.sync_all().map_err(mapped)?;
    }
    current.received=current.received.max(end);
    let complete=current.received==current.total;
    if complete{
        let held=HeldFile::open(&path,MAX_CIPHERTEXT_BYTES as usize,true).map_err(mapped)?;
        if held.len()!=total||hex::encode(held.sha256().map_err(mapped)?)!=target{return Err(denied("staged ciphertext digest does not match its declared target"));}
        held.check().map_err(mapped)?;
    }
    tx.execute("UPDATE pq_attachment_migration_stages SET received_bytes=?3 WHERE server_id=?1 AND stage_id=?2 AND received_bytes<=?3",
        params![state.server_id,stage_id,i64::try_from(current.received).map_err(mapped)?])?;
    Ok(stage_response(state,id,stage_id,&current,false,complete,&original))
}
pub fn commit(tx:&Transaction<'_>,state:&AppState,channel:&str,pid:&str,item:&Item)->Result<Value,E2eError>{
    let parts:Value=serde_json::from_str(&item.target_body).map_err(mapped)?;
    let values=parts.as_array().filter(|v|v.len()==8).ok_or_else(||bad("attachment staging metadata must be the canonical eight-field array"))?;
    let stage_id=values[1].as_str().ok_or_else(||bad("attachment stage id absent"))?;
    let descriptor=values[7].as_str().ok_or_else(||bad("encrypted attachment recovery descriptor absent"))?;
    if serde_json::to_string(&parts).map_err(mapped)?!=item.target_body||values[0]!="annex-attachment-migration-stage-v3"
        ||values[2]!=item.object_id||values[3]!=item.source_sha256||values[4]!=item.target_sha256
        ||values[5]!=item.target_epoch||values[6]!=item.target_key_id
        ||e2e::parse_message_body(descriptor)?!=(item.target_epoch,item.target_key_id.clone()){
        return Err(denied("signed attachment staging or encrypted recovery descriptor changed"));
    }
    let original=source(tx,state,channel,pid,&item.object_id,&item.source_sha256)?;
    let stage=stage_row(tx,state,channel,&item.object_id,stage_id)?.ok_or_else(||denied("durable attachment stage absent"))?;
    if stage.source!=item.source_sha256||stage.target!=item.target_sha256||stage.epoch!=item.target_epoch||stage.key!=item.target_key_id
        ||stage.owner!=pid||stage.total!=stage.received||stage.committed||stage.expires<=native::now().map_err(mapped)?{
        return Err(denied("attachment stage is incomplete, expired or outside this signed commit"));
    }
    let path=uploads::confined_path(Path::new(&state.upload_dir),&stage.filename,false).map_err(mapped)?;
    let held=HeldFile::open(&path,MAX_CIPHERTEXT_BYTES as usize,true).map_err(mapped)?;
    if held.len()!=stage.total||hex::encode(held.sha256().map_err(mapped)?)!=stage.target{return Err(denied("attachment target changed before publication"));}
    held.check().map_err(mapped)?;
    let changed=tx.execute("UPDATE uploads SET storage_path=?4,staging_path=NULL,size_bytes=?5,ciphertext_sha256=?6,epoch=?7,key_id=?8,encrypted=1,crypto_version=2,lifecycle='ready' WHERE server_id=?1 AND channel_id=?2 AND upload_id=?3 AND storage_path=?9",
        params![state.server_id,channel,item.object_id,stage.filename,i64::try_from(stage.total).map_err(mapped)?,stage.target,stage.epoch,stage.key,original.path])?;
    if changed!=1{return Err(denied("attachment publication CAS lost its original object"));}
    tx.execute("INSERT OR IGNORE INTO upload_deletion_queue(server_id,relative_path) VALUES(?1,?2)",params![state.server_id,original.path])?;
    tx.execute("INSERT OR IGNORE INTO pq_migration_cleanup(server_id,channel_id,relative_path,source_sha256) VALUES(?1,?2,?3,?4)",
        params![state.server_id,channel,original.path,item.source_sha256])?;
    tx.execute("UPDATE pq_attachment_migration_stages SET committed_at=datetime('now') WHERE server_id=?1 AND stage_id=?2",params![state.server_id,stage_id])?;
    let mut provenance=public_source(&original);provenance["target_storage_sha256"]=json!(sha(stage.filename.as_bytes()));
    provenance["new_descriptor"]=serde_json::to_value(super::federated_upload_types::AttachmentDescriptor{
        attachment_id:item.object_id.clone(),origin_identity:crate::device_certificates::server_identity(state),
        originating_server:state.get_public_url().trim_end_matches('/').to_owned(),size_bytes:stage.total,
        ciphertext_sha256:stage.target,category:original.category,epoch:stage.epoch as u64,key_id:stage.key,plaintext:None,
    }).map_err(mapped)?;Ok(provenance)
}
/// Bounded abandoned-stage and unpublished-orphan cleanup. Published historical
/// bytes survive unless their owning message has actually expired or vanished.
pub(crate) fn cleanup(tx:&Transaction<'_>,state:&AppState,channel:&str)->Result<usize,E2eError>{
    let now=native::now().map_err(mapped)?;
    let mut expired=tx.prepare("SELECT stage_id,filename,source_sha256 FROM pq_attachment_migration_stages WHERE server_id=?1 AND channel_id=?2 AND committed_at IS NULL AND expires_at<=?3 ORDER BY stage_id LIMIT 32")?;
    let rows=expired.query_map(params![state.server_id,channel,i64::try_from(now).map_err(mapped)?],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?.collect::<Result<Vec<_>,_>>()?;
    for(id,path,digest)in &rows{
        tx.execute("INSERT OR IGNORE INTO upload_deletion_queue(server_id,relative_path) VALUES(?1,?2)",params![state.server_id,path])?;
        tx.execute("INSERT OR IGNORE INTO pq_migration_cleanup(server_id,channel_id,relative_path,source_sha256) VALUES(?1,?2,?3,?4)",params![state.server_id,channel,path,digest])?;
        tx.execute("DELETE FROM pq_attachment_migration_stages WHERE server_id=?1 AND stage_id=?2",params![state.server_id,id])?;
    }
    let mut stmt=tx.prepare("SELECT upload_id,storage_path,ciphertext_sha256 FROM uploads u WHERE server_id=?1 AND channel_id=?2 AND encrypted=1 AND crypto_version=1 AND created_at<datetime('now','-1 day') AND NOT EXISTS(SELECT 1 FROM message_uploads a WHERE a.server_id=u.server_id AND a.upload_id=u.upload_id) AND NOT EXISTS(SELECT 1 FROM pq_attachment_publications a JOIN messages m ON m.server_id=a.server_id AND m.message_id=a.message_id WHERE a.server_id=u.server_id AND a.upload_id=u.upload_id AND m.deleted_at IS NULL AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now'))) AND NOT EXISTS(SELECT 1 FROM channel_authority_attachment_bindings a JOIN messages m ON m.server_id=a.server_id AND m.message_id=a.message_id WHERE a.server_id=u.server_id AND a.attachment_id=u.upload_id AND (a.removed_reason IS NULL OR a.removed_reason='detached') AND m.deleted_at IS NULL AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now'))) ORDER BY upload_id LIMIT 32")?;
    let orphan=stmt.query_map(params![state.server_id,channel],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?)))?.collect::<Result<Vec<_>,_>>()?;
    for(id,path,digest)in &orphan{
        if let Some(path)=path{tx.execute("INSERT OR IGNORE INTO pq_migration_cleanup(server_id,channel_id,relative_path,source_sha256) VALUES(?1,?2,?3,?4)",params![state.server_id,channel,path,digest])?;}
        tx.execute("DELETE FROM uploads WHERE server_id=?1 AND upload_id=?2",params![state.server_id,id])?;
    }
    Ok(rows.len()+orphan.len())
}

fn admitted_descriptor(state:&AppState,event:&super::channel_authority::AuthorityEvent,item:&Item,provenance:&Value)
    ->Result<super::federated_upload_types::AttachmentDescriptor,E2eError>{
    let parts:Value=serde_json::from_str(&item.target_body).map_err(mapped)?;
    let values=parts.as_array().filter(|value|value.len()==8).ok_or_else(||bad("retained attachment staging array is invalid"))?;
    if serde_json::to_string(&parts).map_err(mapped)?!=item.target_body||values[0]!="annex-attachment-migration-stage-v3"
        ||values[2]!=item.object_id||values[3]!=item.source_sha256||values[4]!=item.target_sha256||values[5]!=item.target_epoch||values[6]!=item.target_key_id
        ||e2e::parse_message_body(values[7].as_str().ok_or_else(||bad("retained encrypted descriptor absent"))?)?!=(item.target_epoch,item.target_key_id.clone()){
        return Err(denied("retained attachment staging signature binding changed"));
    }
    let descriptor:super::federated_upload_types::AttachmentDescriptor=serde_json::from_value(provenance["new_descriptor"].clone()).map_err(mapped)?;
    descriptor.validate().map_err(mapped)?;
    if descriptor.plaintext.is_some()||descriptor.attachment_id!=item.object_id||descriptor.ciphertext_sha256!=item.target_sha256
        ||descriptor.epoch!=item.target_epoch as u64||descriptor.key_id!=item.target_key_id||descriptor.origin_identity!=event.header.authority_identity{
        return Err(denied("retained replacement descriptor differs from its signed ciphertext"));
    }
    if descriptor.origin_identity==crate::device_certificates::server_identity(state){
        if descriptor.originating_server.trim_end_matches('/')!=state.get_public_url().trim_end_matches('/'){return Err(denied("local replacement origin changed"));}
    }else{
        let peer=crate::device_authority_peer::for_identity(state,&descriptor.origin_identity,"annex-channel-authority").map_err(mapped)?;
        if descriptor.originating_server.trim_end_matches('/')!=peer.base_url().trim_end_matches('/'){return Err(denied("replacement origin differs from independent authority custody"));}
    }Ok(descriptor)
}
/// Called only after the exact migration receipt has passed dual device and
/// current authority/history admission. Ordinary attachment binding is immutable.
pub(crate) fn publish(tx:&Transaction<'_>,state:&AppState,event:&super::channel_authority::AuthorityEvent,item:&Item,
    provenance:&Value,fetch_member:&str,fetch_device:&str)->Result<(),E2eError>{
    let descriptor=admitted_descriptor(state,event,item,provenance)?;
    let Some(message)=provenance["message_id"].as_str()else{return Ok(())};
    let alive:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM messages WHERE server_id=?1 AND channel_id=?2 AND message_id=?3 AND deleted_at IS NULL AND (expires_at IS NULL OR datetime(expires_at)>datetime('now')))",
        params![state.server_id,event.header.channel_id,message],|r|r.get(0))?;
    if !alive{return Ok(());}
    let old:Option<(String,String,Option<String>)>=tx.query_row("SELECT channel_id,message_id,removed_reason FROM channel_authority_attachment_bindings WHERE server_id=?1 AND attachment_id=?2",
        params![state.server_id,item.object_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    if old.as_ref().is_some_and(|(channel,parent,removed)|channel!=&event.header.channel_id||parent!=message||removed.as_deref().is_some_and(|reason|reason!="detached")){
        return Err(denied("migration cannot restore removed or unrelated attachment publication"));
    }
    tx.execute("INSERT INTO channel_authority_attachment_bindings(server_id,channel_id,message_id,attachment_id,accepted_seq,accepted_hash,descriptor_json) VALUES(?1,?2,?3,?4,?5,?6,?7)
        ON CONFLICT(server_id,attachment_id) DO UPDATE SET accepted_seq=excluded.accepted_seq,accepted_hash=excluded.accepted_hash,descriptor_json=excluded.descriptor_json,removed_reason=NULL,removal_seq=NULL",
        params![state.server_id,event.header.channel_id,message,item.object_id,event.header.seq,event.event_hash,serde_json::to_string(&descriptor).map_err(mapped)?])?;
    let accepted=super::federated_upload_types::AcceptedAttachment{authority_identity:event.header.authority_identity.clone(),channel_id:event.header.channel_id.clone(),
        message_id:message.into(),accepted_event_seq:event.header.seq as u64,accepted_event_hash:event.event_hash.clone(),descriptor};
    super::federated_upload_service::replace_for_migration(tx,state,&accepted,&item.source_sha256,fetch_member,fetch_device).map_err(mapped)?;
    Ok(())
}
pub(crate) fn materialize(tx:&Transaction<'_>,state:&AppState,event:&super::channel_authority::AuthorityEvent,item:&Item,
    provenance:&Value,fetch_member:&str,fetch_device:&str)->Result<(),E2eError>{
    publish(tx,state,event,item,provenance,fetch_member,fetch_device)
}


