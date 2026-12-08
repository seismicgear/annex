//! Explicit protected-file host ceremonies. No operation runs during server
//! startup, and no root private material is placed in an online configuration.
use crate::{host_checkpoint::{self as wire,HostCheckpoint,CheckpointIssue},host_custody::{HostConfiguration,HostPublication,SelectedFile,MAX_PUBLICATION,MAX_ONLINE_CAPSULE,selected,open_online,seal_online,now}};
use annex_pq::{custody::{self,AtomicFile,HeldFile},signatures::{DualSigner,DualPublic,TripleSigner,TriplePublic}};
use base64::{Engine,engine::general_purpose::STANDARD};
use serde::{Deserialize,Serialize};
use std::path::{Path,PathBuf};
use zeroize::Zeroizing;
const ROOT_CONTEXT:&[u8]=b"annex-host-offline-root-custody-v3";
const MAX_PREPARED:usize=1024*1024;
fn err(error:impl std::fmt::Display)->String{error.to_string()}
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootCustody{pub public_file:SelectedFile,pub capsule:SelectedFile,pub unlock:SelectedFile}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnlineCustody{pub public_file:SelectedFile,pub capsule:SelectedFile,pub unlock:SelectedFile}
#[derive(Deserialize)]
#[serde(tag="action",rename_all="kebab-case",deny_unknown_fields)]
enum Operation{
    CreateRoot{version:u8,capsule:PathBuf,unlock:PathBuf,public_file:PathBuf},
    CreateOnline{version:u8,host_id:String,capsule:PathBuf,unlock:PathBuf,public_file:PathBuf},
    ReadLegacyRoutingIdentity{version:u8,key:SelectedFile},
    InstallConfiguration{version:u8,configuration_file:PathBuf,configuration:HostConfiguration},
    PrepareCheckpoint{version:u8,configuration_file:PathBuf,expected_publication_sha256:Option<String>,
        operation:String,root:RootCustody,next_root:Option<RootCustody>,online:Option<OnlineCustody>,
        not_before:u64,expires_at:u64,capabilities:u64,prepared_file:PathBuf},
    Activate{version:u8,configuration_file:PathBuf,prepared:SelectedFile,expected_root_sha256:String},
    Export{version:u8,configuration_file:PathBuf,checkpoint_file:PathBuf,owner_file:PathBuf,
        device_root_sha256:String,device_epoch:u64},
    ExportTransition{version:u8,prepared:SelectedFile,previous_checkpoint_file:PathBuf,next_checkpoint_file:PathBuf,transition_file:PathBuf},
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepared{
    schema:String,request_sha256:String,configuration_sha256:String,previous_publication_sha256:Option<String>,
    previous:Option<HostPublication>,next:HostPublication,transition:Option<String>,
}
fn version(value:u8)->Result<(),String>{if value!=3{Err("Unsupported host ceremony version".into())}else{Ok(())}}
fn read<T:serde::de::DeserializeOwned>(path:&Path,maximum:usize)->Result<(T,[u8;32]),String>{
    let file=HeldFile::open(path,maximum,false).map_err(err)?;let bytes=file.bytes().map_err(err)?;
    let value=serde_json::from_slice(&bytes).map_err(err)?;let digest=wire::digest(&bytes);file.check().map_err(err)?;Ok((value,digest))
}
fn encode(value:&impl Serialize)->Result<Vec<u8>,String>{serde_json::to_vec(value).map_err(err)}
fn write_exact(path:&Path,bytes:&[u8])->Result<(),String>{
    if !path.is_absolute(){return Err("Host ceremony output must be an absolute protected path".into());}
    match custody::create_owner_file(path,bytes){
        Ok(())=>Ok(()),
        Err(error)=>{
            let file=HeldFile::open(path,bytes.len().max(1),false).map_err(|_|error.to_string())?;
            if file.bytes().map_err(err)?.as_slice()!=bytes{return Err("Host ceremony output already contains different bytes".into());}file.check().map_err(err)
        }
    }
}
fn file_identity(path:&Path,maximum:usize,secret:bool)->Result<SelectedFile,String>{
    let file=HeldFile::open(path,maximum,secret).map_err(err)?;
    Ok(SelectedFile{file:path.to_path_buf(),sha256:hex::encode(file.sha256().map_err(err)?)})
}
fn unlock(path:&Path)->Result<Zeroizing<[u8;32]>,String>{
    let file=HeldFile::open(path,32,true).map_err(err)?;let bytes=file.bytes().map_err(err)?;
    if bytes.len()!=32{return Err("Invalid separate host unlock custody".into());}
    let mut output=Zeroizing::new([0u8;32]);output.copy_from_slice(&bytes);Ok(output)
}
fn create_unlock(path:&Path)->Result<Zeroizing<[u8;32]>,String>{
    if path.exists(){return unlock(path);}
    let mut bytes=Zeroizing::new([0u8;32]);getrandom_04::fill(bytes.as_mut()).map_err(|_|"System entropy unavailable")?;
    write_exact(path,bytes.as_slice())?;Ok(bytes)
}
fn generate_root(capsule:&Path,unlock_file:&Path,public_file:&Path)->Result<serde_json::Value,String>{
    if capsule==unlock_file||capsule==public_file||unlock_file==public_file||capsule.parent()==unlock_file.parent(){
        return Err("Offline root and its recovery unlock require separate protected custody directories".into());
    }
    if public_file.exists()&&(!capsule.exists()||!unlock_file.exists()){return Err("Restore the existing offline root custody; never replace it implicitly".into());}
    let key=create_unlock(unlock_file)?;
    let signer=if capsule.exists(){
        let held=HeldFile::open(capsule,4096,true).map_err(err)?;
        TripleSigner::from_secret_bytes(&custody::open_secret(&key,ROOT_CONTEXT,&held.bytes().map_err(err)?).map_err(err)?).map_err(err)?
    }else{
        let signer=TripleSigner::generate().map_err(err)?;
        write_exact(capsule,&custody::seal_secret(&key,ROOT_CONTEXT,&signer.secret_bytes()).map_err(err)?)?;signer
    };
    let public=signer.public().to_bytes();write_exact(public_file,&public)?;
    Ok(serde_json::json!({"version":3,"root_sha256":hex::encode(wire::root_id(&public)),
        "public_file":file_identity(public_file,2688,false)?,
        "capsule":file_identity(capsule,4096,true)?,"unlock":file_identity(unlock_file,32,true)?}))
}
fn generate_online(host:&str,capsule:&Path,unlock_file:&Path,public_file:&Path)->Result<serde_json::Value,String>{
    wire::hex32(host)?;
    if capsule==unlock_file||capsule==public_file||unlock_file==public_file||capsule.parent()==unlock_file.parent(){
        return Err("Host online capsule and its unlock require separate protected custody directories".into());
    }
    if public_file.exists()&&(!capsule.exists()||!unlock_file.exists()){return Err("Restore the selected online custody or prepare an explicitly approved successor".into());}
    let key=create_unlock(unlock_file)?;
    let signer=if capsule.exists(){
        let held=HeldFile::open(capsule,MAX_ONLINE_CAPSULE,true).map_err(err)?;
        open_online(host,None,&key,&held.bytes().map_err(err)?)?
    }else{
        let signer=DualSigner::generate().map_err(err)?;
        write_exact(capsule,&seal_online(host,&signer,&key)?)?;signer
    };
    write_exact(public_file,&signer.public().to_bytes())?;
    Ok(serde_json::json!({"version":3,"host_id":host,"online":{
        "public_file":file_identity(public_file,2624,false)?,"capsule":file_identity(capsule,MAX_ONLINE_CAPSULE,true)?,"unlock":file_identity(unlock_file,32,true)?}}))
}
fn with_root<T>(source:&RootCustody,effect:impl FnOnce(&TripleSigner)->Result<T,String>)->Result<T,String>{
    let public=selected(&source.public_file,2688,false)?;let capsule=selected(&source.capsule,4096,true)?;
    let held_unlock=selected(&source.unlock,32,true)?;
    if source.capsule.file.parent()==source.unlock.file.parent(){return Err("Offline unlock is not independent custody".into());}
    let raw=public.bytes().map_err(err)?;let expected=TriplePublic::from_bytes(&raw).map_err(err)?;
    let key=held_unlock.bytes().map_err(err)?;if key.len()!=32{return Err("Invalid offline unlock".into());}
    let mut secret=Zeroizing::new([0u8;32]);secret.copy_from_slice(&key);
    let root=TripleSigner::from_secret_bytes(&custody::open_secret(&secret,ROOT_CONTEXT,&capsule.bytes().map_err(err)?).map_err(err)?).map_err(err)?;
    if root.public()!=expected{return Err("Offline host root selection mismatch".into());}
    let result=effect(&root);public.check().map_err(err)?;capsule.check().map_err(err)?;held_unlock.check().map_err(err)?;result
}
fn configuration(path:&Path)->Result<(HostConfiguration,[u8;32],AtomicFile),String>{
    let (config,digest)=read::<HostConfiguration>(path,64*1024)?;validate_configuration(&config)?;
    let floor=AtomicFile::open(&config.publication_file,&config.publication_lock_file,MAX_PUBLICATION).map_err(err)?;
    Ok((config,digest,floor))
}
pub(crate) fn validate_configuration(config:&HostConfiguration)->Result<(),String>{
    wire::hex32(&config.host_id)?;
    let origin=url::Url::parse(&config.gateway_origin).map_err(err)?;
    if config.schema!="annex-host-configuration-v3"||origin.scheme()!="https"||!origin.username().is_empty()||origin.password().is_some()
        ||origin.path()!="/"||origin.query().is_some()||origin.fragment().is_some()||origin.origin().ascii_serialization()!=config.gateway_origin
        ||!matches!(origin.host_str(),Some("monolithannex.com"|"www.monolithannex.com"))||origin.port().is_some()
        ||!config.publication_file.is_absolute()||!config.publication_lock_file.is_absolute(){return Err("Invalid owner-selected host configuration".into());}
    Ok(())
}
fn validate_online(host:&str,source:&OnlineCustody)->Result<DualPublic,String>{
    let public=selected(&source.public_file,2624,false)?;let capsule=selected(&source.capsule,MAX_ONLINE_CAPSULE,true)?;let held_unlock=selected(&source.unlock,32,true)?;
    if source.capsule.file.parent()==source.unlock.file.parent(){return Err("Online unlock is not independent custody".into());}
    let expected=DualPublic::from_bytes(&public.bytes().map_err(err)?).map_err(err)?;let key=held_unlock.bytes().map_err(err)?;
    if key.len()!=32{return Err("Invalid online unlock".into());}let mut secret=Zeroizing::new([0u8;32]);secret.copy_from_slice(&key);
    let signer=open_online(host,Some(&expected),&secret,&capsule.bytes().map_err(err)?)?;
    if signer.public()!=expected{return Err("Online capsule differs from the approved public key".into());}
    public.check().map_err(err)?;capsule.check().map_err(err)?;held_unlock.check().map_err(err)?;Ok(expected)
}
fn prepared_statements(value:&Prepared)->Result<(Option<HostCheckpoint>,HostCheckpoint),String>{
    if value.schema!="annex-host-prepared-v3"{return Err("Invalid prepared host ceremony".into());}
    wire::hex32(&value.request_sha256)?;wire::hex32(&value.configuration_sha256)?;
    let next=value.next.checkpoint()?;
    let previous=value.previous.as_ref().map(HostPublication::checkpoint).transpose()?;
    if let Some(previous)=&previous{
        wire::require_successor(previous,&next)?;
        let previous_sha256=hex::encode(wire::digest(&encode(value.previous.as_ref().ok_or("Prepared host predecessor missing")?)?));
        if value.previous_publication_sha256.as_deref()!=Some(previous_sha256.as_str()){
            return Err("Prepared host predecessor bytes changed".into());
        }
        if previous.trust.root_sha256!=next.trust.root_sha256{
            let encoded=value.transition.as_ref().ok_or("Both-root transition is required")?;
            let bytes=STANDARD.decode(encoded).map_err(err)?;
            if STANDARD.encode(&bytes)!=*encoded{return Err("Invalid root transition encoding".into());}
            wire::verify_root_transition(&bytes,previous,&next,now()?)?;
        }else if value.transition.is_some(){return Err("Unrequested host root transition".into());}
    }else if next.trust.epoch!=1||value.previous_publication_sha256.is_some()||value.transition.is_some(){
        return Err("Initial host authority must be an explicit issue".into());
    }
    Ok((previous,next))
}
pub fn run(input:&Path)->Result<serde_json::Value,String>{
    let held=HeldFile::open(input,64*1024,true).map_err(err)?;let bytes=held.bytes().map_err(err)?;
    let request_sha256=hex::encode(wire::digest(&bytes));let operation:Operation=serde_json::from_slice(&bytes).map_err(err)?;
    let result=match operation{
        Operation::CreateRoot{version:v,capsule,unlock,public_file}=>{version(v)?;generate_root(&capsule,&unlock,&public_file)},
        Operation::CreateOnline{version:v,host_id,capsule,unlock,public_file}=>{version(v)?;generate_online(&host_id,&capsule,&unlock,&public_file)},
        Operation::ReadLegacyRoutingIdentity{version:v,key}=>{
            version(v)?;let file=selected(&key,32,true)?;let bytes=file.bytes().map_err(err)?;
            let seed:&[u8;32]=bytes.as_slice().try_into().map_err(|_|"Invalid retained routing key")?;
            let key=ed25519_dalek::SigningKey::from_bytes(seed);
            Ok(serde_json::json!({"version":3,"host_id":hex::encode(wire::digest(key.verifying_key().as_bytes())),
                "purpose":"routing-identity-only","requires_independent_host_root":true}))
        },
        Operation::InstallConfiguration{version:v,configuration_file,configuration:config}=>{
            version(v)?;validate_configuration(&config)?;
            if configuration_file==config.publication_file||configuration_file==config.publication_lock_file{return Err("Host configuration and authority floor must be separate".into());}
            let floor=AtomicFile::initialize(&config.publication_file,&config.publication_lock_file,MAX_PUBLICATION).map_err(err)?;
            // Repeated installation preserves existing state; no grant is issued.
            write_exact(&configuration_file,&encode(&config)?)?;
            Ok(serde_json::json!({"version":3,"configuration_file":configuration_file,"publication_file":floor.file()}))
        },
        Operation::PrepareCheckpoint{version:v,configuration_file,expected_publication_sha256,operation,root,next_root,online,not_before,expires_at,capabilities,prepared_file}=>{
            version(v)?;let(config,config_sha,floor)=configuration(&configuration_file)?;
            if prepared_file.exists(){
                let(prepared,_)=read::<Prepared>(&prepared_file,MAX_PREPARED)?;
                if prepared.request_sha256!=request_sha256||prepared.configuration_sha256!=hex::encode(config_sha){return Err("Retry the exact retained host ceremony".into());}
                prepared_statements(&prepared)?;
                Ok(serde_json::json!({"version":3,"prepared":file_identity(&prepared_file,MAX_PREPARED,false)?,"trust":prepared.next.trust}))
            }else{
                let lease=floor.lease(None).map_err(err)?;
                let previous=if lease.bytes().is_empty(){
                    if expected_publication_sha256.is_some(){return Err("Initial host publication has no predecessor".into());}None
                }else{
                    let expected=expected_publication_sha256.as_deref().ok_or("The current host publication digest is required")?;
                    if wire::digest(lease.bytes())!=wire::hex32(expected)?{return Err("Host publication changed".into());}
                    Some(serde_json::from_slice::<HostPublication>(lease.bytes()).map_err(err)?)
                };
                let prior=previous.as_ref().map(HostPublication::checkpoint).transpose()?;
                let op=match operation.as_str(){"issue"=>1,"rotate"=>2,"revoke"=>3,"recover"=>4,_=>return Err("Unsupported host lifecycle operation".into())};
                let epoch=prior.as_ref().map(|p|p.trust.epoch.checked_add(1).ok_or("Host epoch exhausted")).transpose()?.unwrap_or(1);
                if (prior.is_none())!=(op==1)||not_before>now()?+5{return Err("Invalid host lifecycle preparation".into());}
                let leaf=if op==3{
                    if online.is_some()||capabilities!=0||next_root.is_some(){return Err("Revocation must retire the online grant without replacing its root".into());}
                    prior.as_ref().ok_or("Revocation requires current authority")?.leaf.clone()
                }else{validate_online(&config.host_id,online.as_ref().ok_or("A new independently prepared online key is required")?)?};
                let mut nonce=[0u8;32];getrandom_04::fill(&mut nonce).map_err(|_|"System entropy unavailable")?;
                let issue=|selected_root:&TripleSigner|{
                    wire::issue_checkpoint(selected_root,CheckpointIssue{host_id:&config.host_id,epoch,
                        previous_sha256:prior.as_ref().map(|p|wire::hex32(&p.trust.checkpoint_sha256)).transpose()?.unwrap_or([0;32]),
                        not_before,expires_at,operation:op,capabilities,nonce,leaf:&leaf})
                };
                let(next,transition)=with_root(&root,|old_root|{
                    if prior.as_ref().is_some_and(|p|p.root!=old_root.public()){return Err("Offline root differs from the current independent root".into());}
                    if let Some(new_source)=&next_root{
                        let prior=prior.as_ref().ok_or("Root transition requires an existing host")?;
                        with_root(new_source,|new_root|{
                            let next=issue(new_root)?;let time=now()?;
                            let transition=wire::issue_root_transition(prior,&next,old_root,new_root,time,expires_at.min(time+86400),nonce)?;
                            Ok((next,Some(STANDARD.encode(transition))))
                        })
                    }else{Ok((issue(old_root)?,None))}
                })?;
                if let Some(prior)=&prior{wire::require_successor(prior,&next)?;}
                let next=HostPublication{schema:"annex-host-publication-v3".into(),generation:epoch,trust:next.trust.clone(),
                    checkpoint:STANDARD.encode(next.bytes()),online_capsule:online.as_ref().map(|x|x.capsule.clone()),online_unlock:online.as_ref().map(|x|x.unlock.clone())};
                let prepared=Prepared{schema:"annex-host-prepared-v3".into(),request_sha256,configuration_sha256:hex::encode(config_sha),
                    previous_publication_sha256:expected_publication_sha256,previous,next,transition};
                prepared_statements(&prepared)?;lease.check().map_err(err)?;
                write_exact(&prepared_file,&encode(&prepared)?)?;
                Ok(serde_json::json!({"version":3,"prepared":file_identity(&prepared_file,MAX_PREPARED,false)?,"trust":prepared.next.trust}))
            }
        },
        Operation::Activate{version:v,configuration_file,prepared:source,expected_root_sha256}=>{
            version(v)?;wire::hex32(&expected_root_sha256)?;
            let(config,config_sha,floor)=configuration(&configuration_file)?;
            let file=selected(&source,MAX_PREPARED,false)?;let prepared:Prepared=serde_json::from_slice(&file.bytes().map_err(err)?).map_err(err)?;
            let(_,next)=prepared_statements(&prepared)?;
            if prepared.configuration_sha256!=hex::encode(config_sha)||next.trust.host_id!=config.host_id||next.trust.root_sha256!=expected_root_sha256{
                return Err("Activation differs from the independently selected host/configuration/root".into());
            }
            let time=now()?;if time<next.not_before||time>=next.expires_at{return Err("Host checkpoint is not currently activatable".into());}
            let next_bytes=encode(&prepared.next)?;
            let expected=prepared.previous_publication_sha256.as_deref().map(wire::hex32).transpose()?;
            let unchanged={let lease=floor.lease(None).map_err(err)?;lease.bytes()==next_bytes.as_slice()};
            if !unchanged{floor.publish(expected.as_ref(),&next_bytes).map_err(err)?;}
            file.check().map_err(err)?;
            Ok(serde_json::json!({"version":3,"activated":true,"revoked":next.operation==3,"publication_sha256":hex::encode(wire::digest(&next_bytes)),"trust":next.trust}))
        },
        Operation::Export{version:v,configuration_file,checkpoint_file,owner_file,device_root_sha256,device_epoch}=>{
            version(v)?;wire::hex32(&device_root_sha256)?;if device_epoch==0{return Err("Independent device epoch is required".into());}
            let(config,_,floor)=configuration(&configuration_file)?;let lease=floor.lease(None).map_err(err)?;
            let publication:HostPublication=serde_json::from_slice(lease.bytes()).map_err(err)?;let checkpoint=publication.checkpoint()?;
            if checkpoint.trust.host_id!=config.host_id{return Err("Host publication scope changed".into());}
            let owner_url=format!("{}/host/{}/pq/{}/{:016x}/{}/authority/{}/{:016x}",config.gateway_origin,config.host_id,
                checkpoint.trust.root_sha256,checkpoint.trust.epoch,checkpoint.trust.checkpoint_sha256,device_root_sha256,device_epoch);
            write_exact(&checkpoint_file,checkpoint.bytes())?;
            write_exact(&owner_file,&encode(&serde_json::json!({"version":3,"host_id":config.host_id,"owner_url":owner_url,
                "root_sha256":checkpoint.trust.root_sha256,"epoch":format!("{:016x}",checkpoint.trust.epoch),"checkpoint_sha256":checkpoint.trust.checkpoint_sha256}))?)?;
            lease.check().map_err(err)?;
            Ok(serde_json::json!({"version":3,"owner_url":owner_url,"checkpoint":file_identity(&checkpoint_file,wire::CHECKPOINT_BYTES,false)?,"owner":file_identity(&owner_file,64*1024,false)?}))
        },
        Operation::ExportTransition{version:v,prepared:source,previous_checkpoint_file,next_checkpoint_file,transition_file}=>{
            version(v)?;let file=selected(&source,MAX_PREPARED,false)?;let prepared:Prepared=serde_json::from_slice(&file.bytes().map_err(err)?).map_err(err)?;
            let(previous,next)=prepared_statements(&prepared)?;
            let previous=previous.ok_or("Root transition predecessor missing")?;let bytes=STANDARD.decode(prepared.transition.as_ref().ok_or("No root transition in this ceremony")?).map_err(err)?;
            write_exact(&previous_checkpoint_file,previous.bytes())?;write_exact(&next_checkpoint_file,next.bytes())?;write_exact(&transition_file,&bytes)?;
            file.check().map_err(err)?;
            Ok(serde_json::json!({"version":3,"previous_checkpoint":previous_checkpoint_file,"next_checkpoint":next_checkpoint_file,"transition":transition_file}))
        },
    };
    held.check().map_err(err)?;result
}
