//! Explicit offline owner operations. No runtime trust or key generation occurs here.
use crate::device_authority::{self as a,DeviceAuthorityChain,DeviceAuthorityConfiguration,DeviceAuthorityFloor,DeviceCheckpoint,DeviceAuthorityTrust};
use annex_pq::{custody::{AtomicFile,HeldFile,create_owner_file,open_secret,seal_secret},signatures::{DualSigner,TripleSigner},Error};
use anyhow::{anyhow,bail,Context,Result};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{io::{Read,Seek,SeekFrom},path::{Path,PathBuf}};
use zeroize::Zeroizing;

#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct RootCustody {root_public_hex:String,root_sha256:String,capsule:PathBuf,unlock:PathBuf}
#[derive(Deserialize)]
#[serde(tag="operation",rename_all="kebab-case",deny_unknown_fields)]
enum Operation {
    CreateUnlock{version:u8,output:PathBuf},
    GenerateRoot{version:u8,capsule:PathBuf,unlock:PathBuf,public_output:PathBuf},
    GenerateIssuer{version:u8,configuration:PathBuf,checkpoint:DeviceCheckpoint,capsule:PathBuf,unlock:PathBuf,public_output:PathBuf},
    RewrapRoot{version:u8,root:RootCustody,new_unlock:PathBuf,expected_sha256:String},
    RewrapIssuer{version:u8,configuration:PathBuf,checkpoint:DeviceCheckpoint,capsule:PathBuf,unlock:PathBuf,new_unlock:PathBuf,expected_sha256:String},
    ApproveCheckpoint{version:u8,trust:DeviceAuthorityTrust,previous_chain:Option<PathBuf>,checkpoint:DeviceCheckpoint,root:RootCustody,next_root:Option<RootCustody>,output:PathBuf},
    ApproveRtxAuthorRecovery{version:u8,configuration:PathBuf,root:RootCustody,request:PathBuf,output:PathBuf},
    ApproveManifestMigration{version:u8,configuration:PathBuf,root:RootCustody,request:PathBuf,output:PathBuf},
    ExportInvitation{version:u8,configuration:PathBuf,source_server:String,output:PathBuf},
    Install{version:u8,configuration:PathBuf,chain:PathBuf,expected_floor_sha256:Option<String>,expected_current_sha256:Option<String>},
}
fn version(value:u8)->Result<()>{if value!=2{bail!("unsupported device authority operation");}Ok(())}
fn independent(a:&Path,b:&Path)->Result<()>{if !a.is_absolute()||!b.is_absolute()||a==b||a.parent()==b.parent(){bail!("capsule and independent unlock must have separate protected custody");}Ok(())}
fn read_key(path:&Path)->Result<Zeroizing<[u8;32]>>{
    let bytes=HeldFile::open(path,32,true)?.bytes()?;
    let array:[u8;32]=bytes.as_slice().try_into().map_err(|_|anyhow!("independent unlock must be exactly32bytes"))?;
    Ok(Zeroizing::new(array))
}
fn root_context(root:&RootCustody)->Vec<u8>{json!(["annex-device-offline-root-custody-v2",root.root_sha256]).to_string().into_bytes()}
fn with_root<T>(root:&RootCustody,effect:impl FnOnce(&TripleSigner)->Result<T>)->Result<T>{
    independent(&root.capsule,&root.unlock)?;
    let public=a::decode_hex(&root.root_public_hex,2688)?;
    if a::root_fingerprint(&public)!=root.root_sha256{bail!("offline root pin mismatch");}
    let capsule=HeldFile::open(&root.capsule,1024*1024,true)?;let unlock=HeldFile::open(&root.unlock,32,true)?;
    let unlock_bytes=unlock.bytes()?;let key:&[u8;32]=unlock_bytes.as_slice().try_into().map_err(|_|anyhow!("invalid root unlock"))?;
    let clear=open_secret(key,&root_context(root),&capsule.bytes()?)?;let signer=TripleSigner::from_secret_bytes(&clear)?;
    if signer.public().to_bytes()!=public{bail!("offline root custody differs from independent pin");}
    let result=effect(&signer);capsule.check()?;unlock.check()?;result
}
fn public_output(path:&Path,bytes:&[u8])->Result<()>{
    if path.exists(){
        let held=HeldFile::open(path,32*1024*1024,false)?;
        let current=read_public(&held,32*1024*1024)?;
        if current.as_slice()!=bytes{bail!("owner output already contains another operation");}return Ok(());
    }
    create_owner_file(path,bytes)?;Ok(())
}
fn read_public(held:&HeldFile,maximum:usize)->Result<Vec<u8>>{
    if maximum>32*1024*1024||held.len()>maximum as u64{bail!("public approval exceeds its bound");}
    let mut file=held.try_clone_file()?;file.seek(SeekFrom::Start(0))?;
    let mut bytes=Vec::with_capacity(held.len() as usize);
    file.take(maximum as u64+1).read_to_end(&mut bytes)?;
    if bytes.len() as u64!=held.len(){bail!("public approval changed during its read");}
    held.check()?;Ok(bytes)
}
fn digest_option(value:&Option<String>)->Result<Option<[u8;32]>>{
    value.as_deref().map(|value|Ok(a::decode_hex(value,32)?.try_into().map_err(|_|anyhow!("invalid custody digest"))?)).transpose()
}
pub fn run(input:&Path)->Result<Value>{
    let held=HeldFile::open(input,4*1024*1024,true)?;let bytes=held.bytes()?;
    let operation:Operation=serde_json::from_slice(&bytes)?;
    let result=match operation{
        Operation::CreateUnlock{version:v,output}=>{
            version(v)?;let mut bytes=Zeroizing::new([0u8;32]);getrandom_04::fill(bytes.as_mut()).map_err(|_|anyhow!("system entropy unavailable"))?;
            create_owner_file(&output,bytes.as_slice())?;json!({"version":2,"operation":"create-unlock","created":true})
        }
        Operation::GenerateRoot{version:v,capsule,unlock,public_output:output}=>{
            version(v)?;independent(&capsule,&unlock)?;
            if capsule.exists(){bail!("offline root capsule already exists; use its explicit recovery or rewrap operation");}
            let key=read_key(&unlock)?;let signer=TripleSigner::generate()?;
            let public=signer.public().to_bytes();let root=RootCustody{root_sha256:a::root_fingerprint(&public),root_public_hex:hex::encode(&public),capsule:capsule.clone(),unlock};
            let sealed=seal_secret(&key,&root_context(&root),&signer.secret_bytes())?;create_owner_file(&capsule,&sealed)?;
            let document=json!({"version":2,"root_public_hex":root.root_public_hex,"root_sha256":root.root_sha256});
            public_output(&output,&serde_json::to_vec(&document)?)?;document
        }
        Operation::GenerateIssuer{version:v,configuration,mut checkpoint,capsule,unlock,public_output:output}=>{
            version(v)?;independent(&capsule,&unlock)?;
            let config=a::read_public_configuration(&configuration)?;
            if checkpoint.server_identity!=config.server_identity||checkpoint.trust_epoch<config.minimum_epoch||!checkpoint.signature_hex.is_empty()
                ||checkpoint.next_root_signature_hex.is_some(){bail!("issuer generation requires an unsigned owner-scoped checkpoint request");}
            if capsule.exists(){bail!("issuer capsule already exists; use explicit retained recovery or rewrap");}
            let signer=DualSigner::generate()?;checkpoint.issuer_public_hex=hex::encode(signer.public().to_bytes());
            checkpoint.issuer_key_id=hex::encode(Sha256::digest(signer.public().to_bytes()));
            let key=read_key(&unlock)?;let sealed=seal_secret(&key,&a::signer_context(&config,&checkpoint),&signer.secret_bytes())?;
            create_owner_file(&capsule,&sealed)?;public_output(&output,&serde_json::to_vec(&checkpoint)?)?;
            json!({"version":2,"issuer_key_id":checkpoint.issuer_key_id,"checkpoint_request":output})
        }
        Operation::RewrapRoot{version:v,root,new_unlock,expected_sha256}=>{
            version(v)?;independent(&root.capsule,&new_unlock)?;
            let lock=root.capsule.with_extension("rewrap.lock");
            let target=AtomicFile::initialize(&root.capsule,&lock,1024*1024)?;
            let expected:[u8;32]=a::decode_hex(&expected_sha256,32)?.try_into().map_err(|_|anyhow!("invalid capsule hash"))?;
            let key=read_key(&new_unlock)?;
            let sealed=with_root(&root,|signer|Ok(seal_secret(&key,&root_context(&root),&signer.secret_bytes())?))?;
            target.publish(Some(&expected),&sealed)?;json!({"version":2,"operation":"rewrap-root","root_sha256":root.root_sha256})
        }
        Operation::RewrapIssuer{version:v,configuration,checkpoint,capsule,unlock,new_unlock,expected_sha256}=>{
            version(v)?;independent(&capsule,&unlock)?;independent(&capsule,&new_unlock)?;
            let config=a::read_public_configuration(&configuration)?;let old=HeldFile::open(&capsule,1024*1024,true)?;
            let expected:[u8;32]=a::decode_hex(&expected_sha256,32)?.try_into().map_err(|_|anyhow!("invalid capsule hash"))?;
            if old.sha256()?!=expected{bail!("issuer capsule changed");}
            let old_key=read_key(&unlock)?;let context=a::signer_context(&config,&checkpoint);
            let clear=open_secret(&old_key,&context,&old.bytes()?)?;let signer=DualSigner::from_secret_bytes(&clear)?;
            if hex::encode(signer.public().to_bytes())!=checkpoint.issuer_public_hex{bail!("issuer key mismatch");}
            let next_key=read_key(&new_unlock)?;let sealed=seal_secret(&next_key,&context,&clear)?;drop(old);
            let target=AtomicFile::initialize(&capsule,&capsule.with_extension("rewrap.lock"),1024*1024)?;
            target.publish(Some(&expected),&sealed)?;json!({"version":2,"operation":"rewrap-issuer","issuer_key_id":checkpoint.issuer_key_id})
        }
        Operation::ApproveCheckpoint{version:v,trust,previous_chain,mut checkpoint,root,next_root,output}=>{
            version(v)?;trust.validate()?;
            let mut chain=if let Some(file)=previous_chain{
                let prior:DeviceAuthorityChain=serde_json::from_slice(&HeldFile::open(&file,4*1024*1024,false)?.bytes()?)?;
                a::verify_chain_for_trust(&trust,&prior,trust.minimum_epoch)?;prior
            }else{DeviceAuthorityChain{version:2,checkpoints:Vec::new()}};
            if !checkpoint.signature_hex.is_empty()||checkpoint.next_root_signature_hex.is_some(){bail!("checkpoint request already carries signatures");}
            // Resolve the actual active root by replaying the independently pinned chain.
            let active=chain.checkpoints.iter().filter_map(|c|c.next_root_public_hex.as_ref()).last().unwrap_or(&trust.root_public_hex);
            if &root.root_public_hex!=active{bail!("offline signing custody is not the current independently admitted root");}
            let input=a::checkpoint_input(&checkpoint);
            if output.exists(){
                let saved:DeviceCheckpoint=serde_json::from_slice(&HeldFile::open(&output,256*1024,false)?.bytes()?)?;
                if a::checkpoint_input(&saved)!=input{bail!("retained approval names a different checkpoint");}
                let mut retained=chain.clone();retained.checkpoints.push(saved.clone());
                a::verify_chain_for_trust(&trust,&retained,trust.minimum_epoch)?;
                return Ok(json!({"version":2,"checkpoint_sha256":a::checkpoint_digest(&saved),"reused":true}));
            }
            checkpoint.signature_hex=with_root(&root,|signer|Ok(hex::encode(signer.sign(&input)?)))?;
            match (&checkpoint.next_root_public_hex,next_root){
                (Some(public),Some(next)) if public==&next.root_public_hex=>{
                    checkpoint.next_root_signature_hex=Some(with_root(&next,|signer|Ok(hex::encode(signer.sign(&input)?)))?);
                }
                (None,None)=>{},
                _=>bail!("root transition requires separately supplied old and next offline custody"),
            }
            chain.checkpoints.push(checkpoint.clone());a::verify_chain_for_trust(&trust,&chain,trust.minimum_epoch)?;
            public_output(&output,&serde_json::to_vec(&checkpoint)?)?;
            json!({"version":2,"checkpoint_sha256":a::checkpoint_digest(&checkpoint),"reused":false})
        }
        Operation::ApproveRtxAuthorRecovery{version:v,configuration,root,request,output}=>{
            version(v)?;
            let request_file=HeldFile::open(&request,annex_rtx::author::MAX_AUTHOR_REGISTRATION_BYTES,false)?;
            let registration:annex_rtx::author::AuthorRegistration=serde_json::from_slice(&request_file.bytes()?)?;
            registration.validate().map_err(anyhow::Error::msg)?;
            let canonical=registration.recovery_bytes().map_err(anyhow::Error::msg)?;
            let digest=registration.digest().map_err(anyhow::Error::msg)?;
            a::with_public_current(&configuration,"annex-rtx-author",|config,_,head,active_root|{
                let context=&registration.context;
                if context.server_identity!=config.server_identity||context.tenant!=head.tenant||context.audience!=head.audience
                    ||context.trust_epoch!=head.trust_epoch||context.issuer_key_id!=head.issuer_key_id
                    ||context.authority_checkpoint_sha256!=a::checkpoint_digest(head)
                    ||a::decode_hex(&root.root_public_hex,2688)?!=active_root.to_bytes(){bail!("RTX recovery differs from current independent root scope");}
                if output.exists(){
                    let saved:Value=serde_json::from_slice(&HeldFile::open(&output,128*1024,false)?.bytes()?)?;
                    if saved["version"]!=2||saved["purpose"]!="annex-rtx-author"||saved["registration_sha256"]!=digest{
                        bail!("retained RTX approval names another exact recovery");
                    }
                    active_root.verify(&canonical,&a::decode_hex(saved["recovery_signature_hex"].as_str().context("retained recovery signature absent")?,34483)?)?;
                    request_file.check()?;return Ok(saved);
                }
                let signature=with_root(&root,|signer|Ok(hex::encode(signer.sign(&canonical)?)))?;
                let approval=json!({"version":2,"purpose":"annex-rtx-author","registration_sha256":digest,"recovery_signature_hex":signature});
                request_file.check()?;public_output(&output,&serde_json::to_vec(&approval)?)?;Ok(approval)
            })?
        }
        Operation::ApproveManifestMigration{version:v,configuration,root,request,output}=>{
            version(v)?;
            use crate::services::{manifest_migration as migration,channel_manifest};
            let request_file=HeldFile::open(&request,migration::MAX_REQUEST_BYTES,false)?;
            let requested:migration::ApprovalRequest=serde_json::from_slice(&read_public(&request_file,migration::MAX_REQUEST_BYTES)?)?;
            if requested.version!=3||requested.purpose!="post-quantum-migration"||!requested.operation.root_signature_hex.is_empty(){
                bail!("manifest approval requires the explicit unsigned migration request");
            }
            a::with_public_current(&configuration,"annex-channel-authority",|config,_,head,active_root|{
                if requested.authority_identity!=config.server_identity||a::decode_hex(&root.root_public_hex,2688)?!=active_root.to_bytes(){
                    bail!("manifest migration root custody differs from its current independently installed authority");
                }
                migration::validate_approval_scope(&requested.authority_identity,&requested.channel_id,&requested.operation,head)?;
                let canonical=migration::approval_input(&requested.authority_identity,&requested.channel_id,&requested.operation);
                if output.exists(){
                    let retained=HeldFile::open(&output,migration::MAX_REQUEST_BYTES+128*1024,false)?;
                    let saved:Value=serde_json::from_slice(&read_public(&retained,migration::MAX_REQUEST_BYTES+128*1024)?)?;
                    let operation:channel_manifest::Operation=serde_json::from_value(saved["operation"].clone())?;
                    let channel_manifest::Operation::MigrateManifest(snapshot)=operation else{bail!("retained approval is not a migration snapshot")};
                    if saved["version"]!=3||saved["purpose"]!="post-quantum-migration"||saved["authority_identity"]!=requested.authority_identity
                        ||saved["channel_id"]!=requested.channel_id||migration::approval_input(&requested.authority_identity,&requested.channel_id,&snapshot)!=canonical{
                        bail!("retained approval names another exact manifest migration");
                    }
                    active_root.verify(&canonical,&a::decode_hex(&snapshot.root_signature_hex,34483)?)?;
                    request_file.check()?;return Ok(saved);
                }
                let mut snapshot=requested.operation.clone();
                snapshot.root_signature_hex=with_root(&root,|signer|Ok(hex::encode(signer.sign(&canonical)?)))?;
                let approval=json!({"version":3,"purpose":"post-quantum-migration","authority_identity":requested.authority_identity,
                    "channel_id":requested.channel_id,"operation":channel_manifest::Operation::MigrateManifest(snapshot)});
                request_file.check()?;public_output(&output,&serde_json::to_vec(&approval)?)?;Ok(approval)
            })?
        }
        Operation::ExportInvitation{version:v,configuration,source_server,output}=>{
            version(v)?;let source=url::Url::parse(&source_server)?;
            let local=matches!(source.host_str(),Some("127.0.0.1"|"[::1]"|"::1"|"localhost"));
            if source_server.len()>2048||source.origin().ascii_serialization()!=source_server
                ||!source.username().is_empty()||source.password().is_some()||source.query().is_some()||source.fragment().is_some()
                ||source.path()!="/"||!(source.scheme()=="https"||(source.scheme()=="http"&&local)){
                bail!("owner invitation requires an explicitly selected canonical HTTPS origin or literal local origin");
            }
            a::with_public_current(&configuration,"annex-device-ownership",|config,_,head,_|{
                let invitation=json!({"version":2,"server_identity":config.server_identity,"source_server":source_server,
                    "root_public_hex":config.root_public_hex,"root_sha256":config.root_sha256,"minimum_epoch":config.minimum_epoch,
                    "current_epoch":head.trust_epoch,"current_checkpoint_sha256":a::checkpoint_digest(head),"generation":head.trust_epoch});
                public_output(&output,&serde_json::to_vec(&invitation)?)?;Ok(invitation)
            })?
        }
        Operation::Install{version:v,configuration,chain,expected_floor_sha256,expected_current_sha256}=>{
            version(v)?;let config=a::read_public_configuration(&configuration)?;
            let bytes=HeldFile::open(&chain,4*1024*1024,false)?.bytes()?;let chain:DeviceAuthorityChain=serde_json::from_slice(&bytes)?;
            let floor=AtomicFile::initialize(&config.floor_file,&config.floor_lock,4*1024*1024)?;
            let current=AtomicFile::initialize(&config.current_file,&config.current_lock,4*1024*1024)?;
            let prior=floor.with_current(None,|bytes|if bytes.is_empty(){Ok(None)}else{
                serde_json::from_slice::<DeviceAuthorityFloor>(bytes).map(Some).map_err(|_|Error::new("invalid authority floor"))
            })?;
            a::verify_chain_for_trust(&config.trust()?,&chain,prior.as_ref().map_or(0,|value|value.trust_epoch))?;
            let head=chain.checkpoints.last().context("authority checkpoint absent")?;
            if head.trust_epoch!=config.current_epoch||a::checkpoint_digest(head)!=config.current_checkpoint_sha256
                ||prior.as_ref().is_some_and(|value|head.trust_epoch<value.trust_epoch){bail!("installed checkpoint differs from the owner-selected current head");}
            let next=DeviceAuthorityFloor{version:2,server_identity:config.server_identity.clone(),root_sha256:config.root_sha256.clone(),
                trust_epoch:head.trust_epoch,checkpoint_sha256:a::checkpoint_digest(head)};
            let current_bytes=serde_json::to_vec(&chain)?;let floor_bytes=serde_json::to_vec(&next)?;
            let same_current=current.with_current(None,|bytes|Ok(bytes==current_bytes.as_slice()))?;
            if !same_current{current.publish(digest_option(&expected_current_sha256)?.as_ref(),&current_bytes)?;}
            let same_floor=floor.with_current(None,|bytes|Ok(bytes==floor_bytes.as_slice()))?;
            if !same_floor{floor.publish(digest_option(&expected_floor_sha256)?.as_ref(),&floor_bytes)?;}
            // Ensure the actual sealed online leaf matches before returning a usable install.
            let _=a::DeviceAuthority::open(&configuration,&config.server_identity)?;
            json!({"version":2,"server_identity":config.server_identity,"trust_epoch":next.trust_epoch,"checkpoint_sha256":next.checkpoint_sha256})
        }
    };
    held.check()?;Ok(result)
}
