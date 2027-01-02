//! Independently installed device issuer roots and current, short effect leases.
use annex_pq::{custody::{AtomicFile,HeldFile,open_secret},signatures::{DualPublic,DualSigner,TriplePublic},Error};
use anyhow::{anyhow,bail,Context,Result};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{cell::RefCell,collections::{BTreeMap,BTreeSet},path::{Path,PathBuf},sync::{Arc,Mutex,OnceLock,atomic::{AtomicBool,Ordering}},time::{SystemTime,UNIX_EPOCH}};

pub const SUITE:&str="ed25519+ml-dsa87+slh-dsa-sha2-256s";
pub const PURPOSE:&str="annex-device-issuer";
pub const MAX_AUTHORITY_BYTES:usize=4*1024*1024;
pub const PURPOSES:[&str;6]=["annex-channel-authority","annex-device-ownership","annex-federation","annex-native-media","annex-observe","annex-rtx-author"];

#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceCheckpoint {
    pub version:u8,pub suite:String,pub purpose:String,pub server_identity:String,pub tenant:String,pub audience:String,
    pub trust_epoch:u64,pub previous_sha256:Option<String>,pub not_before:u64,pub expires_at:u64,pub operation:String,
    pub issuer_public_hex:String,pub issuer_key_id:String,pub authorized_purposes:Vec<String>,pub accepted_epochs:Vec<u64>,
    pub revoked_certificates:Vec<String>,pub next_root_public_hex:Option<String>,pub signature_hex:String,pub next_root_signature_hex:Option<String>,
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceAuthorityChain {pub version:u8,pub checkpoints:Vec<DeviceCheckpoint>}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceAuthorityTrust {pub server_identity:String,pub root_public_hex:String,pub root_sha256:String,pub minimum_epoch:u64}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceAuthorityConfiguration {
    pub version:u8,pub server_identity:String,pub root_public_hex:String,pub root_sha256:String,pub minimum_epoch:u64,
    pub current_epoch:u64,pub current_checkpoint_sha256:String,
    pub current_file:PathBuf,pub current_lock:PathBuf,pub floor_file:PathBuf,pub floor_lock:PathBuf,
    pub signer_capsule:PathBuf,pub signer_unlock:PathBuf,
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceAuthorityFloor {pub version:u8,pub server_identity:String,pub root_sha256:String,pub trust_epoch:u64,pub checkpoint_sha256:String}
#[derive(Clone,Debug,Serialize)]
pub struct DeviceAuthorityInvitation {pub root_sha256:String,pub minimum_epoch:u64}

pub fn now()->Result<u64> {Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())}
pub fn decode_hex(text:&str,length:usize)->annex_pq::Result<Vec<u8>> {
    if text.len()!=length*2 || !text.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)) {return Err(Error::new("noncanonical authority hex"));}
    hex::decode(text).map_err(|_|Error::new("invalid authority hex"))
}
pub fn root_fingerprint(public:&[u8])->String {hex::encode(Sha256::digest([b"annex-device-root-v2".as_slice(),public].concat()))}
pub fn checkpoint_input(value:&DeviceCheckpoint)->Vec<u8> {
    serde_json::json!(["annex-device-authority-v2",value.version,value.suite,value.purpose,value.server_identity,
      value.tenant,value.audience,value.trust_epoch,value.previous_sha256,value.not_before,value.expires_at,value.operation,
      value.issuer_public_hex,value.issuer_key_id,value.authorized_purposes,value.accepted_epochs,value.revoked_certificates,
      value.next_root_public_hex]).to_string().into_bytes()
}
pub fn checkpoint_digest(value:&DeviceCheckpoint)->String {
    hex::encode(Sha256::digest(serde_json::json!(["annex-device-authority-checkpoint-v2",
      hex::encode(checkpoint_input(value)),value.signature_hex,value.next_root_signature_hex]).to_string().as_bytes()))
}
fn identity(value:&str)->bool {value.strip_prefix("annex-server:").is_some_and(|v|decode_hex(v,32).is_ok())}
fn text(value:&str,max:usize)->bool {!value.is_empty()&&value.len()<=max&&!value.chars().any(char::is_control)}
fn sorted<T:Ord>(value:&[T])->bool {value.windows(2).all(|pair|pair[0]<pair[1])}
impl DeviceAuthorityTrust {
    pub fn new(server_identity:String,root_public_hex:String,root_sha256:String,minimum_epoch:u64)->annex_pq::Result<Self>{
        let result=Self{server_identity,root_public_hex,root_sha256,minimum_epoch};result.validate()?;Ok(result)
    }
    pub fn validate(&self)->annex_pq::Result<()> {
        if !identity(&self.server_identity)||self.minimum_epoch==0{return Err(Error::new("invalid independent authority scope"));}
        let raw=decode_hex(&self.root_public_hex,2688)?;TriplePublic::from_bytes(&raw)?;
        if root_fingerprint(&raw)!=self.root_sha256 {return Err(Error::new("independent root pin mismatch"));} Ok(())
    }
}
impl DeviceAuthorityConfiguration {
    pub fn trust(&self)->annex_pq::Result<DeviceAuthorityTrust>{DeviceAuthorityTrust::new(self.server_identity.clone(),self.root_public_hex.clone(),self.root_sha256.clone(),self.minimum_epoch)}
    pub fn validate(&self)->Result<()>{
        self.trust()?;
        if self.version!=2||self.current_epoch<self.minimum_epoch {bail!("device authority configuration version or floor");}
        decode_hex(&self.current_checkpoint_sha256,32)?;
        let paths=[&self.current_file,&self.current_lock,&self.floor_file,&self.floor_lock,&self.signer_capsule,&self.signer_unlock];
        if paths.iter().any(|p|!p.is_absolute())||paths.iter().collect::<BTreeSet<_>>().len()!=paths.len(){bail!("device authority custody paths must be independently selected");}
        if self.floor_file.parent()==self.current_file.parent()||self.signer_unlock.parent()==self.signer_capsule.parent(){
            bail!("authority rollback floor and signer unlock need independent custody directories");
        }
        Ok(())
    }
}
pub fn verify_chain_for_trust(trust:&DeviceAuthorityTrust,chain:&DeviceAuthorityChain,floor_epoch:u64)->annex_pq::Result<()> {
    trust.validate()?;
    if chain.version!=2||chain.checkpoints.is_empty()||chain.checkpoints.len()>64{return Err(Error::new("invalid device authority chain"));}
    let mut root=TriplePublic::from_bytes(&decode_hex(&trust.root_public_hex,2688)?)?;
    let mut previous:Option<&DeviceCheckpoint>=None;
    for checkpoint in &chain.checkpoints {
        if checkpoint.version!=2||checkpoint.suite!=SUITE||checkpoint.purpose!=PURPOSE||checkpoint.server_identity!=trust.server_identity
            ||checkpoint.audience!=trust.server_identity||!text(&checkpoint.tenant,256)
            ||!matches!(checkpoint.operation.as_str(),"issue"|"rotate"|"revoke"|"recover")
            ||checkpoint.trust_epoch==0||checkpoint.expires_at<=checkpoint.not_before
            ||checkpoint.expires_at-checkpoint.not_before>31*86400
            ||checkpoint.authorized_purposes.is_empty()||checkpoint.authorized_purposes.len()>PURPOSES.len()
            ||!sorted(&checkpoint.authorized_purposes)||checkpoint.authorized_purposes.iter().any(|p|!PURPOSES.contains(&p.as_str()))
            ||checkpoint.accepted_epochs.is_empty()||checkpoint.accepted_epochs.len()>64||!sorted(&checkpoint.accepted_epochs)
            ||checkpoint.accepted_epochs.iter().any(|e|*e==0||*e>checkpoint.trust_epoch)
            ||checkpoint.revoked_certificates.len()>4096||!sorted(&checkpoint.revoked_certificates)
        {return Err(Error::new("device checkpoint scope or policy is invalid"));}
        for hash in &checkpoint.revoked_certificates {decode_hex(hash,32)?;}
        let issuer=decode_hex(&checkpoint.issuer_public_hex,2624)?;DualPublic::from_bytes(&issuer)?;
        if hex::encode(Sha256::digest(&issuer))!=checkpoint.issuer_key_id {return Err(Error::new("issuer key identifier mismatch"));}
        match previous {
            None if checkpoint.trust_epoch!=1||checkpoint.previous_sha256.is_some()||checkpoint.operation!="issue"=>return Err(Error::new("authority genesis is not admitted")),
            Some(prior) if checkpoint.trust_epoch!=prior.trust_epoch.checked_add(1).ok_or(Error::new("authority epoch exhausted"))?
                ||checkpoint.previous_sha256.as_deref()!=Some(checkpoint_digest(prior).as_str())
                ||checkpoint.tenant!=prior.tenant||checkpoint.audience!=prior.audience
                ||checkpoint.not_before<prior.not_before||checkpoint.expires_at<prior.expires_at
                ||prior.revoked_certificates.iter().any(|hash|checkpoint.revoked_certificates.binary_search(hash).is_err())
                ||checkpoint.operation=="issue"=>return Err(Error::new("authority checkpoint lineage changed")),
            _=>{}
        }
        let input=checkpoint_input(checkpoint);
        root.verify(&input,&decode_hex(&checkpoint.signature_hex,34483)?)?;
        match (&checkpoint.next_root_public_hex,&checkpoint.next_root_signature_hex) {
            (Some(public),Some(signature))=>{
                let next=TriplePublic::from_bytes(&decode_hex(public,2688)?)?;
                if next==root{return Err(Error::new("authority transition repeats the same root"));}
                next.verify(&input,&decode_hex(signature,34483)?)?;root=next;
            }
            (None,None)=>{},
            _=>return Err(Error::new("both independent root endorsements are required")),
        }
        previous=Some(checkpoint);
    }
    let current=chain.checkpoints.last().ok_or(Error::new("authority chain absent"))?;
    if current.trust_epoch<trust.minimum_epoch.max(floor_epoch){return Err(Error::new("authority rollback refused"));}
    Ok(())
}
pub fn verify_chain(config:&DeviceAuthorityConfiguration,chain:&DeviceAuthorityChain,floor_epoch:u64)->annex_pq::Result<()>{
    verify_chain_for_trust(&config.trust()?,chain,floor_epoch)
}
fn read_configuration(path:&Path)->Result<(DeviceAuthorityConfiguration,[u8;32])>{
    let held=HeldFile::open(path,256*1024,false)?;
    let bytes=held.bytes()?;let config=serde_json::from_slice::<DeviceAuthorityConfiguration>(&bytes)?;
    config.validate()?;Ok((config,Sha256::digest(&bytes).into()))
}
pub fn read_public_configuration(path:&Path)->Result<DeviceAuthorityConfiguration>{read_configuration(path).map(|(value,_)|value)}
/// Offline approvals retain only public configuration/current-floor custody.
/// Reading this scope never opens the online leaf capsule or its unlock file.
pub fn with_public_current<T>(path:&Path,purpose:&str,
    effect:impl FnOnce(&DeviceAuthorityConfiguration,&DeviceAuthorityChain,&DeviceCheckpoint,&TriplePublic)->Result<T>)->Result<T>{
    let held=HeldFile::open(path,256*1024,false)?;
    let config:DeviceAuthorityConfiguration=serde_json::from_slice(&held.bytes()?)?;config.validate()?;
    let floor=AtomicFile::open(&config.floor_file,&config.floor_lock,MAX_AUTHORITY_BYTES)?;
    let current=AtomicFile::open(&config.current_file,&config.current_lock,MAX_AUTHORITY_BYTES)?;
    let mut callback=Some(effect);let mut result=None;
    floor.with_current(None,|floor_bytes|current.with_current(None,|current_bytes|{
        let floor:DeviceAuthorityFloor=serde_json::from_slice(floor_bytes).map_err(|_|Error::new("invalid public authority floor"))?;
        let chain:DeviceAuthorityChain=serde_json::from_slice(current_bytes).map_err(|_|Error::new("invalid public authority chain"))?;
        verify_chain(&config,&chain,floor.trust_epoch)?;
        let head=chain.checkpoints.last().ok_or(Error::new("public authority head absent"))?;
        let time=now().map_err(|_|Error::new("authority clock unavailable"))?;
        if floor.version!=2||floor.server_identity!=config.server_identity||floor.root_sha256!=config.root_sha256
            ||floor.trust_epoch!=head.trust_epoch||floor.checkpoint_sha256!=checkpoint_digest(head)
            ||config.current_epoch!=head.trust_epoch||config.current_checkpoint_sha256!=floor.checkpoint_sha256
            ||time<head.not_before||time>=head.expires_at||!head.authorized_purposes.iter().any(|p|p==purpose){
            return Err(Error::new("public approval scope is not currently admitted"));
        }
        let root=root_for_checkpoint(&config.trust()?,&chain,head.trust_epoch,&checkpoint_digest(head))
            .map_err(|_|Error::new("current independent root is unavailable"))?;
        result=Some(callback.take().ok_or(Error::new("approval callback reused"))?(&config,&chain,head,&root));
        held.check()?;
        if now().map_err(|_|Error::new("authority clock unavailable"))?>=head.expires_at{return Err(Error::new("approval scope expired"));}
        Ok(())
    }))?;
    result.context("public approval callback absent")?
}
pub fn signer_context(config:&DeviceAuthorityConfiguration,checkpoint:&DeviceCheckpoint)->Vec<u8>{
    serde_json::json!(["annex-device-issuer-custody-v2",config.server_identity,config.root_sha256,
        checkpoint.tenant,checkpoint.audience,checkpoint.trust_epoch,checkpoint.issuer_key_id]).to_string().into_bytes()
}
thread_local! {static LEASES:RefCell<BTreeSet<usize>>=const{RefCell::new(BTreeSet::new())};}
struct Enter(usize);
impl Drop for Enter {fn drop(&mut self){LEASES.with(|set|{set.borrow_mut().remove(&self.0);});}}
pub struct DeviceAuthority {
    configuration:PathBuf,configuration_sha256:[u8;32],config:DeviceAuthorityConfiguration,
    chain:DeviceAuthorityChain,checkpoint:DeviceCheckpoint,floor:DeviceAuthorityFloor,
    floor_sha256:[u8;32],current_sha256:[u8;32],capsule_sha256:[u8;32],unlock_sha256:[u8;32],
    signer:DualSigner,stopped:AtomicBool,
}
impl std::fmt::Debug for DeviceAuthority {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.debug_struct("DeviceAuthority").field("server_identity",&self.config.server_identity).field("trust_epoch",&self.checkpoint.trust_epoch).finish_non_exhaustive()
    }
}
impl DeviceAuthority {
    pub fn from_environment(server_identity:&str)->Result<Self>{
        let path=std::env::var_os("ANNEX_DEVICE_AUTHORITY_CONFIG").context("independent device authority configuration is required")?;
        Self::open(Path::new(&path),server_identity)
    }
    pub fn open(configuration:&Path,expected_identity:&str)->Result<Self>{
        let (config,configuration_sha256)=read_configuration(configuration)?;
        if config.server_identity!=expected_identity{bail!("device authority is bound to another stable server identity");}
        let floor_file=AtomicFile::open(&config.floor_file,&config.floor_lock,MAX_AUTHORITY_BYTES)?;
        let current_file=AtomicFile::open(&config.current_file,&config.current_lock,MAX_AUTHORITY_BYTES)?;
        let (chain,floor,floor_sha256,current_sha256)=floor_file.with_current(None,|floor_bytes|{
            let floor:DeviceAuthorityFloor=serde_json::from_slice(floor_bytes).map_err(|_|Error::new("authority floor is invalid"))?;
            current_file.with_current(None,|current_bytes|{
                let chain:DeviceAuthorityChain=serde_json::from_slice(current_bytes).map_err(|_|Error::new("authority chain is invalid"))?;
                verify_chain(&config,&chain,floor.trust_epoch)?;
                let current=chain.checkpoints.last().ok_or(Error::new("authority chain absent"))?;
                if floor.version!=2||floor.server_identity!=config.server_identity||floor.root_sha256!=config.root_sha256
                    ||floor.trust_epoch!=current.trust_epoch||floor.checkpoint_sha256!=checkpoint_digest(current)
                    ||config.current_epoch!=current.trust_epoch||config.current_checkpoint_sha256!=floor.checkpoint_sha256
                {return Err(Error::new("independent current authority head mismatch"));}
                Ok((chain,floor.clone(),Sha256::digest(floor_bytes).into(),Sha256::digest(current_bytes).into()))
            })
        })?;
        let checkpoint=chain.checkpoints.last().context("authority chain absent")?.clone();
        let capsule=HeldFile::open(&config.signer_capsule,1024*1024,true)?;
        let unlock=HeldFile::open(&config.signer_unlock,32,true)?;
        let unlock_bytes=unlock.bytes()?;let unlock_key:&[u8;32]=unlock_bytes.as_slice().try_into().map_err(|_|anyhow!("independent unlock must be exactly32bytes"))?;
        let plaintext=open_secret(unlock_key,&signer_context(&config,&checkpoint),&capsule.bytes()?)?;
        let signer=DualSigner::from_secret_bytes(&plaintext)?;
        if hex::encode(signer.public().to_bytes())!=checkpoint.issuer_public_hex{bail!("sealed issuer differs from the independently enrolled key");}
        let value=Self{configuration:configuration.to_path_buf(),configuration_sha256,config,chain,checkpoint,floor,floor_sha256,current_sha256,
            capsule_sha256:capsule.sha256()?,unlock_sha256:unlock.sha256()?,signer,stopped:AtomicBool::new(false)};
        value.check_time()?;Ok(value)
    }
    fn check_time(&self)->Result<()>{
        let time=now()?;
        if self.stopped.load(Ordering::Acquire)||time<self.checkpoint.not_before||time>=self.checkpoint.expires_at{bail!("device authority is stopped or expired");}
        Ok(())
    }
    pub fn with_current<T>(&self,effect:impl FnOnce(&DeviceAuthorityLease<'_>)->Result<T>)->Result<T>{
        self.check_time()?;
        let id=self as *const Self as usize;
        if LEASES.with(|set|set.borrow().contains(&id)){return effect(&DeviceAuthorityLease{authority:self});}
        let configuration=HeldFile::open(&self.configuration,256*1024,false)?;
        if configuration.sha256()!=Ok(self.configuration_sha256){bail!("device authority configuration changed");}
        let floor=AtomicFile::open(&self.config.floor_file,&self.config.floor_lock,MAX_AUTHORITY_BYTES)?;
        let current=AtomicFile::open(&self.config.current_file,&self.config.current_lock,MAX_AUTHORITY_BYTES)?;
        let mut callback=Some(effect);let mut result=None;
        floor.with_current(Some(&self.floor_sha256),|_|current.with_current(Some(&self.current_sha256),|_|{
            let capsule=HeldFile::open(&self.config.signer_capsule,1024*1024,true)?;
            let unlock=HeldFile::open(&self.config.signer_unlock,32,true)?;
            if capsule.sha256()?!=self.capsule_sha256||unlock.sha256()?!=self.unlock_sha256{return Err(Error::new("issuer custody changed"));}
            self.check_time().map_err(|_|Error::new("device authority is stopped or expired"))?;
            LEASES.with(|set|{set.borrow_mut().insert(id);});let _entered=Enter(id);
            result=Some(callback.take().ok_or(Error::new("authority callback reused"))?(&DeviceAuthorityLease{authority:self}));
            capsule.check()?;unlock.check()?;configuration.check()?;
            self.check_time().map_err(|_|Error::new("device authority expired during effect"))?;
            Ok(())
        }))?;
        result.context("authority callback absent")?
    }
    pub fn shutdown(&self){self.stopped.store(true,Ordering::Release);}
    pub fn trust(&self)->Result<DeviceAuthorityTrust>{Ok(self.config.trust()?)}
    pub fn checkpoint(&self)->&DeviceCheckpoint{&self.checkpoint}
    pub fn chain(&self)->&DeviceAuthorityChain{&self.chain}
    pub fn authority_floor_path(&self)->&Path{&self.config.floor_file}
    pub fn server_identity(&self)->&str{&self.config.server_identity}
    pub fn root_public_hex(&self)->&str{&self.config.root_public_hex}
}
pub struct DeviceAuthorityLease<'a>{authority:&'a DeviceAuthority}
impl DeviceAuthorityLease<'_>{
    pub fn check(&self)->Result<()>{self.authority.check_time()}
    pub fn require_purpose(&self,purpose:&str)->Result<()>{
        self.check()?;if !self.authority.checkpoint.authorized_purposes.iter().any(|value|value==purpose){bail!("the offline checkpoint does not delegate this purpose");}Ok(())
    }
    pub fn sign_for(&self,purpose:&str,bytes:&[u8])->Result<Vec<u8>>{
        self.require_purpose(purpose)?;let signed=self.authority.signer.sign(bytes)?;self.check()?;Ok(signed)
    }
    pub fn sign(&self,bytes:&[u8])->Result<Vec<u8>>{self.check()?;Ok(self.authority.signer.sign(bytes)?)}
    pub fn public_key_bytes(&self)->Vec<u8>{self.authority.signer.public().to_bytes()}
    pub fn epoch(&self)->u64{self.authority.checkpoint.trust_epoch}
    pub fn checkpoint(&self)->&DeviceCheckpoint{&self.authority.checkpoint}
    pub fn chain(&self)->&DeviceAuthorityChain{&self.authority.chain}
    pub fn server_identity(&self)->&str{self.authority.server_identity()}
    pub fn root_public_hex(&self)->&str{self.authority.root_public_hex()}
    pub fn authority_floor_path(&self)->&Path{self.authority.authority_floor_path()}
    pub fn active_root_public(&self)->Result<TriplePublic>{
        self.check()?;
        root_for_checkpoint(&self.authority.trust()?,self.chain(),self.epoch(),&checkpoint_digest(self.checkpoint()))
    }
    pub fn verify_root_approval(&self,purpose:&str,canonical:&[u8],signature:&[u8])->Result<()>{
        self.require_purpose(purpose)?;
        self.active_root_public()?.verify(canonical,signature)?;
        self.check()
    }
}

/// Public mathematical root selection from an already independently pinned
/// chain. Current-effect APIs apply their current epoch/floor in addition.
pub(crate) fn root_for_checkpoint(trust:&DeviceAuthorityTrust,chain:&DeviceAuthorityChain,epoch:u64,digest:&str)->Result<TriplePublic>{
    verify_chain_for_trust(trust,chain,trust.minimum_epoch)?;
    let mut root=TriplePublic::from_bytes(&decode_hex(&trust.root_public_hex,2688)?)?;
    for checkpoint in &chain.checkpoints{
        if let Some(next)=&checkpoint.next_root_public_hex{root=TriplePublic::from_bytes(&decode_hex(next,2688)?)?;}
        if checkpoint.trust_epoch==epoch{
            if checkpoint_digest(checkpoint)!=digest{bail!("approval checkpoint digest mismatch");}
            return Ok(root);
        }
    }
    bail!("approval checkpoint is outside the independent root chain")
}
static CURRENT:OnceLock<Mutex<BTreeMap<String,Arc<DeviceAuthority>>>>=OnceLock::new();


/// A dedicated volatile media leaf receives only the stated session/roster rights.
/// Hosted direct introductions are issued by the separate host-root authority.
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct MediaLeafScope {
    pub server_identity:String,pub transport:String,pub channel_id:Option<String>,pub session_id:String,
    pub tenant:String,pub audience:String,pub subject:String,pub role:String,
    pub device_certificate_sha256:Option<String>,pub roster_sha512:String,pub media_manifest_sha512:String,
    pub payload_epoch:u64,pub trust_epoch:u64,pub not_before:u64,pub expires_at:u64,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaLeafDelegation {
    pub version:u8,pub suite:String,pub purpose:String,pub scope:MediaLeafScope,
    pub leaf_public_hex:String,pub leaf_id:String,pub issuer_key_id:String,pub authority_checkpoint_sha256:String,
    pub leaf_possession_hex:String,pub device_possession_hex:Option<String>,
    pub device_certificate:Option<crate::device_certificates::DeviceCertificate>,pub signature_hex:String,
}
fn media_scope(scope:&MediaLeafScope)->Result<()>{
    if !identity(&scope.server_identity)||!matches!(scope.transport.as_str(),"direct"|"voice")
        ||!matches!(scope.role.as_str(),"client"|"server")||!text(&scope.tenant,256)||!text(&scope.subject,256)
        ||scope.audience!=format!("annex-native-media/{}",scope.transport)
        ||scope.payload_epoch==0||scope.trust_epoch==0||scope.expires_at<=scope.not_before
        ||scope.expires_at-scope.not_before>300||scope.not_before>now()?.saturating_add(5)||scope.expires_at<=now()?
        ||scope.channel_id.as_ref().is_some_and(|v|!text(v,128))
        ||scope.transport=="voice"&&scope.channel_id.is_none()
        ||scope.transport=="direct"&&scope.channel_id.is_some(){
        bail!("media leaf scope is invalid or expired");
    }
    decode_hex(&scope.session_id,32)?;decode_hex(&scope.roster_sha512,64)?;decode_hex(&scope.media_manifest_sha512,64)?;
    if let Some(hash)=&scope.device_certificate_sha256{decode_hex(hash,32)?;}
    if scope.role=="server"&&(scope.subject!=scope.server_identity||scope.device_certificate_sha256.is_some())
        ||scope.role=="client"&&scope.device_certificate_sha256.is_none(){
        bail!("media leaf role or device binding is invalid");
    }Ok(())
}
pub fn media_leaf_request_bytes(scope:&MediaLeafScope,leaf_public:&[u8])->Result<Vec<u8>>{
    media_scope(scope)?;DualPublic::from_bytes(leaf_public)?;
    Ok(serde_json::json!(["annex-native-media-leaf-request-v1",1,"annex-native-media",
        scope.server_identity,scope.transport,scope.channel_id,scope.session_id,scope.tenant,scope.audience,
        scope.subject,scope.role,scope.device_certificate_sha256,scope.roster_sha512,scope.media_manifest_sha512,
        scope.payload_epoch,scope.trust_epoch,scope.not_before,scope.expires_at,hex::encode(leaf_public),
        hex::encode(Sha256::digest(leaf_public))]).to_string().into_bytes())
}
fn media_delegation_bytes(value:&MediaLeafDelegation)->Result<Vec<u8>>{
    let request=media_leaf_request_bytes(&value.scope,&decode_hex(&value.leaf_public_hex,2624)?)?;
    Ok(serde_json::json!(["annex-native-media-leaf-v1",value.version,value.suite,value.purpose,
        hex::encode(request),value.leaf_id,value.issuer_key_id,value.authority_checkpoint_sha256,
        value.leaf_possession_hex,value.device_possession_hex]).to_string().into_bytes())
}
fn media_possession(value:&MediaLeafDelegation)->Result<()>{
    let public=decode_hex(&value.leaf_public_hex,2624)?;
    if value.leaf_id!=hex::encode(Sha256::digest(&public)){bail!("media leaf identifier changed");}
    let input=media_leaf_request_bytes(&value.scope,&public)?;
    DualPublic::from_bytes(&public)?.verify(&input,&decode_hex(&value.leaf_possession_hex,4691)?)?;
    match (&value.device_certificate,&value.device_possession_hex,&value.scope.device_certificate_sha256){
        (Some(certificate),Some(signature),Some(expected)) if value.scope.role=="client"=>{
            if certificate.pseudonym_id!=value.scope.subject
                ||crate::device_certificates::certificate_digest(certificate)!=*expected{
                bail!("media leaf client is not the exact current published device");
            }
            let mut device=decode_hex(&certificate.ed25519_pub_hex,32)?;
            device.extend(decode_hex(&certificate.ml_dsa87_pub_hex,2592)?);
            if device==public{bail!("media leaf must be a dedicated key");}
            DualPublic::from_bytes(&device)?.verify(&input,&decode_hex(signature,4691)?)?;
        }
        (None,None,None) if value.scope.role=="server"=>{},
        _=>bail!("media leaf possession requires both the dedicated leaf and admitted device"),
    }Ok(())
}
pub fn issue_media_leaf(conn:&rusqlite::Connection,state:&crate::AppState,scope:MediaLeafScope,leaf_public:&[u8],
    leaf_possession:&[u8],device:Option<(&crate::device_certificates::DeviceCertificate,&[u8])>)->Result<MediaLeafDelegation>{
    issue_media_leaf_checked(state,scope,leaf_public,leaf_possession,device,|certificate|{
        crate::device_certificates::verify_published_certificate(conn,state,certificate,&certificate.pseudonym_id)?;Ok(())
    })
}
/// Issue only from a retained, independently verified ownership capability.
/// The proof is admitted before this short writer; issuance checks the same
/// current issuer and published row while holding the effect's SQL reservation.
pub fn issue_media_leaf_verified(state:&crate::AppState,scope:MediaLeafScope,leaf_public:&[u8],leaf_possession:&[u8],
    device:Option<(&crate::device_certificates::VerifiedDeviceOwnership,&[u8])>)->Result<MediaLeafDelegation>{
    match device{
        Some((ownership,signature))=>ownership.with_current(state,|conn|{
            issue_media_leaf_checked(state,scope,leaf_public,leaf_possession,Some((ownership.certificate(),signature)),|certificate|{
                if crate::device_certificates::certificate_digest(certificate)!=ownership.certificate_sha256(){bail!("media issuance changed its admitted device");}
                ownership.check_current(conn,state)
            })
        }),
        None=>issue_media_leaf_checked(state,scope,leaf_public,leaf_possession,None,|_|bail!("server media leaf cannot acquire client authority")),
    }
}
fn issue_media_leaf_checked(state:&crate::AppState,scope:MediaLeafScope,leaf_public:&[u8],leaf_possession:&[u8],
    device:Option<(&crate::device_certificates::DeviceCertificate,&[u8])>,
    check_device:impl FnOnce(&crate::device_certificates::DeviceCertificate)->Result<()>)->Result<MediaLeafDelegation>{
    media_scope(&scope)?;
    if scope.transport!="voice"{bail!("direct host transport uses its separately pinned host-root issuer");}
    let authority=current(state)?;
    crate::device_authority_peer::with_transaction(state,||authority.with_current(|lease|{
        lease.require_purpose("annex-native-media")?;
        if scope.server_identity!=lease.server_identity()||scope.trust_epoch!=lease.epoch()||scope.tenant!=lease.checkpoint().tenant
            ||scope.not_before<lease.checkpoint().not_before||scope.expires_at>lease.checkpoint().expires_at
            ||leaf_public==lease.public_key_bytes().as_slice(){bail!("media leaf differs from the current issuer or dedicated-key scope");}
        let mut value=MediaLeafDelegation{version:1,suite:"ed25519+ml-dsa87".into(),purpose:"annex-native-media".into(),scope,
            leaf_public_hex:hex::encode(leaf_public),leaf_id:hex::encode(Sha256::digest(leaf_public)),
            issuer_key_id:lease.checkpoint().issuer_key_id.clone(),authority_checkpoint_sha256:checkpoint_digest(lease.checkpoint()),
            leaf_possession_hex:hex::encode(leaf_possession),device_possession_hex:device.as_ref().map(|(_,signature)|hex::encode(signature)),
            device_certificate:device.map(|(certificate,_)|certificate.clone()),signature_hex:String::new()};
        media_possession(&value)?;
        if let Some(certificate)=&value.device_certificate{
            check_device(certificate)?;
        }
        value.signature_hex=hex::encode(lease.sign_for("annex-native-media",&media_delegation_bytes(&value)?)?);
        lease.check()?;Ok(value)
    }))
}
/// Retain this callback around each actual native effect; a preceding successful
/// verification never substitutes for the current independent source lease.
pub fn with_media_leaf<T>(state:&crate::AppState,value:&MediaLeafDelegation,
    ownership:Option<&crate::device_certificates::VerifiedDeviceOwnership>,effect:impl FnOnce()->Result<T>)->Result<T>{
    crate::device_authority_peer::with_transaction(state,||with_media_leaf_inner(state,value,||{
        match (value.scope.role.as_str(),ownership){
            ("client",Some(ownership))=>{
                media_ownership(value,ownership)?;ownership.with_current(state,|_|effect())
            }
            ("server",None)=>effect(),
            _=>bail!("media client requires its retained verified ownership capability"),
        }
    }))
}
fn media_ownership(value:&MediaLeafDelegation,ownership:&crate::device_certificates::VerifiedDeviceOwnership)->Result<()>{
    if value.scope.role!="client"||value.scope.device_certificate_sha256.as_deref()!=Some(ownership.certificate_sha256())
        ||value.device_certificate.as_ref().map(crate::device_certificates::certificate_digest).as_deref()!=Some(ownership.certificate_sha256()){
        bail!("retained device ownership names a different media client");
    }Ok(())
}
/// Client policy and the actual native effect use the same short SQL writer.
/// Nest a server with_media_leaf(None) outside this call; it opens no SQL writer.
pub fn with_media_leaf_connection<T>(state:&crate::AppState,value:&MediaLeafDelegation,
    ownership:&crate::device_certificates::VerifiedDeviceOwnership,effect:impl FnOnce(&rusqlite::Connection)->Result<T>)->Result<T>{
    media_ownership(value,ownership)?;
    crate::device_authority_peer::with_transaction(state,||with_media_leaf_inner(state,value,||ownership.with_current(state,effect)))
}
fn with_media_leaf_inner<T>(state:&crate::AppState,value:&MediaLeafDelegation,effect:impl FnOnce()->Result<T>)->Result<T>{
    if state.shutdown.is_cancelled()||value.version!=1||value.suite!="ed25519+ml-dsa87"||value.purpose!="annex-native-media"
        ||value.scope.transport!="voice"{bail!("native media authority is stopped or outside its realm");}
    media_scope(&value.scope)?;
    let input=media_delegation_bytes(value)?;let signature=decode_hex(&value.signature_hex,4691)?;
    let check=|head:&DeviceCheckpoint|->Result<()>{
        if head.server_identity!=value.scope.server_identity||head.trust_epoch!=value.scope.trust_epoch
            ||head.tenant!=value.scope.tenant||head.issuer_key_id!=value.issuer_key_id
            ||checkpoint_digest(head)!=value.authority_checkpoint_sha256||value.scope.not_before<head.not_before
            ||value.scope.expires_at>head.expires_at||value.leaf_public_hex==head.issuer_public_hex{
            bail!("media leaf current issuer, epoch or checkpoint changed");
        }
        DualPublic::from_bytes(&decode_hex(&head.issuer_public_hex,2624)?)?.verify(&input,&signature)?;
        Ok(())
    };
    let run=||{
        media_possession(value)?;
        let output=effect()?;media_scope(&value.scope)?;
        if state.shutdown.is_cancelled(){bail!("native media was stopped");}Ok(output)
    };
    let local=current(state)?;
    if local.server_identity()==value.scope.server_identity{
        local.with_current(|lease|{lease.require_purpose("annex-native-media")?;check(lease.checkpoint())?;let output=run()?;lease.check()?;Ok(output)})
    }else{
        crate::device_authority_peer::for_identity(state,&value.scope.server_identity,"annex-native-media")?.with_current(|lease|{
            lease.require_purpose("annex-native-media")?;check(lease.checkpoint())?;let output=run()?;lease.check()?;Ok(output)
        })
    }
}
pub fn verify_media_leaf(state:&crate::AppState,value:&MediaLeafDelegation)->Result<()>{
    let ownership=value.device_certificate.as_ref().map(|certificate|crate::device_certificates::admit_device_ownership(state,certificate)).transpose()?;
    with_media_leaf(state,value,ownership.as_ref(),||Ok(()))
}

pub fn current(state:&crate::AppState)->Result<Arc<DeviceAuthority>>{
    let identity=format!("annex-server:{}",hex::encode(Sha256::digest(state.signing_key.verifying_key().to_bytes())));
    let map=CURRENT.get_or_init(||Mutex::new(BTreeMap::new()));
    let existing=map.lock().map_err(|_|anyhow!("device authority cache poisoned"))?.get(&identity).cloned();
    if let Some(value)=existing{
        if value.stopped.load(Ordering::Acquire){bail!("device authority was stopped");}
        if value.with_current(|_|Ok(())).is_ok(){return Ok(value);}
    }
    let value=Arc::new(DeviceAuthority::from_environment(&identity)?);
    map.lock().map_err(|_|anyhow!("device authority cache poisoned"))?.insert(identity,value.clone());
    Ok(value)
}
pub fn public_invitation()->Result<DeviceAuthorityInvitation>{
    let path=std::env::var_os("ANNEX_DEVICE_AUTHORITY_CONFIG").context("independent device authority configuration is required")?;
    let (config,_)=read_configuration(Path::new(&path))?;
    let floor=AtomicFile::open(&config.floor_file,&config.floor_lock,MAX_AUTHORITY_BYTES)?;
    let current=AtomicFile::open(&config.current_file,&config.current_lock,MAX_AUTHORITY_BYTES)?;
    Ok(floor.with_current(None,|bytes|{
        let floor:DeviceAuthorityFloor=serde_json::from_slice(bytes).map_err(|_|Error::new("authority floor is invalid"))?;
        current.with_current(None,|bytes|{
            let chain:DeviceAuthorityChain=serde_json::from_slice(bytes).map_err(|_|Error::new("authority chain is invalid"))?;
            verify_chain(&config,&chain,floor.trust_epoch)?;
            let head=chain.checkpoints.last().ok_or(Error::new("authority chain absent"))?;
            let time=now().map_err(|_|Error::new("clock unavailable"))?;
            if floor.version!=2||floor.server_identity!=config.server_identity||floor.root_sha256!=config.root_sha256
                ||floor.trust_epoch!=head.trust_epoch||floor.checkpoint_sha256!=checkpoint_digest(head)
                ||config.current_epoch!=head.trust_epoch||config.current_checkpoint_sha256!=floor.checkpoint_sha256
                ||time<head.not_before||time>=head.expires_at{return Err(Error::new("current invitation is not admitted"));}
            Ok(DeviceAuthorityInvitation{root_sha256:config.root_sha256.clone(),minimum_epoch:head.trust_epoch})
        })
    })?)
}


#[cfg(test)]
static TEST_AUTHORITY_DIRS: OnceLock<Mutex<Vec<tempfile::TempDir>>> = OnceLock::new();
#[cfg(test)]
static TEST_AUTHORITY_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[cfg(test)]
pub fn install_test_authority(auth: &serde_json::Value) -> Result<Arc<DeviceAuthority>> {
    let _guard = TEST_AUTHORITY_LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner());
    let server_identity = auth["server_identity"].as_str().context("auth.server_identity")?.to_string();
    let map = CURRENT.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Some(existing) = map.lock().map_err(|_| anyhow!("poisoned"))?.get(&server_identity).cloned() {
        if !existing.stopped.load(Ordering::Acquire) && existing.with_current(|_| Ok(())).is_ok() {
            return Ok(existing);
        }
    }
    let root_public_hex = auth["root_public_hex"].as_str().context("auth.root_public_hex")?.to_string();
    let root_sha256 = auth["root_sha256"].as_str().context("auth.root_sha256")?.to_string();
    let issuer_secret_hex = auth["issuer_secret_hex"].as_str().context("auth.issuer_secret_hex")?;
    let chain: DeviceAuthorityChain = serde_json::from_value(auth["chain"].clone()).context("auth.chain")?;
    let head = chain.checkpoints.last().context("empty chain")?;
    let head_digest = checkpoint_digest(head);

    let custody_base = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|h| std::path::PathBuf::from(h).join(".annex-test-custody"))
        .unwrap_or_else(std::env::temp_dir);
    let _ = annex_pq::custody::create_owner_directory(&custody_base);
    let dir = tempfile::tempdir_in(&custody_base).expect("custody tempdir");
    let cfg_dir = dir.path().join("cfg");
    let floor_dir = dir.path().join("floor");
    let cur_dir = dir.path().join("current");
    let cap_dir = dir.path().join("capsule");
    let unl_dir = dir.path().join("unlock");
    for d in [&cfg_dir, &floor_dir, &cur_dir, &cap_dir, &unl_dir] {
        annex_pq::custody::create_owner_directory(d)?;
    }
    let floor_file = floor_dir.join("floor.json");
    let floor_lock = floor_dir.join("floor.lock");
    let current_file = cur_dir.join("current.json");
    let current_lock = cur_dir.join("current.lock");
    let signer_capsule = cap_dir.join("issuer.capsule");
    let signer_unlock = unl_dir.join("issuer.unlock");
    let cfg_file = cfg_dir.join("authority.json");

    let floor = DeviceAuthorityFloor {
        version: 2,
        server_identity: server_identity.clone(),
        root_sha256: root_sha256.clone(),
        trust_epoch: head.trust_epoch,
        checkpoint_sha256: head_digest.clone(),
    };
    AtomicFile::initialize(&floor_file, &floor_lock, MAX_AUTHORITY_BYTES)?
        .publish(None, &serde_json::to_vec(&floor)?)?;
    AtomicFile::initialize(&current_file, &current_lock, MAX_AUTHORITY_BYTES)?
        .publish(None, &serde_json::to_vec(&chain)?)?;

    let unlock_key = [0x42u8; 32];
    annex_pq::custody::create_owner_file(&signer_unlock, &unlock_key)?;

    let config = DeviceAuthorityConfiguration {
        version: 2,
        server_identity: server_identity.clone(),
        root_public_hex,
        root_sha256,
        minimum_epoch: head.trust_epoch,
        current_epoch: head.trust_epoch,
        current_checkpoint_sha256: head_digest,
        current_file,
        current_lock,
        floor_file,
        floor_lock,
        signer_capsule: signer_capsule.clone(),
        signer_unlock,
    };
    let issuer_secret = decode_hex(issuer_secret_hex, 64)?;
    let sealed = annex_pq::custody::seal_secret(&unlock_key, &signer_context(&config, head), &issuer_secret)?;
    annex_pq::custody::create_owner_file(&signer_capsule, &sealed)?;
    annex_pq::custody::create_owner_file(&cfg_file, &serde_json::to_vec(&config)?)?;

    let authority = Arc::new(DeviceAuthority::open(&cfg_file, &server_identity)?);
    TEST_AUTHORITY_DIRS.get_or_init(|| Mutex::new(Vec::new())).lock().unwrap().push(dir);
    map.lock().map_err(|_| anyhow!("poisoned"))?.insert(server_identity, authority.clone());
    Ok(authority)
}

/// Provision or load a real on-disk PQ DeviceAuthority for a desktop-hosted
/// local server when an external ANNEX_DEVICE_AUTHORITY_CONFIG was not
/// provided. Uses the exact same TripleSigner root, DualSigner issuer, sealed
/// capsule + independent OS-random unlock key, and AtomicFile floor/chain
/// custody layout as operator-enrolled servers (no weakened gates).
pub fn ensure_local_host_authority(
    authority_root: &Path,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<Arc<DeviceAuthority>> {
    use annex_pq::custody::{create_owner_directory, create_owner_file, seal_secret};
    use annex_pq::signatures::{DualSigner, TripleSigner};
    use rand::RngCore;

    let server_identity = format!(
        "annex-server:{}",
        hex::encode(Sha256::digest(signing_key.verifying_key().to_bytes()))
    );
    if std::env::var_os("ANNEX_DEVICE_AUTHORITY_CONFIG").is_some() {
        let value = Arc::new(DeviceAuthority::from_environment(&server_identity)?);
        let map = CURRENT.get_or_init(|| Mutex::new(BTreeMap::new()));
        map.lock()
            .map_err(|_| anyhow!("device authority cache poisoned"))?
            .insert(server_identity, value.clone());
        return Ok(value);
    }

    let cfg_dir = authority_root.join("cfg");
    let floor_dir = authority_root.join("floor");
    let cur_dir = authority_root.join("current");
    let cap_dir = authority_root.join("capsule");
    let unl_dir = authority_root.join("unlock");
    let cfg_file = cfg_dir.join("authority.json");

    if cfg_file.exists() {
        if let Ok(existing) = DeviceAuthority::open(&cfg_file, &server_identity) {
            let value = Arc::new(existing);
            let map = CURRENT.get_or_init(|| Mutex::new(BTreeMap::new()));
            map.lock()
                .map_err(|_| anyhow!("device authority cache poisoned"))?
                .insert(server_identity, value.clone());
            return Ok(value);
        }
        // Existing local desktop authority expired or belonged to a reset key; re-provision cleanly.
        let _ = std::fs::remove_dir_all(authority_root);
    }

    create_owner_directory(authority_root)?;
    for d in [&cfg_dir, &floor_dir, &cur_dir, &cap_dir, &unl_dir] {
        create_owner_directory(d)?;
    }

    let root = TripleSigner::generate()?;
    let root_pub = root.public().to_bytes();
    let root_public_hex = hex::encode(&root_pub);
    let root_sha256 = root_fingerprint(&root_pub);

    let issuer = DualSigner::generate()?;
    let issuer_pub = issuer.public().to_bytes();
    let issuer_public_hex = hex::encode(&issuer_pub);
    let issuer_key_id = hex::encode(Sha256::digest(&issuer_pub));

    let current_time = now()?;
    let mut purposes: Vec<String> = PURPOSES.iter().map(|s| (*s).to_string()).collect();
    purposes.sort();

    let mut checkpoint = DeviceCheckpoint {
        version: 2,
        suite: SUITE.to_string(),
        purpose: PURPOSE.to_string(),
        server_identity: server_identity.clone(),
        tenant: "desktop-host".to_string(),
        audience: server_identity.clone(),
        trust_epoch: 1,
        previous_sha256: None,
        not_before: current_time.saturating_sub(60),
        expires_at: current_time + 30 * 86400,
        operation: "issue".to_string(),
        issuer_public_hex,
        issuer_key_id,
        authorized_purposes: purposes,
        accepted_epochs: vec![1],
        revoked_certificates: vec![],
        next_root_public_hex: None,
        signature_hex: String::new(),
        next_root_signature_hex: None,
    };
    let input = checkpoint_input(&checkpoint);
    checkpoint.signature_hex = hex::encode(root.sign(&input)?);
    let head_digest = checkpoint_digest(&checkpoint);
    let chain = DeviceAuthorityChain {
        version: 2,
        checkpoints: vec![checkpoint.clone()],
    };

    let floor_file = floor_dir.join("floor.json");
    let floor_lock = floor_dir.join("floor.lock");
    let current_file = cur_dir.join("current.json");
    let current_lock = cur_dir.join("current.lock");
    let signer_capsule = cap_dir.join("issuer.capsule");
    let signer_unlock = unl_dir.join("issuer.unlock");

    let floor = DeviceAuthorityFloor {
        version: 2,
        server_identity: server_identity.clone(),
        root_sha256: root_sha256.clone(),
        trust_epoch: 1,
        checkpoint_sha256: head_digest.clone(),
    };
    AtomicFile::initialize(&floor_file, &floor_lock, MAX_AUTHORITY_BYTES)?
        .publish(None, &serde_json::to_vec(&floor)?)?;
    AtomicFile::initialize(&current_file, &current_lock, MAX_AUTHORITY_BYTES)?
        .publish(None, &serde_json::to_vec(&chain)?)?;

    let mut unlock_key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut unlock_key);
    create_owner_file(&signer_unlock, &unlock_key)?;

    let config = DeviceAuthorityConfiguration {
        version: 2,
        server_identity: server_identity.clone(),
        root_public_hex,
        root_sha256,
        minimum_epoch: 1,
        current_epoch: 1,
        current_checkpoint_sha256: head_digest,
        current_file,
        current_lock,
        floor_file,
        floor_lock,
        signer_capsule: signer_capsule.clone(),
        signer_unlock,
    };
    let sealed = seal_secret(
        &unlock_key,
        &signer_context(&config, &checkpoint),
        &issuer.to_secret_bytes(),
    )?;
    create_owner_file(&signer_capsule, &sealed)?;
    create_owner_file(&cfg_file, &serde_json::to_vec(&config)?)?;

    let value = Arc::new(DeviceAuthority::open(&cfg_file, &server_identity)?);
    let map = CURRENT.get_or_init(|| Mutex::new(BTreeMap::new()));
    map.lock()
        .map_err(|_| anyhow!("device authority cache poisoned"))?
        .insert(server_identity, value.clone());
    Ok(value)
}

/// Convenience wrapper for desktop embedded-server startup: reads signing.key
/// from data_dir and ensures data_dir/authority is provisioned and active.
pub fn ensure_local_host_authority_for_data_dir(data_dir: &Path) -> Result<Arc<DeviceAuthority>> {
    let key_file = data_dir.join("signing.key");
    let hex_key = std::fs::read_to_string(&key_file)
        .with_context(|| format!("failed to read server signing key at {}", key_file.display()))?;
    let bytes = hex::decode(hex_key.trim()).context("invalid hex in signing.key")?;
    let byte_array: [u8; 32] = bytes
        .try_into()
        .map_err(|v: Vec<u8>| anyhow!("expected 32-byte signing key, got {}", v.len()))?;
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&byte_array);
    ensure_local_host_authority(&data_dir.join("authority"), &signing_key)
}
