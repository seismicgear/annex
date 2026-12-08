//! Installed host authority. Offline roots never enter the online process.
//! All effects retain the exact owner-selected publication and current files.
use crate::{host_authority::{EffectGate,HostAuthorityFence},host_checkpoint::{self as wire,HostCheckpoint,HostTrust}};
use annex_pq::{custody::{AtomicFile,HeldFile,open_secret},signatures::DualSigner};
use base64::{Engine,engine::general_purpose::STANDARD};
use serde::{Deserialize,Serialize};
use std::{cell::RefCell,collections::HashSet,path::{Path,PathBuf},sync::{Arc,RwLock,atomic::{AtomicBool,Ordering}},time::{SystemTime,UNIX_EPOCH}};
use zeroize::Zeroizing;

pub const CONFIGURATION_ENV:&str="ANNEX_HOST_AUTHORITY_CONFIG";
pub const MAX_PUBLICATION:usize=256*1024;
pub(crate) const MAX_ONLINE_CAPSULE:usize=16384;
pub fn now()->Result<u64,String>{SystemTime::now().duration_since(UNIX_EPOCH).map(|x|x.as_secs()).map_err(|_|"Invalid host authority clock".into())}
fn err(error:impl std::fmt::Display)->String{error.to_string()}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfiguration {
    pub schema:String,
    pub host_id:String,
    pub publication_file:PathBuf,
    pub publication_lock_file:PathBuf,
    pub gateway_origin:String,
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedFile {pub file:PathBuf,pub sha256:String}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPublication {
    pub schema:String,
    pub generation:u64,
    pub trust:HostTrust,
    pub checkpoint:String,
    pub online_capsule:Option<SelectedFile>,
    pub online_unlock:Option<SelectedFile>,
}
impl HostPublication {
    pub fn checkpoint(&self)->Result<HostCheckpoint,String>{
        if self.schema!="annex-host-publication-v3"||self.generation!=self.trust.epoch{return Err("Invalid host publication".into());}
        let bytes=STANDARD.decode(&self.checkpoint).map_err(err)?;
        if STANDARD.encode(&bytes)!=self.checkpoint{return Err("Noncanonical host checkpoint".into());}
        HostCheckpoint::verify_statement(&bytes,&self.trust)
    }
}
pub(crate) fn selected(value:&SelectedFile,maximum:usize,secret:bool)->Result<HeldFile,String>{
    let expected=wire::hex32(&value.sha256)?;
    if !value.file.is_absolute(){return Err("Host custody requires an absolute protected path".into());}
    let file=HeldFile::open(&value.file,maximum,secret).map_err(err)?;
    if file.sha256().map_err(err)?!=expected{return Err("Selected host custody bytes changed".into());}
    Ok(file)
}
pub(crate) fn leaf_context(host_id:&str,public:&[u8])->Vec<u8>{
    [b"annex-host-online-custody-v3".as_slice(),host_id.as_bytes(),wire::digest(public).as_slice()].concat()
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct OnlineCapsule{schema:String,public_key:String,sealed:String}
pub(crate) fn seal_online(host:&str,signer:&DualSigner,key:&[u8;32])->Result<Vec<u8>,String>{
    let public=signer.public().to_bytes();
    let sealed=annex_pq::custody::seal_secret(key,&leaf_context(host,&public),&signer.secret_bytes()).map_err(err)?;
    serde_json::to_vec(&OnlineCapsule{schema:"annex-host-online-capsule-v3".into(),public_key:hex::encode(public),sealed:STANDARD.encode(sealed)}).map_err(err)
}
pub(crate) fn open_online(host:&str,expected:Option<&annex_pq::signatures::DualPublic>,key:&[u8;32],bytes:&[u8])->Result<DualSigner,String>{
    if bytes.len()>MAX_ONLINE_CAPSULE{return Err("Host signer capsule exceeds its bound".into());}
    let capsule:OnlineCapsule=serde_json::from_slice(bytes).map_err(err)?;
    if capsule.schema!="annex-host-online-capsule-v3"||capsule.public_key.len()!=5248
        ||!capsule.public_key.bytes().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(&x)){return Err("Invalid host signer capsule".into());}
    let public=annex_pq::signatures::DualPublic::from_bytes(&hex::decode(&capsule.public_key).map_err(err)?).map_err(err)?;
    if expected.is_some_and(|value|*value!=public){return Err("Host signer capsule does not match the independent checkpoint".into());}
    let sealed=STANDARD.decode(&capsule.sealed).map_err(err)?;
    if STANDARD.encode(&sealed)!=capsule.sealed{return Err("Invalid host signer capsule encoding".into());}
    let clear=open_secret(key,&leaf_context(host,&public.to_bytes()),&sealed).map_err(err)?;
    let signer=DualSigner::from_secret_bytes(&clear).map_err(err)?;
    if signer.public()!=public{return Err("Host signer capsule public binding changed".into());}Ok(signer)
}
thread_local!{static ACTIVE:RefCell<HashSet<usize>>=RefCell::new(HashSet::new());}
struct Entered(usize);
impl Drop for Entered {fn drop(&mut self){ACTIVE.with(|x|{x.borrow_mut().remove(&self.0);});}}
pub struct HostIdentity {
    configuration_path:PathBuf,configuration_sha256:[u8;32],configuration:HostConfiguration,
    publication:HostPublication,publication_sha256:[u8;32],floor:AtomicFile,
    checkpoint:HostCheckpoint,signer:DualSigner,stopped:AtomicBool,stop_fence:RwLock<()>,
}
impl std::fmt::Debug for HostIdentity{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.debug_struct("HostIdentity").field("trust",&self.checkpoint.trust).finish_non_exhaustive()}
}
impl HostIdentity {
    pub fn from_environment()->Result<Arc<Self>,String>{
        let path=std::env::var_os(CONFIGURATION_ENV).ok_or("Install the independently approved host authority first")?;
        Self::open(Path::new(&path))
    }
    pub fn open(path:&Path)->Result<Arc<Self>,String>{
        if !path.is_absolute(){return Err("Host authority configuration must be an absolute protected path".into());}
        let file=HeldFile::open(path,64*1024,false).map_err(err)?;
        let bytes=file.bytes().map_err(err)?;let configuration_sha256=wire::digest(&bytes);
        let configuration:HostConfiguration=serde_json::from_slice(&bytes).map_err(err)?;
        crate::host_provisioning::validate_configuration(&configuration)?;
        wire::hex32(&configuration.host_id)?;
        let origin=url::Url::parse(&configuration.gateway_origin).map_err(err)?;
        if configuration.schema!="annex-host-configuration-v3"||origin.scheme()!="https"
            ||!origin.username().is_empty()||origin.password().is_some()||origin.path()!="/"
            ||origin.query().is_some()||origin.fragment().is_some()
            ||origin.origin().ascii_serialization()!=configuration.gateway_origin
            ||!configuration.publication_file.is_absolute()||!configuration.publication_lock_file.is_absolute(){
            return Err("Invalid owner-selected host configuration".into());
        }
        let floor=AtomicFile::open(&configuration.publication_file,&configuration.publication_lock_file,MAX_PUBLICATION).map_err(err)?;
        let lease=floor.lease(None).map_err(err)?;
        let publication_sha256=wire::digest(lease.bytes());
        let publication:HostPublication=serde_json::from_slice(lease.bytes()).map_err(err)?;
        let checkpoint=publication.checkpoint()?;
        if checkpoint.trust.host_id!=configuration.host_id{return Err("Host authority realm mismatch".into());}
        checkpoint.check_active(now()?)?;
        let capsule=selected(publication.online_capsule.as_ref().ok_or("Missing current host signer capsule")?,MAX_ONLINE_CAPSULE,true)?;
        let unlock=selected(publication.online_unlock.as_ref().ok_or("Missing separate host unlock custody")?,32,true)?;
        if capsule.len()==0||unlock.len()!=32{return Err("Invalid current host signer custody".into());}
        let unlock_bytes=unlock.bytes().map_err(err)?;
        let mut key=Zeroizing::new([0u8;32]);key.copy_from_slice(&unlock_bytes);
        let signer=open_online(&configuration.host_id,Some(&checkpoint.leaf),&key,&capsule.bytes().map_err(err)?)?;
        if signer.public()!=checkpoint.leaf{return Err("Host signer does not match the approved checkpoint".into());}
        lease.check().map_err(err)?;file.check().map_err(err)?;capsule.check().map_err(err)?;unlock.check().map_err(err)?;
        drop(lease);
        Ok(Arc::new(Self{configuration_path:path.to_path_buf(),configuration_sha256,configuration,
            publication,publication_sha256,floor,checkpoint,signer,stopped:AtomicBool::new(false),stop_fence:RwLock::new(())}))
    }
    pub fn trust(&self)->&HostTrust{&self.checkpoint.trust}
    pub fn checkpoint(&self)->&HostCheckpoint{&self.checkpoint}
    pub fn gateway_origin(&self)->&str{&self.configuration.gateway_origin}
    pub fn stop(&self){let _fence=self.stop_fence.write().unwrap_or_else(|e|e.into_inner());self.stopped.store(true,Ordering::SeqCst);}
    fn check(&self)->Result<(),String>{
        if self.stopped.load(Ordering::SeqCst){return Err("Host authority stopped".into());}
        self.checkpoint.check_active(now()?)
    }
    pub fn with_current<T>(&self,effect:impl FnOnce()->Result<T,String>)->Result<T,String>{
        self.check()?;let identity=self as *const Self as usize;
        if ACTIVE.with(|x|x.borrow().contains(&identity)){return effect();}
        let _stop=self.stop_fence.try_read().map_err(|_|"Host authority is stopping")?;
        let lease=self.floor.lease(Some(&self.publication_sha256)).map_err(err)?;
        let configuration=HeldFile::open(&self.configuration_path,64*1024,false).map_err(err)?;
        if configuration.sha256().map_err(err)?!=self.configuration_sha256{return Err("Host configuration is no longer current".into());}
        let capsule=selected(self.publication.online_capsule.as_ref().ok_or("Host signer retired")?,MAX_ONLINE_CAPSULE,true)?;
        let unlock=selected(self.publication.online_unlock.as_ref().ok_or("Host signer retired")?,32,true)?;
        self.check()?;
        ACTIVE.with(|x|{x.borrow_mut().insert(identity);});let _entered=Entered(identity);
        let result=effect();
        self.check()?;lease.check().map_err(err)?;configuration.check().map_err(err)?;
        capsule.check().map_err(err)?;unlock.check().map_err(err)?;result
    }
    pub fn gate(self:&Arc<Self>)->EffectGate{
        EffectGate::from_fence(Arc::new(IdentityFence(self.clone())),self.checkpoint.expires_at)
    }
    pub(crate) fn sign_introduction(&self,bytes:&[u8])->Result<Vec<u8>,String>{
        let domain=b"annex-host-introduction-v3";
        if bytes.len()!=domain.len()+wire::HELLO_BYTES+wire::WELCOME_BYTES-4691
            ||!bytes.starts_with(domain){return Err("Invalid host introduction signing input".into());}
        self.with_current(||self.signer.sign(bytes).map_err(err))
    }
    pub fn registration(&self,challenge:&str)->Result<serde_json::Value,String>{
        wire::hex32(challenge)?;
        let input=serde_json::to_vec(&serde_json::json!(["annex-public-host-v3",3,
            self.configuration.gateway_origin,self.trust().host_id,self.trust().root_sha256,
            self.trust().epoch.to_string(),self.trust().checkpoint_sha256,challenge])).map_err(err)?;
        self.with_current(||Ok(serde_json::json!({"type":"authenticate","version":3,"hostId":self.trust().host_id,
            "rootSha256":self.trust().root_sha256,"epoch":format!("{:016x}",self.trust().epoch),
            "checkpointSha256":self.trust().checkpoint_sha256,"checkpoint":self.publication.checkpoint,
            "signature":hex::encode(self.signer.sign(&input).map_err(err)?)})))
    }
    pub fn owner_url(&self,device_root_sha256:&str,device_epoch:u64)->Result<String,String>{
        wire::hex32(device_root_sha256)?;if device_epoch==0{return Err("Invalid independent device authority epoch".into());}
        self.with_current(||Ok(format!("{}/host/{}/pq/{}/{:016x}/{}/authority/{}/{:016x}",
            self.gateway_origin(),self.trust().host_id,self.trust().root_sha256,self.trust().epoch,
            self.trust().checkpoint_sha256,device_root_sha256,device_epoch)))
    }
}
struct IdentityFence(Arc<HostIdentity>);
impl HostAuthorityFence for IdentityFence{
    fn with_current(&self,effect:&mut dyn FnMut()->Result<(),String>)->Result<(),String>{self.0.with_current(effect)}
}
struct ConnectionFence{identity:Arc<HostIdentity>,closed:AtomicBool,fence:RwLock<()>}
thread_local!{static CONNECTION_ACTIVE:RefCell<HashSet<usize>>=RefCell::new(HashSet::new());}
struct ConnectionEntered(usize);
impl Drop for ConnectionEntered{fn drop(&mut self){CONNECTION_ACTIVE.with(|x|{x.borrow_mut().remove(&self.0);});}}
impl HostAuthorityFence for ConnectionFence{
    fn with_current(&self,effect:&mut dyn FnMut()->Result<(),String>)->Result<(),String>{
        self.identity.with_current(||{
            let identity=self as *const Self as usize;
            let nested=CONNECTION_ACTIVE.with(|x|x.borrow().contains(&identity));
            let _fence=if nested{None}else{Some(self.fence.try_read().map_err(|_|"Host connection is closing")?)};
            let _entered=if nested{None}else{CONNECTION_ACTIVE.with(|x|{x.borrow_mut().insert(identity);});Some(ConnectionEntered(identity))};
            if self.closed.load(Ordering::SeqCst){return Err("Authenticated host connection ended".into());}
            let value=effect()?;
            if self.closed.load(Ordering::SeqCst){return Err("Authenticated host connection ended".into());}
            Ok(value)
        })
    }
}
/// Created only by the admitted encrypted host connection. Wire headers and URL
/// parsing cannot manufacture this capability. The in-process forwarder inserts
/// it as a request Extension and downstream streams retain it through each poll.
#[derive(Clone)]
pub struct HostConnectionAuthority{inner:Arc<ConnectionFence>}
impl HostConnectionAuthority{
    pub(crate) fn admitted(identity:Arc<HostIdentity>)->Self{Self{inner:Arc::new(ConnectionFence{identity,closed:AtomicBool::new(false),fence:RwLock::new(())})}}
    pub fn trust(&self)->&HostTrust{self.inner.identity.trust()}
    pub fn gate(&self)->EffectGate{EffectGate::from_fence(self.inner.clone(),self.inner.identity.checkpoint.expires_at)}
    pub fn check_current(&self)->Result<(),String>{self.gate().with_current(||Ok(()))}
    pub fn close(&self){let _fence=self.inner.fence.write().unwrap_or_else(|e|e.into_inner());self.inner.closed.store(true,Ordering::SeqCst);}
}


tokio::task_local!{static REQUEST_CONNECTION:HostConnectionAuthority;}
thread_local!{static BLOCKING_CONNECTION:RefCell<Vec<HostConnectionAuthority>>=const{RefCell::new(Vec::new())};}
struct BlockingConnectionScope;
impl Drop for BlockingConnectionScope{fn drop(&mut self){BLOCKING_CONNECTION.with(|x|{x.borrow_mut().pop();});}}
pub fn current_connection()->Option<HostConnectionAuthority>{
    BLOCKING_CONNECTION.with(|x|x.borrow().last().cloned()).or_else(||REQUEST_CONNECTION.try_with(Clone::clone).ok())
}
pub async fn scope_request<F:std::future::Future>(authority:HostConnectionAuthority,future:F)->F::Output{
    REQUEST_CONNECTION.scope(authority,future).await
}
/// Capture the opaque connection across a real blocking handoff. This installs
/// context only; proof preparation does not hold a publication read lease.
pub fn with_connection_context<T>(authority:Option<HostConnectionAuthority>,effect:impl FnOnce()->T)->T{
    let _scope=authority.map(|value|{BLOCKING_CONNECTION.with(|x|x.borrow_mut().push(value));BlockingConnectionScope});
    effect()
}
pub fn check_current_request()->Result<(),String>{
    if let Some(authority)=current_connection(){authority.check_current()?;}Ok(())
}
