//! Independent remote issuer admission. Received certificates never install roots.
use crate::{device_authority::{self,DeviceAuthorityChain,DeviceAuthorityTrust,DeviceCheckpoint,decode_hex,checkpoint_digest,verify_chain_for_trust},AppState};
use annex_pq::{custody::{AtomicFile,AtomicLease,HeldFile},signatures::DualPublic,Error};
use anyhow::{anyhow,bail,Context,Result};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{cell::RefCell,collections::BTreeMap,path::{Path,PathBuf},sync::Arc};

#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfiguration {
    pub server_identity:String,pub root_public_hex:String,pub root_sha256:String,pub minimum_epoch:u64,
    pub current_epoch:u64,pub current_checkpoint_sha256:String,pub minimum_generation:u64,pub purposes:Vec<String>,
    pub base_url:String,pub current_file:PathBuf,pub current_lock:PathBuf,pub floor_file:PathBuf,pub floor_lock:PathBuf,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {pub version:u8,pub local_server_identity:String,pub peers:Vec<PeerConfiguration>}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct PeerFloor {
    pub version:u8,pub server_identity:String,pub root_sha256:String,pub trust_epoch:u64,pub checkpoint_sha256:String,
    pub generation:u64,pub previous_sha256:Option<String>,pub operation_sha256:String,pub status:String,
}
impl PeerConfiguration {
    fn trust(&self)->annex_pq::Result<DeviceAuthorityTrust>{DeviceAuthorityTrust::new(self.server_identity.clone(),self.root_public_hex.clone(),self.root_sha256.clone(),self.minimum_epoch)}
    fn validate(&self)->Result<()>{
        self.trust()?;decode_hex(&self.current_checkpoint_sha256,32)?;
        if self.current_epoch<self.minimum_epoch||self.minimum_generation==0||self.purposes.is_empty()||self.purposes.len()>5
            ||!self.purposes.windows(2).all(|p|p[0]<p[1])||self.purposes.iter().any(|p|!device_authority::PURPOSES.contains(&p.as_str())){bail!("peer policy scope invalid");}
        let url=url::Url::parse(&self.base_url)?;
        if url.scheme()!="https"||url.host_str().is_none()||!url.username().is_empty()||url.password().is_some()||url.query().is_some()||url.fragment().is_some(){bail!("peer origin must be an independently selected HTTPS endpoint");}
        let paths=[&self.current_file,&self.current_lock,&self.floor_file,&self.floor_lock];
        if paths.iter().any(|p|!p.is_absolute())||paths.iter().collect::<std::collections::BTreeSet<_>>().len()!=4
            ||self.current_file.parent()==self.floor_file.parent(){bail!("peer current state and rollback floor need independent protected custody");}
        Ok(())
    }
}
fn read_config(path:&Path)->Result<(Configuration,[u8;32])>{
    let selected=HeldFile::open(path,4*1024*1024,false)?;
    let bytes=selected.bytes()?;let config:Configuration=serde_json::from_slice(&bytes)?;
    if config.version!=2||config.peers.len()>256{bail!("peer registry version or bound");}
    let mut identities=std::collections::BTreeSet::new();
    for peer in &config.peers{peer.validate()?;if peer.server_identity==config.local_server_identity||!identities.insert(&peer.server_identity){bail!("duplicate or local peer authority entry");}}
    Ok((config,Sha256::digest(&bytes).into()))
}
pub struct PeerAuthority {
    configuration:PathBuf,configuration_sha256:[u8;32],selected:PeerConfiguration,
    chain:DeviceAuthorityChain,floor:PeerFloor,floor_sha256:[u8;32],current_sha256:[u8;32],purpose:String,source:String,
}
impl std::fmt::Debug for PeerAuthority {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.debug_struct("PeerAuthority").field("identity",&self.selected.server_identity).field("purpose",&self.purpose).finish_non_exhaustive()}
}
struct EffectLease {configuration:HeldFile,floor:AtomicLease,current:AtomicLease,expires_at:u64}
impl EffectLease{
    fn check(&self)->Result<()>{
        self.configuration.check()?;self.floor.check()?;self.current.check()?;
        if device_authority::now()?>=self.expires_at{bail!("peer authority expired");}Ok(())
    }
}
impl PeerAuthority {
    fn open(configuration:&Path,local_identity:&str,peer_identity:&str,purpose:&str)->Result<Self>{
        let (config,configuration_sha256)=read_config(configuration)?;
        if config.local_server_identity!=local_identity{bail!("peer registry belongs to another local authority");}
        let selected=config.peers.into_iter().find(|p|p.server_identity==peer_identity&&p.purposes.iter().any(|value|value==purpose))
            .context("remote identity and purpose are not independently enrolled")?;
        let floor=AtomicFile::open(&selected.floor_file,&selected.floor_lock,4*1024*1024)?.lease(None)?;
        let current=AtomicFile::open(&selected.current_file,&selected.current_lock,4*1024*1024)?.lease(None)?;
        let record:PeerFloor=serde_json::from_slice(floor.bytes())?;
        let chain:DeviceAuthorityChain=serde_json::from_slice(current.bytes())?;
        verify_chain_for_trust(&selected.trust()?,&chain,record.trust_epoch)?;
        let head=chain.checkpoints.last().context("peer checkpoint absent")?;
        if record.version!=2||record.status!="active"||record.server_identity!=peer_identity||record.root_sha256!=selected.root_sha256
            ||record.generation<selected.minimum_generation||record.trust_epoch!=head.trust_epoch
            ||record.checkpoint_sha256!=checkpoint_digest(head)||selected.current_epoch!=head.trust_epoch
            ||selected.current_checkpoint_sha256!=record.checkpoint_sha256||!head.authorized_purposes.iter().any(|p|p==purpose)
        {bail!("peer authority is revoked, superseded, or outside its independent scope");}
        let time=device_authority::now()?;
        if time<head.not_before||time>=head.expires_at{bail!("peer authority is not current");}
        let floor_sha256=Sha256::digest(floor.bytes()).into();let current_sha256=Sha256::digest(current.bytes()).into();
        let source=hex::encode(Sha256::digest(serde_json::json!(["annex-peer-source-v2",hex::encode(configuration_sha256),record,purpose]).to_string().as_bytes()));
        floor.check()?;current.check()?;
        Ok(Self{configuration:configuration.to_path_buf(),configuration_sha256,selected,chain,floor:record,floor_sha256,current_sha256,purpose:purpose.into(),source})
    }
    fn acquire(&self)->Result<EffectLease>{
        let configuration=HeldFile::open(&self.configuration,4*1024*1024,false)?;
        if configuration.sha256()?!=self.configuration_sha256{bail!("peer registry selection changed");}
        let floor=AtomicFile::open(&self.selected.floor_file,&self.selected.floor_lock,4*1024*1024)?.lease(Some(&self.floor_sha256))?;
        let current=AtomicFile::open(&self.selected.current_file,&self.selected.current_lock,4*1024*1024)?.lease(Some(&self.current_sha256))?;
        let head=self.chain.checkpoints.last().context("peer checkpoint absent")?;
        if device_authority::now()?<head.not_before{bail!("peer authority is not yet current");}
        let held=EffectLease{configuration,floor,current,expires_at:head.expires_at};held.check()?;Ok(held)
    }
    pub fn with_current<T>(&self,effect:impl FnOnce(&PeerAuthorityLease<'_>)->Result<T>)->Result<T>{
        if TRANSACTION.with(|slot|slot.borrow().is_some()){
            let already=TRANSACTION.with(|slot|slot.borrow().as_ref().is_some_and(|tx|tx.peers.contains_key(&self.source)));
            if !already{
                let held=self.acquire()?;
                TRANSACTION.with(|slot|{slot.borrow_mut().as_mut().expect("transaction retained").peers.insert(self.source.clone(),held);});
            }
            let result=effect(&PeerAuthorityLease{authority:self});check_transaction()?;return result;
        }
        let held=self.acquire()?;let result=effect(&PeerAuthorityLease{authority:self});held.check()?;result
    }
    pub fn server_identity(&self)->&str{&self.selected.server_identity}
    pub fn purpose(&self)->&str{&self.purpose}
    pub fn base_url(&self)->&str{&self.selected.base_url}
    pub fn source_sha256(&self)->&str{&self.source}
}
pub struct PeerAuthorityLease<'a>{authority:&'a PeerAuthority}
impl PeerAuthorityLease<'_>{
    pub fn check(&self)->Result<()>{
        let head=self.checkpoint();let time=device_authority::now()?;
        if time<head.not_before||time>=head.expires_at{bail!("peer authority expired");}Ok(())
    }
    pub fn require_purpose(&self,purpose:&str)->Result<()>{
        self.check()?;
        if self.authority.purpose!=purpose||!self.checkpoint().authorized_purposes.iter().any(|value|value==purpose){bail!("peer purpose mismatch");}Ok(())
    }
    pub fn checkpoint(&self)->&DeviceCheckpoint{self.authority.chain.checkpoints.last().expect("admitted peer chain")}
    pub fn chain(&self)->&DeviceAuthorityChain{&self.authority.chain}
    pub fn root_public_hex(&self)->&str{&self.authority.selected.root_public_hex}
    pub fn root_sha256(&self)->&str{&self.authority.selected.root_sha256}
    pub fn server_identity(&self)->&str{&self.authority.selected.server_identity}
    pub fn epoch(&self)->u64{self.checkpoint().trust_epoch}
    pub fn authority_floor_path(&self)->&Path{&self.authority.selected.floor_file}
    pub fn public_key_bytes(&self)->Result<Vec<u8>>{Ok(decode_hex(&self.checkpoint().issuer_public_hex,2624)?)}
    pub fn issuer_for(&self,epoch:u64,digest:&str,purpose:&str,current_only:bool)->Result<&DeviceCheckpoint>{
        self.require_purpose(purpose)?;
        if current_only&&epoch!=self.epoch()||!self.checkpoint().accepted_epochs.contains(&epoch){bail!("issuer epoch is not currently delegated");}
        let issuer=self.chain().checkpoints.iter().find(|item|item.trust_epoch==epoch&&checkpoint_digest(item)==digest).context("issuer checkpoint is not retained")?;
        if !issuer.authorized_purposes.iter().any(|value|value==purpose){bail!("original issuer did not possess this scope");}Ok(issuer)
    }
    pub fn verify(&self,epoch:u64,digest:&str,purpose:&str,bytes:&[u8],signature:&[u8],current_only:bool)->Result<()>{
        let issuer=self.issuer_for(epoch,digest,purpose,current_only)?;
        DualPublic::from_bytes(&decode_hex(&issuer.issuer_public_hex,2624)?)?.verify(bytes,signature)?;self.check()
    }
}
pub fn for_identity(state:&AppState,identity:&str,purpose:&str)->Result<Arc<PeerAuthority>>{
    if !device_authority::PURPOSES.contains(&purpose){bail!("unknown peer authority purpose");}
    let local=device_authority::current(state)?;
    #[cfg(test)]
    if let Some(cached) = TEST_PEERS.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
        .lock().unwrap()
        .get(&(local.server_identity().to_string(), identity.to_string(), purpose.to_string()))
        .cloned()
    {
        return Ok(cached);
    }
    let configuration=std::env::var_os("ANNEX_DEVICE_PEER_CONFIG").context("independent remote issuer configuration is required")?;
    Ok(Arc::new(PeerAuthority::open(Path::new(&configuration),local.server_identity(),identity,purpose)?))
}

#[cfg(test)]
static TEST_PEERS: std::sync::OnceLock<std::sync::Mutex<BTreeMap<(String, String, String), Arc<PeerAuthority>>>> = std::sync::OnceLock::new();

#[cfg(test)]
static TEST_PEER_DIRS: std::sync::OnceLock<std::sync::Mutex<Vec<tempfile::TempDir>>> = std::sync::OnceLock::new();

#[cfg(test)]
pub fn install_test_peer(local_identity: &str, peer_auth: &serde_json::Value) -> Result<()> {
    install_test_peer_with_url(local_identity, peer_auth, "https://peer.test")
}

#[cfg(test)]
pub fn install_test_peer_with_url(local_identity: &str, peer_auth: &serde_json::Value, base_url: &str) -> Result<()> {
    let peer_identity = peer_auth["server_identity"].as_str().context("peer.server_identity")?.to_string();
    let root_public_hex = peer_auth["root_public_hex"].as_str().context("peer.root_public_hex")?.to_string();
    let root_sha256 = peer_auth["root_sha256"].as_str().context("peer.root_sha256")?.to_string();
    let chain: DeviceAuthorityChain = serde_json::from_value(peer_auth["chain"].clone()).context("peer.chain")?;
    let head = chain.checkpoints.last().context("empty peer chain")?;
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
    for d in [&cfg_dir, &floor_dir, &cur_dir] {
        annex_pq::custody::create_owner_directory(d)?;
    }
    let floor_file = floor_dir.join("floor.json");
    let floor_lock = floor_dir.join("floor.lock");
    let current_file = cur_dir.join("current.json");
    let current_lock = cur_dir.join("current.lock");
    let cfg_file = cfg_dir.join("peers.json");

    let floor = PeerFloor {
        version: 2,
        server_identity: peer_identity.clone(),
        root_sha256: root_sha256.clone(),
        trust_epoch: head.trust_epoch,
        checkpoint_sha256: head_digest.clone(),
        generation: 1,
        previous_sha256: None,
        operation_sha256: "00".repeat(32),
        status: "active".into(),
    };
    AtomicFile::initialize(&floor_file, &floor_lock, 4 * 1024 * 1024)?
        .publish(None, &serde_json::to_vec(&floor)?)?;
    AtomicFile::initialize(&current_file, &current_lock, 4 * 1024 * 1024)?
        .publish(None, &serde_json::to_vec(&chain)?)?;

    let mut purposes: Vec<String> = vec![
        "annex-channel-authority".to_string(),
        "annex-device-ownership".to_string(),
        "annex-federation".to_string(),
        "annex-native-media".to_string(),
        "annex-rtx-author".to_string(),
    ];
    purposes.sort();
    let config = Configuration {
        version: 2,
        local_server_identity: local_identity.to_string(),
        peers: vec![PeerConfiguration {
            server_identity: peer_identity.clone(),
            root_public_hex,
            root_sha256,
            minimum_epoch: head.trust_epoch,
            current_epoch: head.trust_epoch,
            current_checkpoint_sha256: head_digest,
            minimum_generation: 1,
            purposes: purposes.clone(),
            base_url: base_url.to_string(),
            current_file,
            current_lock,
            floor_file,
            floor_lock,
        }],
    };
    annex_pq::custody::create_owner_file(&cfg_file, &serde_json::to_vec(&config)?)?;

    let mut map = TEST_PEERS.get_or_init(|| std::sync::Mutex::new(BTreeMap::new())).lock().unwrap();
    for purpose in &purposes {
        let pa = Arc::new(PeerAuthority::open(&cfg_file, local_identity, &peer_identity, purpose)?);
        map.insert((local_identity.to_string(), peer_identity.clone(), purpose.clone()), pa);
    }
    TEST_PEER_DIRS.get_or_init(|| std::sync::Mutex::new(Vec::new())).lock().unwrap().push(dir);
    Ok(())
}
struct TransactionAuthority{state:usize,peers:BTreeMap<String,EffectLease>}
thread_local!{static TRANSACTION:RefCell<Option<TransactionAuthority>>=const{RefCell::new(None)};}
struct TransactionScope;
impl Drop for TransactionScope{fn drop(&mut self){TRANSACTION.with(|slot|{slot.borrow_mut().take();});}}
pub fn with_transaction<T>(state:&AppState,effect:impl FnOnce()->Result<T>)->Result<T>{
    let state_id=state as *const AppState as usize;
    if let Some(existing)=TRANSACTION.with(|slot|slot.borrow().as_ref().map(|tx|tx.state)){
        if existing!=state_id{bail!("nested authority transaction changed its local scope");}
        let result=effect();check_transaction()?;return result;
    }
    let local=device_authority::current(state)?;
    local.with_current(|_|{
        TRANSACTION.with(|slot|{*slot.borrow_mut()=Some(TransactionAuthority{state:state_id,peers:BTreeMap::new()});});
        let _scope=TransactionScope;let result=effect();check_transaction()?;result
    })
}
pub fn check_transaction()->Result<()>{
    TRANSACTION.with(|slot|{
        let slot=slot.borrow();let tx=slot.as_ref().context("authority transaction lease is required")?;
        for held in tx.peers.values(){held.check()?;}Ok(())
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerOperation{
    version:u8,operation:String,configuration:PathBuf,server_identity:String,expected_generation:u64,
    expected_floor_sha256:Option<String>,expected_current_sha256:Option<String>,chain_file:Option<PathBuf>,
}
/// Explicit owner-local enrollment/rotation/revocation/recovery; no received document selects a root.
pub fn provision(input:&Path)->Result<serde_json::Value>{
    let held=HeldFile::open(input,256*1024,true)?;let input_bytes=held.bytes()?;
    let operation:PeerOperation=serde_json::from_slice(&input_bytes)?;
    if operation.version!=2||!matches!(operation.operation.as_str(),"enroll"|"rotate"|"revoke"|"recover"){bail!("unsupported peer custody operation");}
    let operation_sha256=hex::encode(Sha256::digest(&input_bytes));
    let (config,_)=read_config(&operation.configuration)?;
    let selected=config.peers.iter().find(|p|p.server_identity==operation.server_identity).context("peer was not independently configured")?;
    let floor_file=if operation.operation=="enroll"{AtomicFile::initialize(&selected.floor_file,&selected.floor_lock,4*1024*1024)?}
        else{AtomicFile::open(&selected.floor_file,&selected.floor_lock,4*1024*1024)?};
    let current_file=if operation.operation=="enroll"{AtomicFile::initialize(&selected.current_file,&selected.current_lock,4*1024*1024)?}
        else{AtomicFile::open(&selected.current_file,&selected.current_lock,4*1024*1024)?};
    let previous=floor_file.with_current(None,|bytes|{
        if bytes.is_empty(){Ok(None)}else{serde_json::from_slice::<PeerFloor>(bytes).map(Some).map_err(|_|Error::new("invalid peer floor"))}
    })?;
    if previous.as_ref().is_some_and(|floor|floor.operation_sha256==operation_sha256){
        return Ok(serde_json::json!({"version":2,"server_identity":operation.server_identity,"generation":previous.as_ref().unwrap().generation,"status":previous.as_ref().unwrap().status,"reused":true}));
    }
    if previous.as_ref().map_or(0,|value|value.generation)!=operation.expected_generation
        ||(previous.is_none())!=(operation.operation=="enroll")
        ||previous.as_ref().is_some_and(|p|p.status=="revoked")!=(operation.operation=="recover")
    {bail!("peer generation or recovery relation changed");}
    let expected_floor=operation.expected_floor_sha256.as_deref().map(|s|decode_hex(s,32)).transpose()?.map(|v|v.try_into().map_err(|_|anyhow!("invalid floor hash"))).transpose()?;
    let expected_current=operation.expected_current_sha256.as_deref().map(|s|decode_hex(s,32)).transpose()?.map(|v|v.try_into().map_err(|_|anyhow!("invalid current hash"))).transpose()?;
    if previous.is_some()&&expected_floor.is_none(){bail!("peer publication requires exact prior floor");}
    let (epoch,digest)=if operation.operation=="revoke"{
        if operation.chain_file.is_some(){bail!("revocation cannot replace the peer chain");}
        let prior=previous.as_ref().context("revocation requires an enrolled peer")?;(prior.trust_epoch,prior.checkpoint_sha256.clone())
    }else{
        let chain_path=operation.chain_file.as_ref().context("a bounded independently approved chain is required")?;
        let bytes=HeldFile::open(chain_path,4*1024*1024,false)?.bytes()?;
        let chain:DeviceAuthorityChain=serde_json::from_slice(&bytes)?;
        verify_chain_for_trust(&selected.trust()?,&chain,previous.as_ref().map_or(0,|p|p.trust_epoch))?;
        let head=chain.checkpoints.last().context("peer chain absent")?;
        if head.trust_epoch!=selected.current_epoch||checkpoint_digest(head)!=selected.current_checkpoint_sha256
            ||previous.as_ref().is_some_and(|p|head.trust_epoch<=p.trust_epoch)
            ||operation.operation=="recover"&&head.operation!="recover"{bail!("peer advancement requires its independently approved current checkpoint");}
        let canonical=serde_json::to_vec(&chain)?;
        let current_hash=current_file.with_current(None,|b|Ok(<[u8;32]>::from(Sha256::digest(b))))?;
        if current_hash!=<[u8;32]>::from(Sha256::digest(&canonical)){current_file.publish(expected_current.as_ref(),&canonical)?;}
        (head.trust_epoch,checkpoint_digest(head))
    };
    let next=PeerFloor{version:2,server_identity:selected.server_identity.clone(),root_sha256:selected.root_sha256.clone(),trust_epoch:epoch,
        checkpoint_sha256:digest,generation:operation.expected_generation.checked_add(1).context("peer generation exhausted")?,
        previous_sha256:operation.expected_floor_sha256,operation_sha256,status:if operation.operation=="revoke"{"revoked"}else{"active"}.into()};
    floor_file.publish(expected_floor.as_ref(),&serde_json::to_vec(&next)?)?;held.check()?;
    Ok(serde_json::json!({"version":2,"server_identity":next.server_identity,"generation":next.generation,"status":next.status,"reused":false}))
}
