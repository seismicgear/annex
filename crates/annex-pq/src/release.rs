//! Dedicated desktop release authority. Device, host and federation keys never enter this realm.
use crate::{custody::{AtomicFile, HeldFile, open_secret, seal_secret}, signatures::{DualPublic, DualSigner, TriplePublic, TripleSigner}, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeMap, BTreeSet}, fs::File, io::{Read, Write}, path::{Path, PathBuf}, sync::Arc, time::{SystemTime, UNIX_EPOCH}};
use zeroize::Zeroizing;

pub const PACKAGE_ID: &str = "com.annex.desktop";
pub const REPOSITORY: &str = "seismicgear/annex";
pub const MAX_ARTIFACT_BYTES: usize = 2 * 1024 * 1024 * 1024;
pub const MAX_PROVENANCE_BYTES: usize = 512 * 1024;
const MAX_STORE: usize = 4 * 1024 * 1024;
const MAX_JSON_INTEGER: u64 = 9_007_199_254_740_991;
const REFUSED: Error = Error::new("desktop release authority refused");
fn now() -> Result<u64> { Ok(SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| REFUSED)?.as_secs()) }
pub fn hex(bytes: &[u8]) -> String { bytes.iter().map(|v| format!("{v:02x}")).collect() }
fn decode(value: &str, size: usize) -> Result<Vec<u8>> {
    if value.len() != size * 2 || !value.bytes().all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v)) { return Err(REFUSED); }
    (0..size).map(|i| u8::from_str_radix(&value[i*2..i*2+2],16).map_err(|_| REFUSED)).collect()
}
fn digest(bytes: &[u8]) -> String { hex(&Sha256::digest(bytes)) }
fn bytes(value: Value) -> Result<Vec<u8>> { serde_json::to_vec(&value).map_err(|_| REFUSED) }
fn serialize<T: Serialize>(value: &T) -> Result<Vec<u8>> { serde_json::to_vec(value).map_err(|_| REFUSED) }
fn parse<T: for<'a> Deserialize<'a>>(bytes: &[u8], max: usize) -> Result<T> {
    if bytes.is_empty() || bytes.len() > max { return Err(REFUSED); }
    serde_json::from_slice(bytes).map_err(|_| REFUSED)
}
fn scope(repository: &str, package: &str, stream: &str) -> Result<()> {
    if repository != REPOSITORY || package != PACKAGE_ID || stream.is_empty() || stream.len() > 32
        || !stream.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') { return Err(REFUSED); }
    Ok(())
}
fn time_bounds(first: u64, last: u64, historical: bool) -> Result<()> {
    let current = now()?;
    if first == 0 || last > MAX_JSON_INTEGER || last <= first || last - first > 366 * 86400 || first > current
        || (!historical && last <= current) { return Err(REFUSED); }
    Ok(())
}
fn identifier(value: &str, max: usize) -> Result<()> {
    if value.is_empty() || value.len() > max || !value.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)) { return Err(REFUSED); }
    Ok(())
}
fn absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|p| matches!(p,std::path::Component::ParentDir)) { return Err(REFUSED); } Ok(())
}
fn read<T: for<'a> Deserialize<'a>>(path: &Path, max: usize) -> Result<T> {
    parse(&HeldFile::open(path,max,false)?.bytes()?,max)
}
fn write_new(path: &Path, value: &[u8]) -> Result<()> {
    absolute(path)?;
    let mut file = crate::custody_path::create_owner_custody_file(path)?;
    file.write_all(value)?; file.sync_all()?; Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseRoot {
    pub version: u8, pub repository: String, pub package_id: String, pub stream: String,
    pub root_epoch: u64, pub root_public_hex: String, pub root_sha256: String,
}
impl ReleaseRoot {
    fn public(&self) -> Result<TriplePublic> {
        scope(&self.repository,&self.package_id,&self.stream)?;
        let public = decode(&self.root_public_hex,2688)?;
        if self.version != 1 || self.root_epoch == 0 || self.root_epoch > MAX_JSON_INTEGER || digest(&public) != self.root_sha256 { return Err(REFUSED); }
        TriplePublic::from_bytes(&public)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootTransition {
    pub version: u8, pub repository: String, pub package_id: String, pub stream: String,
    pub root_epoch: u64, pub previous_root_sha256: String, pub next_root_public_hex: String,
    pub not_before: u64, pub expires_at: u64, pub previous_signature_hex: String, pub next_signature_hex: String,
}
impl RootTransition {
    fn signing_bytes(&self) -> Result<Vec<u8>> {
        bytes(json!(["annex-release-root-transition-v1",self.version,self.repository,self.package_id,
            self.stream,self.root_epoch,self.previous_root_sha256,self.next_root_public_hex,self.not_before,self.expires_at]))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointBody {
    pub version: u8, pub suite: String, pub purpose: String,
    pub repository: String, pub package_id: String, pub stream: String,
    pub operation: String, pub epoch: u64, pub root_epoch: u64, pub root_sha256: String,
    pub previous_sha256: Option<String>, pub issuer_key_id: String, pub issuer_public_hex: String,
    pub minimum_release_sequence: u64, pub revoked_releases: Vec<String>,
    pub not_before: u64, pub expires_at: u64,
}
impl CheckpointBody {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        bytes(json!(["annex-desktop-release-checkpoint-v1",self.version,self.suite,self.purpose,self.repository,
            self.package_id,self.stream,self.operation,self.epoch,self.root_epoch,self.root_sha256,self.previous_sha256,
            self.issuer_key_id,self.issuer_public_hex,self.minimum_release_sequence,self.revoked_releases,self.not_before,self.expires_at]))
    }
    pub fn sha256(&self) -> Result<String> { Ok(digest(&self.signing_bytes()?)) }
    fn structural(&self) -> Result<()> {
        scope(&self.repository,&self.package_id,&self.stream)?;
        identifier(&self.issuer_key_id,128)?;
        decode(&self.root_sha256,32)?; decode(&self.issuer_public_hex,2624)?;
        if let Some(v) = &self.previous_sha256 { decode(v,32)?; }
        if self.version != 1 || self.suite != "ed25519+ml-dsa87+slh-dsa-sha2-256s"
            || self.purpose != "annex-desktop-release" || self.epoch == 0 || self.root_epoch == 0
            || self.minimum_release_sequence == 0 || self.minimum_release_sequence > MAX_JSON_INTEGER
            || self.epoch > MAX_JSON_INTEGER || self.root_epoch > MAX_JSON_INTEGER || self.revoked_releases.len() > 1024
            || !["issue","rotate","revoke","recover"].contains(&self.operation.as_str()) { return Err(REFUSED); }
        let mut previous: Option<&str> = None;
        for revoked in &self.revoked_releases {
            decode(revoked,32)?;
            if previous.is_some_and(|p| p >= revoked.as_str()) { return Err(REFUSED); }
            previous = Some(revoked);
        }
        time_bounds(self.not_before,self.expires_at,true)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint { pub body: CheckpointBody, pub signature_hex: String }
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseArtifact {
    pub platform: String, pub kind: String, pub name: String, pub url: String,
    pub sha256: String, pub bytes: u64, pub minisign_sha256: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeFile {
    pub platform: String, pub artifact_name: String, pub name: String, pub sha256: String, pub bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseBody {
    pub version: u8, pub suite: String, pub purpose: String,
    pub repository: String, pub package_id: String, pub stream: String,
    pub release_version: String, pub release_sequence: u64,
    pub source_commit: String, pub source_tree: String, pub source_admission_sha256: String,
    pub trust_epoch: u64, pub issuer_key_id: String, pub checkpoint_sha256: String,
    pub not_before: u64, pub expires_at: u64,
    pub artifacts: Vec<ReleaseArtifact>, pub native_files: Vec<NativeFile>,
}
impl ReleaseBody {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let artifacts: Vec<Value> = self.artifacts.iter().map(|a| json!([a.platform,a.kind,a.name,a.url,a.sha256,a.bytes,a.minisign_sha256])).collect();
        let native: Vec<Value> = self.native_files.iter().map(|a| json!([a.platform,a.artifact_name,a.name,a.sha256,a.bytes])).collect();
        bytes(json!(["annex-desktop-release-v1",self.version,self.suite,self.purpose,self.repository,self.package_id,
            self.stream,self.release_version,self.release_sequence,self.source_commit,self.source_tree,self.source_admission_sha256,
            self.trust_epoch,self.issuer_key_id,self.checkpoint_sha256,self.not_before,self.expires_at,artifacts,native]))
    }
    pub fn sha256(&self) -> Result<String> { Ok(digest(&self.signing_bytes()?)) }
    fn structural(&self) -> Result<()> {
        scope(&self.repository,&self.package_id,&self.stream)?;
        identifier(&self.release_version,128)?; identifier(&self.issuer_key_id,128)?;
        decode(&self.source_commit,20)?; decode(&self.source_tree,20)?;
        decode(&self.source_admission_sha256,32)?; decode(&self.checkpoint_sha256,32)?;
        if self.version != 1 || self.suite != "ed25519+ml-dsa87" || self.purpose != "annex-desktop-release"
            || self.release_sequence == 0 || self.release_sequence > MAX_JSON_INTEGER
            || self.trust_epoch == 0 || self.trust_epoch > MAX_JSON_INTEGER || self.artifacts.is_empty() || self.artifacts.len() > 64
            || self.native_files.is_empty() || self.native_files.len() > 64 { return Err(REFUSED); }
        time_bounds(self.not_before,self.expires_at,false)?;
        let mut names = BTreeSet::new();
        for a in &self.artifacts {
            decode(&a.sha256,32)?;
            if a.bytes == 0 || a.bytes > MAX_ARTIFACT_BYTES as u64 || !names.insert(a.name.clone()) { return Err(REFUSED); }
            let expected = artifact_names(&a.platform)?;
            if !expected.contains(&a.name.as_str()) || !["installer","updater"].contains(&a.kind.as_str()) { return Err(REFUSED); }
            let url = url::Url::parse(&a.url).map_err(|_| REFUSED)?;
            if url.scheme() != "https" || url.host_str().is_none() || !url.username().is_empty()
                || url.password().is_some() || url.fragment().is_some() || url.query().is_some()
                || url.path_segments().and_then(|mut p| p.next_back()) != Some(&a.name) { return Err(REFUSED); }
            if a.kind == "updater" && a.minisign_sha256.is_none() { return Err(REFUSED); }
            if let Some(value) = &a.minisign_sha256 { decode(value,32)?; }
        }
        let mut native_names = BTreeSet::new();
        for n in &self.native_files {
            artifact_names(&n.platform)?; decode(&n.sha256,32)?;
            if !self.artifacts.iter().any(|a|a.platform==n.platform && a.name==n.artifact_name){return Err(REFUSED);}
            if !["annex-desktop","annex-server","annex-macos-updater"].contains(&n.name.as_str())
                || n.bytes == 0 || n.bytes > MAX_ARTIFACT_BYTES as u64
                || !native_names.insert((n.platform.clone(),n.artifact_name.clone(),n.name.clone())) { return Err(REFUSED); }
        }
        for a in &self.artifacts {
            if !native_names.contains(&(a.platform.clone(),a.name.clone(),"annex-desktop".into()))
                || (a.platform.starts_with("darwin-") && !native_names.contains(&(a.platform.clone(),a.name.clone(),"annex-macos-updater".into()))) { return Err(REFUSED); }
        }
        Ok(())
    }
}
fn artifact_names(platform: &str) -> Result<&'static [&'static str]> {
    match platform {
        "windows-x86_64" => Ok(&["annex-desktop-windows-x86_64.exe","annex-desktop-windows-x86_64.msi"]),
        "linux-x86_64" => Ok(&["annex-desktop-linux-x86_64.AppImage","annex-desktop-linux-x86_64.deb"]),
        "darwin-aarch64" => Ok(&["annex-desktop-macos-aarch64.dmg","annex-desktop-macos-aarch64.app.tar.gz"]),
        "darwin-x86_64" => Ok(&["annex-desktop-macos-x86_64.dmg","annex-desktop-macos-x86_64.app.tar.gz"]),
        _ => Err(REFUSED),
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseEnvelope { pub body: ReleaseBody, pub signature_hex: String }
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseStore {
    version: u8, generation: u64, roots: Vec<RootTransition>, checkpoints: Vec<Checkpoint>,
    accepted: Option<ReleaseEnvelope>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseConfig {
    pub version: u8, pub configuration_file: PathBuf,
    pub root: ReleaseRoot, pub minimum_generation: u64, pub minimum_epoch: u64,
    pub minimum_release_sequence: u64, pub store_file: PathBuf, pub store_lock: PathBuf,
}
struct Snapshot { hash: [u8;32], store: ReleaseStore, head: CheckpointBody, root: ReleaseRoot }
pub struct ReleaseAuthority { config_file: HeldFile, config: ReleaseConfig, store: AtomicFile, snapshot: Snapshot }
impl ReleaseAuthority {
    pub fn open(configuration: &Path, expected_root_sha256: &str) -> Result<Arc<Self>> {
        absolute(configuration)?; decode(expected_root_sha256,32)?;
        let config_file = HeldFile::open(configuration,64*1024,false)?;
        let config: ReleaseConfig = parse(&config_file.bytes()?,64*1024)?;
        if config.version != 1 || config.configuration_file != configuration || config.root.root_sha256 != expected_root_sha256
            || config.minimum_generation == 0 || config.minimum_epoch == 0 || config.minimum_release_sequence == 0 { return Err(REFUSED); }
        config.root.public()?; absolute(&config.store_file)?; absolute(&config.store_lock)?;
        if configuration == config.store_file || configuration == config.store_lock { return Err(REFUSED); }
        let store = AtomicFile::open(&config.store_file,&config.store_lock,MAX_STORE)?;
        let snapshot = store.with_current(None,|raw| validate_store(&config,raw))?;
        config_file.check()?;
        Ok(Arc::new(Self { config_file,config,store,snapshot }))
    }
    /// Admit only the already accepted release of this running native program.
    /// This read-only path cannot install a candidate or advance the release floor.
    pub fn admit_running_native(self: &Arc<Self>, platform: &str, artifact_name: &str,
        native_name: &str) -> Result<InstalledNativeRelease> {
        let body = self.with_current(|| {
            let envelope = self.snapshot.store.accepted.as_ref().ok_or(REFUSED)?;
            verify_release(&self.config, &self.snapshot, envelope, false)?;
            Ok(envelope.body.clone())
        })?;
        let record = body.native_files.iter().find(|value| value.platform == platform
            && value.artifact_name == artifact_name && value.name == native_name).ok_or(REFUSED)?;
        if !["annex-server", "annex-desktop"].contains(&native_name) { return Err(REFUSED); }
        let executable = HeldFile::open(&std::env::current_exe()?, MAX_ARTIFACT_BYTES, false)?;
        if executable.len() != record.bytes || hex(&executable.sha256()?) != record.sha256 { return Err(REFUSED); }
        let admitted = InstalledNativeRelease { authority: self.clone(), body, executable };
        admitted.with_current(|| Ok(()))?;
        Ok(admitted)
    }
    /// The authenticated XPC client passes a protected public configuration descriptor,
    /// never a root from the downloaded release or a caller-selected installer path.
    pub fn from_descriptor(mut descriptor: File, expected_root_sha256: &str) -> Result<Arc<Self>> {
        let mut raw = Vec::new(); std::io::Read::by_ref(&mut descriptor).take(64*1024+1).read_to_end(&mut raw)?;
        let config: ReleaseConfig = parse(&raw,64*1024)?;
        let selected = Self::open(&config.configuration_file,expected_root_sha256)?;
        if selected.config_file.bytes()?.as_slice() != raw.as_slice() { return Err(REFUSED); }
        Ok(selected)
    }
    pub fn configuration_descriptor(&self) -> Result<File> { self.config_file.try_clone_file() }
    pub fn root_sha256(&self) -> &str { &self.config.root.root_sha256 }
    pub fn checkpoint(&self) -> &CheckpointBody { &self.snapshot.head }
    pub fn with_current<T>(&self, effect: impl FnOnce() -> Result<T>) -> Result<T> {
        self.config_file.check()?;
        self.store.with_current(Some(&self.snapshot.hash), |_| {
            time_bounds(self.snapshot.head.not_before,self.snapshot.head.expires_at,false)?;
            if self.snapshot.head.operation == "revoke" { return Err(REFUSED); }
            self.config_file.check()?;
            effect()
        })
    }
    pub fn admit(self: &Arc<Self>, envelope: ReleaseEnvelope, platform: &str, name: &str,
        version: &str, url: Option<&str>, minisign: &str) -> Result<AdmittedRelease> {
        self.with_current(|| verify_release(&self.config,&self.snapshot,&envelope,false))?;
        if envelope.body.release_version != version { return Err(REFUSED); }
        let artifact = envelope.body.artifacts.iter().find(|a| a.platform == platform && a.name == name && a.kind == "updater")
            .cloned().ok_or(REFUSED)?;
        if url.is_some_and(|v| v != artifact.url) || artifact.minisign_sha256.as_deref() != Some(&digest(minisign.as_bytes())) { return Err(REFUSED); }
        let release_hash = envelope.body.sha256()?;
        let accepted = self.snapshot.store.accepted.as_ref();
        if accepted.is_some_and(|a| a.body.release_sequence > envelope.body.release_sequence
            || (a.body.release_sequence == envelope.body.release_sequence && a.body.sha256().ok().as_deref() != Some(&release_hash))) { return Err(REFUSED); }
        let authority = if accepted.is_some_and(|a| a.body.sha256().ok().as_deref() == Some(&release_hash)) { self.clone() }
        else {
            let mut next = self.snapshot.store.clone();
            next.generation = next.generation.checked_add(1).ok_or(REFUSED)?;
            next.accepted = Some(envelope.clone());
            self.config_file.check()?;
            self.store.publish(Some(&self.snapshot.hash),&serialize(&next)?)?;
            Self::open(&self.config.configuration_file,&self.config.root.root_sha256)?
        };
        Ok(AdmittedRelease { authority,envelope,artifact })
    }
}
/// Retains the native executable identity and its independently accepted release.
pub struct InstalledNativeRelease { authority: Arc<ReleaseAuthority>, body: ReleaseBody, executable: HeldFile }
impl InstalledNativeRelease {
    pub fn body(&self) -> &ReleaseBody { &self.body }
    pub fn with_current<T>(&self, effect: impl FnOnce() -> Result<T>) -> Result<T> {
        self.authority.with_current(|| {
            let accepted = self.authority.snapshot.store.accepted.as_ref().ok_or(REFUSED)?;
            if accepted.body.sha256()? != self.body.sha256()? { return Err(REFUSED); }
            time_bounds(self.body.not_before, self.body.expires_at, false)?;
            self.executable.check()?;
            let result = effect();
            self.executable.check()?;
            result
        })
    }
}
#[derive(Clone)]
pub struct AdmittedRelease { authority: Arc<ReleaseAuthority>, envelope: ReleaseEnvelope, artifact: ReleaseArtifact }
impl AdmittedRelease {
    pub fn authority(&self) -> &Arc<ReleaseAuthority> { &self.authority }
    pub fn envelope(&self) -> &ReleaseEnvelope { &self.envelope }
    pub fn expected_bytes(&self) -> u64 { self.artifact.bytes }
    pub fn verify_bytes(&self, artifact: &[u8]) -> Result<()> {
        if artifact.len() as u64 != self.artifact.bytes || digest(artifact) != self.artifact.sha256 { return Err(REFUSED); }
        self.with_current(|| Ok(()))
    }
    pub fn verify_native_file(&self,platform:&str,name:&str,path:&Path)->Result<()> {
        let admitted=self.envelope.body.native_files.iter().find(|n|n.platform==platform
            && n.artifact_name==self.artifact.name && n.name==name).ok_or(REFUSED)?;
        let file=HeldFile::open(path,MAX_ARTIFACT_BYTES,false)?;
        if file.len()!=admitted.bytes||hex(&file.sha256()?)!=admitted.sha256{return Err(REFUSED);}
        self.with_current(||file.check())
    }
    pub fn with_current<T>(&self, effect: impl FnOnce() -> Result<T>) -> Result<T> {
        self.authority.with_current(|| {
            time_bounds(self.envelope.body.not_before,self.envelope.body.expires_at,false)?;
            if self.authority.snapshot.store.accepted.as_ref().map(|v| v.body.sha256()).transpose()?
                != Some(self.envelope.body.sha256()?) { return Err(REFUSED); }
            effect()
        })
    }
}

fn validate_store(config: &ReleaseConfig, raw: &[u8]) -> Result<Snapshot> {
    let store: ReleaseStore = parse(raw,MAX_STORE)?;
    if store.version != 1 || store.generation > MAX_JSON_INTEGER || store.generation < config.minimum_generation || store.roots.len() > 32
        || store.checkpoints.is_empty() || store.checkpoints.len() > 256 { return Err(REFUSED); }
    let mut root = config.root.clone();
    let mut roots = BTreeMap::new(); roots.insert(root.root_sha256.clone(),root.clone());
    for transition in &store.roots {
        if transition.version != 1 || transition.repository != root.repository || transition.package_id != root.package_id
            || transition.stream != root.stream || transition.previous_root_sha256 != root.root_sha256
            || transition.root_epoch != root.root_epoch.checked_add(1).ok_or(REFUSED)? { return Err(REFUSED); }
        time_bounds(transition.not_before,transition.expires_at,true)?;
        let next_bytes = decode(&transition.next_root_public_hex,2688)?;
        let next = TriplePublic::from_bytes(&next_bytes)?;
        let input = transition.signing_bytes()?;
        root.public()?.verify(&input,&decode(&transition.previous_signature_hex,34483)?)?;
        next.verify(&input,&decode(&transition.next_signature_hex,34483)?)?;
        root = ReleaseRoot { version:1,repository:root.repository,package_id:root.package_id,stream:root.stream,
            root_epoch:transition.root_epoch,root_public_hex:transition.next_root_public_hex.clone(),root_sha256:digest(&next_bytes) };
        if roots.insert(root.root_sha256.clone(),root.clone()).is_some() { return Err(REFUSED); }
    }
    let mut previous: Option<&CheckpointBody> = None;
    for checkpoint in &store.checkpoints {
        let body = &checkpoint.body; body.structural()?;
        let issuing_root = roots.get(&body.root_sha256).ok_or(REFUSED)?;
        if body.repository != root.repository || body.package_id != root.package_id || body.stream != root.stream
            || body.root_epoch != issuing_root.root_epoch { return Err(REFUSED); }
        issuing_root.public()?.verify(&body.signing_bytes()?,&decode(&checkpoint.signature_hex,34483)?)?;
        if let Some(old) = previous {
            if body.epoch != old.epoch.checked_add(1).ok_or(REFUSED)?
                || body.previous_sha256.as_deref() != Some(&old.sha256()?)
                || body.root_epoch < old.root_epoch || body.not_before < old.not_before
                || body.minimum_release_sequence < old.minimum_release_sequence
                || old.revoked_releases.iter().any(|v| !body.revoked_releases.contains(v))
                || body.operation == "issue"
                || (old.operation == "revoke" && body.operation != "recover")
                || (old.operation != "revoke" && body.operation == "recover")
                || (body.operation == "revoke" && (body.issuer_public_hex != old.issuer_public_hex || body.issuer_key_id != old.issuer_key_id))
                || (["rotate","recover"].contains(&body.operation.as_str()) && body.issuer_public_hex == old.issuer_public_hex) { return Err(REFUSED); }
        } else if body.epoch != 1 || body.operation != "issue" || body.previous_sha256.is_some() { return Err(REFUSED); }
        previous = Some(body);
    }
    let head = previous.ok_or(REFUSED)?.clone();
    if head.root_sha256 != root.root_sha256 || head.root_epoch != root.root_epoch || head.epoch < config.minimum_epoch
        || head.minimum_release_sequence < config.minimum_release_sequence { return Err(REFUSED); }
    let snapshot = Snapshot { hash: Sha256::digest(raw).into(),store,head,root };
    if let Some(accepted) = &snapshot.store.accepted { verify_release(config,&snapshot,accepted,true)?; }
    Ok(snapshot)
}
fn verify_release(config: &ReleaseConfig, snapshot: &Snapshot, release: &ReleaseEnvelope, historical: bool) -> Result<()> {
    // Historical durable receipts retain their original signature even after a valid issuer
    // rotation. They cannot authorize a new download or installation.
    let body = &release.body;
    if historical {
        time_bounds(body.not_before,body.expires_at,true)?;
        let mut copy = body.clone();
        let current = now()?; copy.not_before = current.saturating_sub(1); copy.expires_at = current + 1;
        copy.structural()?;
    } else { body.structural()?; }
    if body.repository != config.root.repository || body.package_id != config.root.package_id || body.stream != config.root.stream { return Err(REFUSED); }
    let checkpoint = snapshot.store.checkpoints.iter().find(|v| v.body.epoch == body.trust_epoch
        && v.body.sha256().ok().as_deref() == Some(body.checkpoint_sha256.as_str())).ok_or(REFUSED)?;
    if checkpoint.body.operation == "revoke" || checkpoint.body.issuer_key_id != body.issuer_key_id
        || body.not_before < checkpoint.body.not_before || body.expires_at > checkpoint.body.expires_at { return Err(REFUSED); }
    if !historical && (body.trust_epoch != snapshot.head.epoch || snapshot.head.operation == "revoke"
        || body.release_sequence < config.minimum_release_sequence
        || body.release_sequence < snapshot.head.minimum_release_sequence
        || snapshot.head.revoked_releases.contains(&body.sha256()?)) { return Err(REFUSED); }
    DualPublic::from_bytes(&decode(&checkpoint.body.issuer_public_hex,2624)?)?
        .verify(&body.signing_bytes()?,&decode(&release.signature_hex,4691)?)
}

#[derive(Deserialize)]
#[serde(tag="operation",rename_all="kebab-case",deny_unknown_fields)]
enum Operation {
    CreateRoot { stream:String, root_epoch:u64, capsule:PathBuf, unlock:PathBuf, output:PathBuf },
    CreateIssuer { root_file:PathBuf, root_sha256:String, issuer_key_id:String, capsule:PathBuf, unlock:PathBuf, output:PathBuf },
    ApproveCheckpoint { root_file:PathBuf, root_sha256:String, capsule:PathBuf, unlock:PathBuf, body_file:PathBuf, output:PathBuf },
    ApproveRootTransition { current_root:PathBuf, next_root:PathBuf, current_capsule:PathBuf, current_unlock:PathBuf,
        next_capsule:PathBuf, next_unlock:PathBuf, body_file:PathBuf, output:PathBuf },
    Initialize { root_file:PathBuf, root_sha256:String, checkpoint_file:PathBuf, configuration:PathBuf, store_file:PathBuf, store_lock:PathBuf },
    Activate { configuration:PathBuf, root_sha256:String, checkpoint_file:PathBuf, root_transition_file:Option<PathBuf> },
    SignRelease { configuration:PathBuf, root_sha256:String, issuer_capsule:PathBuf, issuer_unlock:PathBuf,
        body_file:PathBuf, artifact_directory:PathBuf, native_directory:PathBuf, output:PathBuf },
    VerifyRelease { configuration:PathBuf, root_sha256:String, release_file:PathBuf, artifact_directory:PathBuf, native_directory:PathBuf },
    ApproveFloorRecovery { root_file:PathBuf, root_sha256:String, capsule:PathBuf, unlock:PathBuf,
        configuration:PathBuf, replacement_store:PathBuf, previous_store_sha256:Option<String>, output:PathBuf },
    RestoreFloor { configuration:PathBuf, root_sha256:String, replacement_store:PathBuf, approval_file:PathBuf },
}
fn key_context(root:&ReleaseRoot,kind:&str,key_id:&str,public:&str)->Result<Vec<u8>> {
    bytes(json!(["annex-release-sealed-key-v1",root.repository,root.package_id,root.stream,root.root_epoch,root.root_sha256,kind,key_id,public]))
}
fn separate(capsule:&Path,unlock:&Path)->Result<()> {
    absolute(capsule)?; absolute(unlock)?;
    if capsule == unlock || capsule.parent() == unlock.parent() { return Err(REFUSED); } Ok(())
}
fn create_secret(capsule:&Path,unlock:&Path,context:&[u8],secret:&[u8])->Result<()> {
    separate(capsule,unlock)?;
    let mut key=Zeroizing::new([0u8;32]);
    getrandom::fill(&mut *key).map_err(|_|REFUSED)?;
    let encrypted=seal_secret(&key,context,secret)?;
    write_new(unlock,&*key)?; write_new(capsule,&encrypted)
}
fn secret(capsule:&Path,unlock:&Path,context:&[u8])->Result<Zeroizing<Vec<u8>>> {
    separate(capsule,unlock)?;
    let capsule=HeldFile::open(capsule,65536,true)?; let unlock=HeldFile::open(unlock,32,true)?;
    let key=unlock.bytes()?; let key:&[u8;32]=key.as_slice().try_into().map_err(|_|REFUSED)?;
    let value=open_secret(key,context,&capsule.bytes()?)?;capsule.check()?;unlock.check()?;Ok(value)
}
fn root_at(path:&Path,pin:&str)->Result<ReleaseRoot>{
    let root:ReleaseRoot=read(path,32768)?;root.public()?;
    if root.root_sha256!=pin{return Err(REFUSED);}Ok(root)
}
fn root_signer(root:&ReleaseRoot,capsule:&Path,unlock:&Path)->Result<TripleSigner>{
    let context=key_context(root,"offline-root",&root.root_sha256,&root.root_public_hex)?;
    let signer=TripleSigner::from_secret_bytes(&secret(capsule,unlock,&context)?)?;
    if signer.public().to_bytes()!=decode(&root.root_public_hex,2688)?{return Err(REFUSED);}Ok(signer)
}
fn verify_files(body:&ReleaseBody,artifacts:&Path,native:&Path)->Result<()> {
    absolute(artifacts)?;absolute(native)?;body.structural()?;
    let mut held=Vec::new();
    for a in &body.artifacts{
        let file=HeldFile::open(&artifacts.join(&a.name),MAX_ARTIFACT_BYTES,false)?;
        if file.len()!=a.bytes||hex(&file.sha256()?)!=a.sha256{return Err(REFUSED);}
        if let Some(expected)=&a.minisign_sha256 {
            let sig=HeldFile::open(&artifacts.join(format!("{}.sig",a.name)),16384,false)?;
            let text=String::from_utf8(sig.bytes()?.to_vec()).map_err(|_|REFUSED)?;
            // The public stage uses exactly the same base64-wrapped Minisign document in latest.json.
            if digest(text.trim().as_bytes())!=*expected{return Err(REFUSED);}
            held.push(sig);
        }
        held.push(file);
    }
    for n in &body.native_files{
        let file=HeldFile::open(&native.join(&n.artifact_name).join(&n.name),MAX_ARTIFACT_BYTES,false)?;
        if file.len()!=n.bytes||hex(&file.sha256()?)!=n.sha256{return Err(REFUSED);}held.push(file);
    }
    for file in held{file.check()?;}Ok(())
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    version:u8,purpose:String,root_sha256:String,configuration_sha256:String,
    previous_store_sha256:Option<String>,replacement_store_sha256:String,
    generation:u64,not_before:u64,expires_at:u64,signature_hex:String,
}
impl Recovery{
    fn signing_bytes(&self)->Result<Vec<u8>>{bytes(json!(["annex-release-floor-recovery-v1",self.version,self.purpose,
        self.root_sha256,self.configuration_sha256,self.previous_store_sha256,self.replacement_store_sha256,
        self.generation,self.not_before,self.expires_at]))}
}
/// Explicit owner operation. Input/output files are protected; output contains public metadata only.
pub fn operate_from_file(input:&Path)->Result<Value>{
    let request=HeldFile::open(input,MAX_STORE,true)?;
    let operation:Operation=parse(&request.bytes()?,MAX_STORE)?;
    let output=match operation{
        Operation::CreateRoot{stream,root_epoch,capsule,unlock,output}=>{
            scope(REPOSITORY,PACKAGE_ID,&stream)?;if root_epoch==0||root_epoch>MAX_JSON_INTEGER{return Err(REFUSED);}
            let signer=TripleSigner::generate()?;let public=signer.public().to_bytes();
            let root=ReleaseRoot{version:1,repository:REPOSITORY.into(),package_id:PACKAGE_ID.into(),stream,
                root_epoch,root_public_hex:hex(&public),root_sha256:digest(&public)};
            create_secret(&capsule,&unlock,&key_context(&root,"offline-root",&root.root_sha256,&root.root_public_hex)?,&signer.secret_bytes())?;
            write_new(&output,&serialize(&root)?)?;json!({"rootSha256":root.root_sha256})
        }
        Operation::CreateIssuer{root_file,root_sha256,issuer_key_id,capsule,unlock,output}=>{
            let root=root_at(&root_file,&root_sha256)?;identifier(&issuer_key_id,128)?;
            let signer=DualSigner::generate()?;let public=hex(&signer.public().to_bytes());
            create_secret(&capsule,&unlock,&key_context(&root,"release-issuer",&issuer_key_id,&public)?,&signer.secret_bytes())?;
            write_new(&output,&bytes(json!({"version":1,"purpose":"annex-desktop-release","root_sha256":root.root_sha256,
                "issuer_key_id":issuer_key_id,"issuer_public_hex":public}))?)?;
            json!({"issuerKeyId":issuer_key_id})
        }
        Operation::ApproveCheckpoint{root_file,root_sha256,capsule,unlock,body_file,output}=>{
            let root=root_at(&root_file,&root_sha256)?;let body:CheckpointBody=read(&body_file,MAX_PROVENANCE_BYTES)?;
            body.structural()?;
            if body.repository!=root.repository||body.package_id!=root.package_id||body.stream!=root.stream
                ||body.root_sha256!=root.root_sha256||body.root_epoch!=root.root_epoch{return Err(REFUSED);}
            let signer=root_signer(&root,&capsule,&unlock)?;
            let checkpoint=Checkpoint{signature_hex:hex(&signer.sign(&body.signing_bytes()?)?),body};
            write_new(&output,&serialize(&checkpoint)?)?;json!({"checkpointSha256":checkpoint.body.sha256()?})
        }
        Operation::ApproveRootTransition{current_root,next_root,current_capsule,current_unlock,next_capsule,next_unlock,body_file,output}=>{
            let old:ReleaseRoot=read(&current_root,32768)?;let next:ReleaseRoot=read(&next_root,32768)?;old.public()?;next.public()?;
            let mut transition:RootTransition=read(&body_file,MAX_PROVENANCE_BYTES)?;
            if transition.version!=1||old.repository!=next.repository||old.package_id!=next.package_id||old.stream!=next.stream
                ||transition.repository!=old.repository||transition.package_id!=old.package_id||transition.stream!=old.stream
                ||transition.root_epoch!=old.root_epoch.checked_add(1).ok_or(REFUSED)?||next.root_epoch!=transition.root_epoch
                ||transition.previous_root_sha256!=old.root_sha256||transition.next_root_public_hex!=next.root_public_hex
                ||!transition.previous_signature_hex.is_empty()||!transition.next_signature_hex.is_empty(){return Err(REFUSED);}
            time_bounds(transition.not_before,transition.expires_at,false)?;
            let message=transition.signing_bytes()?;
            transition.previous_signature_hex=hex(&root_signer(&old,&current_capsule,&current_unlock)?.sign(&message)?);
            transition.next_signature_hex=hex(&root_signer(&next,&next_capsule,&next_unlock)?.sign(&message)?);
            write_new(&output,&serialize(&transition)?)?;json!({"rootSha256":next.root_sha256})
        }
        Operation::Initialize{root_file,root_sha256,checkpoint_file,configuration,store_file,store_lock}=>{
            absolute(&configuration)?;let root=root_at(&root_file,&root_sha256)?;
            let checkpoint:Checkpoint=read(&checkpoint_file,MAX_PROVENANCE_BYTES)?;
            let config=ReleaseConfig{version:1,configuration_file:configuration.clone(),root,minimum_generation:1,
                minimum_epoch:1,minimum_release_sequence:checkpoint.body.minimum_release_sequence,store_file,store_lock};
            let store=ReleaseStore{version:1,generation:1,roots:Vec::new(),checkpoints:vec![checkpoint],accepted:None};
            let raw=serialize(&store)?;let snapshot=validate_store(&config,&raw)?;
            time_bounds(snapshot.head.not_before,snapshot.head.expires_at,false)?;
            AtomicFile::initialize(&config.store_file,&config.store_lock,MAX_STORE)?.publish(None,&raw)?;
            write_new(&configuration,&serialize(&config)?)?;json!({"rootSha256":root_sha256,"generation":1})
        }
        Operation::Activate{configuration,root_sha256,checkpoint_file,root_transition_file}=>{
            let authority=ReleaseAuthority::open(&configuration,&root_sha256)?;
            let mut store=authority.snapshot.store.clone();
            if let Some(path)=root_transition_file{store.roots.push(read(&path,MAX_PROVENANCE_BYTES)?);}
            store.checkpoints.push(read(&checkpoint_file,MAX_PROVENANCE_BYTES)?);
            store.generation=store.generation.checked_add(1).ok_or(REFUSED)?;
            let raw=serialize(&store)?;let next=validate_store(&authority.config,&raw)?;
            time_bounds(next.head.not_before,next.head.expires_at,false)?;
            authority.config_file.check()?;authority.store.publish(Some(&authority.snapshot.hash),&raw)?;
            json!({"checkpointSha256":next.head.sha256()?,"generation":store.generation})
        }
        Operation::SignRelease{configuration,root_sha256,issuer_capsule,issuer_unlock,body_file,artifact_directory,native_directory,output}=>{
            let authority=ReleaseAuthority::open(&configuration,&root_sha256)?;
            let body:ReleaseBody=read(&body_file,MAX_PROVENANCE_BYTES)?;verify_files(&body,&artifact_directory,&native_directory)?;
            if body.checkpoint_sha256!=authority.snapshot.head.sha256()?||body.trust_epoch!=authority.snapshot.head.epoch
                ||body.issuer_key_id!=authority.snapshot.head.issuer_key_id{return Err(REFUSED);}
            let head=&authority.snapshot.head;
            let context=key_context(&authority.snapshot.root,"release-issuer",&head.issuer_key_id,&head.issuer_public_hex)?;
            let signer=DualSigner::from_secret_bytes(&secret(&issuer_capsule,&issuer_unlock,&context)?)?;
            if signer.public().to_bytes()!=decode(&head.issuer_public_hex,2624)?{return Err(REFUSED);}
            let envelope=authority.with_current(||{
                let envelope=ReleaseEnvelope{signature_hex:hex(&signer.sign(&body.signing_bytes()?)?),body};
                verify_release(&authority.config,&authority.snapshot,&envelope,false)?;Ok(envelope)
            })?;
            verify_files(&envelope.body,&artifact_directory,&native_directory)?;
            authority.with_current(||write_new(&output,&serialize(&envelope)?))?;
            json!({"releaseSha256":envelope.body.sha256()?,"releaseSequence":envelope.body.release_sequence})
        }
        Operation::VerifyRelease{configuration,root_sha256,release_file,artifact_directory,native_directory}=>{
            let authority=ReleaseAuthority::open(&configuration,&root_sha256)?;
            let envelope:ReleaseEnvelope=read(&release_file,MAX_PROVENANCE_BYTES)?;
            verify_files(&envelope.body,&artifact_directory,&native_directory)?;
            authority.with_current(||verify_release(&authority.config,&authority.snapshot,&envelope,false))?;
            json!({"current":true,"releaseSha256":envelope.body.sha256()?,"releaseSequence":envelope.body.release_sequence})
        }
        Operation::ApproveFloorRecovery{root_file,root_sha256,capsule,unlock,configuration,replacement_store,previous_store_sha256,output}=>{
            let root=root_at(&root_file,&root_sha256)?;let config_file=HeldFile::open(&configuration,65536,false)?;
            let config:ReleaseConfig=parse(&config_file.bytes()?,65536)?;
            if config.root.root_sha256!=root.root_sha256{return Err(REFUSED);}
            let raw=HeldFile::open(&replacement_store,MAX_STORE,false)?.bytes()?;
            let next=validate_store(&config,&raw)?;time_bounds(next.head.not_before,next.head.expires_at,false)?;
            if let Some(v)=&previous_store_sha256{decode(v,32)?;}
            let current=now()?;let mut approval=Recovery{version:1,purpose:"annex-desktop-release.floor-recovery".into(),
                root_sha256,configuration_sha256:hex(&config_file.sha256()?),previous_store_sha256,
                replacement_store_sha256:digest(&raw),generation:next.store.generation,not_before:current,expires_at:current+3600,signature_hex:String::new()};
            approval.signature_hex=hex(&root_signer(&root,&capsule,&unlock)?.sign(&approval.signing_bytes()?)?);
            write_new(&output,&serialize(&approval)?)?;json!({"generation":approval.generation})
        }
        Operation::RestoreFloor{configuration,root_sha256,replacement_store,approval_file}=>{
            let selected=HeldFile::open(&configuration,65536,false)?;let config:ReleaseConfig=parse(&selected.bytes()?,65536)?;
            if config.root.root_sha256!=root_sha256||config.configuration_file!=configuration{return Err(REFUSED);}
            let raw=HeldFile::open(&replacement_store,MAX_STORE,false)?.bytes()?;let next=validate_store(&config,&raw)?;
            let approval:Recovery=read(&approval_file,MAX_PROVENANCE_BYTES)?;
            if approval.version!=1||approval.purpose!="annex-desktop-release.floor-recovery"||approval.root_sha256!=root_sha256
                ||approval.configuration_sha256!=hex(&selected.sha256()?)||approval.replacement_store_sha256!=digest(&raw)
                ||approval.generation!=next.store.generation{return Err(REFUSED);}
            time_bounds(approval.not_before,approval.expires_at,false)?;
            config.root.public()?.verify(&approval.signing_bytes()?,&decode(&approval.signature_hex,34483)?)?;
            let target=AtomicFile::initialize(&config.store_file,&config.store_lock,MAX_STORE)?;
            let previous=approval.previous_store_sha256.as_deref().map(|v|decode(v,32)).transpose()?;
            let previous:Option<[u8;32]>=previous.map(|v|v.try_into().map_err(|_|REFUSED)).transpose()?;
            if let Some(expected)=previous{
                target.with_current(Some(&expected),|old|{
                    let old:ReleaseStore=parse(old,MAX_STORE)?;
                    if next.store.generation<=old.generation{return Err(REFUSED);}Ok(())
                })?;
            }
            selected.check()?;target.publish(previous.as_ref(),&raw)?;
            json!({"restored":true,"generation":next.store.generation})
        }
    };
    request.check()?;Ok(output)
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublisherConfig {
    version:u8, purpose:String, configuration:PathBuf, root_sha256:String,
    publisher_executable_sha256:String, issuer_capsule:PathBuf, issuer_unlock:PathBuf,
    artifact_directory:PathBuf, native_directory:PathBuf,
    source_commit:String, source_tree:String, source_admission_sha256:String,
    release_version:String, release_sequence:u64, not_before:u64, expires_at:u64,
}
#[derive(Deserialize)]
#[serde(tag="operation",rename_all="kebab-case",deny_unknown_fields)]
enum PublisherRequest { Context, Sign { body:ReleaseBody } }
fn copy_public_artifact(source:&Path,destination:&Path,maximum:usize)->Result<()> {
    absolute(source)?;absolute(destination)?;
    let _parent=crate::custody_path::open_owner_custody_directory(source.parent().ok_or(REFUSED)?)?;
    let mut options=std::fs::OpenOptions::new();options.read(true);
    #[cfg(unix)] {use std::os::unix::fs::OpenOptionsExt;options.custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC);}
    #[cfg(windows)] {use std::os::windows::fs::OpenOptionsExt;options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);}
    let mut input=options.open(source)?;
    let before=input.metadata()?;let named=std::fs::symlink_metadata(source)?;
    if !before.is_file()||!named.is_file()||named.file_type().is_symlink()||before.len()==0||before.len()>maximum as u64{return Err(REFUSED);}
    #[cfg(windows)] {use std::os::windows::fs::MetadataExt;if named.file_attributes()&windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT!=0{return Err(REFUSED);}}
    let mut output=crate::custody_path::create_owner_custody_file(destination)?;
    let mut buffer=Zeroizing::new(vec![0u8;65536]);let mut total=0u64;
    loop{let count=input.read(&mut buffer)?;if count==0{break;}total=total.checked_add(count as u64).ok_or(REFUSED)?;
        if total>before.len(){return Err(REFUSED);}output.write_all(&buffer[..count])?;}
    let after=input.metadata()?;
    if total!=before.len()||before.len()!=after.len()||before.modified().ok()!=after.modified().ok(){return Err(REFUSED);}
    output.sync_all()?;Ok(())
}
struct PrivateStage(PathBuf);
impl Drop for PrivateStage {fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
/// The release staging process supplies only the measured public body. All key,
/// executable, candidate, time, sequence and directory selectors come from the
/// independently installed protected publisher record.
pub fn publish_from_file(selection:&Path,input:&[u8])->Result<Value>{
    let selected=HeldFile::open(selection,65536,true)?;
    let config:PublisherConfig=parse(&selected.bytes()?,65536)?;
    if config.version!=1||config.purpose!="annex-desktop-release-publisher"{return Err(REFUSED);}
    decode(&config.publisher_executable_sha256,32)?;
    let executable=HeldFile::open(&std::env::current_exe()?,MAX_ARTIFACT_BYTES,false)?;
    if hex(&executable.sha256()?)!=config.publisher_executable_sha256{return Err(REFUSED);}
    let authority=ReleaseAuthority::open(&config.configuration,&config.root_sha256)?;
    let request:PublisherRequest=parse(input,MAX_PROVENANCE_BYTES)?;
    let head=&authority.snapshot.head;
    let context=json!({"repository":REPOSITORY,"package_id":PACKAGE_ID,"stream":head.stream,
        "release_version":config.release_version,"release_sequence":config.release_sequence,
        "source_commit":config.source_commit,"source_tree":config.source_tree,"source_admission_sha256":config.source_admission_sha256,
        "trust_epoch":head.epoch,"issuer_key_id":head.issuer_key_id,"checkpoint_sha256":head.sha256()?,
        "not_before":config.not_before,"expires_at":config.expires_at,
        "artifact_directory":config.artifact_directory,"native_directory":config.native_directory});
    if matches!(&request,PublisherRequest::Context){return authority.with_current(||{selected.check()?;Ok(context)});}
    let PublisherRequest::Sign{body}=request else{return Err(REFUSED);};
    body.structural()?;
    if body.source_commit!=config.source_commit||body.source_tree!=config.source_tree
        ||body.source_admission_sha256!=config.source_admission_sha256||body.release_version!=config.release_version
        ||body.release_sequence!=config.release_sequence||body.not_before!=config.not_before||body.expires_at!=config.expires_at
        ||body.checkpoint_sha256!=head.sha256()?||body.trust_epoch!=head.epoch||body.issuer_key_id!=head.issuer_key_id{return Err(REFUSED);}
    absolute(&config.artifact_directory)?;absolute(&config.native_directory)?;
    let mut random=[0u8;16];getrandom::fill(&mut random).map_err(|_|REFUSED)?;
    let root=config.artifact_directory.parent().ok_or(REFUSED)?.join(format!(".annex-release-stage-{}",hex(&random)));
    crate::custody_path::create_owner_custody_directory(&root)?;
    let staging=PrivateStage(root);let artifacts=staging.0.join("artifacts");let native=staging.0.join("native");
    crate::custody_path::create_owner_custody_directory(&artifacts)?;
    crate::custody_path::create_owner_custody_directory(&native)?;
    for artifact in &body.artifacts{
        selected.check()?;authority.with_current(||Ok(()))?;
        copy_public_artifact(&config.artifact_directory.join(&artifact.name),&artifacts.join(&artifact.name),MAX_ARTIFACT_BYTES)?;
        if artifact.minisign_sha256.is_some(){
            let name=format!("{}.sig",artifact.name);
            copy_public_artifact(&config.artifact_directory.join(&name),&artifacts.join(&name),16384)?;
        }
    }
    let mut native_directories=std::collections::BTreeSet::new();
    for file in &body.native_files{
        let target=native.join(&file.artifact_name);
        if native_directories.insert(file.artifact_name.clone()) {
            crate::custody_path::create_owner_custody_directory(&target)?;
        }
        copy_public_artifact(&config.native_directory.join(&file.artifact_name).join(&file.name),&target.join(&file.name),MAX_ARTIFACT_BYTES)?;
    }
    verify_files(&body,&artifacts,&native)?;
    selected.check()?;executable.check()?;
    let key_context=key_context(&authority.snapshot.root,"release-issuer",&head.issuer_key_id,&head.issuer_public_hex)?;
    let signer=DualSigner::from_secret_bytes(&secret(&config.issuer_capsule,&config.issuer_unlock,&key_context)?)?;
    if signer.public().to_bytes()!=decode(&head.issuer_public_hex,2624)?{return Err(REFUSED);}
    let envelope=authority.with_current(||{
        selected.check()?;let envelope=ReleaseEnvelope{signature_hex:hex(&signer.sign(&body.signing_bytes()?)?),body};
        verify_release(&authority.config,&authority.snapshot,&envelope,false)?;Ok(envelope)
    })?;
    authority.with_current(||{
        selected.check()?;executable.check()?;
        write_new(&config.artifact_directory.join("annex-release-provenance.json"),&serialize(&envelope)?)
    })?;
    serde_json::to_value(envelope).map_err(|_|REFUSED)
}
