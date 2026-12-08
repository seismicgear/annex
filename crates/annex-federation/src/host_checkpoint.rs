//! Fixed public host authority statements. Keys in a statement are accepted
//! only against an independently selected owner pin and exact current head.
use annex_pq::signatures::{DualPublic, TriplePublic, TripleSigner};
use sha2_11::{Digest, Sha256};
use serde::{Deserialize, Serialize};

pub const HELLO_BYTES: usize = 2048;
pub const WELCOME_BYTES: usize = 47104;
pub const CHECKPOINT_BYTES: usize = 40960;
pub const TRANSITION_BYTES: usize = 75776;
pub const CHECKPOINT_SIGNATURE: usize = 5488;
pub const TRIPLE_SIGNATURE_BYTES: usize = 34483;
pub const CHECKPOINT_SIGNATURE_END: usize = CHECKPOINT_SIGNATURE + TRIPLE_SIGNATURE_BYTES;
pub const TRANSITION_SIGNATURE: usize = 5584;
pub const TRANSITION_SIGNATURE_END: usize = TRANSITION_SIGNATURE + 2 * TRIPLE_SIGNATURE_BYTES;
pub const CHECKPOINT_DOMAIN: &[u8] = b"annex-host-checkpoint-v3";
pub const TRANSITION_DOMAIN: &[u8] = b"annex-host-root-transition-v3";
pub const ROOT_DOMAIN: &[u8] = b"annex-host-root-v3";
pub const TUNNEL: u64 = 1;
pub const DIRECT_CARRIER: u64 = 2;
const MAX_LIFETIME: u64 = 31 * 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostTrust {
    pub host_id: String,
    pub root_sha256: String,
    pub epoch: u64,
    pub checkpoint_sha256: String,
}

pub fn digest(value: &[u8]) -> [u8; 32] { Sha256::digest(value).into() }
pub fn root_id(public: &[u8]) -> [u8; 32] { digest(&[ROOT_DOMAIN, public].concat()) }
pub fn hex32(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 || !value.bytes().all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)) {
        return Err("Invalid host authority digest".into());
    }
    hex::decode(value).map_err(|_| "Invalid host authority digest".to_string())?
        .try_into().map_err(|_| "Invalid host authority digest".into())
}
pub fn number(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at+8].try_into().expect("fixed checked host statement"))
}
pub fn header(kind: u8, role: u8) -> [u8; 16] {
    let mut value = [0u8; 16];
    value[..8].copy_from_slice(b"ANXHST3\0");
    value[8..10].copy_from_slice(&3u16.to_be_bytes());
    value[10..12].copy_from_slice(&1u16.to_be_bytes());
    value[12] = kind; value[13] = role; value
}
pub fn require_header(bytes: &[u8], size: usize, kind: u8, role: u8) -> Result<(), String> {
    if bytes.len() != size || bytes[..16] != header(kind, role) {
        return Err("Unsupported host protocol or fixed statement length".into());
    }
    Ok(())
}
fn signing_input(domain: &[u8], bytes: &[u8], start: usize, end: usize) -> Vec<u8> {
    [domain, &bytes[..start], &bytes[end..]].concat()
}
#[derive(Clone, Debug)]
pub struct HostCheckpoint {
    bytes: Vec<u8>,
    pub trust: HostTrust,
    pub not_before: u64,
    pub expires_at: u64,
    pub operation: u8,
    pub capabilities: u64,
    pub previous_sha256: [u8;32],
    pub leaf: DualPublic,
    pub root: TriplePublic,
}
impl HostCheckpoint {
    pub fn bytes(&self) -> &[u8] { &self.bytes }
    pub fn check_active(&self, now: u64) -> Result<(), String> {
        if self.operation == 3 || self.capabilities & TUNNEL == 0
            || now < self.not_before || now >= self.expires_at {
            return Err("Host authority is expired or revoked".into());
        }
        Ok(())
    }
    pub fn require_direct(&self, now: u64) -> Result<(), String> {
        self.check_active(now)?;
        if self.capabilities & DIRECT_CARRIER == 0 { return Err("Direct carrier is not delegated".into()); }
        Ok(())
    }
    pub fn verify(bytes: &[u8], trust: &HostTrust, now: u64) -> Result<Self, String> {
        let value = Self::verify_statement(bytes, trust)?;
        value.check_active(now)?; Ok(value)
    }
    /// Public mathematical validation alone grants no runtime effect. Runtime
    /// consumers use verify/check_active under the retained current floor.
    pub(crate) fn verify_statement(bytes: &[u8], trust: &HostTrust) -> Result<Self, String> {
        require_header(bytes, CHECKPOINT_BYTES, 3, 0)?;
        if trust.epoch == 0 || bytes[16..48] != hex32(&trust.host_id)?
            || digest(bytes) != hex32(&trust.checkpoint_sha256)?
            || root_id(&bytes[48..2736]) != hex32(&trust.root_sha256)?
            || number(bytes,2736) != trust.epoch
            || bytes[2793..2800].iter().any(|x| *x != 0)
            || bytes[5464..CHECKPOINT_SIGNATURE].iter().any(|x| *x != 0)
            || bytes[CHECKPOINT_SIGNATURE_END..].iter().any(|x| *x != 0) {
            return Err("Host checkpoint does not match its independent owner pin".into());
        }
        let operation = bytes[2792];
        let not_before = number(bytes,2776);
        let expires_at = number(bytes,2784);
        let capabilities = number(bytes,5424);
        if !(1..=4).contains(&operation) || not_before == 0 || expires_at <= not_before
            || expires_at - not_before > MAX_LIFETIME || capabilities & !3 != 0
            || (operation == 3 && capabilities != 0)
            || (operation != 3 && capabilities & TUNNEL == 0)
            || (trust.epoch == 1 && (operation != 1 || bytes[2744..2776].iter().any(|x| *x != 0)))
            || (trust.epoch > 1 && (operation == 1 || bytes[2744..2776].iter().all(|x| *x == 0))) {
            return Err("Invalid host checkpoint lifecycle".into());
        }
        let root = TriplePublic::from_bytes(&bytes[48..2736]).map_err(|e| e.to_string())?;
        let leaf = DualPublic::from_bytes(&bytes[2800..5424]).map_err(|e| e.to_string())?;
        root.verify(&signing_input(CHECKPOINT_DOMAIN,bytes,CHECKPOINT_SIGNATURE,CHECKPOINT_SIGNATURE_END),
            &bytes[CHECKPOINT_SIGNATURE..CHECKPOINT_SIGNATURE_END]).map_err(|e| e.to_string())?;
        Ok(Self { bytes:bytes.to_vec(), trust:trust.clone(), not_before, expires_at, operation,
            capabilities, previous_sha256:bytes[2744..2776].try_into().expect("fixed checkpoint"),leaf,root })
    }
}

pub(crate) struct CheckpointIssue<'a> {
    pub host_id: &'a str,
    pub epoch: u64,
    pub previous_sha256: [u8;32],
    pub not_before: u64,
    pub expires_at: u64,
    pub operation: u8,
    pub capabilities: u64,
    pub nonce: [u8;32],
    pub leaf: &'a DualPublic,
}
pub(crate) fn issue_checkpoint(root: &TripleSigner, input: CheckpointIssue<'_>) -> Result<HostCheckpoint, String> {
    let mut bytes = vec![0u8; CHECKPOINT_BYTES];
    bytes[..16].copy_from_slice(&header(3,0));
    bytes[16..48].copy_from_slice(&hex32(input.host_id)?);
    bytes[48..2736].copy_from_slice(&root.public().to_bytes());
    bytes[2736..2744].copy_from_slice(&input.epoch.to_be_bytes());
    bytes[2744..2776].copy_from_slice(&input.previous_sha256);
    bytes[2776..2784].copy_from_slice(&input.not_before.to_be_bytes());
    bytes[2784..2792].copy_from_slice(&input.expires_at.to_be_bytes());
    bytes[2792] = input.operation;
    bytes[2800..5424].copy_from_slice(&input.leaf.to_bytes());
    bytes[5424..5432].copy_from_slice(&input.capabilities.to_be_bytes());
    bytes[5432..5464].copy_from_slice(&input.nonce);
    let signature=root.sign(&signing_input(CHECKPOINT_DOMAIN,&bytes,CHECKPOINT_SIGNATURE,CHECKPOINT_SIGNATURE_END))
        .map_err(|e|e.to_string())?;
    bytes[CHECKPOINT_SIGNATURE..CHECKPOINT_SIGNATURE_END].copy_from_slice(&signature);
    let trust=HostTrust{host_id:input.host_id.into(),root_sha256:hex::encode(root_id(&root.public().to_bytes())),
        epoch:input.epoch,checkpoint_sha256:hex::encode(digest(&bytes))};
    HostCheckpoint::verify_statement(&bytes,&trust)
}
pub fn require_successor(previous:&HostCheckpoint,next:&HostCheckpoint)->Result<(),String>{
    if previous.trust.host_id != next.trust.host_id
        || previous.trust.epoch.checked_add(1) != Some(next.trust.epoch)
        || next.previous_sha256 != hex32(&previous.trust.checkpoint_sha256)?
        || next.not_before < previous.not_before || next.expires_at < previous.expires_at
        || (previous.operation == 3 && next.operation != 4)
        || (previous.operation != 3 && next.operation == 4)
        || (next.operation != 3 && previous.leaf == next.leaf) {
        return Err("Host authority requires an exact monotone successor".into());
    }
    Ok(())
}
pub fn verify_root_transition(
    bytes:&[u8],previous:&HostCheckpoint,next:&HostCheckpoint,now:u64,
)->Result<(),String>{
    require_header(bytes,TRANSITION_BYTES,4,0)?;
    require_successor(previous,next)?;
    if previous.trust.root_sha256 == next.trust.root_sha256
        || bytes[16..48] != hex32(&previous.trust.host_id)?
        || bytes[48..2736] != previous.root.to_bytes()
        || bytes[2736..5424] != next.root.to_bytes()
        || number(bytes,5424) != previous.trust.epoch || number(bytes,5432) != next.trust.epoch
        || bytes[5440..5472] != hex32(&previous.trust.checkpoint_sha256)?
        || bytes[5472..5504] != hex32(&next.trust.checkpoint_sha256)?
        || number(bytes,5504) > now || number(bytes,5512) <= now
        || number(bytes,5512) <= number(bytes,5504)
        || number(bytes,5512)-number(bytes,5504) > 86400
        || bytes[5552..TRANSITION_SIGNATURE].iter().any(|x|*x!=0)
        || bytes[TRANSITION_SIGNATURE_END..].iter().any(|x|*x!=0) {
        return Err("Host root transition does not match the owner-selected checkpoints".into());
    }
    let input=signing_input(TRANSITION_DOMAIN,bytes,TRANSITION_SIGNATURE,TRANSITION_SIGNATURE_END);
    previous.root.verify(&input,&bytes[TRANSITION_SIGNATURE..TRANSITION_SIGNATURE+TRIPLE_SIGNATURE_BYTES])
        .map_err(|e|e.to_string())?;
    next.root.verify(&input,&bytes[TRANSITION_SIGNATURE+TRIPLE_SIGNATURE_BYTES..TRANSITION_SIGNATURE_END])
        .map_err(|e|e.to_string())?;
    next.check_active(now)
}
pub(crate) fn issue_root_transition(
    previous:&HostCheckpoint,next:&HostCheckpoint,old_root:&TripleSigner,new_root:&TripleSigner,
    now:u64,expires_at:u64,nonce:[u8;32],
)->Result<Vec<u8>,String>{
    if old_root.public()!=previous.root || new_root.public()!=next.root {
        return Err("Independent offline root custody does not match the transition".into());
    }
    let mut bytes=vec![0u8;TRANSITION_BYTES];
    bytes[..16].copy_from_slice(&header(4,0));bytes[16..48].copy_from_slice(&hex32(&previous.trust.host_id)?);
    bytes[48..2736].copy_from_slice(&previous.root.to_bytes());bytes[2736..5424].copy_from_slice(&next.root.to_bytes());
    bytes[5424..5432].copy_from_slice(&previous.trust.epoch.to_be_bytes());bytes[5432..5440].copy_from_slice(&next.trust.epoch.to_be_bytes());
    bytes[5440..5472].copy_from_slice(&hex32(&previous.trust.checkpoint_sha256)?);bytes[5472..5504].copy_from_slice(&hex32(&next.trust.checkpoint_sha256)?);
    bytes[5504..5512].copy_from_slice(&now.to_be_bytes());bytes[5512..5520].copy_from_slice(&expires_at.to_be_bytes());bytes[5520..5552].copy_from_slice(&nonce);
    let input=signing_input(TRANSITION_DOMAIN,&bytes,TRANSITION_SIGNATURE,TRANSITION_SIGNATURE_END);
    bytes[TRANSITION_SIGNATURE..TRANSITION_SIGNATURE+TRIPLE_SIGNATURE_BYTES].copy_from_slice(&old_root.sign(&input).map_err(|e|e.to_string())?);
    bytes[TRANSITION_SIGNATURE+TRIPLE_SIGNATURE_BYTES..TRANSITION_SIGNATURE_END].copy_from_slice(&new_root.sign(&input).map_err(|e|e.to_string())?);
    verify_root_transition(&bytes,previous,next,now)?;Ok(bytes)
}
