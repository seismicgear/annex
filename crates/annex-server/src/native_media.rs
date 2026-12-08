//! Purpose-bound voice admission for the canonical native media provider.
//!
//! The server selects the channel, roster, session and current ownership before
//! a browser signs a fresh leaf. No offer installs an issuer or a device key.
use crate::{AppState,device_authority::{self,MediaLeafScope,MediaLeafDelegation},
    device_certificates::{self,DeviceCertificate,VerifiedDeviceOwnership}};
use annex_identity::PlatformIdentity;
use annex_pq::signatures::{DualPublic,DualSigner};
use anyhow::{anyhow,bail,Context,Result};
use protected_webrtc::security::{authority::{AuthorityError,AuthorityProvider,ClassicalAlgorithm,
    ExternalPeerAuthority,ExternalPeerEnrollment,ExternalPeerSigner,KeyIdentifiers,PeerAuthenticator,
    PeerIdentity,PeerRecord,PeerRole,PublicSigningKeys,SessionExpectation},record_transport::{RecordIdentity,RecordSourceFence}};
use rand::RngCore;
use rusqlite::Connection;
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha512};
use std::{cell::RefCell,collections::BTreeMap,sync::{Arc,Mutex,OnceLock,Weak},time::{SystemTime,UNIX_EPOCH}};

thread_local!{static POLICY_LEASES:RefCell<Vec<usize>>=const{RefCell::new(Vec::new())};}
struct PolicyLease(usize);
impl Drop for PolicyLease{fn drop(&mut self){POLICY_LEASES.with(|leases|{let mut leases=leases.borrow_mut();if let Some(index)=leases.iter().rposition(|value|*value==self.0){leases.remove(index);}});}}

pub const MAX_NATIVE_VOICE_SIGNAL_BYTES:usize=120*1024;
const PREPARATION_SECONDS:u64=30;
const LEAF_SECONDS:u64=300;
fn now()->Result<u64>{Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())}
fn bytes<const N:usize>(value:&str)->Result<[u8;N]>{
    if value.len()!=N*2||!value.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){bail!("noncanonical native media bytes");}
    hex::decode(value)?.try_into().map_err(|_|anyhow!("native media byte length"))
}
fn scope_fields(scope:&MediaLeafScope)->serde_json::Value{serde_json::json!([
    scope.server_identity,scope.transport,scope.channel_id,scope.session_id,scope.tenant,scope.audience,
    scope.subject,scope.role,scope.device_certificate_sha256,scope.roster_sha512,scope.media_manifest_sha512,
    scope.payload_epoch,scope.trust_epoch,scope.not_before,scope.expires_at])}

#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeVoiceContext {
    pub schema:String,pub scope:MediaLeafScope,pub issuer_key_id:String,
    pub authority_checkpoint_sha256:String,pub preparation_expires_at:u64,pub signature_hex:String,
}
pub fn context_bytes(context:&NativeVoiceContext)->Vec<u8>{
    serde_json::json!(["annex-native-voice-context-v1",1,scope_fields(&context.scope),
        context.issuer_key_id,context.authority_checkpoint_sha256,context.preparation_expires_at]).to_string().into_bytes()
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeMediaPossession {pub device_signature_hex:String,pub leaf_signature_hex:String}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeMediaOffer {
    pub schema:String,pub context:NativeVoiceContext,pub public_hex:String,
    pub possession:NativeMediaPossession,pub dtls_certificate_sha256:String,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeMediaAnswer {
    pub schema:String,pub client_leaf:MediaLeafDelegation,pub server_leaf:MediaLeafDelegation,
    pub client_dtls_sha256:String,pub server_dtls_sha256:String,pub server_certificate_der_hex:String,
}
struct Prepared {
    state:Weak<AppState>,identity:PlatformIdentity,ownership:Arc<VerifiedDeviceOwnership>,
    context:NativeVoiceContext,
}
static PREPARED:OnceLock<Mutex<BTreeMap<String,Prepared>>>=OnceLock::new();
fn pending()->&'static Mutex<BTreeMap<String,Prepared>>{PREPARED.get_or_init(||Mutex::new(BTreeMap::new()))}

/// The roster is the existing channel membership, in a fixed server-selected
/// order. It is a digest in the signaling context; individual IDs remain in
/// their existing channel and authenticated media attribution boundaries.
fn roster(conn:&Connection,state:&AppState,channel:&str)->Result<[u8;64]>{
    let mut stmt=conn.prepare("SELECT pseudonym_id,role FROM channel_members WHERE server_id=?1 AND channel_id=?2 ORDER BY pseudonym_id COLLATE BINARY LIMIT 10001")?;
    let entries=stmt.query_map(rusqlite::params![state.server_id,channel],|row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if entries.is_empty()||entries.len()>10000||entries.iter().any(|(pid,role)|pid.is_empty()||pid.len()>256||role.len()>64){bail!("native media roster bounds");}
    let authority=device_authority::current(state)?;
    let canonical=serde_json::json!(["annex-native-voice-roster-v1",authority.server_identity(),channel,entries]).to_string();
    Ok(Sha512::digest(canonical.as_bytes()).into())
}
fn membership(conn:&Connection,state:&AppState,identity:&PlatformIdentity,channel:&str,expected_roster:Option<&str>)->Result<()> {
    with_membership(conn,state,identity,channel,expected_roster,||Ok(()))
}
fn with_membership<T>(conn:&Connection,state:&AppState,identity:&PlatformIdentity,channel:&str,expected_roster:Option<&str>,effect:impl FnOnce()->Result<T>)->Result<T>{
    state.voice_service.with_runtime_current(||{
        if state.shutdown.is_cancelled(){bail!("native voice is stopped");}
        let key=state as *const AppState as usize;
        let nested=POLICY_LEASES.with(|leases|leases.borrow().contains(&key));
        let policy=if nested{None}else{Some(state.policy.read().map_err(|_|anyhow!("voice policy unavailable"))?)};
        if policy.as_ref().is_some_and(|policy|!policy.voice_enabled){bail!("voice policy is disabled");}
        let _lease=if nested{None}else{POLICY_LEASES.with(|leases|leases.borrow_mut().push(key));Some(PolicyLease(key))};
    let current=annex_identity::get_platform_identity(conn,state.server_id,&identity.pseudonym_id)?;
    if !current.active||!current.can_voice||current.token_epoch!=identity.token_epoch{bail!("voice identity was revoked");}
    if !annex_channels::is_member(conn,state.server_id,channel,&identity.pseudonym_id)?{bail!("voice channel membership was revoked");}
    let selected=annex_channels::get_channel(conn,channel)?;
    if selected.server_id!=state.server_id||!matches!(selected.channel_type,annex_types::ChannelType::Voice|annex_types::ChannelType::Hybrid){bail!("channel does not admit voice");}
    crate::services::agent_policy::check_agent_action(conn,state.server_id,&identity.pseudonym_id,crate::services::agent_policy::AgentAction::VoiceMedia)
        .map_err(|_|anyhow!("agent voice policy refused"))?;
    if let Some(expected)=expected_roster{if hex::encode(roster(conn,state,channel)?)!=expected{bail!("voice roster changed; a fresh media session is required");}}
        let value=effect()?;
        if state.shutdown.is_cancelled(){bail!("native voice stopped during effect");}
        Ok(value)
    })?
}

/// Called only after the existing authenticated WS join-grant gate. Proof work
/// happens once before entering the current device/SQLite effect lease.
pub fn prepare_voice(state:Arc<AppState>,identity:PlatformIdentity,channel:String,certificate:DeviceCertificate)->Result<NativeVoiceContext>{
    if channel.is_empty()||channel.len()>128||certificate.pseudonym_id!=identity.pseudonym_id{bail!("native voice device or channel differs");}
    let ownership=Arc::new(device_certificates::admit_device_ownership(&state,&certificate)?);
    let authority=device_authority::current(&state)?;
    let context=authority.with_current(|lease|ownership.with_current(&state,|conn|{
        lease.require_purpose("annex-native-media")?;membership(conn,&state,&identity,&channel,None)?;
        let time=now()?;let expires=time.saturating_add(LEAF_SECONDS).min(lease.checkpoint().expires_at);
        if expires<=time.saturating_add(60){bail!("native media authority requires renewal");}
        let mut session=[0u8;32];rand::thread_rng().fill_bytes(&mut session);
        let scope=MediaLeafScope{server_identity:lease.server_identity().into(),transport:"voice".into(),channel_id:Some(channel.clone()),
            session_id:hex::encode(session),tenant:lease.checkpoint().tenant.clone(),audience:"annex-native-media/voice".into(),
            subject:identity.pseudonym_id.clone(),role:"client".into(),device_certificate_sha256:Some(ownership.certificate_sha256().into()),
            roster_sha512:hex::encode(roster(conn,&state,&channel)?),media_manifest_sha512:hex::encode(annex_voice::native_frame::plan()?.digest()),
            payload_epoch:state.voice_service.reserve_generation()?,trust_epoch:lease.epoch(),not_before:time,expires_at:expires};
        let mut context=NativeVoiceContext{schema:"annex-native-voice-context-v1".into(),scope,issuer_key_id:lease.checkpoint().issuer_key_id.clone(),
            authority_checkpoint_sha256:device_authority::checkpoint_digest(lease.checkpoint()),preparation_expires_at:time+PREPARATION_SECONDS,signature_hex:String::new()};
        context.signature_hex=hex::encode(lease.sign_for("annex-native-media",&context_bytes(&context))?);Ok(context)
    }))?;
    let mut retained=pending().lock().map_err(|_|anyhow!("voice preparation unavailable"))?;
    let time=now()?;retained.retain(|_,value|value.context.preparation_expires_at>time&&value.state.strong_count()>0);
    retained.retain(|_,value|!(Weak::ptr_eq(&value.state,&Arc::downgrade(&state))&&value.identity.pseudonym_id==identity.pseudonym_id&&value.context.scope.channel_id.as_deref()==Some(&channel)));
    if retained.len()>=256{bail!("native voice preparation capacity");}
    retained.insert(context.scope.session_id.clone(),Prepared{state:Arc::downgrade(&state),identity,ownership,context:context.clone()});Ok(context)
}

struct LeafSigner(DualSigner);
impl ExternalPeerSigner for LeafSigner{
    fn sign(&self,statement:&[u8])->std::result::Result<(Vec<u8>,Vec<u8>),AuthorityError>{
        let signature=self.0.sign(statement).map_err(|_|AuthorityError::Custody)?;
        Ok((signature[..64].to_vec(),signature[64..].to_vec()))
    }
}
fn record(leaf:&MediaLeafDelegation)->Result<PeerRecord>{
    let public=DualPublic::from_bytes(&bytes::<2624>(&leaf.leaf_public_hex)?)?;
    let(ed,ml)=public.spki_der_components()?;
    Ok(PeerRecord{identity:PeerIdentity{issuer:leaf.issuer_key_id.clone(),subject:leaf.scope.subject.clone()},
        key_ids:KeyIdentifiers{classical:format!("{}/ed25519",leaf.leaf_id),ml_dsa_87:format!("{}/ml-dsa-87",leaf.leaf_id)},
        keys:PublicSigningKeys{classical_algorithm:ClassicalAlgorithm::Ed25519,classical_spki_der:ed,ml_dsa_87_spki_der:ml},
        not_before:leaf.scope.not_before,not_after:leaf.scope.expires_at})
}
struct VoiceAuthority {
    state:Weak<AppState>,identity:PlatformIdentity,ownership:Arc<VerifiedDeviceOwnership>,client_leaf:MediaLeafDelegation,
    server_leaf:MediaLeafDelegation,client:PeerRecord,server:PeerRecord,expected:SessionExpectation,signer:LeafSigner,
}
impl ExternalPeerAuthority for VoiceAuthority {
    fn with_current(&self,expected:&SessionExpectation,role:PeerRole,effect:&mut dyn FnMut(&ExternalPeerEnrollment<'_>)->std::result::Result<(),AuthorityError>)->std::result::Result<(),AuthorityError>{
        if role!=PeerRole::Server||expected!=&self.expected{return Err(AuthorityError::WrongContext);}
        let state=self.state.upgrade().ok_or(AuthorityError::Custody)?;let mut outcome=None;
        device_authority::with_media_leaf(&state,&self.server_leaf,None,||{
            device_authority::with_media_leaf_connection(&state,&self.client_leaf,&self.ownership,|conn|{
                with_membership(conn,&state,&self.identity,self.client_leaf.scope.channel_id.as_deref().context("voice channel missing")?,Some(&self.client_leaf.scope.roster_sha512),||{
                    outcome=Some(effect(&ExternalPeerEnrollment{client:&self.client,server:&self.server,issued_at:self.client_leaf.scope.not_before,
                        expires_at:self.client_leaf.scope.expires_at.min(self.server_leaf.scope.expires_at),local_signer:&self.signer}));Ok(())
                })
            })
        }).map_err(|_|AuthorityError::Revoked)?;
        outcome.ok_or(AuthorityError::Custody)?
    }
}

pub struct AdmittedNativeVoice {pub answer:NativeMediaAnswer,pub admission:Arc<annex_voice::service::VoiceMediaAdmission>}
pub fn admit_voice(state:Arc<AppState>,identity:&PlatformIdentity,channel:&str,offer:NativeMediaOffer)->Result<AdmittedNativeVoice>{
    if serde_json::to_vec(&offer)?.len()>MAX_NATIVE_VOICE_SIGNAL_BYTES||offer.schema!="annex-native-media-offer-v1"{bail!("native voice offer bounds or version");}
    let prepared=pending().lock().map_err(|_|anyhow!("voice preparation unavailable"))?.remove(&offer.context.scope.session_id).context("native voice preparation missing or already consumed")?;
    if prepared.context.preparation_expires_at<=now()?||!Weak::ptr_eq(&prepared.state,&Arc::downgrade(&state))||prepared.identity!=*identity
        ||prepared.context.scope.channel_id.as_deref()!=Some(channel)||serde_json::to_vec(&prepared.context)?!=serde_json::to_vec(&offer.context)?{
        bail!("native voice offer differs from its current authenticated preparation");
    }
    let peer_fingerprint=bytes::<32>(&offer.dtls_certificate_sha256)?;
    if peer_fingerprint==[0;32]{bail!("native voice fingerprint absent");}
    let public=bytes::<2624>(&offer.public_hex)?;let leaf_possession=bytes::<4691>(&offer.possession.leaf_signature_hex)?;
    let device_possession=bytes::<4691>(&offer.possession.device_signature_hex)?;
    let local=DualSigner::generate()?;let local_public=local.public().to_bytes();
    let mut server_scope=prepared.context.scope.clone();server_scope.subject=server_scope.server_identity.clone();server_scope.role="server".into();server_scope.device_certificate_sha256=None;
    let local_possession=local.sign(&device_authority::media_leaf_request_bytes(&server_scope,&local_public)?)?;
    let client_leaf=device_authority::issue_media_leaf_verified(&state,prepared.context.scope.clone(),&public,&leaf_possession,Some((&prepared.ownership,&device_possession)))?;
    let server_leaf=device_authority::issue_media_leaf_verified(&state,server_scope,&local_public,&local_possession,None)?;
    let client=record(&client_leaf)?;let server=record(&server_leaf)?;
    let expected=SessionExpectation{session_id:bytes(&client_leaf.scope.session_id)?,tenant:client_leaf.scope.tenant.clone(),audience:client_leaf.scope.audience.clone(),
        roster_sha512:bytes(&client_leaf.scope.roster_sha512)?,media_manifest_sha512:bytes(&client_leaf.scope.media_manifest_sha512)?,
        client:client.identity.clone(),server:server.identity.clone(),payload_epoch:client_leaf.scope.payload_epoch,trust_epoch:client_leaf.scope.trust_epoch};
    let native_identity=RecordIdentity::generate()?;
    let answer=NativeMediaAnswer{schema:"annex-native-media-answer-v1".into(),client_dtls_sha256:hex::encode(peer_fingerprint),server_dtls_sha256:hex::encode(native_identity.fingerprint()),
        server_certificate_der_hex:hex::encode(native_identity.certificate_der()),client_leaf:client_leaf.clone(),server_leaf:server_leaf.clone()};
    let enrollment=VoiceAuthority{state:Arc::downgrade(&state),identity:identity.clone(),ownership:prepared.ownership,client_leaf,server_leaf,client,server,expected:expected.clone(),signer:LeafSigner(local)};
    let authenticator=Arc::new(PeerAuthenticator::from_external(AuthorityProvider::new()?,Arc::new(enrollment),expected,PeerRole::Server)?);
    let admission=annex_voice::service::VoiceMediaAdmission::new(native_identity,peer_fingerprint,authenticator,prepared.context.scope.payload_epoch,prepared.context.scope.expires_at)?;
    Ok(AdmittedNativeVoice{answer,admission})
}

struct AgentAuthority {state:Weak<AppState>,identity:PlatformIdentity,channel:String}
impl RecordSourceFence for AgentAuthority {
    fn with_current(&self,effect:&mut dyn FnMut()->protected_webrtc::error::Result<()>)->protected_webrtc::error::Result<()>{
        let state=self.state.upgrade().ok_or(protected_webrtc::error::Error::ErrDataChannelClosed)?;let mut result=None;
        device_authority::current(&state).and_then(|authority|authority.with_current(|lease|{
            lease.require_purpose("annex-native-media")?;
            device_certificates::with_device_effect_connection(&state,|conn|{
                with_membership(conn,&state,&self.identity,&self.channel,None,||{
                    crate::services::agent_policy::check_agent_action(conn,state.server_id,&self.identity.pseudonym_id,crate::services::agent_policy::AgentAction::VoiceIntent)
                        .map_err(|_|anyhow!("agent speech policy refused"))?;
                    result=Some(effect());Ok(())
                })
            })
        })).map_err(|_|protected_webrtc::error::Error::ErrDataChannelClosed)?;
        result.ok_or(protected_webrtc::error::Error::ErrDataChannelClosed)?
    }
}
pub fn agent_authority(state:&Arc<AppState>,identity:&PlatformIdentity,channel:&str)->Arc<dyn RecordSourceFence>{
    Arc::new(AgentAuthority{state:Arc::downgrade(state),identity:identity.clone(),channel:channel.into()})
}
