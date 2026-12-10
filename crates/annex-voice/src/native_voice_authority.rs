//! Owner-enrolled native telephone peers. No signaling message installs a root.
use super::native_voice::{NativeVoiceAuthority, VoiceResult, refused};
use annex_pq::custody::{AtomicFile, HeldFile};
use protected_webrtc::security::{
    authority::{AuthorityEffectFence, AuthorityError, AuthorityHead, AuthorityProvider,
        AuthorityStore, ClassicalAlgorithm, FileAuthorityCustody, KeyIdentifiers,
        PeerAuthenticator, PeerIdentity, PeerRole, PeerSigner, SessionExpectation,
        SignerCustodyScope, TrustedRoots, open_owner_custody_file},
    payload::{MediaProtection, MediaProtectionEntry, MediaProtectionPlan, MediaSender},
};
use serde::Deserialize;
use std::{collections::BTreeSet,path::PathBuf,sync::{Arc,Mutex,OnceLock,atomic::{AtomicBool,Ordering}},
    time::{SystemTime,UNIX_EPOCH}};
use zeroize::Zeroizing;

#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct PublicFile { path:PathBuf,sha512:String }
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct SecretFile { path:PathBuf,sha256:String }
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Identity { issuer:String,subject:String }
impl Identity {fn native(&self)->PeerIdentity{PeerIdentity{issuer:self.issuer.clone(),subject:self.subject.clone()}}}
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct KeyIds { classical:String,mlDsa87:String }
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct MinimumHead { epoch:u64,stateSha512:String }
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Signer {
    identity:Identity,keyIds:KeyIds,classicalAlgorithm:String,
    capsule:SecretFile,unlock:SecretFile,
}
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Media {
    sender:String,streamId:String,trackId:String,ssrc:u32,codec:String,mode:String,
}
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Session {
    scopeSha512:String,sessionId:String,tenant:String,audience:String,rosterSha512:String,
    client:Identity,server:Identity,payloadEpoch:u64,trustEpoch:u64,localRole:String,
    notBefore:u64,expiresAt:u64,media:Vec<Media>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Configuration {
    schema:String,version:u8,publicationLockFile:PathBuf,roots:PublicFile,
    anchorFile:PathBuf,journalFile:PathBuf,minimumHead:MinimumHead,signer:Signer,
    rtcConfiguration:serde_json::Value,sessions:Vec<Session>,
}
pub(super) fn fixed_bytes<const N:usize>(s:&str)->VoiceResult<[u8;N]> {
    if s.len()!=N*2||!s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(refused());}
    let bytes: [u8;N]=hex::decode(s).map_err(|_|refused())?.try_into().map_err(|_|refused())?;
    if bytes.iter().all(|v|*v==0){return Err(refused());} Ok(bytes)
}
fn now()->VoiceResult<u64>{SystemTime::now().duration_since(UNIX_EPOCH).map(|v|v.as_secs()).map_err(|_|refused())}
struct CustodyIdentity {path:PathBuf,file:std::fs::File,metadata:std::fs::Metadata}
impl CustodyIdentity {
    fn new(path:PathBuf,file:std::fs::File)->VoiceResult<Self>{
        let metadata=file.metadata().map_err(|_|refused())?;
        let value=Self{path,file,metadata};value.check().map_err(|_|refused())?;Ok(value)
    }
    #[cfg(unix)]
    fn check(&self)->Result<(),annex_pq::Error>{
        use std::os::unix::fs::MetadataExt;
        let selected=open_owner_custody_file(&self.path,false,false).map_err(|_|annex_pq::Error::new("voice authority retired"))?;
        for current in [self.file.metadata()?,selected.metadata()?]{
            if current.dev()!=self.metadata.dev()||current.ino()!=self.metadata.ino()
                ||current.len()!=self.metadata.len()||current.mtime()!=self.metadata.mtime()
                ||current.mtime_nsec()!=self.metadata.mtime_nsec()||current.ctime()!=self.metadata.ctime()
                ||current.ctime_nsec()!=self.metadata.ctime_nsec()||current.nlink()!=self.metadata.nlink(){
                return Err(annex_pq::Error::new("voice authority retired"));
            }
        }Ok(())
    }
    #[cfg(not(unix))]
    fn check(&self)->Result<(),annex_pq::Error>{Err(annex_pq::Error::new("native voice authority custody unavailable"))}
}
struct Fence {
    parent:Arc<dyn NativeVoiceAuthority>,config:AtomicFile,hash:[u8;32],
    resources:Vec<HeldFile>,authority_files:Vec<CustodyIdentity>,not_before:u64,expires_at:u64,stopped:AtomicBool,
}
impl AuthorityEffectFence for Fence {
    fn with_effect(&self,effect:&mut dyn FnMut())->Result<(),AuthorityError>{
        if self.stopped.load(Ordering::Acquire){return Err(AuthorityError::Revoked);}
        let mut outcome=Err(AuthorityError::Custody);
        self.parent.with_current(&mut||{
            outcome=(||{
                let time=now().map_err(|_|AuthorityError::Custody)?;
                if time<self.not_before||time>=self.expires_at{return Err(AuthorityError::Expired);}
                self.config.with_current(Some(&self.hash),|_|{
                    for resource in &self.resources{resource.check()?;}
                    for resource in &self.authority_files{resource.check()?;}
                    if self.stopped.load(Ordering::Acquire){return Err(annex_pq::Error::new("voice_retired"));}
                    effect(); Ok(())
                }).map_err(|_|AuthorityError::Custody)?;
                Ok(())
            })();
        }).map_err(|_|AuthorityError::Revoked)?;
        if outcome.is_err(){self.stopped.store(true,Ordering::Release);}
        outcome
    }
}
pub(super) struct Enrollment {
    pub authenticator:Arc<PeerAuthenticator>,
    pub plan:MediaProtectionPlan,
    pub local:MediaSender,
    pub expires_at:u64,
    pub configuration:serde_json::Value,
    fence:Arc<Fence>,
}
impl Enrollment {
    pub fn current(&self)->VoiceResult<()>{self.authenticator.check().map_err(|_|refused())}
    pub fn stop(&self){self.fence.stopped.store(true,Ordering::Release);}
    pub fn open(scope:[u8;64],parent:Arc<dyn NativeVoiceAuthority>)->VoiceResult<Self>{
        let path=std::env::var_os("ANNEX_VOICE_PEER_CONFIG").map(PathBuf::from).ok_or_else(refused)?;
        let hash=fixed_bytes::<32>(&std::env::var("ANNEX_VOICE_PEER_CONFIG_SHA256").map_err(|_|refused())?)?;
        let initial=HeldFile::open(&path,256*1024,false).map_err(|_|refused())?;
        if initial.sha256().map_err(|_|refused())?!=hash{return Err(refused());}
        let parsed:Configuration=serde_json::from_slice(&initial.bytes().map_err(|_|refused())?).map_err(|_|refused())?;
        if parsed.schema!="annex-native-voice-provider-v1"||parsed.version!=1
            ||parsed.sessions.is_empty()||parsed.sessions.len()>2||parsed.minimumHead.epoch==0
            ||parsed.signer.classicalAlgorithm!="Ed25519"{return Err(refused());}
        let mut paths=BTreeSet::new();
        for p in [&path,&parsed.publicationLockFile,&parsed.roots.path,&parsed.anchorFile,
            &parsed.journalFile,&parsed.signer.capsule.path,&parsed.signer.unlock.path]{
            if !p.is_absolute()||!paths.insert(p.clone()){return Err(refused());}
        }
        let config=AtomicFile::open(&path,&parsed.publicationLockFile,256*1024).map_err(|_|refused())?;
        let held=config.lease(Some(&hash)).map_err(|_|refused())?;
        if held.bytes()!=&*initial.bytes().map_err(|_|refused())?{return Err(refused());}
        let time=now()?;
        let mut sessions=parsed.sessions.iter().filter(|s|fixed_bytes::<64>(&s.scopeSha512).ok()==Some(scope)
            &&s.notBefore<=time&&time<s.expiresAt);
        let session=sessions.next().ok_or_else(refused)?.clone();
        if sessions.next().is_some()||session.expiresAt-time>3600||session.payloadEpoch==0
            ||session.trustEpoch<parsed.minimumHead.epoch||session.audience!="tablerock:voice-media"
            ||session.media.is_empty()||session.media.len()>6 {return Err(refused());}
        let role=match session.localRole.as_str(){"client"=>PeerRole::Client,"server"=>PeerRole::Server,_=>return Err(refused())};
        let local=if role==PeerRole::Client{MediaSender::Client}else{MediaSender::Server};
        let entries=session.media.iter().map(|m|Ok(MediaProtectionEntry{
            sender:match m.sender.as_str(){"client"=>MediaSender::Client,"server"=>MediaSender::Server,_=>return Err(refused())},
            stream_id:m.streamId.clone(),track_id:m.trackId.clone(),ssrc:m.ssrc,
            codec:m.codec.clone(),mode:match m.mode.as_str(){"rtp-payload"=>MediaProtection::RtpPayload,_=>return Err(refused())},
        })).collect::<VoiceResult<Vec<_>>>()?;
        if entries.iter().any(|m|m.ssrc==0||!matches!(m.codec.as_str(),"audio/opus"|"audio/pcmu"|"audio/telephone-event")){return Err(refused());}
        let plan=MediaProtectionPlan::new(entries).map_err(|_|refused())?;
        let expected=SessionExpectation{session_id:fixed_bytes(&session.sessionId)?,
            tenant:session.tenant.clone(),audience:session.audience.clone(),roster_sha512:fixed_bytes(&session.rosterSha512)?,
            media_manifest_sha512:plan.digest(),client:session.client.native(),server:session.server.native(),
            payload_epoch:session.payloadEpoch,trust_epoch:session.trustEpoch};
        let provider=AuthorityProvider::new().map_err(|_|refused())?;
        let roots_file=HeldFile::open(&parsed.roots.path,1024*1024,false).map_err(|_|refused())?;
        let roots=TrustedRoots::from_pinned_bytes(&roots_file.bytes().map_err(|_|refused())?,
            &fixed_bytes(&parsed.roots.sha512)?).map_err(|_|refused())?;
        let anchor=open_owner_custody_file(&parsed.anchorFile,false,false).map_err(|_|refused())?;
        let journal=open_owner_custody_file(&parsed.journalFile,false,false).map_err(|_|refused())?;
        if anchor.metadata().map_err(|_|refused())?.len()==0||journal.metadata().map_err(|_|refused())?.len()==0{return Err(refused());}
        let anchor_identity=CustodyIdentity::new(parsed.anchorFile.clone(),anchor.try_clone().map_err(|_|refused())?)?;
        let journal_identity=CustodyIdentity::new(parsed.journalFile.clone(),journal.try_clone().map_err(|_|refused())?)?;
        let custody=FileAuthorityCustody::new(anchor,journal,AuthorityHead{epoch:parsed.minimumHead.epoch,
            state_sha512:fixed_bytes(&parsed.minimumHead.stateSha512)?}).map_err(|_|refused())?;
        let store=AuthorityStore::open(provider.clone(),roots,Arc::new(custody)).map_err(|_|refused())?;
        let capsule=HeldFile::open(&parsed.signer.capsule.path,256*1024,true).map_err(|_|refused())?;
        let unlock=HeldFile::open(&parsed.signer.unlock.path,32,true).map_err(|_|refused())?;
        if capsule.sha256().map_err(|_|refused())?!=fixed_bytes(&parsed.signer.capsule.sha256)?
            ||unlock.sha256().map_err(|_|refused())?!=fixed_bytes(&parsed.signer.unlock.sha256)?||unlock.len()!=32{return Err(refused());}
        let unlock_bytes=unlock.bytes().map_err(|_|refused())?;
        let unlock_key=Zeroizing::new(<[u8;32]>::try_from(unlock_bytes.as_slice()).map_err(|_|refused())?);
        let signer=PeerSigner::open_sealed(provider,parsed.signer.identity.native(),
            KeyIdentifiers{classical:parsed.signer.keyIds.classical.clone(),ml_dsa_87:parsed.signer.keyIds.mlDsa87.clone()},
            ClassicalAlgorithm::Ed25519,&SignerCustodyScope{tenant:session.tenant,audience:session.audience,
                trust_epoch:session.trustEpoch},&capsule.bytes().map_err(|_|refused())?,&unlock_key).map_err(|_|refused())?;
        held.check().map_err(|_|refused())?;drop(held);
        let fence=Arc::new(Fence{parent,config,hash,resources:vec![roots_file,capsule,unlock],authority_files:vec![anchor_identity,journal_identity],
            not_before:session.notBefore,expires_at:session.expiresAt,stopped:AtomicBool::new(false)});
        let authenticator=Arc::new(PeerAuthenticator::new(store,signer,expected,role).map_err(|_|refused())?
            .with_external_fence(fence.clone()).map_err(|_|refused())?);
        // Reusing one independently selected session for concurrent peers is
        // forbidden. The owner must publish a fresh session/epoch for another.
        static USED:OnceLock<Mutex<BTreeSet<[u8;32]>>>=OnceLock::new();
        let mut used=USED.get_or_init(||Mutex::new(BTreeSet::new())).lock().map_err(|_|refused())?;
        if used.len()>=4096||!used.insert(authenticator.expected().session_id){return Err(refused());}
        Ok(Self{authenticator,plan,local,expires_at:session.expiresAt,
            configuration:parsed.rtcConfiguration,fence})
    }
}
