//! Current independently enrolled application signatures; carrier TLS alone is insufficient.
use crate::{device_authority::{self,DeviceCheckpoint,checkpoint_digest,decode_hex},device_authority_peer,AppState};
use annex_pq::signatures::DualPublic;
use anyhow::{bail,Context,Result};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha512};

pub const MAX_PAYLOAD:usize=32*1024*1024;
pub const MAX_TOKEN:usize=16*1024;
const SUITE:&str="ed25519+ml-dsa87";
#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityToken {
    pub version:u8,pub suite:String,pub issuer:String,pub tenant:String,pub audience:String,pub purpose:String,
    pub trust_epoch:u64,pub key_id:String,pub checkpoint_sha256:String,pub payload_sha512:String,pub payload_bytes:usize,pub signature_hex:String,
}
impl AuthorityToken {
    pub fn canonical(&self)->Vec<u8>{
        serde_json::json!(["annex-native-authority-v3",3,self.suite,self.issuer,self.tenant,self.audience,self.purpose,
            self.trust_epoch,self.key_id,self.checkpoint_sha256,self.payload_sha512,self.payload_bytes]).to_string().into_bytes()
    }
}
pub fn parse_token(token:&str)->Result<AuthorityToken>{
    if token.len()>MAX_TOKEN{bail!("native authority token exceeds its bound");}
    let value:AuthorityToken=serde_json::from_str(token)?;
    if value.version!=3||value.suite!=SUITE||value.audience!=value.purpose||value.trust_epoch==0
        ||value.trust_epoch>9_007_199_254_740_991||value.payload_bytes>MAX_PAYLOAD
        ||!device_authority::PURPOSES.contains(&value.purpose.as_str()){bail!("native authority token scope is invalid");}
    decode_hex(&value.key_id,32)?;decode_hex(&value.checkpoint_sha256,32)?;decode_hex(&value.payload_sha512,64)?;decode_hex(&value.signature_hex,4691)?;
    Ok(value)
}
fn payload(value:&AuthorityToken,issuer:&str,purpose:&str,bytes:&[u8])->Result<()>{
    if bytes.len()>MAX_PAYLOAD||value.issuer!=issuer||value.purpose!=purpose||value.audience!=purpose
        ||value.payload_bytes!=bytes.len()||value.payload_sha512!=hex::encode(Sha512::digest(bytes)){bail!("native authority payload binding mismatch");}Ok(())
}
fn issuer(value:&AuthorityToken,checkpoint:&DeviceCheckpoint)->Result<()>{
    if value.issuer!=checkpoint.server_identity||value.tenant!=checkpoint.tenant||value.trust_epoch!=checkpoint.trust_epoch
        ||value.key_id!=checkpoint.issuer_key_id||value.checkpoint_sha256!=checkpoint_digest(checkpoint)
        ||!checkpoint.authorized_purposes.iter().any(|purpose|purpose==&value.purpose){bail!("native authority token issuer is not enrolled for this purpose");}Ok(())
}
pub fn sign(state:&AppState,purpose:&str,bytes:&[u8])->Result<String>{
    if bytes.len()>MAX_PAYLOAD||!device_authority::PURPOSES.contains(&purpose){bail!("native authority payload or purpose is invalid");}
    device_authority::current(state)?.with_current(|lease|{
        lease.require_purpose(purpose)?;
        let checkpoint=lease.checkpoint();
        let mut token=AuthorityToken{version:3,suite:SUITE.into(),issuer:lease.server_identity().into(),tenant:checkpoint.tenant.clone(),
            audience:purpose.into(),purpose:purpose.into(),trust_epoch:lease.epoch(),key_id:checkpoint.issuer_key_id.clone(),
            checkpoint_sha256:checkpoint_digest(checkpoint),payload_sha512:hex::encode(Sha512::digest(bytes)),
            payload_bytes:bytes.len(),signature_hex:String::new()};
        token.signature_hex=hex::encode(lease.sign_for(purpose,&token.canonical())?);
        let result=serde_json::to_string(&token)?;if result.len()>MAX_TOKEN{bail!("native authority token exceeds its bound");}Ok(result)
    })
}
fn verify_inner(state:&AppState,identity:&str,purpose:&str,bytes:&[u8],signature:&str,current_only:bool)->Result<()>{
    let token=parse_token(signature)?;payload(&token,identity,purpose,bytes)?;
    let local=device_authority::current(state)?;
    if identity==local.server_identity(){
        local.with_current(|lease|{
            lease.require_purpose(purpose)?;
            if current_only&&token.trust_epoch!=lease.epoch()||!lease.checkpoint().accepted_epochs.contains(&token.trust_epoch){
                bail!("native authority issuer epoch is retired");
            }
            let checkpoint=lease.chain().checkpoints.iter().find(|checkpoint|checkpoint.trust_epoch==token.trust_epoch)
                .context("original native issuer checkpoint is not retained")?;
            issuer(&token,checkpoint)?;
            DualPublic::from_bytes(&decode_hex(&checkpoint.issuer_public_hex,2624)?)?.verify(&token.canonical(),&decode_hex(&token.signature_hex,4691)?)?;
            lease.check()
        })
    }else{
        device_authority_peer::for_identity(state,identity,purpose)?.with_current(|lease|{
            let checkpoint=lease.issuer_for(token.trust_epoch,&token.checkpoint_sha256,purpose,current_only)?;
            issuer(&token,checkpoint)?;
            DualPublic::from_bytes(&decode_hex(&checkpoint.issuer_public_hex,2624)?)?.verify(&token.canonical(),&decode_hex(&token.signature_hex,4691)?)?;
            lease.check()
        })
    }
}
pub fn verify(state:&AppState,identity:&str,purpose:&str,bytes:&[u8],signature:&str)->Result<()>{
    verify_inner(state,identity,purpose,bytes,signature,false)
}
pub fn verify_current(state:&AppState,identity:&str,purpose:&str,bytes:&[u8],signature:&str)->Result<()>{
    verify_inner(state,identity,purpose,bytes,signature,true)
}
/// The callback must contain the actual SQLite COMMIT. No guard crosses await.
pub fn with_transaction<T>(state:&AppState,effect:impl FnOnce()->Result<T>)->Result<T>{
    let run=||device_authority_peer::with_transaction(state,||crate::rtx_authority::with_transaction(state,||{
        crate::federation_application::check_active(state)?;
        let result=effect();crate::federation_application::check_active(state)?;result
    }));
    if let Some(host)=annex_federation::host_custody::current_connection(){
        return host.gate().with_current(||Ok(run())).map_err(anyhow::Error::msg)?;
    }
    run()
}
pub fn before_commit(state:&AppState)->Result<()>{
    device_authority_peer::check_transaction()?;
    crate::rtx_authority::before_commit(state)?;
    crate::federation_application::check_active(state)?;
    device_authority::current(state)?.with_current(|lease|lease.check())
}
pub fn before_commit_on(conn:&rusqlite::Connection,state:&AppState)->Result<()>{
    device_authority_peer::check_transaction()?;
    crate::rtx_authority::before_commit(state)?;
    crate::federation_application::check_active_on(state,conn)?;
    device_authority::current(state)?.with_current(|lease|lease.check())
}
/// Preserve the caller's domain error while retaining every independently
/// selected authority lease through the synchronous transaction callback.
pub fn with_transaction_result<T,E>(state:&AppState,effect:impl FnOnce()->std::result::Result<T,E>)->std::result::Result<T,E>
where E:From<anyhow::Error>{
    let mut result=None;
    with_transaction(state,||{result=Some(effect());Ok(())}).map_err(E::from)?;
    result.ok_or_else(||E::from(anyhow::anyhow!("authority transaction callback was not invoked")))?
}

pub(crate) fn verify_historical(state:&AppState,identity:&str,bytes:&[u8],signature:&str,history:&crate::authority_history::HistoricalRecord)->Result<()>{
    history.check_current(state)?;
    if history.authority_identity()!=identity||!history.permits_authority_signature(bytes,signature){bail!("historical authority signature is outside the exact admitted record");}
    let value=parse_token(signature)?;payload(&value,identity,"annex-channel-authority",bytes)?;
    let local=device_authority::current(state)?;
    if local.server_identity()==identity{
        local.with_current(|lease|{
            lease.require_purpose("annex-channel-authority")?;
            let original=lease.chain().checkpoints.iter().find(|checkpoint|checkpoint.trust_epoch==value.trust_epoch)
                .context("historical issuer checkpoint is not retained")?;
            issuer(&value,original)?;
            DualPublic::from_bytes(&decode_hex(&original.issuer_public_hex,2624)?)?.verify(&value.canonical(),&decode_hex(&value.signature_hex,4691)?)?;Ok(())
        })?;
    }else{
        device_authority_peer::for_identity(state,identity,"annex-channel-authority")?.with_current(|lease|{
            let original=lease.chain().checkpoints.iter().find(|checkpoint|checkpoint.trust_epoch==value.trust_epoch)
                .context("historical peer issuer checkpoint is not retained")?;
            issuer(&value,original)?;
            DualPublic::from_bytes(&decode_hex(&original.issuer_public_hex,2624)?)?.verify(&value.canonical(),&decode_hex(&value.signature_hex,4691)?)?;Ok(())
        })?;
    }
    history.check_current(state)
}
