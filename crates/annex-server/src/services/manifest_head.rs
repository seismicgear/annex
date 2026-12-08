//! A short-lived current issuer witness for an exact immutable manifest head.
use crate::{AppState,device_authority as authority,device_authority_peer};
use super::{channel_manifest::ManifestProjection,e2e_service::E2eError};
use serde::{Serialize,Deserialize};
use serde_json::json;
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadWitness {
    pub version:u8,pub purpose:String,pub authority_identity:String,pub channel_id:String,
    pub head_seq:i64,pub head_hash:String,pub genesis_hash:String,pub trust_epoch:u64,
    pub issuer_key_id:String,pub checkpoint_sha256:String,pub issued_at:u64,pub expires_at:u64,
    pub signature_hex:String,pub ml_dsa87_signature_hex:String,
}
fn failure(error:impl std::fmt::Display)->E2eError{E2eError::Forbidden(error.to_string())}
impl HeadWitness {
    pub fn canonical(&self)->Vec<u8>{json!(["annex-channel-manifest-head-v3",3,self.authority_identity,self.channel_id,
        self.head_seq,self.head_hash,self.genesis_hash,self.trust_epoch,self.issuer_key_id,self.checkpoint_sha256,
        self.issued_at,self.expires_at]).to_string().into_bytes()}
    fn validate(&self,projection:&ManifestProjection)->Result<(),E2eError>{
        let now=authority::now().map_err(failure)?;
        if self.version!=3||self.purpose!="annex-channel-manifest-head"||self.authority_identity!=projection.authority_identity
            ||self.channel_id!=projection.channel_id||self.head_seq<=0||self.head_seq!=projection.head_seq
            ||self.head_hash!=projection.head_hash||self.genesis_hash!=projection.genesis_hash
            ||self.issued_at>now.saturating_add(5)||self.expires_at<=now||self.expires_at<=self.issued_at
            ||self.expires_at>self.issued_at.saturating_add(60){return Err(failure("manifest head witness binding or freshness mismatch"));}
        authority::decode_hex(&self.head_hash,32).map_err(failure)?;
        authority::decode_hex(&self.genesis_hash,32).map_err(failure)?;Ok(())
    }
}
pub fn issue(state:&AppState,projection:&ManifestProjection)->Result<HeadWitness,E2eError>{
    authority::current(state).map_err(failure)?.with_current(|lease|{
        lease.require_purpose("annex-channel-authority")?;
        if lease.server_identity()!=projection.authority_identity||projection.head_seq<=0{anyhow::bail!("only the current channel authority may witness its nonempty head");}
        let issued_at=authority::now()?;let checkpoint=lease.checkpoint();
        let mut witness=HeadWitness{version:3,purpose:"annex-channel-manifest-head".into(),
            authority_identity:projection.authority_identity.clone(),channel_id:projection.channel_id.clone(),
            head_seq:projection.head_seq,head_hash:projection.head_hash.clone(),genesis_hash:projection.genesis_hash.clone(),
            trust_epoch:lease.epoch(),issuer_key_id:checkpoint.issuer_key_id.clone(),checkpoint_sha256:authority::checkpoint_digest(checkpoint),
            issued_at,expires_at:issued_at.saturating_add(60).min(checkpoint.expires_at),signature_hex:String::new(),ml_dsa87_signature_hex:String::new()};
        let signature=lease.sign_for("annex-channel-authority",&witness.canonical())?;
        witness.signature_hex=hex::encode(&signature[..64]);witness.ml_dsa87_signature_hex=hex::encode(&signature[64..]);
        witness.validate(projection).map_err(|e|anyhow::anyhow!(e.to_string()))?;Ok(witness)
    }).map_err(failure)
}
pub fn verify(state:&AppState,projection:&ManifestProjection,witness:&HeadWitness)->Result<(),E2eError>{
    witness.validate(projection)?;
    let mut signature=authority::decode_hex(&witness.signature_hex,64).map_err(failure)?;
    signature.extend(authority::decode_hex(&witness.ml_dsa87_signature_hex,4627).map_err(failure)?);
    let input=witness.canonical();
    let local=authority::current(state).map_err(failure)?;
    if local.server_identity()==witness.authority_identity {
        local.with_current(|lease|{
            lease.require_purpose("annex-channel-authority")?;
            if witness.trust_epoch!=lease.epoch()||witness.issuer_key_id!=lease.checkpoint().issuer_key_id
                ||witness.checkpoint_sha256!=authority::checkpoint_digest(lease.checkpoint())||witness.expires_at>lease.checkpoint().expires_at{
                anyhow::bail!("manifest head witness issuer changed");
            }
            annex_pq::signatures::DualPublic::from_bytes(&lease.public_key_bytes())?.verify(&input,&signature)?;Ok(())
        }).map_err(failure)
    } else {
        device_authority_peer::for_identity(state,&witness.authority_identity,"annex-channel-authority").map_err(failure)?.with_current(|lease|{
            if witness.issuer_key_id!=lease.checkpoint().issuer_key_id||witness.expires_at>lease.checkpoint().expires_at{
                anyhow::bail!("manifest head witness issuer changed");
            }
            lease.verify(witness.trust_epoch,&witness.checkpoint_sha256,"annex-channel-authority",&input,&signature,true)
        }).map_err(failure)
    }
}

