//! Canonical enrolled RTX author wire. Public keys are claims until an
//! independently installed issuer and the current author registry admit them.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use crate::ReflectionSummaryBundle;

pub const AUTHOR_PURPOSE: &str = "annex-rtx-author";
pub const AUTHOR_SUITE: &str = "ed25519+ml-dsa87";
pub const MAX_AUTHOR_ENVELOPE_BYTES: usize = 98_304;
pub const MAX_AUTHOR_REGISTRATION_BYTES: usize = 262_144;
const MAX_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorPublicKeys { pub ed25519_pub_hex: String, pub ml_dsa87_pub_hex: String }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorSignatures { pub signature_hex: String, pub ml_dsa87_signature_hex: String }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorContext {
    pub server_identity: String, pub source_server: String, pub tenant: String, pub audience: String,
    pub trust_epoch: u64, pub issuer_key_id: String, pub authority_checkpoint_sha256: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorRegistration {
    pub version: u8, pub operation: String, pub context: AuthorContext, pub subject: String,
    pub generation: u64, pub previous_enrollment_sha256: Option<String>,
    pub previous_floor_sha256: Option<String>,
    pub public_keys: AuthorPublicKeys, pub device_certificate_sha256: String,
    pub device_certificate: Value, pub handshake_json: String, pub nonce: String,
    pub not_before: u64, pub expires_at: u64,
    pub device_signatures: AuthorSignatures, pub author_signatures: AuthorSignatures,
    pub previous_author_signatures: Option<AuthorSignatures>, pub recovery_signature_hex: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorEnrollment {
    pub version: u8, pub suite: String, pub purpose: String, pub status: String, pub context: AuthorContext,
    pub subject: String, pub generation: u64, pub previous_enrollment_sha256: Option<String>,
    pub key_id: String, pub public_keys: AuthorPublicKeys, pub device_certificate_sha256: String,
    pub device_certificate: Value, pub accepted_handshake_ref: String, pub registration_sha256: String,
    pub not_before: u64, pub expires_at: u64, pub signature_hex: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorEnvelope {
    pub version: u8, pub suite: String, pub purpose: String, pub enrollment: AuthorEnrollment,
    pub reasoning_present: bool, pub reasoning_commitment: String, pub signatures: AuthorSignatures,
}
fn hash(bytes: &[u8]) -> String { hex::encode(Sha256::digest(bytes)) }
pub fn canonical_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2 && value.bytes().all(|v| matches!(v, b'0'..=b'9' | b'a'..=b'f'))
}
fn text(value: &str, maximum: usize) -> bool {
    !value.is_empty() && value.len() <= maximum && !value.chars().any(char::is_control)
}
impl AuthorPublicKeys {
    pub fn bytes(&self) -> Result<Vec<u8>, &'static str> {
        if !canonical_hex(&self.ed25519_pub_hex, 32) || !canonical_hex(&self.ml_dsa87_pub_hex, 2592) {
            return Err("invalid author public keys");
        }
        let mut bytes = hex::decode(&self.ed25519_pub_hex).map_err(|_| "invalid author public keys")?;
        bytes.extend(hex::decode(&self.ml_dsa87_pub_hex).map_err(|_| "invalid author public keys")?);
        Ok(bytes)
    }
    pub fn key_id(&self) -> Result<String, &'static str> {
        let mut bytes = b"annex-rtx-author-key-v2\0".to_vec(); bytes.extend(self.bytes()?); Ok(hash(&bytes))
    }
}
impl AuthorSignatures {
    pub fn bytes(&self) -> Result<Vec<u8>, &'static str> {
        if !canonical_hex(&self.signature_hex, 64) || !canonical_hex(&self.ml_dsa87_signature_hex, 4627) {
            return Err("invalid dual author signature");
        }
        let mut bytes = hex::decode(&self.signature_hex).map_err(|_| "invalid dual author signature")?;
        bytes.extend(hex::decode(&self.ml_dsa87_signature_hex).map_err(|_| "invalid dual author signature")?);
        Ok(bytes)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != 4691 { return Err("invalid dual author signature"); }
        Ok(Self { signature_hex: hex::encode(&bytes[..64]), ml_dsa87_signature_hex: hex::encode(&bytes[64..]) })
    }
}
impl AuthorContext {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.server_identity.starts_with("annex-server:") || self.server_identity.len() != 77
            || !canonical_hex(&self.server_identity[13..], 32) || self.audience != self.server_identity
            || !text(&self.tenant, 256) || !text(&self.source_server, 512)
            || self.trust_epoch == 0 || self.trust_epoch > MAX_INTEGER
            || !canonical_hex(&self.issuer_key_id, 32) || !canonical_hex(&self.authority_checkpoint_sha256, 32) {
            return Err("invalid author context");
        }
        Ok(())
    }
    fn value(&self) -> Value {
        json!([self.server_identity, self.source_server, self.tenant, self.audience,
            self.trust_epoch, self.issuer_key_id, self.authority_checkpoint_sha256])
    }
}
impl AuthorRegistration {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.context.validate()?; self.public_keys.bytes()?;
        if self.version != 2 || !matches!(self.operation.as_str(), "issue" | "rotate" | "revoke" | "recover")
            || !canonical_hex(&self.subject, 32) || self.generation == 0 || self.generation > MAX_INTEGER
            || (self.generation == 1 && self.previous_enrollment_sha256.is_some())
            || (self.generation > 1 && self.previous_enrollment_sha256.is_none() && self.operation != "recover")
            || self.previous_enrollment_sha256.as_ref().is_some_and(|v| !canonical_hex(v, 32))
            || self.previous_floor_sha256.as_ref().is_some_and(|v| !canonical_hex(v, 32))
            || (self.operation == "issue" && self.previous_floor_sha256.is_some())
            || (self.operation != "issue" && self.previous_floor_sha256.is_none())
            || !canonical_hex(&self.device_certificate_sha256, 32) || !canonical_hex(&self.nonce, 32)
            || self.handshake_json.is_empty() || self.handshake_json.len() > 65_536
            || self.not_before > MAX_INTEGER || self.expires_at > MAX_INTEGER
            || self.expires_at <= self.not_before || self.expires_at - self.not_before > 86_400
            || serde_json::to_vec(&self.device_certificate).map_err(|_| "invalid device certificate")?.len() > 32_768
            || serde_json::to_vec(self).map_err(|_| "invalid author registration")?.len() > MAX_AUTHOR_REGISTRATION_BYTES {
            return Err("invalid author registration");
        }
        Ok(())
    }
    pub fn possession_bytes(&self) -> Result<Vec<u8>, &'static str> {
        self.validate()?;
        Ok(json!(["annex-rtx-author-possession-v2", 2, AUTHOR_SUITE, AUTHOR_PURPOSE,
            self.operation, self.context.value(), self.subject, self.generation, self.previous_enrollment_sha256,
            self.previous_floor_sha256,
            self.public_keys.ed25519_pub_hex, self.public_keys.ml_dsa87_pub_hex, self.device_certificate_sha256,
            hash(self.handshake_json.as_bytes()), self.nonce, self.not_before, self.expires_at]).to_string().into_bytes())
    }
    pub fn digest(&self) -> Result<String, &'static str> { Ok(hash(&self.possession_bytes()?)) }
    pub fn recovery_bytes(&self) -> Result<Vec<u8>, &'static str> {
        if self.operation != "recover" { return Err("recovery approval requires recovery operation"); }
        Ok(json!(["annex-rtx-author-recovery-v2", 2, AUTHOR_PURPOSE, self.context.value(),
            self.subject, self.generation, self.previous_enrollment_sha256,
            self.previous_floor_sha256, self.digest()?]).to_string().into_bytes())
    }
}
impl AuthorEnrollment {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.context.validate()?;
        if self.version != 2 || self.suite != AUTHOR_SUITE || self.purpose != AUTHOR_PURPOSE
            || !matches!(self.status.as_str(), "active" | "revoked")
            || !canonical_hex(&self.subject, 32) || self.generation == 0 || self.generation > MAX_INTEGER
            || (self.generation == 1 && self.previous_enrollment_sha256.is_some())
            || self.previous_enrollment_sha256.as_ref().is_some_and(|v| !canonical_hex(v, 32))
            || self.public_keys.key_id()? != self.key_id || !canonical_hex(&self.device_certificate_sha256, 32)
            || !canonical_hex(&self.registration_sha256, 32) || !text(&self.accepted_handshake_ref, 128)
            || self.not_before > MAX_INTEGER || self.expires_at > MAX_INTEGER
            || self.expires_at <= self.not_before || self.expires_at - self.not_before > 86_400
            || serde_json::to_vec(&self.device_certificate).map_err(|_| "invalid device certificate")?.len() > 32_768 {
            return Err("invalid author enrollment");
        }
        Ok(())
    }
    pub fn canonical(&self) -> Result<Vec<u8>, &'static str> {
        self.validate()?;
        Ok(json!(["annex-rtx-author-enrollment-v2", self.version, self.suite, self.purpose, self.status,
            self.context.value(), self.subject, self.generation, self.previous_enrollment_sha256,
            self.key_id, self.public_keys.ed25519_pub_hex, self.public_keys.ml_dsa87_pub_hex,
            self.device_certificate_sha256, self.accepted_handshake_ref, self.registration_sha256,
            self.not_before, self.expires_at]).to_string().into_bytes())
    }
    pub fn digest(&self) -> Result<String, &'static str> {
        if !canonical_hex(&self.signature_hex, 4691) { return Err("invalid enrollment signature"); }
        Ok(hash(json!(["annex-rtx-author-enrollment-digest-v2", hash(&self.canonical()?), self.signature_hex]).to_string().as_bytes()))
    }
}
impl AuthorEnvelope {
    pub fn decode(encoded: &str) -> Result<Self, &'static str> {
        if encoded.len() > MAX_AUTHOR_ENVELOPE_BYTES { return Err("author envelope exceeds limit"); }
        let value: Self = serde_json::from_str(encoded).map_err(|_| "post-quantum author enrollment required")?;
        value.enrollment.validate()?; value.enrollment.digest()?; value.signatures.bytes()?;
        if value.version != 2 || value.suite != AUTHOR_SUITE || value.purpose != AUTHOR_PURPOSE
            || !canonical_hex(&value.reasoning_commitment, 32) { return Err("invalid author envelope"); }
        Ok(value)
    }
    pub fn signing_bytes(&self, bundle: &ReflectionSummaryBundle) -> Result<Vec<u8>, &'static str> {
        self.enrollment.validate()?;
        if self.version != 2 || self.suite != AUTHOR_SUITE || self.purpose != AUTHOR_PURPOSE
            || self.enrollment.status != "active"
            || bundle.source_pseudonym != self.enrollment.subject || bundle.source_server != self.enrollment.context.source_server
            || bundle.vrp_handshake_ref != self.enrollment.accepted_handshake_ref
            || bundle.created_at == 0 || bundle.created_at > u128::from(MAX_INTEGER)
            || !canonical_hex(&self.reasoning_commitment, 32) {
            return Err("bundle differs from author enrollment");
        }
        if let Some(reasoning) = &bundle.reasoning_chain {
            if !self.reasoning_present || hash(reasoning.as_bytes()) != self.reasoning_commitment {
                return Err("bundle reasoning differs from author commitment");
            }
        } else if !self.reasoning_present && self.reasoning_commitment != hash(b"") {
            return Err("invalid absent reasoning commitment");
        }
        Ok(json!(["annex-rtx-author-signature-v2", 2, AUTHOR_SUITE, AUTHOR_PURPOSE,
            self.enrollment.digest()?, self.enrollment.context.value(), self.enrollment.subject,
            self.enrollment.key_id, self.enrollment.generation, self.enrollment.context.trust_epoch,
            bundle.bundle_id, bundle.source_pseudonym, bundle.source_server, bundle.created_at.to_string(),
            bundle.vrp_handshake_ref, bundle.summary, bundle.domain_tags, bundle.caveats,
            self.reasoning_present, self.reasoning_commitment]).to_string().into_bytes())
    }
}

