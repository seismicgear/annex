//! Explicit migration-only reconstruction of the immutable former v1 protocol.
//! This module is compiled only by legacy-manifest-migration and has no runtime publication API.
use super::e2e_service::{self as e2e, E2eError};
use self::certificate::{self as device_certificates,DeviceCertificate};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::Arc};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JoinPolicy {
    EligibleSelfJoin,
    ModeratorAdmission,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Member,
    Moderator,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Genesis {
        join_policy: JoinPolicy,
        history_policy: String,
        certificate: DeviceCertificate,
    },
    Join {
        certificate: DeviceCertificate,
    },
    AdmitMember {
        certificate: DeviceCertificate,
    },
    Leave,
    RemoveMember {
        pseudonym_id: String,
    },
    SetRole {
        pseudonym_id: String,
        role: Role,
    },
    AdmitDevice {
        certificate: DeviceCertificate,
    },
    RecoverDevice {
        certificate: DeviceCertificate,
    },
    RevokeDevice {
        device_id: String,
    },
    SetPolicy {
        join_policy: JoinPolicy,
    },
    SetEncryption {
        enabled: bool,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifestEvent {
    pub version: u8,
    pub authority_identity: String,
    pub channel_id: String,
    pub seq: i64,
    pub previous_hash: String,
    pub operation: Operation,
    pub signer_pseudonym_id: String,
    pub signer_device_id: String,
    pub signer_certificate_sha256: String,
    pub event_hash: String,
    pub signature_hex: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestDevice {
    pub device_id: String,
    pub certificate_sha256: String,
    pub certificate: DeviceCertificate,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestMember {
    pub pseudonym_id: String,
    pub role: Role,
    pub devices: Vec<ManifestDevice>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestProjection {
    pub authority_identity: String,
    pub channel_id: String,
    pub head_seq: i64,
    pub head_hash: String,
    pub genesis_hash: String,
    pub join_policy: JoinPolicy,
    pub history_policy: String,
    pub e2e_enabled: bool,
    pub members: Vec<ManifestMember>,
    pub revoked_devices: Vec<(String, String)>,
}
fn bad(message: &str) -> E2eError {
    E2eError::BadRequest(message.into())
}
fn forbidden(message: &str) -> E2eError {
    E2eError::Forbidden(message.into())
}
fn conflict(message: &str) -> E2eError {
    E2eError::Conflict {
        message: message.into(),
        state: None,
    }
}
fn canonical(value: &Value) -> String {
    super::channel_authority::canonical_json(value)
}
fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
pub fn signing_input(event: &SignedManifestEvent) -> Vec<u8> {
    canonical(&json!([
        "annex-channel-manifest-v1",
        event.version,
        event.authority_identity,
        event.channel_id,
        event.seq,
        event.previous_hash,
        event.operation,
        event.signer_pseudonym_id,
        event.signer_device_id,
        event.signer_certificate_sha256
    ]))
    .into_bytes()
}
fn verify_signature(key: &str, signature: &str, input: &[u8]) -> Result<(), E2eError> {
    if !e2e::lower_hex(key)
        || signature.len() != 128
        || signature
            .bytes()
            .any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b))
    {
        return Err(forbidden("invalid member signature encoding"));
    }
    let bytes: [u8; 32] = hex::decode(key)
        .map_err(|_| bad("invalid signing key"))?
        .try_into()
        .map_err(|_| bad("invalid signing key length"))?;
    let key =
        ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| bad("invalid signing key"))?;
    if key.is_weak() {
        return Err(forbidden("weak member signing key"));
    }
    let signature = ed25519_dalek::Signature::from_slice(
        &hex::decode(signature).map_err(|_| bad("invalid signature"))?,
    )
    .map_err(|_| bad("invalid signature"))?;
    key.verify_strict(input, &signature)
        .map_err(|_| forbidden("member signature does not verify"))
}
fn operation_certificate(op: &Operation) -> Option<&DeviceCertificate> {
    match op {
        Operation::Genesis { certificate, .. }
        | Operation::Join { certificate }
        | Operation::AdmitMember { certificate }
        | Operation::AdmitDevice { certificate }
        | Operation::RecoverDevice { certificate } => Some(certificate),
        _ => None,
    }
}
fn device(certificate: &DeviceCertificate) -> ManifestDevice {
    ManifestDevice {
        device_id: certificate.device_id.clone(),
        certificate_sha256: device_certificates::certificate_digest(certificate),
        certificate: certificate.clone(),
    }
}
fn member(certificate: &DeviceCertificate, role: Role) -> ManifestMember {
    ManifestMember {
        pseudonym_id: certificate.pseudonym_id.clone(),
        role,
        devices: vec![device(certificate)],
    }
}
impl ManifestProjection {
    pub fn admitted(&self, pid: &str, device: &str) -> Option<&ManifestDevice> {
        self.members
            .iter()
            .find(|m| m.pseudonym_id == pid)?
            .devices
            .iter()
            .find(|d| d.device_id == device)
    }
    fn moderator(&self, pid: &str) -> bool {
        self.members
            .iter()
            .any(|m| m.pseudonym_id == pid && m.role == Role::Moderator)
    }
    fn normalize(&mut self) {
        self.members
            .sort_by(|a, b| a.pseudonym_id.cmp(&b.pseudonym_id));
        for m in &mut self.members {
            m.devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        }
        self.revoked_devices.sort();
        self.revoked_devices.dedup();
    }
}
/// Independently usable verifier: all authority comes from the previous signed
/// projection, except the explicit first-use genesis trust decision.
pub(super) fn verify_transition(
    previous: Option<&ManifestProjection>,
    event: &SignedManifestEvent,
    vkey: &annex_identity::zk::legacy::VerifyingKey<annex_identity::zk::legacy::Bn254>,
) -> Result<ManifestProjection, E2eError> {
    if event.version != 1
        || event.seq < 1
        || event.seq > e2e::MAX_SAFE_INTEGER
        || event.channel_id.is_empty()
        || event.channel_id.len() > 128
        || event.channel_id.chars().any(char::is_control)
        || !event.authority_identity.starts_with("annex-server:")
        || !e2e::lower_hex(event.authority_identity.trim_start_matches("annex-server:"))
        || !e2e::lower_hex(&event.signer_certificate_sha256)
    {
        return Err(bad("invalid manifest event fields"));
    }
    let input = signing_input(event);
    if input.len() > 256 * 1024 {
        return Err(bad("manifest event exceeds size limit"));
    }
    if event.event_hash != hash(&input) {
        return Err(forbidden("manifest event digest mismatch"));
    }
    if let Some(p) = previous {
        if event.seq != p.head_seq + 1
            || event.previous_hash != p.head_hash
            || event.authority_identity != p.authority_identity
            || event.channel_id != p.channel_id
        {
            return Err(conflict("manifest ancestry changed"));
        }
    } else if event.seq != 1 || !event.previous_hash.is_empty() {
        return Err(conflict("manifest must begin at genesis"));
    }
    if let Some(cert) = operation_certificate(&event.operation) {
        device_certificates::verify_certificate(
            cert,
            &cert.server_identity,
            &cert.pseudonym_id,
            vkey,
        )?;
    }
    let self_cert = match &event.operation {
        Operation::Genesis { certificate, .. }
        | Operation::Join { certificate }
        | Operation::RecoverDevice { certificate } => Some(certificate),
        _ => None,
    };
    let signer = if let Some(cert) = self_cert {
        if cert.pseudonym_id != event.signer_pseudonym_id
            || cert.device_id != event.signer_device_id
        {
            return Err(forbidden("self-authorized operation certificate mismatch"));
        }
        device(cert)
    } else {
        previous
            .and_then(|p| p.admitted(&event.signer_pseudonym_id, &event.signer_device_id))
            .cloned()
            .ok_or_else(|| forbidden("signing device is not admitted by the previous manifest"))?
    };
    if signer.certificate_sha256 != event.signer_certificate_sha256 {
        return Err(forbidden("signing certificate digest mismatch"));
    }
    device_certificates::verify_certificate(
        &signer.certificate,
        &signer.certificate.server_identity,
        &event.signer_pseudonym_id,
        vkey,
    )?;
    verify_signature(
        &signer.certificate.ed25519_pub_hex,
        &event.signature_hex,
        &input,
    )?;
    let pid = &event.signer_pseudonym_id;
    let mut next = if let Some(p) = previous {
        p.clone()
    } else {
        let Operation::Genesis {
            join_policy,
            history_policy,
            certificate,
        } = &event.operation
        else {
            return Err(forbidden("first manifest event must be genesis"));
        };
        if history_policy != "all_members" {
            return Err(bad("unsupported history policy"));
        }
        ManifestProjection {
            authority_identity: event.authority_identity.clone(),
            channel_id: event.channel_id.clone(),
            head_seq: 0,
            head_hash: String::new(),
            genesis_hash: event.event_hash.clone(),
            join_policy: join_policy.clone(),
            history_policy: history_policy.clone(),
            e2e_enabled: true,
            members: vec![member(certificate, Role::Moderator)],
            revoked_devices: vec![],
        }
    };
    if previous.is_some() {
        match &event.operation {
            Operation::Genesis { .. } => {
                return Err(forbidden("manifest genesis cannot be replaced"))
            }
            Operation::Join { certificate } => {
                if next.join_policy != JoinPolicy::EligibleSelfJoin
                    || next.members.iter().any(|m| &m.pseudonym_id == pid)
                {
                    return Err(forbidden("self-join is not permitted by this manifest"));
                }
                let role = if next.members.is_empty() {
                    Role::Moderator
                } else {
                    Role::Member
                };
                next.members.push(member(certificate, role));
            }
            Operation::AdmitMember { certificate } => {
                if !next.moderator(pid)
                    || next
                        .members
                        .iter()
                        .any(|m| m.pseudonym_id == certificate.pseudonym_id)
                {
                    return Err(forbidden(
                        "member admission requires an existing moderator and absent target",
                    ));
                }
                next.members.push(member(certificate, Role::Member));
            }
            Operation::Leave => {
                next.members.retain(|m| &m.pseudonym_id != pid);
            }
            Operation::RemoveMember { pseudonym_id } => {
                if !next.moderator(pid) || pseudonym_id == pid {
                    return Err(forbidden(
                        "use self-leave, or moderator removal of another member",
                    ));
                }
                if !next.members.iter().any(|m| &m.pseudonym_id == pseudonym_id) {
                    return Err(bad("member is absent"));
                }
                next.members.retain(|m| &m.pseudonym_id != pseudonym_id);
            }
            Operation::SetRole { pseudonym_id, role } => {
                if !next.moderator(pid) {
                    return Err(forbidden("only a manifest moderator changes roles"));
                }
                next.members
                    .iter_mut()
                    .find(|m| &m.pseudonym_id == pseudonym_id)
                    .ok_or_else(|| bad("member is absent"))?
                    .role = role.clone();
            }
            Operation::AdmitDevice { certificate } => {
                if &certificate.pseudonym_id != pid {
                    return Err(forbidden(
                        "device admission is restricted to the signing identity",
                    ));
                }
                let m = next
                    .members
                    .iter_mut()
                    .find(|m| &m.pseudonym_id == pid)
                    .ok_or_else(|| forbidden("member is absent"))?;
                if m.devices
                    .iter()
                    .any(|d| d.device_id == certificate.device_id)
                {
                    return Err(conflict("device is already admitted"));
                }
                m.devices.push(device(certificate));
            }
            Operation::RecoverDevice { certificate } => {
                let m = next
                    .members
                    .iter_mut()
                    .find(|m| &m.pseudonym_id == pid)
                    .ok_or_else(|| forbidden("recovery cannot grant channel membership"))?;
                if m.devices
                    .iter()
                    .any(|d| d.device_id == certificate.device_id)
                {
                    return Err(forbidden("recovery must use a fresh unadmitted device"));
                }
                for d in &m.devices {
                    next.revoked_devices
                        .push((pid.clone(), d.device_id.clone()));
                }
                m.devices = vec![device(certificate)];
            }
            Operation::RevokeDevice { device_id } => {
                let m = next
                    .members
                    .iter_mut()
                    .find(|m| &m.pseudonym_id == pid)
                    .ok_or_else(|| forbidden("member is absent"))?;
                if !m.devices.iter().any(|d| &d.device_id == device_id) {
                    return Err(bad("device is absent"));
                }
                m.devices.retain(|d| &d.device_id != device_id);
                next.revoked_devices.push((pid.clone(), device_id.clone()));
            }
            Operation::SetEncryption { enabled } => {
                if !next.moderator(pid) {
                    return Err(forbidden(
                        "only a manifest moderator changes encryption policy",
                    ));
                }
                next.e2e_enabled = *enabled;
            }
            Operation::SetPolicy { join_policy } => {
                if !next.moderator(pid) {
                    return Err(forbidden(
                        "only a manifest moderator changes admission policy",
                    ));
                }
                next.join_policy = join_policy.clone();
            }
        }
    }
    if !next.members.is_empty() && !next.members.iter().any(|m| m.role == Role::Moderator) {
        return Err(forbidden(
            "transfer the moderator role before removing the last moderator",
        ));
    }
    if next.members.is_empty() && next.join_policy == JoinPolicy::ModeratorAdmission {
        return Err(forbidden("change to public admission or appoint another moderator before leaving the final private membership"));
    }
    for m in &next.members {
        if m.devices.len() > 64 {
            return Err(bad("member device limit exceeded"));
        }
        for d in &m.devices {
            if next
                .revoked_devices
                .contains(&(m.pseudonym_id.clone(), d.device_id.clone()))
            {
                return Err(forbidden("a revoked device cannot be readmitted"));
            }
        }
    }
    if next.members.len() > 10000 {
        return Err(bad("manifest member limit exceeded"));
    }
    next.head_seq = event.seq;
    next.head_hash = event.event_hash.clone();
    next.normalize();
    Ok(next)
}

mod certificate {
    
    use annex_identity::zk::legacy as zk;
    use zk::{Bn254,Fr,VerifyingKey};
    use ed25519_dalek::{Signature, VerifyingKey as DeviceVerifyingKey};
    use rusqlite::{params, Connection, OptionalExtension};
    use serde::{Deserialize, Serialize};
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    
    use crate::{
        services::e2e_service::{self, E2eError},
        AppState,
    };
    
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct DeviceCertificate {
        pub version: u8,
        pub server_identity: String,
        pub topic: String,
        pub pseudonym_id: String,
        pub device_id: String,
        pub x25519_pub_hex: String,
        pub ed25519_pub_hex: String,
        pub root_hex: String,
        pub commitment_hex: String,
        pub nullifier_hex: String,
        pub generation: u64,
        pub previous_certificate_sha256: Option<String>,
        pub proof: Value,
        pub public_signals: Vec<String>,
        pub signature_hex: String,
    }
    
    fn invalid() -> E2eError {
        E2eError::BadRequest("device certificate context or proof is invalid".into())
    }
    
    fn canonical_proof(proof: &Value) -> bool {
        const FQ: &str =
            "21888242871839275222246405745257275088696311157297823662689037894645226208583";
        let coordinate = |value: &Value| {
            value.as_str().is_some_and(|value| {
                !value.is_empty()
                    && value.len() <= FQ.len()
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && (value == "0" || !value.starts_with('0'))
                    && (value.len() < FQ.len() || value < FQ)
            })
        };
        let g1 = |value: &Value| {
            value
                .as_array()
                .is_some_and(|v| v.len() == 3 && coordinate(&v[0]) && coordinate(&v[1]) && v[2] == "1")
        };
        let pair = |value: &Value| {
            value
                .as_array()
                .is_some_and(|v| v.len() == 2 && coordinate(&v[0]) && coordinate(&v[1]))
        };
        proof["protocol"] == "groth16"
            && proof["curve"] == "bn128"
            && g1(&proof["pi_a"])
            && g1(&proof["pi_c"])
            && proof["pi_b"].as_array().is_some_and(|v| {
                v.len() == 3 && pair(&v[0]) && pair(&v[1]) && v[2] == json!(["1", "0"])
            })
    }
    
    pub fn server_identity(state: &AppState) -> String {
        format!(
            "annex-server:{}",
            hex::encode(Sha256::digest(state.signing_key.verifying_key().to_bytes()))
        )
    }
    
    pub fn canonical_body(certificate: &DeviceCertificate) -> Vec<u8> {
        // Values are JSON scalars/arrays only; serialization cannot fail.
        json!([
            "annex-device-certificate-v1",
            certificate.server_identity,
            certificate.topic,
            certificate.pseudonym_id,
            certificate.device_id,
            certificate.x25519_pub_hex,
            certificate.ed25519_pub_hex,
            certificate.root_hex,
            certificate.commitment_hex,
            certificate.nullifier_hex,
            certificate.generation,
            certificate.previous_certificate_sha256,
        ])
        .to_string()
        .into_bytes()
    }
    
    pub fn certificate_digest(certificate: &DeviceCertificate) -> String {
        hex::encode(Sha256::digest(canonical_body(certificate)))
    }
    
    pub fn certificate_challenge(certificate: &DeviceCertificate) -> Fr {
        // Field arithmetic implements big-endian SHA256 reduction without adding
        // an alternate integer parser or accepting noncanonical wire encodings.
        Sha256::digest(canonical_body(certificate))
            .iter()
            .fold(Fr::from(0u64), |value, byte| {
                value * Fr::from(256u64) + Fr::from(u64::from(*byte))
            })
    }
    
    pub fn possession_payload(certificate: &DeviceCertificate) -> Vec<u8> {
        json!([
            "annex-device-possession-v1",
            certificate_digest(certificate)
        ])
        .to_string()
        .into_bytes()
    }
    
    /// Fingerprint the actual loaded key, not a potentially changed file on disk.
    /// JavaScript computes the same canonical point arrays from its shipped vkey.
    pub fn verifier_fingerprint(key: &VerifyingKey<Bn254>) -> String {
        let g1 = |point: &zk::G1Affine| json!([point.x.to_string(), point.y.to_string()]);
        let g2 = |point: &zk::G2Affine| {
            json!([
                [point.x.c0.to_string(), point.x.c1.to_string()],
                [point.y.c0.to_string(), point.y.c1.to_string()],
            ])
        };
        let body = json!([
            "annex-membership-v2-verifier-v1",
            g1(&key.alpha_g1),
            g2(&key.beta_g2),
            g2(&key.gamma_g2),
            g2(&key.delta_g2),
            key.gamma_abc_g1.iter().map(g1).collect::<Vec<_>>(),
        ]);
        hex::encode(Sha256::digest(body.to_string().as_bytes()))
    }
    
    pub fn verify_certificate(
        certificate: &DeviceCertificate,
        expected_server_identity: &str,
        expected_pseudonym: &str,
        vkey: &VerifyingKey<Bn254>,
    ) -> Result<String, E2eError> {
        if certificate.version != 1
            || certificate.server_identity != expected_server_identity
            || certificate.pseudonym_id != expected_pseudonym
            || certificate.topic.is_empty()
            || certificate.topic.len() > 2048
            || certificate.generation == 0
            || certificate.generation > 9_007_199_254_740_991
            || (certificate.generation == 1) != certificate.previous_certificate_sha256.is_none()
            || certificate
                .previous_certificate_sha256
                .as_ref()
                .is_some_and(|digest| !e2e_service::lower_hex(digest))
            || certificate.public_signals.len() != 5
            || vkey.gamma_abc_g1.len() != 6
            || !canonical_proof(&certificate.proof)
            || serde_json::to_vec(certificate)
                .map_err(|_| invalid())?
                .len()
                > 16 * 1024
        {
            return Err(invalid());
        }
        if e2e_service::device_id(&certificate.x25519_pub_hex)? != certificate.device_id
            || annex_identity::derive_pseudonym_id(&certificate.topic, &certificate.nullifier_hex)
                .map_err(|_| invalid())?
                != certificate.pseudonym_id
            || !e2e_service::lower_hex(&certificate.ed25519_pub_hex)
            || certificate.signature_hex.len() != 128
            || certificate
                .signature_hex
                .bytes()
                .any(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(invalid());
        }
        let signals: Vec<Fr> = certificate
            .public_signals
            .iter()
            .map(|value| zk::parse_canonical_fr_hex(value).map_err(|_| invalid()))
            .collect::<Result<_, _>>()?;
        let expected = [
            zk::parse_canonical_fr_hex(&certificate.root_hex).map_err(|_| invalid())?,
            zk::parse_canonical_fr_hex(&certificate.commitment_hex).map_err(|_| invalid())?,
            zk::parse_canonical_fr_hex(&certificate.nullifier_hex).map_err(|_| invalid())?,
            zk::topic_hash_for_v2(&certificate.topic).map_err(|_| invalid())?,
            certificate_challenge(certificate),
        ];
        if signals.as_slice() != expected {
            return Err(invalid());
        }
        let public_bytes: [u8; 32] = hex::decode(&certificate.ed25519_pub_hex)
            .map_err(|_| invalid())?
            .try_into()
            .map_err(|_| invalid())?;
        let key = DeviceVerifyingKey::from_bytes(&public_bytes).map_err(|_| invalid())?;
        if key.is_weak() {
            return Err(invalid());
        }
        let signature =
            Signature::from_slice(&hex::decode(&certificate.signature_hex).map_err(|_| invalid())?)
                .map_err(|_| invalid())?;
        key.verify_strict(&possession_payload(certificate), &signature)
            .map_err(|_| invalid())?;
        let proof = zk::parse_proof(&certificate.proof.to_string()).map_err(|_| invalid())?;
        if !zk::verify_proof(vkey, &proof, &signals).map_err(|_| invalid())? {
            return Err(invalid());
        }
        Ok(certificate_digest(certificate))
    }
    
}
