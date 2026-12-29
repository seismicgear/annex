//! Active proof admission uses the compiled hiding STARK relation. Legacy pairing
//! decoding is available only to explicitly selected offline migration tooling.
pub use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use std::str::FromStr;
use thiserror::Error;
pub use annex_membership_proof::{Circuit, MAX_PROOF_WIRE_BYTES, Proof, ProofDescriptor};
#[cfg(feature = "legacy-proof-migration")]
#[path = "zk_legacy.rs"]
pub mod legacy;

#[derive(Debug, Error)]
pub enum ZkError {
    #[error("invalid proof JSON")]
    JsonError(#[from] serde_json::Error),
    #[error("field element parse error")]
    FieldElementError,
    #[error("membership proof rejected")]
    VerificationFailed,
    #[error("membership proof resource is busy")]
    Busy,
}
/// Decimal values are canonical and bounded before arkworks can reduce them.
pub fn parse_fr(s: &str) -> Result<Fr, ZkError> {
    const MODULUS: &str = "21888242871839275222246405745257275088548364400416034343698204186575808495617";
    if s.is_empty() || s.len() > MODULUS.len() || (s.len() > 1 && s.starts_with('0'))
        || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() == MODULUS.len() && s >= MODULUS) {
        return Err(ZkError::FieldElementError);
    }
    Fr::from_str(s).map_err(|_| ZkError::FieldElementError)
}
/// Canonical hex serialisation for a BN254 scalar field element.
///
/// Always produces a fixed-width **64-character lowercase** hex string with
/// no `0x` prefix and no leading-zero stripping. This is the single
/// canonical wire and DB encoding for every `Fr` exposed to clients,
/// stored in `vrp_leaves` / `vrp_roots`, returned in registry responses,
/// or fed into the membership-proof public-input parser.
///
/// Implementation note: `BigInteger256::to_bytes_be` always emits exactly
/// 32 bytes — the canonical 256-bit big-endian representation — so the
/// debug assertion below is a tripwire for an arkworks behaviour change,
/// not a runtime branch.
pub fn fr_to_canonical_hex(fr: Fr) -> String {
    let bytes = fr.into_bigint().to_bytes_be();
    debug_assert_eq!(
        bytes.len(),
        32,
        "BN254 Fr must serialise to exactly 32 bytes",
    );
    hex::encode(bytes)
}

/// Strict canonical-hex parser for a BN254 scalar field element.
///
/// Accepts **only** a 64-character lowercase hex string with no `0x`
/// prefix, and only when the encoded value is `< BN254 scalar field
/// modulus`. Rejects:
///   - empty input
///   - non-hex characters
///   - any string of length other than 64
///   - uppercase hex digits (`A-F`)
///   - 64 chars whose value `>=` the field modulus (would be silently
///     reduced by `from_be_bytes_mod_order`, breaking 1:1 hex ↔ Fr)
///
/// This is the parser to use on every NEW boundary that owns its own
/// canonical encoding (writers, freshly-defined APIs, freshly-defined DB
/// columns). Boundaries that must remain backward-compatible with
/// pre-canonical hex (e.g. the membership middleware reading
/// proof.public_signals from a third-party prover) should keep using
/// [`parse_fr_from_hex`].
pub fn parse_canonical_fr_hex(s: &str) -> Result<Fr, ZkError> {
    if s.len() != 64 {
        return Err(ZkError::FieldElementError);
    }
    for c in s.chars() {
        match c {
            '0'..='9' | 'a'..='f' => {}
            _ => return Err(ZkError::FieldElementError),
        }
    }
    parse_fr_from_hex(s)
}

/// Tolerant hex parser for a BN254 scalar field element.
///
/// Accepts any even-length hex up to 64 characters, lowercase or
/// uppercase, decodes big-endian, and rejects values that would be
/// silently reduced modulo the field order. Retained for boundaries that
/// historically accepted variable-length / mixed-case hex from
/// third-party provers and from rows persisted before the canonical
/// helpers existed. New code should use [`parse_canonical_fr_hex`].
pub fn parse_fr_from_hex(hex: &str) -> Result<Fr, ZkError> {
    let bytes = hex::decode(hex).map_err(|_| ZkError::FieldElementError)?;
    let fr = Fr::from_be_bytes_mod_order(&bytes);

    // Verify the value was not silently reduced modulo the field order.
    // If the input >= BN254 scalar field modulus, from_be_bytes_mod_order
    // silently reduces it, creating ambiguity where two different hex strings
    // map to the same field element.
    let roundtrip = fr.into_bigint().to_bytes_be();
    let mut padded = vec![0u8; 32usize.saturating_sub(bytes.len())];
    padded.extend_from_slice(&bytes);
    if padded.len() > 32 {
        return Err(ZkError::FieldElementError);
    }
    if padded != roundtrip {
        return Err(ZkError::FieldElementError);
    }

    Ok(fr)
}


/// This parser recognizes only the current versioned STARK envelope.
pub fn parse_proof(json: &str) -> Result<Proof, ZkError> {
    if json.len() > annex_membership_proof::MAX_PROOF_WIRE_BYTES { return Err(ZkError::VerificationFailed); }
    Ok(serde_json::from_str(json)?)
}
pub fn parse_public_signals(json: &str) -> Result<Vec<Fr>, ZkError> {
    if json.len() > 1024 { return Err(ZkError::FieldElementError); }
    let raw: Vec<String> = serde_json::from_str(json)?;
    if raw.len() > annex_membership_proof::MAX_PUBLIC_SIGNALS { return Err(ZkError::FieldElementError); }
    raw.iter().map(|value| parse_fr(value)).collect()
}
pub fn proof_descriptor(circuit: Circuit) -> Result<ProofDescriptor, ZkError> {
    annex_membership_proof::descriptor(circuit).map_err(|_| ZkError::VerificationFailed)
}
/// No untrusted descriptor is installed as a verifier. Reconstruct the exact
/// compiled program and require its complete descriptor before parsing proofs.
pub fn verify_proof(verifier: &ProofDescriptor, proof: &Proof, public_inputs: &[Fr]) -> Result<bool, ZkError> {
    if verifier != &proof_descriptor(verifier.circuit)? || proof.circuit != verifier.circuit
        || proof.program_sha256 != verifier.program_sha256 { return Err(ZkError::VerificationFailed); }
    let signals = public_inputs.iter().map(|v| v.into_bigint().to_string()).collect::<Vec<_>>();
    verify_current(proof, &signals)
}
fn verify_current(proof: &Proof, signals: &[String]) -> Result<bool, ZkError> {
    // The provider owns one process-wide lease shared by proving and every
    // verification entry point. No additional private queue is introduced here.
    annex_membership_proof::verify(proof, signals)
        .map_err(|error| if error.is_busy() { ZkError::Busy } else { ZkError::VerificationFailed })
}
pub fn verify_stark_proof(value: &serde_json::Value, signals: &[String], circuit: Circuit) -> Result<bool, ZkError> {
    // serde's strict envelope denies extra/legacy keys. Public values are parsed
    // canonically by the maintained relation before any verification allocation.
    let object = value.as_object().ok_or(ZkError::VerificationFailed)?;
    if object.len() != 5 || object.iter().any(|(name,value)| {
        let limit = if name == "proof" { annex_membership_proof::MAX_PROOF_BYTES.div_ceil(3)*4 } else { 128 };
        value.as_str().is_none_or(|text| text.len() > limit)
    }) { return Err(ZkError::VerificationFailed); }
    let proof: Proof = serde_json::from_value(value.clone())?;
    if proof.circuit != circuit || signals.len() != circuit.public_count() { return Err(ZkError::VerificationFailed); }
    for value in signals { parse_fr(value)?; }
    verify_current(&proof, signals)
}
/// Domain-separator tag mixed into v2 topic-hash derivation.
///
/// Prevents pre-image collisions across hashing contexts that use the same
/// SHA-256 primitive (signing-key derivation, nullifier hashing, message
/// digests, etc.). Changing this constant invalidates every previously
/// produced v2 topicHash and is therefore a hard wire-format break.
pub const V2_TOPIC_HASH_DOMAIN: &str = "annex/v2/topicHash:";

/// Canonical topic → BN254 field-element mapping for v2 membership proofs.
///
/// Returns `Fr::from_be_bytes_mod_order(SHA256("annex/v2/topicHash:" + topic))`.
/// The byte input is the raw UTF-8 bytes of the topic string with no
/// canonicalisation: callers must agree on byte equality. Empty topics are
/// rejected because empty topics cannot identify a routing context and are
/// invalid throughout the rest of the API surface (`derive_pseudonym_id`
/// already rejects empty topics).
///
/// # Why this exists
///
/// The `topicHash` public input of `zk/circuits/membership_v2.circom` is
/// supplied by the verifier — the prover binds the proof to whatever value
/// they put there. Without a server-side rule that says "topicHash MUST
/// equal `topic_hash_for_v2(payload.topic)`", a malicious prover can produce
/// a v2 proof for topic A and submit it as a v2 proof for topic B, getting
/// a nullifier-bound pseudonym in topic B without ever having proved
/// membership for topic B. Closing that gap is what this function is for.
///
/// # Errors
///
/// Returns [`ZkError::FieldElementError`] when `topic` is empty.
pub fn topic_hash_for_v2(topic: &str) -> Result<Fr, ZkError> {
    use sha2::{Digest, Sha256};
    if topic.is_empty() {
        return Err(ZkError::FieldElementError);
    }
    let mut hasher = Sha256::new();
    hasher.update(V2_TOPIC_HASH_DOMAIN.as_bytes());
    hasher.update(topic.as_bytes());
    let digest = hasher.finalize();
    // SHA-256 → 32 bytes; reduce big-endian into BN254 Fr. The mod-reduction
    // is uniform-enough for cryptographic purposes (the bias is < 2^-253).
    Ok(Fr::from_be_bytes_mod_order(&digest))
}

