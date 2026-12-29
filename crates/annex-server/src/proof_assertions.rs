//! Current membership proof receipts. A reference is not a session credential.
//! Full mathematical verification precedes construction of PreparedAssertion;
//! admission still checks the original root, identity, bearer epoch and expiry.
use std::{sync::Arc, time::{SystemTime, UNIX_EPOCH}};
use annex_identity::zk::{self, Circuit};
use annex_membership_proof::{Proof, MAX_PROOF_WIRE_BYTES};
use axum::{extract::Extension, Json};
use hmac::{Hmac, Mac};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use crate::{api::ApiError, middleware::{IdentityContext, MembershipProofError}, AppState};

pub const MAX_ASSERTION_BODY_BYTES: usize = MAX_PROOF_WIRE_BYTES + 16 * 1024;
const MAX_RECEIPT_BYTES: usize = 4096;
const MAX_RECEIPTS: i64 = 65536;
const MAX_IDENTITY_RECEIPTS: i64 = 16;
const RECEIPT_TTL: u64 = 7 * 24 * 60 * 60;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionInput {
    pub version: u8,
    #[serde(rename="protocolVersion")] pub protocol_version: String,
    pub root_hex: String,
    pub commitment_hex: String,
    pub topic: String,
    #[serde(rename="publicSignals")] pub public_signals: Vec<String>,
    pub proof: Proof,
}
/// The fields are private: ordinary storage callers cannot create verified math.
pub struct PreparedAssertion {
    reference: String, root: String, commitment: String, topic: String,
    public_signals: Vec<String>, pseudonym: String, program: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    version: u8, server: i64, reference: String, pseudonym: String,
    root: String, commitment: String, topic: String, public_signals: Vec<String>,
    program: String, epoch: i64, expires_at: u64,
}
#[derive(Serialize)]
pub struct AssertionResponse {
    version: u8,
    #[serde(rename="assertionRef")] assertion_ref: String,
    #[serde(rename="expiresAt")] expires_at: u64,
}
fn now() -> anyhow::Result<u64> { Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()) }
fn reference(input: &AssertionInput) -> anyhow::Result<String> {
    // One canonical array shared by browser, Node and native producers.
    let bytes = serde_json::to_vec(&serde_json::json!([
        "annex-membership-assertion-v3", 3,
        input.proof.protocol, input.proof.suite, input.proof.circuit,
        input.proof.program_sha256, input.root_hex, input.commitment_hex,
        input.topic, input.public_signals, input.proof.proof
    ]))?;
    anyhow::ensure!(bytes.len() <= MAX_ASSERTION_BODY_BYTES, "assertion bound");
    Ok(format!("pq3:{}", hex::encode(Sha256::digest(bytes))))
}
pub fn verify(input: &AssertionInput) -> anyhow::Result<PreparedAssertion> {
    anyhow::ensure!(input.version == 3 && input.protocol_version == "v2"
        && !input.topic.is_empty() && input.topic.len() <= 1024
        && input.public_signals.len() == 5 && input.proof.circuit == Circuit::MembershipV2,
        "assertion statement");
    let root = zk::parse_canonical_fr_hex(&input.root_hex)?;
    let commitment = zk::parse_canonical_fr_hex(&input.commitment_hex)?;
    let fields = input.public_signals.iter().map(|s| zk::parse_fr(s)).collect::<Result<Vec<_>, _>>()?;
    anyhow::ensure!(fields[0] == root && fields[1] == commitment
        && fields[3] == zk::topic_hash_for_v2(&input.topic)?, "assertion identity binding");
    anyhow::ensure!(annex_identity::zk::verify_proof(
        &zk::proof_descriptor(Circuit::MembershipV2)?, &input.proof, &fields)?, "assertion proof");
    let pseudonym = annex_identity::derive_pseudonym_id(
        &input.topic, &zk::fr_to_canonical_hex(fields[2]))?;
    Ok(PreparedAssertion {
        reference: reference(input)?, root: input.root_hex.clone(), commitment: input.commitment_hex.clone(),
        topic: input.topic.clone(), public_signals: input.public_signals.clone(), pseudonym,
        program: input.proof.program_sha256.clone(),
    })
}
fn tag(state: &AppState, record: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(state.ws_token_secret.as_ref())?;
    mac.update(b"annex-current-proof-receipt-v3\0");
    mac.update(record);
    Ok(mac.finalize().into_bytes().to_vec())
}
/// Call inside the same SQLite transaction that accepts the current identity.
/// No credential is issued here; the challenge-consuming caller owns that step.
pub fn retain(conn: &Connection, state: &AppState, pid: &str, proof: &PreparedAssertion, epoch: i64)
    -> anyhow::Result<AssertionResponse>
{
    anyhow::ensure!(pid == proof.pseudonym, "assertion pseudonym");
    let identity = annex_identity::get_platform_identity(conn, state.server_id, pid)?;
    anyhow::ensure!(identity.active && identity.token_epoch == epoch, "assertion session retired");
    anyhow::ensure!(annex_identity::merkle::is_root_acceptable(conn, &proof.root)?, "assertion root retired");
    let owner = annex_identity::existing_nullifier_owner(conn, &proof.topic,
        &zk::fr_to_canonical_hex(zk::parse_fr(&proof.public_signals[2])?))?
        .ok_or_else(|| anyhow::anyhow!("assertion identity absent"))?;
    anyhow::ensure!(owner.pseudonym_id.as_deref() == Some(pid)
        && owner.commitment_hex.as_deref() == Some(proof.commitment.as_str()), "assertion ownership");
    let clock = now()?;
    conn.execute("DELETE FROM pq_membership_assertions WHERE expires_at < ?1", [i64::try_from(clock)?])?;
    let count: i64 = conn.query_row("SELECT count(*) FROM pq_membership_assertions", [], |r| r.get(0))?;
    let own: i64 = conn.query_row(
        "SELECT count(*) FROM pq_membership_assertions WHERE server_id=?1 AND pseudonym_id=?2",
        params![state.server_id,pid], |r| r.get(0))?;
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pq_membership_assertions WHERE server_id=?1 AND reference=?2)",
        params![state.server_id,proof.reference], |r| r.get(0))?;
    anyhow::ensure!(exists || count < MAX_RECEIPTS && own < MAX_IDENTITY_RECEIPTS, "assertion cache full");
    let expires_at = clock.checked_add(RECEIPT_TTL).ok_or_else(|| anyhow::anyhow!("assertion clock"))?;
    let record = Receipt { version:3,server:state.server_id,reference:proof.reference.clone(),
        pseudonym:pid.into(),root:proof.root.clone(),commitment:proof.commitment.clone(),
        topic:proof.topic.clone(),public_signals:proof.public_signals.clone(),program:proof.program.clone(),
        epoch,expires_at };
    let bytes = serde_json::to_vec(&record)?;
    anyhow::ensure!(bytes.len() <= MAX_RECEIPT_BYTES, "assertion receipt bound");
    let mac = tag(state, &bytes)?;
    conn.execute(
        "INSERT INTO pq_membership_assertions(server_id,reference,pseudonym_id,expires_at,receipt_json,receipt_mac)
         VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(server_id,reference) DO UPDATE SET
         expires_at=excluded.expires_at,receipt_json=excluded.receipt_json,receipt_mac=excluded.receipt_mac",
        params![state.server_id,proof.reference,pid,i64::try_from(expires_at)?,bytes,mac])?;
    Ok(AssertionResponse { version:3,assertion_ref:proof.reference.clone(),expires_at })
}
pub fn prepared_reference(proof: &PreparedAssertion) -> &str { &proof.reference }
pub fn check_reference(state: &AppState, headers: &axum::http::HeaderMap, expected_commitment: &str)
    -> Result<(), MembershipProofError>
{
    let conn = state.pool.get().map_err(|_|MembershipProofError::Internal)?;
    check_reference_with_connection(&conn, state, headers, expected_commitment)
}
/// Reuse the caller's retained short database reservation. Mathematical proof
/// receipts, their MAC, session epoch, root and expiry checks are identical.
pub fn check_reference_with_connection(
    conn: &Connection, state: &AppState, headers: &axum::http::HeaderMap,
    expected_commitment: &str,
) -> Result<(), MembershipProofError>
{
    let refused = MembershipProofError::Rejected;
    let reference = headers.get("x-annex-zk-proof").and_then(|v| v.to_str().ok()).ok_or(refused)?;
    let hash = reference.strip_prefix("pq3:").ok_or(refused)?;
    if hash.len()!=64 || !hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { return Err(refused); }
    let bearer = headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ")).ok_or(refused)?;
    let token = crate::api_ws::verify_ws_token_for_auth(bearer, &state.ws_token_secret).map_err(|_|refused)?;
    let row: Option<(Vec<u8>,Vec<u8>)> = conn.query_row(
        "SELECT receipt_json,receipt_mac FROM pq_membership_assertions WHERE server_id=?1 AND reference=?2
         AND length(receipt_json)<=4096 AND length(receipt_mac)=32",
        params![state.server_id,reference],|r|Ok((r.get(0)?,r.get(1)?)))
        .optional().map_err(|_|MembershipProofError::Internal)?;
    let (bytes, tag) = row.ok_or(refused)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(state.ws_token_secret.as_ref()).map_err(|_|refused)?;
    mac.update(b"annex-current-proof-receipt-v3\0");mac.update(&bytes);
    mac.verify_slice(&tag).map_err(|_|refused)?;
    let receipt: Receipt = serde_json::from_slice(&bytes).map_err(|_|refused)?;
    let identity = annex_identity::get_platform_identity(conn,state.server_id,&token.pseudonym).map_err(|_|refused)?;
    if receipt.version!=3 || receipt.server!=state.server_id || receipt.reference!=reference
        || receipt.pseudonym!=token.pseudonym || receipt.commitment!=expected_commitment
        || !identity.active || token.epoch!=identity.token_epoch || receipt.epoch!=token.epoch
        || now().map_err(|_|refused)? >= receipt.expires_at
        || receipt.program!=zk::proof_descriptor(Circuit::MembershipV2).map_err(|_|refused)?.program_sha256 {
        return Err(refused);
    }
    let acceptable = annex_identity::merkle::is_root_acceptable(conn,&receipt.root)
        .map_err(|_|MembershipProofError::Internal)?;
    if acceptable { return Ok(()); }
    let retired: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM vrp_root_epochs WHERE root_hex=?1
         AND active_until IS NOT NULL AND (accepted_until IS NULL OR accepted_until < datetime('now')))",
        [&receipt.root],|r|r.get(0)).map_err(|_|MembershipProofError::Internal)?;
    if retired { Err(MembershipProofError::RootRetired) } else { Err(refused) }
}
/// Renew the assertion under an already authenticated, unchanged session. This
/// endpoint never accepts a proof reference as a substitute for the bearer.
pub async fn renew_handler(
    Extension(state): Extension<Arc<AppState>>, Extension(identity): Extension<IdentityContext>,
    Json(input): Json<AssertionInput>,
) -> Result<Json<AssertionResponse>, ApiError> {
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<AssertionResponse> {
        let prepared = verify(&input)?;
        let mut conn = state.pool.get()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let result = retain(&tx,&state,&identity.0.pseudonym_id,&prepared,identity.0.token_epoch)?;
        tx.commit()?;
        Ok(result)
    }).await.map_err(|_|ApiError::InternalServerError("assertion worker failed".into()))?
      .map_err(|_|ApiError::Unauthorized("membership assertion rejected".into()))?;
    Ok(Json(result))
}

