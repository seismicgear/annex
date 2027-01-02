//! Federation orchestration: handshake, attestation, channel join,
//! receive-message, RTX receive, and outbound relay.
//!
//! Each public method is the orchestration the matching `api_federation`
//! handler used to do inline:
//!
//!   * Acquire a DB connection from the pool inside a blocking task.
//!   * Resolve the remote `instances` row by `base_url` and reject
//!     unknown / non-`ACTIVE` peers.
//!   * Verify the active `federation_agreements` row exists (and, for
//!     RTX, that its `transfer_scope` clears `ReflectionSummariesOnly`).
//!   * Verify the current independently enrolled dual issuer over the exact
//!     existing canonical payload. Historical RTX provenance additionally
//!     requires the original issuer to remain accepted by its current root.
//!   * For attestation: fetch the authenticated remote VRP root and verify
//!     the maintained hiding STARK over all five membership public inputs.
//!   * For received messages: stale-attestation check (compare the
//!     remote's current root against the one recorded at attestation
//!     time), channel federation_scope check, local membership check,
//!     idempotent message insert, in-process broadcast.
//!   * For RTX receive: circular-relay rejection, transfer-scope gate,
//!     bundle-structure validation, redacted-topic enforcement,
//!     transactional bundle insert + transfer log + per-subscriber
//!     deliveries.
//!
//! HTTP handlers in `api_federation.rs` are reduced to: extract
//! `Extension<Arc<AppState>>`, deserialize the request, call into here,
//! map the result. The error type [`FederationError`] is re-exported by
//! `api_federation.rs` so external imports are unaffected, and its
//! `IntoResponse` impl drives the same status-code / JSON-body shape
//! the previous inline handler used.

use std::sync::Arc;
use std::time::Duration;

use annex_channels::{
    add_member, create_message_at, list_federated_channels, Channel, CreateMessageParams,
};
use annex_federation::{
    handshake::process_incoming_handshake_in_transaction, AttestationRequest, FederatedEditEnvelope,
    FederatedMessageEnvelope, FederatedRedactionEnvelope, FederatedRtxEnvelope, HandshakeError,
};
use annex_graph::{ensure_graph_node, GraphError};
use annex_identity::{
    derive_nullifier_hex, derive_pseudonym_id,
    zk::{
        fr_to_canonical_hex, parse_fr_from_hex, parse_public_signals,
        topic_hash_for_v2, verify_stark_proof,
    },
};
use annex_observe::EventPayload;
use annex_rtx::{check_redacted_topics, enforce_transfer_scope, validate_bundle_structure};
use annex_types::NodeType;
use annex_vrp::{VrpTransferScope, VrpValidationReport};
use ed25519_dalek::{Signature, Verifier, VerifyingKey as EdVerifyingKey};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior};
use thiserror::Error;

use crate::api::GetRootResponse;
use crate::api_rtx::{rtx_bundle_content_hash, rtx_relay_signing_payload};
use crate::api_ws::OutgoingMessage;
use crate::parse_transfer_scope;
use crate::services::federation_repository as repo;
use crate::AppState;

/// Timeout for outbound federation HTTP requests (connect + total).
pub(crate) const FEDERATION_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const FEDERATION_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum content length accepted from a federated message envelope.
///
/// Mirrors the local WebSocket ceiling
/// (`crate::ws::dispatch::MAX_WS_MESSAGE_CONTENT_LEN`, 64 KiB). A federated
/// peer that bypasses the local WS path could otherwise push messages up to
/// axum's 2 MiB request-body limit into the `messages` table — beyond what
/// any local client can produce. Bound it before persisting.
pub(crate) const FEDERATION_MAX_MESSAGE_CONTENT_LEN: usize = 65_536;

/// Once a channel has pinned an ordered authority, legacy envelopes must not
/// write around its admission, epoch, and durable sequence checks. Call under
/// the same writer transaction as the mutation so authority adoption cannot
/// race this gate. The local message also binds edits/deletions to their real
/// channel; a signed envelope cannot substitute an unrelated legacy channel.
pub(crate) fn require_legacy_channel(
    conn: &rusqlite::Connection,
    server_id: i64,
    channel_id: &str,
    message_id: Option<&str>,
) -> Result<(), FederationError> {
    if let Some(message_id) = message_id {
        let actual: Option<String> = conn
            .query_row(
                "SELECT channel_id FROM messages WHERE server_id=?1 AND message_id=?2",
                rusqlite::params![server_id, message_id],
                |r| r.get(0),
            )
            .optional()?;
        if actual.as_deref().is_some_and(|actual| actual != channel_id) {
            return Err(FederationError::Forbidden(
                "envelope channel does not match the original message".into(),
            ));
        }
    }
    let managed: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM channel_authorities WHERE server_id=?1 AND channel_id=?2)",
        rusqlite::params![server_id, channel_id],
        |r| r.get(0),
    )?;
    if managed {
        return Err(FederationError::Forbidden(
            "channel requires the ordered authority protocol".into(),
        ));
    }
    Ok(())
}

/// Builds a reqwest client with timeouts to prevent resource exhaustion
/// from slow or malicious federation peers. Re-exported by
/// `api_federation::federation_http_client`.
pub fn federation_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .connect_timeout(FEDERATION_HTTP_CONNECT_TIMEOUT)
        .timeout(FEDERATION_HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

/// Wire-format request body for `POST /api/federation/handshake`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct HandshakeRequest {
    /// Base URL of the requesting server (to identify the instance).
    pub base_url: String,
    /// Current independently enrolled dual-authority token over the canonical handshake JSON.
    /// Binds the handshake to the claimed server identity.
    pub signature: String,
    /// The VRP handshake payload.
    #[serde(flatten)]
    pub handshake: annex_vrp::VrpFederationHandshake,
}

/// Wire-format request body for `POST /api/federation/channels/:id/join`.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct JoinFederatedChannelRequest {
    /// The base URL of the originating server.
    pub originating_server: String,
    /// The pseudonym ID of the participant joining.
    pub pseudonym_id: String,
    /// Signature of `channel_id\npseudonym_id`.
    pub signature: String,
}

#[derive(Debug, Error)]
pub enum FederationError {
    #[error("stored content integrity check failed: {0}")]
    StorageIntegrity(#[from] crate::at_rest::AtRestError),
    #[error("Handshake failed: {0}")]
    Handshake(#[from] HandshakeError),
    #[error("Database error: {0}")]
    DbError(#[from] rusqlite::Error),
    #[error("Event publication failed: {0}")]
    Observation(String),
    #[error("Unknown remote instance: {0}")]
    UnknownRemote(String),
    #[error("Server policy lock poisoned")]
    LockPoisoned,
    #[error("Invalid signature: {0}")]
    InvalidSignature(String),
    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("Remote server error: {0}")]
    RemoteServer(String),
    #[error("ZK Verification failed: {0}")]
    ZkVerification(String),
    #[error("Identity derivation failed: {0}")]
    IdentityDerivation(String),
    #[error("Channel error: {0}")]
    Channel(#[from] annex_channels::ChannelError),
    #[error("Forbidden: {0}")]
    Forbidden(String),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

impl From<crate::federation_application::AdmissionError> for FederationError {
    fn from(_: crate::federation_application::AdmissionError) -> Self {
        Self::Forbidden("federation request authority is no longer current".into())
    }
}

impl axum::response::IntoResponse for FederationError {
    fn into_response(self) -> axum::response::Response {
        let (status, message) = match self {
            FederationError::Handshake(HandshakeError::UnknownRemoteInstance) => {
                (axum::http::StatusCode::NOT_FOUND, self.to_string())
            }
            FederationError::UnknownRemote(_) => {
                (axum::http::StatusCode::NOT_FOUND, self.to_string())
            }
            FederationError::Forbidden(_) => (axum::http::StatusCode::FORBIDDEN, self.to_string()),
            FederationError::InvalidSignature(_) => {
                (axum::http::StatusCode::UNAUTHORIZED, self.to_string())
            }
            FederationError::ZkVerification(_) => {
                (axum::http::StatusCode::BAD_REQUEST, self.to_string())
            }
            FederationError::IdentityDerivation(_) => {
                (axum::http::StatusCode::BAD_REQUEST, self.to_string())
            }
            FederationError::Serialization(_) => {
                (axum::http::StatusCode::BAD_REQUEST, self.to_string())
            }
            FederationError::Handshake(HandshakeError::Vrp(_)) => {
                tracing::error!("federation internal error: {}", self);
                (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".to_string(),
                )
            }
            FederationError::Handshake(_) => {
                (axum::http::StatusCode::BAD_REQUEST, self.to_string())
            }
            FederationError::Channel(annex_channels::ChannelError::NotFound(_)) => {
                (axum::http::StatusCode::NOT_FOUND, self.to_string())
            }
            _ => {
                tracing::error!("federation internal error: {}", self);
                (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".to_string(),
                )
            }
        };
        (status, axum::Json(serde_json::json!({ "error": message }))).into_response()
    }
}

/// Wraps an `r2d2::Error` returned from `pool.get()` as a
/// `FederationError::DbError`. Matches the existing inline pattern,
/// where the pool error is round-tripped through
/// `rusqlite::Error::ToSqlConversionFailure`.
fn pool_err<E: std::error::Error + Send + Sync + 'static>(e: E) -> FederationError {
    FederationError::DbError(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
}

/// Centralised Ed25519 verification for federation payloads. All three
/// signature-bearing endpoints (handshake, attestation, message,
/// channel-join, RTX) go through this helper so the hex/length/verify
/// chain is implemented once.
pub(crate) fn verify_ed25519(
    public_key_hex: &str,
    signature_hex: &str,
    message: &[u8],
) -> Result<(), FederationError> {
    let public_key_bytes = hex::decode(public_key_hex)
        .map_err(|e| FederationError::InvalidSignature(format!("Invalid public key hex: {e}")))?;
    let signature_bytes = hex::decode(signature_hex)
        .map_err(|e| FederationError::InvalidSignature(format!("Invalid signature hex: {e}")))?;

    let public_key =
        EdVerifyingKey::from_bytes(&public_key_bytes.try_into().map_err(|_| {
            FederationError::InvalidSignature("Invalid public key length".to_string())
        })?)
        .map_err(|e| FederationError::InvalidSignature(e.to_string()))?;

    let signature =
        Signature::from_bytes(&signature_bytes.try_into().map_err(|_| {
            FederationError::InvalidSignature("Invalid signature length".to_string())
        })?);

    public_key
        .verify(message, &signature)
        .map_err(|e| FederationError::InvalidSignature(e.to_string()))
}

/// The routing key selects the independently installed issuer identity. It is
/// not the rotating online issuer key and cannot install a trust root.
pub(crate) fn federation_identity(public_key_hex: &str) -> Result<String, FederationError> {
    use sha2::{Digest, Sha256};
    let bytes = hex::decode(public_key_hex)
        .map_err(|_| FederationError::InvalidSignature("invalid peer routing identity".into()))?;
    if bytes.len() != 32 || hex::encode(&bytes) != public_key_hex {
        return Err(FederationError::InvalidSignature("invalid peer routing identity".into()));
    }
    Ok(format!("annex-server:{}", hex::encode(Sha256::digest(&bytes))))
}

fn verify_federation_signature(
    state: &AppState, public_key_hex: &str, signature: &str, message: &[u8],
) -> Result<(), FederationError> {
    crate::federation_authority::verify_current(
        state, &federation_identity(public_key_hex)?, "annex-federation", message, signature,
    ).map_err(|_| FederationError::InvalidSignature("current federation authority rejected the payload".into()))
}

fn verify_federation_history(
    state: &AppState, public_key_hex: &str, signature: &str, message: &[u8],
) -> Result<(), FederationError> {
    crate::federation_authority::verify(
        state, &federation_identity(public_key_hex)?, "annex-federation", message, signature,
    ).map_err(|_| FederationError::InvalidSignature("original federation issuer is not accepted by its current authority".into()))
}

fn authority_transaction<T>(state: &AppState, effect: impl FnOnce() -> Result<T, FederationError>) -> Result<T, FederationError> {
    crate::federation_authority::with_transaction(state, || effect().map_err(anyhow::Error::new))
        .map_err(|error| match error.downcast::<FederationError>() {
            Ok(error) => error,
            Err(_) => FederationError::InvalidSignature("federation authority changed before the effect".into()),
        })
}

pub(crate) fn attestation_signing_bytes(payload: &AttestationRequest) -> Result<Vec<u8>, FederationError> {
    if payload.protocol_version.as_deref() != Some("v2") {
        return Err(FederationError::ZkVerification("current federation membership requires v2".into()));
    }
    let nullifier = payload.nullifier_hex.as_deref().ok_or_else(|| FederationError::ZkVerification("v2 attestation must include nullifierHex".into()))?;
    let topic_hash = payload.topic_hash_hex.as_deref().ok_or_else(|| FederationError::ZkVerification("v2 attestation must include topicHashHex".into()))?;
    Ok(format!("{}\n{}\n{}\nv2\n{}\n{}", payload.topic, payload.commitment, payload.participant_type, nullifier, topic_hash).into_bytes())
}

pub(crate) fn join_signing_bytes(channel_id: &str, payload: &JoinFederatedChannelRequest) -> Vec<u8> {
    format!("{}\n{}", channel_id, payload.pseudonym_id).into_bytes()
}

/// Canonical newline-delimited signing input for a federated message.
///
/// Version dispatch:
///   * `envelope.envelope_version == None | Some("v1")` — legacy
///     7-line input. Preserves wire-compatibility with peers that
///     have not adopted v2.
///   * `envelope.envelope_version == Some("v2")` — 8-line input,
///     prepended with the literal version string so v1 ↔ v2
///     downgrade / upgrade attacks change the signed bytes and
///     therefore break the signature.
///
/// Newline delimiters prevent field-boundary ambiguity (e.g.
/// `message_id="ab" + channel_id="c"` would collide with `"a" + "bc"`
/// without delimiters). Used by both the relay and receive paths.
pub fn message_signing_input(envelope: &FederatedMessageEnvelope) -> String {
    let version = envelope
        .envelope_version
        .as_deref()
        .unwrap_or(annex_federation::FEDERATED_MESSAGE_ENVELOPE_V1);
    if version == annex_federation::FEDERATED_MESSAGE_ENVELOPE_V2 {
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            annex_federation::FEDERATED_MESSAGE_ENVELOPE_V2,
            envelope.message_id,
            envelope.channel_id,
            envelope.content,
            envelope.sender_pseudonym,
            envelope.originating_server,
            envelope.attestation_ref,
            envelope.created_at
        )
    } else {
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}",
            envelope.message_id,
            envelope.channel_id,
            envelope.content,
            envelope.sender_pseudonym,
            envelope.originating_server,
            envelope.attestation_ref,
            envelope.created_at
        )
    }
}

/// Canonical SHA-256 of the signing input. Used by the federation
/// receipt ledger to detect "same message_id, different signed body"
/// attacks (key compromise scenarios).
pub fn message_envelope_hash(envelope: &FederatedMessageEnvelope) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(message_signing_input(envelope).as_bytes());
    hex::encode(hasher.finalize())
}

/// Canonical signing input for a federated redaction envelope
/// (ADR-0011 tombstone protocol).
///
/// The first line is the [`annex_federation::REDACTION_SIGNING_DOMAIN_V1`]
/// literal — a domain-separation prefix distinct from both message
/// signing-input shapes, so a redaction signature can never verify as a
/// message envelope (or vice versa) regardless of field contents.
/// Newline delimiters prevent field-boundary ambiguity, exactly as in
/// [`message_signing_input`]. The `signature` field itself is not part
/// of the input.
pub fn redaction_signing_input(envelope: &FederatedRedactionEnvelope) -> String {
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        annex_federation::REDACTION_SIGNING_DOMAIN_V1,
        envelope.message_id,
        envelope.channel_id,
        envelope.originating_server,
        envelope.redacted_by,
        envelope.redaction_reason,
        envelope.attestation_ref,
        envelope.created_at
    )
}

/// Canonical SHA-256 of the redaction signing input. Stored in the
/// receipt ledger (under the `redaction:`-prefixed message_id) to make
/// re-delivery idempotent and to detect a different signed body being
/// replayed under a captured redaction id.
pub fn redaction_envelope_hash(envelope: &FederatedRedactionEnvelope) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(redaction_signing_input(envelope).as_bytes());
    hex::encode(hasher.finalize())
}

/// Receipt-ledger key prefix for redaction envelopes.
///
/// Redactions share `federation_message_receipts` (and the federation
/// outbox) with message envelopes. Both tables key on
/// `(instance, message_id)`, and a redaction necessarily reuses the
/// original message's id — so redaction rows are namespaced with this
/// prefix to avoid colliding with the original message's receipt /
/// outbox row. The prefix contains a `:` and message ids are UUIDs, so
/// no legitimate message id can collide with a prefixed key.
pub const REDACTION_LEDGER_PREFIX: &str = "redaction:";

/// Canonical signing input for a federated edit envelope. Same
/// construction rules as [`redaction_signing_input`]; the
/// [`annex_federation::EDIT_SIGNING_DOMAIN_V1`] first line keeps the
/// three envelope families (message / redaction / edit) mutually
/// non-verifiable.
pub fn edit_signing_input(envelope: &FederatedEditEnvelope) -> String {
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        annex_federation::EDIT_SIGNING_DOMAIN_V1,
        envelope.edit_id,
        envelope.message_id,
        envelope.channel_id,
        envelope.content,
        envelope.originating_server,
        envelope.edited_by,
        envelope.attestation_ref,
        envelope.created_at
    )
}

/// Canonical SHA-256 of the edit signing input. Stored in the receipt
/// ledger under the `edit:`-prefixed edit_id.
pub fn edit_envelope_hash(envelope: &FederatedEditEnvelope) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(edit_signing_input(envelope).as_bytes());
    hex::encode(hasher.finalize())
}

/// Receipt-ledger / outbox key prefix for edit envelopes. Keyed on the
/// per-event `edit_id` (NOT the message_id) because one message can be
/// edited many times — each edit event is its own delivery.
pub const EDIT_LEDGER_PREFIX: &str = "edit:";

/// Errors specific to the freshness gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshnessRejection {
    /// `created_at` could not be parsed as ISO 8601 / RFC 3339.
    Unparseable,
    /// `created_at` is too far in the past for live delivery.
    TooOld,
    /// `created_at` is far enough in the future to indicate clock
    /// skew or deliberate forward-dating.
    TooFarInFuture,
}

/// Federation envelope delivery mode. Live envelopes go through the
/// strict freshness gate; catch-up envelopes are allowed to be older
/// than the live window but still must be signature- and replay-valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryMode {
    Live,
    Catchup,
}

impl DeliveryMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DeliveryMode::Live => "live",
            DeliveryMode::Catchup => "catchup",
        }
    }
}

/// Decides whether an envelope's `created_at` is acceptable for the
/// given delivery mode. The `now` parameter is injectable so tests
/// can pin the clock; the production caller uses `annex_types::clock::Timestamp::now()`.
pub fn check_freshness(
    created_at: &str,
    now: annex_types::clock::Timestamp,
    freshness_window_seconds: i64,
    future_skew_seconds: i64,
    mode: DeliveryMode,
) -> Result<(), FreshnessRejection> {
    let parsed = annex_types::clock::Timestamp::parse_rfc3339(created_at)
        .map_err(|_| FreshnessRejection::Unparseable)?;
    let age = now.whole_seconds_since(parsed);
    if age < -future_skew_seconds {
        return Err(FreshnessRejection::TooFarInFuture);
    }
    if mode == DeliveryMode::Live && age > freshness_window_seconds {
        return Err(FreshnessRejection::TooOld);
    }
    Ok(())
}

/// Database message timestamps are SQLite UTC (`YYYY-MM-DD HH:MM:SS`).
/// Federation signs RFC3339 timestamps, including an explicit timezone. Convert
/// before signing so the strict receiver validates exactly the bytes we sent;
/// never replace an old message's creation time with the current time.
pub(crate) fn outbound_message_timestamp(value: &str) -> Result<String, String> {
    let utc = match annex_types::clock::Timestamp::parse_rfc3339(value) {
        Ok(timestamp) => timestamp,
        Err(_) => annex_types::clock::Timestamp::parse_sqlite_fractional(value)
            .map_err(|_| "message.created_at is not a valid UTC database timestamp".to_string())?,
    };
    Ok(utc.to_rfc3339_z())
}

/// Parses an attestation reference string into `(commitment_hex, topic)`.
///
/// The expected format is `"topic:commitment_hex"` where both parts are non-empty.
/// Topics may contain colons (e.g., `"annex:server:v1:abc123"`), so the split
/// happens on the *last* colon.
pub(crate) fn parse_attestation_ref(
    attestation_ref: &str,
) -> Result<(&str, &str), FederationError> {
    match attestation_ref.rsplit_once(':') {
        Some((topic, commitment)) if !topic.is_empty() && !commitment.is_empty() => {
            Ok((commitment, topic))
        }
        _ => Err(FederationError::Forbidden(
            "Invalid attestation ref format".to_string(),
        )),
    }
}

/// Federation orchestration. Holds an `Arc<AppState>` so it can be
/// constructed cheaply per-request from a handler's
/// `Extension<Arc<AppState>>`.
pub struct FederationService {
    state: Arc<AppState>,
}

impl FederationService {
    pub fn new(state: Arc<AppState>) -> Self {
        Self { state }
    }

    /// `POST /api/federation/handshake` orchestration.
    pub async fn process_handshake(
        &self,
        payload: HandshakeRequest,
    ) -> Result<VrpValidationReport, FederationError> {
        let state = self.state.clone();

        crate::federation_application::spawn_blocking(state.clone(), move || authority_transaction(&state, || {
            let mut conn = state.pool.get().map_err(pool_err)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            // 1. Resolve remote instance ID and public key from base_url
            tracing::debug!("Resolving instance for base_url: {}", payload.base_url);
            let (remote_instance_id, public_key_hex) =
                repo::find_instance_id_and_key(&tx, &payload.base_url)
                    .map_err(|e| {
                        tracing::error!("Instance resolution failed: {:?}", e);
                        FederationError::DbError(e)
                    })?
                    .ok_or_else(|| FederationError::UnknownRemote(payload.base_url.clone()))?;

            // 1b. Verify current enrolled dual authority over the handshake payload.
            let handshake_json = serde_json::to_string(&payload.handshake)?;
            let signing_payload = format!("{}\n{}", payload.base_url, handshake_json);
            verify_federation_signature(&state, 
                &public_key_hex,
                &payload.signature,
                signing_payload.as_bytes(),
            )?;

            // 2. Process handshake
            tracing::debug!(
                "Processing handshake for instance id: {}",
                remote_instance_id
            );
            let policy = state
                .policy
                .read()
                .map_err(|_| FederationError::LockPoisoned)?;

            let report = process_incoming_handshake_in_transaction(
                &tx,
                state.server_id,
                &policy,
                remote_instance_id,
                &payload.handshake,
            )
            .map_err(|e| {
                tracing::error!("Handshake failed: {:?}", e);
                FederationError::Handshake(e)
            })?;

            // Emit FEDERATION_ESTABLISHED to persistent log
            let observe_payload = EventPayload::FederationEstablished {
                remote_url: payload.base_url.clone(),
                alignment_status: report.alignment_status.to_string(),
            };
            crate::emit_and_broadcast(
                &tx,
                state.server_id,
                &payload.base_url,
                &observe_payload,
                &state.observe_tx,
                &state,
            ).map_err(|error| FederationError::Observation(error.to_string()))?;

            crate::federation_authority::before_commit_on(&tx, &state)
                .map_err(|_| FederationError::InvalidSignature("Authority changed before handshake commit".into()))?;
            tx.commit()?;
            Ok::<_, FederationError>(report)
        }))
        .await
        .map_err(pool_err)?
    }

    /// `GET /api/federation/vrp-root` orchestration.
    pub async fn current_vrp_root(&self) -> Result<GetRootResponse, FederationError> {
        let state = self.state.clone();
        crate::federation_application::spawn_blocking(state.clone(), move || authority_transaction(&state, || {
            let (root_hex, leaf_count) = {
                let tree = state
                    .merkle_tree
                    .lock()
                    .map_err(|_| FederationError::LockPoisoned)?;
                (tree.root_hex(), tree.next_index)
            };

            let conn = state.pool.get().map_err(pool_err)?;
            let updated_at = repo::root_updated_at(&conn, &root_hex)?;

            Ok::<_, FederationError>(GetRootResponse {
                root_hex,
                leaf_count,
                updated_at,
            })
        }))
        .await
        .map_err(pool_err)?
    }

    /// `POST /api/federation/attest-membership` orchestration.
    /// Returns the `pseudonym_id` derived locally for the attested identity.
    ///
    /// Dispatches to the v1 or v2 verifier based on the peer's
    /// `protocol_version`. v1 (legacy / default) verifies a 2-signal proof
    /// against `state.membership_vkey` and derives the nullifier as
    /// `Poseidon(commitment, topic)`. v2 verifies a 5-signal proof against
    /// `state.membership_vkey_v2`, cross-checks `publicSignals[3]` against
    /// the server-recomputed `topic_hash_for_v2(payload.topic)`, and uses
    /// the secret-derived nullifier from `publicSignals[2]`. v2 attestations
    /// are rejected with `409 Conflict` when the receiving server has not
    /// loaded the v2 vkey (i.e., `"v2"` is not in
    /// `Config::security.enabled_zk_versions`).
    pub async fn attest_membership(
        &self,
        payload: AttestationRequest,
    ) -> Result<String, FederationError> {
        // 0. Reject HUMAN participant_type — only local identity proofs may
        //    attest HUMAN status. Federation peers must not be able to inject
        //    HUMAN-typed identities.
        if payload.participant_type == "HUMAN" {
            return Err(FederationError::ZkVerification(
                "HUMAN participant_type is not permitted via federation attestation".to_string(),
            ));
        }

        // Resolve protocol version up-front so the wire-format check fires
        // before any DB or network I/O.
        let protocol_version = payload.protocol_version.as_deref().unwrap_or("v1");
        if protocol_version != "v2" {
            return Err(FederationError::ZkVerification("legacy federation membership proofs require explicit migration; current attestation requires v2".into()));
        }

        // v2 input-shape validation runs BEFORE the network round-trip so
        // a malformed v2 envelope is rejected deterministically without
        // probing the peer. The cross-check against `remote_root` happens
        // later, after we fetch the peer's current root.
        struct V2Inputs {
            public_signals: Vec<annex_identity::zk::Fr>,
            canonical_nullifier_hex: String,
            expected_topic_hash: annex_identity::zk::Fr,
        }
        let v2_inputs: Option<V2Inputs> = if protocol_version == "v2" {
            let raw_public_signals = payload.public_signals.as_ref().ok_or_else(|| {
                FederationError::ZkVerification(
                    "v2 attestation must include publicSignals".to_string(),
                )
            })?;
            if raw_public_signals.len() != 5 {
                return Err(FederationError::ZkVerification(format!(
                    "v2 attestation publicSignals must have length 5, got {}",
                    raw_public_signals.len()
                )));
            }
            let public_signals_json = serde_json::to_string(raw_public_signals)?;
            let public_signals = parse_public_signals(&public_signals_json).map_err(|e| {
                FederationError::ZkVerification(format!("invalid publicSignals format: {e}"))
            })?;

            // Topic-binding: same rule as `verify-membership` — the proof
            // is bound to whatever the prover put in `topicHash`, so the
            // server MUST require it to equal the canonical hash of
            // `payload.topic`. Without this a malicious prover could
            // reuse a v2 proof for topic A as a v2 attestation for
            // topic B.
            let expected_topic_hash = topic_hash_for_v2(&payload.topic).map_err(|e| {
                FederationError::ZkVerification(format!(
                    "failed to derive topicHash for v2 attestation: {e}"
                ))
            })?;
            if public_signals[3] != expected_topic_hash {
                return Err(FederationError::ZkVerification(
                    "v2 publicSignals[3] (topicHash) does not match the canonical hash of \
                     payload.topic — the proof is bound to a different topic"
                        .to_string(),
                ));
            }

            // Cross-check claimed scalars against the proof's public
            // signals so a single field mismatch surfaces as a 400 instead
            // of being routed into the verifier as a tampered input.
            let claimed_nullifier_hex = payload.nullifier_hex.as_deref().ok_or_else(|| {
                FederationError::ZkVerification(
                    "v2 attestation must include nullifierHex".to_string(),
                )
            })?;
            let canonical_nullifier_hex = fr_to_canonical_hex(public_signals[2]);
            if claimed_nullifier_hex.to_ascii_lowercase() != canonical_nullifier_hex {
                return Err(FederationError::ZkVerification(
                    "v2 nullifierHex does not match publicSignals[2]".to_string(),
                ));
            }

            if let Some(claimed_topic_hash_hex) = payload.topic_hash_hex.as_deref() {
                let claimed_topic_hash_fr =
                    parse_fr_from_hex(claimed_topic_hash_hex).map_err(|e| {
                        FederationError::ZkVerification(format!("invalid topicHashHex: {e}"))
                    })?;
                if claimed_topic_hash_fr != expected_topic_hash {
                    return Err(FederationError::ZkVerification(
                        "v2 topicHashHex does not match canonical hash of payload.topic"
                            .to_string(),
                    ));
                }
            } else {
                return Err(FederationError::ZkVerification(
                    "v2 attestation must include topicHashHex".to_string(),
                ));
            }

            Some(V2Inputs {
                public_signals,
                canonical_nullifier_hex,
                expected_topic_hash,
            })
        } else {
            None
        };

        // 1. Verify Request Origin (Resolve Instance)
        let originating_server = payload.originating_server.clone();
        let state = self.state.clone();
        let (remote_instance_id, public_key_hex) = crate::federation_application::spawn_blocking(state.clone(), {
            let state = state.clone();
            move || authority_transaction(&state, || {
                let conn = state.pool.get().map_err(pool_err)?;
                repo::find_instance_id_and_key(&conn, &originating_server)
                    .map_err(FederationError::DbError)?
                    .ok_or_else(|| FederationError::UnknownRemote(originating_server.clone()))
            })
        })
        .await
        .map_err(pool_err)??;

        // Verify Signature. The signing input includes the protocol version
        // and the v2-specific scalars when v2 is declared, so a peer cannot
        // tamper with the version field on the wire — flipping v2 → v1 (or
        // stripping the field entirely) breaks the signature.
        let signing_message = attestation_signing_bytes(&payload)?;
        verify_federation_signature(&state, &public_key_hex, &payload.signature, &signing_message)?;

        // 2. Fetch Remote Root (with timeout and redirect protection against SSRF)
        // Defence-in-depth: even though the originating_server matches a
        // known instance row (administrator-controlled), block private /
        // loopback / link-local hosts so a misconfigured peer entry cannot
        // turn this endpoint into an SSRF probe of internal services.
        // `federation.allow_private_peer_addresses` lifts the private-address
        // half for deployments whose peers really are on a LAN, container
        // network or VPN; malformed and non-http(s) URLs stay refused.
        if crate::api_link_preview::is_peer_url_disallowed(
            &payload.originating_server,
            self.state.federation_config.allow_private_peer_addresses,
        ) {
            return Err(FederationError::Forbidden(format!(
                "originating_server {} resolves to a private or reserved address",
                payload.originating_server
            )));
        }
        let root_response = crate::services::federation_delivery::request_root(state.clone(), remote_instance_id)
            .await.map_err(FederationError::RemoteServer)?;
        let remote_root_hex = root_response.root_hex;

        // 3. Verify ZK Proof
        let remote_root_fr = parse_fr_from_hex(&remote_root_hex)
            .map_err(|e| FederationError::ZkVerification(format!("Invalid root hex: {e}")))?;
        let commitment_fr = parse_fr_from_hex(&payload.commitment)
            .map_err(|e| FederationError::ZkVerification(format!("Invalid commitment hex: {e}")))?;

        // Finalise the public-inputs vector and pick the canonical
        // nullifier we will store in `federated_identities`. For v1 the
        // server recomputes the nullifier from `Poseidon(commitment,
        // topic)`. For v2 the nullifier is secret-derived inside the
        // circuit and carried in `public_signals[2]`; the server only
        // cross-checks it against the peer's claim. The
        // `publicSignals[0]` (root) check requires the network round-trip
        // result, so it fires here.
        let (_public_inputs, nullifier_hex) = if let Some(v2) = v2_inputs {
            if v2.public_signals[0] != remote_root_fr {
                return Err(FederationError::ZkVerification(
                    "v2 publicSignals[0] does not match remote root_hex".to_string(),
                ));
            }
            if v2.public_signals[1] != commitment_fr {
                return Err(FederationError::ZkVerification(
                    "v2 publicSignals[1] does not match payload.commitment".to_string(),
                ));
            }
            // expected_topic_hash already validated against publicSignals[3] above.
            // Keep the fifth (challenge) signal in the verified input vector:
            // the shipped membership_v2 circuit binds it cryptographically.
            // An attestation records peer-proven membership; it does not mint
            // a local login session or consume this server's login challenges.
            let _ = v2.expected_topic_hash;
            (v2.public_signals, v2.canonical_nullifier_hex)
        } else {
            let v1_inputs = vec![remote_root_fr, commitment_fr];
            let v1_nullifier =
                derive_nullifier_hex(&payload.commitment, &payload.topic).map_err(|e| {
                    FederationError::IdentityDerivation(format!("Failed to derive nullifier: {e}"))
                })?;
            (v1_inputs, v1_nullifier)
        };

        let valid = verify_stark_proof(
            &payload.proof,
            payload.public_signals.as_deref().ok_or_else(|| FederationError::ZkVerification("membership public signals are missing".into()))?,
            annex_membership_proof::Circuit::MembershipV2,
        ).map_err(|e| {
            FederationError::ZkVerification(format!("Proof verification error: {e}"))
        })?;

        if !valid {
            return Err(FederationError::ZkVerification("Invalid proof".to_string()));
        }

        // 4. Persist Attestation (federated_identities + platform_identities + graph node)
        //    in a single transaction.
        crate::federation_application::spawn_blocking(state.clone(), move || authority_transaction(&state, || {
            let mut conn = state.pool.get().map_err(pool_err)?;

            verify_federation_signature(&state, &public_key_hex, &payload.signature, &attestation_signing_bytes(&payload)?)?;

            // Derive local identifiers from the version-correct nullifier.
            let pseudonym_id =
                derive_pseudonym_id(&payload.topic, &nullifier_hex).map_err(|e| {
                    FederationError::IdentityDerivation(format!("Failed to derive pseudonym: {e}"))
                })?;

            let node_type = match payload.participant_type.as_str() {
                "HUMAN" => {
                    return Err(FederationError::ZkVerification(
                        "HUMAN participant_type is not permitted via federation attestation"
                            .to_string(),
                    ));
                }
                "AI_AGENT" => NodeType::AiAgent,
                "COLLECTIVE" => NodeType::Collective,
                "BRIDGE" => NodeType::Bridge,
                "SERVICE" => NodeType::Service,
                _ => {
                    return Err(FederationError::ZkVerification(format!(
                        "unknown participant type: {}",
                        payload.participant_type
                    )));
                }
            };

            // IMMEDIATE for the same reason as the send path: this reads
            // before it writes, and a DEFERRED snapshot conflict fails
            // instantly rather than waiting out `busy_timeout`.
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(FederationError::DbError)?;

            repo::upsert_federated_identity(
                &tx,
                state.server_id,
                remote_instance_id,
                &payload.commitment,
                &pseudonym_id,
                &payload.topic,
                &remote_root_hex,
            )
            .map_err(FederationError::DbError)?;

            repo::upsert_platform_identity(
                &tx,
                state.server_id,
                &pseudonym_id,
                &payload.participant_type,
            )
            .map_err(FederationError::DbError)?;

            ensure_graph_node(
                &tx,
                state.server_id,
                &pseudonym_id,
                node_type,
                None, // metadata_json
            )
            .map_err(|e| match e {
                GraphError::DatabaseError(err) => FederationError::DbError(err),
                _ => FederationError::DbError(rusqlite::Error::ToSqlConversionFailure(Box::new(e))),
            })?;

            crate::federation_authority::before_commit_on(&tx, &state).map_err(|_| FederationError::InvalidSignature("authority retired before commit".into()))?;

            tx.commit().map_err(FederationError::DbError)?;

            Ok::<_, FederationError>(pseudonym_id)
        }))
        .await
        .map_err(pool_err)?
    }

    /// `GET /api/federation/channels` orchestration.
    pub async fn list_federated_channels(&self) -> Result<Vec<Channel>, FederationError> {
        let state = self.state.clone();
        crate::federation_application::spawn_blocking(state.clone(), move || authority_transaction(&state, || {
            let conn = state.pool.get().map_err(pool_err)?;
            list_federated_channels(&conn, state.server_id).map_err(FederationError::Channel)
        }))
        .await
        .map_err(pool_err)?
    }

    /// `POST /api/federation/channels/:channelId/join` orchestration.
    pub async fn join_federated_channel(
        &self,
        channel_id: String,
        payload: JoinFederatedChannelRequest,
    ) -> Result<(), FederationError> {
        let state = self.state.clone();

        crate::federation_application::spawn_blocking(state.clone(), move || authority_transaction(&state, || {
            let conn = state.pool.get().map_err(pool_err)?;

            // 1. Verify Originating Server is known + ACTIVE
            let instance = repo::find_instance_by_base_url(&conn, &payload.originating_server)
                .map_err(FederationError::DbError)?
                .ok_or_else(|| {
                    FederationError::UnknownRemote(payload.originating_server.clone())
                })?;

            if instance.status != "ACTIVE" {
                return Err(FederationError::Forbidden(format!(
                    "Instance {} is not active",
                    payload.originating_server
                )));
            }

            // 1.5. Verify Active Federation Agreement
            if !repo::has_active_agreement(&conn, state.server_id, instance.id)
                .map_err(FederationError::DbError)?
            {
                return Err(FederationError::Forbidden(format!(
                    "No active federation agreement with {}",
                    payload.originating_server
                )));
            }
            // Traffic is the liveness signal the expiry task was documented to
            // rely on and never actually received: nothing else moves
            // `updated_at` on a healthy link, so every agreement deactivated
            // itself `agreement_ttl_days` after first contact. Guarded to at
            // most one write per peer per day.
            let _ = annex_federation::touch_agreement(&conn, state.server_id, instance.id);

            // 2. Verify Signature (newline-delimited to prevent field-boundary ambiguity)
            let message = format!("{}\n{}", channel_id, payload.pseudonym_id);
            verify_federation_signature(&state, 
                &instance.public_key_hex,
                &payload.signature,
                message.as_bytes(),
            )?;

            // 3. Verify Federated Identity Exists for this remote
            if !repo::federated_identity_exists(&conn, instance.id, &payload.pseudonym_id)
                .map_err(FederationError::DbError)?
            {
                return Err(FederationError::Forbidden(format!(
                    "Identity {} not attested for instance {}",
                    payload.pseudonym_id, payload.originating_server
                )));
            }

            // 4. Verify the channel exists and is actually federated.
            //
            // `receive_federated_message` performs exactly this check before
            // accepting content; the join path next to it did not, so
            // `federation_scope` — the operator's declaration of which
            // channels leave this server — governed messages but not
            // membership. A peer with a valid agreement, a valid signature
            // and an attested identity could enrol its users into a channel
            // marked `Local`, after which those pseudonyms appear in the
            // member list, in `list_members` and in the trust graph.
            //
            // The message path's own scope check still refused their
            // content, so this was contained — but a gate that only some of
            // a set of sibling paths apply is the shape that eventually lets
            // something through, and containment by a second check is not a
            // reason to leave the first one missing.
            let channel = annex_channels::get_channel(&conn, &channel_id)
                .map_err(FederationError::Channel)?;
            if !matches!(
                channel.federation_scope,
                annex_types::FederationScope::Federated
            ) {
                return Err(FederationError::Forbidden(format!(
                    "Channel {channel_id} is not federated"
                )));
            }

            // 5. The channel's own join policy.
            //
            // Federation used to stop at the scope check above and insert the
            // member. Everything the local join enforces — the channel's
            // `required_capabilities_json`, its agents-only restriction, the
            // conflict and partial-alignment rules, its `agent_min_alignment`,
            // and whether the identity is active on this server at all — was
            // applied to people who joined through the front door and to
            // nobody who arrived through federation. A remote peer could
            // enrol a human into a channel the operator had marked
            // agents-only, or a poorly-aligned agent into one that states a
            // minimum, simply by asking the other way.
            //
            // The same function the local path calls, not a copy of it: a
            // second copy is how these diverged, and the divergence is silent
            // from both sides.
            let identity = annex_identity::get_platform_identity(
                &conn,
                state.server_id,
                &payload.pseudonym_id,
            )
            .map_err(|_| {
                FederationError::Forbidden(format!(
                    "{} has no platform identity on this server",
                    payload.pseudonym_id
                ))
            })?;
            crate::services::channel_policy::check_join_policy(
                &conn,
                state.server_id,
                &channel,
                &identity,
            )
            .map_err(|e| match e {
                crate::services::channel_policy::JoinRefusal::Forbidden(m) => {
                    FederationError::Forbidden(m)
                }
                // No `Internal` variant here; `RemoteServer` is the 500-mapped
                // one. The distinction that matters is kept — a refusal the
                // peer caused is a 403, a failure on our side is a 500 — and
                // the message names which.
                crate::services::channel_policy::JoinRefusal::Internal(m) => {
                    FederationError::RemoteServer(m)
                }
            })?;

            // 6. Add Member
            add_member(&conn, state.server_id, &channel_id, &payload.pseudonym_id)
                .map_err(FederationError::Channel)?;

            Ok::<(), FederationError>(())
        }))
        .await
        .map_err(pool_err)?
    }

    /// `POST /api/federation/messages` orchestration. Persists the
    /// envelope and broadcasts the resulting message to local
    /// subscribers. Idempotent: a duplicate message_id is accepted
    /// without re-broadcasting.
    pub async fn receive_federated_message(
        &self,
        envelope: FederatedMessageEnvelope,
    ) -> Result<(), FederationError> {
        self.receive_federated_message_with_mode(envelope, DeliveryMode::Live)
            .await
    }

    pub(crate) async fn receive_federated_message_with_mode(
        &self,
        envelope: FederatedMessageEnvelope,
        delivery_mode: DeliveryMode,
    ) -> Result<(), FederationError> {
        // Enforce the same per-message content cap that local WS messages
        // honour. Without this, a federated peer (signed envelopes still
        // pass signature verification) could push messages up to axum's
        // 2 MiB body cap into our `messages` table, well beyond what local
        // clients are allowed to send. Bound it before any DB I/O.
        if envelope.content.len() > FEDERATION_MAX_MESSAGE_CONTENT_LEN {
            return Err(FederationError::Forbidden(format!(
                "Federated message content exceeds maximum length of {FEDERATION_MAX_MESSAGE_CONTENT_LEN} bytes"
            )));
        }

        let state = self.state.clone();
        let channel_id_for_broadcast = envelope.channel_id.clone();

        let inserted = crate::federation_application::spawn_blocking(state.clone(), {
            let state = state.clone();
            move || authority_transaction(&state, || {
                let conn = state.pool.get().map_err(pool_err)?;

                // 1. Resolve Remote Instance
                let instance = repo::find_instance_by_base_url(&conn, &envelope.originating_server)
                    .map_err(FederationError::DbError)?
                    .ok_or_else(|| {
                        FederationError::UnknownRemote(envelope.originating_server.clone())
                    })?;

                if instance.status != "ACTIVE" {
                    return Err(FederationError::Forbidden(format!(
                        "Instance {} is not active",
                        envelope.originating_server
                    )));
                }

                // 1.4. Freshness gate (v2 envelopes only — v1 peers
                //      never advertised support for this and would be
                //      surprised by sudden rejection). v2 envelopes
                //      delivered live must be within the configured
                //      freshness window and not far-future-skewed.
                let envelope_version = envelope
                    .envelope_version
                    .as_deref()
                    .unwrap_or(annex_federation::FEDERATED_MESSAGE_ENVELOPE_V1);
                if envelope_version == annex_federation::FEDERATED_MESSAGE_ENVELOPE_V2 {
                    let fed_cfg = &state.federation_config;
                    match check_freshness(
                        &envelope.created_at,
                        annex_types::clock::Timestamp::now(),
                        fed_cfg.freshness_window_seconds,
                        fed_cfg.future_skew_seconds,
                        delivery_mode,
                    ) {
                        Ok(()) => {}
                        Err(FreshnessRejection::Unparseable) => {
                            return Err(FederationError::Forbidden(
                                "envelope.created_at is not RFC 3339 / ISO 8601".to_string(),
                            ));
                        }
                        Err(FreshnessRejection::TooOld) => {
                            return Err(FederationError::Forbidden(format!(
                                "envelope created_at {} is older than the live freshness window ({}s) — use the catch-up endpoint",
                                envelope.created_at, fed_cfg.freshness_window_seconds
                            )));
                        }
                        Err(FreshnessRejection::TooFarInFuture) => {
                            return Err(FederationError::Forbidden(format!(
                                "envelope created_at {} is more than {}s in the future",
                                envelope.created_at, fed_cfg.future_skew_seconds
                            )));
                        }
                    }
                }

                // 1.5. Verify Active Federation Agreement
                if !repo::has_active_agreement(&conn, state.server_id, instance.id)
                    .map_err(FederationError::DbError)?
                {
                    return Err(FederationError::Forbidden(format!(
                        "No active federation agreement with {}",
                        envelope.originating_server
                    )));
                }
                // Traffic is the liveness signal the expiry task was documented to
                // rely on and never actually received: nothing else moves
                // `updated_at` on a healthy link, so every agreement deactivated
                // itself `agreement_ttl_days` after first contact. Guarded to at
                // most one write per peer per day.
                let _ = annex_federation::touch_agreement(&conn, state.server_id, instance.id);

                // 2. Verify Signature
                let signing_input = message_signing_input(&envelope);
                verify_federation_signature(&state, 
                    &instance.public_key_hex,
                    &envelope.signature,
                    signing_input.as_bytes(),
                )?;

                // 3. Parse Attestation Ref to get Commitment and Topic
                let (commitment_hex, _topic) = parse_attestation_ref(&envelope.attestation_ref)?;

                // 4. Verify Sender in Federated Identities
                let identity =
                    repo::find_federated_identity_by_commitment(&conn, instance.id, commitment_hex)
                        .map_err(FederationError::DbError)?
                        .ok_or_else(|| {
                            FederationError::Forbidden(format!(
                                "Identity with commitment {commitment_hex} not attested"
                            ))
                        })?;

                // 4.5. Stale attestation check: if a root was recorded at
                // verification time, compare against the remote's current
                // root. A mismatch means the remote Merkle tree has changed
                // since attestation, so the proof may no longer be valid.
                //
                // SSRF defence-in-depth: skip the freshness callback if the
                // peer's base_url is not an allowed peer address — by default
                // that includes private/loopback/link-local hosts, unless
                // `federation.allow_private_peer_addresses` is set. Peers are administratively trusted, but a misconfigured
                // peer entry (e.g. `http://localhost:9090`) would otherwise
                // turn this code path into an outbound probe of internal
                // services on every received message. We log the skip rather
                // than rejecting the message, because the freshness check is
                // a soft "log on mismatch / continue on network error" gate,
                // not a hard authorization step.
                if !identity.root_hex_at_verification.is_empty()
                    && !crate::api_link_preview::is_peer_url_disallowed(
                        &envelope.originating_server,
                        state.federation_config.allow_private_peer_addresses,
                    )
                {
                    let root_url =
                        format!("{}/api/federation/vrp-root", envelope.originating_server);
                    let remote_root_result: Result<String, String> = (|| {
                        if let Some(route) = annex_federation::public_host::HostedRoute::parse(&root_url) {
                            // This block already runs on spawn_blocking. Drive
                            // the async transport on the existing Tokio runtime.
                            let response = tokio::runtime::Handle::current().block_on(annex_federation::public_host::request(&route, "GET", Default::default(), &[], 1024 * 1024))?;
                            if !(200..300).contains(&response.status) { return Err(format!("remote vrp-root returned {}", response.status)); }
                            let body: serde_json::Value = serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
                            return body.get("root_hex").and_then(|v| v.as_str()).map(str::to_owned).ok_or_else(|| "missing root_hex in response".into());
                        }
                        let client = reqwest::blocking::Client::builder()
                            .connect_timeout(FEDERATION_HTTP_CONNECT_TIMEOUT)
                            .timeout(FEDERATION_HTTP_TIMEOUT)
                            .redirect(reqwest::redirect::Policy::none())
                            .build()
                            .map_err(|e| e.to_string())?;
                        let resp = client.get(&root_url).send().map_err(|e| e.to_string())?;
                        if !resp.status().is_success() {
                            return Err(format!("remote vrp-root returned {}", resp.status()));
                        }
                        let body: serde_json::Value = resp.json().map_err(|e| e.to_string())?;
                        body.get("root_hex")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                            .ok_or_else(|| "missing root_hex in response".to_string())
                    })();

                    match remote_root_result {
                        Ok(current_remote_root)
                            if current_remote_root != identity.root_hex_at_verification =>
                        {
                            tracing::warn!(
                                sender = %envelope.sender_pseudonym,
                                originating_server = %envelope.originating_server,
                                stored_root = %identity.root_hex_at_verification,
                                current_root = %current_remote_root,
                                "federated identity attestation is stale: remote root has changed"
                            );
                            return Err(FederationError::Forbidden(
                                "attestation stale, re-verification required".to_string(),
                            ));
                        }
                        Ok(_) => { /* roots match — attestation is still valid */ }
                        Err(e) => {
                            // Log but do not block — network errors should
                            // not reject valid messages.
                            tracing::debug!(
                                originating_server = %envelope.originating_server,
                                "could not verify remote root for stale attestation check: {}", e
                            );
                        }
                    }
                }

                // 5. Verify Channel exists and is Federated
                let channel = annex_channels::get_channel(&conn, &envelope.channel_id)
                    .map_err(FederationError::Channel)?;
                let is_federated = matches!(
                    channel.federation_scope,
                    annex_types::FederationScope::Federated
                );
                if !is_federated {
                    return Err(FederationError::Forbidden(format!(
                        "Channel {} is not federated",
                        envelope.channel_id
                    )));
                }

                // 6. Verify Membership (Local Pseudonym)
                let is_member = annex_channels::is_member(
                    &conn,
                    state.server_id,
                    &envelope.channel_id,
                    &identity.pseudonym_id,
                )
                .map_err(FederationError::Channel)?;
                if !is_member {
                    return Err(FederationError::Forbidden(format!(
                        "User {} is not a member of channel {}",
                        identity.pseudonym_id, envelope.channel_id
                    )));
                }

                // 6.5. Federation receipt ledger + message insert.
                //
                //   * If we have NOT seen (remote_instance_id, message_id)
                //     before, insert a receipt row and let the message
                //     INSERT proceed.
                //   * If we HAVE seen it and the envelope hash matches,
                //     this is a benign replay (e.g. outbox retry against
                //     a peer that ack'd late). Skip the insert+broadcast
                //     so the receiver-side flow is idempotent.
                //   * If we HAVE seen it and the envelope hash DIFFERS,
                //     someone is presenting a forged or mutated
                //     envelope under a captured message_id. Reject.
                //
                // Receipt insert + message insert MUST commit atomically.
                // Prior to this transaction, the receipt INSERT ran under
                // autocommit, then `create_message` ran as a separate
                // implicit transaction. If `create_message` failed for a
                // transient reason (SQLITE_BUSY, disk full, FK violation
                // because the channel was deleted between membership check
                // and message insert), the receipt was still committed —
                // the next outbox retry from the peer would find the
                // receipt with a matching hash, return Ok(None), and the
                // message would be SILENTLY DROPPED forever. Wrapping
                // both inserts in IMMEDIATE forces the SQLite writer lock
                // up front and ensures either both rows land or neither
                // does, so the peer's retry has a chance to succeed.
                let env_hash = message_envelope_hash(&envelope);
                let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)
                    .map_err(FederationError::DbError)?;
                require_legacy_channel(&tx, state.server_id, &envelope.channel_id, Some(&envelope.message_id))?;

                let tombstoned: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM federation_catchup_tombstones WHERE remote_instance_id = ?1 AND message_id = ?2 AND channel_id = ?3)",
                    rusqlite::params![instance.id, &envelope.message_id, &envelope.channel_id],
                    |row| row.get(0),
                )?;
                if tombstoned { return Ok(None); }

                let receipt_existing: Option<String> = tx
                    .query_row(
                        "SELECT envelope_hash FROM federation_message_receipts \
                         WHERE remote_instance_id = ?1 AND message_id = ?2",
                        rusqlite::params![instance.id, &envelope.message_id],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(FederationError::DbError)?;

                if let Some(prior_hash) = receipt_existing {
                    if prior_hash != env_hash {
                        tracing::warn!(
                            remote_instance_id = instance.id,
                            message_id = %envelope.message_id,
                            prior_hash = %prior_hash,
                            new_hash = %env_hash,
                            "federation receipt mismatch: same message_id, different envelope hash"
                        );
                        return Err(FederationError::Forbidden(
                            "envelope hash does not match prior receipt for this message_id"
                                .to_string(),
                        ));
                    }
                    // Benign duplicate — no insert, no broadcast. The tx
                    // drops without commit, releasing the writer lock.
                    return Ok(None);
                }

                tx.execute(
                    "INSERT INTO federation_message_receipts \
                     (remote_instance_id, message_id, envelope_hash, envelope_created_at, delivery_mode) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        instance.id,
                        &envelope.message_id,
                        &env_hash,
                        &envelope.created_at,
                        delivery_mode.as_str(),
                    ],
                )
                .map_err(FederationError::DbError)?;

                // 7. Insert Message (idempotent on UNIQUE message_id).
                // The UNIQUE constraint on messages.message_id is the
                // legacy idempotency path; under the receipt-ledger
                // changes above it should be unreachable in practice
                // (the receipt check rejects duplicates earlier), but
                // we keep the constraint-violation arm for defence in
                // depth against direct DB writes or schema oddities.
                // Encrypt the federated body at rest; broadcast plaintext.
                let params = CreateMessageParams {
                    channel_id: envelope.channel_id.clone(),
                    message_id: envelope.message_id.clone(),
                    sender_pseudonym: identity.pseudonym_id.clone(),
                    content: state.message_cipher().encrypt(&envelope.content)?,
                    reply_to_message_id: None,
                };

                let origin_time = annex_types::clock::Timestamp::parse_rfc3339(&envelope.created_at)
                    .map_err(|_| FederationError::Forbidden("invalid origin timestamp".into()))?

                    .to_sqlite();
                let inserted = match create_message_at(&tx, &params, Some(&origin_time)) {
                    Ok(mut msg) => {
                        msg.content = envelope.content.clone();
                        Some(msg)
                    }
                    Err(annex_channels::ChannelError::Database(
                        rusqlite::Error::SqliteFailure(code, _),
                    )) if code.code == rusqlite::ErrorCode::ConstraintViolation => None,
                    Err(e) => return Err(FederationError::Channel(e)),
                };

                crate::federation_authority::before_commit_on(&tx, &state).map_err(|_| FederationError::InvalidSignature("authority retired before commit".into()))?;

                tx.commit().map_err(FederationError::DbError)?;
                Ok(inserted)
            })
        })
        .await
        .map_err(pool_err)??;

        // 8. Broadcast (idempotent skip when no row was inserted)
        if let Some(msg) = inserted {
            let out = OutgoingMessage::Message(msg.into());
            match serde_json::to_string(&out) {
                Ok(json) => {
                    state
                        .connection_manager
                        .broadcast(&channel_id_for_broadcast, json)
                        .await;
                }
                Err(e) => {
                    tracing::error!(
                        channel_id = %channel_id_for_broadcast,
                        "failed to serialize federated message for broadcast: {}", e
                    );
                }
            }
        }

        Ok(())
    }

    /// `POST /api/federation/redactions` orchestration (ADR-0011
    /// tombstone protocol).
    ///
    /// Verification chain, mirroring [`Self::receive_federated_message`]
    /// where the concerns overlap:
    ///
    /// 1. Envelope shape: kind/version/reason validated against the
    ///    constants in `annex_federation`.
    /// 2. Originating instance is known + ACTIVE, with an active
    ///    federation agreement.
    /// 3. Freshness gate — always enforced (the redaction protocol is
    ///    new, so there are no legacy peers to grandfather).
    /// 4. Ed25519 signature over [`redaction_signing_input`] verifies
    ///    against the originating server's published key.
    /// 5. **Origin authority**: a receipt for the ORIGINAL message must
    ///    exist from the SAME peer instance. Only the server that
    ///    delivered a message may redact it — a peer can never redact
    ///    locally-authored messages or messages delivered by a
    ///    different peer.
    /// 6. **Redactor authority**: for `reason != "moderation"`,
    ///    `redacted_by` must equal the stored row's `sender_pseudonym`.
    ///    `moderation` redactions are accepted on the originating
    ///    server's signature alone — the channel lives on that server
    ///    and its moderators govern it (sovereignty model).
    /// 7. Idempotency: a redaction receipt (keyed
    ///    `redaction:<message_id>`) with a matching envelope hash is a
    ///    benign replay; a hash mismatch is rejected.
    ///
    /// Effect: `content` is blanked and `deleted_at` set on the local
    /// row; `message_id`, `created_at`, and `sender_pseudonym` are kept
    /// for audit (same shape as a local soft delete). The receipt and
    /// the UPDATE commit atomically (IMMEDIATE transaction — same
    /// rationale as the [F32] fix on the message path).
    ///
    /// Returns the channel id when the redaction was applied, `None`
    /// for benign replays and for messages already hard-deleted by
    /// retention.
    #[allow(clippy::too_many_lines)]
    pub async fn receive_federated_redaction(
        &self,
        envelope: FederatedRedactionEnvelope,
    ) -> Result<Option<String>, FederationError> {
        self.receive_federated_redaction_with_mode(envelope, DeliveryMode::Live)
            .await
    }

    pub(crate) async fn receive_federated_redaction_with_mode(
        &self,
        envelope: FederatedRedactionEnvelope,
        delivery_mode: DeliveryMode,
    ) -> Result<Option<String>, FederationError> {
        // 1. Envelope shape — cheap rejects before any DB I/O.
        if envelope.envelope_kind != annex_federation::FEDERATED_ENVELOPE_KIND_REDACTION {
            return Err(FederationError::Forbidden(format!(
                "unexpected envelopeKind '{}' (expected '{}')",
                envelope.envelope_kind,
                annex_federation::FEDERATED_ENVELOPE_KIND_REDACTION
            )));
        }
        if envelope.envelope_version != annex_federation::FEDERATED_REDACTION_ENVELOPE_V1 {
            return Err(FederationError::Forbidden(format!(
                "unsupported redaction envelope version '{}'",
                envelope.envelope_version
            )));
        }
        if !annex_federation::REDACTION_REASONS.contains(&envelope.redaction_reason.as_str()) {
            return Err(FederationError::Forbidden(format!(
                "invalid redaction_reason '{}' (expected one of: {})",
                envelope.redaction_reason,
                annex_federation::REDACTION_REASONS.join(", ")
            )));
        }

        let state = self.state.clone();
        let applied_channel = crate::federation_application::spawn_blocking(state.clone(), {
            let state = state.clone();
            move || authority_transaction(&state, || {
                let conn = state.pool.get().map_err(pool_err)?;

                // 2. Resolve + gate the originating instance.
                let instance = repo::find_instance_by_base_url(&conn, &envelope.originating_server)
                    .map_err(FederationError::DbError)?
                    .ok_or_else(|| {
                        FederationError::UnknownRemote(envelope.originating_server.clone())
                    })?;
                if instance.status != "ACTIVE" {
                    return Err(FederationError::Forbidden(format!(
                        "Instance {} is not active",
                        envelope.originating_server
                    )));
                }
                if !repo::has_active_agreement(&conn, state.server_id, instance.id)
                    .map_err(FederationError::DbError)?
                {
                    return Err(FederationError::Forbidden(format!(
                        "No active federation agreement with {}",
                        envelope.originating_server
                    )));
                }
                // Traffic is the liveness signal the expiry task was documented to
                // rely on and never actually received: nothing else moves
                // `updated_at` on a healthy link, so every agreement deactivated
                // itself `agreement_ttl_days` after first contact. Guarded to at
                // most one write per peer per day.
                let _ = annex_federation::touch_agreement(&conn, state.server_id, instance.id);

                // 3. Freshness gate.
                let fed_cfg = &state.federation_config;
                match check_freshness(
                    &envelope.created_at,
                    annex_types::clock::Timestamp::now(),
                    fed_cfg.freshness_window_seconds,
                    fed_cfg.future_skew_seconds,
                    delivery_mode,
                ) {
                    Ok(()) => {}
                    Err(FreshnessRejection::Unparseable) => {
                        return Err(FederationError::Forbidden(
                            "envelope.created_at is not RFC 3339 / ISO 8601".to_string(),
                        ));
                    }
                    Err(FreshnessRejection::TooOld) => {
                        return Err(FederationError::Forbidden(format!(
                            "redaction created_at {} is older than the live freshness window ({}s)",
                            envelope.created_at, fed_cfg.freshness_window_seconds
                        )));
                    }
                    Err(FreshnessRejection::TooFarInFuture) => {
                        return Err(FederationError::Forbidden(format!(
                            "redaction created_at {} is more than {}s in the future",
                            envelope.created_at, fed_cfg.future_skew_seconds
                        )));
                    }
                }

                // 4. Signature.
                verify_federation_signature(&state, 
                    &instance.public_key_hex,
                    &envelope.signature,
                    redaction_signing_input(&envelope).as_bytes(),
                )?;

                // 5. Origin authority: we must hold a receipt for the
                //    ORIGINAL message from this same peer.
                let original_receipt: Option<String> = conn
                    .query_row(
                        "SELECT envelope_hash FROM federation_message_receipts \
                         WHERE remote_instance_id = ?1 AND message_id = ?2",
                        rusqlite::params![instance.id, &envelope.message_id],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(FederationError::DbError)?;
                if original_receipt.is_none() {
                    return Err(FederationError::Forbidden(format!(
                        "no receipt for message {} from {} — only the delivering peer may redact",
                        envelope.message_id, envelope.originating_server
                    )));
                }

                // 6. Local row + redactor authority. A missing row means
                //    retention already hard-deleted it — record the
                //    receipt (idempotency) and report "nothing to do".
                let local_row: Option<(String, String, Option<String>)> = conn
                    .query_row(
                        "SELECT channel_id, sender_pseudonym, deleted_at \
                         FROM messages WHERE message_id = ?1",
                        rusqlite::params![&envelope.message_id],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .optional()
                    .map_err(FederationError::DbError)?;

                if let Some((_, ref sender, _)) = local_row {
                    if envelope.redaction_reason != "moderation" && &envelope.redacted_by != sender
                    {
                        return Err(FederationError::Forbidden(format!(
                            "redactor {} is not the sender of message {}",
                            envelope.redacted_by, envelope.message_id
                        )));
                    }
                }

                // 7. Receipt + UPDATE, atomically.
                let env_hash = redaction_envelope_hash(&envelope);
                let ledger_key = format!("{REDACTION_LEDGER_PREFIX}{}", envelope.message_id);
                let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)
                    .map_err(FederationError::DbError)?;
                require_legacy_channel(&tx, state.server_id, &envelope.channel_id, Some(&envelope.message_id))?;

                let prior: Option<String> = tx
                    .query_row(
                        "SELECT envelope_hash FROM federation_message_receipts \
                         WHERE remote_instance_id = ?1 AND message_id = ?2",
                        rusqlite::params![instance.id, &ledger_key],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(FederationError::DbError)?;
                if let Some(prior_hash) = prior {
                    if prior_hash != env_hash {
                        tracing::warn!(
                            remote_instance_id = instance.id,
                            message_id = %envelope.message_id,
                            "redaction receipt mismatch: same id, different signed body"
                        );
                        return Err(FederationError::Forbidden(
                            "envelope hash does not match prior receipt for this redaction"
                                .to_string(),
                        ));
                    }
                    // Benign replay. Drop the tx without commit.
                    return Ok(None);
                }

                tx.execute(
                    "INSERT INTO federation_message_receipts \
                     (remote_instance_id, message_id, envelope_hash, envelope_created_at, delivery_mode) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![instance.id, &ledger_key, &env_hash, &envelope.created_at, delivery_mode.as_str()],
                )
                .map_err(FederationError::DbError)?;

                let applied = if let Some((channel_id, _, deleted_at)) = local_row {
                    if deleted_at.is_none() {
                        tx.execute(
                            "UPDATE messages SET content = '', deleted_at = datetime('now') \
                             WHERE message_id = ?1",
                            rusqlite::params![&envelope.message_id],
                        )
                        .map_err(FederationError::DbError)?;
                    }
                    // The edit audit contains earlier message bodies. A remote
                    // deletion must purge them in the same transaction too.
                    tx.execute("DELETE FROM message_edits WHERE message_id = ?1", [&envelope.message_id])?;
                    // Re-read the (now blanked) row so the broadcast
                    // payload matches what the local-delete flow sends.
                    let updated = annex_channels::get_message(&tx, &envelope.message_id)
                        .map_err(FederationError::Channel)?;
                    Some((channel_id, updated))
                } else {
                    tracing::debug!(
                        message_id = %envelope.message_id,
                        "federated redaction for a message already removed by retention"
                    );
                    None
                };

                crate::federation_authority::before_commit_on(&tx, &state).map_err(|_| FederationError::InvalidSignature("authority retired before commit".into()))?;

                tx.commit().map_err(FederationError::DbError)?;
                Ok(applied)
            })
        })
        .await
        .map_err(pool_err)??;

        // Broadcast the deletion to local subscribers so open clients
        // blank the message in place, mirroring the local-delete flow
        // (`OutgoingMessage::MessageDeleted`).
        if let Some((channel_id, updated)) = applied_channel {
            let out = OutgoingMessage::MessageDeleted(updated.into());
            match serde_json::to_string(&out) {
                Ok(json) => {
                    state.connection_manager.broadcast(&channel_id, json).await;
                }
                Err(e) => {
                    tracing::error!(
                        channel_id = %channel_id,
                        "failed to serialize federated redaction broadcast: {}", e
                    );
                }
            }
            return Ok(Some(channel_id));
        }

        Ok(None)
    }

    /// `POST /api/federation/edits` orchestration: applies a signed
    /// federated edit to the local copy of a previously delivered
    /// message.
    ///
    /// Shares the verification chain of
    /// [`Self::receive_federated_redaction`] (instance + agreement,
    /// freshness, signature, origin-receipt authority) with these
    /// edit-specific rules:
    ///
    /// * **Editor authority**: `edited_by` must equal the stored row's
    ///   `sender_pseudonym`. There is no moderation-edit concept —
    ///   moderators delete, they don't rewrite.
    /// * **Origin enforces its own edit window**: the receiver does not
    ///   re-check the edit window; the origin already enforced
    ///   ownership + window before signing (sovereignty model, same as
    ///   moderation redactions).
    /// * **Ordering**: the edit is applied only when the local row's
    ///   `edited_at` is NULL or not newer than the envelope's
    ///   `created_at`. Both timestamps are minted by the origin server,
    ///   so the comparison is skew-free; an out-of-order older edit is
    ///   receipt-recorded but does not regress newer content.
    /// * **Tombstone wins**: an edit for a locally deleted (redacted)
    ///   message is receipt-recorded but never resurrects content.
    /// * **Audit parity**: an applied edit saves the prior content to
    ///   `message_edits`, exactly like a local edit.
    ///
    /// Idempotency is keyed on the per-event `edit:<edit_id>` receipt
    /// (one message may be edited many times). Returns the channel id
    /// when applied, `None` for replays / stale edits / deleted or
    /// missing rows.
    #[allow(clippy::too_many_lines)]
    pub async fn receive_federated_edit(
        &self,
        envelope: FederatedEditEnvelope,
    ) -> Result<Option<String>, FederationError> {
        self.receive_federated_edit_with_mode(envelope, DeliveryMode::Live)
            .await
    }

    pub(crate) async fn receive_federated_edit_with_mode(
        &self,
        envelope: FederatedEditEnvelope,
        delivery_mode: DeliveryMode,
    ) -> Result<Option<String>, FederationError> {
        // 1. Envelope shape — cheap rejects before any DB I/O.
        if envelope.envelope_kind != annex_federation::FEDERATED_ENVELOPE_KIND_EDIT {
            return Err(FederationError::Forbidden(format!(
                "unexpected envelopeKind '{}' (expected '{}')",
                envelope.envelope_kind,
                annex_federation::FEDERATED_ENVELOPE_KIND_EDIT
            )));
        }
        if envelope.envelope_version != annex_federation::FEDERATED_EDIT_ENVELOPE_V1 {
            return Err(FederationError::Forbidden(format!(
                "unsupported edit envelope version '{}'",
                envelope.envelope_version
            )));
        }
        if envelope.edit_id.trim().is_empty() {
            return Err(FederationError::Forbidden(
                "edit_id must not be empty".to_string(),
            ));
        }
        if envelope.content.trim().is_empty() {
            return Err(FederationError::Forbidden(
                "edited content must not be empty".to_string(),
            ));
        }
        if envelope.content.len() > FEDERATION_MAX_MESSAGE_CONTENT_LEN {
            return Err(FederationError::Forbidden(format!(
                "Federated edit content exceeds maximum length of {FEDERATION_MAX_MESSAGE_CONTENT_LEN} bytes"
            )));
        }

        let state = self.state.clone();
        let applied_channel = crate::federation_application::spawn_blocking(state.clone(), {
            let state = state.clone();
            move || authority_transaction(&state, || {
                let conn = state.pool.get().map_err(pool_err)?;

                // 2. Resolve + gate the originating instance.
                let instance = repo::find_instance_by_base_url(&conn, &envelope.originating_server)
                    .map_err(FederationError::DbError)?
                    .ok_or_else(|| {
                        FederationError::UnknownRemote(envelope.originating_server.clone())
                    })?;
                if instance.status != "ACTIVE" {
                    return Err(FederationError::Forbidden(format!(
                        "Instance {} is not active",
                        envelope.originating_server
                    )));
                }
                if !repo::has_active_agreement(&conn, state.server_id, instance.id)
                    .map_err(FederationError::DbError)?
                {
                    return Err(FederationError::Forbidden(format!(
                        "No active federation agreement with {}",
                        envelope.originating_server
                    )));
                }
                // Traffic is the liveness signal the expiry task was documented to
                // rely on and never actually received: nothing else moves
                // `updated_at` on a healthy link, so every agreement deactivated
                // itself `agreement_ttl_days` after first contact. Guarded to at
                // most one write per peer per day.
                let _ = annex_federation::touch_agreement(&conn, state.server_id, instance.id);

                // 3. Freshness gate.
                let fed_cfg = &state.federation_config;
                match check_freshness(
                    &envelope.created_at,
                    annex_types::clock::Timestamp::now(),
                    fed_cfg.freshness_window_seconds,
                    fed_cfg.future_skew_seconds,
                    delivery_mode,
                ) {
                    Ok(()) => {}
                    Err(FreshnessRejection::Unparseable) => {
                        return Err(FederationError::Forbidden(
                            "envelope.created_at is not RFC 3339 / ISO 8601".to_string(),
                        ));
                    }
                    Err(FreshnessRejection::TooOld) => {
                        return Err(FederationError::Forbidden(format!(
                            "edit created_at {} is older than the live freshness window ({}s)",
                            envelope.created_at, fed_cfg.freshness_window_seconds
                        )));
                    }
                    Err(FreshnessRejection::TooFarInFuture) => {
                        return Err(FederationError::Forbidden(format!(
                            "edit created_at {} is more than {}s in the future",
                            envelope.created_at, fed_cfg.future_skew_seconds
                        )));
                    }
                }

                // 4. Signature.
                verify_federation_signature(&state, 
                    &instance.public_key_hex,
                    &envelope.signature,
                    edit_signing_input(&envelope).as_bytes(),
                )?;

                // 5. Origin authority: receipt for the ORIGINAL message
                //    from this same peer must exist.
                let original_receipt: Option<String> = conn
                    .query_row(
                        "SELECT envelope_hash FROM federation_message_receipts \
                         WHERE remote_instance_id = ?1 AND message_id = ?2",
                        rusqlite::params![instance.id, &envelope.message_id],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(FederationError::DbError)?;
                if original_receipt.is_none() {
                    return Err(FederationError::Forbidden(format!(
                        "no receipt for message {} from {} — only the delivering peer may edit",
                        envelope.message_id, envelope.originating_server
                    )));
                }

                // 6. Local row + editor authority.
                let local_row: Option<(String, String, Option<String>, String)> = conn
                    .query_row(
                        "SELECT channel_id, sender_pseudonym, deleted_at, content \
                         FROM messages WHERE message_id = ?1",
                        rusqlite::params![&envelope.message_id],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .optional()
                    .map_err(FederationError::DbError)?;

                if let Some((_, ref sender, _, _)) = local_row {
                    if &envelope.edited_by != sender {
                        return Err(FederationError::Forbidden(format!(
                            "editor {} is not the sender of message {}",
                            envelope.edited_by, envelope.message_id
                        )));
                    }
                }

                // 7. Receipt + audit + conditional UPDATE, atomically.
                let env_hash = edit_envelope_hash(&envelope);
                let ledger_key = format!("{EDIT_LEDGER_PREFIX}{}", envelope.edit_id);
                let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)
                    .map_err(FederationError::DbError)?;
                require_legacy_channel(&tx, state.server_id, &envelope.channel_id, Some(&envelope.message_id))?;

                let prior: Option<String> = tx
                    .query_row(
                        "SELECT envelope_hash FROM federation_message_receipts \
                         WHERE remote_instance_id = ?1 AND message_id = ?2",
                        rusqlite::params![instance.id, &ledger_key],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(FederationError::DbError)?;
                if let Some(prior_hash) = prior {
                    if prior_hash != env_hash {
                        tracing::warn!(
                            remote_instance_id = instance.id,
                            edit_id = %envelope.edit_id,
                            "edit receipt mismatch: same edit_id, different signed body"
                        );
                        return Err(FederationError::Forbidden(
                            "envelope hash does not match prior receipt for this edit".to_string(),
                        ));
                    }
                    // Benign replay. Drop the tx without commit.
                    return Ok(None);
                }

                tx.execute(
                    "INSERT INTO federation_message_receipts \
                     (remote_instance_id, message_id, envelope_hash, envelope_created_at, delivery_mode) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![instance.id, &ledger_key, &env_hash, &envelope.created_at, delivery_mode.as_str()],
                )
                .map_err(FederationError::DbError)?;

                let applied = match local_row {
                    Some((channel_id, _, None, prior_content)) => {
                        // Conditional on ordering: do not regress a
                        // newer edit with an out-of-order older one.
                        // Both timestamps were minted by the origin;
                        // datetime() normalizes the two storage formats
                        // ('YYYY-MM-DD HH:MM:SS' vs RFC 3339).
                        state.message_cipher().decrypt(&prior_content)?;
                        let stored_content = state.message_cipher().encrypt(&envelope.content)?;
                        let updated_rows = tx
                            .execute(
                                "UPDATE messages SET content = ?1, edited_at = datetime(?2) \
                                 WHERE message_id = ?3 \
                                   AND (edited_at IS NULL OR datetime(edited_at) <= datetime(?2))",
                                rusqlite::params![
                                    &stored_content,
                                    &envelope.created_at,
                                    &envelope.message_id
                                ],
                            )
                            .map_err(FederationError::DbError)?;
                        if updated_rows > 0 {
                            // Audit parity with local edits.
                            tx.execute(
                                "INSERT INTO message_edits (message_id, old_content) VALUES (?1, ?2)",
                                rusqlite::params![&envelope.message_id, &prior_content],
                            )
                            .map_err(FederationError::DbError)?;
                            let mut updated = annex_channels::get_message(&tx, &envelope.message_id)
                                .map_err(FederationError::Channel)?;
                            state.message_cipher().decrypt_in_place(&mut updated.content)?;
                            Some((channel_id, updated))
                        } else {
                            tracing::debug!(
                                message_id = %envelope.message_id,
                                edit_id = %envelope.edit_id,
                                "federated edit is older than the local row's edited_at — skipped"
                            );
                            None
                        }
                    }
                    Some((_, _, Some(_), _)) => {
                        // Tombstone wins: never resurrect deleted content.
                        tracing::debug!(
                            message_id = %envelope.message_id,
                            "federated edit for a deleted message — skipped"
                        );
                        None
                    }
                    None => {
                        tracing::debug!(
                            message_id = %envelope.message_id,
                            "federated edit for a message already removed by retention"
                        );
                        None
                    }
                };

                crate::federation_authority::before_commit_on(&tx, &state).map_err(|_| FederationError::InvalidSignature("authority retired before commit".into()))?;

                tx.commit().map_err(FederationError::DbError)?;
                Ok(applied)
            })
        })
        .await
        .map_err(pool_err)??;

        // Broadcast the edit to local subscribers, mirroring the
        // local-edit flow (`OutgoingMessage::MessageEdited`).
        if let Some((channel_id, updated)) = applied_channel {
            let out = OutgoingMessage::MessageEdited(updated.into());
            match serde_json::to_string(&out) {
                Ok(json) => {
                    state.connection_manager.broadcast(&channel_id, json).await;
                }
                Err(e) => {
                    tracing::error!(
                        channel_id = %channel_id,
                        "failed to serialize federated edit broadcast: {}", e
                    );
                }
            }
            return Ok(Some(channel_id));
        }

        Ok(None)
    }

    /// `POST /api/federation/rtx` orchestration. Returns
    /// `(bundle_id, delivered_count)`.
    #[allow(clippy::too_many_lines)]
    pub async fn receive_federated_rtx(
        &self,
        envelope: FederatedRtxEnvelope,
    ) -> Result<(String, usize), FederationError> {
        let state = self.state.clone();
        let bundle_id_for_response = envelope.bundle.bundle_id.clone();

        let origin_peer_id = {
            let state = state.clone();
            let origin = envelope.provenance.origin_server.clone();
            crate::federation_application::spawn_blocking(state.clone(), move || {
                let conn = state.pool.get().map_err(pool_err)?;
                let peer = repo::find_instance_by_base_url(&conn, &origin)?.ok_or_else(|| FederationError::UnknownRemote(origin))?;
                if peer.status != "ACTIVE" { return Err(FederationError::Forbidden("RTX origin is not active".into())); }
                Ok::<_, FederationError>(peer.id)
            }).await.map_err(pool_err)??
        };
        crate::rtx_authority::refresh_remote_bundle(state.clone(), origin_peer_id, &envelope.bundle).await
            .map_err(|_| FederationError::InvalidSignature("current original author authority could not be admitted".into()))?;

        // Onward obligations commit with the bundle and authenticated receipt.
        let (delivered_count, deliveries): (
            usize,
            Vec<(String, String)>,
        ) = crate::federation_application::spawn_blocking(state.clone(), {
            let state = state.clone();
            move || authority_transaction(&state, || {
                let mut conn = state.pool.get().map_err(pool_err)?;

                // 1. Resolve relaying server instance
                let instance = repo::find_instance_by_base_url(&conn, &envelope.relaying_server)
                    .map_err(FederationError::DbError)?
                    .ok_or_else(|| {
                        FederationError::UnknownRemote(envelope.relaying_server.clone())
                    })?;

                if instance.status != "ACTIVE" {
                    return Err(FederationError::Forbidden(format!(
                        "Instance {} is not active",
                        envelope.relaying_server
                    )));
                }

                // 1.4. Structural bounds BEFORE any signature work.
                //
                // `/api/federation/rtx` has no auth middleware in front of it,
                // so a 500-hop envelope from anywhere should cost a bounds check
                // rather than 500 Ed25519 verifications.
                annex_rtx::validate_provenance_structure(&envelope.provenance).map_err(|e| {
                    FederationError::Forbidden(format!("invalid relay provenance: {e}"))
                })?;
                if envelope.provenance.bundle_id != envelope.bundle.bundle_id {
                    return Err(FederationError::Forbidden(
                        "provenance names a different bundle than the envelope carries"
                            .to_string(),
                    ));
                }

                // 1.5. Circular relay prevention.
                //
                // Fail closed on an unknown local URL: every check below is a
                // comparison against it, so an empty value turns cycle
                // detection into cycle detection that silently passes. The
                // previous code guarded the comparison with
                // `!local_url.is_empty()`, which chose the other direction.
                let local_url = state
                    .public_url
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                if local_url.is_empty() {
                    return Err(FederationError::Forbidden(
                        "this server has no public URL, so it cannot prove it is not already \
                         in the relay path"
                            .to_string(),
                    ));
                }
                if envelope
                    .provenance
                    .hops
                    .iter()
                    .any(|h| h.server == local_url)
                    || envelope.provenance.origin_server == local_url
                {
                    return Err(FederationError::Forbidden(
                        "circular relay detected: local server already in relay path".to_string(),
                    ));
                }

                // 1.55. "B relayed A's bundle" and "B wrote a bundle and put A's
                // name on it" were the same envelope until this line. The bundle
                // names its own source server; the provenance names an origin.
                // If they disagree, one of them is a claim about somebody else.
                if envelope.bundle.source_server != envelope.provenance.origin_server {
                    return Err(FederationError::Forbidden(format!(
                        "the bundle says it came from {} and the provenance says {}",
                        envelope.bundle.source_server, envelope.provenance.origin_server
                    )));
                }

                // 1.6. The origin's own attestation.
                //
                // Every hop signature is made by a relayer, so a chain of them
                // proves only that some servers handled the bundle — never that
                // the server named as the origin published it. This is the one
                // signature a relayer cannot forge.
                let origin_instance =
                    repo::find_instance_by_base_url(&conn, &envelope.provenance.origin_server)
                        .map_err(FederationError::DbError)?
                        .ok_or_else(|| {
                            FederationError::UnknownRemote(format!(
                                "origin server {} is not a known instance",
                                envelope.provenance.origin_server
                            ))
                        })?;
                if origin_instance.status != "ACTIVE" {
                    return Err(FederationError::Forbidden(format!(
                        "origin instance {} is not active",
                        envelope.provenance.origin_server
                    )));
                }

                match envelope.provenance.origin.as_ref() {
                    Some(attestation) => {
                        // The digest the origin signed omits `reasoning_chain`,
                        // so it verifies whether or not an upstream hop stripped
                        // it for a `ReflectionSummariesOnly` peer — which is the
                        // whole reason it is a separate digest from
                        // `rtx_bundle_content_hash`.
                        let payload = match attestation.version {
                            3 => annex_rtx::origin_attestation_payload_v3(&envelope.bundle,
                                &envelope.provenance.origin_server, &attestation.reasoning_commitment, attestation.max_hops,
                                attestation.contract.as_ref().ok_or_else(|| FederationError::Forbidden("RTX v3 origin contract is missing".into()))?),
                            2 => annex_rtx::origin_attestation_payload_v2(&envelope.bundle,
                                &envelope.provenance.origin_server, &attestation.reasoning_commitment, attestation.max_hops),
                            1 if envelope.relaying_server == envelope.provenance.origin_server => annex_rtx::origin_attestation_payload(
                            &envelope.bundle.bundle_id,
                            &envelope.provenance.origin_server,
                            &envelope.bundle.source_pseudonym,
                            envelope.bundle.created_at,
                            &envelope.bundle.vrp_handshake_ref,
                            &annex_rtx::scope_invariant_content_digest(&envelope.bundle),
                            &attestation.reasoning_commitment,
                            attestation.max_hops,
                            ),
                            1 => return Err(FederationError::Forbidden("legacy RTX origin attestation cannot authenticate tags and caveats across relays; origin must republish with attestation v2".into())),
                            _ => return Err(FederationError::Forbidden("unsupported RTX origin attestation version".into())),
                        };
                        let digest = <sha2::Sha256 as sha2::Digest>::digest(payload.as_bytes());
                        verify_federation_history(&state, 
                            &origin_instance.public_key_hex,
                            &attestation.signature,
                            digest.as_slice(),
                        )
                        .map_err(|e| {
                            FederationError::InvalidSignature(format!(
                                "origin attestation for {} does not verify: {e}",
                                envelope.provenance.origin_server
                            ))
                        })?;

                        // 1.65. A relayer may REMOVE a reasoning chain — that is
                        // the transfer scope working. It may not ADD or alter
                        // one, and the commitment is what tells those apart.
                        if let Some(chain) = envelope.bundle.reasoning_chain.as_deref() {
                            if annex_rtx::reasoning_commitment(Some(chain))
                                != attestation.reasoning_commitment
                            {
                                return Err(FederationError::Forbidden(
                                    "the reasoning chain is not the one the origin published"
                                        .to_string(),
                                ));
                            }
                        }

                        // 1.7. TTL. The publisher's budget, bounded by this
                        // operator's ceiling.
                        let budget = (attestation.max_hops as usize)
                            .min(annex_rtx::RTX_HOP_CEILING);
                        if envelope.provenance.hops.len() > budget {
                            return Err(FederationError::Forbidden(format!(
                                "relay chain is {} hops, over the budget of {budget}",
                                envelope.provenance.hops.len()
                            )));
                        }

                        // 1.8. The hop chain itself.
                        if envelope.provenance.hops.is_empty() {
                            return Err(FederationError::Forbidden(
                                "an attested envelope must carry at least one relay hop"
                                    .to_string(),
                            ));
                        }
                        let last_hop = envelope.provenance.hops.last().expect("non-empty");
                        if last_hop.server != envelope.relaying_server {
                            return Err(FederationError::Forbidden(format!(
                                "the last relay hop names {} but the envelope was sent by {}",
                                last_hop.server, envelope.relaying_server
                            )));
                        }
                        if envelope.provenance.hops[0].server != envelope.provenance.origin_server {
                            return Err(FederationError::Forbidden(
                                "the first relay hop is not the origin server".to_string(),
                            ));
                        }

                        let payloads = annex_rtx::hop_payloads(
                            &envelope.provenance,
                            &attestation.signature,
                            &local_url,
                        );
                        let last_index = payloads.len() - 1;
                        let mut unverifiable: Vec<String> = Vec::new();
                        for (i, (hop, payload)) in envelope
                            .provenance
                            .hops
                            .iter()
                            .zip(payloads.iter())
                            .enumerate()
                        {
                            let key = if hop.server == envelope.provenance.origin_server {
                                Some(origin_instance.public_key_hex.clone())
                            } else if hop.server == envelope.relaying_server {
                                Some(instance.public_key_hex.clone())
                            } else {
                                repo::find_instance_by_base_url(&conn, &hop.server)
                                    .map_err(FederationError::DbError)?
                                    .map(|i| i.public_key_hex)
                            };
                            match key {
                                Some(pk) => {
                                    let digest = <sha2::Sha256 as sha2::Digest>::digest(
                                        payload.as_bytes(),
                                    );
                                    verify_federation_history(&state, &pk, &hop.signature, digest.as_slice())
                                        .map_err(|e| {
                                            FederationError::InvalidSignature(format!(
                                                "relay hop {i} ({}) does not verify: {e}",
                                                hop.server
                                            ))
                                        })?;
                                }
                                None => {
                                    // In A -> B -> C -> D, D may know A and C
                                    // but not B. Refusing would make multi-hop
                                    // work only in a fully-provisioned mesh,
                                    // which defeats the point of relaying; the
                                    // chained `prev_chain_digest` means the
                                    // hop we DO verify is cryptographically
                                    // accountable for what it claims the middle
                                    // was. So: the origin and the immediate
                                    // relayer must always verify, and an
                                    // unknown middle is recorded rather than
                                    // trusted silently.
                                    if i == 0 || i == last_index {
                                        return Err(FederationError::UnknownRemote(format!(
                                            "relay hop {i} ({}) is not a known instance",
                                            hop.server
                                        )));
                                    }
                                    unverifiable.push(hop.server.clone());
                                }
                            }
                        }
                        if !unverifiable.is_empty() {
                            tracing::warn!(
                                bundle_id = %envelope.bundle.bundle_id,
                                origin = %envelope.provenance.origin_server,
                                relayer = %envelope.relaying_server,
                                unverifiable = ?unverifiable,
                                "accepted a relayed RTX bundle with hops this server cannot \
                                 verify; the immediate relayer vouches for them"
                            );
                        }

                        // 1.9. The last hop's content hash has to be the bundle
                        // that actually arrived.
                        let received_hash = rtx_bundle_content_hash(&envelope.bundle);
                        if last_hop.content_hash != received_hash {
                            return Err(FederationError::Forbidden(
                                "the last relay hop's content hash is not the bundle received"
                                    .to_string(),
                            ));
                        }
                    }
                    None => return Err(FederationError::InvalidSignature("RTX requires independently verified origin provenance; legacy records require explicit recovery".into())),
                }

                // 2. Verify active federation agreement and check transfer scope
                let transfer_scope_str =
                    repo::active_agreement_transfer_scope(&conn, state.server_id, instance.id)
                        .map_err(FederationError::DbError)?
                        .ok_or_else(|| {
                            FederationError::Forbidden(format!(
                                "No active federation agreement with {}",
                                envelope.relaying_server
                            ))
                        })?;

                let agreement_scope =
                    parse_transfer_scope(&transfer_scope_str).ok_or_else(|| {
                        FederationError::Forbidden(
                            "Federation agreement has invalid transfer scope".to_string(),
                        )
                    })?;
                let policy = state.policy.read().map_err(|_| FederationError::LockPoisoned)?;
                if !policy.federation_enabled {
                    return Err(FederationError::Forbidden("RTX federation is disabled by server policy".into()));
                }
                let agreement_scope = crate::services::rtx_service::configured_transfer_scope(agreement_scope, &policy);
                drop(policy);

                if agreement_scope < VrpTransferScope::ReflectionSummariesOnly {
                    return Err(FederationError::Forbidden(
                        "Federation agreement does not permit RTX transfer".to_string(),
                    ));
                }

                // 3. Verify server signature on the envelope. The signing
                //    payload binds a hash of the bundle content we actually
                //    received (computed here, before any scope stripping), so a
                //    relaying / MITM peer that altered the bundle's content,
                //    tags, author, or timestamp produces a different hash and
                //    fails verification — it cannot forge the origin's signature.
                let content_hash = rtx_bundle_content_hash(&envelope.bundle);
                let signing_payload = rtx_relay_signing_payload(
                    &envelope.bundle.bundle_id,
                    &envelope.relaying_server,
                    &envelope.provenance.origin_server,
                    &envelope.provenance.relay_path,
                    &content_hash,
                );
                verify_federation_signature(&state, 
                    &instance.public_key_hex,
                    &envelope.signature,
                    signing_payload.as_bytes(),
                )?;

                // 4. Validate bundle structure
                validate_bundle_structure(&envelope.bundle).map_err(|e| {
                    FederationError::Forbidden(format!("Invalid bundle structure: {e}"))
                })?;

                crate::rtx_authority::verify_remote_bundle(&conn, &state, &envelope.bundle)
                    .map_err(|_| FederationError::InvalidSignature("current original author authority rejected the RTX bundle".into()))?;

                // 4b. Enforce redacted topics from the federation agreement.
                //
                // An error here means this server cannot READ what the peer
                // declared, which is not the same as the peer declaring
                // nothing — and `check_redacted_topics` returns `Ok(())`
                // immediately on an empty list, so conflating them made an
                // unreadable handshake into unrestricted access. Refusing the
                // bundle is the conservative direction: the peer is told its
                // traffic was rejected rather than having its own stated
                // restrictions quietly not applied to it.
                let redacted_topics = repo::active_agreement_redacted_topics(
                    &conn,
                    state.server_id,
                    instance.id,
                )
                .map_err(|e| {
                    FederationError::Forbidden(format!(
                        "cannot determine this peer's declared redacted topics, so its \
                         bundle cannot be accepted: {e}"
                    ))
                })?;
                if !redacted_topics.is_empty() {
                    check_redacted_topics(&envelope.bundle, &redacted_topics).map_err(|e| {
                        FederationError::Forbidden(format!("redacted topic violation: {e}"))
                    })?;
                }

                // 5. Enforce the local federation agreement's transfer scope
                //    on the bundle (may strip reasoning_chain when our
                //    agreement is ReflectionSummariesOnly).
                let scoped_bundle =
                    enforce_transfer_scope(&envelope.bundle, agreement_scope)
                        .map_err(|e| FederationError::Forbidden(e.to_string()))?;

                // 6. Begin transaction for all writes (bundle, transfer log, deliveries)
                let domain_tags_json = serde_json::to_string(&scoped_bundle.domain_tags)
                    .map_err(FederationError::Serialization)?;
                let caveats_json = serde_json::to_string(&scoped_bundle.caveats)
                    .map_err(FederationError::Serialization)?;
                let provenance_json = serde_json::to_string(&envelope.provenance)
                    .map_err(FederationError::Serialization)?;

                // IMMEDIATE — read-then-write, as in the send path.
                let tx = conn
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .map_err(FederationError::DbError)?;

                // Re-evaluate the accepted contract in the same writer snapshot
                // as storage. A policy or handshake mutation cannot widen a
                // bundle's earlier signed restriction set.
                let negotiated = crate::services::rtx_contract::peer_contract(&tx, &state, instance.id)
                    .map_err(FederationError::Forbidden)?;
                if envelope.provenance.origin.as_ref().map(|o|o.version).unwrap_or(1)<3 && !negotiated.is_legacy_compatible() {
                    return Err(FederationError::Forbidden("restricted RTX requires signed origin attestation v3; origin must re-handshake and republish".into()));
                }
                let rtx_contract = annex_rtx::provenance_contract(&envelope.provenance)
                    .map_err(FederationError::Forbidden)?.intersect(&negotiated);
                crate::services::rtx_contract::require_peer_support(&tx, &state, instance.id, &rtx_contract)
                    .map_err(FederationError::Forbidden)?;
                let now = crate::services::rtx_contract::now_ms().map_err(FederationError::Forbidden)?;
                crate::services::rtx_contract::require_live(&tx, &state, &scoped_bundle.bundle_id, now)
                    .map_err(FederationError::Forbidden)?;
                annex_rtx::check_bundle_contract(&envelope.bundle, &rtx_contract, now).map_err(FederationError::Forbidden)?;

                // Store bundle with provenance (idempotent on duplicate bundle_id).
                let inserted = repo::insert_rtx_bundle(
                    &tx,
                    state.server_id,
                    &scoped_bundle.bundle_id,
                    &scoped_bundle.source_pseudonym,
                    &scoped_bundle.source_server,
                    &domain_tags_json,
                    &scoped_bundle.summary,
                    scoped_bundle.reasoning_chain.as_deref(),
                    &caveats_json,
                    scoped_bundle.created_at as i64,
                    &scoped_bundle.signature,
                    &scoped_bundle.vrp_handshake_ref,
                    &provenance_json,
                )
                .map_err(FederationError::DbError)?;

                crate::services::rtx_service::record_authenticated_rtx_receipt(
                    &tx, state.server_id, &envelope, inserted,
                )?;
                crate::services::rtx_contract::retain(&tx, &state, &scoped_bundle, &rtx_contract)
                    .map_err(FederationError::Forbidden)?;
                if !inserted {
                    // An exact retry or a separately authenticated path to the
                    // same origin never repeats fanout or onward relay.
                    crate::federation_authority::before_commit_on(&tx, &state).map_err(|_| FederationError::InvalidSignature("authority retired before commit".into()))?;
                    tx.commit().map_err(FederationError::DbError)?;
                    return Ok((0_usize, Vec::<(String, String)>::new()));
                }

                // 7. Log the federated transfer (receive-side audit row).
                let redactions = if scoped_bundle.reasoning_chain.is_none()
                    && envelope.bundle.reasoning_chain.is_some()
                {
                    Some("reasoning_chain_stripped")
                } else {
                    None
                };

                repo::log_rtx_transfer(
                    &tx,
                    state.server_id,
                    &scoped_bundle.bundle_id,
                    &scoped_bundle.source_pseudonym,
                    None,
                    &agreement_scope.to_string(),
                    redactions,
                )
                .map_err(FederationError::DbError)?;

                // 8. Find matching local subscribers with accept_federated = 1.
                let mut deliveries: Vec<(String, String)> = Vec::new();
                let subscribers = repo::list_federated_rtx_subscribers(&tx, state.server_id)
                    .map_err(FederationError::DbError)?;

                for sub in subscribers {
                    let receiver_contract = match crate::services::rtx_contract::agent_contract(&tx, &state, &sub.pseudonym) {
                        Ok(value) => rtx_contract.intersect(&value), Err(_) => continue,
                    };
                    if crate::services::rtx_contract::require_agent_support(&tx, &state, &sub.pseudonym, &scoped_bundle, &receiver_contract).is_err() { continue; }
                    let receiver_expiry = match annex_rtx::check_bundle_contract(&scoped_bundle, &receiver_contract,
                        crate::services::rtx_contract::now_ms().map_err(FederationError::Forbidden)?) {
                        Ok(value) => value, Err(_) => continue,
                    };
                    // Parse domain filters. Corrupted JSON → skip this
                    // subscriber entirely (reject) rather than defaulting to
                    // accept-all, which could cause unauthorized knowledge
                    // transfer.
                    let domain_filters: Vec<String> =
                        match serde_json::from_str(&sub.domain_filters_json) {
                            Ok(f) => f,
                            Err(e) => {
                                tracing::error!(
                                    subscriber = %sub.pseudonym,
                                    bundle_id = %scoped_bundle.bundle_id,
                                    raw_json = %sub.domain_filters_json,
                                    "corrupted domain_filters_json in federated RTX delivery; skipping to protect against unauthorized transfer: {}",
                                    e
                                );
                                continue;
                            }
                        };

                    // Check domain tag match (empty filters = accept all)
                    let matches = domain_filters.is_empty()
                        || scoped_bundle
                            .domain_tags
                            .iter()
                            .any(|tag| domain_filters.contains(tag));
                    if !matches {
                        continue;
                    }

                    // Parse receiver's transfer scope
                    let receiver_scope = match parse_transfer_scope(&sub.transfer_scope_str) {
                        Some(s) if s >= VrpTransferScope::ReflectionSummariesOnly => s,
                        _ => {
                            tracing::warn!(
                                subscriber = %sub.pseudonym,
                                bundle_id = %scoped_bundle.bundle_id,
                                scope = %sub.transfer_scope_str,
                                "skipping federated RTX delivery: transfer scope is NoTransfer or unparseable"
                            );
                            continue;
                        }
                    };

                    // Apply receiver's transfer scope enforcement
                    let receiver_bundle = match enforce_transfer_scope(&scoped_bundle, receiver_scope) {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::error!(
                                subscriber = %sub.pseudonym,
                                bundle_id = %scoped_bundle.bundle_id,
                                scope = %receiver_scope.to_string(),
                                "federated transfer scope enforcement failed; skipping delivery: {}",
                                e
                            );
                            continue;
                        }
                    };

                    let payload = serde_json::json!({
                        "type": "rtx_bundle",
                        "bundle": receiver_bundle,
                        "contract": receiver_contract,
                        "expiresAtMs": receiver_expiry,
                        "federated": true,
                        "provenance": envelope.provenance,
                    });

                    match serde_json::to_string(&payload) {
                        Ok(json) => {
                            let delivery_redactions = if receiver_scope
                                == VrpTransferScope::ReflectionSummariesOnly
                                && scoped_bundle.reasoning_chain.is_some()
                            {
                                Some("reasoning_chain_stripped")
                            } else {
                                None
                            };

                            if let Err(e) = repo::log_rtx_transfer(
                                &tx,
                                state.server_id,
                                &scoped_bundle.bundle_id,
                                &scoped_bundle.source_pseudonym,
                                Some(&sub.pseudonym),
                                &receiver_scope.to_string(),
                                delivery_redactions,
                            ) {
                                tracing::warn!(
                                    bundle_id = %scoped_bundle.bundle_id,
                                    destination = %sub.pseudonym,
                                    "failed to write federated rtx transfer log: {}",
                                    e
                                );
                            }

                            deliveries.push((sub.pseudonym, json));
                        }
                        Err(e) => {
                            tracing::error!(
                                bundle_id = %scoped_bundle.bundle_id,
                                destination = %sub.pseudonym,
                                "failed to serialize federated rtx bundle for delivery: {}", e
                            );
                        }
                    }
                }

                crate::services::rtx_service::enqueue_rtx_bundle_onwards(
                    &tx, &state, &scoped_bundle, &envelope.provenance,
                ).map_err(|e| FederationError::DbError(rusqlite::Error::InvalidParameterName(e)))?;
                let count = deliveries.len();
                crate::federation_authority::before_commit_on(&tx, &state).map_err(|_| FederationError::InvalidSignature("authority retired before commit".into()))?;
                tx.commit().map_err(FederationError::DbError)?;
                Ok::<_, FederationError>((count, deliveries))
            })
        })
        .await
        .map_err(pool_err)??;

        // 9. Deliver via WebSocket (async, outside spawn_blocking)
        for (pseudonym, json) in &deliveries {
            state.connection_manager.send(pseudonym, json.clone()).await;
        }

        Ok((bundle_id_for_response, delivered_count))
    }
}

/// Enqueue a freshly persisted local message into the federation
/// outbox for every active peer. The actual HTTP POST happens later
/// in `crate::background::start_federation_outbox_task`, which retries
/// with bounded exponential backoff against the receiver-side replay
/// ledger introduced in migration 036.
///
/// Per-peer envelope shape is unchanged from the pre-hardening relay:
///   * Skip peers whose `transfer_scope == "NO_TRANSFER"`.
///   * Use the canonical newline-delimited signing input from
///     [`message_signing_input`].
///   * Sign with the local server's Ed25519 signing key.
///   * Build envelopes with `originating_server = state.get_public_url()`
///     and `attestation_ref = "<topic>:<commitment>"` resolved via
///     `find_commitment_for_pseudonym`. Pseudonyms with no commitment
///     fall back to `"annex:server:v1:unknown"` (preserved string).
///
/// Pre-outbox behaviour was to `tokio::spawn` a fire-and-forget HTTP
/// POST per peer with no retry. The new path:
///
///   1. Build the canonical signed envelope exactly as before so the
///      signature is committed to the durable envelope JSON.
///   2. Insert one `federation_outbox` row per active peer with
///      `status='pending'`. The unique `(peer_instance_id, message_id)`
///      constraint makes duplicate enqueues a no-op.
///   3. Return — the outbox worker handles delivery.
///
/// This preserves "best-effort" semantics for callers (they don't
/// block on peer reachability) while making delivery itself durable
/// across server restarts.
/// The synchronous core: build the signed envelope and insert one
/// `federation_outbox` row per eligible peer, on a caller-supplied connection.
///
/// # Why this is synchronous and takes a connection
///
/// So it can run inside `send_message`'s write transaction. It used to be
/// reachable only through `relay_message`, a detached `tokio::spawn` fired
/// AFTER the message had committed — two task hops and a separate connection
/// later. Everything in that gap was a window in which the message existed and
/// its obligation to be federated did not: a crash, a pool failure, a storage
/// gate trip, and the message was delivered locally, the sender was told it
/// succeeded, and no peer ever saw it. Nothing recorded that, and nothing would
/// have healed it — a client retry returns `Replayed`, which skipped the relay
/// by design.
///
/// Written on the same transaction as the message, the two commit or fail
/// together. There is no window left to narrow.
///
/// Encryption: the envelope JSON is stored encrypted. It carries the message
/// body in cleartext — `send_message` deliberately returns the plaintext so the
/// broadcast and this relay see it — so an unencrypted `envelope_json` column
/// held a readable copy of every federated message, defeating the at-rest
/// guarantee that `messages.content` provides. `federation_outbox` rows also
/// outlive retention: the sweep deletes from `messages` and nothing deletes
/// from here.
///
/// Returns the number of rows enqueued. `Ok(0)` means no eligible peer, which
/// is a normal state for a server with no federation.
pub fn enqueue_message_envelope(
    conn: &rusqlite::Connection,
    state: &AppState,
    channel_id: &str,
    message: &annex_channels::Message,
) -> Result<usize, String> {
    require_legacy_channel(conn, state.server_id, channel_id, Some(&message.message_id))
        .map_err(|e| e.to_string())?;
    let allow_private_peers = state.federation_config.allow_private_peer_addresses;

    // 1. Fetch active peers.
    let peers = repo::list_active_peers(conn, state.server_id).map_err(|e| e.to_string())?;
    if peers.is_empty() {
        return Ok(0);
    }

    // 2. Resolve commitment + topic for sender (with legacy fallback);
    //    on failure fall through to the "unknown" attestation ref.
    let mut attestation_ref = "annex:server:v1:unknown".to_string();
    match repo::find_commitment_for_pseudonym(conn, &message.sender_pseudonym) {
        Ok(Some((commitment, topic))) => {
            attestation_ref = format!("{topic}:{commitment}");
        }
        Ok(None) => {
            tracing::debug!(
                sender = %message.sender_pseudonym,
                "no commitment found for pseudonym, using unknown attestation ref"
            );
        }
        Err(e) => {
            tracing::warn!(
                sender = %message.sender_pseudonym,
                "failed to look up commitment for pseudonym: {}", e
            );
        }
    }

    // 3. Construct the envelope with the canonical signing input. The outbound
    //    envelope version is read from config so an operator can stay on v1
    //    while peers catch up.
    let pub_url = state.get_public_url();
    let envelope_version = Some(
        state
            .federation_config
            .default_outbound_envelope_version
            .clone(),
    );
    let envelope_for_signing = FederatedMessageEnvelope {
        envelope_version: envelope_version.clone(),
        message_id: message.message_id.clone(),
        channel_id: channel_id.to_string(),
        content: message.content.clone(),
        sender_pseudonym: message.sender_pseudonym.clone(),
        originating_server: pub_url.clone(),
        attestation_ref: attestation_ref.clone(),
        signature: String::new(), // placeholder for signing input only
        created_at: outbound_message_timestamp(&message.created_at)?,
    };
    let signature = crate::federation_authority::sign(state, "annex-federation", message_signing_input(&envelope_for_signing).as_bytes())
        .map_err(|_| "current federation issuer rejected message publication".to_string())?;
    let envelope = FederatedMessageEnvelope {
        signature,
        ..envelope_for_signing
    };

    // Serialise exactly once. Each outbox row gets the same bytes; the
    // receiver verifies the signature over those bytes.
    let envelope_json = serde_json::to_string(&envelope)
        .map_err(|e| format!("failed to serialise outbound federation envelope: {e}"))?;
    // Stored encrypted; `background::start_federation_outbox_task` decrypts on
    // read. `MessageCipher::decrypt` passes unmarked values through unchanged,
    // so rows enqueued before this change still route and deliver — no
    // migration needed.
    let stored_envelope = state
        .message_cipher()
        .encrypt(&envelope_json)
        .map_err(|error| error.to_string())?;

    // 4. Peers that should receive it, applying the transfer-scope and SSRF
    //    filters. The outbox worker does NOT re-evaluate these — they are
    //    sender-side policy fixed at enqueue time.
    let peer_ids: Vec<i64> = peers
        .into_iter()
        .filter(|p| {
            if p.transfer_scope == "NO_TRANSFER" {
                tracing::debug!(peer = %p.base_url, "skipping outbox enqueue: NO_TRANSFER");
                return false;
            }
            if crate::api_link_preview::is_peer_url_disallowed(&p.base_url, allow_private_peers) {
                tracing::warn!(
                    peer = %p.base_url,
                    "skipping outbox enqueue: peer base_url is not an allowed federation peer address"
                );
                return false;
            }
            true
        })
        .map(|p| p.id)
        .collect();

    if peer_ids.is_empty() {
        return Ok(0);
    }

    // 5. One row per peer. UNIQUE(peer_instance_id, message_id) makes a
    //    duplicate enqueue a no-op.
    //
    //    An INSERT failure is returned rather than logged-and-continued: the
    //    caller runs this inside the message's own transaction, so a failure
    //    here rolls the message back too. That is the point — a federated
    //    message that cannot be queued for delivery has not been sent, and
    //    telling the sender otherwise is how the old path lost messages
    //    silently.
    let mut enqueued = 0usize;
    for peer_id in peer_ids {
        match super::federation_catchup::enqueue_outbox(
            conn,
            peer_id,
            &message.message_id,
            &message.message_id,
            channel_id,
            &stored_envelope,
        ) {
            Ok(n) => enqueued += n,
            Err(e) => {
                crate::storage_health::interpret_sqlite_error(&state.storage_health, &e);
                return Err(format!("outbox enqueue failed for peer {peer_id}: {e}"));
            }
        }
    }
    Ok(enqueued)
}

/// Async wrapper around [`enqueue_message_envelope`] for callers that are not
/// already inside a write transaction.
///
/// `send_message` no longer uses this — it enqueues transactionally — so this
/// remains for any path that persists a message some other way and still needs
/// it federated. It opens its own `IMMEDIATE` transaction, because the enqueue
/// reads the peer list before it writes.
pub async fn relay_message(
    state: Arc<AppState>,
    channel_id: String,
    message: annex_channels::Message,
) {
    let for_log = channel_id.clone();
    let result = crate::federation_application::spawn_blocking(state.clone(), move || -> Result<usize, String> {
        let mut conn = state.pool.get().map_err(|e| e.to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let n = enqueue_message_envelope(&tx, &state, &channel_id, &message)?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(n)
    })
    .await;

    match result {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => tracing::error!(
            channel_id = %for_log,
            "federation outbox enqueue failed; this message will not reach peers: {}",
            e
        ),
        Err(e) => tracing::error!("federation relay task panicked: {}", e),
    }
}

/// Enqueue a signed redaction tombstone (ADR-0011) into the federation
/// outbox for every active peer, after a local soft delete on a
/// federated channel succeeded.
///
/// Mirrors [`relay_message`]'s structure: peer listing, attestation-ref
/// resolution for the redactor, enqueue-time transfer-scope + SSRF
/// filters, one durable outbox row per peer, storage-gate trip on
/// enqueue failure. The outbox worker routes redaction rows to
/// `POST /api/federation/redactions` by the `envelopeKind`
/// discriminator in the serialized JSON; the row's `message_id` is
/// namespaced with [`REDACTION_LEDGER_PREFIX`] so it cannot collide
/// with the original message's outbox row under
/// `UNIQUE(peer_instance_id, message_id)`.
pub async fn relay_redaction(
    state: Arc<AppState>,
    channel_id: String,
    message_id: String,
    redacted_by: String,
    redaction_reason: &'static str,
) {
    let result = crate::federation_application::spawn_blocking(state.clone(), move || -> Result<(), String> {
        let mut conn = state.pool.get().map_err(|e| e.to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        enqueue_redaction_envelope(
            &tx,
            &state,
            &channel_id,
            &message_id,
            &redacted_by,
            redaction_reason,
        )?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::error!(%error,"redaction enqueue failed"),
        Err(error) => tracing::error!(%error,"redaction enqueue task failed"),
    }
}

/// Same transaction as local deletion. Any peer enqueue failure rolls back
/// the tombstone, edit-history purge, and attachment cleanup together.
pub fn enqueue_redaction_envelope(
    conn: &rusqlite::Connection,
    state: &AppState,
    channel_id: &str,
    message_id: &str,
    redacted_by: &str,
    redaction_reason: &str,
) -> Result<usize, String> {
    require_legacy_channel(conn, state.server_id, channel_id, Some(message_id))
        .map_err(|e| e.to_string())?;
    let peers = repo::list_active_peers(conn, state.server_id).map_err(|e| e.to_string())?;
    let attestation_ref = repo::find_commitment_for_pseudonym(conn, redacted_by)
        .map_err(|e| e.to_string())?
        .map(|(commitment, topic)| format!("{topic}:{commitment}"))
        .unwrap_or_else(|| "annex:server:v1:unknown".into());
    let mut envelope = FederatedRedactionEnvelope {
        envelope_kind: annex_federation::FEDERATED_ENVELOPE_KIND_REDACTION.into(),
        envelope_version: annex_federation::FEDERATED_REDACTION_ENVELOPE_V1.into(),
        channel_id: channel_id.into(),
        message_id: message_id.into(),
        originating_server: state.get_public_url(),
        redacted_by: redacted_by.into(),
        redaction_reason: redaction_reason.into(),
        attestation_ref,
        created_at: annex_types::clock::Timestamp::now().to_rfc3339_seconds(),
        signature: String::new(),
    };
    envelope.signature = crate::federation_authority::sign(state, "annex-federation", redaction_signing_input(&envelope).as_bytes())
        .map_err(|_| "current federation issuer rejected redaction publication".to_string())?;
    let stored = state
        .message_cipher()
        .encrypt(&serde_json::to_string(&envelope).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let mut inserted = 0;
    for peer in peers {
        if peer.transfer_scope == "NO_TRANSFER"
            || crate::api_link_preview::is_peer_url_disallowed(
                &peer.base_url,
                state.federation_config.allow_private_peer_addresses,
            )
        {
            continue;
        }
        inserted += super::federation_catchup::enqueue_outbox(
            conn,
            peer.id,
            &format!("{REDACTION_LEDGER_PREFIX}{message_id}"),
            message_id,
            channel_id,
            &stored,
        )
        .map_err(|error| {
            crate::storage_health::interpret_sqlite_error(&state.storage_health, &error);
            error.to_string()
        })?;
    }
    Ok(inserted)
}

/// Enqueue a signed edit envelope into the federation outbox for every
/// active peer, after a local edit on a federated channel succeeded.
///
/// Mirrors [`relay_redaction`]; the outbox key is
/// `edit:<edit_id>` (per edit EVENT, not per message — one message can
/// be edited many times and each edit is its own delivery).
pub async fn relay_edit(
    state: Arc<AppState>,
    channel_id: String,
    message_id: String,
    edited_by: String,
    content: String,
) {
    // Compatibility entry point for callers that already persisted their edit.
    // The normal message service calls enqueue_edit_envelope inside its own
    // edit transaction, before returning success to the WebSocket handler.
    let result = crate::federation_application::spawn_blocking(state.clone(), move || -> Result<(), String> {
        let mut conn = state.pool.get().map_err(|e| e.to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        enqueue_edit_envelope(&tx, &state, &channel_id, &message_id, &edited_by, &content)?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::error!(%error, "edit outbox enqueue failed"),
        Err(error) => tracing::error!(%error, "edit outbox enqueue task failed"),
    }
}

/// Write a signed edit obligation using the caller's message transaction.
/// Errors propagate so neither the edited body nor history can commit alone.
pub fn enqueue_edit_envelope(
    conn: &rusqlite::Connection,
    state: &AppState,
    channel_id: &str,
    message_id: &str,
    edited_by: &str,
    content: &str,
) -> Result<usize, String> {
    require_legacy_channel(conn, state.server_id, channel_id, Some(message_id))
        .map_err(|e| e.to_string())?;
    let allow_private_peers = state.federation_config.allow_private_peer_addresses;
    let peers = repo::list_active_peers(conn, state.server_id).map_err(|e| e.to_string())?;
    if peers.is_empty() {
        return Ok(0);
    }
    let attestation_ref = repo::find_commitment_for_pseudonym(conn, edited_by)
        .map_err(|e| e.to_string())?
        .map(|(commitment, topic)| format!("{topic}:{commitment}"))
        .unwrap_or_else(|| "annex:server:v1:unknown".into());

    let edit_id = uuid::Uuid::new_v4().to_string();
    let envelope_for_signing = FederatedEditEnvelope {
        envelope_kind: annex_federation::FEDERATED_ENVELOPE_KIND_EDIT.to_string(),
        envelope_version: annex_federation::FEDERATED_EDIT_ENVELOPE_V1.to_string(),
        edit_id: edit_id.clone(),
        message_id: message_id.to_owned(),
        channel_id: channel_id.to_owned(),
        content: content.to_owned(),
        originating_server: state.get_public_url(),
        edited_by: edited_by.to_owned(),
        attestation_ref,
        signature: String::new(), // placeholder for signing input only
        created_at: annex_types::clock::Timestamp::now().to_rfc3339_seconds(),
    };
    let signature = crate::federation_authority::sign(state, "annex-federation", edit_signing_input(&envelope_for_signing).as_bytes())
        .map_err(|_| "current federation issuer rejected edit publication".to_string())?;
    let envelope = FederatedEditEnvelope {
        signature,
        ..envelope_for_signing
    };

    let envelope_json = serde_json::to_string(&envelope).map_err(|e| e.to_string())?;
    let outbox_key = format!("{EDIT_LEDGER_PREFIX}{edit_id}");

    let peer_ids: Vec<i64> = peers
        .into_iter()
        .filter(|p| {
            if p.transfer_scope == "NO_TRANSFER" {
                return false;
            }
            if crate::api_link_preview::is_peer_url_disallowed(&p.base_url, allow_private_peers) {
                tracing::warn!(
                    peer = %p.base_url,
                    "skipping edit enqueue: peer base_url is not an allowed federation peer address"
                );
                return false;
            }
            true
        })
        .map(|p| p.id)
        .collect();
    if peer_ids.is_empty() {
        return Ok(0);
    }

    // Stored encrypted, like the message envelope: a edit envelope carries
    // the message body (or its id and provenance) in cleartext, and
    // `federation_outbox` rows outlive the retention sweep that deletes from
    // `messages`. `background::start_federation_outbox_task` decrypts on read.
    let stored_envelope = state
        .message_cipher()
        .encrypt(&envelope_json)
        .map_err(|error| error.to_string())?;
    let mut inserted = 0;
    for peer_id in peer_ids {
        inserted += super::federation_catchup::enqueue_outbox(
            conn,
            peer_id,
            &outbox_key,
            message_id,
            channel_id,
            &stored_envelope,
        )
        .map_err(|error| {
            crate::storage_health::interpret_sqlite_error(&state.storage_health, &error);
            format!("edit outbox enqueue failed for peer {peer_id}: {error}")
        })?;
    }
    Ok(inserted)
}

#[cfg(test)]
mod tests {
    use super::parse_attestation_ref;

    #[test]
    fn outbound_timestamps_preserve_the_original_instant_in_rfc3339() {
        for (input, expected) in [
            ("2020-01-01 03:04:05", "2020-01-01T03:04:05Z"),
            ("2020-01-01 03:04:05.123", "2020-01-01T03:04:05.123Z"),
            ("2020-01-01T04:04:05+01:00", "2020-01-01T03:04:05Z"),
        ] {
            assert_eq!(super::outbound_message_timestamp(input).unwrap(), expected);
        }
        assert!(super::outbound_message_timestamp("not a timestamp").is_err());
    }

    #[test]
    fn parse_attestation_ref_simple() {
        let (commitment, topic) =
            parse_attestation_ref("general:abc123").expect("should parse successfully");
        assert_eq!(commitment, "abc123");
        assert_eq!(topic, "general");
    }

    #[test]
    fn parse_attestation_ref_multi_colon_topic() {
        let (commitment, topic) =
            parse_attestation_ref("annex:server:v1:deadbeef").expect("should parse successfully");
        assert_eq!(commitment, "deadbeef");
        assert_eq!(topic, "annex:server:v1");
    }

    #[test]
    fn parse_attestation_ref_empty_string() {
        let result = parse_attestation_ref("");
        assert!(result.is_err());
    }

    #[test]
    fn parse_attestation_ref_no_colon() {
        let result = parse_attestation_ref("nodelimiter");
        assert!(result.is_err());
    }

    #[test]
    fn parse_attestation_ref_empty_topic() {
        let result = parse_attestation_ref(":abc123");
        assert!(result.is_err());
    }

    #[test]
    fn parse_attestation_ref_empty_commitment() {
        let result = parse_attestation_ref("topic:");
        assert!(result.is_err());
    }

    #[test]
    fn parse_attestation_ref_only_colon() {
        let result = parse_attestation_ref(":");
        assert!(result.is_err());
    }

    #[test]
    fn parse_attestation_ref_fallback_format() {
        // The relay_message function generates "annex:server:v1:unknown" as fallback
        let (commitment, topic) =
            parse_attestation_ref("annex:server:v1:unknown").expect("fallback format should parse");
        assert_eq!(commitment, "unknown");
        assert_eq!(topic, "annex:server:v1");
    }

    #[test]
    fn verify_ed25519_rejects_garbage_signature() {
        // Smoke test: invalid hex must not pass the gate.
        let result = super::verify_ed25519("deadbeef", "not-hex-at-all-zzz", b"any payload");
        assert!(matches!(
            result,
            Err(super::FederationError::InvalidSignature(_))
        ));
    }

    #[test]
    fn verify_ed25519_rejects_signature_for_different_payload() {
        // Generate a signing key, sign one payload, ask the verifier
        // about a different payload. Must reject.
        use ed25519_dalek::{Signer, SigningKey};

        let signing_key = SigningKey::generate(&mut rand_core_10::UnwrapErr(getrandom_04::SysRng));
        let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let signature = signing_key.sign(b"signed payload");
        let signature_hex = hex::encode(signature.to_bytes());

        // Sanity: correct payload verifies.
        let ok = super::verify_ed25519(&public_key_hex, &signature_hex, b"signed payload");
        assert!(ok.is_ok());

        // Tampered payload must fail.
        let bad = super::verify_ed25519(&public_key_hex, &signature_hex, b"different payload");
        assert!(matches!(
            bad,
            Err(super::FederationError::InvalidSignature(_))
        ));
    }
}
