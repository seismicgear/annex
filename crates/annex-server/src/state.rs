//! Shared application state.
//!
//! `AppState` is constructed once in [`crate::startup::prepare_server`] and
//! cloned (cheaply — every interior field is `Arc`-wrapped or `Copy`) into
//! the Axum extension that handlers extract from. The struct lives in its own
//! module so that route wiring, startup, and HTTP-layer construction can each
//! depend on it without depending on each other.

use std::sync::{Arc, Mutex, RwLock};

use annex_db::DbPool;
use annex_identity::zk::ProofDescriptor;
use annex_identity::MerkleTree;
use annex_types::ServerPolicy;
use ed25519_dalek::SigningKey;
use tokio::sync::broadcast;

use crate::api_link_preview;
use crate::api_ws;
use crate::middleware::RateLimiter;

/// Agent and channel keyed publishers, including the shared room transcriber.
pub type VoiceSessionMap =
    std::collections::HashMap<(String, String), Arc<annex_voice::AgentVoiceClient>>;

/// Application state shared across all request handlers.
#[derive(Clone)]
pub struct AppState {
    /// Database connection pool.
    pub pool: DbPool,
    /// In-memory Merkle tree state.
    pub merkle_tree: Arc<Mutex<MerkleTree>>,
    /// Compiled current membership statement descriptor. The retained field name
    /// does not admit a pairing key or a legacy membership proof.
    pub membership_vkey: Arc<ProofDescriptor>,
    /// Active secret-derived membership relation with five unchanged public inputs.
    pub membership_vkey_v2: Option<Arc<ProofDescriptor>>,
    /// Compiled role-equality and hidden membership relation.
    pub channel_eligibility_vkey: Option<Arc<ProofDescriptor>>,
    /// Compiled same-secret, two-topic linkage relation.
    pub link_pseudonyms_vkey: Option<Arc<ProofDescriptor>>,
    /// Compiled federation-context hidden membership relation.
    pub federation_attestation_vkey: Option<Arc<ProofDescriptor>>,
    /// The local server ID.
    pub server_id: i64,
    /// The local server signing key (Ed25519).
    pub signing_key: Arc<SigningKey>,
    /// The public URL of the server.
    ///
    /// Wrapped in `Arc<RwLock<_>>` so that when no explicit URL is configured,
    /// the server can auto-detect it from the first incoming HTTP request's
    /// `Host` / `X-Forwarded-Host` headers.
    pub public_url: Arc<RwLock<String>>,
    /// Server policy configuration.
    pub policy: Arc<RwLock<ServerPolicy>>,
    /// Rate limiter state.
    pub rate_limiter: RateLimiter,
    /// Connection manager for WebSockets.
    pub connection_manager: api_ws::ConnectionManager,
    /// Broadcast channel for presence events.
    pub presence_tx: broadcast::Sender<annex_types::PresenceEvent>,
    /// Voice service.
    pub voice_service: Arc<annex_voice::VoiceService>,
    /// TTS service.
    pub tts_service: Arc<annex_voice::TtsService>,
    /// STT service.
    pub stt_service: Arc<annex_voice::SttService>,
    /// Active agent voice sessions ((pseudonym, channel) -> client).
    /// The empty pseudonym is reserved for the room's shared caption transcriber.
    ///
    /// Uses `std::sync::RwLock` intentionally: all lock acquisitions are brief
    /// HashMap operations (get/insert/remove) that never span `.await` points,
    /// making a synchronous lock safe and more efficient than `tokio::sync::RwLock`.
    pub voice_sessions: Arc<RwLock<VoiceSessionMap>>,
    /// Broadcast channel for public observe events (SSE stream).
    pub observe_tx: broadcast::Sender<annex_observe::PublicEvent>,
    /// Directory for uploaded files (images, etc.).
    pub upload_dir: String,
    /// In-memory cache for link preview metadata and proxied images.
    pub preview_cache: api_link_preview::PreviewCache,
    /// HMAC secret for signing WebSocket session tokens. Derived at startup
    /// from the server's Ed25519 key to avoid managing a separate secret.
    pub ws_token_secret: Arc<[u8; 32]>,
    /// HMAC secret for signing voice-join tokens. Domain-separated from
    /// `ws_token_secret` (different prefix in the derivation) so a WS
    /// token cannot be substituted for a voice token and vice versa.
    pub voice_token_secret: Arc<[u8; 32]>,
    /// Configured CORS allowed origins (empty = same-origin only, ["*"] = permissive).
    pub cors_origins: Vec<String>,
    /// When true, channel access endpoints require ZK membership proof via
    /// the `x-annex-zk-proof` header.
    pub enforce_zk_proofs: bool,
    /// Base URL for generated invite links (e.g. "https://monolithannex.com/invite").
    pub invite_base_url: String,
    /// Federation reliability + replay-defence knobs. Cloned from
    /// `Config::federation` at boot; the worker and the receive
    /// handler both read from here so policy can be tuned in one place.
    pub federation_config: crate::config::FederationConfig,
    /// Selected data-channel transport, installed before workers start. Empty
    /// means HTTP. Startup fails if the explicitly configured transport cannot
    /// be installed; delivery never silently falls back between transports.
    pub federation_transport:
        Arc<std::sync::OnceLock<Arc<annex_federation::transport::FederationTransport>>>,
    /// Storage health thresholds + maintenance schedule.
    pub storage_config: crate::config::StorageConfig,
    /// Storage-health gate. Writes consult this; flipping to
    /// `degraded` causes the auth middleware to reject mutating
    /// requests with HTTP 507.
    pub storage_health: std::sync::Arc<crate::storage_health::StorageHealth>,
    /// Process-wide HTTP counters, served by `GET /metrics`.
    ///
    /// `Arc` because `AppState` is cloned per request-extension and the
    /// counters must be shared, not copied — a per-clone counter would report
    /// zero forever.
    pub metrics: std::sync::Arc<crate::api_metrics::RequestMetrics>,
    /// Number of trusted reverse-proxy hops in front of this process.
    /// Drives `rate_limit_middleware`'s IP extraction:
    /// `0` → trust only the raw socket peer; `N >= 1` → take the real
    /// client from `X-Forwarded-For` once the operator has declared the
    /// proxy depth via `ANNEX_TRUSTED_PROXY_DEPTH`. See
    /// `crate::config::DeploymentConfig`.
    pub trusted_proxy_depth: u8,
    /// Cancelled when the process is shutting down.
    ///
    /// `axum::serve(..).with_graceful_shutdown(..)` drains in-flight HTTP
    /// requests and nothing else. Every background worker this server starts
    /// is a detached `tokio::spawn` with no handle and no stop signal, so a
    /// SIGTERM left them mid-sleep, mid-long-poll and mid-transaction until
    /// the runtime was dropped out from under them — which for the federation
    /// outbox means a delivery that was recorded as attempted and never sent.
    ///
    /// Clone it into anything long-running and `select!` on `cancelled()`.
    /// `Default` gives a live token, so a test that builds `AppState`
    /// literally gets one that is simply never cancelled.
    pub shutdown: tokio_util::sync::CancellationToken,
}

impl AppState {
    /// Returns the current public URL, or an empty string if not yet detected.
    pub fn get_public_url(&self) -> String {
        self.public_url
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// The transparent at-rest cipher for non-E2E message bodies. Derived on
    /// demand from the server signing key (HKDF over 32 bytes — cheap), so no
    /// extra state has to be threaded through every `AppState` construction.
    pub fn message_cipher(&self) -> crate::at_rest::MessageCipher {
        crate::at_rest::MessageCipher::from_signing_key(&self.signing_key.to_bytes())
    }
}
