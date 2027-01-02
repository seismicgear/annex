//! Integration tests for `POST /api/federation/rtx` — cross-server RTX relay.
//!
//! Verifies that:
//! - Federated RTX bundles are accepted when the relaying server has a valid
//!   federation agreement with sufficient transfer scope.
//! - The server signature on the envelope is verified against the remote
//!   instance's public key.
//! - Bundles are stored with provenance metadata.
//! - Transfer scope is enforced (reasoning_chain stripped for ReflectionSummariesOnly).
//! - Subscribers with `accept_federated = true` receive deliveries.
//! - Various rejection cases work correctly (unknown server, no agreement,
//!   invalid signature, insufficient scope, etc.).

mod common;
use annex_db::{create_pool, DbRuntimeSettings};
use annex_federation::FederatedRtxEnvelope;
use annex_identity::MerkleTree;
use annex_rtx::{BundleProvenance, ReflectionSummaryBundle};
use annex_server::{
    api_rtx::{rtx_bundle_content_hash, rtx_relay_signing_payload},
    app,
    middleware::RateLimiter,
    AppState,
};
use annex_types::ServerPolicy;
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use tower::ServiceExt;

fn load_dummy_vkey() -> Arc<annex_identity::zk::ProofDescriptor> {
    Arc::new(annex_identity::zk::proof_descriptor(annex_identity::zk::Circuit::MembershipV2).expect("membership proof descriptor"))
}

struct TestEnv {
    pool: annex_db::DbPool,
    local_server_id: i64,
    remote_instance_id: i64,
    remote_signing_key: SigningKey,
    state: AppState,
    peer_state: AppState,
}

async fn setup_test_env(transfer_scope: &str) -> TestEnv {
    let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    let conn = pool.get().unwrap();
    annex_db::run_migrations(&conn).unwrap();

    let policy = ServerPolicy {
        allow_full_knowledge: true,
        ..ServerPolicy::default()
    };
    let policy_json = serde_json::to_string(&policy).unwrap();

    // Seed local server
    conn.execute(
        "INSERT INTO servers (slug, label, policy_json) VALUES ('local', 'Local Server', ?1)",
        rusqlite::params![policy_json],
    )
    .unwrap();
    let local_server_id = conn.last_insert_rowid();

    // Seed remote instance
    let remote_signing_key = (*common::default_test_peer_signing_key()).clone();
    let remote_public_key = remote_signing_key.verifying_key();
    let remote_public_key_hex = hex::encode(remote_public_key.as_bytes());

    conn.execute(
        "INSERT INTO instances (base_url, public_key, label, status) VALUES ('https://remote-server.com', ?1, 'Remote Server', 'ACTIVE')",
        rusqlite::params![remote_public_key_hex],
    ).unwrap();
    let remote_instance_id = conn.last_insert_rowid();

    // Seed federation agreement
    conn.execute(
        "INSERT INTO federation_agreements (
            local_server_id, remote_instance_id, alignment_status, transfer_scope, agreement_json, active
        ) VALUES (?1, ?2, 'ALIGNED', ?3, '{}', 1)",
        rusqlite::params![local_server_id, remote_instance_id, transfer_scope],
    )
    .unwrap();

    drop(conn);

    let tree = MerkleTree::new(20).unwrap();
    let local_signing_key = common::default_test_signing_key();

    let state = AppState {
        pool: pool.clone(),
        merkle_tree: Arc::new(Mutex::new(tree)),
        membership_vkey: load_dummy_vkey(),
        membership_vkey_v2: None,
        channel_eligibility_vkey: None,
        link_pseudonyms_vkey: None,
        federation_attestation_vkey: None,
        server_id: local_server_id,
        signing_key: local_signing_key.clone(),
        public_url: std::sync::Arc::new(std::sync::RwLock::new(
            "https://local-server.example.com".to_string(),
        )),
        policy: Arc::new(RwLock::new(policy)),
        rate_limiter: RateLimiter::new(),
        connection_manager: annex_server::api_ws::ConnectionManager::new(),
        presence_tx: tokio::sync::broadcast::channel(100).0,
        voice_service: Arc::new(annex_voice::VoiceService::new(
            annex_voice::WebRtcConfig::default(),
        )),
        tts_service: Arc::new(annex_voice::TtsService::new("voices", "piper", "bark")),
        stt_service: Arc::new(annex_voice::SttService::new("dummy", "dummy")),
        voice_sessions: Arc::new(RwLock::new(std::collections::HashMap::new())),
        observe_tx: tokio::sync::broadcast::channel(256).0,
        upload_dir: std::env::temp_dir().to_string_lossy().into_owned(),
        preview_cache: annex_server::api_link_preview::PreviewCache::new(),
        cors_origins: vec![],
        enforce_zk_proofs: false,
        invite_base_url: "https://monolithannex.com/invite".to_string(),
        ws_token_secret: std::sync::Arc::new([0u8; 32]),
        voice_token_secret: std::sync::Arc::new([0u8; 32]),
        federation_transport: Default::default(),
        federation_config: annex_server::config::FederationConfig::default(),
        storage_config: annex_server::config::StorageConfig::default(),
        storage_health: std::sync::Arc::new(annex_server::storage_health::StorageHealth::new()),
        trusted_proxy_depth: 0,
        shutdown: Default::default(),
        metrics: Default::default(),
    };

    let mut peer_state = state.clone();
    peer_state.signing_key = common::default_test_peer_signing_key();
    peer_state.public_url = std::sync::Arc::new(std::sync::RwLock::new("https://remote-server.com".to_string()));
    common::enroll_peer_authority(&state, &peer_state, "https://remote-server.com");

    TestEnv {
        pool,
        local_server_id,
        remote_instance_id,
        remote_signing_key,
        state,
        peer_state,
    }
}

fn make_bundle(bundle_id: &str) -> ReflectionSummaryBundle {
    ReflectionSummaryBundle {
        bundle_id: bundle_id.to_string(),
        source_pseudonym: "agent-remote".to_string(),
        source_server: "https://remote-server.com".to_string(),
        domain_tags: vec!["rust".to_string(), "systems".to_string()],
        summary: "Rust's ownership model prevents data races.".to_string(),
        reasoning_chain: Some("Step 1: ownership; Step 2: borrow checker.".to_string()),
        caveats: vec!["Applies to safe Rust only".to_string()],
        created_at: 1700000000000,
        signature: "abcdef1234567890".to_string(),
        vrp_handshake_ref: "server1:instance1:agreement1".to_string(),
    }
}

fn sign_envelope(
    peer_state: Option<&AppState>,
    signing_key: &SigningKey,
    bundle: &ReflectionSummaryBundle,
    relaying_server: &str,
    origin_server: &str,
    relay_path: &[String],
) -> String {
    let content_hash = rtx_bundle_content_hash(bundle);
    let payload = rtx_relay_signing_payload(
        &bundle.bundle_id,
        relaying_server,
        origin_server,
        relay_path,
        &content_hash,
    );
    if let Some(ps) = peer_state {
        if signing_key.to_bytes() == ps.signing_key.to_bytes() {
            return annex_server::federation_authority::sign(ps, "annex-federation", payload.as_bytes()).unwrap();
        }
    }
    let signature = signing_key.sign(payload.as_bytes());
    hex::encode(signature.to_bytes())
}

fn build_envelope(
    peer_state: &AppState,
    bundle: ReflectionSummaryBundle,
    signing_key: &SigningKey,
) -> FederatedRtxEnvelope {
    let relaying_server = "https://remote-server.com";
    let origin_server = bundle.source_server.clone();
    let relay_path = vec![relaying_server.to_string()];

    let signature = sign_envelope(
        Some(peer_state),
        signing_key,
        &bundle,
        relaying_server,
        &origin_server,
        &relay_path,
    );

    // No hop chain and no attestation: this helper builds the LEGACY
    // single-hop envelope on purpose, which is what a peer on an older build
    // sends and what `rtx_require_hop_chain = false` still accepts. The
    // multi-hop path has its own tests in `rtx_multihop_relay.rs`.
    let provenance = BundleProvenance {
        origin_server,
        relay_path,
        bundle_id: bundle.bundle_id.clone(),
        hops: Vec::new(),
        origin: None,
    };

    FederatedRtxEnvelope {
        bundle,
        provenance,
        relaying_server: relaying_server.to_string(),
        signature,
    }
}

fn build_request(env: &TestEnv, envelope: &FederatedRtxEnvelope) -> Request<Body> {
    let raw = serde_json::to_string(envelope).unwrap();
    let wrapped = common::wrap_federation_request(&env.peer_state, &env.state, "/api/federation/rtx", &raw);
    let addr = SocketAddr::from(([127, 0, 0, 1], 12345));
    let mut req = Request::builder()
        .uri("/api/federation/rtx")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(wrapped))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));
    req
}

async fn unwrap_fed(resp: axum::http::Response<Body>) -> axum::http::Response<Body> {
    let hs = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let (inner_status, inner_body) = common::unwrap_federation_response(hs, &bytes);
    axum::http::Response::builder()
        .status(StatusCode::from_u16(inner_status).unwrap())
        .body(Body::from(inner_body))
        .unwrap()
}

async fn response_body(response: axum::http::Response<Body>) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// Registers a local agent in the DB so it can receive relayed bundles.
fn register_local_agent(env: &TestEnv, pseudonym: &str, transfer_scope: &str) {
    let conn = env.pool.get().unwrap();
    conn.execute(
        "INSERT INTO platform_identities (server_id, pseudonym_id, participant_type, active)
         VALUES (?1, ?2, 'AI_AGENT', 1)",
        rusqlite::params![env.local_server_id, pseudonym],
    )
    .unwrap();

    let contract_json = serde_json::json!({
        "required_capabilities": [],
        "offered_capabilities": ["TEXT", "VRP"],
        "redacted_topics": []
    })
    .to_string();

    conn.execute(
        "INSERT INTO agent_registrations (
            server_id, pseudonym_id, alignment_status, transfer_scope,
            capability_contract_json, reputation_score, last_handshake_at
        ) VALUES (?1, ?2, 'ALIGNED', ?3, ?4, 1.0, datetime('now'))",
        rusqlite::params![
            env.local_server_id,
            pseudonym,
            transfer_scope,
            contract_json
        ],
    )
    .unwrap();
}

/// Creates an RTX subscription for a local agent.
fn create_subscription(
    env: &TestEnv,
    pseudonym: &str,
    accept_federated: bool,
    domain_filters: &[&str],
) {
    let conn = env.pool.get().unwrap();
    let filters_json = serde_json::to_string(&domain_filters).unwrap();
    let accept_fed: i32 = if accept_federated { 1 } else { 0 };
    conn.execute(
        "INSERT INTO rtx_subscriptions (server_id, subscriber_pseudonym, domain_filters_json, accept_federated)
         VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![env.local_server_id, pseudonym, filters_json, accept_fed],
    )
    .unwrap();
}

// ============================================================================
// Success Cases
// ============================================================================

#[tokio::test]
async fn test_receive_federated_rtx_success() {
    let env = setup_test_env("REFLECTION_SUMMARIES_ONLY").await;
    let app = app(env.state.clone());

    let bundle = make_bundle("bundle-fed-001");
    let envelope = build_envelope(&env.peer_state, bundle, &env.remote_signing_key);
    let req = build_request(&env, &envelope);

    let response = unwrap_fed(app.oneshot(req).await.unwrap()).await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = response_body(response).await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["bundleId"], "bundle-fed-001");

    // Verify bundle stored in DB
    let conn = env.pool.get().unwrap();
    let stored: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM rtx_bundles WHERE bundle_id = 'bundle-fed-001')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(stored, "bundle should be stored in rtx_bundles");

    // Verify provenance was stored
    let provenance: Option<String> = conn
        .query_row(
            "SELECT provenance_json FROM rtx_bundles WHERE bundle_id = 'bundle-fed-001'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(provenance.is_some(), "provenance should be stored");

    let prov: BundleProvenance = serde_json::from_str(provenance.as_ref().unwrap()).unwrap();
    assert_eq!(prov.origin_server, "https://remote-server.com");
    assert_eq!(prov.relay_path, vec!["https://remote-server.com"]);
    assert_eq!(prov.bundle_id, "bundle-fed-001");

    // Verify transfer log entry
    let log_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM rtx_transfer_log WHERE bundle_id = 'bundle-fed-001'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(log_count, 1, "federated transfer should be logged");
}

#[tokio::test]
async fn test_receive_federated_rtx_strips_reasoning_for_reflection_scope() {
    let env = setup_test_env("REFLECTION_SUMMARIES_ONLY").await;
    let app = app(env.state.clone());

    let bundle = make_bundle("bundle-scope-001");
    let envelope = build_envelope(&env.peer_state, bundle, &env.remote_signing_key);
    let req = build_request(&env, &envelope);

    let response = unwrap_fed(app.oneshot(req).await.unwrap()).await;
    assert_eq!(response.status(), StatusCode::OK);

    // Verify reasoning_chain was stripped
    let conn = env.pool.get().unwrap();
    let reasoning: Option<String> = conn
        .query_row(
            "SELECT reasoning_chain FROM rtx_bundles WHERE bundle_id = 'bundle-scope-001'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        reasoning.is_none(),
        "reasoning_chain should be stripped for ReflectionSummariesOnly scope"
    );
}

#[tokio::test]
async fn test_receive_federated_rtx_preserves_reasoning_for_full_scope() {
    let env = setup_test_env("FULL_KNOWLEDGE_BUNDLE").await;
    let app = app(env.state.clone());

    let bundle = make_bundle("bundle-full-001");
    let envelope = build_envelope(&env.peer_state, bundle, &env.remote_signing_key);
    let req = build_request(&env, &envelope);

    let response = unwrap_fed(app.oneshot(req).await.unwrap()).await;
    assert_eq!(response.status(), StatusCode::OK);

    // Verify reasoning_chain is preserved
    let conn = env.pool.get().unwrap();
    let reasoning: Option<String> = conn
        .query_row(
            "SELECT reasoning_chain FROM rtx_bundles WHERE bundle_id = 'bundle-full-001'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        reasoning.is_some(),
        "reasoning_chain should be preserved for FullKnowledgeBundle scope"
    );
}

#[tokio::test]
async fn test_receive_federated_rtx_delivers_to_accepting_subscribers() {
    let env = setup_test_env("FULL_KNOWLEDGE_BUNDLE").await;
    register_local_agent(&env, "agent-local-sub", "REFLECTION_SUMMARIES_ONLY");
    create_subscription(&env, "agent-local-sub", true, &[]);

    let app = app(env.state.clone());

    let bundle = make_bundle("bundle-deliver-001");
    let envelope = build_envelope(&env.peer_state, bundle, &env.remote_signing_key);
    let req = build_request(&env, &envelope);

    let response = unwrap_fed(app.oneshot(req).await.unwrap()).await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = response_body(response).await;
    assert_eq!(
        body["delivered_to"], 1,
        "should deliver to one federated subscriber"
    );

    // Verify delivery log
    let conn = env.pool.get().unwrap();
    let delivery_log: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM rtx_transfer_log WHERE bundle_id = 'bundle-deliver-001' AND destination_pseudonym = 'agent-local-sub'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(delivery_log, 1, "delivery should be logged");
}

#[tokio::test]
async fn test_receive_federated_rtx_skips_non_federated_subscribers() {
    let env = setup_test_env("FULL_KNOWLEDGE_BUNDLE").await;
    register_local_agent(&env, "agent-nofed", "REFLECTION_SUMMARIES_ONLY");
    create_subscription(&env, "agent-nofed", false, &[]); // accept_federated = false

    let app = app(env.state.clone());

    let bundle = make_bundle("bundle-nofed-001");
    let envelope = build_envelope(&env.peer_state, bundle, &env.remote_signing_key);
    let req = build_request(&env, &envelope);

    let response = unwrap_fed(app.oneshot(req).await.unwrap()).await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = response_body(response).await;
    assert_eq!(
        body["delivered_to"], 0,
        "should not deliver to subscriber with accept_federated = false"
    );
}

#[tokio::test]
async fn test_receive_federated_rtx_respects_domain_filters() {
    let env = setup_test_env("FULL_KNOWLEDGE_BUNDLE").await;
    register_local_agent(&env, "agent-filter", "REFLECTION_SUMMARIES_ONLY");
    create_subscription(&env, "agent-filter", true, &["python", "ml"]); // doesn't match "rust", "systems"

    let app = app(env.state.clone());

    let bundle = make_bundle("bundle-filter-001");
    let envelope = build_envelope(&env.peer_state, bundle, &env.remote_signing_key);
    let req = build_request(&env, &envelope);

    let response = unwrap_fed(app.oneshot(req).await.unwrap()).await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = response_body(response).await;
    assert_eq!(
        body["delivered_to"], 0,
        "should not deliver when domain filters don't match"
    );
}

// ============================================================================
// Idempotency
// ============================================================================

#[tokio::test]
async fn test_receive_federated_rtx_idempotent_on_duplicate() {
    let env = setup_test_env("REFLECTION_SUMMARIES_ONLY").await;
    let app = app(env.state.clone());

    let bundle = make_bundle("bundle-dup-001");
    let envelope = build_envelope(&env.peer_state, bundle, &env.remote_signing_key);

    // First request
    let req1 = build_request(&env, &envelope);
    let resp1 = unwrap_fed(app.clone().oneshot(req1).await.unwrap()).await;
    assert_eq!(resp1.status(), StatusCode::OK);

    // Second request (same bundle_id)
    let req2 = build_request(&env, &envelope);
    let resp2 = unwrap_fed(app.oneshot(req2).await.unwrap()).await;
    assert_eq!(resp2.status(), StatusCode::OK);

    let body = response_body(resp2).await;
    assert_eq!(
        body["delivered_to"], 0,
        "duplicate bundle should be silently accepted with 0 deliveries"
    );

    // Verify only one row in DB
    let conn = env.pool.get().unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM rtx_bundles WHERE bundle_id = 'bundle-dup-001'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "should store only one copy");
}

#[tokio::test]
async fn authenticated_duplicate_with_changed_content_is_not_an_idempotent_retry() {
    let env = setup_test_env("FULL_KNOWLEDGE_BUNDLE").await;
    let router = app(env.state.clone());
    let original = make_bundle("bundle-conflicting-duplicate");
    let envelope = build_envelope(&env.peer_state, original.clone(), &env.remote_signing_key);
    assert_eq!(
        router
            .clone()
            .oneshot(build_request(&env, &envelope))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let mut altered = original.clone();
    altered.summary.push_str(" Changed after receipt.");
    // The immediate relay can sign another envelope, but cannot turn a changed
    // version of an already accepted bundle into an acknowledged retry.
    let resigned = build_envelope(&env.peer_state, altered, &env.remote_signing_key);
    let response = router
        .clone()
        .oneshot(build_request(&env, &resigned))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        router
            .oneshot(build_request(&env, &envelope))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let conn = env.pool.get().unwrap();
    let stored: String = conn
        .query_row(
            "SELECT summary FROM rtx_bundles WHERE bundle_id = ?1",
            [&original.bundle_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored, original.summary);
    let receipts: i64 = conn
        .query_row("SELECT COUNT(*) FROM rtx_federation_receipts", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(receipts, 1);
}

// ============================================================================
// Rejection Cases
// ============================================================================

#[tokio::test]
async fn test_receive_federated_rtx_rejects_unknown_server() {
    let env = setup_test_env("REFLECTION_SUMMARIES_ONLY").await;
    let app = app(env.state.clone());

    let bundle = make_bundle("bundle-unknown-001");
    let provenance = BundleProvenance {
        origin_server: "https://unknown-server.com".to_string(),
        relay_path: vec!["https://unknown-server.com".to_string()],
        bundle_id: bundle.bundle_id.clone(),
        hops: Vec::new(),
        origin: None,
    };

    let envelope = FederatedRtxEnvelope {
        bundle,
        provenance,
        relaying_server: "https://unknown-server.com".to_string(),
        signature: "deadbeef".to_string(),
    };

    let req = build_request(&env, &envelope);
    let response = unwrap_fed(app.oneshot(req).await.unwrap()).await;
    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "should reject unknown relaying server"
    );
}

#[tokio::test]
async fn test_receive_federated_rtx_rejects_no_transfer_scope() {
    let env = setup_test_env("NO_TRANSFER").await;
    let app = app(env.state.clone());

    let bundle = make_bundle("bundle-notransfer-001");
    let envelope = build_envelope(&env.peer_state, bundle, &env.remote_signing_key);
    let req = build_request(&env, &envelope);

    let response = unwrap_fed(app.oneshot(req).await.unwrap()).await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "should reject when federation agreement has NoTransfer scope"
    );
}

#[tokio::test]
async fn test_receive_federated_rtx_rejects_invalid_signature() {
    let env = setup_test_env("REFLECTION_SUMMARIES_ONLY").await;
    let app = app(env.state.clone());

    let bundle = make_bundle("bundle-badsig-001");

    // Sign with a different key (not the remote instance's key)
    let wrong_key = SigningKey::generate(&mut rand_core_10::UnwrapErr(getrandom_04::SysRng));
    let envelope = build_envelope(&env.peer_state, bundle, &wrong_key);

    let req = build_request(&env, &envelope);
    let response = unwrap_fed(app.oneshot(req).await.unwrap()).await;
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED, // FederationError::InvalidSignature maps to 401
        "should reject invalid server signature"
    );
}

#[tokio::test]
async fn test_receive_federated_rtx_rejects_content_tampering() {
    let env = setup_test_env("REFLECTION_SUMMARIES_ONLY").await;
    let app = app(env.state.clone());

    // The origin signs the bundle, then a relaying / man-in-the-middle peer
    // alters its content while keeping the (now-stale) signature. The relay
    // signing payload binds a hash of the content, so the receiver recomputes
    // the hash from the tampered bundle and verification must fail.
    let bundle = make_bundle("bundle-tamper-001");
    let mut envelope = build_envelope(&env.peer_state, bundle, &env.remote_signing_key);
    envelope.bundle.summary = "TAMPERED: undisclosed prohibited content".to_string();

    let req = build_request(&env, &envelope);
    let response = unwrap_fed(app.oneshot(req).await.unwrap()).await;
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "altering bundle content after the origin signed it must fail relay-signature verification"
    );
}

#[tokio::test]
async fn test_receive_federated_rtx_rejects_inactive_instance() {
    let env = setup_test_env("REFLECTION_SUMMARIES_ONLY").await;

    // Mark instance as INACTIVE
    {
        let conn = env.pool.get().unwrap();
        conn.execute(
            "UPDATE instances SET status = 'INACTIVE' WHERE id = ?1",
            rusqlite::params![env.remote_instance_id],
        )
        .unwrap();
    }

    let app = app(env.state.clone());
    let bundle = make_bundle("bundle-inactive-001");
    let envelope = build_envelope(&env.peer_state, bundle, &env.remote_signing_key);
    let req = build_request(&env, &envelope);

    let response = unwrap_fed(app.oneshot(req).await.unwrap()).await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "should reject relays from inactive instances"
    );
}

#[tokio::test]
async fn test_receive_federated_rtx_rejects_no_agreement() {
    let env = setup_test_env("REFLECTION_SUMMARIES_ONLY").await;

    // Deactivate federation agreement
    {
        let conn = env.pool.get().unwrap();
        conn.execute(
            "UPDATE federation_agreements SET active = 0 WHERE remote_instance_id = ?1",
            rusqlite::params![env.remote_instance_id],
        )
        .unwrap();
    }

    let app = app(env.state.clone());
    let bundle = make_bundle("bundle-noagree-001");
    let envelope = build_envelope(&env.peer_state, bundle, &env.remote_signing_key);
    let req = build_request(&env, &envelope);

    let response = unwrap_fed(app.oneshot(req).await.unwrap()).await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "should reject when no active federation agreement"
    );
}

#[tokio::test]
async fn test_receive_federated_rtx_rejects_empty_summary() {
    let env = setup_test_env("REFLECTION_SUMMARIES_ONLY").await;
    let app = app(env.state.clone());

    let mut bundle = make_bundle("bundle-nosummary-001");
    bundle.summary = String::new();

    let envelope = build_envelope(&env.peer_state, bundle, &env.remote_signing_key);
    let req = build_request(&env, &envelope);

    let response = unwrap_fed(app.oneshot(req).await.unwrap()).await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "should reject bundles with empty summary"
    );
}

// ============================================================================
// Unit tests for rtx_relay_signing_payload
// ============================================================================

#[test]
fn test_signing_payload_deterministic() {
    let p1 = rtx_relay_signing_payload(
        "bundle-123",
        "http://relay.com",
        "http://origin.com",
        &["http://relay.com".to_string()],
        "contenthash",
    );

    let p2 = rtx_relay_signing_payload(
        "bundle-123",
        "http://relay.com",
        "http://origin.com",
        &["http://relay.com".to_string()],
        "contenthash",
    );

    assert_eq!(p1, p2, "signing payload should be deterministic");
}

#[test]
fn test_signing_payload_includes_all_fields() {
    let payload = rtx_relay_signing_payload(
        "bundle-abc",
        "http://relay.com",
        "http://origin.com",
        &["http://hop1.com".to_string(), "http://hop2.com".to_string()],
        "contenthash-xyz",
    );

    assert!(payload.contains("bundle-abc"));
    assert!(payload.contains("http://relay.com"));
    assert!(payload.contains("http://origin.com"));
    assert!(payload.contains("http://hop1.com|http://hop2.com"));
    assert!(payload.contains("contenthash-xyz"));
}

#[test]
fn test_signing_payload_empty_relay_path() {
    let payload = rtx_relay_signing_payload(
        "bundle-xyz",
        "http://relay.com",
        "http://origin.com",
        &[],
        "contenthash",
    );

    assert_eq!(
        payload,
        "bundle-xyz\nhttp://relay.com\nhttp://origin.com\n\ncontenthash"
    );
}
