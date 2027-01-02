mod common;

use annex_db::{create_pool, DbRuntimeSettings};
use annex_identity::MerkleTree;
use annex_server::{app, middleware::RateLimiter, AppState};
use annex_types::ServerPolicy;
use annex_vrp::{
    VrpAlignmentStatus, VrpAnchorSnapshot, VrpCapabilitySharingContract, VrpFederationHandshake,
    VrpValidationReport,
};
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use ed25519_dalek::SigningKey;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use tower::ServiceExt;

/// Generates a remote signing key and returns both the key and the hex-encoded public key.
fn generate_remote_key() -> (SigningKey, String) {
    let key = (*common::default_test_peer_signing_key()).clone();
    let pub_hex = hex::encode(key.verifying_key().as_bytes());
    (key, pub_hex)
}

/// Signs a federation handshake payload with the peer's PQ native authority.
fn sign_handshake(peer: &AppState, base_url: &str, handshake: &VrpFederationHandshake) -> String {
    let handshake_json = serde_json::to_string(handshake).unwrap();
    let signing_payload = format!("{base_url}\n{handshake_json}");
    annex_server::federation_authority::sign(peer, "annex-federation", signing_payload.as_bytes()).unwrap()
}

async fn setup_app() -> (axum::Router, annex_db::DbPool, Arc<AppState>, Arc<AppState>) {
    let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    let conn = pool.get().unwrap();
    annex_db::run_migrations(&conn).unwrap();

    // Insert a server row
    conn.execute(
        "INSERT INTO servers (id, slug, label, policy_json) VALUES (1, 'test-server', 'Test Server', ?1)",
        [serde_json::to_string(&ServerPolicy::default()).unwrap()],
    )
    .unwrap();

    // Generate a proper Ed25519 key for the remote instance
    let (remote_key, remote_pub_hex) = generate_remote_key();

    // Insert a remote instance with the real public key
    conn.execute(
        "INSERT INTO instances (id, base_url, public_key, label, status) VALUES (10, 'https://remote.example.com', ?1, 'Remote Instance', 'ACTIVE')",
        rusqlite::params![remote_pub_hex],
    ).unwrap();

    drop(conn); // Return connection to pool

    let tree = MerkleTree::new(20).unwrap();
    let policy = ServerPolicy::default();

    let state = AppState {
        pool: pool.clone(),
        merkle_tree: Arc::new(Mutex::new(tree)),
        membership_vkey: common::load_vkey_or_dummy(),
        membership_vkey_v2: None,
        channel_eligibility_vkey: None,
        link_pseudonyms_vkey: None,
        federation_attestation_vkey: None,
        server_id: 1,
        signing_key: common::default_test_signing_key(),
        public_url: std::sync::Arc::new(std::sync::RwLock::new(
            "http://localhost:3000".to_string(),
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

    let remote_pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    let mut remote_state = common::build_app_state(remote_pool, MerkleTree::new(20).unwrap(), ServerPolicy::default());
    remote_state.signing_key = Arc::new(remote_key);
    let remote_state = Arc::new(remote_state);
    common::enroll_peer_authority(&state, &remote_state, "https://remote.example.com");
    let mut local_id_state = common::build_app_state(create_pool(":memory:", DbRuntimeSettings::default()).unwrap(), MerkleTree::new(20).unwrap(), ServerPolicy::default());
    local_id_state.signing_key = state.signing_key.clone();
    (app(state), pool, Arc::new(local_id_state), remote_state)
}

#[tokio::test]
async fn test_federation_handshake_success() {
    let (app, pool, local_state, remote_state) = setup_app().await;

    // 1. Prepare Payload
    let anchor = VrpAnchorSnapshot::new(&[], &[]).unwrap(); // Matches default policy
    let contract = VrpCapabilitySharingContract {
        required_capabilities: vec![],
        offered_capabilities: vec![],
        redacted_topics: vec![],
        ..Default::default()
    };
    let handshake = VrpFederationHandshake {
        anchor_snapshot: anchor,
        capability_contract: contract,
        scorer: None,
    };

    let base_url = "https://remote.example.com";
    let signature = sign_handshake(&remote_state, base_url, &handshake);

    let payload = serde_json::json!({
        "base_url": base_url,
        "signature": signature,
        "anchor_snapshot": handshake.anchor_snapshot,
        "capability_contract": handshake.capability_contract
    });

    // 2. Send Request
    let addr = SocketAddr::from(([127, 0, 0, 1], 12345));
    let mut req = Request::builder()
        .uri("/api/federation/handshake")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(common::wrap_federation_request(&remote_state, &local_state, "/api/federation/handshake", &payload.to_string())))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));

    let response = app.oneshot(req).await.unwrap();

    // 3. Verify Response
    let http_status = response.status();
    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let (inner_status, inner_body) = common::unwrap_federation_response(http_status, &body_bytes);
    assert_eq!(inner_status, 200, "{inner_body}");
    let report: VrpValidationReport = serde_json::from_str(&inner_body).unwrap();

    assert_eq!(report.alignment_status, VrpAlignmentStatus::Aligned);

    // 4. Verify DB
    let conn = pool.get().unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM federation_agreements WHERE remote_instance_id = 10",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn test_federation_handshake_unknown_instance() {
    let (app, _, local_state, remote_state) = setup_app().await;

    // 1. Prepare Payload with unknown URL
    let anchor = VrpAnchorSnapshot::new(&[], &[]).unwrap();
    let contract = VrpCapabilitySharingContract {
        required_capabilities: vec![],
        offered_capabilities: vec![],
        redacted_topics: vec![],
        ..Default::default()
    };
    let handshake = VrpFederationHandshake {
        anchor_snapshot: anchor,
        capability_contract: contract,
        scorer: None,
    };

    let base_url = "https://unknown.example.com";
    let signature = sign_handshake(&remote_state, base_url, &handshake);

    let payload = serde_json::json!({
        "base_url": base_url,
        "signature": signature,
        "anchor_snapshot": handshake.anchor_snapshot,
        "capability_contract": handshake.capability_contract
    });

    // 2. Send Request
    let addr = SocketAddr::from(([127, 0, 0, 1], 12345));
    let mut req = Request::builder()
        .uri("/api/federation/handshake")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(common::wrap_federation_request(&remote_state, &local_state, "/api/federation/handshake", &payload.to_string())))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));

    let response = app.oneshot(req).await.unwrap();

    // 3. Verify Response
    let http_status = response.status();
    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let (inner_status, inner_body) = common::unwrap_federation_response(http_status, &body_bytes);
    assert!(inner_status == 404 || inner_status == 403, "expected 404/403, got {inner_status}: {inner_body}");
}

/// The re-handshake body must be a `HandshakeRequest`, not something that
/// merely resembles one.
///
/// `notify_federation_peers_of_policy_change` built its POST body with a
/// `serde_json::json!` literal that re-listed the fields, and omitted
/// `signature` — required, non-`Option`, no `serde(default)`. Every
/// policy-change re-handshake was therefore rejected by the peer's
/// `Json<HandshakeRequest>` extractor with a 422 before the handler ran, and
/// nothing surfaced it: the POST is a detached `tokio::spawn` whose failure
/// arm only warns.
///
/// The two handshake tests above construct their payloads by hand WITH a
/// signature, so they exercised a shape production never sent — which is
/// exactly why this went unnoticed. This one asserts on the body the
/// production path actually produces.
#[test]
fn the_re_handshake_body_deserializes_as_a_handshake_request() {
    use annex_server::api_federation::HandshakeRequest;

    let pool = annex_db::create_pool(":memory:", annex_db::DbRuntimeSettings::default()).unwrap();
    {
        let conn = pool.get().unwrap();
        annex_db::run_migrations(&conn).unwrap();
        conn.execute(
            "INSERT INTO servers (id, slug, label, policy_json) VALUES (1, 'local', 'Local', '{}')",
            [],
        )
        .unwrap();
    }
    let state = common::build_app_state(
        pool,
        annex_identity::MerkleTree::new(20).unwrap(),
        annex_types::ServerPolicy::default(),
    );
    common::ensure_test_authority(&state);
    *state.public_url.write().unwrap() = "https://local.example.com".to_string();

    let handshake = VrpFederationHandshake {
        anchor_snapshot: VrpAnchorSnapshot::new(&["be kind".to_string()], &["no spam".to_string()])
            .unwrap(),
        capability_contract: VrpCapabilitySharingContract {
            required_capabilities: vec![],
            offered_capabilities: vec!["TEXT".to_string()],
            redacted_topics: vec![],
            ..Default::default()
        },
        scorer: None,
    };

    let body = annex_server::policy::handshake_payload(&state, &handshake).expect("payload");

    let parsed: HandshakeRequest = serde_json::from_value(body.clone())
        .unwrap_or_else(|e| panic!("re-handshake body is not a HandshakeRequest: {e}: {body}"));

    assert_eq!(parsed.base_url, "https://local.example.com");
    assert!(!parsed.signature.is_empty(), "signature is empty: {body}");

    // Verify the signature over "{base_url}\n{handshake_json}" via current PQ native authority.
    let handshake_json = serde_json::to_string(&parsed.handshake).unwrap();
    let expected_payload = format!("{}\n{}", parsed.base_url, handshake_json);
    let issuer = annex_server::device_certificates::server_identity(&state);
    annex_server::federation_authority::verify(
        &state,
        &issuer,
        "annex-federation",
        expected_payload.as_bytes(),
        &parsed.signature,
    )
    .expect("the signature must verify over {base_url}\n{handshake_json}");

    // Tampered base_url must fail verification.
    let tampered_payload = format!("https://wrong.example.com\n{}", handshake_json);
    assert!(
        annex_server::federation_authority::verify(
            &state,
            &issuer,
            "annex-federation",
            tampered_payload.as_bytes(),
            &parsed.signature,
        )
        .is_err(),
        "tampered base_url must be rejected"
    );
}
