use annex_db::{create_pool, DbRuntimeSettings};
use annex_identity::{create_platform_identity, RoleCode};
use annex_server::{
    api::{GetCapabilitiesResponse, GetIdentityResponse},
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
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use tower::ServiceExt;

#[tokio::test]
async fn test_get_identity_endpoints() {
    // 1. Setup
    let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();

    // Seed server
    {
        let conn = pool.get().unwrap();
        annex_db::run_migrations(&conn).unwrap();
        conn.execute(
            "INSERT INTO servers (slug, label, policy_json) VALUES ('default', 'Default Server', '{}')",
            [],
        )
        .unwrap();
    } // Drop conn

    let tree = annex_identity::MerkleTree::new(20).unwrap();
    // Load the real vkey if available, otherwise fall back to the dummy
    // (matches the harness in tests/common/mod.rs::load_vkey_or_dummy).
    // `enforce_zk_proofs = false` below makes the dummy acceptable, so this
    // test runs cleanly in fresh sandboxes without `node zk/scripts/dev-setup-groth16.js`.
    let vkey_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../zk/keys/membership_vkey.json");
    let vk = match std::fs::read_to_string(&vkey_path) {
        Ok(json) => {
            annex_identity::zk::parse_verification_key(&json).expect("failed to parse vkey")
        }
        Err(_) => annex_identity::zk::generate_dummy_vkey(),
    };

    let state = AppState {
        pool: pool.clone(),
        merkle_tree: Arc::new(Mutex::new(tree)),
        membership_vkey: Arc::new(vk),
        membership_vkey_v2: None,
        channel_eligibility_vkey: None,
        link_pseudonyms_vkey: None,
        federation_attestation_vkey: None,
        server_id: 1,
        signing_key: std::sync::Arc::new(ed25519_dalek::SigningKey::generate(
            &mut rand_core_10::UnwrapErr(getrandom_04::SysRng),
        )),
        public_url: std::sync::Arc::new(std::sync::RwLock::new(
            "http://localhost:3000".to_string(),
        )),
        policy: Arc::new(RwLock::new(ServerPolicy::default())),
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
    let app = app(state);

    // 2. Insert a Platform Identity directly
    let server_id = 1;
    let pseudonym_id = "test-pseudonym-123";
    let role = RoleCode::Human;

    {
        let conn = pool.get().unwrap();
        // First identity on this server becomes founder with full capabilities
        create_platform_identity(&conn, server_id, pseudonym_id, role).unwrap();
    }

    let addr = SocketAddr::from(([127, 0, 0, 1], 12345));

    // 3. Test GET /api/identity/:pseudonymId
    let mut req = Request::builder()
        .uri(format!("/api/identity/{pseudonym_id}"))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let identity: GetIdentityResponse = serde_json::from_slice(&body_bytes).unwrap();

    assert_eq!(identity.pseudonym_id, pseudonym_id);
    assert_eq!(identity.participant_type, role);
    assert!(identity.active);
    assert!(identity.is_founder);
    assert!(identity.capabilities.can_voice);
    assert!(identity.capabilities.can_moderate);
    assert!(identity.capabilities.can_invite); // Founder gets full capabilities

    // A subsequently promoted moderator must not be mislabeled as founder.
    {
        let conn = pool.get().unwrap();
        create_platform_identity(&conn, server_id, "later-moderator", role).unwrap();
        conn.execute(
            "UPDATE platform_identities SET can_moderate=1 WHERE pseudonym_id='later-moderator'",
            [],
        )
        .unwrap();
    }
    let mut member_req = Request::builder()
        .uri("/api/identity/later-moderator")
        .body(Body::empty())
        .unwrap();
    member_req.extensions_mut().insert(ConnectInfo(addr));
    let member_resp = app.clone().oneshot(member_req).await.unwrap();
    assert_eq!(member_resp.status(), StatusCode::OK);
    let member_bytes = axum::body::to_bytes(member_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let member: GetIdentityResponse = serde_json::from_slice(&member_bytes).unwrap();
    assert!(member.capabilities.can_moderate);
    assert!(!member.is_founder);

    // 4. Test GET /api/identity/:pseudonymId/capabilities
    let mut req_caps = Request::builder()
        .uri(format!("/api/identity/{pseudonym_id}/capabilities"))
        .body(Body::empty())
        .unwrap();
    req_caps.extensions_mut().insert(ConnectInfo(addr));

    let resp_caps = app.clone().oneshot(req_caps).await.unwrap();
    assert_eq!(resp_caps.status(), StatusCode::OK);

    let body_bytes_caps = axum::body::to_bytes(resp_caps.into_body(), usize::MAX)
        .await
        .unwrap();
    let caps_resp: GetCapabilitiesResponse = serde_json::from_slice(&body_bytes_caps).unwrap();

    assert!(caps_resp.capabilities.can_voice);
    assert!(caps_resp.capabilities.can_moderate);
    assert!(caps_resp.capabilities.can_invite);

    // 5. Test Not Found
    let mut req_nf = Request::builder()
        .uri("/api/identity/non-existent")
        .body(Body::empty())
        .unwrap();
    req_nf.extensions_mut().insert(ConnectInfo(addr));

    let resp_nf = app.oneshot(req_nf).await.unwrap();
    assert_eq!(resp_nf.status(), StatusCode::NOT_FOUND);
}
