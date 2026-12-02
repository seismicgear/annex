mod common;

use annex_db::{create_pool, DbRuntimeSettings};
use annex_identity::{create_platform_identity, MerkleTree, RoleCode};
use annex_server::{
    middleware::{auth_middleware, IdentityContext, RateLimiter},
    AppState,
};
use annex_types::ServerPolicy;
use axum::{
    body::Body,
    http::{Request, StatusCode},
    middleware,
    routing::get,
    Extension, Router,
};
use std::sync::{Arc, Mutex, RwLock};
use tower::ServiceExt;

#[tokio::test]
async fn test_auth_middleware_flow() {
    // 1. Setup DB
    let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    let conn = pool.get().unwrap();
    annex_db::run_migrations(&conn).unwrap();

    // 2. Seed Server
    conn.execute(
        "INSERT INTO servers (slug, label, policy_json) VALUES (?1, ?2, ?3)",
        rusqlite::params!["test-server", "Test Server", "{}"],
    )
    .unwrap();

    // 3. Seed Identity
    let valid_pseudo = "valid-pseudo";
    create_platform_identity(&conn, 1, valid_pseudo, RoleCode::Human).unwrap();
    drop(conn);

    // 4. Setup AppState
    let tree = MerkleTree::new(20).unwrap();
    let state = AppState {
        pool,
        merkle_tree: Arc::new(Mutex::new(tree)),
        membership_vkey: common::load_vkey_or_dummy(),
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

    // 5. Setup Router with middleware
    // We add a route that returns the identity found in extensions
    let app = Router::new()
        .route(
            "/protected",
            get(
                |Extension(identity): Extension<IdentityContext>| async move {
                    format!("Hello {}", identity.0.pseudonym_id)
                },
            ),
        )
        .layer(middleware::from_fn(auth_middleware))
        .layer(Extension(Arc::new(state.clone())));

    // Test 1: No header
    let req = Request::builder()
        .uri("/protected")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Test 2: Invalid header
    let req = Request::builder()
        .uri("/protected")
        .header("X-Annex-Pseudonym", "invalid-pseudo")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Test 3: Valid header (X-Annex-Pseudonym)
    let req = Request::builder()
        .uri("/protected")
        .header("X-Annex-Pseudonym", valid_pseudo)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(body_bytes, format!("Hello {valid_pseudo}").as_bytes());

    // Test 4: Valid header (Authorization Bearer)
    let bearer_val = format!("Bearer {valid_pseudo}");
    let req = Request::builder()
        .uri("/protected")
        .header("Authorization", &bearer_val)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(body_bytes, format!("Hello {valid_pseudo}").as_bytes());
}
