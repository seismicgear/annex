mod common;

use annex_db::{create_pool, DbRuntimeSettings};
use annex_identity::MerkleTree;
use annex_server::{app, middleware::RateLimiter, AppState};
use annex_types::ServerPolicy;
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use tower::ServiceExt;

#[tokio::test]
async fn test_rate_limiting_registration() {
    // 1. Setup
    let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    {
        let conn = pool.get().unwrap();
        annex_db::run_migrations(&conn).unwrap();
    }

    // Initialize Merkle Tree (in-memory for test)
    let tree = MerkleTree::new(20).unwrap();

    // Configure Policy with low rate limit
    let mut policy = ServerPolicy::default();
    policy.rate_limit.registration_limit = 2; // Allow 2 requests per minute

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

    common::ensure_test_authority(&state);
    let app = app(state);

    // 2. Execute requests
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 12345);

    for i in 1..=4 {
        let commitment = format!("{i:064x}");
        let body_json = serde_json::json!({
            "commitmentHex": commitment,
            "roleCode": 1,
            "nodeId": 100 + i
        });

        let mut request = Request::builder()
            .uri("/api/registry/register")
            .method("POST")
            .header("content-type", "application/json")
            .body(Body::from(body_json.to_string()))
            .unwrap();

        // Inject ConnectInfo manually as if extracted from connection
        request.extensions_mut().insert(ConnectInfo(addr));

        // Use app.clone() because oneshot consumes the service
        let response = app.clone().oneshot(request).await.unwrap();

        if i <= 2 {
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "Request {i} should succeed"
            );
        } else {
            assert_eq!(
                response.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "Request {i} should be rate limited"
            );
            // The VALUE matters, not just the presence. It used to be a
            // separate `HeaderValue::from_static("60")` that agreed with
            // `RATE_LIMIT_WINDOW` by coincidence; changing the window would
            // have left the server telling clients to wait a length of time
            // it no longer enforced.
            let headers = response.headers();
            let retry_after = headers
                .get("retry-after")
                .expect("a 429 must say when to try again")
                .to_str()
                .expect("Retry-After is a bare integer");
            assert_eq!(
                retry_after,
                annex_server::middleware::RATE_LIMIT_WINDOW_SECS.to_string(),
                "Retry-After must state the window the limiter actually enforces",
            );
        }
    }
}
