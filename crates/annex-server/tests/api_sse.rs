use annex_db::{create_pool, run_migrations, DbRuntimeSettings};
use annex_identity::zk::{G1Affine, G2Affine, VerifyingKey};
use annex_identity::{create_platform_identity, RoleCode};
use annex_server::{app, middleware, AppState};
use annex_types::ServerPolicy;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use tokio::net::TcpListener;

#[tokio::test]
async fn test_sse_presence_stream() {
    // 1. Setup DB
    let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    let test_pseudo = "sse-test-user";
    {
        let conn = pool.get().unwrap();
        run_migrations(&conn).unwrap();
        conn.execute(
            "INSERT INTO servers (id, slug, label, policy_json) VALUES (1, 'default', 'Default', '{}')",
            [],
        )
        .unwrap();
        create_platform_identity(&conn, 1, test_pseudo, RoleCode::Human).unwrap();
    }

    // 2. Setup AppState
    let tree = annex_identity::MerkleTree::new(20).unwrap();
    let vk = VerifyingKey {
        alpha_g1: G1Affine::default(),
        beta_g2: G2Affine::default(),
        gamma_g2: G2Affine::default(),
        delta_g2: G2Affine::default(),
        gamma_abc_g1: vec![G1Affine::default()],
    };
    let (presence_tx, _) = tokio::sync::broadcast::channel(100);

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
        rate_limiter: middleware::RateLimiter::new(),
        connection_manager: annex_server::api_ws::ConnectionManager::new(),
        presence_tx: presence_tx.clone(),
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

    // 3. Start Server
    let app = app(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_url = format!("http://{addr}");

    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    // 4a. Verify unauthenticated access is rejected
    let client = reqwest::Client::new();
    let unauth_response = client
        .get(format!("{server_url}/events/presence"))
        .send()
        .await
        .expect("Failed to send unauthenticated request");
    assert_eq!(unauth_response.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 4b. Connect to SSE Stream with auth
    let mut response = client
        .get(format!("{server_url}/events/presence"))
        .header("X-Annex-Pseudonym", test_pseudo)
        .send()
        .await
        .expect("Failed to connect to SSE stream");

    assert!(response.status().is_success());

    // Wait a bit for connection to be established
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

    // 5. Trigger Event
    let event = annex_types::PresenceEvent::NodeUpdated {
        pseudonym_id: "test-node".to_string(),
        active: true,
    };
    presence_tx.send(event).unwrap();

    // 6. Receive Event
    // We expect "data: {...}\n\n"
    let chunk = response
        .chunk()
        .await
        .expect("Failed to read chunk")
        .expect("Stream closed");
    let chunk_str = String::from_utf8(chunk.to_vec()).unwrap();

    assert!(chunk_str.starts_with("data:"));
    assert!(chunk_str.contains("NodeUpdated"));
    assert!(chunk_str.contains("test-node"));
}
