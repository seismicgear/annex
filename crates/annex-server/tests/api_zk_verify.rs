mod common;
use annex_db::{create_pool, DbRuntimeSettings};
use annex_identity::zk::{topic_hash_for_v2, Circuit};
use annex_identity::{generate_commitment, MerkleTree, RoleCode};
use annex_server::{
    api::{GetPathResponse, VerifyMembershipResponse},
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
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use tower::ServiceExt;

#[tokio::test]
async fn test_verify_membership_flow() {
    let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    let conn = pool.get().unwrap();
    annex_db::run_migrations(&conn).unwrap();
    conn.execute(
        "INSERT INTO servers (slug, label, policy_json) VALUES ('default', 'Default Server', '{}')",
        [],
    )
    .unwrap();
    drop(conn);

    let tree = MerkleTree::new(20).unwrap();
    let descriptor = Arc::new(
        annex_identity::zk::proof_descriptor(Circuit::MembershipV2)
            .expect("membership proof descriptor"),
    );
    let state = AppState {
        pool,
        merkle_tree: Arc::new(Mutex::new(tree)),
        membership_vkey: descriptor.clone(),
        membership_vkey_v2: Some(descriptor),
        channel_eligibility_vkey: None,
        link_pseudonyms_vkey: None,
        federation_attestation_vkey: None,
        server_id: 1,
        signing_key: Arc::new(ed25519_dalek::SigningKey::generate(
            &mut rand_core_10::UnwrapErr(getrandom_04::SysRng),
        )),
        public_url: Arc::new(RwLock::new("http://localhost:3000".to_string())),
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
        ws_token_secret: Arc::new([0u8; 32]),
        voice_token_secret: Arc::new([0u8; 32]),
        federation_transport: Default::default(),
        federation_config: annex_server::config::FederationConfig::default(),
        storage_config: annex_server::config::StorageConfig::default(),
        storage_health: Arc::new(annex_server::storage_health::StorageHealth::new()),
        trusted_proxy_depth: 0,
        shutdown: Default::default(),
        metrics: Default::default(),
    };
    common::ensure_test_authority(&state);
    let app = app(state);
    let addr = SocketAddr::from(([127, 0, 0, 1], 12345));

    let sk = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let role_code = RoleCode::Human;
    let node_id = 42u64;
    let commitment_hex = generate_commitment(sk, role_code, node_id).unwrap();

    let mut reg_req = Request::builder()
        .uri("/api/registry/register")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "commitmentHex": commitment_hex,
                "roleCode": role_code as u8,
                "nodeId": node_id
            })
            .to_string(),
        ))
        .unwrap();
    reg_req.extensions_mut().insert(ConnectInfo(addr));
    let reg_resp = app.clone().oneshot(reg_req).await.unwrap();
    assert_eq!(reg_resp.status(), StatusCode::OK);

    let mut path_req = Request::builder()
        .uri(format!("/api/registry/path/{commitment_hex}"))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    path_req.extensions_mut().insert(ConnectInfo(addr));
    let path_resp = app.clone().oneshot(path_req).await.unwrap();
    assert_eq!(path_resp.status(), StatusCode::OK);
    let path_data: GetPathResponse = serde_json::from_slice(
        &axum::body::to_bytes(path_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();

    let topic = "annex:server:v1";
    let mut ch_req = Request::builder()
        .uri("/api/zk/challenge")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "commitment": commitment_hex, "topic": topic }).to_string(),
        ))
        .unwrap();
    ch_req.extensions_mut().insert(ConnectInfo(addr));
    let ch_resp = app.clone().oneshot(ch_req).await.unwrap();
    assert_eq!(ch_resp.status(), StatusCode::OK);
    let ch_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(ch_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let challenge_hex = ch_json["challenge"].as_str().unwrap().to_string();
    let topic_hash = topic_hash_for_v2(topic).unwrap();
    let witness = serde_json::json!({
        "sk": format!("0x{sk}"),
        "roleCode": (role_code as u8).to_string(),
        "nodeId": node_id.to_string(),
        "leafIndex": path_data.leaf_index.to_string(),
        "pathElements": path_data.path_elements.iter().map(|s| format!("0x{s}")).collect::<Vec<_>>(),
        "pathIndexBits": path_data.path_indices.iter().map(|b| b.to_string()).collect::<Vec<_>>(),
        "topicHash": topic_hash.to_string(),
        "challenge": format!("0x{challenge_hex}"),
    });
    let proved = annex_membership_proof::prove(Circuit::MembershipV2, &witness)
        .expect("real STARK MembershipV2 proof must succeed");
    assert_eq!(proved.public_signals.len(), 5);

    // Negative: wrong topic must be rejected
    let wrong_topic_body = serde_json::json!({
        "root": path_data.root_hex,
        "commitment": commitment_hex,
        "topic": "annex:server:WRONG",
        "protocolVersion": "v2",
        "challengeHex": challenge_hex,
        "proof": proved.proof,
        "publicSignals": proved.public_signals,
    });
    let mut bad_req = Request::builder()
        .uri("/api/zk/verify-membership")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(wrong_topic_body.to_string()))
        .unwrap();
    bad_req.extensions_mut().insert(ConnectInfo(addr));
    let bad_resp = app.clone().oneshot(bad_req).await.unwrap();
    assert!(bad_resp.status().is_client_error(), "wrong topic must be rejected");

    // Positive: valid STARK proof + fresh challenge succeeds
    let verify_body = serde_json::json!({
        "root": path_data.root_hex,
        "commitment": commitment_hex,
        "topic": topic,
        "protocolVersion": "v2",
        "challengeHex": challenge_hex,
        "proof": proved.proof,
        "publicSignals": proved.public_signals,
    });
    let mut verify_req = Request::builder()
        .uri("/api/zk/verify-membership")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(verify_body.to_string()))
        .unwrap();
    verify_req.extensions_mut().insert(ConnectInfo(addr));
    let verify_resp = app.clone().oneshot(verify_req).await.unwrap();
    let status = verify_resp.status();
    let resp_bytes = axum::body::to_bytes(verify_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "valid STARK membership proof must succeed: {}",
        String::from_utf8_lossy(&resp_bytes)
    );
    let verify_res: VerifyMembershipResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert!(!verify_res.pseudonym_id.is_empty());
    assert!(!verify_res.session_token.is_empty());

    // Negative: replaying the spent challenge must be rejected
    let mut replay_req = Request::builder()
        .uri("/api/zk/verify-membership")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(verify_body.to_string()))
        .unwrap();
    replay_req.extensions_mut().insert(ConnectInfo(addr));
    let replay_resp = app.clone().oneshot(replay_req).await.unwrap();
    assert!(
        replay_resp.status().is_client_error(),
        "replaying a spent challenge must be rejected"
    );
}
