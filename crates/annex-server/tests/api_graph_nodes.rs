#![allow(unused_imports)]
mod common;
use annex_db::{create_pool, DbRuntimeSettings};
use annex_identity::{
    derive_nullifier_hex, derive_pseudonym_id, generate_commitment, MerkleTree, RoleCode,
};
use annex_server::{
    api::GetPathResponse, api_ws::ConnectionManager, app, middleware::RateLimiter, AppState,
};
use annex_types::ServerPolicy;
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use serde_json::Value;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex, RwLock};
use tower::ServiceExt;

#[tokio::test]
async fn test_graph_node_creation_on_verification() {
    // ... (Existing setup code)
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
    let state = AppState {
        pool: pool.clone(),
        merkle_tree: Arc::new(Mutex::new(tree)),
        membership_vkey: Arc::new(annex_identity::zk::proof_descriptor(annex_identity::zk::Circuit::MembershipV2).expect("membership proof descriptor")),
        membership_vkey_v2: Some(Arc::new(annex_identity::zk::proof_descriptor(annex_identity::zk::Circuit::MembershipV2).expect("membership proof descriptor"))),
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
        connection_manager: ConnectionManager::new(),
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
    let addr = SocketAddr::from(([127, 0, 0, 1], 12345));

    // Generate Identity
    let sk = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let role_code = RoleCode::Human;
    let node_id = 99;
    let commitment_hex = generate_commitment(sk, role_code, node_id).unwrap();

    // Register
    let register_body = serde_json::json!({
        "commitmentHex": commitment_hex,
        "roleCode": role_code as u8,
        "nodeId": node_id
    });
    let req = Request::builder()
        .uri("/api/registry/register")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(register_body.to_string()))
        .unwrap();
    let req = {
        let mut r = req;
        r.extensions_mut().insert(ConnectInfo(addr));
        r
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Get Path
    let req = Request::builder()
        .uri(format!("/api/registry/path/{commitment_hex}"))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let req = {
        let mut r = req;
        r.extensions_mut().insert(ConnectInfo(addr));
        r
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let path_data: GetPathResponse = serde_json::from_slice(&body_bytes).unwrap();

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
    let topic_hash = annex_identity::zk::topic_hash_for_v2(topic).unwrap();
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
    let proved = annex_membership_proof::prove(annex_identity::zk::Circuit::MembershipV2, &witness)
        .expect("real STARK MembershipV2 proof must succeed");
    let proof = proved.proof;
    let public_signals = proved.public_signals;

    // --- TEST IDEMPOTENCY / ROBUSTNESS ---

    // 1. Manually insert the graph node to simulate it already exists.
    // Derive the v2 nullifier from the STARK public signals (signal index 3 is nullifier decimal).
    let nullifier_bi = num_bigint::BigUint::parse_bytes(public_signals[3].as_bytes(), 10).unwrap();
    let nullifier_hex = format!("{:064x}", nullifier_bi);
    let pseudonym_id = derive_pseudonym_id(topic, &nullifier_hex).unwrap();

    let conn = pool.get().unwrap();
    conn.execute(
        "INSERT INTO graph_nodes (server_id, pseudonym_id, node_type, active, last_seen_at)
         VALUES (1, ?1, 'HUMAN', 0, '2000-01-01T00:00:00Z')",
        [&pseudonym_id],
    )
    .unwrap();
    drop(conn);

    // 2. Verify Membership
    // This should proceed (because nullifier is not in DB yet) and "upsert" the graph node,
    // setting active=1 and last_seen_at=now.
    let verify_body = serde_json::json!({
        "root": path_data.root_hex,
        "commitment": commitment_hex,
        "topic": topic,
        "protocolVersion": "v2",
        "challengeHex": challenge_hex,
        "proof": proof,
        "publicSignals": public_signals
    });

    let req = Request::builder()
        .uri("/api/zk/verify-membership")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(verify_body.to_string()))
        .unwrap();
    let req = {
        let mut r = req;
        r.extensions_mut().insert(ConnectInfo(addr));
        r
    };

    let resp = app.clone().oneshot(req).await.unwrap();

    // If it wasn't robust, this would be 500. Robust means 200.
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Verify graph node was updated
    let conn = pool.get().unwrap();
    let (active, last_seen_at): (bool, String) = conn
        .query_row(
            "SELECT active, last_seen_at FROM graph_nodes WHERE pseudonym_id = ?1",
            [&pseudonym_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();

    assert!(active, "Node should be active");
    assert_ne!(
        last_seen_at, "2000-01-01T00:00:00Z",
        "last_seen_at should be updated"
    );
}
