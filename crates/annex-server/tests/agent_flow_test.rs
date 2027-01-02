#![allow(unused_imports)]
mod common;
use annex_db::{create_pool, DbRuntimeSettings};
use annex_identity::{generate_commitment, MerkleTree, RoleCode};
use annex_server::{
    api::{GetPathResponse, VerifyMembershipResponse},
    app,
    middleware::RateLimiter,
    AppState,
};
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
use serde_json::Value;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex, RwLock};
use tower::ServiceExt;

#[tokio::test]
async fn test_agent_connection_flow_end_to_end() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("debug")
        .with_test_writer()
        .try_init();

    // 1. Setup
    // Use file::memory:?cache=shared to ensure connection pooling shares the same DB
    let pool = create_pool("file::memory:?cache=shared", DbRuntimeSettings::default())
        .expect("failed to create pool");
    let conn = pool.get().expect("failed to get connection");
    annex_db::run_migrations(&conn).expect("failed to run migrations");

    // Seed server
    conn.execute(
        "INSERT INTO servers (id, slug, label, policy_json) VALUES (1, 'default', 'Default Server', '{}')",
        [],
    )
    .expect("failed to seed server");

    // Seed VRP roles and topics if not present (migrations should handle this, but checking)
    // 003_vrp_registry.sql seeds them.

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
    let addr = SocketAddr::from(([127, 0, 0, 1], 12345));

    // 2. Step 0: Generate Identity & Pre-calculate Pseudonym
    let sk = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let role_code = RoleCode::AiAgent; // 2
    let node_id = 99;
    let topic = "annex:server:v1";

    let commitment_hex = generate_commitment(sk, role_code, node_id).unwrap();

    // Calculate pseudonym locally
    let nullifier_hex = annex_identity::derive_nullifier_hex(&commitment_hex, topic)
        .expect("failed to derive nullifier");
    let expected_pseudonym_id = annex_identity::derive_pseudonym_id(topic, &nullifier_hex)
        .expect("failed to derive pseudonym");

    println!("Generated Identity:");
    println!("Commitment: {commitment_hex}");
    println!("Nullifier:  {nullifier_hex}");
    println!("Pseudonym:  {expected_pseudonym_id}");

    // 3. Step 1: VRP Handshake
    println!("--- Step 1: VRP Handshake ---");
    let anchor = VrpAnchorSnapshot::new(&[], &[]).unwrap(); // Empty anchor matches default empty policy (Aligned)
    let contract = VrpCapabilitySharingContract {
        required_capabilities: vec![],
        offered_capabilities: vec!["TEXT".to_string()],
        redacted_topics: vec![],
        ..Default::default()
    };
    let handshake = VrpFederationHandshake {
        anchor_snapshot: anchor,
        capability_contract: contract,
        scorer: None,
    };

    let handshake_payload = serde_json::json!({
        "pseudonymId": expected_pseudonym_id,
        "handshake": handshake
    });

    let mut req = Request::builder()
        .uri("/api/vrp/agent-handshake")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(handshake_payload.to_string()))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));

    // Clone app for each request because oneshot consumes it
    let resp = app.clone().oneshot(req).await.unwrap();

    let status = resp.status();
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();

    if status != StatusCode::OK {
        println!("Error Response: {}", String::from_utf8_lossy(&body_bytes));
    }

    assert_eq!(status, StatusCode::OK);

    let report: VrpValidationReport = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(report.alignment_status, VrpAlignmentStatus::Aligned);

    // Verify agent_registrations exists
    let conn = pool.get().unwrap();
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM agent_registrations WHERE pseudonym_id = ?1)",
            [&expected_pseudonym_id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(exists, "agent registration must exist after handshake");
    drop(conn);

    // 4. Step 2: Identity Registration
    println!("--- Step 2: Registry Registration ---");
    let register_body = serde_json::json!({
        "commitmentHex": commitment_hex,
        "roleCode": role_code as u8,
        "nodeId": node_id
    });

    let mut req = Request::builder()
        .uri("/api/registry/register")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(register_body.to_string()))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 5. Step 3: Proof Generation
    println!("--- Step 3: Proof Generation ---");
    // Get path first
    let mut req = Request::builder()
        .uri(format!("/api/registry/path/{commitment_hex}"))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let path_data: GetPathResponse = serde_json::from_slice(&body_bytes).unwrap();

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

    // 6. Step 4: Membership Verification
    println!("--- Step 4: Membership Verification ---");
    let verify_body = serde_json::json!({
        "root": path_data.root_hex,
        "commitment": commitment_hex,
        "topic": topic,
        "protocolVersion": "v2",
        "challengeHex": challenge_hex,
        "proof": proof,
        "publicSignals": public_signals
    });

    let mut req = Request::builder()
        .uri("/api/zk/verify-membership")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(verify_body.to_string()))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let verify_data: VerifyMembershipResponse = serde_json::from_slice(&body_bytes).unwrap();

    // Derive expected v2 pseudonym from the real STARK public signal (index 3 = nullifier)
    let v2_nullifier_bi = num_bigint::BigUint::parse_bytes(public_signals[3].as_bytes(), 10).unwrap();
    let v2_nullifier_hex = format!("{:064x}", v2_nullifier_bi);
    let expected_v2_pseudonym = annex_identity::derive_pseudonym_id(topic, &v2_nullifier_hex)
        .expect("failed to derive v2 pseudonym");
    assert_eq!(
        verify_data.pseudonym_id, expected_v2_pseudonym,
        "Pseudonym mismatch between v2 STARK derivation and server verification"
    );

    // Verify platform_identity is active
    let conn = pool.get().unwrap();
    let active: i32 = conn
        .query_row(
            "SELECT active FROM platform_identities WHERE pseudonym_id = ?1",
            [&expected_pseudonym_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(active, 1, "Platform identity should be active");
    drop(conn);

    // 7. Step 5 & 6: Join Channel (Simulated via API, bypassing WS for brevity as WS tests are in api_ws.rs)
    // To properly simulate WS connection, we'd need to spin up the actual server on a port.
    // For this integration test, we verify the *logic* of the flow by calling the endpoints directly.
    // The "Step 5" (WS) is about authentication. We can simulate authenticated requests by adding the header.

    println!("--- Step 6: Join Channel ---");
    // Create a channel first
    let conn = pool.get().unwrap();
    // channel_type and federation_scope must be JSON strings
    conn.execute(
        "INSERT INTO channels (server_id, channel_id, name, channel_type, federation_scope) VALUES (1, 'agent-channel', 'Agent Hangout', '\"Text\"', '\"Local\"')",
        [],
    ).unwrap();
    drop(conn);

    let join_body = serde_json::json!({
        "pseudonym": expected_pseudonym_id
    });

    let mut req = Request::builder()
        .uri("/api/channels/agent-channel/join")
        .method("POST")
        .header("content-type", "application/json")
        .header("X-Annex-Pseudonym", &expected_pseudonym_id) // Simulate authentication
        .body(Body::from(join_body.to_string()))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Verify membership
    let conn = pool.get().unwrap();
    let member: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM channel_members WHERE channel_id = 'agent-channel' AND pseudonym_id = ?1)",
        [&expected_pseudonym_id],
        |row| row.get(0),
    ).unwrap();
    assert!(member, "Agent should be a member of the channel");

    println!("Agent flow test completed successfully.");
}
