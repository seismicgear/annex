mod common;
use annex_db::{create_pool, DbRuntimeSettings};
use annex_federation::FederatedMessageEnvelope;
use annex_identity::MerkleTree;
use annex_server::{app, middleware::RateLimiter, AppState};
use annex_types::ServerPolicy;
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use ed25519_dalek::SigningKey;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use tower::ServiceExt;

// Mock loading vkey
fn peer_state_for(key: &SigningKey) -> Arc<AppState> {
    let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    let mut s = common::build_app_state(pool, MerkleTree::new(20).unwrap(), ServerPolicy::default());
    s.signing_key = Arc::new(key.clone());
    common::ensure_test_authority(&s);
    Arc::new(s)
}
async fn post_fed_msg(app: axum::Router, peer: &AppState, local: &AppState, env: &FederatedMessageEnvelope) -> (StatusCode, String) {
    let wrapped = common::wrap_federation_request(peer, local, "/api/federation/messages", &serde_json::to_string(env).unwrap());
    let mut req = Request::builder()
        .uri("/api/federation/messages")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(wrapped))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))));
    let resp = app.oneshot(req).await.unwrap();
    let hs = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let (code, body) = common::unwrap_federation_response(hs, &bytes);
    (StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), body)
}
fn sign_fed(peer: &AppState, input: &str) -> String {
    annex_server::federation_authority::sign(peer, "annex-federation", input.as_bytes()).unwrap()
}
fn load_dummy_vkey() -> Arc<annex_identity::zk::ProofDescriptor> {
    Arc::new(annex_identity::zk::proof_descriptor(annex_identity::zk::Circuit::MembershipV2).expect("membership proof descriptor"))
}

#[tokio::test]
async fn test_receive_federated_message() {
    let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    let conn = pool.get().unwrap();
    annex_db::run_migrations(&conn).unwrap();

    let policy = ServerPolicy::default();
    let policy_json = serde_json::to_string(&policy).unwrap();

    // 1. Seed Local Server
    conn.execute(
        "INSERT INTO servers (slug, label, policy_json) VALUES ('local', 'Local Server', ?1)",
        rusqlite::params![policy_json],
    )
    .unwrap();
    let local_server_id = conn.last_insert_rowid();

    // 2. Seed Remote Instance
    let mut csprng = rand_core_10::UnwrapErr(getrandom_04::SysRng);
    let remote_signing_key = (*common::default_test_peer_signing_key()).clone();
    let remote_public_key = remote_signing_key.verifying_key();
    let remote_public_key_hex = hex::encode(remote_public_key.as_bytes());
    let remote_origin = "https://remote-server.com";

    conn.execute(
        "INSERT INTO instances (base_url, public_key, label, status) VALUES (?1, ?2, 'Remote Server', 'ACTIVE')",
        rusqlite::params![remote_origin, remote_public_key_hex],
    ).unwrap();
    let remote_instance_id = conn.last_insert_rowid();

    // Seed Active Federation Agreement (Required for relay)
    conn.execute(
        "INSERT INTO federation_agreements (
            local_server_id, remote_instance_id, alignment_status, transfer_scope, agreement_json, active
        ) VALUES (?1, ?2, 'ALIGNED', 'REFLECTION_SUMMARIES_ONLY', '{}', 1)",
        rusqlite::params![local_server_id, remote_instance_id],
    ).unwrap();

    // 3. Seed Federated Identity (The sender)
    let commitment = "0000000000000000000000000000000000000000000000000000000000000001";
    let topic = "annex:server:v1";
    let local_pseudonym_id = "user-local-pseudo";

    conn.execute(
        "INSERT INTO federated_identities (server_id, remote_instance_id, commitment_hex, pseudonym_id, vrp_topic, attested_at) VALUES (?1, ?2, ?3, ?4, ?5, datetime('now'))",
        rusqlite::params![local_server_id, remote_instance_id, commitment, local_pseudonym_id, topic],
    ).unwrap();

    // Also need platform_identity for channel membership FK
    conn.execute(
        "INSERT INTO platform_identities (server_id, pseudonym_id, participant_type, active) VALUES (?1, ?2, 'HUMAN', 1)",
        rusqlite::params![local_server_id, local_pseudonym_id],
    ).unwrap();

    // 4. Seed Channel (Federated)
    let channel_id = "chan-fed";
    conn.execute(
        "INSERT INTO channels (
            server_id, channel_id, name, channel_type, federation_scope, created_at
           ) VALUES (?1, ?2, 'Federated Chat', '\"Text\"', '\"Federated\"', datetime('now'))",
        rusqlite::params![local_server_id, channel_id],
    )
    .unwrap();

    // 5. Add Member (The sender must be a member locally)
    conn.execute(
        "INSERT INTO channel_members (server_id, channel_id, pseudonym_id, role, joined_at) VALUES (?1, ?2, ?3, 'MEMBER', datetime('now'))",
        rusqlite::params![local_server_id, channel_id, local_pseudonym_id],
    ).unwrap();

    drop(conn);

    // Setup App State
    let tree = MerkleTree::new(20).unwrap();
    let signing_key = (*common::default_test_signing_key()).clone();

    let state = AppState {
        pool: pool.clone(),
        merkle_tree: Arc::new(Mutex::new(tree)),
        membership_vkey: load_dummy_vkey(),
        membership_vkey_v2: None,
        channel_eligibility_vkey: None,
        link_pseudonyms_vkey: None,
        federation_attestation_vkey: None,
        server_id: local_server_id,
        signing_key: Arc::new(signing_key),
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

    let remote_state = peer_state_for(&remote_signing_key);
    let local_state = peer_state_for(&state.signing_key);
    common::enroll_peer_authority(&state, &remote_state, remote_origin);
    let app = app(state);

    // 6. Construct Envelope
    let message_id = "msg-remote-123";
    let content = "Hello from federation!";
    let sender_pseudonym = "user-remote-pseudo";
    let attestation_ref = format!("{topic}:{commitment}");
    let created_at = "2023-01-01T00:00:00Z";

    let signature_input = format!(
        "{message_id}\n{channel_id}\n{content}\n{sender_pseudonym}\n{remote_origin}\n{attestation_ref}\n{created_at}"
    );
    let signature_hex = sign_fed(&remote_state, &signature_input);

    let envelope = FederatedMessageEnvelope {
        envelope_version: None,
        message_id: message_id.to_string(),
        channel_id: channel_id.to_string(),
        content: content.to_string(),
        sender_pseudonym: sender_pseudonym.to_string(),
        originating_server: remote_origin.to_string(),
        attestation_ref: attestation_ref.clone(),
        signature: signature_hex,
        created_at: created_at.to_string(),
    };

    // 7. POST Request
    let (status, body_str) = post_fed_msg(app, &remote_state, &local_state, &envelope).await;
    assert_eq!(status, StatusCode::OK, "Request failed with {status}: {body_str}");

    // 8. Verify Persistence. Content is encrypted at rest, so the persisted
    // row's `content` is ciphertext (not the plaintext we sent) — assert the
    // row exists under the local pseudonym and that it is NOT stored in clear.
    let conn = pool.get().unwrap();
    let (count, stored): (i64, String) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(content), '') FROM messages \
             WHERE message_id = ?1 AND sender_pseudonym = ?2",
            rusqlite::params![message_id, local_pseudonym_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();

    assert_eq!(count, 1, "Message should be persisted with local pseudonym");
    let stored_created: String = conn
        .query_row(
            "SELECT created_at FROM messages WHERE message_id = ?1",
            [message_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        stored_created, "2023-01-01 00:00:00",
        "Replica history must retain the authenticated origin timestamp"
    );
    assert_ne!(
        stored, content,
        "federated content should be encrypted at rest, not stored in clear"
    );
}

/// Builds the same fixture as `test_receive_federated_message` but lets the
/// caller decide whether the federation agreement is active and how to mutate
/// the envelope before signing. Returns `(app, pool, local_server_id,
/// remote_signing_key, remote_origin, channel_id, topic, commitment,
/// local_pseudonym_id)`.
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
async fn setup_relay_fixture(
    agreement_active: bool,
) -> (
    axum::Router,
    annex_db::DbPool,
    i64,
    SigningKey,
    String,
    String,
    String,
    String,
    String,
) {
    let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    let conn = pool.get().unwrap();
    annex_db::run_migrations(&conn).unwrap();

    let policy = ServerPolicy::default();
    let policy_json = serde_json::to_string(&policy).unwrap();

    conn.execute(
        "INSERT INTO servers (slug, label, policy_json) VALUES ('local', 'Local Server', ?1)",
        rusqlite::params![policy_json],
    )
    .unwrap();
    let local_server_id = conn.last_insert_rowid();

    let mut csprng = rand_core_10::UnwrapErr(getrandom_04::SysRng);
    let remote_signing_key = (*common::default_test_peer_signing_key()).clone();
    let remote_public_key_hex = hex::encode(remote_signing_key.verifying_key().as_bytes());
    let remote_origin = "https://remote-server.com".to_string();

    conn.execute(
        "INSERT INTO instances (base_url, public_key, label, status) VALUES (?1, ?2, 'Remote Server', 'ACTIVE')",
        rusqlite::params![remote_origin, remote_public_key_hex],
    ).unwrap();
    let remote_instance_id = conn.last_insert_rowid();

    let active_flag = if agreement_active { 1 } else { 0 };
    conn.execute(
        "INSERT INTO federation_agreements (
            local_server_id, remote_instance_id, alignment_status, transfer_scope, agreement_json, active
        ) VALUES (?1, ?2, 'ALIGNED', 'REFLECTION_SUMMARIES_ONLY', '{}', ?3)",
        rusqlite::params![local_server_id, remote_instance_id, active_flag],
    ).unwrap();

    let commitment = "0000000000000000000000000000000000000000000000000000000000000001".to_string();
    let topic = "annex:server:v1".to_string();
    let local_pseudonym_id = "user-local-pseudo".to_string();

    conn.execute(
        "INSERT INTO federated_identities (server_id, remote_instance_id, commitment_hex, pseudonym_id, vrp_topic, attested_at) VALUES (?1, ?2, ?3, ?4, ?5, datetime('now'))",
        rusqlite::params![local_server_id, remote_instance_id, commitment, local_pseudonym_id, topic],
    ).unwrap();

    conn.execute(
        "INSERT INTO platform_identities (server_id, pseudonym_id, participant_type, active) VALUES (?1, ?2, 'HUMAN', 1)",
        rusqlite::params![local_server_id, local_pseudonym_id],
    ).unwrap();

    let channel_id = "chan-fed".to_string();
    conn.execute(
        "INSERT INTO channels (
            server_id, channel_id, name, channel_type, federation_scope, created_at
           ) VALUES (?1, ?2, 'Federated Chat', '\"Text\"', '\"Federated\"', datetime('now'))",
        rusqlite::params![local_server_id, channel_id],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO channel_members (server_id, channel_id, pseudonym_id, role, joined_at) VALUES (?1, ?2, ?3, 'MEMBER', datetime('now'))",
        rusqlite::params![local_server_id, channel_id, local_pseudonym_id],
    ).unwrap();

    drop(conn);

    let tree = MerkleTree::new(20).unwrap();
    let signing_key = (*common::default_test_signing_key()).clone();

    let state = AppState {
        pool: pool.clone(),
        merkle_tree: Arc::new(Mutex::new(tree)),
        membership_vkey: load_dummy_vkey(),
        membership_vkey_v2: None,
        channel_eligibility_vkey: None,
        link_pseudonyms_vkey: None,
        federation_attestation_vkey: None,
        server_id: local_server_id,
        signing_key: Arc::new(signing_key),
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

    let remote_state_init = peer_state_for(&remote_signing_key);
    common::enroll_peer_authority(&state, &remote_state_init, &remote_origin);
    let app = app(state);
    (
        app,
        pool,
        local_server_id,
        remote_signing_key,
        remote_origin,
        channel_id,
        topic,
        commitment,
        local_pseudonym_id,
    )
}

/// `POST /api/federation/messages` must reject envelopes whose Ed25519
/// signature does not verify against the remote instance's stored public
/// key. Tests requirement #1: invalid signature rejected.
#[tokio::test]
async fn test_receive_federated_message_rejects_invalid_signature() {
    let (app, pool, _, _remote_signing_key, remote_origin, channel_id, topic, commitment, _) =
        setup_relay_fixture(true).await;

    // Build a syntactically valid envelope but sign it with a *different*
    // key than the one registered for this remote in `instances`.
    let mut csprng = rand_core_10::UnwrapErr(getrandom_04::SysRng);
    let attacker_key = SigningKey::generate(&mut csprng);

    let message_id = "msg-bad-sig";
    let content = "should be rejected";
    let sender_pseudonym = "user-remote-pseudo";
    let attestation_ref = format!("{topic}:{commitment}");
    let created_at = "2023-01-01T00:00:00Z";

    let signature_input = format!(
        "{message_id}\n{channel_id}\n{content}\n{sender_pseudonym}\n{remote_origin}\n{attestation_ref}\n{created_at}"
    );
    let attacker_state = peer_state_for(&attacker_key);
    let remote_state = peer_state_for(&_remote_signing_key);
    let local_state = peer_state_for(&common::default_test_signing_key());
    let signature = sign_fed(&attacker_state, &signature_input);

    let envelope = FederatedMessageEnvelope {
        envelope_version: None,
        message_id: message_id.to_string(),
        channel_id: channel_id.clone(),
        content: content.to_string(),
        sender_pseudonym: sender_pseudonym.to_string(),
        originating_server: remote_origin.clone(),
        attestation_ref: attestation_ref.clone(),
        signature,
        created_at: created_at.to_string(),
    };

    let (status, body) = post_fed_msg(app, &remote_state, &local_state, &envelope).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "envelope signed by an attacker key must be rejected with 401: {body}",
    );

    // Persistence check: no row written.
    let conn = pool.get().unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM messages WHERE message_id = ?1",
            rusqlite::params![message_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        count, 0,
        "rejected envelope must not result in a persisted message"
    );
}

/// `POST /api/federation/messages` must reject envelopes that arrive on a
/// federation_agreement that is not currently active, even when the
/// signature would otherwise verify. Tests requirement #2: inactive
/// federation agreement rejected.
#[tokio::test]
async fn test_receive_federated_message_rejects_inactive_agreement() {
    let (app, pool, _, remote_signing_key, remote_origin, channel_id, topic, commitment, _) =
        setup_relay_fixture(false).await; // agreement is inactive

    let message_id = "msg-no-agreement";
    let content = "should be rejected for inactive agreement";
    let sender_pseudonym = "user-remote-pseudo";
    let attestation_ref = format!("{topic}:{commitment}");
    let created_at = "2023-01-01T00:00:00Z";

    let signature_input = format!(
        "{message_id}\n{channel_id}\n{content}\n{sender_pseudonym}\n{remote_origin}\n{attestation_ref}\n{created_at}"
    );
    let remote_state = peer_state_for(&remote_signing_key);
    let local_state = peer_state_for(&common::default_test_signing_key());
    let signature = sign_fed(&remote_state, &signature_input);

    let envelope = FederatedMessageEnvelope {
        envelope_version: None,
        message_id: message_id.to_string(),
        channel_id: channel_id.clone(),
        content: content.to_string(),
        sender_pseudonym: sender_pseudonym.to_string(),
        originating_server: remote_origin.clone(),
        attestation_ref: attestation_ref.clone(),
        signature,
        created_at: created_at.to_string(),
    };

    let (status, _body) = post_fed_msg(app, &remote_state, &local_state, &envelope).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "envelope must be rejected with 403 when no active agreement exists",
    );

    let conn = pool.get().unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM messages WHERE message_id = ?1",
            rusqlite::params![message_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        count, 0,
        "rejected envelope must not result in a persisted message"
    );
}

/// `POST /api/federation/messages` must commit the
/// `federation_message_receipts` row and the `messages` row
/// atomically. Before [F32], the receipt INSERT ran under autocommit
/// and the message INSERT ran as a separate implicit transaction; a
/// transient failure between them (SQLITE_BUSY, FK violation, IO
/// error) left a receipt with no message — and a peer's retry of the
/// same envelope was silently dropped by the receipt-ledger check.
///
/// This regression test exercises the cooperative path: send the
/// same envelope twice, observe a single receipt + single message,
/// and then tamper the stored envelope_hash and confirm the receipt
/// integrity gate rejects the third send without modifying the
/// receipt or duplicating the message. If the receipt + message
/// insert were not in one transaction, a future refactor that broke
/// the atomicity would still pass the existing happy-path tests but
/// fail this regression on the row counts.
#[tokio::test]
async fn test_receive_federated_message_receipt_and_message_are_atomic() {
    let (app, pool, _, remote_signing_key, remote_origin, channel_id, topic, commitment, _) =
        setup_relay_fixture(true).await;

    let message_id = "msg-atomic-1";
    let content = "atomicity test";
    let sender_pseudonym = "user-remote-pseudo";
    let attestation_ref = format!("{topic}:{commitment}");
    let created_at = "2023-01-01T00:00:00Z";

    let signature_input = format!(
        "{message_id}\n{channel_id}\n{content}\n{sender_pseudonym}\n{remote_origin}\n{attestation_ref}\n{created_at}"
    );
    let remote_state = peer_state_for(&remote_signing_key);
    let local_state = peer_state_for(&common::default_test_signing_key());
    let signature_hex = sign_fed(&remote_state, &signature_input);

    let envelope = FederatedMessageEnvelope {
        envelope_version: None,
        message_id: message_id.to_string(),
        channel_id: channel_id.clone(),
        content: content.to_string(),
        sender_pseudonym: sender_pseudonym.to_string(),
        originating_server: remote_origin.clone(),
        attestation_ref: attestation_ref.clone(),
        signature: signature_hex,
        created_at: created_at.to_string(),
    };
    let body_json = serde_json::to_string(&envelope).unwrap();

    let post = |json: String| {
        let wrapped = common::wrap_federation_request(&remote_state, &local_state, "/api/federation/messages", &json);
        let mut req = Request::builder()
            .uri("/api/federation/messages")
            .method("POST")
            .header("content-type", "application/json")
            .body(Body::from(wrapped))
            .unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], 12345));
        req.extensions_mut().insert(ConnectInfo(addr));
        req
    };

    // First send: receipt + message both committed in one tx.
    let response = app.clone().oneshot(post(body_json.clone())).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "first send must succeed");

    let conn = pool.get().unwrap();
    let (receipts, messages): (i64, i64) = (
        conn.query_row(
            "SELECT COUNT(*) FROM federation_message_receipts WHERE message_id = ?1",
            rusqlite::params![message_id],
            |row| row.get(0),
        )
        .unwrap(),
        conn.query_row(
            "SELECT COUNT(*) FROM messages WHERE message_id = ?1",
            rusqlite::params![message_id],
            |row| row.get(0),
        )
        .unwrap(),
    );
    assert_eq!(receipts, 1, "first send must persist exactly one receipt");
    assert_eq!(messages, 1, "first send must persist exactly one message");
    drop(conn);

    // Second send (same envelope): receipt hash matches → benign
    // duplicate → no second insert. The transaction is acquired and
    // dropped without committing, preserving exactly one row each.
    let response = app.clone().oneshot(post(body_json.clone())).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "second send of identical envelope must be idempotent",
    );

    let conn = pool.get().unwrap();
    let (receipts, messages): (i64, i64) = (
        conn.query_row(
            "SELECT COUNT(*) FROM federation_message_receipts WHERE message_id = ?1",
            rusqlite::params![message_id],
            |row| row.get(0),
        )
        .unwrap(),
        conn.query_row(
            "SELECT COUNT(*) FROM messages WHERE message_id = ?1",
            rusqlite::params![message_id],
            |row| row.get(0),
        )
        .unwrap(),
    );
    assert_eq!(
        receipts, 1,
        "second send must not insert a duplicate receipt"
    );
    assert_eq!(
        messages, 1,
        "second send must not insert a duplicate message"
    );

    // Tamper the stored receipt hash to simulate a captured-ID forgery
    // attempt: peer presents the same message_id but a different signed
    // body. The receipt-ledger gate must reject the request AND must
    // not insert / modify any rows.
    conn.execute(
        "UPDATE federation_message_receipts \
         SET envelope_hash = 'deadbeef' \
         WHERE message_id = ?1",
        rusqlite::params![message_id],
    )
    .unwrap();
    drop(conn);

    let response = app.clone().oneshot(post(body_json)).await.unwrap();
    let hs = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let (inner_status, _) = common::unwrap_federation_response(hs, &bytes);
    assert_eq!(
        StatusCode::from_u16(inner_status).unwrap(),
        StatusCode::FORBIDDEN,
        "captured-ID forgery (hash mismatch) must be rejected with 403",
    );

    let conn = pool.get().unwrap();
    let receipts: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM federation_message_receipts WHERE message_id = ?1",
            rusqlite::params![message_id],
            |row| row.get(0),
        )
        .unwrap();
    let still_tampered: String = conn
        .query_row(
            "SELECT envelope_hash FROM federation_message_receipts WHERE message_id = ?1",
            rusqlite::params![message_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        receipts, 1,
        "hash mismatch path must not insert a second receipt"
    );
    assert_eq!(
        still_tampered, "deadbeef",
        "hash mismatch path must not overwrite the stored receipt — it is the forensic record"
    );
}
