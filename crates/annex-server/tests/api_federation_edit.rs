//! Integration tests for federated edit propagation:
//! `POST /api/federation/edits`.
//!
//! Mirrors the redaction tombstone suite (`api_federation_redaction.rs`)
//! with the edit-specific rules: per-event `edit:<edit_id>` ledger keys,
//! editor-must-be-sender authority, out-of-order edits never regressing
//! newer content, and tombstones never being resurrected by an edit.

mod common;
use annex_db::{create_pool, DbPool, DbRuntimeSettings};
use annex_federation::FederatedEditEnvelope;
use annex_identity::MerkleTree;
use annex_server::services::federation_service::edit_signing_input;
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

fn load_dummy_vkey() -> Arc<annex_identity::zk::ProofDescriptor> {
    Arc::new(annex_identity::zk::proof_descriptor(annex_identity::zk::Circuit::MembershipV2).expect("membership proof descriptor"))
}

const REMOTE_ORIGIN: &str = "https://remote-server.com";
const CHANNEL_ID: &str = "chan-fed";
const MESSAGE_ID: &str = "msg-remote-123";
const SENDER: &str = "user-local-pseudo";

struct Harness {
    app: axum::Router,
    pool: DbPool,
    remote_state: Arc<AppState>,
    local_state: Arc<AppState>,
    cipher: annex_server::at_rest::MessageCipher,
}

fn build_harness(seed_original_receipt: bool) -> Harness {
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
    let remote_key = (*common::default_test_peer_signing_key()).clone();
    let remote_public_key_hex = hex::encode(remote_key.verifying_key().as_bytes());
    conn.execute(
        "INSERT INTO instances (base_url, public_key, label, status) VALUES (?1, ?2, 'Remote', 'ACTIVE')",
        rusqlite::params![REMOTE_ORIGIN, remote_public_key_hex],
    )
    .unwrap();
    let remote_instance_id = conn.last_insert_rowid();

    conn.execute(
        "INSERT INTO federation_agreements (
            local_server_id, remote_instance_id, alignment_status, transfer_scope, agreement_json, active
        ) VALUES (?1, ?2, 'ALIGNED', 'REFLECTION_SUMMARIES_ONLY', '{}', 1)",
        rusqlite::params![local_server_id, remote_instance_id],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO platform_identities (server_id, pseudonym_id, participant_type, active) VALUES (?1, ?2, 'HUMAN', 1)",
        rusqlite::params![local_server_id, SENDER],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO channels (
            server_id, channel_id, name, channel_type, federation_scope, created_at
           ) VALUES (?1, ?2, 'Federated Chat', '\"Text\"', '\"Federated\"', datetime('now'))",
        rusqlite::params![local_server_id, CHANNEL_ID],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO messages (server_id, channel_id, message_id, sender_pseudonym, content)
         VALUES (?1, ?2, ?3, ?4, 'original federated content')",
        rusqlite::params![local_server_id, CHANNEL_ID, MESSAGE_ID, SENDER],
    )
    .unwrap();

    if seed_original_receipt {
        conn.execute(
            "INSERT INTO federation_message_receipts
             (remote_instance_id, message_id, envelope_hash, envelope_created_at, delivery_mode)
             VALUES (?1, ?2, 'orig-hash', datetime('now'), 'live')",
            rusqlite::params![remote_instance_id, MESSAGE_ID],
        )
        .unwrap();
    }
    drop(conn);

    let tree = MerkleTree::new(20).unwrap();
    let signing_key = (*common::default_test_signing_key()).clone();
    let cipher = annex_server::at_rest::MessageCipher::from_signing_key(&signing_key.to_bytes());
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
        public_url: Arc::new(RwLock::new("http://localhost:3000".to_string())),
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

    let remote_pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    let mut remote_state = common::build_app_state(remote_pool, MerkleTree::new(20).unwrap(), ServerPolicy::default());
    remote_state.signing_key = Arc::new(remote_key);
    let remote_state = Arc::new(remote_state);
    common::enroll_peer_authority(&state, &remote_state, REMOTE_ORIGIN);
    let mut local_id_state = common::build_app_state(create_pool(":memory:", DbRuntimeSettings::default()).unwrap(), MerkleTree::new(20).unwrap(), ServerPolicy::default());
    local_id_state.signing_key = state.signing_key.clone();
    Harness {
        app: app(state),
        pool,
        remote_state,
        local_state: Arc::new(local_id_state),
        cipher,
    }
}

fn iso_at(offset_seconds: i64) -> String {
    annex_types::clock::Timestamp::now()
        .checked_add_seconds(offset_seconds)
        .unwrap()
        .to_rfc3339_seconds()
}

fn signed_edit(
    peer: &AppState,
    edit_id: &str,
    edited_by: &str,
    content: &str,
    created_at: &str,
) -> FederatedEditEnvelope {
    let mut envelope = FederatedEditEnvelope {
        envelope_kind: "edit".to_string(),
        envelope_version: "v1".to_string(),
        edit_id: edit_id.to_string(),
        message_id: MESSAGE_ID.to_string(),
        channel_id: CHANNEL_ID.to_string(),
        content: content.to_string(),
        originating_server: REMOTE_ORIGIN.to_string(),
        edited_by: edited_by.to_string(),
        attestation_ref: "annex:server:v1:unknown".to_string(),
        signature: String::new(),
        created_at: created_at.to_string(),
    };
    envelope.signature = annex_server::federation_authority::sign(peer, "annex-federation", edit_signing_input(&envelope).as_bytes()).unwrap();
    envelope
}

async fn post_edit(
    h: &Harness,
    envelope: &FederatedEditEnvelope,
) -> axum::response::Response {
    let wrapped = common::wrap_federation_request(&h.remote_state, &h.local_state, "/api/federation/edits", &serde_json::to_string(envelope).unwrap());
    let mut request = Request::builder()
        .uri("/api/federation/edits")
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(wrapped))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))));
    let resp = h.app.clone().oneshot(request).await.unwrap();
    let http_status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let (inner_status, inner_body) = common::unwrap_federation_response(http_status, &bytes);
    axum::response::Response::builder()
        .status(StatusCode::from_u16(inner_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .header("content-type", "application/json")
        .body(Body::from(inner_body))
        .unwrap()
}

async fn applied_flag(response: axum::response::Response) -> bool {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    json["applied"].as_bool().unwrap()
}

fn message_content(h: &Harness) -> (String, Option<String>) {
    let conn = h.pool.get().unwrap();
    let (stored, edited): (String, Option<String>) = conn
        .query_row(
            "SELECT content, edited_at FROM messages WHERE message_id = ?1",
            rusqlite::params![MESSAGE_ID],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    // Content is encrypted at rest; decrypt to assert on the plaintext.
    (h.cipher.decrypt(&stored).unwrap(), edited)
}

fn audit_rows(pool: &DbPool) -> i64 {
    let conn = pool.get().unwrap();
    conn.query_row(
        "SELECT COUNT(*) FROM message_edits WHERE message_id = ?1",
        rusqlite::params![MESSAGE_ID],
        |row| row.get(0),
    )
    .unwrap()
}

#[tokio::test]
async fn valid_edit_applies_and_replay_is_idempotent() {
    let h = build_harness(true);
    let envelope = signed_edit(
        &h.remote_state,
        "edit-1",
        SENDER,
        "edited content",
        &iso_at(0),
    );

    let response = post_edit(&h, &envelope).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(applied_flag(response).await);

    let (content, edited_at) = message_content(&h);
    assert_eq!(content, "edited content");
    assert!(edited_at.is_some());
    assert_eq!(audit_rows(&h.pool), 1, "prior content must be audited");

    // Identical replay: 200, applied=false, no duplicate audit row.
    let response = post_edit(&h, &envelope).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!applied_flag(response).await);
    assert_eq!(audit_rows(&h.pool), 1);
}

#[tokio::test]
async fn tampered_signature_is_rejected() {
    let h = build_harness(true);
    let mut envelope = signed_edit(&h.remote_state, "edit-1", SENDER, "edited", &iso_at(0));
    envelope.content = "attacker content".to_string();

    let response = post_edit(&h, &envelope).await;
    // InvalidSignature maps to 401, same as the message-envelope path.
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let (content, _) = message_content(&h);
    assert_eq!(content, "original federated content");
}

#[tokio::test]
async fn edit_without_original_receipt_is_rejected() {
    let h = build_harness(false);
    let envelope = signed_edit(&h.remote_state, "edit-1", SENDER, "edited", &iso_at(0));

    let response = post_edit(&h, &envelope).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let (content, _) = message_content(&h);
    assert_eq!(content, "original federated content");
}

#[tokio::test]
async fn non_sender_editor_is_rejected() {
    let h = build_harness(true);
    let envelope = signed_edit(
        &h.remote_state,
        "edit-1",
        "someone-else",
        "edited",
        &iso_at(0),
    );

    let response = post_edit(&h, &envelope).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let (content, _) = message_content(&h);
    assert_eq!(content, "original federated content");
}

#[tokio::test]
async fn stale_created_at_is_rejected() {
    let h = build_harness(true);
    let envelope = signed_edit(&h.remote_state, "edit-1", SENDER, "edited", &iso_at(-7200));

    let response = post_edit(&h, &envelope).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn edit_never_resurrects_a_deleted_message() {
    let h = build_harness(true);
    {
        let conn = h.pool.get().unwrap();
        conn.execute(
            "UPDATE messages SET content = '', deleted_at = datetime('now') WHERE message_id = ?1",
            rusqlite::params![MESSAGE_ID],
        )
        .unwrap();
    }

    let envelope = signed_edit(&h.remote_state, "edit-1", SENDER, "resurrected!", &iso_at(0));
    let response = post_edit(&h, &envelope).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!applied_flag(response).await, "tombstone must win");

    let (content, _) = message_content(&h);
    assert_eq!(content, "", "deleted content must stay blank");
}

#[tokio::test]
async fn out_of_order_older_edit_does_not_regress_newer_content() {
    let h = build_harness(true);

    // The newer edit arrives first…
    let newer = signed_edit(
        &h.remote_state,
        "edit-newer",
        SENDER,
        "newer content",
        &iso_at(-5),
    );
    let response = post_edit(&h, &newer).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(applied_flag(response).await);

    // …then an older edit is delivered late (distinct edit event).
    let older = signed_edit(
        &h.remote_state,
        "edit-older",
        SENDER,
        "older content",
        &iso_at(-60),
    );
    let response = post_edit(&h, &older).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !applied_flag(response).await,
        "an out-of-order older edit must not be applied"
    );

    let (content, _) = message_content(&h);
    assert_eq!(content, "newer content");
    assert_eq!(
        audit_rows(&h.pool),
        1,
        "skipped edit must not add audit rows"
    );
}

#[tokio::test]
async fn oversized_content_is_rejected() {
    let h = build_harness(true);
    let big = "x".repeat(65_537);
    let envelope = signed_edit(&h.remote_state, "edit-1", SENDER, &big, &iso_at(0));

    let response = post_edit(&h, &envelope).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn relay_edit_enqueues_per_event_outbox_rows() {
    use annex_server::services::federation_service::relay_edit;

    let h = build_harness(true);

    let tree = MerkleTree::new(20).unwrap();
    let state = Arc::new(AppState {
        pool: h.pool.clone(),
        merkle_tree: Arc::new(Mutex::new(tree)),
        membership_vkey: load_dummy_vkey(),
        membership_vkey_v2: None,
        channel_eligibility_vkey: None,
        link_pseudonyms_vkey: None,
        federation_attestation_vkey: None,
        server_id: 1,
        signing_key: common::default_test_signing_key(),
        public_url: Arc::new(RwLock::new("http://local-origin.example".to_string())),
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
    });

    // Captured before `state` is consumed below. NOT `h.cipher`: the harness
    // and this AppState derive their ciphers from different signing keys, so
    // using the harness one decrypts nothing and the assertion below would
    // pass for the wrong reason — it would be comparing an undecryptable
    // ciphertext against itself.
    let relay_cipher = state.message_cipher();

    // Two edits to the same message must produce two distinct outbox
    // rows (per-event keys), not collide on UNIQUE(peer, message_id).
    relay_edit(
        state.clone(),
        CHANNEL_ID.to_string(),
        MESSAGE_ID.to_string(),
        SENDER.to_string(),
        "first edit".to_string(),
    )
    .await;
    relay_edit(
        state,
        CHANNEL_ID.to_string(),
        MESSAGE_ID.to_string(),
        SENDER.to_string(),
        "second edit".to_string(),
    )
    .await;

    let conn = h.pool.get().unwrap();
    let mut stmt = conn
        .prepare("SELECT message_id, envelope_json FROM federation_outbox WHERE status = 'pending' ORDER BY id")
        .unwrap();
    let rows: Vec<(String, String)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();

    assert_eq!(rows.len(), 2, "each edit event gets its own outbox row");
    assert!(rows[0].0.starts_with("edit:"));
    assert!(rows[1].0.starts_with("edit:"));
    assert_ne!(rows[0].0, rows[1].0, "edit events must have distinct keys");

    // Decrypt, as the delivery worker does.
    //
    // `federation_outbox.envelope_json` is stored encrypted: it carries the
    // message body in cleartext (the relay is deliberately handed plaintext),
    // and these rows outlive the retention sweep, which deletes from `messages`
    // and nothing else. Reading the column raw used to work and is exactly the
    // thing that should not.
    let mut envelope_json = rows[1].1.clone();
    relay_cipher.decrypt_in_place(&mut envelope_json).unwrap();
    assert_ne!(
        envelope_json, rows[1].1,
        "the queued envelope must be encrypted at rest"
    );
    let parsed: FederatedEditEnvelope = serde_json::from_str(&envelope_json).unwrap();
    assert_eq!(parsed.envelope_kind, "edit");
    assert_eq!(parsed.message_id, MESSAGE_ID);
    assert_eq!(parsed.content, "second edit");
    assert!(!parsed.signature.is_empty());
}
