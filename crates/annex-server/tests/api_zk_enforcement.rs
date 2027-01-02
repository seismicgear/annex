//! enforce_zk_proofs = true — the production posture — at the HTTP boundary,
//! verified with real maintained Plonky3 STARK proofs and proof_assertions receipts.

mod common;

use annex_db::{create_pool, run_migrations, DbPool, DbRuntimeSettings};
use annex_identity::zk::{fr_to_canonical_hex, parse_fr, parse_fr_from_hex, topic_hash_for_v2, Circuit};
use annex_identity::{generate_commitment, MerkleTree, RoleCode};
use annex_server::{
    api_ws::generate_session_token,
    app,
    proof_assertions::{self, AssertionInput, PreparedAssertion},
    AppState,
};
use annex_types::ServerPolicy;
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use tower::ServiceExt;

const ZK_GATED_ROUTES: &[(&str, &str)] = &[
    ("POST", "/api/channels/chan/join"),
    ("GET", "/api/channels/chan/messages"),
    ("POST", "/api/channels/chan/voice/join"),
    ("GET", "/api/messages/search?q=a"),
];

const UNGATED_AUTHENTICATED_ROUTES: &[(&str, &str)] = &[
    ("GET", "/api/channels"),
    ("GET", "/api/channels/chan"),
    ("GET", "/api/channels/chan/voice/status"),
    ("GET", "/api/channels/chan/messages/msg-1/edits"),
    ("POST", "/api/ws/token"),
];

const ALICE_SK: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const BOB_SK: &str = "101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f";
const TOPIC: &str = "annex:server:v1";

struct RealProofBundle {
    pseudonym: String,
    commitment_hex: String,
    nullifier_hex: String,
    root_hex: String,
    input_json: Value,
}

fn build_real_proof(sk_hex: &str, node_id: u64) -> RealProofBundle {
    let mut tree = MerkleTree::new(20).unwrap();
    let commitment_hex = generate_commitment(sk_hex, RoleCode::Human, node_id).unwrap();
    let leaf_index = tree.insert(parse_fr_from_hex(&commitment_hex).unwrap()).unwrap();
    let root_hex = tree.root_hex();
    let (path_elements_fr, path_indices) = tree.get_proof(leaf_index).unwrap();
    let path_elements: Vec<String> = path_elements_fr.into_iter().map(fr_to_canonical_hex).collect();
    let topic_hash = topic_hash_for_v2(TOPIC).unwrap();
    let challenge_hex = "000000000000000000000000000000000000000000000000000000000000002a";
    let witness = json!({
        "sk": format!("0x{sk_hex}"),
        "roleCode": (RoleCode::Human as u8).to_string(),
        "nodeId": node_id.to_string(),
        "leafIndex": leaf_index.to_string(),
        "pathElements": path_elements.iter().map(|s| format!("0x{s}")).collect::<Vec<_>>(),
        "pathIndexBits": path_indices.iter().map(|b| b.to_string()).collect::<Vec<_>>(),
        "topicHash": topic_hash.to_string(),
        "challenge": format!("0x{challenge_hex}"),
    });
    let proved = annex_membership_proof::prove(Circuit::MembershipV2, &witness)
        .expect("real STARK MembershipV2 proof must succeed");
    let nullifier_fr = parse_fr(&proved.public_signals[2]).unwrap();
    let nullifier_hex = fr_to_canonical_hex(nullifier_fr);
    let pseudonym = annex_identity::derive_pseudonym_id(TOPIC, &nullifier_hex).unwrap();
    let input_json = json!({
        "version": 3,
        "protocolVersion": "v2",
        "root_hex": root_hex,
        "commitment_hex": commitment_hex,
        "topic": TOPIC,
        "publicSignals": proved.public_signals,
        "proof": proved.proof,
    });
    RealProofBundle {
        pseudonym,
        commitment_hex,
        nullifier_hex,
        root_hex,
        input_json,
    }
}

fn alice_bundle() -> &'static RealProofBundle {
    static B: OnceLock<RealProofBundle> = OnceLock::new();
    B.get_or_init(|| build_real_proof(ALICE_SK, 42))
}

fn bob_bundle() -> &'static RealProofBundle {
    static B: OnceLock<RealProofBundle> = OnceLock::new();
    B.get_or_init(|| build_real_proof(BOB_SK, 43))
}

fn prepared_for(bundle: &RealProofBundle) -> PreparedAssertion {
    let input: AssertionInput = serde_json::from_value(bundle.input_json.clone()).unwrap();
    proof_assertions::verify(&input).expect("real STARK proof must verify")
}

struct Fixture {
    app: axum::Router,
    pool: DbPool,
    state: AppState,
    ws_token_secret: Arc<[u8; 32]>,
    alice: String,
    alice_ref: String,
    bob: String,
    bob_ref: String,
}

async fn build(enforce: bool) -> Fixture {
    let alice = alice_bundle();
    let bob = bob_bundle();
    let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    {
        let conn = pool.get().unwrap();
        run_migrations(&conn).unwrap();
        conn.execute(
            "INSERT INTO servers (id, slug, label, policy_json) VALUES (1, 'default', 'Default', '{}')",
            [],
        )
        .unwrap();
    }

    seed_identity(&pool, &alice.pseudonym);
    seed_identity(&pool, &bob.pseudonym);
    seed_identity(&pool, "uncommitted");
    seed_channel(&pool, "chan", &[&alice.pseudonym, &bob.pseudonym, "uncommitted"]);
    seed_commitment(&pool, &alice.pseudonym, &alice.nullifier_hex, &alice.commitment_hex);
    seed_commitment(&pool, &bob.pseudonym, &bob.nullifier_hex, &bob.commitment_hex);
    seed_active_root(&pool, &alice.root_hex, 1);
    if bob.root_hex != alice.root_hex {
        seed_active_root(&pool, &bob.root_hex, 2);
    }

    let mut policy = ServerPolicy::default();
    policy.voice_enabled = true;
    let tree = MerkleTree::new(20).unwrap();
    let mut state = common::build_app_state(pool.clone(), tree, policy);
    state.enforce_zk_proofs = enforce;
    state.membership_vkey_v2 = Some(common::load_vkey_or_dummy());

    let conn = pool.get().unwrap();
    let alice_prepared = prepared_for(alice);
    let alice_resp = proof_assertions::retain(&conn, &state, &alice.pseudonym, &alice_prepared, 0)
        .expect("retain alice assertion");
    let alice_ref = serde_json::to_value(&alice_resp).unwrap()["assertionRef"]
        .as_str()
        .unwrap()
        .to_string();

    let bob_prepared = prepared_for(bob);
    let bob_resp = proof_assertions::retain(&conn, &state, &bob.pseudonym, &bob_prepared, 0)
        .expect("retain bob assertion");
    let bob_ref = serde_json::to_value(&bob_resp).unwrap()["assertionRef"]
        .as_str()
        .unwrap()
        .to_string();
    drop(conn);

    let ws_token_secret = state.ws_token_secret.clone();
    let router = app(state.clone());
    Fixture {
        app: router,
        pool,
        state,
        ws_token_secret,
        alice: alice.pseudonym.clone(),
        alice_ref,
        bob: bob.pseudonym.clone(),
        bob_ref,
    }
}

fn seed_identity(pool: &DbPool, pseudonym: &str) {
    let conn = pool.get().unwrap();
    conn.execute(
        "INSERT INTO platform_identities
           (server_id, pseudonym_id, participant_type, can_voice, can_moderate,
            can_invite, can_federate, can_bridge, active)
         VALUES (1, ?1, 'HUMAN', 1, 0, 1, 0, 0, 1)",
        [pseudonym],
    )
    .unwrap();
}

fn seed_channel(pool: &DbPool, channel_id: &str, members: &[&str]) {
    let conn = pool.get().unwrap();
    annex_channels::create_channel(
        &conn,
        &annex_channels::CreateChannelParams {
            server_id: 1,
            channel_id: channel_id.to_string(),
            name: "zk-enforcement".to_string(),
            channel_type: annex_types::ChannelType::Text,
            topic: None,
            vrp_topic_binding: None,
            required_capabilities_json: None,
            agent_min_alignment: None,
            retention_days: None,
            federation_scope: annex_types::FederationScope::Local,
        },
    )
    .unwrap();
    for m in members {
        conn.execute(
            "INSERT INTO channel_members (channel_id, pseudonym_id, server_id)
             VALUES (?1, ?2, 1)",
            [channel_id, m],
        )
        .unwrap();
    }
}

fn seed_commitment(pool: &DbPool, pseudonym: &str, nullifier_hex: &str, commitment_hex: &str) {
    let conn = pool.get().unwrap();
    conn.execute(
        "INSERT INTO zk_nullifiers (topic, nullifier_hex, pseudonym_id, commitment_hex)
         VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![TOPIC, nullifier_hex, pseudonym, commitment_hex],
    )
    .unwrap();
}

fn seed_active_root(pool: &DbPool, root_hex: &str, epoch: i64) {
    let conn = pool.get().unwrap();
    conn.execute(
        "INSERT INTO vrp_root_epochs (root_hex, root_epoch, leaf_count, active_from)
         VALUES (?1, ?2, ?2, datetime('now'))",
        rusqlite::params![root_hex, epoch],
    )
    .unwrap();
}

fn with_conn_info(mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))));
    req
}

fn dev_header_request(method: &str, uri: &str, pseudonym: &str) -> Request<Body> {
    with_conn_info(
        Request::builder()
            .uri(uri)
            .method(method)
            .header("X-Annex-Pseudonym", pseudonym)
            .body(Body::empty())
            .unwrap(),
    )
}

fn token_request(
    fixture: &Fixture,
    method: &str,
    uri: &str,
    pseudonym: &str,
    proof_ref: Option<&str>,
) -> Request<Body> {
    let token = generate_session_token(pseudonym, &fixture.ws_token_secret, 3600, 0);
    let mut b = Request::builder()
        .uri(uri)
        .method(method)
        .header("Authorization", format!("Bearer {token}"));
    if let Some(p) = proof_ref {
        b = b.header("x-annex-zk-proof", p);
    }
    with_conn_info(b.body(Body::empty()).unwrap())
}

async fn status_of(app: &axum::Router, req: Request<Body>) -> StatusCode {
    app.clone().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn the_same_request_is_answered_differently_with_enforcement_on_and_off() {
    let uri = "/api/channels/chan/messages";
    let off = build(false).await;
    let off_status = status_of(&off.app, dev_header_request("GET", uri, &off.alice)).await;
    let on = build(true).await;
    let on_status = status_of(&on.app, dev_header_request("GET", uri, &on.alice)).await;

    assert_eq!(off_status, StatusCode::OK);
    assert_eq!(on_status, StatusCode::UNAUTHORIZED);
    assert_ne!(off_status, on_status);
}

#[tokio::test]
async fn the_dev_pseudonym_header_is_refused_on_every_authenticated_route() {
    let fixture = build(true).await;
    for (method, uri) in ZK_GATED_ROUTES.iter().chain(UNGATED_AUTHENTICATED_ROUTES) {
        let status = status_of(&fixture.app, dev_header_request(method, uri, &fixture.alice)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
}

#[tokio::test]
async fn a_raw_pseudonym_as_a_bearer_token_is_refused_when_enforcement_is_on() {
    let fixture = build(true).await;
    let req = with_conn_info(
        Request::builder()
            .uri("/api/channels")
            .method("GET")
            .header("Authorization", format!("Bearer {}", fixture.alice))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(status_of(&fixture.app, req).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_session_token_without_a_proof_is_refused_on_the_gated_routes() {
    let fixture = build(true).await;
    for (method, uri) in ZK_GATED_ROUTES {
        let status = status_of(
            &fixture.app,
            token_request(&fixture, method, uri, &fixture.alice, None),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
    }
}

#[tokio::test]
async fn the_gated_routes_answer_without_a_proof_when_enforcement_is_off() {
    let fixture = build(false).await;
    for (method, uri) in ZK_GATED_ROUTES {
        let status = status_of(&fixture.app, dev_header_request(method, uri, &fixture.alice)).await;
        assert_ne!(status, StatusCode::FORBIDDEN, "{method} {uri}");
    }
}

#[tokio::test]
async fn a_valid_proof_is_accepted_and_the_key_is_not_a_rubber_stamp() {
    let fixture = build(true).await;
    let uri = "/api/channels/chan/messages";

    let ok = status_of(
        &fixture.app,
        token_request(&fixture, "GET", uri, &fixture.alice, Some(&fixture.alice_ref)),
    )
    .await;
    assert_eq!(ok, StatusCode::OK, "valid STARK assertion ref must be accepted");

    let missing = status_of(
        &fixture.app,
        token_request(&fixture, "GET", uri, &fixture.alice, None),
    )
    .await;
    assert_eq!(missing, StatusCode::FORBIDDEN);

    let forged_ref = format!("pq3:{}", "f".repeat(64));
    let forged = status_of(
        &fixture.app,
        token_request(&fixture, "GET", uri, &fixture.alice, Some(&forged_ref)),
    )
    .await;
    assert_eq!(forged, StatusCode::FORBIDDEN, "unretained/forged pq3 ref must be refused");

    // Also verify proof_assertions::verify rejects a tampered STARK proof
    let mut bad_json = alice_bundle().input_json.clone();
    bad_json["proof"]["proof"] = json!("AAAA");
    let bad_input: AssertionInput = serde_json::from_value(bad_json).unwrap();
    assert!(proof_assertions::verify(&bad_input).is_err(), "tampered STARK proof must fail");
}

#[tokio::test]
async fn a_proof_bound_to_another_identitys_commitment_is_refused() {
    let fixture = build(true).await;
    let status = status_of(
        &fixture.app,
        token_request(
            &fixture,
            "GET",
            "/api/channels/chan/messages",
            &fixture.alice,
            Some(&fixture.bob_ref),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "bob's assertion ref must not work for alice"
    );
}

#[tokio::test]
async fn an_identity_with_no_registered_commitment_cannot_pass_the_gate() {
    let fixture = build(true).await;
    let status = status_of(
        &fixture.app,
        token_request(
            &fixture,
            "GET",
            "/api/channels/chan/messages",
            "uncommitted",
            Some(&fixture.alice_ref),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_proof_is_accepted_only_against_a_currently_acceptable_root() {
    let fixture = build(true).await;
    let uri = "/api/channels/chan/messages";

    assert_eq!(
        status_of(
            &fixture.app,
            token_request(&fixture, "GET", uri, &fixture.alice, Some(&fixture.alice_ref)),
        )
        .await,
        StatusCode::OK
    );

    // Expire alice's root past its grace window
    {
        let conn = fixture.pool.get().unwrap();
        conn.execute(
            "UPDATE vrp_root_epochs
             SET active_until = datetime('now', '-1 hours'),
                 accepted_until = datetime('now', '-30 minutes')
             WHERE root_hex = ?1",
            [&alice_bundle().root_hex],
        )
        .unwrap();
    }
    assert_eq!(
        status_of(
            &fixture.app,
            token_request(&fixture, "GET", uri, &fixture.alice, Some(&fixture.alice_ref)),
        )
        .await,
        StatusCode::FORBIDDEN,
        "retired root past grace window must be refused"
    );

    // Delete root row completely -> unknown root must also be refused
    {
        let conn = fixture.pool.get().unwrap();
        conn.execute("DELETE FROM vrp_root_epochs WHERE root_hex = ?1", [&alice_bundle().root_hex])
            .unwrap();
    }
    assert_eq!(
        status_of(
            &fixture.app,
            token_request(&fixture, "GET", uri, &fixture.alice, Some(&fixture.alice_ref)),
        )
        .await,
        StatusCode::FORBIDDEN,
        "unknown root must be refused"
    );
}

#[tokio::test]
async fn only_a_valid_bound_proof_with_a_known_expired_root_requests_renewal() {
    let fixture = build(true).await;
    {
        let conn = fixture.pool.get().unwrap();
        conn.execute(
            "UPDATE vrp_root_epochs
             SET active_until = datetime('now', '-1 hours'),
                 accepted_until = datetime('now', '-30 minutes')
             WHERE root_hex = ?1",
            [&alice_bundle().root_hex],
        )
        .unwrap();
    }

    for (method, uri) in ZK_GATED_ROUTES {
        let response = fixture
            .app
            .clone()
            .oneshot(token_request(
                &fixture,
                method,
                uri,
                &fixture.alice,
                Some(&fixture.alice_ref),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"error": "zk_root_retired"}),
            "{method} {uri}"
        );
    }

    // Missing, malformed, forged, or cross-identity headers must NEVER emit zk_root_retired
    for header in [
        None,
        Some("not-a-pq3-ref".to_string()),
        Some(format!("pq3:{}", "a".repeat(64))),
        Some(fixture.bob_ref.clone()),
    ] {
        let response = fixture
            .app
            .clone()
            .oneshot(token_request(
                &fixture,
                "GET",
                "/api/channels/chan/messages",
                &fixture.alice,
                header.as_deref(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("zk_root_retired"));
    }
}

#[tokio::test]
async fn the_claimed_root_is_fed_to_the_verifier_as_a_public_input() {
    let mut swapped = alice_bundle().input_json.clone();
    swapped["root_hex"] = json!("0000000000000000000000000000000000000000000000000000000000000001");
    let input: AssertionInput = serde_json::from_value(swapped).unwrap();
    assert!(
        proof_assertions::verify(&input).is_err(),
        "swapping root_hex must fail proof_assertions::verify"
    );
}

#[tokio::test]
async fn a_malformed_proof_header_is_refused_rather_than_crashing() {
    let fixture = build(true).await;
    for bad in [
        "",
        "!!!not-pq3!!!",
        "pq3:short",
        &format!("pq3:{}", "Z".repeat(64)),
        &format!("pq3:{}", "0".repeat(64)),
    ] {
        let status = status_of(
            &fixture.app,
            token_request(
                &fixture,
                "GET",
                "/api/channels/chan/messages",
                &fixture.alice,
                Some(bad),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "malformed header {bad:?}");
    }
}

#[tokio::test]
async fn only_the_gated_routes_demand_a_proof() {
    let fixture = build(true).await;
    for (method, uri) in ZK_GATED_ROUTES {
        let without = status_of(
            &fixture.app,
            token_request(&fixture, method, uri, &fixture.alice, None),
        )
        .await;
        let with = status_of(
            &fixture.app,
            token_request(&fixture, method, uri, &fixture.alice, Some(&fixture.alice_ref)),
        )
        .await;
        assert_eq!(without, StatusCode::FORBIDDEN, "{method} {uri} without proof");
        assert_ne!(with, StatusCode::FORBIDDEN, "{method} {uri} with valid proof");
    }
}

#[tokio::test]
async fn the_ungated_authenticated_routes_still_answer_without_a_proof() {
    let fixture = build(true).await;
    for (method, uri) in UNGATED_AUTHENTICATED_ROUTES {
        let status = status_of(
            &fixture.app,
            token_request(&fixture, method, uri, &fixture.alice, None),
        )
        .await;
        assert_ne!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        assert_ne!(status, StatusCode::FORBIDDEN, "{method} {uri}");
    }
}

#[tokio::test]
async fn the_unauthenticated_bootstrap_routes_stay_open_under_enforcement() {
    let fixture = build(true).await;
    let health = with_conn_info(
        Request::builder()
            .uri("/api/health")
            .method("GET")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(status_of(&fixture.app, health).await, StatusCode::OK);

    let verify = with_conn_info(
        Request::builder()
            .uri("/api/zk/verify-membership")
            .method("POST")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap(),
    );
    let status = status_of(&fixture.app, verify).await;
    assert!(status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_ws_token_route_issues_a_token_to_a_session_without_a_proof() {
    let fixture = build(true).await;
    let resp = fixture
        .app
        .clone()
        .oneshot(token_request(&fixture, "POST", "/api/ws/token", &fixture.alice, None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(json.get("token").and_then(Value::as_str).is_some());
}

#[tokio::test]
async fn search_is_gated_exactly_as_channel_history_is() {
    let fixture = build(true).await;
    let history_no = status_of(
        &fixture.app,
        token_request(&fixture, "GET", "/api/channels/chan/messages", &fixture.alice, None),
    )
    .await;
    let search_no = status_of(
        &fixture.app,
        token_request(&fixture, "GET", "/api/messages/search?q=a", &fixture.alice, None),
    )
    .await;
    assert_eq!(history_no, StatusCode::FORBIDDEN);
    assert_eq!(search_no, StatusCode::FORBIDDEN);

    let history_ok = status_of(
        &fixture.app,
        token_request(
            &fixture,
            "GET",
            "/api/channels/chan/messages",
            &fixture.alice,
            Some(&fixture.alice_ref),
        ),
    )
    .await;
    let search_ok = status_of(
        &fixture.app,
        token_request(
            &fixture,
            "GET",
            "/api/messages/search?q=a",
            &fixture.alice,
            Some(&fixture.alice_ref),
        ),
    )
    .await;
    assert_eq!(history_ok, StatusCode::OK);
    assert_eq!(search_ok, StatusCode::OK);
}
