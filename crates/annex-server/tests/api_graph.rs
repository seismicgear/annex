use annex_db::{create_pool, DbRuntimeSettings};
use annex_graph::{create_edge, ensure_graph_node, GraphProfile};
use annex_identity::zk::{G1Affine, G2Affine, VerifyingKey};
use annex_server::{app, middleware, AppState};
use annex_types::{EdgeKind, NodeType, ServerPolicy, VisibilityLevel};
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use tower::ServiceExt; // for oneshot

fn setup_test_app() -> (axum::Router, annex_db::DbPool, tempfile::NamedTempFile) {
    let temp_file = tempfile::NamedTempFile::new().unwrap();
    let db_path = temp_file.path().to_str().unwrap();
    let pool = create_pool(db_path, DbRuntimeSettings::default()).unwrap();
    let conn = pool.get().unwrap();
    annex_db::run_migrations(&conn).unwrap();

    // Insert dummy server
    conn.execute(
        "INSERT INTO servers (id, slug, label, policy_json) VALUES (1, 'default', 'Default Server', '{}')",
        [],
    )
    .unwrap();

    let tree = annex_identity::MerkleTree::new(20).unwrap();
    let vk = VerifyingKey {
        alpha_g1: G1Affine::default(),
        beta_g2: G2Affine::default(),
        gamma_g2: G2Affine::default(),
        delta_g2: G2Affine::default(),
        gamma_abc_g1: vec![G1Affine::default()],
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
        rate_limiter: middleware::RateLimiter::new(),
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

    (app(state), pool, temp_file)
}

#[tokio::test]
async fn test_get_degrees() {
    let (app, pool, _temp) = setup_test_app();
    let conn = pool.get().unwrap();
    let server_id = 1;

    // The degrees route is member-only, so the caller needs a real identity
    // and not just a graph node — the two are separate tables.
    conn.execute(
        "INSERT INTO platform_identities
           (server_id, pseudonym_id, participant_type, active)
         VALUES (1, 'user_a', 'HUMAN', 1)",
        [],
    )
    .unwrap();

    // A -> B -> C
    ensure_graph_node(&conn, server_id, "user_a", NodeType::Human, None).unwrap();
    ensure_graph_node(&conn, server_id, "user_b", NodeType::Human, None).unwrap();
    ensure_graph_node(&conn, server_id, "user_c", NodeType::Human, None).unwrap();

    create_edge(
        &conn,
        server_id,
        "user_a",
        "user_b",
        EdgeKind::Connected,
        1.0,
    )
    .unwrap();
    create_edge(
        &conn,
        server_id,
        "user_b",
        "user_c",
        EdgeKind::Connected,
        1.0,
    )
    .unwrap();

    let addr = SocketAddr::from(([127, 0, 0, 1], 12345));
    let uri = "/api/graph/degrees?from=user_a&to=user_c&maxDepth=5";
    let req = Request::builder()
        .uri(uri)
        .header("X-Annex-Pseudonym", "user_a")
        .body(Body::empty())
        .unwrap();
    let req = {
        let mut r = req;
        r.extensions_mut().insert(ConnectInfo(addr));
        r
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();

    assert_eq!(json["found"], true);
    assert_eq!(json["length"], 2);
    let path = json["path"].as_array().unwrap();
    assert_eq!(path.len(), 3);
    assert_eq!(path[0], "user_a");
    assert_eq!(path[1], "user_b");
    assert_eq!(path[2], "user_c");

    // 5. Test API: A -> C (Depth 1) - Should fail
    let uri = "/api/graph/degrees?from=user_a&to=user_c&maxDepth=1";
    let req = Request::builder()
        .uri(uri)
        .header("X-Annex-Pseudonym", "user_a")
        .body(Body::empty())
        .unwrap();
    let req = {
        let mut r = req;
        r.extensions_mut().insert(ConnectInfo(addr));
        r
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();

    assert_eq!(json["found"], false);
}

#[tokio::test]
async fn test_get_profile_visibility() {
    let (app, pool, _temp) = setup_test_app();
    let conn = pool.get().unwrap();
    let server_id = 1;

    // Graph: A -> B -> C -> D, and E (disconnected)
    let nodes = vec!["A", "B", "C", "D", "E"];
    for n in &nodes {
        ensure_graph_node(&conn, server_id, n, NodeType::Human, None).unwrap();
        // Register each node as a platform identity so auth middleware accepts them.
        conn.execute(
            "INSERT OR IGNORE INTO platform_identities (server_id, pseudonym_id, participant_type, active) VALUES (?1, ?2, 'HUMAN', 1)",
            rusqlite::params![server_id, n],
        )
        .unwrap();
    }

    create_edge(&conn, server_id, "A", "B", EdgeKind::Connected, 1.0).unwrap();
    create_edge(&conn, server_id, "B", "C", EdgeKind::Connected, 1.0).unwrap();
    create_edge(&conn, server_id, "C", "D", EdgeKind::Connected, 1.0).unwrap();

    // Add metadata to A so we can check it's visible to Self but hidden from others
    conn.execute(
        "UPDATE graph_nodes SET metadata_json = '{\"foo\":\"bar\"}' WHERE pseudonym_id = 'A'",
        [],
    )
    .unwrap();

    let addr = SocketAddr::from(([127, 0, 0, 1], 12345));

    // Helper to make request — the handler uses the authenticated identity as the viewer.
    let check_visibility = |target: &str, viewer: &str| {
        let target = target.to_string();
        let viewer = viewer.to_string();
        let app = app.clone();
        async move {
            let uri = format!("/api/graph/profile/{target}");
            let req = Request::builder()
                .uri(uri)
                .header("X-Annex-Pseudonym", viewer)
                .body(Body::empty())
                .unwrap();
            let mut req = req;
            req.extensions_mut().insert(ConnectInfo(addr));

            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);

            let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let profile: GraphProfile = serde_json::from_slice(&body_bytes).unwrap();
            profile
        }
    };

    // 1. A views A (Self)
    let p = check_visibility("A", "A").await;
    assert_eq!(p.visibility, VisibilityLevel::Self_);
    assert!(p.last_seen_at.is_some());
    assert!(p.metadata_json.is_some()); // Self sees metadata

    // 2. A views B (Degree 1)
    let p = check_visibility("B", "A").await;
    assert_eq!(p.visibility, VisibilityLevel::Degree1);
    assert!(p.last_seen_at.is_some());
    assert!(p.metadata_json.is_none()); // Degree 1: no metadata

    // 3. A views C (Degree 2)
    let p = check_visibility("C", "A").await;
    assert_eq!(p.visibility, VisibilityLevel::Degree2);
    assert!(p.last_seen_at.is_none()); // Degree 2: no last_seen
    assert!(p.metadata_json.is_none());

    // 4. A views D (Degree 3)
    let p = check_visibility("D", "A").await;
    assert_eq!(p.visibility, VisibilityLevel::Degree3);
    assert!(p.last_seen_at.is_none());
    assert!(p.metadata_json.is_none());

    // 5. A views E (None)
    let p = check_visibility("E", "A").await;
    assert_eq!(p.visibility, VisibilityLevel::None);
    assert!(p.last_seen_at.is_none());
    assert!(p.metadata_json.is_none());

    // 6. Missing X-Annex-Pseudonym header should return 401 (auth middleware rejects).
    let uri = "/api/graph/profile/A";
    let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
    let mut req = req;
    req.extensions_mut().insert(ConnectInfo(addr));

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// The trust graph is not public.
///
/// `GET /api/graph/degrees?from=X&to=Y` returns `BfsPath { found, path,
/// length }`, and `path` is the sequence of pseudonyms linking the two — so
/// it names the INTERMEDIATES, people who are party to neither end of the
/// query and who never consented to being disclosed. It sat in
/// `public_routes`, unauthenticated, on a platform whose entire premise is
/// ZK identity and pseudonymity. Anyone able to reach the server could walk
/// pairs and reconstruct the social graph.
///
/// Nothing in the client ever called it, so nothing depended on it being
/// open; the previous test asserted the unauthenticated behaviour, which is
/// how it stayed that way.
#[tokio::test]
async fn the_trust_graph_is_not_readable_without_an_identity() {
    let (app, _pool, _temp) = setup_test_app();

    let addr = SocketAddr::from(([127, 0, 0, 1], 12345));
    let mut req = Request::builder()
        .uri("/api/graph/degrees?from=user_a&to=user_c&maxDepth=5")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));

    let resp = app.oneshot(req).await.unwrap();
    assert_ne!(
        resp.status(),
        StatusCode::OK,
        "the social graph was served to an anonymous caller",
    );
}

async fn graph_request(
    app: &axum::Router,
    method: &str,
    uri: &str,
    caller: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(caller) = caller {
        request = request.header("X-Annex-Pseudonym", caller);
    }
    let mut request = request.body(Body::empty()).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1_048_576)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn metadata_grants_are_authenticated_owner_scoped_and_immediately_revocable() {
    let (app, pool, _temp) = setup_test_app();
    {
        let conn = pool.get().unwrap();
        for name in ["owner", "reader", "other"] {
            conn.execute("INSERT INTO platform_identities(server_id,pseudonym_id,participant_type,active) VALUES(1,?1,'HUMAN',1)", [name]).unwrap();
            ensure_graph_node(
                &conn,
                1,
                name,
                NodeType::Human,
                Some(format!("{{\"owner\":\"{name}\"}}")),
            )
            .unwrap();
        }
        create_edge(&conn, 1, "owner", "reader", EdgeKind::Connected, 1.0).unwrap();
        create_edge(&conn, 1, "owner", "other", EdgeKind::Connected, 1.0).unwrap();
    }
    for method in ["GET", "PUT", "DELETE"] {
        let uri = if method == "GET" {
            "/api/graph/metadata-grants"
        } else {
            "/api/graph/metadata-grants/reader"
        };
        assert_eq!(
            graph_request(&app, method, uri, None).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    let (_, own) = graph_request(&app, "GET", "/api/graph/metadata-grants", Some("owner")).await;
    assert_eq!(own["owner_pseudonym"], "owner");
    assert_eq!(own["metadata_json"], "{\"owner\":\"owner\"}");
    assert_eq!(own["grantees"], serde_json::json!([]));
    let (_, hidden) = graph_request(&app, "GET", "/api/graph/profile/owner", Some("reader")).await;
    assert!(hidden["metadata_json"].is_null());
    assert_eq!(
        graph_request(
            &app,
            "PUT",
            "/api/graph/metadata-grants/owner",
            Some("owner")
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        graph_request(
            &app,
            "PUT",
            "/api/graph/metadata-grants/missing",
            Some("owner")
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let (status, granted) = graph_request(
        &app,
        "PUT",
        "/api/graph/metadata-grants/reader",
        Some("owner"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(granted["granted"], true);
    let (_, visible) = graph_request(&app, "GET", "/api/graph/profile/owner", Some("reader")).await;
    assert_eq!(visible["metadata_json"], own["metadata_json"]);
    let (_, other) = graph_request(&app, "GET", "/api/graph/profile/owner", Some("other")).await;
    assert!(other["metadata_json"].is_null());
    let (_, other_grants) =
        graph_request(&app, "GET", "/api/graph/metadata-grants", Some("other")).await;
    assert_eq!(other_grants["owner_pseudonym"], "other");
    assert_eq!(other_grants["metadata_json"], "{\"owner\":\"other\"}");
    // Another caller can withdraw only its own grant, never the owner's.
    assert_eq!(
        graph_request(
            &app,
            "DELETE",
            "/api/graph/metadata-grants/reader",
            Some("other")
        )
        .await
        .0,
        StatusCode::OK
    );
    let (_, still_visible) =
        graph_request(&app, "GET", "/api/graph/profile/owner", Some("reader")).await;
    assert_eq!(still_visible["metadata_json"], own["metadata_json"]);
    pool.get()
        .unwrap()
        .execute(
            "UPDATE platform_identities SET active=0 WHERE pseudonym_id='reader'",
            [],
        )
        .unwrap();
    let (_, dormant) =
        graph_request(&app, "GET", "/api/graph/metadata-grants", Some("owner")).await;
    assert_eq!(dormant["grantees"], serde_json::json!(["reader"]));
    assert_eq!(
        graph_request(
            &app,
            "PUT",
            "/api/graph/metadata-grants/reader",
            Some("owner")
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        graph_request(
            &app,
            "DELETE",
            "/api/graph/metadata-grants/reader",
            Some("owner")
        )
        .await
        .0,
        StatusCode::OK
    );
    pool.get()
        .unwrap()
        .execute(
            "UPDATE platform_identities SET active=1 WHERE pseudonym_id='reader'",
            [],
        )
        .unwrap();
    let (_, revoked) = graph_request(&app, "GET", "/api/graph/profile/owner", Some("reader")).await;
    assert!(revoked["metadata_json"].is_null());
}
