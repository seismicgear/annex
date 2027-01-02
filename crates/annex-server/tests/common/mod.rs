//! Shared test harness for annex-server integration tests.
//!
//! Provides `setup_test_app()` and `load_vkey_or_dummy()` to eliminate
//! duplicated boilerplate across test files.

#![allow(dead_code)]

pub mod process_fixture;

use annex_db::{create_pool, run_migrations, DbPool, DbRuntimeSettings};
use annex_identity::zk::{Circuit, ProofDescriptor};
use annex_identity::MerkleTree;
use annex_server::api_link_preview::PreviewCache;
use annex_server::api_ws::ConnectionManager;
use annex_server::middleware::RateLimiter;
use annex_server::{app, AppState};
use annex_types::ServerPolicy;
use std::sync::{Arc, Mutex, RwLock};

/// Loads the compiled STARK membership proof descriptor.
pub fn load_vkey_or_dummy() -> Arc<ProofDescriptor> {
    Arc::new(annex_identity::zk::proof_descriptor(Circuit::MembershipV2).expect("membership descriptor"))
}

/// Creates a test app with in-memory SQLite, default policy, and a seeded server row.
///
/// Returns `(Router, DbPool)` ready for use with `tower::ServiceExt::oneshot()`.
pub async fn setup_test_app() -> (axum::Router, DbPool) {
    setup_test_app_with_policy(ServerPolicy::default()).await
}

/// Creates a test app with a custom `ServerPolicy`.
pub async fn setup_test_app_with_policy(policy: ServerPolicy) -> (axum::Router, DbPool) {
    let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    {
        let conn = pool.get().unwrap();
        run_migrations(&conn).unwrap();
        let policy_json = serde_json::to_string(&policy).unwrap();
        conn.execute(
            "INSERT INTO servers (slug, label, policy_json) VALUES ('test', 'Test', ?1)",
            [policy_json],
        )
        .unwrap();
    }

    let tree = MerkleTree::new(20).unwrap();
    let state = build_app_state(pool.clone(), tree, policy);
    (app(state), pool)
}

/// Like [`setup_test_app`], but also hands back the storage gate.
///
/// `app(state)` consumes the `AppState`, so a test that needs to drive a
/// runtime condition — the storage gate blocking writes, say — has no way to
/// reach it afterwards. `storage_health` is an `Arc`, so cloning the handle
/// out before the state is consumed costs nothing and keeps the app identical
/// to the one every other test builds.
#[allow(dead_code)]
pub async fn setup_test_app_with_storage_health() -> (
    axum::Router,
    DbPool,
    std::sync::Arc<annex_server::storage_health::StorageHealth>,
) {
    let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
    {
        let conn = pool.get().unwrap();
        run_migrations(&conn).unwrap();
        let policy_json = serde_json::to_string(&ServerPolicy::default()).unwrap();
        conn.execute(
            "INSERT INTO servers (slug, label, policy_json) VALUES ('test', 'Test', ?1)",
            [policy_json],
        )
        .unwrap();
    }

    let tree = MerkleTree::new(20).unwrap();
    let state = build_app_state(pool.clone(), tree, ServerPolicy::default());
    let storage_health = state.storage_health.clone();
    (app(state), pool, storage_health)
}

/// Builds an `AppState` with sensible test defaults.
pub fn build_app_state(pool: DbPool, tree: MerkleTree, policy: ServerPolicy) -> AppState {
    let state = AppState {
        pool: pool.clone(),
        merkle_tree: Arc::new(Mutex::new(tree)),
        membership_vkey: load_vkey_or_dummy(),
        // Default test harness disables v2; tests that exercise v2 should
        // construct an AppState with this field set explicitly.
        membership_vkey_v2: None,
        channel_eligibility_vkey: None,
        link_pseudonyms_vkey: None,
        federation_attestation_vkey: None,
        server_id: 1,
        signing_key: default_test_signing_key(),
        public_url: Arc::new(RwLock::new("http://localhost:3000".to_string())),
        policy: Arc::new(RwLock::new(policy)),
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
        preview_cache: PreviewCache::new(),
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
    ensure_test_authority(&state);
    state
}

/// Fixture for the session-revocation tests.
///
/// It differs from [`setup_test_app`] in exactly one way that matters:
/// `enforce_zk_proofs` is **on**. With it off, `auth_middleware` reads a
/// `Bearer` value as a raw pseudonym, no token is parsed, and there is no
/// epoch to check — so revocation is inert by construction. That is not a
/// defect; a deployment that accepts a bare pseudonym as a credential has
/// nothing revocable in the first place. It is the reason the production
/// profile refuses to boot with `enforce_zk_proofs=false`
/// (`config::validate_zk_enforcement_for_build_profile`), and the reason
/// these tests would pass vacuously against the default harness.
pub mod revocation {
    use super::*;
    use annex_db::DbPool;

    pub struct Fixture {
        pub app: axum::Router,
        /// The same database the router serves from, so a test can revoke
        /// out-of-band and see the effect on the next request.
        pub pool: DbPool,
        pub server_id: i64,
        /// A member who is registered, active and unrevoked.
        pub pseudonym: String,
        /// A session token for `pseudonym`, minted at epoch 0.
        pub token: String,
        /// Copied out of the `AppState` before `app()` consumes it, so the
        /// tests sign with the server's real secret rather than a hard-coded
        /// copy that could drift from `build_app_state`.
        pub ws_token_secret: Arc<[u8; 32]>,
    }

    /// Builds the app, registers one member, and mints them a token.
    pub async fn fixture() -> Fixture {
        let pool = create_pool(":memory:", DbRuntimeSettings::default()).unwrap();
        {
            let conn = pool.get().unwrap();
            run_migrations(&conn).unwrap();
            let policy_json = serde_json::to_string(&ServerPolicy::default()).unwrap();
            conn.execute(
                "INSERT INTO servers (slug, label, policy_json) VALUES ('test', 'Test', ?1)",
                [policy_json],
            )
            .unwrap();
        }

        let tree = MerkleTree::new(20).unwrap();
        let mut state = build_app_state(pool.clone(), tree, ServerPolicy::default());
        state.enforce_zk_proofs = true;
        let server_id = state.server_id;
        let ws_token_secret = state.ws_token_secret.clone();

        let pseudonym = add_member(&pool, server_id, "aaaaaaaaaaaa");
        let token = annex_server::api_ws::generate_session_token(
            &pseudonym,
            &ws_token_secret,
            annex_server::api_ws::SESSION_TOKEN_TTL_SECS,
            0,
        );

        Fixture {
            app: app(state),
            pool,
            server_id,
            pseudonym,
            token,
            ws_token_secret,
        }
    }

    /// Registers an active human member and returns their pseudonym.
    ///
    /// Takes the pseudonym as a parameter rather than generating one: a test
    /// that asserts two identities are independent needs to name both.
    pub fn add_member(pool: &DbPool, server_id: i64, pseudonym: &str) -> String {
        let conn = pool.get().unwrap();
        annex_identity::create_platform_identity(
            &conn,
            server_id,
            pseudonym,
            annex_types::RoleCode::Human,
        )
        .expect("member should register");
        pseudonym.to_string()
    }

    /// Bumps the identity's token epoch, returning its new value.
    ///
    /// Calls the same function the admin route does, rather than issuing the
    /// `UPDATE` inline — a test that writes its own SQL would keep passing if
    /// `revoke_identity_sessions` were deleted.
    pub fn revoke(pool: &DbPool, server_id: i64, pseudonym: &str) -> i64 {
        let mut conn = pool.get().unwrap();
        annex_identity::platform::revoke_identity_sessions(&mut conn, server_id, pseudonym)
            .expect("revoke should succeed for a registered identity")
    }
}


static AUTHORITY_ENV_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
static AUTHORITY_CONFIGS: std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeMap<String, std::path::PathBuf>>> = std::sync::OnceLock::new();
static TEST_AUTHORITY_DIRS: std::sync::OnceLock<std::sync::Mutex<Vec<tempfile::TempDir>>> = std::sync::OnceLock::new();

/// Provisions a real on-disk PQ DeviceAuthority (TripleSigner root + DualSigner issuer +
/// sealed capsule + independent unlock + floor + chain) for state and primes
/// device_authority::current(state). Safe to call from parallel tests in the same process.
pub fn ensure_test_authority(state: &AppState) {
    use annex_pq::custody::{create_owner_file, seal_secret, AtomicFile};
    use annex_pq::signatures::{DualSigner, TripleSigner};
    use annex_server::device_authority::{
        self as da, DeviceAuthorityChain, DeviceAuthorityConfiguration, DeviceAuthorityFloor,
        DeviceCheckpoint, PURPOSES,
    };
    use sha2::{Digest, Sha256};

    if da::current(state).is_ok() {
        return;
    }
    let _guard = AUTHORITY_ENV_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap();
    if da::current(state).is_ok() {
        return;
    }
    let server_identity = annex_server::device_certificates::server_identity(state);
    let cfg_file = {
        let mut map = AUTHORITY_CONFIGS
            .get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
            .lock()
            .unwrap();
        map.entry(server_identity.clone())
            .or_insert_with(|| create_test_authority_config(&server_identity))
            .clone()
    };
    let prev = std::env::var_os("ANNEX_DEVICE_AUTHORITY_CONFIG");
    std::env::set_var("ANNEX_DEVICE_AUTHORITY_CONFIG", &cfg_file);
    let res = da::current(state);
    match prev {
        Some(v) => std::env::set_var("ANNEX_DEVICE_AUTHORITY_CONFIG", v),
        None => std::env::remove_var("ANNEX_DEVICE_AUTHORITY_CONFIG"),
    }
    res.expect("install test device authority");
}

#[allow(dead_code)]
pub fn ensure_test_authority_config_for_key(signing_key: &ed25519_dalek::SigningKey) -> std::path::PathBuf {
    use sha2::{Digest, Sha256};
    let _guard = AUTHORITY_ENV_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap();
    let server_identity = format!("annex-server:{}", hex::encode(Sha256::digest(signing_key.verifying_key().to_bytes())));
    create_test_authority_config(&server_identity)
}

fn create_test_authority_config(server_identity: &str) -> std::path::PathBuf {
    use annex_pq::custody::{create_owner_file, seal_secret, AtomicFile};
    use annex_pq::signatures::{DualSigner, TripleSigner};
    use annex_server::device_authority::{
        self as da, DeviceAuthorityChain, DeviceAuthorityConfiguration, DeviceAuthorityFloor,
        DeviceCheckpoint, PURPOSES,
    };
    use sha2::{Digest, Sha256};
    let server_identity = server_identity.to_string();
    let root = TripleSigner::generate().expect("generate TripleSigner root");
    let root_pub = root.public().to_bytes();
    let root_public_hex = hex::encode(&root_pub);
    let root_sha256 = da::root_fingerprint(&root_pub);

    let issuer = DualSigner::generate().expect("generate DualSigner issuer");
    let issuer_pub = issuer.public().to_bytes();
    let issuer_public_hex = hex::encode(&issuer_pub);
    let issuer_key_id = hex::encode(Sha256::digest(&issuer_pub));

    let now = da::now().expect("clock");
    let mut purposes: Vec<String> = PURPOSES.iter().map(|s| (*s).to_string()).collect();
    purposes.sort();

    let mut checkpoint = DeviceCheckpoint {
        version: 2,
        suite: da::SUITE.to_string(),
        purpose: da::PURPOSE.to_string(),
        server_identity: server_identity.clone(),
        tenant: "test-tenant".to_string(),
        audience: server_identity.clone(),
        trust_epoch: 1,
        previous_sha256: None,
        not_before: now - 60,
        expires_at: now + 86400,
        operation: "issue".to_string(),
        issuer_public_hex,
        issuer_key_id,
        authorized_purposes: purposes,
        accepted_epochs: vec![1],
        revoked_certificates: vec![],
        next_root_public_hex: None,
        signature_hex: String::new(),
        next_root_signature_hex: None,
    };
    let input = da::checkpoint_input(&checkpoint);
    checkpoint.signature_hex = hex::encode(root.sign(&input).expect("sign checkpoint"));
    let head_digest = da::checkpoint_digest(&checkpoint);
    let chain = DeviceAuthorityChain {
        version: 2,
        checkpoints: vec![checkpoint.clone()],
    };

    let custody_base = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|h| std::path::PathBuf::from(h).join(".annex-test-custody"))
        .unwrap_or_else(std::env::temp_dir);
    let _ = annex_pq::custody::create_owner_directory(&custody_base);
    let dir = tempfile::tempdir_in(&custody_base).expect("custody tempdir");
    let cfg_dir = dir.path().join("cfg");
    let floor_dir = dir.path().join("floor");
    let cur_dir = dir.path().join("current");
    let cap_dir = dir.path().join("capsule");
    let unl_dir = dir.path().join("unlock");
    for d in [&cfg_dir, &floor_dir, &cur_dir, &cap_dir, &unl_dir] {
        annex_pq::custody::create_owner_directory(d).unwrap();
    }
    let floor_file = floor_dir.join("floor.json");
    let floor_lock = floor_dir.join("floor.lock");
    let current_file = cur_dir.join("current.json");
    let current_lock = cur_dir.join("current.lock");
    let signer_capsule = cap_dir.join("issuer.capsule");
    let signer_unlock = unl_dir.join("issuer.unlock");
    let cfg_file = cfg_dir.join("authority.json");

    let floor = DeviceAuthorityFloor {
        version: 2,
        server_identity: server_identity.clone(),
        root_sha256: root_sha256.clone(),
        trust_epoch: 1,
        checkpoint_sha256: head_digest.clone(),
    };
    AtomicFile::initialize(&floor_file, &floor_lock, 1024 * 1024)
        .unwrap()
        .publish(None, &serde_json::to_vec(&floor).unwrap())
        .unwrap();
    AtomicFile::initialize(&current_file, &current_lock, 1024 * 1024)
        .unwrap()
        .publish(None, &serde_json::to_vec(&chain).unwrap())
        .unwrap();

    let unlock_key = [0x42u8; 32];
    create_owner_file(&signer_unlock, &unlock_key).unwrap();

    let config = DeviceAuthorityConfiguration {
        version: 2,
        server_identity: server_identity.clone(),
        root_public_hex,
        root_sha256,
        minimum_epoch: 1,
        current_epoch: 1,
        current_checkpoint_sha256: head_digest,
        current_file,
        current_lock,
        floor_file,
        floor_lock,
        signer_capsule: signer_capsule.clone(),
        signer_unlock,
    };
    let sealed = seal_secret(&unlock_key, &da::signer_context(&config, &checkpoint), &issuer.secret_bytes()).unwrap();
    create_owner_file(&signer_capsule, &sealed).unwrap();
    create_owner_file(&cfg_file, &serde_json::to_vec(&config).unwrap()).unwrap();
    TEST_AUTHORITY_DIRS
        .get_or_init(|| std::sync::Mutex::new(Vec::new()))
        .lock()
        .unwrap()
        .push(dir);
    cfg_file
}

static DEFAULT_TEST_SIGNING_KEY: std::sync::OnceLock<Arc<ed25519_dalek::SigningKey>> = std::sync::OnceLock::new();

pub fn default_test_signing_key() -> Arc<ed25519_dalek::SigningKey> {
    DEFAULT_TEST_SIGNING_KEY
        .get_or_init(|| {
            Arc::new(ed25519_dalek::SigningKey::generate(
                &mut rand_core_10::UnwrapErr(getrandom_04::SysRng),
            ))
        })
        .clone()
}

#[allow(dead_code)]
pub fn install_fixture_authority(state: &AppState, auth: &serde_json::Value) {
    use annex_pq::custody::{create_owner_directory, create_owner_file, seal_secret, AtomicFile};
    use annex_server::device_authority::{
        self as da, DeviceAuthorityChain, DeviceAuthorityConfiguration, DeviceAuthorityFloor,
    };
    if da::current(state).is_ok() {
        return;
    }
    let _guard = AUTHORITY_ENV_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap();
    if da::current(state).is_ok() {
        return;
    }
    let server_identity = auth["server_identity"].as_str().expect("auth.server_identity").to_string();
    let root_public_hex = auth["root_public_hex"].as_str().expect("auth.root_public_hex").to_string();
    let root_sha256 = auth["root_sha256"].as_str().expect("auth.root_sha256").to_string();
    let issuer_secret_hex = auth["issuer_secret_hex"].as_str().expect("auth.issuer_secret_hex");
    let chain: DeviceAuthorityChain = serde_json::from_value(auth["chain"].clone()).expect("auth.chain");
    let head = chain.checkpoints.last().expect("empty chain");
    let head_digest = da::checkpoint_digest(head);
    let custody_base = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|h| std::path::PathBuf::from(h).join(".annex-test-custody"))
        .unwrap_or_else(std::env::temp_dir);
    let _ = create_owner_directory(&custody_base);
    let dir = tempfile::tempdir_in(&custody_base).expect("custody tempdir");
    let cfg_dir = dir.path().join("cfg");
    let floor_dir = dir.path().join("floor");
    let cur_dir = dir.path().join("current");
    let cap_dir = dir.path().join("capsule");
    let unl_dir = dir.path().join("unlock");
    for d in [&cfg_dir, &floor_dir, &cur_dir, &cap_dir, &unl_dir] {
        create_owner_directory(d).unwrap();
    }
    let floor_file = floor_dir.join("floor.json");
    let floor_lock = floor_dir.join("floor.lock");
    let current_file = cur_dir.join("current.json");
    let current_lock = cur_dir.join("current.lock");
    let signer_capsule = cap_dir.join("signer.capsule");
    let signer_unlock = unl_dir.join("signer.unlock");
    let cfg_file = cfg_dir.join("authority.json");
    let floor = DeviceAuthorityFloor {
        version: 2,
        server_identity: server_identity.clone(),
        root_sha256: root_sha256.clone(),
        trust_epoch: head.trust_epoch,
        checkpoint_sha256: head_digest.clone(),
    };
    AtomicFile::initialize(&floor_file, &floor_lock, da::MAX_AUTHORITY_BYTES).unwrap().publish(None, &serde_json::to_vec(&floor).unwrap()).unwrap();
    AtomicFile::initialize(&current_file, &current_lock, da::MAX_AUTHORITY_BYTES).unwrap().publish(None, &serde_json::to_vec(&chain).unwrap()).unwrap();
    let mut unlock_key = [0u8; 32];
    getrandom_04::fill(&mut unlock_key).unwrap();
    create_owner_file(&signer_unlock, &unlock_key).unwrap();
    let config = DeviceAuthorityConfiguration {
        version: 2,
        server_identity,
        root_public_hex,
        root_sha256,
        minimum_epoch: head.trust_epoch,
        current_epoch: head.trust_epoch,
        current_checkpoint_sha256: head_digest,
        current_file,
        current_lock,
        floor_file,
        floor_lock,
        signer_capsule: signer_capsule.clone(),
        signer_unlock,
    };
    let issuer_secret = hex::decode(issuer_secret_hex).unwrap();
    let sealed = seal_secret(&unlock_key, &da::signer_context(&config, head), &issuer_secret).unwrap();
    create_owner_file(&signer_capsule, &sealed).unwrap();
    create_owner_file(&cfg_file, &serde_json::to_vec(&config).unwrap()).unwrap();
    let prev = std::env::var_os("ANNEX_DEVICE_AUTHORITY_CONFIG");
    std::env::set_var("ANNEX_DEVICE_AUTHORITY_CONFIG", &cfg_file);
    let res = da::current(state);
    match prev {
        Some(v) => std::env::set_var("ANNEX_DEVICE_AUTHORITY_CONFIG", v),
        None => std::env::remove_var("ANNEX_DEVICE_AUTHORITY_CONFIG"),
    }
    res.expect("install fixture device authority");
    TEST_AUTHORITY_DIRS
        .get_or_init(|| std::sync::Mutex::new(Vec::new()))
        .lock()
        .unwrap()
        .push(dir);
}


static DEFAULT_TEST_PEER_KEY: std::sync::OnceLock<Arc<ed25519_dalek::SigningKey>> = std::sync::OnceLock::new();

#[allow(dead_code)]
pub fn default_test_peer_signing_key() -> Arc<ed25519_dalek::SigningKey> {
    DEFAULT_TEST_PEER_KEY
        .get_or_init(|| {
            Arc::new(ed25519_dalek::SigningKey::generate(
                &mut rand_core_10::UnwrapErr(getrandom_04::SysRng),
            ))
        })
        .clone()
}

static PEER_REGISTRY: std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeMap<String, Vec<annex_server::device_authority_peer::PeerConfiguration>>>> = std::sync::OnceLock::new();

/// Enrolls `peer_state`'s real PQ DeviceAuthority into `local_state`'s
/// `ANNEX_DEVICE_PEER_CONFIG` with independent protected custody (floor + current).
#[allow(dead_code)]
pub fn enroll_peer_authority(local_state: &AppState, peer_state: &AppState, base_url: &str) {
    use annex_pq::custody::{create_owner_directory, create_owner_file, AtomicFile};
    use annex_server::device_authority::{self as da, PURPOSES};
    use annex_server::device_authority_peer::{Configuration, PeerConfiguration, PeerFloor};
    use sha2::{Digest, Sha256};

    ensure_test_authority(local_state);
    ensure_test_authority(peer_state);

    let local_id = annex_server::device_certificates::server_identity(local_state);
    let peer_auth = da::current(peer_state).expect("peer authority");
    let (peer_id, root_pub, root_sha, chain, head_epoch, head_digest) = peer_auth
        .with_current(|lease| {
            let head = lease.checkpoint();
            Ok((
                lease.server_identity().to_string(),
                lease.root_public_hex().to_string(),
                da::root_fingerprint(&hex::decode(lease.root_public_hex()).unwrap()),
                lease.chain().clone(),
                head.trust_epoch,
                da::checkpoint_digest(head),
            ))
        })
        .expect("read peer authority");

    let _guard = AUTHORITY_ENV_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap();

    {
        let reg = PEER_REGISTRY
            .get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
            .lock()
            .unwrap();
        if reg
            .get(&local_id)
            .is_some_and(|peers| peers.iter().any(|p| p.server_identity == peer_id && p.base_url == base_url))
        {
            return;
        }
    }

    let custody_base = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|h| std::path::PathBuf::from(h).join(".annex-test-custody"))
        .unwrap_or_else(std::env::temp_dir);
    let _ = create_owner_directory(&custody_base);
    let dir = tempfile::tempdir_in(&custody_base).expect("peer custody tempdir");
    let cfg_dir = dir.path().join("cfg");
    let floor_dir = dir.path().join("floor");
    let cur_dir = dir.path().join("current");
    for d in [&cfg_dir, &floor_dir, &cur_dir] {
        create_owner_directory(d).unwrap();
    }
    let floor_file = floor_dir.join("floor.json");
    let floor_lock = floor_dir.join("floor.lock");
    let current_file = cur_dir.join("current.json");
    let current_lock = cur_dir.join("current.lock");

    let floor = PeerFloor {
        version: 2,
        server_identity: peer_id.clone(),
        root_sha256: root_sha.clone(),
        trust_epoch: head_epoch,
        checkpoint_sha256: head_digest.clone(),
        generation: 1,
        previous_sha256: None,
        operation_sha256: hex::encode(Sha256::digest(b"annex-test-peer-enroll")),
        status: "active".to_string(),
    };
    AtomicFile::initialize(&floor_file, &floor_lock, 4 * 1024 * 1024)
        .unwrap()
        .publish(None, &serde_json::to_vec(&floor).unwrap())
        .unwrap();
    AtomicFile::initialize(&current_file, &current_lock, 4 * 1024 * 1024)
        .unwrap()
        .publish(None, &serde_json::to_vec(&chain).unwrap())
        .unwrap();

    let mut purposes: Vec<String> = PURPOSES.iter().filter(|s| **s != "annex-observe").map(|s| (*s).to_string()).collect();
    purposes.sort();
    let entry = PeerConfiguration {
        server_identity: peer_id.clone(),
        root_public_hex: root_pub,
        root_sha256: root_sha,
        minimum_epoch: head_epoch,
        current_epoch: head_epoch,
        current_checkpoint_sha256: head_digest,
        minimum_generation: 1,
        purposes,
        base_url: base_url.to_string(),
        current_file,
        current_lock,
        floor_file,
        floor_lock,
    };

    let mut reg = PEER_REGISTRY
        .get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
        .lock()
        .unwrap();
    let peers = reg.entry(local_id.clone()).or_default();
    peers.retain(|p| p.server_identity != peer_id);
    peers.push(entry);

    let cfg = Configuration {
        version: 2,
        local_server_identity: local_id,
        peers: peers.clone(),
    };
    let cfg_file = cfg_dir.join("peers.json");
    create_owner_file(&cfg_file, &serde_json::to_vec(&cfg).unwrap()).unwrap();
    std::env::set_var("ANNEX_DEVICE_PEER_CONFIG", &cfg_file);

    TEST_AUTHORITY_DIRS
        .get_or_init(|| std::sync::Mutex::new(Vec::new()))
        .lock()
        .unwrap()
        .push(dir);
}

/// Wraps a plain JSON federation request body in a real PQ v3 federation_application::Envelope
/// signed by `peer_state` for `local_state`.
#[allow(dead_code)]
pub fn wrap_federation_request(
    peer_state: &AppState,
    local_state: &AppState,
    endpoint: &str,
    body_json: &str,
) -> String {
    use annex_server::device_authority as da;
    use annex_server::federation_application::Envelope;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sha2::{Digest, Sha256};

    let now = da::now().expect("clock");
    let mut nonce_bytes = [0u8; 32];
    getrandom_04::fill(&mut nonce_bytes).unwrap();
    let body_bytes = body_json.as_bytes();
    let mut env = Envelope {
        version: 3,
        suite: "ed25519+ml-dsa87".to_string(),
        kind: "request".to_string(),
        issuer: annex_server::device_certificates::server_identity(peer_state),
        recipient: annex_server::device_certificates::server_identity(local_state),
        endpoint: endpoint.to_string(),
        nonce: hex::encode(nonce_bytes),
        issued_at: now,
        expires_at: now + 120,
        request_sha256: None,
        status: None,
        body_sha256: hex::encode(Sha256::digest(body_bytes)),
        body_bytes: body_bytes.len(),
        body_b64: STANDARD.encode(body_bytes),
        authority: String::new(),
    };
    let canonical = serde_json::json!([
        "annex-federation-application-v3", 3, env.suite, env.kind, env.issuer,
        env.recipient, env.endpoint, env.nonce, env.issued_at, env.expires_at,
        env.request_sha256, env.status, env.body_sha256, env.body_bytes
    ])
    .to_string()
    .into_bytes();
    env.authority = annex_server::federation_authority::sign(peer_state, "annex-federation", &canonical)
        .expect("sign federation envelope");
    serde_json::to_string(&env).unwrap()
}

/// Unwraps a PQ v3 federation_application::Envelope HTTP response into (inner_status, inner_body).
#[allow(dead_code)]
pub fn unwrap_federation_response(http_status: axum::http::StatusCode, raw: &[u8]) -> (u16, String) {
    use annex_server::federation_application::Envelope;
    use base64::{engine::general_purpose::STANDARD, Engine};
    if http_status != axum::http::StatusCode::OK {
        return (http_status.as_u16(), String::from_utf8_lossy(raw).into_owned());
    }
    let env: Envelope = serde_json::from_slice(raw).expect("federation response envelope");
    let body = String::from_utf8(STANDARD.decode(&env.body_b64).unwrap()).unwrap();
    (env.status.unwrap_or(200), body)
}
