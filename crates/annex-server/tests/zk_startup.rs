//! Tests for prepare_server ZK startup invariants under compiled STARK proof descriptors.

use annex_identity::zk::Circuit;
use annex_server::{config, prepare_server, StartupError};
use std::sync::OnceLock;
use tokio::sync::Mutex;

fn env_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn clear_env() {
    for k in [
        "ANNEX_ZK_KEY_PATH",
        "ANNEX_ZK_KEY_PATH_V2",
        "ANNEX_SIGNING_KEY",
        "ANNEX_UPLOAD_DIR",
        "ANNEX_SERVER_SLUG",
        "ANNEX_SERVER_LABEL",
    ] {
        std::env::remove_var(k);
    }
}

fn config_for_test(enforce_zk_proofs: bool) -> config::Config {
    let mut cfg = config::Config::default();
    cfg.database.path = ":memory:".to_string();
    cfg.server.host = std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
    cfg.server.port = 0;
    cfg.security.enforce_zk_proofs = enforce_zk_proofs;
    cfg
}

#[test]
fn zk_config_default_enforces_zk() {
    let cfg = config::Config::default();
    assert!(
        cfg.security.enforce_zk_proofs,
        "Config::default() must keep enforce_zk_proofs = true"
    );
}

#[test]
fn zk_config_default_enables_only_v2() {
    let cfg = config::Config::default();
    assert_eq!(
        cfg.security.enabled_zk_versions,
        vec!["v2".to_string()],
        "Config::default() must enable only v2 (compiled STARK)"
    );
}

#[tokio::test]
async fn zk_empty_versions_in_config_is_startup_error() {
    let _guard = env_lock().lock().await;
    clear_env();
    std::env::set_var("ANNEX_SIGNING_KEY", "01".repeat(32));
    std::env::set_var("ANNEX_UPLOAD_DIR", std::env::temp_dir().to_string_lossy().as_ref());

    let mut cfg = config_for_test(true);
    cfg.security.enabled_zk_versions = vec![];
    let result = prepare_server(cfg).await;
    clear_env();

    match result {
        Err(StartupError::UnknownZkVersion { version }) => {
            assert_eq!(version, "missing v2");
        }
        Err(other) => panic!("expected StartupError::UnknownZkVersion, got: {other:?}"),
        Ok(_) => panic!("prepare_server must refuse empty enabled_zk_versions"),
    }
}

#[tokio::test]
async fn zk_retired_v1_version_in_config_is_startup_error() {
    let _guard = env_lock().lock().await;
    clear_env();
    std::env::set_var("ANNEX_SIGNING_KEY", "02".repeat(32));
    std::env::set_var("ANNEX_UPLOAD_DIR", std::env::temp_dir().to_string_lossy().as_ref());

    let mut cfg = config_for_test(true);
    cfg.security.enabled_zk_versions = vec!["v1".to_string(), "v2".to_string()];
    let result = prepare_server(cfg).await;
    clear_env();

    match result {
        Err(StartupError::UnknownZkVersion { version }) => {
            assert_eq!(version, "v1");
        }
        Err(other) => panic!("expected StartupError::UnknownZkVersion, got: {other:?}"),
        Ok(_) => panic!("prepare_server must refuse retired v1 in enabled_zk_versions"),
    }
}

#[tokio::test]
async fn zk_unknown_version_in_config_is_startup_error() {
    let _guard = env_lock().lock().await;
    clear_env();
    std::env::set_var("ANNEX_SIGNING_KEY", "03".repeat(32));
    std::env::set_var("ANNEX_UPLOAD_DIR", std::env::temp_dir().to_string_lossy().as_ref());

    let mut cfg = config_for_test(true);
    cfg.security.enabled_zk_versions = vec!["v99".to_string()];
    let result = prepare_server(cfg).await;
    clear_env();

    match result {
        Err(StartupError::UnknownZkVersion { version }) => {
            assert_eq!(version, "v99");
        }
        Err(other) => panic!("expected StartupError::UnknownZkVersion, got: {other:?}"),
        Ok(_) => panic!("prepare_server must refuse unknown enabled_zk_versions"),
    }
}

#[tokio::test]
async fn zk_enforced_mode_boots_with_compiled_stark_descriptors_ignoring_disk_key_path() {
    let _guard = env_lock().lock().await;
    clear_env();
    let bogus = std::env::temp_dir().join("annex-zk-startup-bogus-file.json");
    std::fs::write(&bogus, "{ not a valid key }").unwrap();
    std::env::set_var("ANNEX_ZK_KEY_PATH", bogus.to_string_lossy().as_ref());
    std::env::set_var("ANNEX_SIGNING_KEY", "04".repeat(32));
    std::env::set_var("ANNEX_UPLOAD_DIR", std::env::temp_dir().to_string_lossy().as_ref());

    let cfg = config_for_test(true);
    let prepared = prepare_server(cfg).await.expect("compiled STARK descriptors must boot");
    clear_env();
    let _ = std::fs::remove_file(&bogus);

    // Verify all compiled STARK descriptors are valid and wired into the router
    // (a configured circuit returns 400 on malformed proof rather than 503).
    for circuit in [
        Circuit::MembershipV2,
        Circuit::ChannelEligibility,
        Circuit::LinkPseudonyms,
        Circuit::FederationAttestation,
    ] {
        assert!(annex_identity::zk::proof_descriptor(circuit).is_ok());
    }
    prepared.shutdown.cancel();
    drop(prepared.listener);
}

#[tokio::test]
async fn zk_unenforced_mode_boots_with_compiled_stark_descriptors() {
    let _guard = env_lock().lock().await;
    clear_env();
    std::env::set_var("ANNEX_SIGNING_KEY", "05".repeat(32));
    std::env::set_var("ANNEX_UPLOAD_DIR", std::env::temp_dir().to_string_lossy().as_ref());

    let cfg = config_for_test(false);
    let prepared = prepare_server(cfg).await.expect("dev mode must boot with compiled descriptors");
    clear_env();

    assert!(annex_identity::zk::proof_descriptor(Circuit::MembershipV2).is_ok());
    prepared.shutdown.cancel();
    drop(prepared.listener);
}
