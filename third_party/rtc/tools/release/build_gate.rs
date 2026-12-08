//! Source admission runs before any native compiler is started. Its verifier,
//! Node provider, root store and retained minimum head are independently owned.

#[path = "custody_path.rs"]
mod custody_path;

#[cfg(target_os = "linux")]
#[path = "verifier_source_gate.rs"]
mod verifier_source_gate;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::env;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::sync::mpsc;
use std::time::{Duration, Instant};

const MAX_CONFIGURATION: u64 = 65536;
const MAX_BOOTSTRAP: u64 = 128 * 1024;
const MAX_NODE: u64 = 768 * 1024 * 1024;
const MAX_RECEIPT: u64 = 8192;

fn refused() -> ! {
    panic!("RTC_SOURCE_ADMISSION_REFUSED: an independent source-release custody configuration is required");
}

fn string<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_else(|| refused())
}

fn sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn read_limited(file: &mut File, maximum: u64) -> Vec<u8> {
    let before = file.metadata().unwrap_or_else(|_| refused());
    if !before.is_file() || before.len() == 0 || before.len() > maximum { refused(); }
    let mut value = Vec::with_capacity(before.len() as usize);
    file.take(maximum + 1).read_to_end(&mut value).unwrap_or_else(|_| refused());
    if value.len() as u64 != before.len() { refused(); }
    value
}

fn retained_file(path: &Path, maximum: u64, expected: &str) -> File {
    if !sha256(expected) { refused(); }
    let mut file = custody_path::open_owner_custody_file(path, false, true).unwrap_or_else(|_| refused());
    file.try_lock_shared().unwrap_or_else(|_| refused());
    let before = file.metadata().unwrap_or_else(|_| refused());
    if !before.is_file() || before.len() == 0 || before.len() > maximum { refused(); }
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut count = 0u64;
    loop {
        let length = file.read(&mut buffer).unwrap_or_else(|_| refused());
        if length == 0 { break; }
        count = count.checked_add(length as u64).unwrap_or_else(|| refused());
        if count > before.len() { refused(); }
        digest.update(&buffer[..length]);
    }
    let after = file.metadata().unwrap_or_else(|_| refused());
    if count != before.len() || after.len() != before.len() || before.modified().ok() != after.modified().ok() ||
        format!("{:x}", digest.finalize()) != expected { refused(); }
    file
}

fn real_path(path: &Path) -> PathBuf {
    let resolved = path.canonicalize().unwrap_or_else(|_| refused());
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let mut components = resolved.components();
        let Some(Component::Prefix(prefix)) = components.next() else { refused(); };
        let drive = match prefix.kind() {
            Prefix::VerbatimDisk(drive) | Prefix::Disk(drive) => drive,
            _ => refused(),
        };
        if components.next() != Some(Component::RootDir) { refused(); }
        let mut ordinary = PathBuf::from(format!("{}:\\", drive as char));
        for component in components {
            let Component::Normal(name) = component else { refused(); };
            ordinary.push(name);
        }
        ordinary
    }
    #[cfg(not(windows))]
    { resolved }
}

fn owned_path(value: &str, source: &Path) -> PathBuf {
    let path = PathBuf::from(value);
    if !path.is_absolute() || path.starts_with(source) || real_path(&path) != path { refused(); }
    path
}

/// No environment boolean, unsigned marker or candidate-supplied root can admit
/// this build. The configured, owner-held verifier executes on every build-script
/// run and checks the complete immutable source and current authority state.
pub fn admit_source(source: &Path, repository: &str) {
    if !matches!(repository, "seismicgear/rtc" | "seismicgear/webrtc") { refused(); }
    let package_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| refused());
    admit_source_version(source, repository, &package_version);
}

/// The consumer release signs annex's complete immutable source tree, including
/// both ordinary media copies, the workspace lock, and the owned native archives.
/// Its issuer and retained floor are independent of the canonical fork issuers.
pub fn admit_annex_source(source: &Path) {
    let source = real_path(source);
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap_or_else(|| refused()));
    if real_path(&output).starts_with(&source) { refused(); }
    admit_source_version(&source, "seismicgear/annex", "0.1.3");
}

fn admit_source_version(source: &Path, repository: &str, package_version: &str) {
    let source = real_path(source);
    let configuration_text = env::var("KI_RTC_SOURCE_CUSTODY").unwrap_or_else(|_| refused());
    let configuration_path = owned_path(&configuration_text, &source);
    #[cfg(target_os = "linux")]
    if verifier_source_gate::admit_if_selected(&configuration_path, &source, repository, package_version) {
        return;
    }
    let mut configuration_file = custody_path::open_owner_custody_file(&configuration_path, false, true).unwrap_or_else(|_| refused());
    configuration_file.try_lock_shared().unwrap_or_else(|_| refused());
    let configuration: Value = serde_json::from_slice(&read_limited(&mut configuration_file, MAX_CONFIGURATION)).unwrap_or_else(|_| refused());
    if string(&configuration, "schema") != "ki.rtc.source-bootstrap.v1" { refused(); }
    let node = owned_path(string(&configuration, "nodeExecutable"), &source);
    let bootstrap = owned_path(string(&configuration, "bootstrapFile"), &source);
    let _held_node = retained_file(&node, MAX_NODE, string(&configuration, "nodeSha256"));
    let _held_bootstrap = retained_file(&bootstrap, MAX_BOOTSTRAP, string(&configuration, "bootstrapSha256"));
    let source_text = source.to_str().unwrap_or_else(|| refused());
    let admissions = configuration.get("admissions").and_then(Value::as_array).unwrap_or_else(|| refused());
    if admissions.is_empty() || admissions.len() > 4 { refused(); }
    let matching: Vec<_> = admissions.iter().filter(|entry| {
        entry.get("repository").and_then(Value::as_str) == Some(repository)
            && entry.get("packageVersion").and_then(Value::as_str) == Some(package_version)
            && entry.get("sourceDirectory").and_then(Value::as_str) == Some(source_text)
    }).collect();
    if matching.len() != 1 { refused(); }
    let selected = matching[0];
    let expected_manifest = string(selected, "manifestSha256");
    if !sha256(expected_manifest) { refused(); }
    let mut command = Command::new(&node);
    command.arg(&bootstrap).args(["--configuration", &configuration_text, "--source-root", source_text,
        "--repository", repository, "--package-version", package_version]);
    command.env_clear().current_dir(bootstrap.parent().unwrap_or_else(|| refused()));
    // No Node loaders, OpenSSL modules, proxy variables, or dynamic-loader
    // injection are inherited. Only host path conventions needed by OS APIs.
    for name in ["SystemRoot", "WINDIR", "HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP"] {
        if let Some(value) = env::var_os(name) { command.env(name, value); }
    }
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); }
    }
    let mut child = Running(command.spawn().unwrap_or_else(|_| refused()));
    let stdout = child.0.stdout.take().unwrap_or_else(|| refused());
    let (send, receive) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut output = Vec::new();
        let result = stdout.take(MAX_RECEIPT + 1).read_to_end(&mut output)
            .map(|_| output).map_err(|_| ());
        let _ = send.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        match child.0.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            _ => refused(),
        }
    };
    if !status.success() { refused(); }
    let remaining = deadline.checked_duration_since(Instant::now()).unwrap_or_else(|| refused());
    let output = receive.recv_timeout(remaining).unwrap_or_else(|_| refused()).unwrap_or_else(|_| refused());
    if output.is_empty() || output.len() as u64 > MAX_RECEIPT { refused(); }
    let receipt: Value = serde_json::from_slice(&output).unwrap_or_else(|_| refused());
    if string(&receipt, "schema") != "ki.rtc.native-source-admission.v1" || string(&receipt, "repository") != repository ||
        string(&receipt, "packageVersion") != package_version || string(&receipt, "manifestSha256") != expected_manifest { refused(); }
    // Public provenance only. These values never substitute for runtime peer
    // authentication or independent release admission at the consumer.
    println!("cargo:rustc-env=KI_RTC_SOURCE_MANIFEST_SHA256={expected_manifest}");
    println!("cargo:rustc-env=KI_RTC_SOURCE_COMMIT={}", string(&receipt, "sourceCommit"));
    println!("cargo:rerun-if-env-changed=KI_RTC_SOURCE_CUSTODY");
    println!("cargo:rerun-if-changed={}", configuration_path.display());
    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed={}", string(selected, "authorityDirectory"));
    println!("cargo:rerun-if-changed={}", string(selected, "releaseDirectory"));
}

