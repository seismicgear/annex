//! The installed Congress worker owns this verification-only source view.
//! Its live adapter re-admits the original signed package on each request.
//! Canonical release builds keep the separate private source-custody path.
use super::custody_path;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs::{self, File, Metadata, OpenOptions}, io::Read,
    os::{fd::AsRawFd, unix::{fs::{MetadataExt, OpenOptionsExt}, process::CommandExt}},
    path::{Component, Path, PathBuf}, process::{Child, Command, Stdio}, thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

const CONFIGURATION_SCHEMA: &str = "ki.mabos.verifier-source-bootstrap.v1";
const RECEIPT_SCHEMA: &str = "ki.mabos.native-verification-source-admission.v1";
const REPOSITORY: &str = "seismicgear/MABOS-Cloud";
const VERSION: &str = "0.1.0";
const MAX_VIEW: u64 = 64 * 1024 * 1024;
const MAX_RECEIPT: u64 = 16384;
// The root adapter serializes at most four 115-second slots. Allow the full
// 460-second reply bound plus bounded Node startup/held-file hashing time.
const PROCESS_DEADLINE: Duration = Duration::from_secs(480);

fn refuse() -> ! { panic!("MABOS_VERIFICATION_SOURCE_REFUSED"); }
fn require(value: bool) { if !value { refuse(); } }
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_else(|| refuse())
}
fn exact(value: &Value, fields: &[&str]) {
    let map = value.as_object().unwrap_or_else(|| refuse());
    require(map.len() == fields.len() && fields.iter().all(|name| map.contains_key(*name)));
}
fn hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2 && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && value.bytes().any(|byte| byte != b'0')
}
fn number(value: &Value, key: &str) -> u64 {
    let number = value.get(key).and_then(Value::as_u64).unwrap_or_else(|| refuse());
    require(number > 0 && number <= 9_007_199_254_740_991); number
}
fn now() -> u64 {
    u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_else(|_| refuse()).as_millis())
        .unwrap_or_else(|_| refuse())
}
fn parse(bytes: &[u8]) -> Value { serde_json::from_slice(bytes).unwrap_or_else(|_| refuse()) }
fn absolute(value: &str) -> PathBuf {
    require(!value.is_empty() && value.len() <= 4096 && !value.chars().any(char::is_control));
    let path = PathBuf::from(value);
    require(path.is_absolute() && path.components().all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
        && path.canonicalize().unwrap_or_else(|_| refuse()) == path);
    path
}
fn outside(value: &str, source: &Path) -> PathBuf {
    let path = absolute(value); require(!path.starts_with(source)); path
}
fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino() && a.len() == b.len()
        && a.mtime() == b.mtime() && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime() && a.ctime_nsec() == b.ctime_nsec()
        && a.mode() == b.mode() && a.uid() == b.uid() && a.gid() == b.gid() && a.nlink() == b.nlink()
}
fn root_ancestors(path: &Path) {
    for ancestor in path.ancestors().skip(1) {
        let item = fs::symlink_metadata(ancestor).unwrap_or_else(|_| refuse());
        require(item.is_dir() && !item.file_type().is_symlink() && item.uid() == 0 && item.gid() == 0
            && item.mode() & 0o022 == 0);
    }
}
struct Held { path: PathBuf, file: File, metadata: Metadata, sha256: String }
impl Held {
    fn open(path: PathBuf, maximum: u64, expected: Option<&str>) -> (Self, Vec<u8>) {
        root_ancestors(&path);
        let mut file = custody_path::open_owner_custody_file(&path, false, false).unwrap_or_else(|_| refuse());
        file.try_lock_shared().unwrap_or_else(|_| refuse());
        let metadata = file.metadata().unwrap_or_else(|_| refuse());
        require(metadata.is_file() && metadata.nlink() == 1 && metadata.uid() == 0 && metadata.gid() == 0
            && metadata.mode() & 0o7022 == 0 && metadata.len() > 0 && metadata.len() <= maximum);
        let collect = maximum <= MAX_VIEW;
        let mut bytes = if collect { Vec::with_capacity(metadata.len() as usize) } else { Vec::new() };
        let mut sum = Sha256::new(); let mut buffer = [0u8; 65536]; let mut count = 0u64;
        loop {
            let read = file.read(&mut buffer).unwrap_or_else(|_| refuse()); if read == 0 { break; }
            count = count.checked_add(read as u64).unwrap_or_else(|| refuse()); require(count <= metadata.len());
            sum.update(&buffer[..read]); if collect { bytes.extend_from_slice(&buffer[..read]); }
        }
        let sha256 = format!("{:x}", sum.finalize()); require(count == metadata.len());
        if let Some(expected) = expected { require(hex(expected, 32) && expected == sha256); }
        let held = Self { path, file, metadata, sha256 }; held.current(); (held, bytes)
    }
    fn current(&self) {
        root_ancestors(&self.path);
        let named = custody_path::open_owner_custody_file(&self.path, false, false).unwrap_or_else(|_| refuse());
        require(same(&self.metadata, &self.file.metadata().unwrap_or_else(|_| refuse()))
            && same(&self.metadata, &named.metadata().unwrap_or_else(|_| refuse())));
    }
}
fn original(value: &Value, commit: &str, tree: &str) {
    exact(value, &["schema", "repository", "packageVersion", "manifestSha256", "sourceCommit", "sourceTree",
        "securityEpoch", "releaseSequence", "envelopeSha256", "policySha256"]);
    require(text(value, "schema") == "ki.rtc.native-source-admission.v1" && text(value, "repository") == REPOSITORY
        && text(value, "packageVersion") == VERSION && text(value, "sourceCommit") == commit && text(value, "sourceTree") == tree);
    for name in ["manifestSha256", "envelopeSha256", "policySha256"] { require(hex(text(value, name), 32)); }
    number(value, "securityEpoch");
    let sequence = text(value, "releaseSequence");
    require(!sequence.is_empty() && sequence.len() <= 20 && !sequence.starts_with('0')
        && sequence.bytes().all(|byte| byte.is_ascii_digit()) && sequence.parse::<u64>().is_ok());
}
fn harness(value: &Value) {
    exact(value, &["runner", "custody", "parser", "profileSha256"]);
    require(hex(text(value, "profileSha256"), 32));
    for name in ["runner", "custody", "parser"] {
        let item = value.get(name).unwrap_or_else(|| refuse()); exact(item, &["sha256", "bytes"]);
        require(hex(text(item, "sha256"), 32) && number(item, "bytes") <= MAX_VIEW);
    }
}
fn relative(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && !value.contains('\\') && !value.chars().any(char::is_control)
        && value.split('/').all(|part| !part.is_empty() && part != "." && part != ".." && part.len() <= 255)
        && value.split('/').next() != Some(".git")
}
fn view_tree(value: &Value, source: &Path) -> String {
    let files = value.get("files").and_then(Value::as_array).unwrap_or_else(|| refuse());
    require(!files.is_empty() && files.len() <= 131072);
    let mut entries = Vec::with_capacity(files.len()); let mut names = BTreeSet::new(); let mut total = 0u64;
    for file in files {
        exact(file, &["path", "type", "mode", "sha256", "size"]);
        let name = text(file, "path"); let mode = text(file, "mode"); let digest = text(file, "sha256");
        let size = file.get("size").and_then(Value::as_u64).unwrap_or_else(|| refuse());
        require(relative(name) && names.insert(name.to_owned()) && text(file, "type") == "file"
            && matches!(mode, "100644" | "100755") && hex(digest, 32) && size <= 2 * 1024 * 1024 * 1024);
        total = total.checked_add(size).unwrap_or_else(|| refuse()); require(total <= 16 * 1024 * 1024 * 1024);
        let path = source.join(name); root_ancestors(&path);
        let descriptor = custody_path::open_owner_custody_file(&path, false, false).unwrap_or_else(|_| refuse());
        let info = descriptor.metadata().unwrap_or_else(|_| refuse());
        require(info.uid() == 0 && info.gid() == 0 && info.len() == size && info.mode() & 0o7022 == 0
            && (info.mode() & 0o111 != 0) == (mode == "100755"));
        entries.push((name, mode, digest));
    }
    // Congress hashes UTF-8 path byte order, independently of locale sorting.
    entries.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut sum = Sha256::new();
    for (name, mode, digest) in entries { sum.update(format!("{mode} {digest} {name}\n").as_bytes()); }
    format!("{:x}", sum.finalize())
}
struct Running { child: Child, finished: bool }
impl Drop for Running {
    fn drop(&mut self) {
        if !self.finished {
            if let Ok(pid) = i32::try_from(self.child.id()) { unsafe { libc::kill(-pid, libc::SIGKILL); } }
            let _ = self.child.kill(); let _ = self.child.wait();
        }
    }
}

pub(super) fn admit_if_selected(configuration: &Path, source: &Path, repository: &str, version: &str) -> bool {
    // This bounded read chooses a parser only. It grants no authority; selected
    // verifier views must subsequently pass every root-owned descriptor check.
    let probe = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(configuration).unwrap_or_else(|_| refuse());
    let metadata = probe.metadata().unwrap_or_else(|_| refuse());
    require(metadata.is_file() && metadata.nlink() == 1 && metadata.len() > 0 && metadata.len() <= 65536);
    let mut bytes = Vec::new(); probe.take(65537).read_to_end(&mut bytes).unwrap_or_else(|_| refuse());
    require(bytes.len() as u64 == metadata.len()); let selected = parse(&bytes);
    if selected.get("schema").and_then(Value::as_str) != Some(CONFIGURATION_SCHEMA) { return false; }
    require(repository == REPOSITORY && version == VERSION);
    let (held_configuration, bytes) = Held::open(configuration.to_path_buf(), 16384, None);
    let config = parse(&bytes);
    exact(&config, &["schema", "repository", "packageVersion", "kind", "verificationOnly", "nodeExecutable", "nodeSha256",
        "bootstrapFile", "bootstrapSha256", "sourceDirectory", "socketPath", "requestToken", "viewFile", "viewSha256",
        "candidateCommit", "candidateGitTree", "expiresAt"]);
    let kind = text(&config, "kind"); let commit = text(&config, "candidateCommit"); let tree = text(&config, "candidateGitTree");
    let expires = number(&config, "expiresAt");
    require(text(&config, "schema") == CONFIGURATION_SCHEMA && text(&config, "repository") == REPOSITORY
        && text(&config, "packageVersion") == VERSION && config.get("verificationOnly") == Some(&Value::Bool(true))
        && matches!(kind, "candidate" | "baseline-oracle") && hex(commit, 20) && hex(tree, 20)
        && absolute(text(&config, "sourceDirectory")) == source && expires > now()
        && expires.saturating_sub(now()) <= 6 * 60 * 60 * 1000 && hex(text(&config, "requestToken"), 32));
    let socket = outside(text(&config, "socketPath"), source); root_ancestors(&socket);
    let socket_info = fs::symlink_metadata(&socket).unwrap_or_else(|_| refuse());
    use std::os::unix::fs::FileTypeExt;
    require(socket_info.file_type().is_socket() && socket_info.uid() == 0 && socket_info.gid() == 0);
    let (node, _) = Held::open(outside(text(&config, "nodeExecutable"), source), 768 * 1024 * 1024, Some(text(&config, "nodeSha256")));
    require(node.metadata.mode() & 0o111 != 0);
    let (bootstrap, _) = Held::open(outside(text(&config, "bootstrapFile"), source), 128 * 1024, Some(text(&config, "bootstrapSha256")));
    let (held_view, view_bytes) = Held::open(outside(text(&config, "viewFile"), source), MAX_VIEW, Some(text(&config, "viewSha256")));
    let view = parse(&view_bytes);
    exact(&view, &["schema", "kind", "verificationOnly", "repository", "packageVersion", "candidateCommit", "candidateGitTree",
        "candidateTreeSha256", "baselineCommit", "baselineTreeSha256", "sourceDirectory", "viewTreeSha256", "originalAdmission",
        "harness", "selectorSha256", "expiresAt", "files"]);
    require(text(&view, "schema") == "ki.mabos.verifier-source-view.v1" && view.get("verificationOnly") == Some(&Value::Bool(true)));
    for name in ["kind", "repository", "packageVersion", "sourceDirectory", "candidateCommit", "candidateGitTree", "expiresAt"] {
        require(view.get(name) == config.get(name));
    }
    for name in ["candidateTreeSha256", "baselineTreeSha256", "viewTreeSha256", "selectorSha256"] { require(hex(text(&view, name), 32)); }
    require(hex(text(&view, "baselineCommit"), 20));
    let original_admission = view.get("originalAdmission").unwrap_or_else(|| refuse()); original(original_admission, commit, tree);
    let harness_value = view.get("harness").unwrap_or_else(|| refuse()); harness(harness_value);
    let tree_sha256 = view_tree(&view, source); require(tree_sha256 == text(&view, "viewTreeSha256"));
    if kind == "candidate" { require(tree_sha256 == text(&view, "candidateTreeSha256")); }
    let source_text = source.to_str().unwrap_or_else(|| refuse());
    let mut command = Command::new(format!("/proc/self/fd/{}", node.file.as_raw_fd()));
    command.arg(&bootstrap.path).args(["--configuration", configuration.to_str().unwrap_or_else(|| refuse()),
        "--source-root", source_text, "--repository", repository, "--package-version", version]);
    command.env_clear().current_dir(bootstrap.path.parent().unwrap_or_else(|| refuse()))
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).process_group(0);
    let mut running = Running { child: command.spawn().unwrap_or_else(|_| refuse()), finished: false };
    let stdout = running.child.stdout.take().unwrap_or_else(|| refuse());
    let (send_output, receive_output) = std::sync::mpsc::sync_channel(1);
    let _reader = thread::spawn(move || {
        let mut out = Vec::new();
        let result = stdout.take(MAX_RECEIPT + 1).read_to_end(&mut out).map(|_| out);
        let _ = send_output.send(result);
    });
    let deadline = Instant::now() + PROCESS_DEADLINE;
    let status = loop {
        if Instant::now() >= deadline || now() >= expires { refuse(); }
        match running.child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            Err(_) => refuse(),
        }
    };
    require(status.success());
    // A descendant can retain the pipe after the immediate child exits. Keep
    // process-group cleanup armed until EOF arrives within both remaining
    // deadlines; joining the reader here would have no time bound.
    let remaining = deadline.saturating_duration_since(Instant::now())
        .min(Duration::from_millis(expires.saturating_sub(now())));
    require(!remaining.is_zero());
    let output = receive_output.recv_timeout(remaining).unwrap_or_else(|_| refuse())
        .unwrap_or_else(|_| refuse());
    require(!output.is_empty() && output.len() as u64 <= MAX_RECEIPT);
    running.finished = true;
    let receipt = parse(&output);
    exact(&receipt, &["schema", "verificationOnly", "kind", "repository", "packageVersion", "sourceDirectory", "viewSha256",
        "candidateCommit", "candidateGitTree", "viewTreeSha256", "originalAdmission", "harness", "expiresAt"]);
    require(text(&receipt, "schema") == RECEIPT_SCHEMA && receipt.get("verificationOnly") == Some(&Value::Bool(true)));
    for name in ["kind", "repository", "packageVersion", "sourceDirectory", "candidateCommit", "candidateGitTree", "expiresAt"] {
        require(receipt.get(name) == config.get(name));
    }
    require(text(&receipt, "viewSha256") == held_view.sha256 && text(&receipt, "viewTreeSha256") == tree_sha256
        && receipt.get("originalAdmission") == Some(original_admission) && receipt.get("harness") == Some(harness_value));
    for held in [&held_configuration, &node, &bootstrap, &held_view] { held.current(); }
    require(now() < expires);
    // Oracle provenance never impersonates the original candidate's Git tree.
    // Candidate builds still expose the unchanged canonical source identity.
    if kind == "candidate" {
        println!("cargo:rustc-env=KI_RTC_SOURCE_MANIFEST_SHA256={}", text(original_admission, "manifestSha256"));
        println!("cargo:rustc-env=KI_RTC_SOURCE_COMMIT={commit}");
    }
    println!("cargo:rustc-env=KI_MABOS_VERIFICATION_ONLY=1");
    println!("cargo:rustc-env=KI_MABOS_VERIFICATION_KIND={kind}");
    println!("cargo:rustc-env=KI_MABOS_VERIFICATION_VIEW_SHA256={}", held_view.sha256);
    println!("cargo:rustc-env=KI_MABOS_VERIFICATION_TREE_SHA256={tree_sha256}");
    println!("cargo:rustc-env=KI_MABOS_ORIGINAL_SOURCE_COMMIT={commit}");
    println!("cargo:rustc-env=KI_MABOS_ORIGINAL_SOURCE_TREE={tree}");
    println!("cargo:rustc-env=KI_MABOS_ORIGINAL_SOURCE_MANIFEST_SHA256={}", text(original_admission, "manifestSha256"));
    println!("cargo:rerun-if-env-changed=KI_RTC_SOURCE_CUSTODY");
    for path in [configuration, &held_view.path, &bootstrap.path, &node.path, source] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    true
}
