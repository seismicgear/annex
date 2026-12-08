//! Inflate the admitted, repository-owned native provider without network IO.
#[path = "../tools/release/custody_path.rs"]
mod custody_path;

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

const ARCHIVE_BYTES: u64 = 75_433_454;
const ARCHIVE_SHA256: &str = "57951d43dec3d3bf77ebb6bffbc32e911c0bb6b044f7394a6c6749dd61920ef1";
const ARCHIVE_ROOT: &str = "boringssl-9c0e2c3d9b4a4ba34906f49a611514e32a2a422b";
const MAX_EXPANDED_BYTES: u64 = 300 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 10_000;

const PARTS: &[(&str, u64, &str)] = &[
    ("source.tar.gz.part-0", 8000001, "a862874d8054c984cb38ff2f79435d770d85fea17d2cead8f178d06008fcb2b7"),
    ("source.tar.gz.part-1", 8000001, "c66a3db052382e22dc39e94ba9e5791009d7b2838e66124a8a778650698a1179"),
    ("source.tar.gz.part-2", 8000001, "42c1711156f778424098bec94a08e9fee5cd20822ee989aaaa5fedbac2cc788e"),
    ("source.tar.gz.part-3", 8000001, "93100563cffb90b2df033c134928144589d6bff729872b3196d93d567211b3f3"),
    ("source.tar.gz.part-4", 8000001, "1a84f0d2d9f6079cedafa9f93e4bb02a31ccda65fe7b0adb7b6e3be538572b48"),
    ("source.tar.gz.part-5", 8000001, "db92b0ddbac11869f8c159cb6c80f32ab748132dfcf9987d0fa4cabd85301989"),
    ("source.tar.gz.part-6", 8000001, "43b83744e3401d1f2c55e168c207980ec6500a347202247f7bd231f485ae1521"),
    ("source.tar.gz.part-7", 8000001, "e1b9fa7bd9b79fc544fc9184d6a5d4971a8eb7b9726cf8abee542006b650302a"),
    ("source.tar.gz.part-8", 8000001, "a8a31866cd4d79b9160365948cc88b8a31ce0a659cd46c0a9c5e562c536beea1"),
    ("source.tar.gz.part-9", 3433445, "c7e79da3a9a29ff4fab883d5550ead52318f3d324eec8d55471085b6719fa647"),
];


pub struct OwnedProvider {
    _directory: tempfile::TempDir,
    source: PathBuf,
}

impl OwnedProvider {
    pub fn path(&self) -> &Path { &self.source }
}

fn rejected(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn materialize(crate_root: &Path, out_dir: &Path) -> io::Result<OwnedProvider> {
    let directory = tempfile::Builder::new().prefix("ki-rtc-provider-").tempdir_in(out_dir)?;
    let archive_path = directory.path().join("source.tar.gz");
    let mut archive_file = OpenOptions::new().write(true).create_new(true).open(&archive_path)?;
    let mut full_digest = Sha256::new();
    let mut archive_bytes = 0u64;
    for (name, expected_bytes, expected_digest) in PARTS {
        let filename = crate_root.join("vendor/boringssl-source").join(name);
        let mut input = custody_path::open_owner_custody_file(&filename, false, false)
            .map_err(|_| rejected("RTC provider source custody was refused"))?;
        input.try_lock_shared().map_err(|_| rejected("RTC provider source is being replaced"))?;
        let before = input.metadata()?;
        if !before.is_file() || before.len() != *expected_bytes {
            return Err(rejected("RTC provider source part has an invalid length"));
        }
        let mut digest = Sha256::new();
        let mut count = 0u64;
        let mut buffer = [0u8; 65536];
        loop {
            let length = input.read(&mut buffer)?;
            if length == 0 { break; }
            count += length as u64;
            archive_bytes += length as u64;
            if count > *expected_bytes || archive_bytes > ARCHIVE_BYTES {
                return Err(rejected("RTC provider source exceeds its bound"));
            }
            digest.update(&buffer[..length]);
            full_digest.update(&buffer[..length]);
            archive_file.write_all(&buffer[..length])?;
        }
        let after = input.metadata()?;
        if count != *expected_bytes || format!("{:x}", digest.finalize()) != *expected_digest
            || before.len() != after.len() || before.modified().ok() != after.modified().ok()
        {
            return Err(rejected("RTC provider source part differs from its immutable pin"));
        }
    }
    if archive_bytes != ARCHIVE_BYTES || format!("{:x}", full_digest.finalize()) != ARCHIVE_SHA256 {
        return Err(rejected("RTC provider archive differs from its immutable source revision"));
    }
    archive_file.sync_all()?;
    drop(archive_file);
    let source = directory.path().join("source");
    fs::create_dir(&source)?;
    let mut archive = tar::Archive::new(GzDecoder::new(File::open(&archive_path)?));
    let mut expanded = 0u64;
    for (index, entry) in archive.entries()?.enumerate() {
        if index >= MAX_ENTRIES { return Err(rejected("RTC provider archive has too many entries")); }
        let mut entry = entry?;
        let kind = entry.header().entry_type();
        // PAX headers carry archive metadata, never compiler source paths.
        if matches!(kind.as_byte(), b'g' | b'x') {
            if entry.size() > 65536 { return Err(rejected("RTC provider archive metadata exceeds its bound")); }
            continue;
        }
        if !kind.is_file() && !kind.is_dir() {
            return Err(rejected("RTC provider archive must contain ordinary source files"));
        }
        let archive_name = entry.path()?.into_owned();
        let mut components = archive_name.components();
        if components.next() != Some(Component::Normal(std::ffi::OsStr::new(ARCHIVE_ROOT))) {
            return Err(rejected("RTC provider archive has the wrong source root"));
        }
        let mut relative = PathBuf::new();
        for component in components {
            let Component::Normal(name) = component else {
                return Err(rejected("RTC provider archive has a noncanonical path"));
            };
            let text = name.to_str().ok_or_else(|| rejected("RTC provider source path is not UTF-8"))?;
            if text.is_empty() || text.chars().any(|character| matches!(character, '\\' | ':' | '\0')) {
                return Err(rejected("RTC provider source path is not portable"));
            }
            relative.push(name);
        }
        if relative.as_os_str().is_empty() {
            if !kind.is_dir() { return Err(rejected("RTC provider source root must be a directory")); }
            continue;
        }
        let destination = source.join(relative);
        if kind.is_dir() { fs::create_dir_all(&destination)?; continue; }
        let expected = entry.size();
        expanded = expanded.checked_add(expected).ok_or_else(|| rejected("RTC provider size overflow"))?;
        if expected > MAX_FILE_BYTES || expanded > MAX_EXPANDED_BYTES {
            return Err(rejected("RTC provider expanded source exceeds its bound"));
        }
        fs::create_dir_all(destination.parent().ok_or_else(|| rejected("RTC provider file has no parent"))?)?;
        let mut output = OpenOptions::new().write(true).create_new(true).open(&destination)?;
        if io::copy(&mut (&mut entry).take(MAX_FILE_BYTES + 1), &mut output)? != expected {
            return Err(rejected("RTC provider source file is truncated"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let executable = entry.header().mode()? & 0o111 != 0;
            output.set_permissions(fs::Permissions::from_mode(if executable { 0o700 } else { 0o600 }))?;
        }
    }
    drop(archive);
    fs::remove_file(archive_path)?;
    Ok(OwnedProvider { _directory: directory, source })
}
