//! Startup orchestration.
//!
//! Owns the path from a parsed [`crate::config::Config`] to a bound TCP
//! listener and a fully-wired [`Router`]: opens the database pool, runs
//! migrations, restores the Merkle tree, seeds defaults on first boot,
//! loads the ZK verification keys, resolves the federation signing key,
//! constructs voice/TTS/STT services, builds [`AppState`], spawns the
//! background tasks, and finally binds the listener.
//!
//! HTTP-layer construction (CORS, body limits, security headers) lives
//! under [`crate::http`]; route assembly lives under [`crate::routes`].
//! This module does no I/O beyond what the original inline `prepare_server`
//! did.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};

use annex_identity::MerkleTree;
use annex_types::ServerPolicy;
use axum::Router;
use ed25519_dalek::SigningKey;
use rusqlite::OptionalExtension;
use thiserror::Error;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use crate::api_link_preview;
use crate::api_ws;
use crate::background;
use crate::config;
use crate::middleware::RateLimiter;
use crate::retention;
use crate::routes;
use crate::state::AppState;

/// Errors that can occur during server startup.
#[derive(Debug, Error)]
pub enum StartupError {
    /// The configured logging level filter string was invalid.
    #[error("invalid logging.level '{value}': {reason}")]
    InvalidLoggingLevel { value: String, reason: String },
    /// Failed to load configuration from file or environment.
    #[error("failed to load configuration: {0}")]
    ConfigError(#[from] config::ConfigError),
    /// Configured shared admission cannot be established; no local fallback.
    #[error("rate-limit initialization failed: {0}")]
    RateLimit(#[from] crate::shared_rate_limit::SharedRateLimitError),
    /// Failed to initialize the database connection pool.
    #[error("failed to initialize database pool: {0}")]
    DatabaseError(#[from] annex_db::PoolError),
    /// A `--migrate` run could not complete.
    #[error("migration failed: {0}")]
    MigrationFailed(String),
    /// Failed to initialize or restore the Merkle tree.
    #[error("failed to initialize merkle tree: {0}")]
    IdentityError(#[from] annex_identity::IdentityError),
    /// Failed to read a file from disk (e.g. verification key).
    #[error("failed to read verification key: {0}")]
    IoError(#[from] std::io::Error),
    /// Failed to parse the ZK verification key JSON.
    #[error("failed to parse verification key: {0}")]
    ZkError(#[from] annex_identity::zk::ZkError),
    /// Failed to get a database connection from the pool.
    #[error("failed to get database connection from pool: {0}")]
    PoolConnection(#[from] r2d2::Error),
    /// A database migration failed.
    #[error("database migration failed: {0}")]
    Migration(#[from] annex_db::MigrationError),
    /// A database query failed during initialization.
    #[error("database query failed: {0}")]
    DbQuery(#[from] rusqlite::Error),
    /// An encrypted legacy federation row could not be migrated safely.
    #[error("federation outbox migration failed: {0}")]
    FederationOutbox(String),
    /// The `ANNEX_SIGNING_KEY` environment variable was malformed.
    #[error("invalid ANNEX_SIGNING_KEY: {0}")]
    InvalidSigningKey(String),
    /// `enforce_zk_proofs` is enabled but the membership verification key is
    /// missing on disk. Refusing to start with the dummy key fallback.
    #[error(
        "ZK enforcement is enabled but the membership verification key was not found at '{path}': \
         {reason}. Refusing to start with a dummy key. \
         Provide a real key (e.g. via ANNEX_ZK_KEY_PATH or by generating one with \
         `node zk/scripts/dev-setup-groth16.js`), or set security.enforce_zk_proofs = false \
         for development."
    )]
    MissingVerificationKey { path: String, reason: String },
    /// `enforce_zk_proofs` is enabled but the file at the verification-key
    /// path is byte-identical to [`annex_identity::zk::generate_dummy_vkey`].
    /// Refusing to load a dummy verifying key in enforced mode even if it's
    /// on disk — that would silently accept every membership proof.
    #[error(
        "ZK enforcement is enabled but '{path}' contains the dummy verification key. \
         Refusing to start: a dummy vkey would accept any proof. \
         Replace the file with a real key produced by the trusted setup ceremony, \
         or set security.enforce_zk_proofs = false for development."
    )]
    DummyVerificationKey { path: String },
    /// `Config::security.enabled_zk_versions` listed a value other than the
    /// recognised set (`"v1"`, `"v2"`).
    #[error(
        "unknown ZK protocol version '{version}' in security.enabled_zk_versions \
         (recognised values: \"v1\", \"v2\")"
    )]
    UnknownZkVersion { version: String },
    /// Production refused to fall back to an ephemeral signing key after
    /// failing to persist a freshly-generated one to disk. An ephemeral
    /// key would silently invalidate every token this server has ever
    /// issued (WS sessions, voice-join tokens, federation signatures) on
    /// the next restart; under production we hard-fail instead.
    #[error(
        "ANNEX_BUILD_PROFILE=production but the signing key at '{path}' could not be \
         persisted: {reason}. Refusing to run with an ephemeral key. Either ensure the \
         data directory is writable, set ANNEX_SIGNING_KEY explicitly, or run a dev profile."
    )]
    EphemeralSigningKeyInProduction { path: String, reason: String },

    /// A signing key file exists but could not be used.
    ///
    /// Distinguished from "no key yet" on purpose, and it is the whole point
    /// of this variant. Generating a key on genuine first boot is correct;
    /// generating one because an EXISTING key is unreadable replaces the
    /// server's identity. Federation peers stop recognising it, every issued
    /// session and voice-join token becomes unverifiable, and the audit log's
    /// signature chain breaks at that boundary — all reported as a warning
    /// line in a log nobody was watching, because the server came up fine.
    ///
    /// A transient cause (a permissions change, a not-yet-mounted volume, a
    /// half-written file after a power cut) is far more likely than genuine
    /// key loss, and all of them are recoverable — but only if the server
    /// refuses to paper over them first.
    #[error(
        "the signing key at '{path}' exists but could not be used: {reason}. \
         Refusing to start: generating a replacement would give this server a NEW \
         identity, and federation peers, issued tokens and the audit log's signature \
         chain are all bound to the old one. Restore the key from backup, fix its \
         permissions, or — if the identity really is lost and a new one is intended — \
         move the file aside deliberately."
    )]
    UnusableSigningKey { path: String, reason: String },
    /// The VRP alignment model could not be loaded under a profile that
    /// requires it.
    ///
    /// The score this model produces decides Aligned / Partial / Conflict for
    /// every agent registration and every federation handshake. Falling back to
    /// the lexicon would not be a degraded mode; it would be a DIFFERENT
    /// instrument, with its own calibration, producing verdicts a peer running
    /// the pinned model cannot reproduce — and nothing at runtime would say so
    /// beyond a fingerprint mismatch in a handshake nobody reads.
    #[error(
        "the VRP alignment model at '{path}' could not be loaded: {reason}. \
         Refusing to start: this model decides which peers and agents are trusted, \
         and the lexicon fallback scores differently, so a server silently using it \
         would reach verdicts its peers cannot reproduce. Run \
         scripts/setup-embedding-model.sh, or set ANNEX_EMBEDDING_MODEL_DIR to where \
         the model is installed."
    )]
    UnusableAlignmentModel { path: String, reason: String },
    /// Production rejected an obviously-weak signing key (all-zero, all-`0xff`,
    /// or any single-byte fill). These patterns show up in test fixtures and
    /// in mis-pasted env vars; accepting one in production would compromise
    /// every voice-join HMAC and federation signature this server emits.
    #[error(
        "ANNEX_BUILD_PROFILE=production but the signing key from {origin} is a weak \
         placeholder (all-zero / all-0xff / single-byte fill). Refusing to run. Replace \
         it with a real 32-byte secret."
    )]
    WeakSigningKey { origin: String },
}

/// Native WebRTC is embedded in-process; no external sidecar startup is required.
async fn ensure_webrtc_running(
    _config: &annex_voice::WebRtcConfig,
) -> Option<tokio::process::Child> {
    None
}

/// A raw `voice_profiles` row as read from SQLite:
/// `(profile_id, name, model, model_path, config_path, speed, pitch, speaker_id)`.
type VoiceProfileRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    f32,
    f32,
    Option<u32>,
);

/// Loads operator-configured rows from the `voice_profiles` table for
/// `server_id` into the running [`annex_voice::TtsService`]. Returns the count
/// loaded. Best-effort: a malformed row is skipped with a warning rather than
/// failing startup, and a DB error returns 0. A profile is counted only after
/// its actual backend and complete configuration pass validation.
async fn load_voice_profiles(
    pool: &annex_db::DbPool,
    server_id: i64,
    tts: &annex_voice::TtsService,
) -> usize {
    use annex_types::voice::{VoiceModel, VoiceProfile};

    let pool = pool.clone();
    let rows =
        tokio::task::spawn_blocking(move || -> Vec<VoiceProfileRow> {
            let Ok(conn) = pool.get() else {
                return Vec::new();
            };
            let Ok(mut stmt) = conn.prepare(
            "SELECT profile_id, name, model, model_path, config_path, speed, pitch, speaker_id \
             FROM voice_profiles WHERE server_id = ?1",
        ) else { return Vec::new() };
            let mapped = stmt.query_map([server_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, f64>(5)? as f32,
                    row.get::<_, f64>(6)? as f32,
                    row.get::<_, Option<i64>>(7)?.map(|v| v as u32),
                ))
            });
            match mapped {
                Ok(iter) => iter.filter_map(|r| r.ok()).collect(),
                Err(_) => Vec::new(),
            }
        })
        .await
        .unwrap_or_default();

    let mut count = 0;
    for (profile_id, name, model_str, model_path, config_path, speed, pitch, speaker_id) in rows {
        let model = match model_str.to_ascii_lowercase().as_str() {
            "piper" => VoiceModel::Piper,
            "bark" => VoiceModel::Bark,
            "system" => VoiceModel::System,
            other => {
                tracing::warn!(profile = %profile_id, model = %other, "skipping voice profile with unknown model");
                continue;
            }
        };
        let profile = VoiceProfile {
            id: profile_id,
            name,
            model,
            model_path,
            config_path,
            speed,
            pitch,
            speaker_id,
        };
        if let Err(error) = tts.validate_profile(&profile).await {
            tracing::warn!(profile = %profile.id, %error, "skipping unavailable or invalid voice profile");
            continue;
        }
        tts.add_profile(profile).await;
        count += 1;
    }
    count
}

/// Loads an **optional** capability-circuit verification key.
///
/// Unlike the membership key (which is the core authentication primitive and is
/// hard-required under `enforce_zk_proofs`), the channel-eligibility,
/// link-pseudonyms, and federation-attestation circuits are opt-in capabilities.
/// A server that doesn't ship their keys should still boot — the matching
/// endpoint just returns `503 Service Unavailable`. So a **missing** key is
/// never a startup error; it disables that one feature.
///
/// Path priority: the named env var, otherwise `default_path`. Behaviour:
///   - file present & parses & (under enforcement) is not the dummy key →
///     `Some(Arc<vkey>)`.
///   - file present but parses to the dummy key under enforcement →
///     `StartupError::DummyVerificationKey` (a dummy verifies any proof, so a
///     committed/misbundled dummy must fail loudly even for an optional circuit).
///   - file missing (with OR without enforcement) → `None` plus a warning; the
///     feature is unavailable and the endpoint returns 503.
///
/// Returning `None` (rather than a dummy) is deliberate: a handler that finds
/// `None` reports "not configured" instead of silently accepting proofs against
/// a dummy key.
fn load_circuit_vkey(
    env_var: &str,
    default_path: &str,
    label: &str,
    enforce_zk_proofs: bool,
) -> Result<Option<Arc<annex_identity::zk::VerifyingKey<annex_identity::zk::Bn254>>>, StartupError>
{
    let path = std::env::var(env_var).unwrap_or_else(|_| default_path.to_string());
    match std::fs::read_to_string(&path) {
        Ok(vkey_json) => {
            let parsed = annex_identity::zk::parse_verification_key(&vkey_json)
                .map_err(StartupError::ZkError)?;
            if enforce_zk_proofs && annex_identity::zk::is_dummy_vkey(&parsed) {
                return Err(StartupError::DummyVerificationKey { path });
            }
            tracing::info!(circuit = label, path = %path, "loaded ZK circuit verification key");
            Ok(Some(Arc::new(parsed)))
        }
        Err(e) => {
            // Missing optional-circuit key: disable the feature, do NOT fail
            // startup — even under enforcement. (The core membership key IS
            // still hard-required; that check lives above this helper.)
            tracing::warn!(
                circuit = label,
                path = %path,
                error = %e,
                "ZK circuit verification key not found — this capability is disabled \
                 and its endpoint will return 503 until the key is provided (e.g. via \
                 the env override or `node zk/scripts/dev-setup-groth16.js`)."
            );
            Ok(None)
        }
    }
}

/// Initializes the tracing subscriber based on logging configuration.
///
/// Must be called exactly once per process, before any tracing macros are used.
pub fn init_tracing(logging: &config::LoggingConfig) -> Result<(), StartupError> {
    let filter =
        EnvFilter::try_new(&logging.level).map_err(|err| StartupError::InvalidLoggingLevel {
            value: logging.level.clone(),
            reason: err.to_string(),
        })?;

    if logging.json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }

    // The first thing worth knowing about a running Annex is which gates are
    // live. Logged here because it needs a subscriber, and this is the moment
    // one exists — and because the one case that matters, a release binary
    // explicitly downgraded to `dev`, is otherwise invisible.
    crate::build_profile::log_resolution();

    Ok(())
}

/// Resolve the Ed25519 signing key for federation identity.
///
/// Priority:
/// 1. `ANNEX_SIGNING_KEY` environment variable (64-char hex)
/// 2. Persistent key file at `{data_dir}/signing.key`
/// 3. Generate a new key and write it to `{data_dir}/signing.key`
///
/// Under a production profile (`ANNEX_BUILD_PROFILE=production|release`) the
/// key MUST come from one of those three paths AND be persistent: if the
/// generate-and-write step fails to flush a key to disk, this function
/// returns `StartupError::EphemeralSigningKeyInProduction`. Ephemeral keys
/// rotate on every restart, which silently invalidates every WS token,
/// voice-join token, and federation signature this server has ever issued;
/// production never wants that surprise. Dev profiles still tolerate the
/// fallback with a loud warning, matching previous behaviour.
fn resolve_signing_key(db_path: &str) -> Result<SigningKey, StartupError> {
    // `requires_artifact_provenance`, not "is production": a desktop install
    // is a shipped binary whose signing key backs WS tokens, voice-join
    // tokens and federation signatures exactly as a server's does. An
    // ephemeral or all-zero key is as wrong there as anywhere else, and the
    // desktop app was previously exempt only because the profile was two-
    // valued and making it production would have broken its CORS.
    let is_production = crate::build_profile::requires_artifact_provenance();

    // 1. Check environment variable
    if let Ok(hex_key) = std::env::var("ANNEX_SIGNING_KEY") {
        let bytes = hex::decode(&hex_key)
            .map_err(|e| StartupError::InvalidSigningKey(format!("not valid hex: {e}")))?;
        let byte_array: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
            StartupError::InvalidSigningKey(format!("expected 32 bytes, got {}", v.len()))
        })?;
        // Under production, refuse all-zero / obviously-weak keys.
        if is_production && is_weak_signing_key_bytes(&byte_array) {
            return Err(StartupError::WeakSigningKey {
                origin: "ANNEX_SIGNING_KEY environment variable".to_string(),
            });
        }
        tracing::info!("loaded signing key from ANNEX_SIGNING_KEY environment variable");
        return Ok(SigningKey::from_bytes(&byte_array));
    }

    // 2. Check persistent key file
    let data_dir = std::path::Path::new(db_path)
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let key_file = data_dir.join("signing.key");

    if key_file.exists() {
        match std::fs::read_to_string(&key_file) {
            Ok(hex_key) => {
                let hex_key = hex_key.trim();
                match hex::decode(hex_key) {
                    Ok(bytes) if bytes.len() == 32 => {
                        let byte_array: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
                            StartupError::InvalidSigningKey(format!(
                                "expected 32 bytes, got {}",
                                v.len()
                            ))
                        })?;
                        if is_production && is_weak_signing_key_bytes(&byte_array) {
                            return Err(StartupError::WeakSigningKey {
                                origin: format!("signing key file {}", key_file.display()),
                            });
                        }
                        tracing::info!(path = %key_file.display(), "loaded signing key from persistent file");
                        return Ok(SigningKey::from_bytes(&byte_array));
                    }
                    Ok(bytes) => {
                        return Err(StartupError::UnusableSigningKey {
                            path: key_file.display().to_string(),
                            reason: format!(
                                "decoded to {} bytes, expected 32 — the file is truncated or corrupt",
                                bytes.len()
                            ),
                        });
                    }
                    Err(e) => {
                        return Err(StartupError::UnusableSigningKey {
                            path: key_file.display().to_string(),
                            reason: format!("not valid hex: {e}"),
                        });
                    }
                }
            }
            Err(e) => {
                return Err(StartupError::UnusableSigningKey {
                    path: key_file.display().to_string(),
                    reason: format!("could not be read: {e}"),
                });
            }
        }
    }

    // 3. Generate a new key and persist it
    let key = SigningKey::generate(&mut rand_core_10::UnwrapErr(getrandom_04::SysRng));
    let hex_key = hex::encode(key.to_bytes());

    // Ensure the parent directory exists before writing.
    if let Err(e) = std::fs::create_dir_all(data_dir) {
        tracing::warn!(
            path = %data_dir.display(),
            error = %e,
            "could not create data directory for signing key"
        );
        if is_production {
            return Err(StartupError::EphemeralSigningKeyInProduction {
                path: key_file.display().to_string(),
                reason: format!("could not create data directory: {e}"),
            });
        }
    }

    match write_key_file_atomically(&key_file, &hex_key) {
        Ok(()) => {
            tracing::info!(path = %key_file.display(), "generated and persisted new signing key");
        }
        Err(e) => {
            if is_production {
                return Err(StartupError::EphemeralSigningKeyInProduction {
                    path: key_file.display().to_string(),
                    reason: e.to_string(),
                });
            }
            tracing::warn!(
                path = %key_file.display(),
                error = %e,
                "could not persist signing key — using ephemeral key (federation identity will change on restart)"
            );
        }
    }

    Ok(key)
}

/// Write the signing key so that a reader either sees the whole key or no file
/// at all, and never sees it through a permissive mode.
///
/// Three problems with the `fs::write` + `set_permissions` it replaces:
///
/// * **A window at 0644.** `fs::write` creates the file with the process
///   umask, and the `chmod` lands afterwards. A private key was briefly
///   world-readable every time one was generated.
/// * **The chmod result was discarded** (`let _ = ...`), so on a filesystem
///   that refuses it the key simply stayed readable and nothing said so.
/// * **It was not atomic.** A crash or a full disk mid-write leaves a
///   truncated file, which on the next boot is a key that "exists but is
///   malformed" — and that used to mean the server generated a fresh identity
///   for itself. The failure mode of the write fed directly into the failure
///   mode above it.
///
/// Create-new-with-mode, fsync, then rename: the rename is atomic within a
/// directory, so the key file is only ever absent or complete.
fn write_key_file_atomically(key_file: &std::path::Path, hex_key: &str) -> std::io::Result<()> {
    use std::io::Write;

    let tmp = key_file.with_extension("key.tmp");
    // Remove a leftover from an interrupted previous attempt; `create_new`
    // below would otherwise refuse.
    let _ = std::fs::remove_file(&tmp);

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options.open(&tmp)?;
    file.write_all(hex_key.as_bytes())?;
    // Flush to the device before the rename, so a power loss cannot leave the
    // rename durable and the contents not.
    file.sync_all()?;
    drop(file);

    // Windows access control comes from the data directory's inherited DACL.
    // Clearing the read-only attribute would not restrict who can read a key;
    // a newly created, successfully written file already needs no such change.

    std::fs::rename(&tmp, key_file)?;

    // fsync the directory so the rename itself is durable.
    #[cfg(unix)]
    if let Some(dir) = key_file.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Identify obviously-weak signing keys that must not be accepted in
/// production. The all-zero key has no entropy at all; the all-`0xff` key
/// is the canonical "I forgot to randomise" sentinel. Returns `true` if
/// the bytes look like a placeholder rather than a real key.
fn is_weak_signing_key_bytes(bytes: &[u8; 32]) -> bool {
    let first = bytes[0];
    if bytes.iter().all(|&b| b == 0) {
        return true;
    }
    if bytes.iter().all(|&b| b == 0xff) {
        return true;
    }
    // All-same-byte (e.g. test fixtures full of 0xab) — at most 256 entropy
    // bits but no kept-secret randomness; reject in production.
    bytes.iter().all(|&b| b == first)
}

/// Returns a bound [`TcpListener`] and a fully-configured [`Router`]. The
/// caller is responsible for driving `axum::serve(listener, app)`.
///
/// Tracing must be initialized before calling this function (see [`init_tracing`]).
/// Applies `ANNEX_RATE_LIMIT_*` overrides to a loaded policy, in memory.
///
/// The three rate-limit categories live in `ServerPolicy`, which is stored in
/// the database and edited through `PUT /api/admin/policy`. That endpoint
/// requires an existing moderator, so there is otherwise no way to raise the
/// limits *before* the traffic that needs them — which is exactly what a
/// container deployment, a load test, or an automated UI audit needs to do.
///
/// The value is requests per minute, matching `ServerPolicy::rate_limit`. Note
/// that `0` does not mean "unlimited" — the limiter admits a request when the
/// windowed count is `<= limit`, so `0` rejects everything in that category.
/// To effectively remove a limit, set a large number.
///
/// Unparseable values are logged and ignored rather than failing startup: a
/// typo in an optional tuning knob should not take a server down.
/// Choose and install the scorer that decides VRP alignment.
///
/// Under a profile that takes the multi-tenant gates, the pinned model is
/// mandatory: the score decides which peers and agents are trusted, the lexicon
/// fallback is a different instrument with its own calibration, and a server
/// silently using it reaches verdicts a peer running the pinned model cannot
/// reproduce. Same treatment as the dummy vkey, for the same reason.
///
/// Dev and desktop fall back and say so. A desktop server is a loopback server
/// for one person; a dev server is not making trust decisions anybody depends
/// on. Both carry `lexicon-v1` as their fingerprint, so a peer that does
/// federate with them can see what they scored with.
fn install_alignment_scorer() -> Result<(), StartupError> {
    let profile = crate::build_profile::current();
    let dir = annex_vrp::embedding::StaticEmbedder::default_dir();

    match annex_vrp::embedding::StaticEmbedder::load(&dir) {
        Ok(model) => {
            let fingerprint = model.fingerprint().clone();
            // An install failure here means something already installed a
            // scorer, which for a server means `prepare_server` ran twice in
            // one process — the integration tests do exactly that. Not fatal,
            // but it must not be silent: the second server is scoring with the
            // first one's model.
            if let Err(e) = annex_vrp::scorer::install(std::sync::Arc::new(model)) {
                tracing::warn!("{e}");
            } else {
                tracing::info!(
                    model_id = %fingerprint.model_id,
                    weights_sha256 = %&fingerprint.weights_sha256[..16],
                    "VRP alignment scorer installed"
                );
            }
            Ok(())
        }
        Err(e) if profile.requires_multi_tenant_gates() => {
            Err(StartupError::UnusableAlignmentModel {
                path: dir.display().to_string(),
                reason: e.to_string(),
            })
        }
        Err(e) => {
            tracing::warn!(
                path = %dir.display(),
                error = %e,
                profile = profile.as_str(),
                "VRP alignment model not loaded; falling back to the lexicon scorer. \
                 Its verdicts are NOT reproducible by a peer running the pinned model \
                 — the handshake carries `lexicon-v1` as this server's scorer so peers \
                 can see that. Run scripts/setup-embedding-model.sh to use the real one."
            );
            Ok(())
        }
    }
}

/// The identifier written to `servers.alignment_scorer_id`.
///
/// Model id plus the first 16 hex of the weights digest: enough that two
/// different models, or two revisions of one, never collide, and short enough
/// to read in a log line.
fn alignment_scorer_id() -> String {
    let fp = annex_vrp::scorer::active_fingerprint();
    let digest = &fp.weights_sha256[..16.min(fp.weights_sha256.len())];
    format!("{}@{}", fp.model_id, digest)
}

/// Re-score every stored alignment verdict when the instrument has changed.
///
/// `agent_registrations.alignment_status` and
/// `federation_agreements.alignment_status` are durable, and the only thing
/// that recomputes them is `PUT /api/admin/policy`. A server that upgraded to a
/// different scorer — or to the floor-normalised scale, on which the previous
/// default threshold of 0.8 was unreachable — therefore kept admitting and
/// refusing on verdicts it would no longer reach, until an operator edited the
/// policy for some unrelated reason. Nothing surfaced that; the rows simply
/// said what they had always said.
///
/// A failure here is a warning and NOT a boot refusal, and the fingerprint is
/// deliberately not recorded when it fails, so the next boot tries again.
/// Refusing to start would turn a stale-verdict problem into an outage; leaving
/// the marker unwritten is what makes the retry happen rather than the failure
/// being papered over.
async fn rescore_alignments_if_scorer_changed(state: Arc<AppState>) {
    let current = alignment_scorer_id();
    let server_id = state.server_id;

    let stored: Option<String> = {
        let Ok(conn) = state.pool.get() else {
            tracing::warn!("could not check the stored alignment scorer id: pool unavailable");
            return;
        };
        match conn.query_row(
            "SELECT alignment_scorer_id FROM servers WHERE id = ?1",
            rusqlite::params![server_id],
            |row| row.get::<_, Option<String>>(0),
        ) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "could not read alignment_scorer_id");
                return;
            }
        }
    };

    if stored.as_deref() == Some(current.as_str()) {
        return;
    }

    // A server with nothing scored yet has nothing to re-score; recording the
    // fingerprint is the whole job. This is the fresh-install path and it must
    // not pay for a sweep.
    let has_rows: bool = {
        let Ok(conn) = state.pool.get() else {
            return;
        };
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM agent_registrations WHERE server_id = ?1)              OR EXISTS(SELECT 1 FROM federation_agreements)",
            rusqlite::params![server_id],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0)
            != 0
    };

    if has_rows {
        tracing::info!(
            previous = stored.as_deref().unwrap_or("<unrecorded>"),
            current = %current,
            "alignment scorer changed; re-scoring stored agent and federation verdicts",
        );
        if let Err(e) = crate::policy::recalculate_all_alignments(state.clone()).await {
            tracing::warn!(
                error = %e,
                "re-scoring stored alignment verdicts failed; they still hold the previous \
                 scorer's answers and this will be retried on the next start",
            );
            return;
        }
    }

    let Ok(conn) = state.pool.get() else {
        return;
    };
    if let Err(e) = conn.execute(
        "UPDATE servers SET alignment_scorer_id = ?1 WHERE id = ?2",
        rusqlite::params![current, server_id],
    ) {
        tracing::warn!(error = %e, "could not record alignment_scorer_id");
    }
}

fn apply_rate_limit_env_overrides(policy: &mut ServerPolicy) {
    /// Picks the limit field an override applies to.
    type LimitField = fn(&mut ServerPolicy) -> &mut u32;

    const OVERRIDES: [(&str, LimitField); 3] = [
        ("ANNEX_RATE_LIMIT_REGISTRATION", |p| {
            &mut p.rate_limit.registration_limit
        }),
        ("ANNEX_RATE_LIMIT_VERIFICATION", |p| {
            &mut p.rate_limit.verification_limit
        }),
        ("ANNEX_RATE_LIMIT_DEFAULT", |p| {
            &mut p.rate_limit.default_limit
        }),
    ];

    for (var, field) in OVERRIDES {
        let Ok(raw) = std::env::var(var) else {
            continue;
        };
        match raw.trim().parse::<u32>() {
            Ok(value) => {
                *field(policy) = value;
                tracing::info!(env = var, value, "rate limit overridden from environment");
            }
            Err(e) => {
                tracing::warn!(
                    env = var,
                    value = %raw,
                    error = %e,
                    "ignoring unparseable rate-limit override (expected a non-negative integer)"
                );
            }
        }
    }
}

/// Everything `main.rs` needs to serve and then stop cleanly.
///
/// `prepare_server` used to return `(listener, router)`, which left the caller
/// no way to tell the background workers the process is going down — so
/// `with_graceful_shutdown` drained HTTP requests while six detached timers,
/// the federation outbox mid-delivery among them, ran until the runtime was
/// dropped out from under them.
#[derive(Debug)]
pub struct PreparedServer {
    pub listener: TcpListener,
    pub router: Router,
    /// Cancel to stop every background worker, then await `workers`.
    pub shutdown: tokio_util::sync::CancellationToken,
    /// Handles for the workers that hold external state — the ones whose
    /// abrupt death is visible to somebody else. The purely local timers are
    /// still fire-and-forget; cancelling the token stops them too, and there
    /// is nothing to wait for.
    pub workers: Vec<tokio::task::JoinHandle<()>>,
}

/// Apply database migrations and exit — a deployment boundary with an
/// explicit success signal.
///
/// The Docker entrypoint used to run the whole server under `timeout 10` and
/// treat exit code 124 as proof that migrations had succeeded. Elapsed time is
/// not a completion signal: a slow disk, a cold container or a large migration
/// looks identical to a fast one, and the only way the check could FAIL was for
/// the server to exit early — which is the one thing a healthy server does not
/// do. It also meant every deploy started, bound, served and killed a real
/// server before starting the real one.
///
/// This runs the migrations, the event-log chain backfill, and nothing else,
/// then returns. Exit 0 means applied; any other exit means it did not, and
/// the caller can stop instead of starting a server against a half-migrated
/// database.
pub async fn migrate_only(config: config::Config) -> Result<usize, StartupError> {
    let pool = annex_db::create_pool(
        &config.database.path,
        annex_db::DbRuntimeSettings {
            busy_timeout_ms: config.database.busy_timeout_ms,
            pool_max_size: config.database.pool_max_size,
        },
    )?;
    let conn = pool.get()?;
    let applied = annex_db::run_migrations(&conn)?;

    // Same repair the normal startup path performs, for the same reason: a
    // database upgraded across migration 038 has empty chain columns, and no
    // new events may be emitted against a broken chain.
    match annex_observe::backfill_event_log_chain(&conn) {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            servers = n,
            "rebuilt event-log hash chain for upgraded databases"
        ),
        Err(e) => {
            // A failure here is fatal in a migrate-only run, where the whole
            // point is a trustworthy exit code. On the normal startup path it
            // is logged and tolerated, because refusing to boot a running
            // server over a repair is worse than running with it pending.
            return Err(StartupError::MigrationFailed(format!(
                "event-log hash-chain backfill failed: {e}"
            )));
        }
    }

    tracing::info!(applied, "migrations complete");
    Ok(applied)
}

pub async fn prepare_server(config: config::Config) -> Result<PreparedServer, StartupError> {
    // Connect and exercise shared admission before creating workers/listeners.
    let rate_limiter = RateLimiter::from_config(&config.deployment).await?;
    let shutdown = tokio_util::sync::CancellationToken::new();
    let mut workers: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    // Initialize database
    let pool = annex_db::create_pool(
        &config.database.path,
        annex_db::DbRuntimeSettings {
            busy_timeout_ms: config.database.busy_timeout_ms,
            pool_max_size: config.database.pool_max_size,
        },
    )?;

    {
        let conn = pool.get()?;
        let applied = annex_db::run_migrations(&conn)?;
        if applied > 0 {
            tracing::info!(count = applied, "applied database migrations");
        }

        // Repair the event-log hash chain for databases upgraded across
        // migration 038 (which added the chain columns with empty
        // defaults for pre-existing rows). Idempotent and a no-op on
        // healthy databases; runs before the server accepts traffic so no
        // new events are emitted against a broken chain.
        match annex_observe::backfill_event_log_chain(&conn) {
            Ok(0) => {}
            Ok(n) => tracing::info!(
                servers = n,
                "rebuilt event-log hash chain for upgraded databases"
            ),
            Err(e) => tracing::error!("event-log hash-chain backfill failed: {}", e),
        }
    }

    // Start background retention task
    let retention_handle = tokio::spawn(retention::start_retention_task(
        pool.clone(),
        config.server.retention_check_interval_seconds,
        config.server.idempotency_ttl_seconds,
    ));
    tokio::spawn(async move {
        if let Err(e) = retention_handle.await {
            tracing::error!("retention background task panicked: {}", e);
        }
    });

    // Initialize Merkle Tree
    let tree = {
        let conn = pool.get()?;
        MerkleTree::restore(&conn, config.server.merkle_tree_depth)?
    };

    // Get Server ID, Policy, and persisted public URL (auto-seed if no server row exists)
    let (server_id, mut policy, db_public_url): (i64, ServerPolicy, String) = {
        let mut conn = pool.get()?;
        let existing = conn
            .query_row(
                "SELECT id, policy_json, public_url FROM servers LIMIT 1",
                [],
                |row| {
                    let id: i64 = row.get(0)?;
                    let policy_json: String = row.get(1)?;
                    let public_url: String = row.get(2)?;
                    let policy: ServerPolicy = serde_json::from_str(&policy_json).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            1,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?;
                    Ok((id, policy, public_url))
                },
            )
            .optional()?;

        match existing {
            Some(row) => {
                crate::legacy_host_identity::restore_namespace(
                    &mut conn,
                    row.0,
                    &config.server.server_slug,
                )?;
                row
            }
            None => {
                tracing::info!("no server configured — seeding default server record");
                let slug = if config.server.server_slug.is_empty() {
                    std::env::var("ANNEX_SERVER_SLUG").unwrap_or_else(|_| "default".to_string())
                } else {
                    config.server.server_slug.clone()
                };
                let label = std::env::var("ANNEX_SERVER_LABEL")
                    .unwrap_or_else(|_| "Annex Server".to_string());
                let default_policy = ServerPolicy::default();
                let policy_json = serde_json::to_string(&default_policy)
                    .expect("ServerPolicy::default() contains only primitive types and cannot fail serialization");
                conn.execute(
                    "INSERT INTO servers (slug, label, policy_json) VALUES (?1, ?2, ?3)",
                    rusqlite::params![slug, label, &policy_json],
                )?;
                let id = conn.last_insert_rowid();

                // Seed a default #general text channel so the first user has
                // somewhere to chat immediately after identity creation.
                let general_id = uuid::Uuid::new_v4().to_string();
                let channel_type_json = serde_json::to_string(&annex_types::ChannelType::Text)
                    .expect("ChannelType::Text serialization cannot fail");
                let scope_json = serde_json::to_string(&annex_types::FederationScope::Local)
                    .expect("FederationScope::Local serialization cannot fail");
                match conn.execute(
                    "INSERT INTO channels (
                        server_id, channel_id, name, channel_type, topic, federation_scope
                    ) VALUES (?1, ?2, 'General', ?3, 'Welcome to Annex!', ?4)",
                    rusqlite::params![id, general_id, channel_type_json, scope_json],
                ) {
                    Ok(_) => {
                        tracing::info!(channel_id = %general_id, "seeded default #General channel")
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to seed default channel (non-fatal)")
                    }
                }

                (id, default_policy, String::new())
            }
        }
    };

    // Rate limits are otherwise only reachable through `PUT /api/admin/policy`,
    // which needs a moderator to already exist — so an automated deployment,
    // load test or browser-driven audit has no way to raise them before the
    // traffic that needs them starts. These env overrides close that gap.
    //
    // In-memory only: they deliberately do NOT rewrite `servers.policy_json`,
    // so an operator's stored policy survives and the override disappears when
    // the variable does.
    apply_rate_limit_env_overrides(&mut policy);

    // Say plainly when the outbox will retry past the point a peer can accept.
    //
    // These two numbers are configured independently and only make sense
    // together: retries beyond the freshness window are not "less likely to
    // succeed", they cannot succeed, because the envelope's signed
    // `created_at` never moves and the live ingest endpoint rejects on age.
    {
        let fed = &config.federation;
        let usable =
            crate::background::attempts_within_freshness_window(fed.freshness_window_seconds);
        if fed.outbox_max_attempts > usable {
            tracing::warn!(
                outbox_max_attempts = fed.outbox_max_attempts,
                freshness_window_seconds = fed.freshness_window_seconds,
                usable_attempts = usable,
                "federation outbox will retry past the receiver's freshness \
                 window: attempts beyond {usable} are rejected as too old, not \
                 merely likely to fail. Lower `outbox_max_attempts` or raise \
                 `freshness_window_seconds`.",
                usable = usable,
            );
        }
    }

    // Say plainly when agent alignment is not being enforced.
    //
    // `agent_min_alignment_score` reads like a working gate, and with no
    // declared principles there is nothing to score against — an agent's
    // anchor is admitted on the strength of its prohibited actions alone.
    // That is the right behaviour for a server that has stated no values
    // (see `compare_peer_anchor_scored`), but it is not what the threshold
    // in the policy suggests is happening, so it should not be silent.
    if policy.principles.is_empty() {
        tracing::warn!(
            min_alignment_score = policy.agent_min_alignment_score,
            "server policy declares no `principles`: agent semantic alignment \
             is NOT enforced and `agent_min_alignment_score` has no effect. \
             Declare principles via PUT /api/admin/policy to turn it on."
        );
    }

    // Install the VRP alignment scorer.
    //
    // `compare_peer_anchor_scored` used to construct a `ConceptEmbedder`
    // inline, so the scorer was not a deployment choice and the pinned
    // potion-base-2M table — written, tested, digest-verified — was reachable
    // from nothing. It is a deployment choice now, and which way it goes is
    // gated on the profile for the same reason the vkey is: a server that
    // decides who to trust with an instrument its peers do not have is not
    // degraded, it is unreproducible.
    install_alignment_scorer()?;

    // Load ZK verification key.
    //
    // Priority:
    // 1. ANNEX_ZK_KEY_PATH env var (explicit path)
    // 2. Default path: zk/keys/membership_vkey.json
    //
    // Behaviour when the file is missing or invalid depends on
    // `config.security.enforce_zk_proofs`:
    //   - enforced (default): a missing OR invalid key is `StartupError`.
    //     The dummy verification key is never used in this mode.
    //   - unenforced: a missing key falls back to the dummy verification key
    //     with a loud warning. Invalid (file present but unparseable) is
    //     still `StartupError` because it signals corruption / tampering and
    //     is distinct from "no key configured yet". `generate_dummy_vkey()`
    //     remains exported for tests that explicitly construct an
    //     `AppState` with `enforce_zk_proofs = false`.
    let vkey_path = std::env::var("ANNEX_ZK_KEY_PATH")
        .unwrap_or_else(|_| "zk/keys/membership_vkey.json".to_string());
    let enforce_zk_proofs = config.security.enforce_zk_proofs;
    let membership_vkey = match std::fs::read_to_string(&vkey_path) {
        Ok(vkey_json) => {
            let parsed = annex_identity::zk::parse_verification_key(&vkey_json)
                .map_err(StartupError::ZkError)?;
            // Defence in depth: even if the file parses, refuse to start with a
            // dummy vkey under enforcement. A dummy vkey would silently accept
            // every membership proof.
            if enforce_zk_proofs && annex_identity::zk::is_dummy_vkey(&parsed) {
                return Err(StartupError::DummyVerificationKey {
                    path: vkey_path.clone(),
                });
            }
            parsed
        }
        Err(e) => {
            if enforce_zk_proofs {
                return Err(StartupError::MissingVerificationKey {
                    path: vkey_path.clone(),
                    reason: e.to_string(),
                });
            }
            tracing::warn!(
                path = %vkey_path,
                error = %e,
                "ZK verification key not found — using dummy key. \
                 IDENTITY SECURITY IS DISABLED on this server: \
                 security.enforce_zk_proofs is false, raw pseudonym auth is \
                 permitted, and the dummy key cannot verify any real proof. \
                 This must only happen in development or test runs. \
                 To restore enforcement: set security.enforce_zk_proofs = true \
                 (the default) and provide a real key (e.g. via ANNEX_ZK_KEY_PATH \
                 or `node zk/scripts/dev-setup-groth16.js`)."
            );
            annex_identity::zk::generate_dummy_vkey()
        }
    };

    // Validate and load v2 vkey if v2 is enabled.
    //
    // Recognised versions: "v1" (always implicit; matched the file loaded
    // above) and "v2" (secret-derived nullifier; loaded here only when
    // explicitly enabled by `Config::security.enabled_zk_versions`).
    //
    // Path priority for v2: ANNEX_ZK_KEY_PATH_V2 env var, otherwise
    // `zk/keys/membership_v2_vkey.json`. Same enforcement rules as v1: if
    // `enforce_zk_proofs` is true and v2 is enabled, a missing or invalid
    // v2 vkey is a hard `StartupError`. If v2 is NOT enabled, this block
    // does nothing — the server simply rejects v2 payloads at request
    // time.
    let mut v2_enabled = false;
    for ver in &config.security.enabled_zk_versions {
        match ver.as_str() {
            "v1" => {}
            "v2" => v2_enabled = true,
            other => {
                return Err(StartupError::UnknownZkVersion {
                    version: other.to_string(),
                });
            }
        }
    }
    let membership_vkey_v2 = if v2_enabled {
        let path_v2 = std::env::var("ANNEX_ZK_KEY_PATH_V2")
            .unwrap_or_else(|_| "zk/keys/membership_v2_vkey.json".to_string());
        match std::fs::read_to_string(&path_v2) {
            Ok(vkey_json) => {
                let parsed = annex_identity::zk::parse_verification_key(&vkey_json)
                    .map_err(StartupError::ZkError)?;
                // Same defence-in-depth gate as v1: refuse a dummy v2 vkey under
                // enforcement.
                if enforce_zk_proofs && annex_identity::zk::is_dummy_vkey(&parsed) {
                    return Err(StartupError::DummyVerificationKey { path: path_v2 });
                }
                Some(Arc::new(parsed))
            }
            Err(e) => {
                if enforce_zk_proofs {
                    return Err(StartupError::MissingVerificationKey {
                        path: path_v2,
                        reason: format!("(membership v2) {e}"),
                    });
                }
                tracing::warn!(
                    path = %path_v2,
                    error = %e,
                    "v2 ZK verification key not found — using dummy key for v2. \
                     IDENTITY SECURITY IS DISABLED for v2 proofs on this server. \
                     security.enforce_zk_proofs is false. \
                     To restore enforcement: set security.enforce_zk_proofs = true \
                     and provide the v2 key at ANNEX_ZK_KEY_PATH_V2 (or run \
                     `node zk/scripts/dev-setup-groth16.js`)."
                );
                Some(Arc::new(annex_identity::zk::generate_dummy_vkey()))
            }
        }
    } else {
        None
    };

    // Load the capability/linkage/federation ZK circuit verification keys
    // (AUDIT P4-ID-1). These three circuits prove, in zero knowledge:
    //   - channel-eligibility: role-gated channel access with identity hidden
    //   - link-pseudonyms:      voluntary same-identity linkage across topics
    //   - federation-attestation: a hidden member attesting in a federation ctx
    //
    // They follow the SAME enforcement contract as the membership keys: when
    // `enforce_zk_proofs` is on, a present-but-dummy key is refused; a missing
    // key is a hard `StartupError`. The default key paths sit beside the
    // membership keys and can be overridden per-circuit by env var.
    let channel_eligibility_vkey = load_circuit_vkey(
        "ANNEX_ZK_KEY_PATH_CHANNEL_ELIGIBILITY",
        "zk/keys/channel_eligibility_vkey.json",
        "channel-eligibility",
        enforce_zk_proofs,
    )?;
    let link_pseudonyms_vkey = load_circuit_vkey(
        "ANNEX_ZK_KEY_PATH_LINK_PSEUDONYMS",
        "zk/keys/link_pseudonyms_vkey.json",
        "link-pseudonyms",
        enforce_zk_proofs,
    )?;
    let federation_attestation_vkey = load_circuit_vkey(
        "ANNEX_ZK_KEY_PATH_FEDERATION_ATTESTATION",
        "zk/keys/federation_attestation_vkey.json",
        "federation-attestation",
        enforce_zk_proofs,
    )?;

    // Load or generate Signing Key.
    // Priority: (1) ANNEX_SIGNING_KEY env var, (2) persistent file on disk, (3) generate + persist.
    let signing_key = resolve_signing_key(&config.database.path)?;

    // Create broadcast channels
    let (presence_tx, _) =
        tokio::sync::broadcast::channel(config.server.presence_broadcast_capacity);
    let (observe_tx, _) = tokio::sync::broadcast::channel(256);

    // Ensure WebRTC is running (auto-starts in dev mode if needed).
    // The child handle must be kept alive for the server's lifetime; it is
    // dropped when the server shuts down.
    let _webrtc_child = ensure_webrtc_running(&config.webrtc).await;

    // Initialize Voice / TTS / STT services
    let voice_service = annex_voice::VoiceService::new(config.webrtc);

    // Tell the voice service where this server is actually reachable.
    //
    // The SFU runs in-process and its signalling rides the app's own
    // WebSocket, so the address a remote client needs for voice is simply
    // the address it is already talking to. `WebRtcConfig.url` survives from
    // when the SFU was a separate LiveKit process; nothing dials it now, but
    // `get_public_url()` still gates on it, and it defaults to
    // `ws://localhost:7880` — a loopback address, which that method blanks
    // on purpose because handing a remote client a loopback URL is useless.
    //
    // The effect was that `voice_enabled` defaults to true and voice was
    // nonetheless refused for every client except one on the host machine:
    // `ChannelService::join_voice_channel` sees an empty URL and returns
    // `VoiceNotConfigured`.
    // Setting ANNEX_PUBLIC_URL — the documented way to say where the server
    // lives — did not help, because the resolved value was only ever written
    // into AppState and the sole caller of `set_public_url` was the admin
    // route. An operator had to configure the server correctly AND then make
    // an authenticated PUT before anyone could hold a call.
    let effective_public_url = if config.server.public_url.is_empty() {
        db_public_url.clone()
    } else {
        config.server.public_url.clone()
    };
    if !effective_public_url.is_empty() {
        voice_service.set_public_url(effective_public_url.clone());
    }
    let tts_service = annex_voice::TtsService::new(
        &config.voice.tts_voices_dir,
        &config.voice.tts_binary_path,
        &config.voice.bark_binary_path,
    );
    // Provision the built-in "default" profile and load operator-configured
    // profiles from the `voice_profiles` table into the running TtsService.
    // Without this, the WS voice handler's `"default"` fallback (and any
    // operator profile) resolved to nothing and agent synthesis failed with
    // ProfileNotFound — agent voice could never produce audio (AUDIT P4-VOICE-3).
    let default_voice_model = match tts_service.provision_default_profile().await {
        Ok(model) => Some(model),
        Err(error) => {
            tracing::warn!(%error, "default speech profile unavailable; agent speech requires a validated configured profile");
            None
        }
    };
    let loaded_profiles = load_voice_profiles(&pool, server_id, &tts_service).await;
    tracing::info!(
        default_backend = ?default_voice_model,
        operator_profiles = loaded_profiles,
        "TTS voice profiles provisioned"
    );
    let stt_service =
        annex_voice::SttService::new(&config.voice.stt_model_path, &config.voice.stt_binary_path);

    // Resolve upload directory
    let upload_dir =
        std::env::var("ANNEX_UPLOAD_DIR").unwrap_or_else(|_| "data/uploads".to_string());
    if let Err(e) = std::fs::create_dir_all(&upload_dir) {
        tracing::warn!(path = %upload_dir, "failed to create upload directory: {}", e);
    } else {
        tracing::info!(path = %upload_dir, "upload directory ready");
    }

    let ws_token_secret = api_ws::derive_ws_token_secret(&signing_key);
    let voice_token_secret = annex_voice::derive_voice_token_secret(&signing_key);

    let storage_health = Arc::new(crate::storage_health::StorageHealth::new());
    let state = AppState {
        pool,
        merkle_tree: Arc::new(Mutex::new(tree)),
        membership_vkey: Arc::new(membership_vkey),
        membership_vkey_v2: membership_vkey_v2.clone(),
        channel_eligibility_vkey,
        link_pseudonyms_vkey,
        federation_attestation_vkey,
        server_id,
        signing_key: Arc::new(signing_key),
        // Config/env public_url takes precedence; fall back to DB-persisted
        // value. Resolved above as `effective_public_url` so the voice
        // service is told the same thing — the two drifting apart is what
        // made voice unreachable for remote clients on a correctly
        // configured server.
        public_url: Arc::new(RwLock::new(effective_public_url)),
        policy: Arc::new(RwLock::new(policy)),
        rate_limiter,
        connection_manager: api_ws::ConnectionManager::new(),
        presence_tx,
        voice_service: Arc::new(voice_service),
        tts_service: Arc::new(tts_service),
        stt_service: Arc::new(stt_service),
        voice_sessions: Arc::new(RwLock::new(std::collections::HashMap::new())),
        observe_tx,
        upload_dir,
        preview_cache: api_link_preview::PreviewCache::new(),
        ws_token_secret: Arc::new(ws_token_secret),
        voice_token_secret: Arc::new(voice_token_secret),
        cors_origins: config.cors.allowed_origins.clone(),
        enforce_zk_proofs: config.security.enforce_zk_proofs,
        invite_base_url: config.server.invite_base_url.clone(),
        federation_transport: Default::default(),
        federation_config: config.federation.clone(),
        storage_config: config.storage.clone(),
        storage_health,
        metrics: Default::default(),
        trusted_proxy_depth: config.deployment.trusted_proxy_depth,
        shutdown: shutdown.clone(),
    };

    // Start the relay signaling listener, if the operator opted in.
    if config.deployment.experimental_relay_transport_enabled {
        match start_relay_transport(
            Arc::new(state.clone()),
            &config.server.server_slug,
            shutdown.clone(),
        ) {
            Ok(handle) => workers.push(handle),
            Err(e) => {
                // A relay that cannot start is not a warning. The operator
                // turned this on, and the validator already made them
                // configure `ANNEX_SIGNAL_TRUSTED_PEERS` for it; carrying on
                // with federation quietly on the HTTP path is precisely the
                // "I configured this and cannot tell whether it is on" state
                // this replaced.
                return Err(e);
            }
        }
    }

    // Recover routing metadata before any worker can prune message bodies.
    // Failure is a startup error: silently skipping would retain legacy payloads.
    crate::services::federation_catchup::backfill_outbox(&state)
        .map_err(|e| StartupError::FederationOutbox(e.to_string()))?;

    // Stored alignment verdicts are only as current as the scorer that produced
    // them. Awaited rather than spawned: a peer handshake that arrives in the
    // first second of uptime must not be answered from the previous
    // instrument's rows.
    rescore_alignments_if_scorer_changed(Arc::new(state.clone())).await;

    // Start background pruning task
    let pruning_handle = tokio::spawn(background::start_pruning_task(
        Arc::new(state.clone()),
        config.server.inactivity_threshold_seconds,
    ));
    tokio::spawn(async move {
        if let Err(e) = pruning_handle.await {
            tracing::error!("pruning background task panicked: {}", e);
        }
    });

    // Start rate limiter cleanup task
    tokio::spawn(background::start_rate_limit_cleanup_task(
        state.rate_limiter.clone(),
        shutdown.clone(),
    ));

    // Start federation outbox worker (replaces the pre-hardening
    // fire-and-forget `relay_message` spawn — see migration 037 and
    // ADR-0007 / ADR-0008 for the durability rationale).
    //
    // Waited on at shutdown, unlike the purely local timers: it is the one
    // worker that can be interrupted between "marked attempted" and "sent",
    // which is a delivery a peer never receives and this server believes it
    // made.
    workers.push(tokio::spawn(background::start_federation_outbox_task(
        Arc::new(state.clone()),
    )));
    workers.push(tokio::spawn(background::start_federation_catchup_task(
        Arc::new(state.clone()),
    )));
    workers.push(tokio::spawn(
        crate::services::e2e_service::notification_worker(Arc::new(state.clone())),
    ));
    workers.push(tokio::spawn(
        crate::services::rtx_contract::start_retention_task(Arc::new(state.clone())),
    ));

    // Start SQLite maintenance worker if enabled. The worker is a no-op
    // when `storage.maintenance_enabled = false`; we still spawn it so
    // an operator can flip the flag without restarting.
    tokio::spawn(background::start_db_maintenance_task(Arc::new(
        state.clone(),
    )));

    // Start the proactive storage probe. Returns immediately when
    // `storage.max_db_bytes` is 0 (the default), so it is always safe to
    // spawn.
    tokio::spawn(background::start_storage_probe_task(
        Arc::new(state.clone()),
        std::path::PathBuf::from(&config.database.path),
    ));

    // Attachment staging and deletion obligations survive process restart.
    // Await this worker on shutdown so in-progress file finalization/cleanup
    // completes or leaves its durable intent for the next process.
    workers.push(tokio::spawn(
        crate::services::upload_service::start_upload_cleanup_task(Arc::new(state.clone())),
    ));
    workers.push(tokio::spawn(
        crate::services::federated_upload_service::start_transfer_task(Arc::new(state.clone())),
    ));
    workers.push(tokio::spawn(
        crate::services::channel_replication::start_sync_task(Arc::new(state.clone())),
    ));

    // Auto-expire silent federation agreements past their TTL
    // (`federation.agreement_ttl_days`; 0 disables). Returns immediately when
    // disabled, so it is always safe to spawn.
    tokio::spawn(background::start_federation_agreement_expiry_task(
        Arc::new(state.clone()),
    ));

    // Build application
    let router = routes::app(state);
    let addr = SocketAddr::new(config.server.host, config.server.port);

    tracing::info!(%addr, "starting annex server");

    let listener = TcpListener::bind(addr).await.map_err(|e| {
        tracing::error!(%addr, "failed to bind to address — is another process using this port?");
        StartupError::IoError(e)
    })?;

    Ok(PreparedServer {
        listener,
        router,
        shutdown,
        workers,
    })
}

/// Build a [`FederationTransport`] and start its inbound listener.
///
/// The two callbacks are where this server's half of the trust model lives.
///
/// * **Signer** — signs the canonical envelope with the server's Ed25519 key.
///   The relay verifies it and refuses unsigned traffic.
/// * **Verifier** — the check the relay *cannot* make. Under rendezvous
///   addressing an envelope carries no server slug, because the relay is not
///   permitted to learn which servers federate; all the relay can enforce is
///   "this key is on the operator's allowlist". Whether the key belongs to a
///   peer we have an active agreement with is knowable only here, against
///   `instances` and `federation_agreements`.
///
/// Both are required. Without the relay's check, anyone can fill our queue;
/// without ours, any peer the relay operator has allowlisted — including one
/// we have severed — can inject SDP into a session we never initiated.
fn start_relay_transport(
    state: Arc<AppState>,
    local_server_slug: &str,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<tokio::task::JoinHandle<()>, StartupError> {
    use annex_federation::signal::SignalClient;
    use annex_federation::transport::FederationTransport;

    let base_url = std::env::var("ANNEX_SIGNAL_BASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let signal = match base_url {
        Some(url) => SignalClient::with_base_url(url),
        None => SignalClient::new(),
    }
    .map_err(|e| {
        StartupError::ConfigError(config::ConfigError::InvalidValue {
            field: "ANNEX_SIGNAL_BASE_URL",
            reason: format!("could not build a signaling HTTP client: {e}"),
        })
    })?;

    let signing_key = state.signing_key.clone();
    let local_public_key_hex = signing_key
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();

    let verify_pool = state.pool.clone();
    let verify_server_id = state.server_id;
    let authorize: annex_federation::transport::PeerAuthorizer = Arc::new(move |peer_key| {
        let conn = verify_pool
            .get()
            .map_err(|e| format!("database unavailable while authorising peer: {e}"))?;
        match annex_federation::db::authorized_signaling_peer(&conn, verify_server_id, peer_key) {
            Ok(Some(_)) => Ok(()),
            Ok(None) => {
                Err("no active federation agreement for signaling/data-channel peer".into())
            }
            Err(error) => Err(format!("peer authorisation lookup failed: {error}")),
        }
    });
    let inbound_state = state.clone();
    let inbound_handler: annex_federation::transport::InboundHandler =
        Arc::new(move |peer_key, endpoint, body| {
            let state = inbound_state.clone();
            Box::pin(async move {
                crate::services::federation_delivery::receive(state, &peer_key, &endpoint, &body)
                    .await
            })
        });
    let transport = Arc::new(FederationTransport::new(
        local_server_slug.to_string(),
        local_public_key_hex.clone(),
        signing_key,
        signal,
        inbound_handler,
        authorize,
    ));

    tracing::info!(
        local_public_key = %&local_public_key_hex[..16],
        "starting federation relay signaling listener"
    );
    state
        .federation_transport
        .set(transport.clone())
        .map_err(|_| {
            StartupError::FederationOutbox("federation transport already installed".into())
        })?;
    Ok(transport.spawn_signal_listener(shutdown))
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn voice_profile_loading_counts_only_validated_backend_configurations() {
        let dir = tempfile::tempdir().unwrap();
        // Only configuration readiness is under test. No synthesized speech is
        // inferred from these inert, explicitly controlled provider fixtures.
        let provider = dir.path().join("configuration-provider");
        std::fs::write(&provider, b"inert configuration fixture").unwrap();
        std::fs::write(dir.path().join("model.onnx"), b"configuration fixture").unwrap();
        std::fs::write(
            dir.path().join("model.onnx.json"),
            br#"{"audio":{"sample_rate":22050},"num_speakers":1}"#,
        )
        .unwrap();
        let pool = annex_db::create_pool(":memory:", Default::default()).unwrap();
        {
            let conn = pool.get().unwrap();
            annex_db::run_migrations(&conn).unwrap();
            conn.execute("INSERT INTO servers(id,slug,label,policy_json) VALUES(1,'profiles','Profiles','{}')", []).unwrap();
            conn.execute("INSERT INTO voice_profiles(server_id,profile_id,name,model,model_path,config_path) VALUES(1,'valid','Valid','piper','model.onnx',NULL),(1,'missing','Missing','piper','absent.onnx',NULL),(1,'bad-config','Invalid configuration','piper','model.onnx','absent.json')", []).unwrap();
        }
        let tts =
            annex_voice::TtsService::new(dir.path(), &provider, dir.path().join("missing-bark"));
        assert_eq!(super::load_voice_profiles(&pool, 1, &tts).await, 1);
        assert!(tts.get_profile("valid").await.is_some());
        assert!(tts.get_profile("missing").await.is_none());
        assert!(tts.get_profile("bad-config").await.is_none());
        let unavailable = annex_voice::TtsService::new(
            dir.path(),
            dir.path().join("missing-provider"),
            dir.path().join("missing-bark"),
        );
        assert_eq!(super::load_voice_profiles(&pool, 1, &unavailable).await, 0);
        assert_eq!(unavailable.profile_count().await, 0);
    }
    use super::*;

    /// Serialises the env-var tests. `std::env::set_var` is process-global, so
    /// two of these running concurrently would see each other's values.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn with_env<T>(vars: &[(&str, Option<&str>)], f: impl FnOnce() -> T) -> T {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let saved: Vec<(String, Option<String>)> = vars
            .iter()
            .map(|(k, _)| ((*k).to_string(), std::env::var(k).ok()))
            .collect();
        for (k, v) in vars {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
        let out = f();
        for (k, v) in saved {
            match v {
                Some(val) => std::env::set_var(&k, val),
                None => std::env::remove_var(&k),
            }
        }
        out
    }

    #[test]
    fn rate_limit_overrides_are_applied_from_env() {
        let policy = with_env(
            &[
                ("ANNEX_RATE_LIMIT_REGISTRATION", Some("55")),
                ("ANNEX_RATE_LIMIT_VERIFICATION", Some("66")),
                ("ANNEX_RATE_LIMIT_DEFAULT", Some("7777")),
            ],
            || {
                let mut p = ServerPolicy::default();
                apply_rate_limit_env_overrides(&mut p);
                p
            },
        );

        assert_eq!(policy.rate_limit.registration_limit, 55);
        assert_eq!(policy.rate_limit.verification_limit, 66);
        assert_eq!(policy.rate_limit.default_limit, 7777);
    }

    #[test]
    fn rate_limit_defaults_survive_when_unset() {
        let defaults = ServerPolicy::default();
        let policy = with_env(
            &[
                ("ANNEX_RATE_LIMIT_REGISTRATION", None),
                ("ANNEX_RATE_LIMIT_VERIFICATION", None),
                ("ANNEX_RATE_LIMIT_DEFAULT", None),
            ],
            || {
                let mut p = ServerPolicy::default();
                apply_rate_limit_env_overrides(&mut p);
                p
            },
        );

        assert_eq!(policy.rate_limit, defaults.rate_limit);
    }

    #[test]
    fn unparseable_rate_limit_override_is_ignored_not_fatal() {
        // A typo in an optional tuning knob must not take the server down, and
        // must not silently reinterpret itself as some other number.
        let defaults = ServerPolicy::default();
        let policy = with_env(
            &[
                ("ANNEX_RATE_LIMIT_DEFAULT", Some("lots")),
                ("ANNEX_RATE_LIMIT_REGISTRATION", Some("-5")),
                ("ANNEX_RATE_LIMIT_VERIFICATION", None),
            ],
            || {
                let mut p = ServerPolicy::default();
                apply_rate_limit_env_overrides(&mut p);
                p
            },
        );

        assert_eq!(
            policy.rate_limit.default_limit,
            defaults.rate_limit.default_limit
        );
        assert_eq!(
            policy.rate_limit.registration_limit,
            defaults.rate_limit.registration_limit
        );
    }
}
