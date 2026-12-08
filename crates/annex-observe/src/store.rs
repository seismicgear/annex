//! Persistence operations for the public event log.
//!
//! Current writes go through [`emit_event_authorized`], which serialises the payload,
//! assigns a monotonically increasing sequence number, and inserts into
//! the `public_event_log` table in a single statement.
//!
//! Reads go through [`query_events`], which supports filtering by domain,
//! event type, entity, and time range with cursor-based pagination.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension};

use crate::error::ObserveError;
use crate::event::{EventDomain, EventPayload, PublicEvent};

/// Explicit, synchronous offline scope for legacy fixture/import operations.
/// No normal request handler enters this scope and it cannot cross an await.
pub enum LegacyEventMigration { ExplicitOffline }
thread_local! {
    static LEGACY_EVENT_MIGRATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
pub fn with_legacy_event_migration<T>(
    _mode: LegacyEventMigration, effect: impl FnOnce() -> Result<T, ObserveError>,
) -> Result<T, ObserveError> {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) { LEGACY_EVENT_MIGRATION.with(|mode| mode.set(self.0)); }
    }
    let prior = LEGACY_EVENT_MIGRATION.with(|mode| mode.replace(true));
    let _restore = Restore(prior);
    effect()
}
fn require_legacy_migration() -> Result<(), ObserveError> {
    if cfg!(test) || LEGACY_EVENT_MIGRATION.with(|mode| mode.get()) { return Ok(()); }
    Err(ObserveError::Authority("legacy event decoding or issuance requires the explicit offline migration scope".into()))
}

/// Domain-separation prefix for per-event Ed25519 signatures.
///
/// The server's signing key also signs federation envelopes (ADR-0007),
/// so the event-signature input is prefixed with this literal to make
/// the two signature domains non-interchangeable: a signature captured
/// from one context can never verify in the other.
pub const EVENT_SIGNING_DOMAIN: &str = "annex-event-v1";

/// Canonical signing input for a per-event signature (ADR-0013).
///
/// The input is the domain-separation prefix and the event's canonical
/// SHA-256 hash (see [`compute_event_hash`]), newline-delimited:
///
/// ```text
/// annex-event-v1\n<event_hash_hex>
/// ```
///
/// Signing the hash rather than the raw fields keeps the input
/// fixed-length and inherits the hash's canonical field ordering —
/// including `prev_hash`, so the signature also binds the event's
/// position in the chain. Edge cases (empty payload, very long payload,
/// non-ASCII content) are all absorbed by the hash computation, which
/// operates on the exact bytes stored in the row.
pub fn event_signing_input(event_hash: &str) -> String {
    format!("{EVENT_SIGNING_DOMAIN}\n{event_hash}")
}

/// Writes a single event to the public event log without a signature.
///
/// The caller supplies the domain, event type, entity type, entity ID,
/// and a structured payload. A monotonically increasing sequence number
/// is assigned automatically via [`next_seq`].
///
/// Production callers use [`emit_event_authorized`]. This unsigned
/// variant is restricted to the explicit offline migration scope and fixtures.
///
/// # Errors
///
/// Returns `ObserveError::Database` on SQL failure or
/// `ObserveError::Serialization` if the payload cannot be serialised.
pub fn emit_event(
    conn: &Connection,
    server_id: i64,
    domain: EventDomain,
    event_type: &str,
    entity_type: &str,
    entity_id: &str,
    payload: &EventPayload,
) -> Result<PublicEvent, ObserveError> {
    require_legacy_migration()?;
    emit_event_inner(
        conn,
        server_id,
        domain,
        event_type,
        entity_type,
        entity_id,
        payload,
        None,
        None,
    )
}

/// Writes a single event to the public event log, signed with the
/// server's Ed25519 key (ADR-0013).
///
/// The stored `event_signature` is the hex-encoded signature over
/// [`event_signing_input`] of the row's `event_hash`. Because the hash
/// covers every canonical field plus `prev_hash`, the signature attests
/// both the event's content and its position in the chain — a full
/// chain rewrite by an attacker with file access now requires the
/// server's signing key, which closes the gap the hash chain alone
/// leaves open.
///
/// # Errors
///
/// Returns `ObserveError::Database` on SQL failure or
/// `ObserveError::Serialization` if the payload cannot be serialised.
#[allow(clippy::too_many_arguments)]
pub fn emit_event_signed(
    conn: &Connection,
    server_id: i64,
    domain: EventDomain,
    event_type: &str,
    entity_type: &str,
    entity_id: &str,
    payload: &EventPayload,
    signing_key: &SigningKey,
) -> Result<PublicEvent, ObserveError> {
    require_legacy_migration()?;
    emit_event_inner(
        conn,
        server_id,
        domain,
        event_type,
        entity_type,
        entity_id,
        payload,
        Some(signing_key),
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_event_inner(
    conn: &Connection,
    server_id: i64,
    domain: EventDomain,
    event_type: &str,
    entity_type: &str,
    entity_id: &str,
    payload: &EventPayload,
    signing_key: Option<&SigningKey>,
    authority: Option<&dyn Fn(&[u8]) -> Result<String, ObserveError>>,
) -> Result<PublicEvent, ObserveError> {
    let payload_json = serde_json::to_string(payload)?;

    // Hash-chain the event log so a tampered row is detectable when
    // the log is mirrored or exported. The chain links each event to
    // its predecessor on the same server via `prev_hash`. The first
    // event's `prev_hash` is the literal "GENESIS".
    //
    // We compute prev_hash from the last-known event on the same
    // server, then INSERT under the UNIQUE(server_id, seq)
    // constraint. If a concurrent writer raced us on seq, the unique
    // constraint surfaces it as an error rather than silently
    // producing a duplicate seq with a divergent chain.
    let prev_hash: String = conn
        .query_row(
            "SELECT event_hash FROM public_event_log \
             WHERE server_id = ?1 \
             ORDER BY seq DESC LIMIT 1",
            params![server_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .unwrap_or_else(|| "GENESIS".to_string());

    // Pre-compute occurred_at so it goes into the hash. SQLite's
    // datetime('now') in the INSERT can't be fed back into the hash
    // input without a second statement, and the integrity claim
    // needs occurred_at to be hashed alongside everything else.
    let occurred_at = current_iso_timestamp();

    // Compute the next seq deterministically. The UNIQUE constraint
    // will catch a race; the previous "subquery inside INSERT" trick
    // is no longer needed because we need the seq value to compute
    // the hash.
    let seq = next_seq(conn, server_id)?;

    let event_hash = compute_event_hash(
        server_id,
        seq,
        domain.as_str(),
        event_type,
        entity_type,
        entity_id,
        &payload_json,
        &occurred_at,
        &prev_hash,
    );

    let mut event = PublicEvent {
        id: 0, server_id, domain: domain.as_str().into(), event_type: event_type.into(),
        entity_type: entity_type.into(), entity_id: entity_id.into(), seq, payload_json: payload_json.clone(),
        occurred_at: occurred_at.clone(), prev_hash: prev_hash.clone(), event_hash: event_hash.clone(),
        event_signature: None,
    };
    let event_signature = match authority {
        Some(sign) => Some(sign(&event_authority_input(&event)?)?),
        None => signing_key.map(|key| hex::encode(key.sign(event_signing_input(&event_hash).as_bytes()).to_bytes())),
    };

    let id: i64 = conn.query_row(
        "INSERT INTO public_event_log
            (server_id, domain, event_type, entity_type, entity_id, seq,
             payload_json, occurred_at, prev_hash, event_hash, event_signature)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         RETURNING id",
        params![
            server_id,
            domain.as_str(),
            event_type,
            entity_type,
            entity_id,
            seq,
            payload_json,
            occurred_at,
            prev_hash,
            event_hash,
            event_signature,
        ],
        |row| row.get::<_, i64>(0),
    )?;

    event.id = id;
    event.event_signature = event_signature;
    Ok(event)
}


pub const EVENT_AUTHORITY_DOMAIN: &str = "annex-public-event-v3";
/// Sign complete canonical row bytes, including chain position, under the native issuer's bound suite.
pub fn event_authority_input(event: &PublicEvent) -> Result<Vec<u8>, ObserveError> {
    if event.server_id < 1 || event.seq < 1 || event.seq > 9_007_199_254_740_991
        || event.payload_json.len() > 1024 * 1024 || event.entity_id.len() > 4096
        || event.domain.len() > 32 || event.event_type.len() > 128 || event.entity_type.len() > 128
        || event.occurred_at.len() > 64
        || !(event.prev_hash == "GENESIS" || event.prev_hash.len() == 64 && event.prev_hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        || event.event_hash.len() != 64 {
        return Err(ObserveError::Authority("event context exceeds its canonical bounds".into()));
    }
    let recomputed = compute_event_hash(event.server_id, event.seq, &event.domain, &event.event_type,
        &event.entity_type, &event.entity_id, &event.payload_json, &event.occurred_at, &event.prev_hash);
    if recomputed != event.event_hash {
        return Err(ObserveError::Authority("event row differs from its retained chain digest".into()));
    }
    Ok(serde_json::to_vec(&serde_json::json!([EVENT_AUTHORITY_DOMAIN, 3, event.server_id, event.seq,
        event.domain, event.event_type, event.entity_type, event.entity_id, event.payload_json,
        event.occurred_at, event.prev_hash, event.event_hash]))?)
}
/// The caller retains its independent authority guard through this write and COMMIT.
#[allow(clippy::too_many_arguments)]
pub fn emit_event_authorized(
    conn: &Connection, server_id: i64, domain: EventDomain, event_type: &str,
    entity_type: &str, entity_id: &str, payload: &EventPayload,
    sign: &dyn Fn(&[u8]) -> Result<String, ObserveError>,
) -> Result<PublicEvent, ObserveError> {
    if conn.is_autocommit() {
        let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let event = emit_event_inner(&tx, server_id, domain, event_type, entity_type, entity_id, payload, None, Some(sign))?;
        tx.commit()?; Ok(event)
    } else {
        emit_event_inner(conn, server_id, domain, event_type, entity_type, entity_id, payload, None, Some(sign))
    }
}

/// Canonical SHA-256 of an event's hashed-fields, lowercase hex.
/// Field order is fixed and newline-delimited so changing any field
/// changes the digest.
#[allow(clippy::too_many_arguments)]
pub fn compute_event_hash(
    server_id: i64,
    seq: i64,
    domain: &str,
    event_type: &str,
    entity_type: &str,
    entity_id: &str,
    payload_json: &str,
    occurred_at: &str,
    prev_hash: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let canonical = format!(
        "{server_id}\n{seq}\n{domain}\n{event_type}\n{entity_type}\n{entity_id}\n{payload_json}\n{occurred_at}\n{prev_hash}"
    );
    hasher.update(canonical.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn current_iso_timestamp() -> String {
    // SQLite's datetime('now') returns `YYYY-MM-DD HH:MM:SS` UTC; we
    // mirror that format so existing readers don't parse-fail.
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let secs_in_day = 86_400i64;
    let day = now.div_euclid(secs_in_day);
    let rem = now.rem_euclid(secs_in_day);
    let (h, rem2) = (rem / 3600, rem % 3600);
    let (m, s) = (rem2 / 60, rem2 % 60);
    // Convert day-since-epoch to YYYY-MM-DD without pulling in
    // chrono — the hash only needs determinism, not calendar
    // arithmetic, but we still want a readable string.
    // Civil-from-days algorithm (Howard Hinnant).
    let z = day + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02}")
}

/// Verify the hash chain for one server's event log. Returns the
/// index of the first row whose hash or prev_hash is inconsistent
/// with the chain, or `None` if the chain is intact.
///
/// Operators / federation peers consume this to assert "the log I am
/// looking at has not been tampered with." A `Some(seq)` return is
/// the cryptographic evidence; the operator can then narrow down
/// what happened around that sequence number.
pub fn verify_event_log_chain(
    conn: &Connection,
    server_id: i64,
) -> Result<Option<i64>, ObserveError> {
    let mut stmt = conn.prepare(
        "SELECT seq, domain, event_type, entity_type, entity_id, \
                payload_json, occurred_at, prev_hash, event_hash \
         FROM public_event_log \
         WHERE server_id = ?1 \
         ORDER BY seq ASC",
    )?;
    let mut rows = stmt.query(params![server_id])?;
    let mut expected_prev = "GENESIS".to_string();
    while let Some(row) = rows.next()? {
        let seq: i64 = row.get(0)?;
        let domain: String = row.get(1)?;
        let event_type: String = row.get(2)?;
        let entity_type: String = row.get(3)?;
        let entity_id: String = row.get(4)?;
        let payload_json: String = row.get(5)?;
        let occurred_at: String = row.get(6)?;
        let prev_hash: String = row.get(7)?;
        let event_hash: String = row.get(8)?;

        if prev_hash != expected_prev {
            return Ok(Some(seq));
        }
        let recomputed = compute_event_hash(
            server_id,
            seq,
            &domain,
            &event_type,
            &entity_type,
            &entity_id,
            &payload_json,
            &occurred_at,
            &prev_hash,
        );
        if recomputed != event_hash {
            return Ok(Some(seq));
        }
        expected_prev = event_hash;
    }
    Ok(None)
}

/// Verify the per-event Ed25519 signatures for one server's event log
/// (ADR-0013). Returns the seq of the first row whose signature is
/// present but invalid — either unparseable or failing verification
/// over [`event_signing_input`] of the row's recomputed canonical hash
/// — or `None` if every signed row verifies.
///
/// Rows with a NULL `event_signature` are skipped: they predate the
/// signing writer (or were rewritten by [`backfill_event_log_chain`],
/// which deliberately clears signatures it cannot re-attest). A caller
/// that requires full coverage should combine this with a
/// `event_signature IS NULL` count.
///
/// The signature is checked against the RECOMPUTED hash, not the stored
/// one, so a single pass catches both "fields edited, hash left stale"
/// and "fields + hash rewritten without the key". Run alongside
/// [`verify_event_log_chain`], which additionally validates the
/// prev-hash linkage.
pub fn verify_event_log_signatures(
    conn: &Connection,
    server_id: i64,
    verifying_key: &VerifyingKey,
) -> Result<Option<i64>, ObserveError> {
    require_legacy_migration()?;
    let mut stmt = conn.prepare(
        "SELECT seq, domain, event_type, entity_type, entity_id, \
                payload_json, occurred_at, prev_hash, event_signature \
         FROM public_event_log \
         WHERE server_id = ?1 \
         ORDER BY seq ASC",
    )?;
    let mut rows = stmt.query(params![server_id])?;
    while let Some(row) = rows.next()? {
        let seq: i64 = row.get(0)?;
        let signature_hex: Option<String> = row.get(8)?;
        let Some(signature_hex) = signature_hex else {
            // Pre-signing row (or backfill-rewritten row) — see doc comment.
            continue;
        };

        let domain: String = row.get(1)?;
        let event_type: String = row.get(2)?;
        let entity_type: String = row.get(3)?;
        let entity_id: String = row.get(4)?;
        let payload_json: String = row.get(5)?;
        let occurred_at: String = row.get(6)?;
        let prev_hash: String = row.get(7)?;

        let recomputed_hash = compute_event_hash(
            server_id,
            seq,
            &domain,
            &event_type,
            &entity_type,
            &entity_id,
            &payload_json,
            &occurred_at,
            &prev_hash,
        );

        let Ok(sig_bytes) = hex::decode(&signature_hex) else {
            return Ok(Some(seq));
        };
        let Ok(sig_array) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
            return Ok(Some(seq));
        };
        let signature = Signature::from_bytes(&sig_array);

        if verifying_key
            .verify(event_signing_input(&recomputed_hash).as_bytes(), &signature)
            .is_err()
        {
            return Ok(Some(seq));
        }
    }
    Ok(None)
}

/// Repairs the event-log hash chain for every server whose chain is not
/// intact from GENESIS, recomputing `prev_hash` and `event_hash` over the
/// rows in `seq` order. Returns the number of servers whose chain was
/// rewritten.
///
/// This exists because migration 038 added the hash-chain columns with
/// `DEFAULT ''`: any rows that predate the migration were left with empty
/// `event_hash`/`prev_hash`, which (a) makes [`verify_event_log_chain`]
/// report the chain as broken from the first legacy row, and (b) causes
/// the next [`emit_event`] to read an empty `event_hash` as the previous
/// link, so the live chain never recovers on its own. Running this once at
/// startup (after migrations) rebuilds the chain so the "everything is
/// auditable" guarantee holds for databases upgraded across 038, not only
/// for databases created fresh afterwards.
///
/// Idempotent: a server whose chain already verifies is skipped, so this
/// is safe to call on every boot. The rewrite is wrapped in a transaction
/// per server so a crash mid-repair cannot leave a half-rebuilt chain.
///
/// Rewritten rows have their `event_signature` cleared: the backfill
/// recomputes hashes, which invalidates any signature made over the old
/// hash, and re-signing rewritten history with the current key would
/// let a repair pass *attest* content it cannot vouch for (masking the
/// very tampering the signatures exist to expose). An auditor sees
/// backfilled rows as unsigned, which is the honest state.
///
/// # Errors
///
/// Returns `ObserveError::Database` on SQL failure.
pub fn backfill_event_log_chain(conn: &Connection) -> Result<usize, ObserveError> {
    require_legacy_migration()?;
    // Distinct servers that have any events.
    let server_ids: Vec<i64> = {
        let mut stmt =
            conn.prepare("SELECT DISTINCT server_id FROM public_event_log ORDER BY server_id")?;
        let rows = stmt.query_map([], |row| row.get::<_, i64>(0))?;
        rows.collect::<Result<Vec<_>, _>>()?
    };

    let mut repaired = 0usize;
    for server_id in server_ids {
        // Skip servers whose chain is already intact — keeps this a no-op
        // on healthy (fresh-from-038) databases.
        if verify_event_log_chain(conn, server_id)?.is_none() {
            continue;
        }

        let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        // Only migration-038 rows that have never carried chain evidence can be
        // initialized. A broken signed or previously hashed log is corruption;
        // rebuilding it would destroy the very evidence this store preserves.
        let evidence: i64 = tx.query_row(
            "SELECT COUNT(*) FROM public_event_log WHERE server_id = ?1 AND
             (COALESCE(prev_hash, '') <> '' OR COALESCE(event_hash, '') <> '' OR event_signature IS NOT NULL)",
            params![server_id], |row| row.get(0))?;
        if evidence != 0 {
            return Err(ObserveError::Authority("refusing to rewrite existing event-chain evidence".into()));
        }

        // Read the full chain in seq order, recompute, and UPDATE each row
        // atomically. The canonical fields are exactly those hashed by
        // `compute_event_hash`, so the rebuilt chain matches what a
        // fresh-from-GENESIS emit sequence would have produced.
        let rows: Vec<(i64, String, String, String, String, String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT seq, domain, event_type, entity_type, entity_id, \
                        payload_json, occurred_at \
                 FROM public_event_log WHERE server_id = ?1 ORDER BY seq ASC",
            )?;
            let mapped = stmt.query_map(params![server_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                ))
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        // IMMEDIATE. Every write transaction in this codebase takes the
        // RESERVED lock at BEGIN: a DEFERRED one reads a WAL snapshot first
        // and then has to upgrade, and if another connection committed in
        // between SQLite answers SQLITE_BUSY_SNAPSHOT immediately — the busy
        // handler is never called, so `busy_timeout` cannot help. That is
        // what made message sends fail intermittently with "database is
        // locked"; see `ws_send_immediate_tx.rs`.
        let mut prev_hash = "GENESIS".to_string();
        for (seq, domain, event_type, entity_type, entity_id, payload_json, occurred_at) in &rows {
            let event_hash = compute_event_hash(
                server_id,
                *seq,
                domain,
                event_type,
                entity_type,
                entity_id,
                payload_json,
                occurred_at,
                &prev_hash,
            );
            tx.execute(
                "UPDATE public_event_log SET prev_hash = ?1, event_hash = ?2, \
                 event_signature = NULL \
                 WHERE server_id = ?3 AND seq = ?4",
                params![prev_hash, event_hash, server_id, seq],
            )?;
            prev_hash = event_hash;
        }
        tx.commit()?;
        repaired += 1;
    }

    Ok(repaired)
}

/// Returns the next sequence number for the given server.
///
/// Sequence numbers are monotonically increasing per server and are used
/// for ordering events within a server's event stream.
///
/// # Errors
///
/// Returns `ObserveError::Database` on SQL failure.
pub fn next_seq(conn: &Connection, server_id: i64) -> Result<i64, ObserveError> {
    let max_seq: Option<i64> = conn.query_row(
        "SELECT MAX(seq) FROM public_event_log WHERE server_id = ?1",
        params![server_id],
        |row| row.get(0),
    )?;
    max_seq.unwrap_or(0).checked_add(1).filter(|seq| *seq <= 9_007_199_254_740_991)
        .ok_or_else(|| ObserveError::Authority("event sequence exhausted its canonical bound".into()))
}

/// Filter criteria for querying the public event log.
#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    /// Filter by event domain.
    pub domain: Option<EventDomain>,
    /// Filter by event type string.
    pub event_type: Option<String>,
    /// Filter by entity type string.
    pub entity_type: Option<String>,
    /// Filter by entity ID.
    pub entity_id: Option<String>,
    /// Return events that occurred at or after this ISO 8601 timestamp.
    pub since: Option<String>,
    /// Maximum number of events to return (default: 100).
    pub limit: Option<i64>,
}

/// Queries the public event log with optional filters.
///
/// Results are returned in chronological order (oldest first), bounded by
/// `filter.limit` (default 100). Use `filter.since` for cursor-based
/// pagination.
///
/// # Errors
///
/// Returns `ObserveError::Database` on SQL failure.
pub fn query_events(
    conn: &Connection, server_id: i64, filter: &EventFilter,
) -> Result<Vec<PublicEvent>, ObserveError> {
    require_legacy_migration()?;
    query_events_inner(conn, server_id, filter, false)
}

/// The normal public feed contains only the versioned post-quantum writer's
/// records. Legacy rows remain in storage for explicit migration/export.
pub fn query_events_authorized(
    conn: &Connection, server_id: i64, filter: &EventFilter,
) -> Result<Vec<PublicEvent>, ObserveError> {
    query_events_inner(conn, server_id, filter, true)
}

fn query_events_inner(
    conn: &Connection, server_id: i64, filter: &EventFilter, authorized_only: bool,
) -> Result<Vec<PublicEvent>, ObserveError> {
    // Build a parameterised query dynamically.  We collect WHERE clauses
    // and bind parameters separately so nothing is interpolated.
    let mut clauses = vec!["server_id = ?1".to_string()];
    if authorized_only { clauses.push("seq >= (SELECT MIN(seq) FROM public_event_log WHERE server_id = ?1 AND substr(event_signature, 1, 1) = '{')".into()); }
    let mut param_values: Vec<Box<dyn rusqlite::types::ToSql>> = vec![Box::new(server_id)];
    let mut idx = 2u32;

    if let Some(ref domain) = filter.domain {
        clauses.push(format!("domain = ?{idx}"));
        param_values.push(Box::new(domain.as_str().to_string()));
        idx += 1;
    }

    if let Some(ref et) = filter.event_type {
        clauses.push(format!("event_type = ?{idx}"));
        param_values.push(Box::new(et.clone()));
        idx += 1;
    }

    if let Some(ref ent_type) = filter.entity_type {
        clauses.push(format!("entity_type = ?{idx}"));
        param_values.push(Box::new(ent_type.clone()));
        idx += 1;
    }

    if let Some(ref ent_id) = filter.entity_id {
        clauses.push(format!("entity_id = ?{idx}"));
        param_values.push(Box::new(ent_id.clone()));
        idx += 1;
    }

    if let Some(ref since) = filter.since {
        clauses.push(format!("occurred_at >= ?{idx}"));
        param_values.push(Box::new(since.clone()));
        idx += 1;
    }

    let limit = filter.limit.unwrap_or(100).clamp(1, 1000);
    let where_clause = clauses.join(" AND ");
    let sql = format!(
        "SELECT id, server_id, domain, event_type, entity_type, entity_id, seq, payload_json, occurred_at, prev_hash, event_hash, event_signature
         FROM public_event_log
         WHERE {where_clause}
         ORDER BY seq ASC
         LIMIT ?{idx}"
    );

    param_values.push(Box::new(limit));

    let params_refs: Vec<&dyn rusqlite::types::ToSql> = param_values.iter().map(|p| &**p).collect();

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_refs.as_slice(), |row| {
        Ok(PublicEvent {
            id: row.get(0)?,
            server_id: row.get(1)?,
            domain: row.get(2)?,
            event_type: row.get(3)?,
            entity_type: row.get(4)?,
            entity_id: row.get(5)?,
            seq: row.get(6)?,
            payload_json: row.get(7)?,
            occurred_at: row.get(8)?,
            prev_hash: row.get(9)?, event_hash: row.get(10)?, event_signature: row.get(11)?,
        })
    })?;

    let mut events = Vec::new();
    let mut encoded_bytes = 0usize;
    for row in rows {
        let event = row?;
        if authorized_only { event_authority_input(&event)?; }
        let size = serde_json::to_vec(&event)?.len();
        if size > 2 * 1024 * 1024 { return Err(ObserveError::Authority("event exceeds its storage bound".into())); }
        if encoded_bytes + size > 16 * 1024 * 1024 { break; }
        encoded_bytes += size;
        events.push(event);
    }

    Ok(events)
}

/// Normal startup preserves all existing evidence and refuses a broken chain.
pub fn require_event_log_chains(conn: &Connection) -> Result<(), ObserveError> {
    let mut statement = conn.prepare("SELECT DISTINCT server_id FROM public_event_log ORDER BY server_id")?;
    let rows = statement.query_map([], |row| row.get::<_, i64>(0))?;
    for server in rows {
        if let Some(seq) = verify_event_log_chain(conn, server?)? {
            return Err(ObserveError::Authority(format!("event chain is inconsistent at sequence {seq}; explicit migration may initialize only never-hashed legacy rows")));
        }
    }
    Ok(())
}
