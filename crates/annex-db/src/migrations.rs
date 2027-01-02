//! Embedded SQL migration runner.
//!
//! Migrations are SQL files embedded at compile time. They run sequentially
//! on startup, tracked by the `_annex_migrations` table. Each migration
//! runs exactly once â€” if it has already been applied, it is skipped.

use rusqlite::Connection;
use thiserror::Error;

#[cfg(test)]
#[path = "graph_membership_tests.rs"]
mod graph_membership_tests;

/// A single embedded migration.
struct Migration {
    name: &'static str,
    sql: &'static str,
}

/// All migrations in order. New migrations are appended here.
const MIGRATIONS: &[Migration] = &[
    Migration {
        name: "000_init",
        sql: include_str!("migrations/000_init.sql"),
    },
    Migration {
        name: "001_identity",
        sql: include_str!("migrations/001_identity.sql"),
    },
    Migration {
        name: "002_nullifiers",
        sql: include_str!("migrations/002_nullifiers.sql"),
    },
    Migration {
        name: "003_vrp_registry",
        sql: include_str!("migrations/003_vrp_registry.sql"),
    },
    Migration {
        name: "004_platform_identity",
        sql: include_str!("migrations/004_platform_identity.sql"),
    },
    Migration {
        name: "005_servers",
        sql: include_str!("migrations/005_servers.sql"),
    },
    Migration {
        name: "006_server_policy_versions",
        sql: include_str!("migrations/006_server_policy_versions.sql"),
    },
    Migration {
        name: "007_vrp_handshake_log",
        sql: include_str!("migrations/007_vrp_handshake_log.sql"),
    },
    Migration {
        name: "008_agent_registrations",
        sql: include_str!("migrations/008_agent_registrations.sql"),
    },
    Migration {
        name: "009_channels",
        sql: include_str!("migrations/009_channels.sql"),
    },
    Migration {
        name: "010_messages",
        sql: include_str!("migrations/010_messages.sql"),
    },
    Migration {
        name: "011_channel_members",
        sql: include_str!("migrations/011_channel_members.sql"),
    },
    Migration {
        name: "012_graph_nodes",
        sql: include_str!("migrations/012_graph_nodes.sql"),
    },
    Migration {
        name: "013_graph_edges",
        sql: include_str!("migrations/013_graph_edges.sql"),
    },
    Migration {
        name: "014_add_anchor_to_agent_registrations",
        sql: include_str!("migrations/014_add_anchor_to_agent_registrations.sql"),
    },
    Migration {
        name: "015_voice_profiles",
        sql: include_str!("migrations/015_voice_profiles.sql"),
    },
    Migration {
        name: "016_instances",
        sql: include_str!("migrations/016_instances.sql"),
    },
    Migration {
        name: "017_federation_agreements",
        sql: include_str!("migrations/017_federation_agreements.sql"),
    },
    Migration {
        name: "018_federated_identities",
        sql: include_str!("migrations/018_federated_identities.sql"),
    },
    Migration {
        name: "019_add_remote_handshake_to_federation_agreements",
        sql: include_str!("migrations/019_add_remote_handshake_to_federation_agreements.sql"),
    },
    Migration {
        name: "020_rtx_tables",
        sql: include_str!("migrations/020_rtx_tables.sql"),
    },
    Migration {
        name: "021_rtx_provenance",
        sql: include_str!("migrations/021_rtx_provenance.sql"),
    },
    Migration {
        name: "022_public_event_log",
        sql: include_str!("migrations/022_public_event_log.sql"),
    },
    Migration {
        name: "023_production_indexes",
        sql: include_str!("migrations/023_production_indexes.sql"),
    },
    Migration {
        name: "024_nullifier_lookup_columns",
        sql: include_str!("migrations/024_nullifier_lookup_columns.sql"),
    },
    Migration {
        name: "025_promote_founder",
        sql: include_str!("migrations/025_promote_founder.sql"),
    },
    Migration {
        name: "026_uploads",
        sql: include_str!("migrations/026_uploads.sql"),
    },
    Migration {
        name: "027_upload_category",
        sql: include_str!("migrations/027_upload_category.sql"),
    },
    Migration {
        name: "028_usernames",
        sql: include_str!("migrations/028_usernames.sql"),
    },
    Migration {
        name: "029_message_edits",
        sql: include_str!("migrations/029_message_edits.sql"),
    },
    Migration {
        name: "030_federated_identity_verification",
        sql: include_str!("migrations/030_federated_identity_verification.sql"),
    },
    Migration {
        name: "031_invite_codes",
        sql: include_str!("migrations/031_invite_codes.sql"),
    },
    Migration {
        name: "032_server_description",
        sql: include_str!("migrations/032_server_description.sql"),
    },
    Migration {
        name: "033_server_public_url",
        sql: include_str!("migrations/033_server_public_url.sql"),
    },
    Migration {
        name: "034_merkle_nodes",
        sql: include_str!("migrations/034_merkle_nodes.sql"),
    },
    Migration {
        name: "035_ws_request_idempotency",
        sql: include_str!("migrations/035_ws_request_idempotency.sql"),
    },
    Migration {
        name: "036_federation_receipts",
        sql: include_str!("migrations/036_federation_receipts.sql"),
    },
    Migration {
        name: "037_federation_outbox",
        sql: include_str!("migrations/037_federation_outbox.sql"),
    },
    Migration {
        name: "038_event_log_hash_chain",
        sql: include_str!("migrations/038_event_log_hash_chain.sql"),
    },
    Migration {
        name: "039_migration_checksums",
        sql: include_str!("migrations/039_migration_checksums.sql"),
    },
    Migration {
        name: "040_message_request_ids_created_idx",
        sql: include_str!("migrations/040_message_request_ids_created_idx.sql"),
    },
    Migration {
        name: "041_e2e_channel_keys",
        sql: include_str!("migrations/041_e2e_channel_keys.sql"),
    },
    Migration {
        name: "042_agent_signing_pubkey",
        sql: include_str!("migrations/042_agent_signing_pubkey.sql"),
    },
    Migration {
        name: "043_message_edits_cascade",
        sql: include_str!("migrations/043_message_edits_cascade.sql"),
    },
    Migration {
        name: "044_identity_token_epoch",
        sql: include_str!("migrations/044_identity_token_epoch.sql"),
    },
    Migration {
        name: "045_zk_auth_challenges",
        sql: include_str!("migrations/045_zk_auth_challenges.sql"),
    },
    Migration {
        name: "046_alignment_score_rescale",
        sql: include_str!("migrations/046_alignment_score_rescale.sql"),
    },
    Migration {
        name: "047_alignment_scorer_id",
        sql: include_str!("migrations/047_alignment_scorer_id.sql"),
    },
    Migration {
        name: "048_federation_catchup",
        sql: include_str!("migrations/048_federation_catchup.sql"),
    },
    Migration {
        name: "049_deleted_message_edit_history",
        sql: include_str!("migrations/049_deleted_message_edit_history.sql"),
    },
    Migration {
        name: "051_rtx_durable_delivery",
        sql: include_str!("migrations/051_rtx_durable_delivery.sql"),
    },
    Migration {
        name: "052_device_key_epochs",
        sql: include_str!("migrations/052_device_key_epochs.sql"),
    },
    Migration {
        name: "053_upload_lifecycle",
        sql: include_str!("migrations/053_upload_lifecycle.sql"),
    },
    Migration {
        name: "054_channel_authority",
        sql: include_str!("migrations/054_channel_authority.sql"),
    },
    Migration {
        name: "055_federated_attachments",
        sql: include_str!("migrations/055_federated_attachments.sql"),
    },
    Migration {
        name: "056_device_certificates",
        sql: include_str!("migrations/056_device_certificates.sql"),
    },
    Migration {
        name: "057_channel_manifests",
        sql: include_str!("migrations/057_channel_manifests.sql"),
    },
    Migration {
        name: "058_rtx_contract_retention",
        sql: include_str!("migrations/058_rtx_contract_retention.sql"),
    },
    Migration {
        name: "059_authority_replication",
        sql: include_str!("migrations/059_authority_replication.sql"),
    },
    Migration {
        name: "060_upload_cancellations",
        sql: include_str!("migrations/060_upload_cancellations.sql"),
    },
    Migration {
        name: "061_federated_plaintext_attachments",
        sql: include_str!("migrations/061_federated_plaintext_attachments.sql"),
    },
    Migration {
        name: "062_graph_metadata_grants",
        sql: include_str!("migrations/062_graph_metadata_grants.sql"),
    },
    Migration {
        name: "063_graph_channel_membership",
        sql: include_str!("migrations/063_graph_channel_membership.sql"),
    },
    Migration {
        name: "064_authority_reconciliation",
        sql: include_str!("migrations/064_authority_reconciliation.sql"),
    },
    Migration {
        name: "065_post_quantum_device_keys",
        sql: include_str!("migrations/065_post_quantum_device_keys.sql"),
    },
    Migration {
        name: "066_post_quantum_assertions",
        sql: include_str!("migrations/066_post_quantum_assertions.sql"),
    },
    Migration {
        name: "067_post_quantum_authority_ledger",
        sql: include_str!("migrations/067_post_quantum_authority_ledger.sql"),
    },
    Migration {
        name: "068_post_quantum_content_migration",
        sql: include_str!("migrations/068_post_quantum_content_migration.sql"),
    },
    Migration {
        name: "069_rtx_authority",
        sql: include_str!("migrations/069_rtx_authority.sql"),
    },
    Migration {
        name: "070_post_quantum_content_custody",
        sql: include_str!("migrations/070_post_quantum_content_custody.sql"),
    },
];

/// Errors that can occur during migration execution.
#[derive(Debug, Error)]
pub enum MigrationError {
    /// A SQL statement within a migration failed.
    #[error("migration '{name}' failed: {source}")]
    ExecutionFailed {
        /// The name of the migration that failed.
        name: String,
        /// The underlying SQLite error.
        source: rusqlite::Error,
    },

    /// Failed to query migration state.
    #[error("failed to check migration state: {0}")]
    StateQuery(rusqlite::Error),

    /// The embedded migration list contains two entries with the same
    /// numeric ordinal (e.g. two `037_*` files). This catches a class
    /// of bug where a contributor's branch and another contributor's
    /// branch both created a "037" migration; only one can ever apply
    /// and the other would silently never run.
    #[error("duplicate migration ordinal {ordinal} (names: {first} and {second})")]
    DuplicateOrdinal {
        ordinal: i64,
        first: String,
        second: String,
    },

    /// An already-applied migration's recorded SHA-256 does not match
    /// the embedded SQL. Indicates that somebody edited a committed
    /// migration after it was applied â€” explicitly forbidden by
    /// invariant I-DB-1.
    #[error(
        "migration '{name}' has been edited after being applied (db sha256={db_sha256}, embedded sha256={embedded_sha256})"
    )]
    ChecksumMismatch {
        name: String,
        db_sha256: String,
        embedded_sha256: String,
    },
}

/// Lowercase hex SHA-256 of a migration's SQL bytes. Used by the
/// integrity check.
fn migration_sha256(sql: &str) -> String {
    use sha2::{Digest, Sha256};
    let canonical = sql.replace("\r\n", "\n");
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Legacy SHA-256 computed over CRLF-encoded SQL by earlier Windows checkouts
/// before line-ending canonicalization. Accepted only when it matches the exact
/// CRLF representation of the unmodified embedded SQL, and immediately upgraded
/// to the canonical LF checksum.
fn migration_sha256_crlf(sql: &str) -> String {
    use sha2::{Digest, Sha256};
    let crlf = sql.replace("\r\n", "\n").replace('\n', "\r\n");
    let mut hasher = Sha256::new();
    hasher.update(crlf.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Parse the leading `NNN` ordinal off a migration name like
/// `034_merkle_nodes`. Returns `None` for non-conforming names
/// (the bootstrap row is excluded from ordinal checking).
fn parse_ordinal(name: &str) -> Option<i64> {
    let n = name.split('_').next()?;
    n.parse::<i64>().ok()
}

/// True if `table.column` exists. Used by the integrity check to
/// detect whether migration 039 has run yet (its ALTER TABLE adds
/// `sha256_hex` and `ordinal` to `_annex_migrations`).
fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool, rusqlite::Error> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for r in rows {
        if r? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Runs all pending migrations against the given connection.
///
/// Migrations that have already been applied (tracked in `_annex_migrations`)
/// are skipped. New migrations are applied in order and recorded.
///
/// # Errors
///
/// Returns `MigrationError` if any migration fails to execute or if the
/// migration tracking table cannot be queried.
pub fn run_migrations(conn: &Connection) -> Result<usize, MigrationError> {
    run_migrations_from_list(conn, MIGRATIONS)
}

fn run_migrations_from_list(
    conn: &Connection,
    migrations: &[Migration],
) -> Result<usize, MigrationError> {
    // 0. Duplicate-ordinal scan. Catches the "two contributors both
    //    made a 037" mistake at boot, before any migration runs.
    let mut seen: std::collections::HashMap<i64, &str> = std::collections::HashMap::new();
    for m in migrations {
        if let Some(ord) = parse_ordinal(m.name) {
            if let Some(prev) = seen.insert(ord, m.name) {
                return Err(MigrationError::DuplicateOrdinal {
                    ordinal: ord,
                    first: prev.to_string(),
                    second: m.name.to_string(),
                });
            }
        }
    }

    // 1. Ensure the tracking table exists. Bootstrap matches the
    //    pre-039 shape (name + applied_at); migration 039 adds
    //    `sha256_hex` and `ordinal` via ALTER TABLE.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _annex_migrations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            applied_at TEXT NOT NULL DEFAULT (datetime('now'))
        );",
    )
    .map_err(|e| MigrationError::ExecutionFailed {
        name: "_annex_migrations_bootstrap".to_string(),
        source: e,
    })?;

    // 2. Integrity check on already-applied migrations â€” only runs
    //    after migration 039 has added the `sha256_hex` column.
    //    On a fresh DB the column does not exist yet; we skip the
    //    check (there are no applied rows to verify anyway) and the
    //    apply loop below will run 039, after which subsequent boots
    //    perform the check.
    if column_exists(conn, "_annex_migrations", "sha256_hex").map_err(MigrationError::StateQuery)? {
        for m in migrations {
            let embedded_hex = migration_sha256(m.sql);
            let recorded: Option<Option<String>> = conn
                .query_row(
                    "SELECT sha256_hex FROM _annex_migrations WHERE name = ?1",
                    [m.name],
                    |row| row.get::<_, Option<String>>(0).map(Some),
                )
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })
                .map_err(MigrationError::StateQuery)?;

            match recorded {
                None => {} // not yet applied â€” handled below
                Some(None) => {
                    // Backfill rows written before 039.
                    conn.execute(
                        "UPDATE _annex_migrations SET sha256_hex = ?1, ordinal = ?2 \
                         WHERE name = ?3",
                        rusqlite::params![&embedded_hex, parse_ordinal(m.name), m.name],
                    )
                    .map_err(|e| MigrationError::ExecutionFailed {
                        name: m.name.to_string(),
                        source: e,
                    })?;
                }
                Some(Some(db_hex)) if db_hex != embedded_hex => {
                    if db_hex == migration_sha256_crlf(m.sql) {
                        conn.execute(
                            "UPDATE _annex_migrations SET sha256_hex = ?1 WHERE name = ?2",
                            rusqlite::params![&embedded_hex, m.name],
                        )
                        .map_err(|e| MigrationError::ExecutionFailed {
                            name: m.name.to_string(),
                            source: e,
                        })?;
                    } else {
                        return Err(MigrationError::ChecksumMismatch {
                            name: m.name.to_string(),
                            db_sha256: db_hex,
                            embedded_sha256: embedded_hex,
                        });
                    }
                }
                Some(Some(_)) => {} // match â€” good
            }
        }
    }

    let mut applied = 0;

    for migration in migrations {
        let already_applied: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM _annex_migrations WHERE name = ?1",
                [migration.name],
                |row| row.get(0),
            )
            .map_err(MigrationError::StateQuery)?;

        if already_applied {
            tracing::debug!(
                migration = migration.name,
                "migration already applied, skipping"
            );
            continue;
        }

        tracing::info!(migration = migration.name, "applying migration");

        // IMMEDIATE. Every write transaction in this codebase takes the
        // RESERVED lock at BEGIN: a DEFERRED one reads a WAL snapshot first
        // and then has to upgrade, and if another connection committed in
        // between SQLite answers SQLITE_BUSY_SNAPSHOT immediately â€” the busy
        // handler is never called, so `busy_timeout` cannot help. That is
        // what made message sends fail intermittently with "database is
        // locked"; see `ws_send_immediate_tx.rs`.
        let tx =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| MigrationError::ExecutionFailed {
                    name: migration.name.to_string(),
                    source: e,
                })?;

        tx.execute_batch(migration.sql)
            .map_err(|e| MigrationError::ExecutionFailed {
                name: migration.name.to_string(),
                source: e,
            })?;

        // Record. Use the v2 shape when the columns exist; otherwise
        // fall back to the pre-039 shape so applying 039 itself
        // (which adds those columns) is not a chicken-and-egg.
        let has_columns = column_exists(&tx, "_annex_migrations", "sha256_hex").map_err(|e| {
            MigrationError::ExecutionFailed {
                name: migration.name.to_string(),
                source: e,
            }
        })?;
        if has_columns {
            let embedded_hex = migration_sha256(migration.sql);
            let ordinal = parse_ordinal(migration.name);
            tx.execute(
                "INSERT INTO _annex_migrations (name, sha256_hex, ordinal) VALUES (?1, ?2, ?3)",
                rusqlite::params![migration.name, &embedded_hex, ordinal],
            )
            .map_err(|e| MigrationError::ExecutionFailed {
                name: migration.name.to_string(),
                source: e,
            })?;
        } else {
            tx.execute(
                "INSERT INTO _annex_migrations (name) VALUES (?1)",
                rusqlite::params![migration.name],
            )
            .map_err(|e| MigrationError::ExecutionFailed {
                name: migration.name.to_string(),
                source: e,
            })?;
        }

        tx.commit().map_err(|e| MigrationError::ExecutionFailed {
            name: migration.name.to_string(),
            source: e,
        })?;

        applied += 1;
    }

    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn certificate_migration_preserves_legacy_keys_and_makes_upgrade_atomic_immutable() {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_migrations_from_list(&conn, migrations_before("056_device_certificates")).unwrap();
        conn.execute_batch("INSERT INTO servers(id,slug,label,policy_json) VALUES(1,'cert','Certificate','{}');
            INSERT INTO platform_identities(server_id,pseudonym_id,participant_type) VALUES(1,'alice','HUMAN');
            INSERT INTO channels(server_id,channel_id,name,channel_type,e2e_enabled) VALUES(1,'cert','Certificate',json_quote('Text'),1);
            INSERT INTO channel_members(server_id,channel_id,pseudonym_id) VALUES(1,'cert','alice');
            INSERT INTO member_device_keys(server_id,pseudonym_id,device_id,x25519_pub_hex) VALUES(1,'alice','device','preserved-public-key');
            INSERT INTO channel_key_wraps(server_id,channel_id,recipient_pseudonym_id,sender_pseudonym_id,key_epoch,wrapped_key_b64) VALUES(1,'cert','alice','alice',3,'preserved-opaque-history');").unwrap();
        run_migrations(&conn).unwrap();
        let read = || {
            conn.query_row("SELECT d.x25519_pub_hex,d.device_certificate,d.certificate_sha256,s.revision FROM member_device_keys d JOIN channel_key_state s ON s.server_id=d.server_id WHERE d.device_id='device' AND s.channel_id='cert'", [], |row| Ok((row.get::<_,String>(0)?,row.get::<_,Option<String>>(1)?,row.get::<_,Option<String>>(2)?,row.get::<_,i64>(3)?))).unwrap()
        };
        let before = read();
        assert_eq!(
            (&before.0, &before.1, &before.2),
            (&"preserved-public-key".to_string(), &None, &None)
        );
        // This tests storage constraints only. Cryptographic admission is
        // independently covered by the actual-proof server/client tests.
        let body = "opaque-verified-certificate-bytes";
        let digest = "a".repeat(64);
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        conn.execute("UPDATE member_device_keys SET device_certificate=?1,certificate_sha256=?2 WHERE device_id='device'",[body,&digest]).unwrap();
        assert_eq!(read().3, before.3 + 1);
        conn.execute_batch("ROLLBACK").unwrap();
        assert_eq!(
            read(),
            before,
            "certificate and revision must roll back together"
        );
        conn.execute("UPDATE member_device_keys SET device_certificate=?1,certificate_sha256=?2 WHERE device_id='device'",[body,&digest]).unwrap();
        let certified = read();
        assert_eq!(certified.3, before.3 + 1);
        conn.execute("UPDATE member_device_keys SET device_certificate=?1,certificate_sha256=?2 WHERE device_id='device'",[body,&digest]).unwrap();
        assert_eq!(
            read(),
            certified,
            "exact idempotence does not bump revision"
        );
        for sql in [
            "UPDATE member_device_keys SET device_certificate=NULL,certificate_sha256=NULL WHERE device_id='device'",
            "UPDATE member_device_keys SET device_certificate='replacement' WHERE device_id='device'",
            "UPDATE member_device_keys SET certificate_sha256=NULL WHERE device_id='device'",
        ] { assert!(conn.execute(sql,[]).is_err()); assert_eq!(read(),certified); }
        let history: String = conn
            .query_row(
                "SELECT wrapped_key_b64 FROM channel_key_wraps WHERE channel_id='cert'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(history, "preserved-opaque-history");
        assert_eq!(run_migrations(&conn).unwrap(), 0);
    }

    #[test]
    fn device_epoch_upgrade_preserves_legacy_wraps_and_reserves_a_fresh_epoch() {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_migrations_from_list(&conn, migrations_before("052_device_key_epochs")).unwrap();
        conn.execute_batch("INSERT INTO servers(id,slug,label,policy_json) VALUES(1,'test','Test','{}');
            INSERT INTO platform_identities(server_id,pseudonym_id,participant_type) VALUES(1,'alice','HUMAN'),(1,'bob','HUMAN');
            INSERT INTO channels(server_id,channel_id,name,channel_type,e2e_enabled) VALUES(1,'legacy','Legacy',json_quote('Text'),1);
            INSERT INTO channel_members(server_id,channel_id,pseudonym_id) VALUES(1,'legacy','alice');
            INSERT INTO channel_key_wraps(server_id,channel_id,recipient_pseudonym_id,sender_pseudonym_id,key_epoch,wrapped_key_b64) VALUES(1,'legacy','alice','alice',3,'opaque-alice'),(1,'legacy','bob','alice',9,'opaque-bob');").unwrap();
        run_migrations(&conn).unwrap();
        let state:(i64,i64,String)=conn.query_row("SELECT current_epoch,required_epoch,history_policy FROM channel_key_state WHERE channel_id='legacy'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(
            state,
            (0, 10, "all_members".into()),
            "reserve above all recipients, including departed members"
        );
        let wraps: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM channel_key_wraps WHERE wrapped_key_b64 LIKE 'opaque-%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let devices: i64 = conn
            .query_row("SELECT COUNT(*) FROM channel_device_key_wraps", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(
            (wraps, devices),
            (2, 0),
            "never guess which device an old wrap targeted"
        );
        assert_eq!(run_migrations(&conn).unwrap(), 0);
    }

    #[test]
    fn deleted_edit_bodies_are_purged_on_upgrade_and_future_soft_deletes() {
        let conn = Connection::open_in_memory().unwrap();
        run_migrations_from_list(&conn, migrations_before("049_deleted_message_edit_history"))
            .unwrap();
        conn.execute_batch("INSERT INTO servers (id,slug,label,policy_json) VALUES (1,'test','Test','{}');
            INSERT INTO platform_identities (server_id,pseudonym_id,participant_type) VALUES (1,'author','HUMAN');
            INSERT INTO channels (server_id,channel_id,name,channel_type,federation_scope) VALUES (1,'channel','Channel','\"Text\"','\"Local\"');
            INSERT INTO messages (server_id,channel_id,message_id,sender_pseudonym,content,deleted_at) VALUES (1,'channel','old','author','',datetime('now'));
            INSERT INTO message_edits (message_id,old_content) VALUES ('old','legacy private body');
            INSERT INTO messages (server_id,channel_id,message_id,sender_pseudonym,content) VALUES (1,'channel','current','author','current body');
            INSERT INTO message_edits (message_id,old_content) VALUES ('current','earlier body');").unwrap();
        run_migrations(&conn).unwrap();
        let rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM message_edits WHERE message_id='old'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rows, 0);
        let current: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM message_edits WHERE message_id='current'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            current, 1,
            "retain valid edit history until its message is deleted"
        );
        conn.execute(
            "UPDATE messages SET content='',deleted_at=datetime('now') WHERE message_id='current'",
            [],
        )
        .unwrap();
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM message_edits", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    fn run_migrations_on_fresh_db() {
        let conn = Connection::open_in_memory().expect("should open in-memory db");
        let applied = run_migrations(&conn).expect("migrations should succeed");
        assert_eq!(applied, MIGRATIONS.len(), "should apply all migrations");

        // Verify tracking table exists and has a record
        let count: i32 = conn
            .query_row("SELECT COUNT(*) FROM _annex_migrations", [], |row| {
                row.get(0)
            })
            .expect("should query migration count");
        assert_eq!(count as usize, MIGRATIONS.len());
    }

    #[test]
    fn run_migrations_idempotent() {
        let conn = Connection::open_in_memory().expect("should open in-memory db");

        let first = run_migrations(&conn).expect("first run should succeed");
        assert_eq!(first, MIGRATIONS.len());

        let second = run_migrations(&conn).expect("second run should succeed");
        assert_eq!(second, 0, "no new migrations to apply");
    }

    #[test]
    fn verify_vrp_registry_seeds() {
        let conn = Connection::open_in_memory().expect("should open in-memory db");
        run_migrations(&conn).expect("migrations should succeed");

        let role_count: i32 = conn
            .query_row("SELECT COUNT(*) FROM vrp_roles", [], |row| row.get(0))
            .expect("should query vrp_roles count");
        assert_eq!(role_count, 5);

        let human_label: String = conn
            .query_row(
                "SELECT label FROM vrp_roles WHERE role_code = 1",
                [],
                |row| row.get(0),
            )
            .expect("should query human role");
        assert_eq!(human_label, "HUMAN");

        let topic_count: i32 = conn
            .query_row("SELECT COUNT(*) FROM vrp_topics", [], |row| row.get(0))
            .expect("should query vrp_topics count");
        assert_eq!(topic_count, 3);
    }

    #[test]
    fn migration_side_effects_rollback_when_tracking_insert_fails() {
        let conn = Connection::open_in_memory().expect("should open in-memory db");
        let migrations = [Migration {
            name: "001_tracking_insert_conflict",
            sql: "
                CREATE TABLE rollback_probe (id INTEGER PRIMARY KEY);
                INSERT INTO _annex_migrations (name) VALUES ('001_tracking_insert_conflict');
            ",
        }];

        let err = run_migrations_from_list(&conn, &migrations)
            .expect_err("tracking insert conflict should fail migration");

        match err {
            MigrationError::ExecutionFailed { name, .. } => {
                assert_eq!(name, "001_tracking_insert_conflict")
            }
            other => panic!("unexpected error type: {other:?}"),
        }

        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'rollback_probe')",
                [],
                |row| row.get(0),
            )
            .expect("should query sqlite_master");

        assert!(
            !exists,
            "schema side effects should be rolled back when tracking insert fails"
        );
    }

    #[test]
    fn test_server_migrations() {
        let conn = Connection::open_in_memory().expect("should open in-memory db");
        run_migrations(&conn).expect("migrations should succeed");

        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'servers')",
                [],
                |row| row.get(0),
            )
            .expect("should query sqlite_master");
        assert!(exists, "servers table should exist");

        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'server_policy_versions')",
                [],
                |row| row.get(0),
            )
            .expect("should query sqlite_master");
        assert!(exists, "server_policy_versions table should exist");
    }

    // â”€â”€ Migration integrity (introduced by migration 039) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    #[test]
    fn parse_ordinal_extracts_leading_number() {
        assert_eq!(parse_ordinal("000_init"), Some(0));
        assert_eq!(parse_ordinal("034_merkle_nodes"), Some(34));
        assert_eq!(parse_ordinal("bootstrap"), None);
    }

    #[test]
    fn duplicate_ordinal_in_embedded_list_is_rejected() {
        let conn = Connection::open_in_memory().unwrap();
        let bad = &[
            Migration {
                name: "010_alpha",
                sql: "CREATE TABLE a(id INTEGER);",
            },
            Migration {
                name: "010_beta",
                sql: "CREATE TABLE b(id INTEGER);",
            },
        ];
        let err = run_migrations_from_list(&conn, bad).expect_err("must reject");
        assert!(matches!(
            err,
            MigrationError::DuplicateOrdinal { ordinal: 10, .. }
        ));
    }

    /// Minimal migration set that also adds the integrity-tracking
    /// columns so the checksum check actually fires. In production
    /// this is migration 039; in unit tests we synthesise an
    /// earlier `000_integrity_columns` step so the columns exist
    /// before any other migration is applied â€” keeping rows from
    /// landing with NULL `sha256_hex`, which the runner would
    /// otherwise backfill against the (possibly edited) embedded SQL
    /// on a later boot and mask the very mismatch we are testing for.
    fn migs_with_integrity(target: Migration) -> Vec<Migration> {
        vec![
            Migration {
                name: "000_integrity_columns",
                sql: "ALTER TABLE _annex_migrations ADD COLUMN sha256_hex TEXT; \
                      ALTER TABLE _annex_migrations ADD COLUMN ordinal INTEGER;",
            },
            target,
        ]
    }

    #[test]
    fn checksum_mismatch_after_edit_is_rejected() {
        let conn = Connection::open_in_memory().unwrap();
        let original = migs_with_integrity(Migration {
            name: "001_create_t",
            sql: "CREATE TABLE t(x INTEGER);",
        });
        run_migrations_from_list(&conn, &original).expect("first apply");

        // Simulate a contributor editing the committed migration.
        let edited = migs_with_integrity(Migration {
            name: "001_create_t",
            sql: "CREATE TABLE t(x INTEGER, y TEXT);", // edited!
        });
        let err = run_migrations_from_list(&conn, &edited)
            .expect_err("edited migration must be rejected");
        match err {
            MigrationError::ChecksumMismatch { name, .. } => {
                assert_eq!(name, "001_create_t");
            }
            other => panic!("expected ChecksumMismatch, got {other:?}"),
        }
    }

    #[test]
    fn unchanged_already_applied_migration_passes_integrity_check() {
        let conn = Connection::open_in_memory().unwrap();
        let migs = migs_with_integrity(Migration {
            name: "001_create_t",
            sql: "CREATE TABLE t(x INTEGER);",
        });
        assert_eq!(run_migrations_from_list(&conn, &migs).unwrap(), migs.len());
        // Re-running the same set is a no-op and must not error.
        assert_eq!(run_migrations_from_list(&conn, &migs).unwrap(), 0);
    }

    #[test]
    fn crlf_applied_migration_upgrades_to_lf_checksum_without_weakening_edit_check() {
        let conn = Connection::open_in_memory().unwrap();
        let sql_lf = "CREATE TABLE t(\n    x INTEGER\n);\n";
        let migs = migs_with_integrity(Migration {
            name: "001_create_t",
            sql: sql_lf,
        });
        assert_eq!(run_migrations_from_list(&conn, &migs).unwrap(), migs.len());
        let crlf_hex = migration_sha256_crlf(sql_lf);
        let lf_hex = migration_sha256(sql_lf);
        assert_ne!(crlf_hex, lf_hex);
        conn.execute(
            "UPDATE _annex_migrations SET sha256_hex = ?1 WHERE name = '001_create_t'",
            [&crlf_hex],
        )
        .unwrap();
        assert_eq!(run_migrations_from_list(&conn, &migs).unwrap(), 0);
        let upgraded: String = conn
            .query_row(
                "SELECT sha256_hex FROM _annex_migrations WHERE name = '001_create_t'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(upgraded, lf_hex);
        let edited = migs_with_integrity(Migration {
            name: "001_create_t",
            sql: "CREATE TABLE t(\n    x INTEGER,\n    y TEXT\n);\n",
        });
        assert!(matches!(
            run_migrations_from_list(&conn, &edited),
            Err(MigrationError::ChecksumMismatch { .. })
        ));
    }

    /// Everything up to, but not including, the named migration.
    ///
    /// A data migration can only be tested by putting the old data in
    /// place first, and `run_migrations` runs the whole list. This splits
    /// it at the boundary so the "before" state is the real one.
    fn migrations_before(name: &str) -> &'static [Migration] {
        let idx = MIGRATIONS
            .iter()
            .position(|m| m.name == name)
            .unwrap_or_else(|| panic!("no migration named {name}"));
        &MIGRATIONS[..idx]
    }

    fn stored_score(conn: &Connection, server_id: i64) -> f64 {
        conn.query_row(
            "SELECT json_extract(policy_json, '$.agent_min_alignment_score') FROM servers WHERE id = ?1",
            [server_id],
            |r| r.get(0),
        )
        .unwrap()
    }

    /// The upgrade path 046 exists for: a server that stored the old
    /// default must not come back up with an unreachable threshold.
    #[test]
    fn the_old_default_alignment_score_is_replaced_not_converted() {
        let conn = Connection::open_in_memory().unwrap();
        run_migrations_from_list(&conn, migrations_before("046_alignment_score_rescale")).unwrap();

        // The policy an 0.8-era server actually had on disk.
        let old = annex_types::ServerPolicy {
            agent_min_alignment_score: 0.8,
            ..Default::default()
        };
        conn.execute(
            "INSERT INTO servers (id, slug, label, policy_json) VALUES (1, 'a', 'A', ?1)",
            [serde_json::to_string(&old).unwrap()],
        )
        .unwrap();

        run_migrations_from_list(&conn, MIGRATIONS).unwrap();

        let after = stored_score(&conn, 1);
        assert!(
            (after - 0.06).abs() < 1e-9,
            "the old default must become the new default, got {after}",
        );
        // And the row must still be a ServerPolicy afterwards: json_set
        // rewriting one field cannot be allowed to disturb the rest.
        let json: String = conn
            .query_row("SELECT policy_json FROM servers WHERE id = 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        let parsed: annex_types::ServerPolicy = serde_json::from_str(&json).unwrap();
        assert!((parsed.agent_min_alignment_score - 0.06).abs() < 1e-6);
        assert_eq!(parsed.default_retention_days, old.default_retention_days);
        assert_eq!(parsed.federation_enabled, old.federation_enabled);
    }

    /// A number an operator chose is converted, not discarded.
    #[test]
    fn a_deliberately_set_score_is_carried_onto_the_new_scale() {
        let conn = Connection::open_in_memory().unwrap();
        run_migrations_from_list(&conn, migrations_before("046_alignment_score_rescale")).unwrap();

        let chosen = annex_types::ServerPolicy {
            agent_min_alignment_score: 0.45,
            ..Default::default()
        };
        conn.execute(
            "INSERT INTO servers (id, slug, label, policy_json) VALUES (2, 'b', 'B', ?1)",
            [serde_json::to_string(&chosen).unwrap()],
        )
        .unwrap();

        run_migrations_from_list(&conn, MIGRATIONS).unwrap();

        // (0.45 - 0.3060) / 0.6940
        let expected = (0.45f64 - 0.3060) / 0.6940;
        let after = stored_score(&conn, 2);
        assert!(
            (after - expected).abs() < 1e-9,
            "expected {expected}, got {after}",
        );
        assert!((0.0..=1.0).contains(&after));
    }

    /// Below the floor is 0, not a negative threshold that admits
    /// everything including a peer that agrees with us about nothing.
    #[test]
    fn a_score_below_the_old_noise_floor_clamps_to_zero() {
        let conn = Connection::open_in_memory().unwrap();
        run_migrations_from_list(&conn, migrations_before("046_alignment_score_rescale")).unwrap();

        let low = annex_types::ServerPolicy {
            agent_min_alignment_score: 0.1,
            ..Default::default()
        };
        conn.execute(
            "INSERT INTO servers (id, slug, label, policy_json) VALUES (3, 'c', 'C', ?1)",
            [serde_json::to_string(&low).unwrap()],
        )
        .unwrap();

        run_migrations_from_list(&conn, MIGRATIONS).unwrap();
        assert_eq!(stored_score(&conn, 3), 0.0);
    }

    /// The audit trail is a record of what was active, so it is left
    /// alone. A migration that rewrote it would make it lie.
    #[test]
    fn policy_version_history_is_not_rewritten() {
        let conn = Connection::open_in_memory().unwrap();
        run_migrations_from_list(&conn, migrations_before("046_alignment_score_rescale")).unwrap();

        let old = annex_types::ServerPolicy {
            agent_min_alignment_score: 0.8,
            ..Default::default()
        };
        let json = serde_json::to_string(&old).unwrap();
        conn.execute(
            "INSERT INTO servers (id, slug, label, policy_json) VALUES (4, 'd', 'D', ?1)",
            [&json],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO server_policy_versions (server_id, version_id, policy_json) VALUES (4, 'v1', ?1)",
            [&json],
        )
        .unwrap();

        run_migrations_from_list(&conn, MIGRATIONS).unwrap();

        let historical: f64 = conn
            .query_row(
                "SELECT json_extract(policy_json, '$.agent_min_alignment_score') \
                 FROM server_policy_versions WHERE version_id = 'v1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            (historical - 0.8).abs() < 1e-9,
            "history moved: {historical}"
        );
        assert!((stored_score(&conn, 4) - 0.06).abs() < 1e-9);
    }

    /// A row whose policy_json is not JSON, or has no such key, must not
    /// stop the server booting.
    #[test]
    fn rows_without_the_key_are_left_alone() {
        let conn = Connection::open_in_memory().unwrap();
        run_migrations_from_list(&conn, migrations_before("046_alignment_score_rescale")).unwrap();

        conn.execute(
            "INSERT INTO servers (id, slug, label, policy_json) VALUES (5, 'e', 'E', '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO servers (id, slug, label, policy_json) VALUES (6, 'f', 'F', 'not json')",
            [],
        )
        .unwrap();

        run_migrations_from_list(&conn, MIGRATIONS).unwrap();

        let a: String = conn
            .query_row("SELECT policy_json FROM servers WHERE id = 5", [], |r| {
                r.get(0)
            })
            .unwrap();
        let b: String = conn
            .query_row("SELECT policy_json FROM servers WHERE id = 6", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(a, "{}");
        assert_eq!(b, "not json");
    }
}
