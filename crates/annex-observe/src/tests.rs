//! Unit tests for the observability event log.

use rusqlite::Connection;

use crate::error::ObserveError;
use crate::event::{EventDomain, EventPayload};
use crate::store::{emit_event, next_seq, query_events, EventFilter};

/// Creates an in-memory SQLite database with migrations applied.
fn test_db() -> Connection {
    let conn = Connection::open_in_memory().expect("should open in-memory db");
    annex_db::run_migrations(&conn).expect("migrations should succeed");
    conn
}

/// Inserts a test server and returns its ID.
fn seed_server(conn: &Connection) -> i64 {
    conn.execute(
        "INSERT INTO servers (slug, label, policy_json) VALUES ('test', 'Test Server', '{}')",
        [],
    )
    .expect("should insert server");
    conn.last_insert_rowid()
}

// ── emit_event tests ─────────────────────────────────────────────────

#[test]
fn emit_event_inserts_row() {
    let conn = test_db();
    let sid = seed_server(&conn);

    let payload = EventPayload::IdentityRegistered {
        commitment_hex: "0xabc123".to_string(),
        role_code: 1,
    };

    let event = emit_event(
        &conn,
        sid,
        EventDomain::Identity,
        payload.event_type(),
        payload.entity_type(),
        "0xabc123",
        &payload,
    )
    .expect("emit should succeed");

    assert!(event.id > 0, "returned row ID should be positive");
    assert_eq!(event.domain, "IDENTITY");
    assert_eq!(event.event_type, "IDENTITY_REGISTERED");
    assert_eq!(event.entity_type, "identity");
    assert_eq!(event.entity_id, "0xabc123");
    assert_eq!(event.seq, 1);
    assert!(!event.occurred_at.is_empty());
}

#[test]
fn emit_event_payload_round_trips_through_json() {
    let conn = test_db();
    let sid = seed_server(&conn);

    let payload = EventPayload::FederationEstablished {
        remote_url: "https://remote.example.com".to_string(),
        alignment_status: "ALIGNED".to_string(),
    };

    let event = emit_event(
        &conn,
        sid,
        EventDomain::Federation,
        payload.event_type(),
        payload.entity_type(),
        "https://remote.example.com",
        &payload,
    )
    .expect("emit should succeed");

    let payload_json = event.payload_json;

    let restored: EventPayload =
        serde_json::from_str(&payload_json).expect("payload should deserialise");

    match restored {
        EventPayload::FederationEstablished {
            remote_url,
            alignment_status,
        } => {
            assert_eq!(remote_url, "https://remote.example.com");
            assert_eq!(alignment_status, "ALIGNED");
        }
        other => panic!("unexpected payload variant: {other:?}"),
    }
}

// ── Sequence number tests ────────────────────────────────────────────

#[test]
fn next_seq_starts_at_one() {
    let conn = test_db();
    let sid = seed_server(&conn);

    let seq = next_seq(&conn, sid).expect("next_seq should succeed");
    assert_eq!(seq, 1);
}

#[test]
fn next_seq_increments() {
    let conn = test_db();
    let sid = seed_server(&conn);

    let payload = EventPayload::NodeAdded {
        pseudonym_id: "pseudo-1".to_string(),
        node_type: "HUMAN".to_string(),
    };

    emit_event(
        &conn,
        sid,
        EventDomain::Presence,
        payload.event_type(),
        payload.entity_type(),
        "pseudo-1",
        &payload,
    )
    .expect("first emit should succeed");

    let seq = next_seq(&conn, sid).expect("next_seq should succeed");
    assert_eq!(seq, 2);
}

#[test]
fn sequence_numbers_are_server_scoped() {
    let conn = test_db();
    let sid1 = seed_server(&conn);
    // Insert a second server.
    conn.execute(
        "INSERT INTO servers (slug, label, policy_json) VALUES ('test2', 'Test Server 2', '{}')",
        [],
    )
    .expect("should insert second server");
    let sid2 = conn.last_insert_rowid();

    let payload = EventPayload::NodePruned {
        pseudonym_id: "p1".to_string(),
    };

    // Emit two events on server 1.
    emit_event(
        &conn,
        sid1,
        EventDomain::Presence,
        payload.event_type(),
        payload.entity_type(),
        "p1",
        &payload,
    )
    .expect("emit on s1");
    emit_event(
        &conn,
        sid1,
        EventDomain::Presence,
        payload.event_type(),
        payload.entity_type(),
        "p1",
        &payload,
    )
    .expect("emit on s1");

    // Server 2 should start at seq 1 independently.
    let seq2 = next_seq(&conn, sid2).expect("next_seq on s2");
    assert_eq!(seq2, 1);
}

// ── query_events tests ───────────────────────────────────────────────

#[test]
fn query_events_returns_all_for_server() {
    let conn = test_db();
    let sid = seed_server(&conn);

    let payloads = [
        EventPayload::IdentityRegistered {
            commitment_hex: "0x1".to_string(),
            role_code: 1,
        },
        EventPayload::NodeAdded {
            pseudonym_id: "p1".to_string(),
            node_type: "HUMAN".to_string(),
        },
        EventPayload::AgentConnected {
            pseudonym_id: "a1".to_string(),
            alignment_status: "ALIGNED".to_string(),
        },
    ];

    for p in &payloads {
        emit_event(
            &conn,
            sid,
            p.domain(),
            p.event_type(),
            p.entity_type(),
            "test",
            p,
        )
        .expect("emit should succeed");
    }

    let events = query_events(&conn, sid, &EventFilter::default()).expect("query should succeed");
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].seq, 1);
    assert_eq!(events[1].seq, 2);
    assert_eq!(events[2].seq, 3);
}

#[test]
fn query_events_filters_by_domain() {
    let conn = test_db();
    let sid = seed_server(&conn);

    let payloads = [
        EventPayload::IdentityRegistered {
            commitment_hex: "0x1".to_string(),
            role_code: 1,
        },
        EventPayload::NodeAdded {
            pseudonym_id: "p1".to_string(),
            node_type: "HUMAN".to_string(),
        },
        EventPayload::IdentityVerified {
            commitment_hex: "0x1".to_string(),
            topic: "annex:server:v1".to_string(),
        },
    ];

    for p in &payloads {
        emit_event(
            &conn,
            sid,
            p.domain(),
            p.event_type(),
            p.entity_type(),
            "test",
            p,
        )
        .expect("emit");
    }

    let filter = EventFilter {
        domain: Some(EventDomain::Identity),
        ..Default::default()
    };
    let events = query_events(&conn, sid, &filter).expect("query");
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|e| e.domain == "IDENTITY"));
}

#[test]
fn query_events_filters_by_event_type() {
    let conn = test_db();
    let sid = seed_server(&conn);

    let payloads = [
        EventPayload::NodeAdded {
            pseudonym_id: "p1".to_string(),
            node_type: "HUMAN".to_string(),
        },
        EventPayload::NodePruned {
            pseudonym_id: "p1".to_string(),
        },
        EventPayload::NodeReactivated {
            pseudonym_id: "p1".to_string(),
        },
    ];

    for p in &payloads {
        emit_event(
            &conn,
            sid,
            p.domain(),
            p.event_type(),
            p.entity_type(),
            "p1",
            p,
        )
        .expect("emit");
    }

    let filter = EventFilter {
        event_type: Some("NODE_PRUNED".to_string()),
        ..Default::default()
    };
    let events = query_events(&conn, sid, &filter).expect("query");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "NODE_PRUNED");
}

#[test]
fn query_events_filters_by_entity() {
    let conn = test_db();
    let sid = seed_server(&conn);

    let p1 = EventPayload::AgentConnected {
        pseudonym_id: "agent-1".to_string(),
        alignment_status: "ALIGNED".to_string(),
    };
    let p2 = EventPayload::AgentConnected {
        pseudonym_id: "agent-2".to_string(),
        alignment_status: "PARTIAL".to_string(),
    };

    emit_event(
        &conn,
        sid,
        p1.domain(),
        p1.event_type(),
        p1.entity_type(),
        "agent-1",
        &p1,
    )
    .expect("emit");
    emit_event(
        &conn,
        sid,
        p2.domain(),
        p2.event_type(),
        p2.entity_type(),
        "agent-2",
        &p2,
    )
    .expect("emit");

    let filter = EventFilter {
        entity_id: Some("agent-1".to_string()),
        ..Default::default()
    };
    let events = query_events(&conn, sid, &filter).expect("query");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].entity_id, "agent-1");
}

#[test]
fn query_events_respects_limit() {
    let conn = test_db();
    let sid = seed_server(&conn);

    for i in 0..10 {
        let p = EventPayload::NodeAdded {
            pseudonym_id: format!("p{i}"),
            node_type: "HUMAN".to_string(),
        };
        emit_event(
            &conn,
            sid,
            p.domain(),
            p.event_type(),
            p.entity_type(),
            &format!("p{i}"),
            &p,
        )
        .expect("emit");
    }

    let filter = EventFilter {
        limit: Some(3),
        ..Default::default()
    };
    let events = query_events(&conn, sid, &filter).expect("query");
    assert_eq!(events.len(), 3);
    // Should be the first 3 (ordered by seq ASC).
    assert_eq!(events[0].seq, 1);
    assert_eq!(events[2].seq, 3);
}

#[test]
fn query_events_isolates_servers() {
    let conn = test_db();
    let sid1 = seed_server(&conn);
    conn.execute(
        "INSERT INTO servers (slug, label, policy_json) VALUES ('s2', 'Server 2', '{}')",
        [],
    )
    .expect("insert server 2");
    let sid2 = conn.last_insert_rowid();

    let p = EventPayload::NodeAdded {
        pseudonym_id: "p1".to_string(),
        node_type: "HUMAN".to_string(),
    };

    emit_event(
        &conn,
        sid1,
        p.domain(),
        p.event_type(),
        p.entity_type(),
        "p1",
        &p,
    )
    .expect("emit on s1");

    let events = query_events(&conn, sid2, &EventFilter::default()).expect("query on s2");
    assert!(events.is_empty(), "server 2 should have no events");
}

// ── EventDomain tests ────────────────────────────────────────────────

#[test]
fn event_domain_round_trip() {
    for domain in [
        EventDomain::Identity,
        EventDomain::Presence,
        EventDomain::Federation,
        EventDomain::Agent,
        EventDomain::Moderation,
    ] {
        let s = domain.as_str();
        let restored: EventDomain = s.parse().expect("should parse domain string");
        assert_eq!(restored, domain);
    }
}

#[test]
fn event_domain_from_invalid() {
    assert!("INVALID".parse::<EventDomain>().is_err());
    assert!("".parse::<EventDomain>().is_err());
}

#[test]
fn event_domain_display() {
    assert_eq!(EventDomain::Identity.to_string(), "IDENTITY");
    assert_eq!(EventDomain::Moderation.to_string(), "MODERATION");
}

// ── EventPayload tests ──────────────────────────────────────────────

#[test]
fn event_payload_type_and_domain_consistency() {
    let payloads: Vec<(EventPayload, EventDomain, &str)> = vec![
        (
            EventPayload::IdentityRegistered {
                commitment_hex: "0x1".to_string(),
                role_code: 1,
            },
            EventDomain::Identity,
            "IDENTITY_REGISTERED",
        ),
        (
            EventPayload::IdentityVerified {
                commitment_hex: "0x1".to_string(),
                topic: "t".to_string(),
            },
            EventDomain::Identity,
            "IDENTITY_VERIFIED",
        ),
        (
            EventPayload::PseudonymDerived {
                pseudonym_id: "p".to_string(),
                topic: "t".to_string(),
            },
            EventDomain::Identity,
            "PSEUDONYM_DERIVED",
        ),
        (
            EventPayload::NodeAdded {
                pseudonym_id: "p".to_string(),
                node_type: "HUMAN".to_string(),
            },
            EventDomain::Presence,
            "NODE_ADDED",
        ),
        (
            EventPayload::NodePruned {
                pseudonym_id: "p".to_string(),
            },
            EventDomain::Presence,
            "NODE_PRUNED",
        ),
        (
            EventPayload::NodeReactivated {
                pseudonym_id: "p".to_string(),
            },
            EventDomain::Presence,
            "NODE_REACTIVATED",
        ),
        (
            EventPayload::FederationEstablished {
                remote_url: "u".to_string(),
                alignment_status: "ALIGNED".to_string(),
            },
            EventDomain::Federation,
            "FEDERATION_ESTABLISHED",
        ),
        (
            EventPayload::FederationRealigned {
                remote_url: "u".to_string(),
                alignment_status: "PARTIAL".to_string(),
                previous_status: "ALIGNED".to_string(),
            },
            EventDomain::Federation,
            "FEDERATION_REALIGNED",
        ),
        (
            EventPayload::FederationSevered {
                remote_url: "u".to_string(),
                reason: "conflict".to_string(),
            },
            EventDomain::Federation,
            "FEDERATION_SEVERED",
        ),
        (
            EventPayload::AgentConnected {
                pseudonym_id: "a".to_string(),
                alignment_status: "ALIGNED".to_string(),
            },
            EventDomain::Agent,
            "AGENT_CONNECTED",
        ),
        (
            EventPayload::AgentRealigned {
                pseudonym_id: "a".to_string(),
                alignment_status: "PARTIAL".to_string(),
                previous_status: "ALIGNED".to_string(),
            },
            EventDomain::Agent,
            "AGENT_REALIGNED",
        ),
        (
            EventPayload::AgentDisconnected {
                pseudonym_id: "a".to_string(),
                reason: "policy".to_string(),
            },
            EventDomain::Agent,
            "AGENT_DISCONNECTED",
        ),
        (
            EventPayload::ModerationAction {
                moderator_pseudonym: "m".to_string(),
                action_type: "ban".to_string(),
                target_pseudonym: Some("t".to_string()),
                description: "test".to_string(),
            },
            EventDomain::Moderation,
            "MODERATION_ACTION",
        ),
    ];

    for (payload, expected_domain, expected_type) in payloads {
        assert_eq!(
            payload.domain(),
            expected_domain,
            "domain mismatch for {expected_type}"
        );
        assert_eq!(
            payload.event_type(),
            expected_type,
            "type mismatch for {expected_type}"
        );
    }
}

#[test]
fn event_payload_serialises_to_tagged_json() {
    let payload = EventPayload::ModerationAction {
        moderator_pseudonym: "mod-1".to_string(),
        action_type: "kick".to_string(),
        target_pseudonym: None,
        description: "disruptive behavior".to_string(),
    };

    let json = serde_json::to_string(&payload).expect("should serialise");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("should parse");

    assert_eq!(parsed["event"], "MODERATION_ACTION");
    assert_eq!(parsed["moderator_pseudonym"], "mod-1");
    assert_eq!(parsed["action_type"], "kick");
    assert!(parsed["target_pseudonym"].is_null());
}

// ── Atomic sequence number tests ─────────────────────────────────────

#[test]
fn emit_event_assigns_monotonic_sequence_numbers() {
    let conn = test_db();
    let sid = seed_server(&conn);

    let mut seqs = Vec::new();
    for i in 0..10 {
        let payload = EventPayload::NodeAdded {
            pseudonym_id: format!("p{i}"),
            node_type: "HUMAN".to_string(),
        };
        let event = emit_event(
            &conn,
            sid,
            EventDomain::Presence,
            payload.event_type(),
            payload.entity_type(),
            &format!("p{i}"),
            &payload,
        )
        .expect("emit should succeed");
        seqs.push(event.seq);
    }

    // Verify strictly monotonic increasing
    for window in seqs.windows(2) {
        assert_eq!(
            window[1],
            window[0] + 1,
            "sequence numbers must be strictly monotonic"
        );
    }
    assert_eq!(seqs[0], 1, "first sequence number must be 1");
}

#[test]
fn emit_event_returns_correct_occurred_at() {
    let conn = test_db();
    let sid = seed_server(&conn);

    let payload = EventPayload::NodeAdded {
        pseudonym_id: "p".to_string(),
        node_type: "HUMAN".to_string(),
    };
    let event = emit_event(
        &conn,
        sid,
        EventDomain::Presence,
        payload.event_type(),
        payload.entity_type(),
        "p",
        &payload,
    )
    .expect("emit should succeed");

    // occurred_at should be a valid datetime string
    assert!(
        !event.occurred_at.is_empty(),
        "occurred_at must not be empty"
    );
    assert!(
        event.occurred_at.contains('-'),
        "occurred_at should be a datetime format"
    );
}

// ── Error handling test ──────────────────────────────────────────────

#[test]
fn emit_event_on_missing_table_returns_database_error() {
    // Use a fresh connection without migrations.
    let conn = Connection::open_in_memory().expect("open db");

    let payload = EventPayload::NodeAdded {
        pseudonym_id: "p".to_string(),
        node_type: "HUMAN".to_string(),
    };

    let result = emit_event(
        &conn,
        1,
        EventDomain::Presence,
        payload.event_type(),
        payload.entity_type(),
        "p",
        &payload,
    );

    assert!(
        matches!(result, Err(ObserveError::Database(_))),
        "should return database error when table is missing"
    );
}

// ── Hash chain (migration 038) ─────────────────────────────────────

#[test]
fn event_log_chain_verifies_after_multiple_emits() {
    let conn = test_db();
    let server_id = seed_server(&conn);
    for i in 0..5 {
        let payload = EventPayload::IdentityRegistered {
            commitment_hex: format!("abcd{i:04}"),
            role_code: 1,
        };
        emit_event(
            &conn,
            server_id,
            EventDomain::Identity,
            "identity.registered",
            "identity",
            &format!("c{i}"),
            &payload,
        )
        .expect("emit");
    }
    let bad = crate::store::verify_event_log_chain(&conn, server_id).expect("verify");
    assert!(bad.is_none(), "intact chain should report no inconsistency");
}

#[test]
fn event_log_chain_detects_tampering() {
    let conn = test_db();
    let server_id = seed_server(&conn);
    for i in 0..3 {
        let payload = EventPayload::IdentityRegistered {
            commitment_hex: format!("abcd{i:04}"),
            role_code: 1,
        };
        emit_event(
            &conn,
            server_id,
            EventDomain::Identity,
            "identity.registered",
            "identity",
            &format!("c{i}"),
            &payload,
        )
        .expect("emit");
    }
    // Simulate an operator-level edit: rewrite the payload of seq=2
    // without recomputing the hash. The chain check must flag it.
    conn.execute(
        "UPDATE public_event_log SET payload_json = ?1 WHERE server_id = ?2 AND seq = 2",
        rusqlite::params!["{\"forged\": true}", server_id],
    )
    .expect("tamper");
    let bad = crate::store::verify_event_log_chain(&conn, server_id).expect("verify");
    assert_eq!(bad, Some(2), "chain should flag the tampered row's seq");
}

#[test]
fn backfill_repairs_chain_for_db_upgraded_across_migration_038() {
    let conn = test_db();
    let server_id = seed_server(&conn);

    // Simulate rows that predate migration 038: the ALTER TABLE added
    // prev_hash/event_hash with DEFAULT '', so legacy rows carry empty
    // hashes. Insert three such rows directly (bypassing emit_event).
    for i in 1..=3i64 {
        conn.execute(
            "INSERT INTO public_event_log \
                (server_id, domain, event_type, entity_type, entity_id, seq, \
                 payload_json, occurred_at, prev_hash, event_hash, event_signature) \
             VALUES (?1, 'IDENTITY', 'identity.registered', 'identity', ?2, ?3, \
                     ?4, '2026-01-01 00:00:00', '', '', NULL)",
            rusqlite::params![
                server_id,
                format!("c{i}"),
                i,
                format!("{{\"commitment_hex\":\"leg{i}\",\"role_code\":1}}"),
            ],
        )
        .expect("insert legacy row");
    }

    // A fresh emit after the upgrade links to the last legacy row's empty
    // hash, so the live chain is broken too.
    emit_event(
        &conn,
        server_id,
        EventDomain::Identity,
        "identity.registered",
        "identity",
        "c4",
        &EventPayload::IdentityRegistered {
            commitment_hex: "new4".to_string(),
            role_code: 1,
        },
    )
    .expect("emit");

    // Pre-backfill: the chain is broken from the very first legacy row.
    assert_eq!(
        crate::store::verify_event_log_chain(&conn, server_id).expect("verify"),
        Some(1),
        "upgraded DB should report a broken chain at the first legacy row"
    );

    // Backfill rebuilds the chain from GENESIS.
    let repaired = crate::store::backfill_event_log_chain(&conn).expect("backfill");
    assert_eq!(repaired, 1, "exactly one server's chain should be rebuilt");

    // Post-backfill: chain verifies end-to-end.
    assert!(
        crate::store::verify_event_log_chain(&conn, server_id)
            .expect("verify")
            .is_none(),
        "chain should be intact after backfill"
    );

    // The live chain recovers: a subsequent emit links to the repaired
    // hash and the chain still verifies.
    emit_event(
        &conn,
        server_id,
        EventDomain::Identity,
        "identity.registered",
        "identity",
        "c5",
        &EventPayload::IdentityRegistered {
            commitment_hex: "new5".to_string(),
            role_code: 1,
        },
    )
    .expect("emit");
    assert!(
        crate::store::verify_event_log_chain(&conn, server_id)
            .expect("verify")
            .is_none(),
        "chain should remain intact after a post-backfill emit"
    );

    // Idempotent: a second backfill is a no-op on the now-healthy chain.
    assert_eq!(
        crate::store::backfill_event_log_chain(&conn).expect("backfill"),
        0,
        "second backfill should repair nothing"
    );
}

// ── Per-event Ed25519 signatures (ADR-0013 follow-up) ──────────────

fn test_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::generate(&mut rand_core_10::UnwrapErr(getrandom_04::SysRng))
}

fn emit_signed_n(conn: &Connection, server_id: i64, key: &ed25519_dalek::SigningKey, n: usize) {
    for i in 0..n {
        let payload = EventPayload::IdentityRegistered {
            commitment_hex: format!("abcd{i:04}"),
            role_code: 1,
        };
        crate::store::emit_event_signed(
            conn,
            server_id,
            EventDomain::Identity,
            "identity.registered",
            "identity",
            &format!("c{i}"),
            &payload,
            key,
        )
        .expect("signed emit");
    }
}

#[test]
fn emit_event_signed_produces_verifiable_signatures() {
    let conn = test_db();
    let server_id = seed_server(&conn);
    let key = test_signing_key();
    emit_signed_n(&conn, server_id, &key, 3);

    // Every row carries a 128-char hex signature.
    let unsigned: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM public_event_log \
             WHERE server_id = ?1 AND (event_signature IS NULL OR LENGTH(event_signature) != 128)",
            rusqlite::params![server_id],
            |row| row.get(0),
        )
        .expect("count");
    assert_eq!(
        unsigned, 0,
        "every signed emit must store a 128-hex signature"
    );

    assert!(
        crate::store::verify_event_log_signatures(&conn, server_id, &key.verifying_key())
            .expect("verify")
            .is_none(),
        "signatures from the emitting key must verify"
    );
    assert!(
        crate::store::verify_event_log_chain(&conn, server_id)
            .expect("verify")
            .is_none(),
        "hash chain must remain intact alongside signatures"
    );
}

#[test]
fn signature_verify_detects_full_chain_rewrite_without_key() {
    let conn = test_db();
    let server_id = seed_server(&conn);
    let key = test_signing_key();
    emit_signed_n(&conn, server_id, &key, 3);

    // The attack the hash chain alone cannot detect: an attacker with
    // file access edits a payload AND recomputes every hash in the
    // chain so verify_event_log_chain passes. They cannot re-sign
    // because the signing key never touches the disk file.
    conn.execute(
        "UPDATE public_event_log SET payload_json = ?1 WHERE server_id = ?2 AND seq = 2",
        rusqlite::params!["{\"forged\": true}", server_id],
    )
    .expect("tamper");

    // Attacker-side chain recompute (no key).
    let rows: Vec<(i64, String, String, String, String, String, String)> = {
        let mut stmt = conn
            .prepare(
                "SELECT seq, domain, event_type, entity_type, entity_id, \
                        payload_json, occurred_at \
                 FROM public_event_log WHERE server_id = ?1 ORDER BY seq ASC",
            )
            .expect("prepare");
        let mapped = stmt
            .query_map(rusqlite::params![server_id], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })
            .expect("query");
        mapped.collect::<Result<Vec<_>, _>>().expect("rows")
    };
    let mut prev = "GENESIS".to_string();
    for (seq, domain, event_type, entity_type, entity_id, payload_json, occurred_at) in &rows {
        let h = crate::store::compute_event_hash(
            server_id,
            *seq,
            domain,
            event_type,
            entity_type,
            entity_id,
            payload_json,
            occurred_at,
            &prev,
        );
        conn.execute(
            "UPDATE public_event_log SET prev_hash = ?1, event_hash = ?2 \
             WHERE server_id = ?3 AND seq = ?4",
            rusqlite::params![prev, h, server_id, seq],
        )
        .expect("rewrite");
        prev = h;
    }

    assert!(
        crate::store::verify_event_log_chain(&conn, server_id)
            .expect("verify")
            .is_none(),
        "hash chain alone is blind to a full rewrite — that is the gap signatures close"
    );
    assert_eq!(
        crate::store::verify_event_log_signatures(&conn, server_id, &key.verifying_key())
            .expect("verify"),
        Some(2),
        "signature verification must flag the first rewritten row"
    );
}

#[test]
fn signature_verify_skips_unsigned_legacy_rows() {
    let conn = test_db();
    let server_id = seed_server(&conn);
    let key = test_signing_key();

    // One unsigned (legacy) row followed by one signed row.
    let payload = EventPayload::IdentityRegistered {
        commitment_hex: "legacy".to_string(),
        role_code: 1,
    };
    emit_event(
        &conn,
        server_id,
        EventDomain::Identity,
        "identity.registered",
        "identity",
        "legacy",
        &payload,
    )
    .expect("unsigned emit");
    emit_signed_n(&conn, server_id, &key, 1);

    assert!(
        crate::store::verify_event_log_signatures(&conn, server_id, &key.verifying_key())
            .expect("verify")
            .is_none(),
        "NULL-signature legacy rows are skipped, signed rows verify"
    );
}

#[test]
fn signature_verify_rejects_wrong_key() {
    let conn = test_db();
    let server_id = seed_server(&conn);
    let key = test_signing_key();
    emit_signed_n(&conn, server_id, &key, 2);

    let other = test_signing_key();
    assert_eq!(
        crate::store::verify_event_log_signatures(&conn, server_id, &other.verifying_key())
            .expect("verify"),
        Some(1),
        "signatures must not verify under a different server key"
    );
}

#[test]
fn backfill_clears_signatures_on_rewritten_rows() {
    let conn = test_db();
    let server_id = seed_server(&conn);
    let key = test_signing_key();
    emit_signed_n(&conn, server_id, &key, 3);

    // Break the chain so backfill rewrites this server's rows.
    conn.execute(
        "UPDATE public_event_log SET event_hash = '' WHERE server_id = ?1 AND seq = 1",
        rusqlite::params![server_id],
    )
    .expect("corrupt");

    assert_eq!(
        crate::store::backfill_event_log_chain(&conn).expect("backfill"),
        1,
        "backfill should repair the corrupted chain"
    );
    assert!(
        crate::store::verify_event_log_chain(&conn, server_id)
            .expect("verify")
            .is_none(),
        "chain must verify after backfill"
    );

    // Rewritten rows must NOT carry re-attested signatures.
    let signed: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM public_event_log \
             WHERE server_id = ?1 AND event_signature IS NOT NULL",
            rusqlite::params![server_id],
            |row| row.get(0),
        )
        .expect("count");
    assert_eq!(
        signed, 0,
        "backfill must clear signatures it cannot honestly re-attest"
    );
    assert!(
        crate::store::verify_event_log_signatures(&conn, server_id, &key.verifying_key())
            .expect("verify")
            .is_none(),
        "all-unsigned log passes signature verification (rows are skipped)"
    );
}

#[test]
fn unsigned_emit_leaves_signature_null() {
    let conn = test_db();
    let server_id = seed_server(&conn);
    let payload = EventPayload::IdentityRegistered {
        commitment_hex: "x".to_string(),
        role_code: 1,
    };
    emit_event(
        &conn,
        server_id,
        EventDomain::Identity,
        "identity.registered",
        "identity",
        "x",
        &payload,
    )
    .expect("emit");

    let sig: Option<String> = conn
        .query_row(
            "SELECT event_signature FROM public_event_log WHERE server_id = ?1",
            rusqlite::params![server_id],
            |row| row.get(0),
        )
        .expect("read");
    assert_eq!(sig, None, "unsigned emit must store NULL signature");
}
