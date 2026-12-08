use crate::db::create_agreement;
use annex_types::ServerPolicy;
use annex_vrp::{
    validate_federation_handshake, ServerPolicyRoot, VrpAlignmentConfig, VrpAlignmentStatus,
    VrpCapabilitySharingContract, VrpError, VrpFederationHandshake, VrpTransferAcceptanceConfig,
    VrpValidationReport,
};
use rusqlite::Connection;
use thiserror::Error;

/// Errors that can occur during a federation handshake.
#[derive(Debug, Error)]
pub enum HandshakeError {
    #[error("Database error: {0}")]
    DbError(#[from] rusqlite::Error),
    #[error("Unknown remote instance")]
    UnknownRemoteInstance,
    #[error("VRP error: {0}")]
    Vrp(#[from] VrpError),
    #[error("Federation alignment conflict: handshake rejected")]
    AlignmentConflict,
}

/// Processes an incoming federation handshake from a peer server.
///
/// This function:
/// 1. Derives the local server's policy root and anchor.
/// 2. Defines the local capability contract and transfer acceptance config.
/// 3. Validates the incoming handshake using `annex-vrp`.
/// 4. Persists the resulting agreement in the database.
pub fn process_incoming_handshake(
    conn: &mut Connection,
    local_server_id: i64,
    local_policy: &ServerPolicy,
    remote_instance_id: i64,
    handshake: &VrpFederationHandshake,
) -> Result<VrpValidationReport, HandshakeError> {
    let report = validate_handshake(local_policy, handshake)?;
    create_agreement(conn, local_server_id, remote_instance_id, &report, Some(handshake))?;
    Ok(report)
}

/// The caller holds the native authority and commits the handshake event
/// together with the agreement under this exact writer transaction.
pub fn process_incoming_handshake_in_transaction(
    tx: &rusqlite::Transaction<'_>,
    local_server_id: i64,
    local_policy: &ServerPolicy,
    remote_instance_id: i64,
    handshake: &VrpFederationHandshake,
) -> Result<VrpValidationReport, HandshakeError> {
    let report = validate_handshake(local_policy, handshake)?;
    crate::db::create_agreement_in_transaction(tx, local_server_id, remote_instance_id, &report, Some(handshake))?;
    Ok(report)
}

fn validate_handshake(
    local_policy: &ServerPolicy,
    handshake: &VrpFederationHandshake,
) -> Result<VrpValidationReport, HandshakeError> {
    // 1. Derive local policy root and anchor
    let local_policy_root = ServerPolicyRoot::from_policy(local_policy);
    let local_anchor = local_policy_root.to_anchor_snapshot()?;

    // 2. Define local capability contract
    // In a real implementation, this would be more granular based on policy.
    let mut offered_capabilities = Vec::new();
    if local_policy.voice_enabled {
        offered_capabilities.push("voice".to_string());
    }
    if local_policy.federation_enabled {
        offered_capabilities.push("federation".to_string());
    }

    let required_capabilities = local_policy.agent_required_capabilities.clone();

    let local_contract = VrpCapabilitySharingContract {
        required_capabilities,
        offered_capabilities,
        redacted_topics: vec![],
        ..VrpCapabilitySharingContract::from_policy(local_policy)
    };

    // 3. Define alignment config
    let alignment_config = VrpAlignmentConfig {
        semantic_alignment_required: true,
        min_alignment_score: local_policy.agent_min_alignment_score,
    };

    // 4. Define transfer acceptance config
    // Full knowledge requires explicit operator opt-in as well as alignment.
    let transfer_config = VrpTransferAcceptanceConfig {
        allow_reflection_summaries: local_policy.federation_enabled
            && local_policy.allow_reflection_summaries,
        allow_full_knowledge: local_policy.federation_enabled && local_policy.allow_full_knowledge,
    };

    // 5. Validate handshake
    let report = validate_federation_handshake(
        &local_anchor,
        &local_contract,
        handshake,
        &alignment_config,
        &transfer_config,
    );

    // 6. Reject Conflict handshakes — do NOT persist an agreement.
    // Persisting a Conflict agreement could leave a stale record that
    // downstream code (relay, RTX delivery) might treat as valid.
    if report.alignment_status == VrpAlignmentStatus::Conflict {
        return Err(HandshakeError::AlignmentConflict);
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use annex_vrp::{VrpAnchorSnapshot, VrpCapabilitySharingContract};

    fn setup_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute(
            "CREATE TABLE federation_agreements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                local_server_id INTEGER NOT NULL,
                remote_instance_id INTEGER NOT NULL,
                alignment_status TEXT NOT NULL,
                transfer_scope TEXT NOT NULL,
                agreement_json TEXT NOT NULL,
                remote_handshake_json TEXT,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            )",
            [],
        )
        .unwrap();
        conn
    }

    #[test]
    fn test_process_handshake() {
        let mut conn = setup_db();

        let policy = ServerPolicy::default();
        let anchor = VrpAnchorSnapshot::new(&[], &[]).unwrap();
        let contract = VrpCapabilitySharingContract {
            required_capabilities: vec![],
            offered_capabilities: vec![],
            redacted_topics: vec![],
            ..Default::default()
        };
        let handshake = VrpFederationHandshake {
            anchor_snapshot: anchor,
            capability_contract: contract,
            scorer: None,
        };

        let report = process_incoming_handshake(&mut conn, 1, &policy, 10, &handshake).unwrap();
        assert_eq!(
            report.alignment_status,
            annex_vrp::VrpAlignmentStatus::Aligned
        );

        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM federation_agreements", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn full_knowledge_requires_operator_opt_in_and_federation() {
        use annex_vrp::VrpTransferScope;
        for (enabled, full, reflection, expected) in [
            (true, false, true, VrpTransferScope::ReflectionSummariesOnly),
            (true, true, true, VrpTransferScope::FullKnowledgeBundle),
            (true, false, false, VrpTransferScope::NoTransfer),
            (false, true, true, VrpTransferScope::NoTransfer),
        ] {
            let mut conn = setup_db();
            let policy = ServerPolicy {
                federation_enabled: enabled,
                allow_full_knowledge: full,
                allow_reflection_summaries: reflection,
                ..Default::default()
            };
            let handshake = VrpFederationHandshake {
                anchor_snapshot: VrpAnchorSnapshot::new(&[], &[]).unwrap(),
                capability_contract: VrpCapabilitySharingContract {
                    required_capabilities: vec![],
                    offered_capabilities: vec![],
                    redacted_topics: vec![],
                    ..Default::default()
                },
                scorer: None,
            };
            let report = process_incoming_handshake(&mut conn, 1, &policy, 10, &handshake).unwrap();
            assert_eq!(report.transfer_scope, expected);
            let stored: String = conn
                .query_row(
                    "SELECT transfer_scope FROM federation_agreements",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(stored, expected.to_string());
        }
    }

    #[test]
    fn conflict_handshake_rejected_no_agreement_persisted() {
        let mut conn = setup_db();

        // Local policy has prohibited actions; remote anchor has different ones.
        // This triggers a prohibited_actions_hash mismatch → Conflict.
        let policy = ServerPolicy {
            prohibited_actions: vec!["violence".to_string()],
            ..ServerPolicy::default()
        };

        // Remote anchor with different prohibited actions
        let remote_anchor = VrpAnchorSnapshot::new(&[], &["spam".to_string()]).unwrap();
        let contract = VrpCapabilitySharingContract {
            required_capabilities: vec![],
            offered_capabilities: vec![],
            redacted_topics: vec![],
            ..Default::default()
        };
        let handshake = VrpFederationHandshake {
            anchor_snapshot: remote_anchor,
            capability_contract: contract,
            scorer: None,
        };

        let result = process_incoming_handshake(&mut conn, 1, &policy, 10, &handshake);
        assert!(result.is_err(), "Conflict handshake must be rejected");
        assert!(
            matches!(result.unwrap_err(), HandshakeError::AlignmentConflict),
            "Error must be AlignmentConflict"
        );

        // No agreement should have been persisted
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM federation_agreements", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0, "no agreement should be persisted for Conflict");
    }
}
