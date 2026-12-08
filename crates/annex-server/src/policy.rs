//! Policy management and re-evaluation logic.

use crate::{api::ApiError, AppState};
use annex_observe::EventPayload;
use annex_types::PresenceEvent;
use annex_vrp::{
    validate_federation_handshake, ServerPolicyRoot, VrpAlignmentConfig, VrpAlignmentStatus,
    VrpAnchorSnapshot, VrpCapabilitySharingContract, VrpFederationHandshake,
    VrpTransferAcceptanceConfig,
};
use std::sync::Arc;

/// Recalculates alignment for all active agents based on the current server policy.
///
/// This should be called whenever the server policy is updated.
pub async fn recalculate_agent_alignments(state: Arc<AppState>) -> Result<(), ApiError> {
    // 1. Get Server Policy (Read Lock)
    let policy = state
        .policy
        .read()
        .map_err(|_| ApiError::InternalServerError("policy lock poisoned".to_string()))?
        .clone();

    // 2. Prepare Validation Context
    let local_root = ServerPolicyRoot::from_policy(&policy);
    let local_anchor = local_root.to_anchor_snapshot().map_err(|e| {
        ApiError::InternalServerError(format!("failed to create anchor snapshot: {e}"))
    })?;

    let mut offered_capabilities = Vec::new();
    if policy.voice_enabled {
        offered_capabilities.push("VOICE".to_string());
    }
    if policy.federation_enabled {
        offered_capabilities.push("FEDERATION".to_string());
    }
    offered_capabilities.push("TEXT".to_string());
    offered_capabilities.push("VRP".to_string());

    let local_contract = VrpCapabilitySharingContract {
        required_capabilities: policy.agent_required_capabilities.clone(),
        offered_capabilities,
        redacted_topics: vec![],
        ..VrpCapabilitySharingContract::from_policy(&policy)
    };

    let alignment_config = VrpAlignmentConfig {
        semantic_alignment_required: true,
        min_alignment_score: policy.agent_min_alignment_score,
    };

    let transfer_config = VrpTransferAcceptanceConfig {
        allow_reflection_summaries: policy.allow_reflection_summaries,
        allow_full_knowledge: policy.allow_full_knowledge,
    };

    let state_clone = state.clone();

    // 3. Process Agents in Background (wrapped in a transaction for atomicity)
    let agents_to_disconnect = tokio::task::spawn_blocking(move || -> Result<Vec<String>, ApiError> {
      crate::federation_authority::with_transaction(&state_clone, || {
       (|| -> Result<Vec<String>, ApiError> {
        let mut conn = state_clone
            .pool
            .get()
            .map_err(|e| ApiError::InternalServerError(format!("db connection failed: {e}")))?;

        // IMMEDIATE. Every write transaction in this codebase takes the
        // RESERVED lock at BEGIN: a DEFERRED one reads a WAL snapshot first
        // and then has to upgrade, and if another connection committed in
        // between SQLite answers SQLITE_BUSY_SNAPSHOT immediately — the busy
        // handler is never called, so `busy_timeout` cannot help. That is
        // what made message sends fail intermittently with "database is
        // locked"; see `ws_send_immediate_tx.rs`.
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| {
            ApiError::InternalServerError(format!("failed to begin transaction: {e}"))
        })?;

        let (agents_to_update, agents_to_disconnect) = {
            let mut stmt = tx
                .prepare(
                    "SELECT pseudonym_id, alignment_status, transfer_scope, capability_contract_json, anchor_snapshot_json
                     FROM agent_registrations
                     WHERE active = 1 AND server_id = ?1"
                )
                .map_err(|e| ApiError::InternalServerError(format!("prepare failed: {e}")))?;

            let agent_iter = stmt
                .query_map([state_clone.server_id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<String>>(4)?,
                    ))
                })
                .map_err(|e| ApiError::InternalServerError(format!("query failed: {e}")))?;

            let mut updates = Vec::new();
            let mut disconnects = Vec::new();

            for agent in agent_iter {
                let (pseudonym, old_alignment_str, old_scope_str, contract_json, anchor_json) =
                    agent.map_err(|e| ApiError::InternalServerError(format!("row error: {e}")))?;

                let anchor_json = match anchor_json {
                    Some(json) => json,
                    None => {
                        tracing::warn!("Agent {} has no anchor snapshot, skipping re-evaluation", pseudonym);
                        continue;
                    }
                };

                // Skip the agent, do not abort the sweep.
                //
                // A MISSING anchor is tolerated two lines up with a warning and
                // a `continue`; a malformed one used to take out the entire
                // re-evaluation with a 500, so one corrupt row meant no agent
                // was re-evaluated at all. It also discarded serde's message,
                // which is the only thing that says WHICH field is wrong — so
                // the operator got "failed to parse anchor" about a row the
                // response did not name, from a sweep that had processed an
                // unknown number of agents before giving up.
                let anchor: VrpAnchorSnapshot = match serde_json::from_str(&anchor_json) {
                    Ok(a) => a,
                    Err(e) => {
                        tracing::warn!(
                            agent = %pseudonym,
                            "anchor snapshot is malformed, skipping re-evaluation: {e}"
                        );
                        continue;
                    }
                };

                let contract: VrpCapabilitySharingContract =
                    match serde_json::from_str(&contract_json) {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::warn!(
                                agent = %pseudonym,
                                "capability contract is malformed, skipping re-evaluation: {e}"
                            );
                            continue;
                        }
                    };

                // Re-evaluating a LOCAL agent's stored anchor, not talking to
                // a peer — the agent declared no scorer and this server is the
                // only one measuring, so there is nothing to compare against.
                let handshake = VrpFederationHandshake {
                    anchor_snapshot: anchor,
                    capability_contract: contract,
                    scorer: None,
                };

                let report = validate_federation_handshake(
                    &local_anchor,
                    &local_contract,
                    &handshake,
                    &alignment_config,
                    &transfer_config,
                );

                let new_alignment_str = report.alignment_status.to_string();
                let new_scope_str = report.transfer_scope.to_string();

                if new_alignment_str != old_alignment_str || new_scope_str != old_scope_str {
                    if report.alignment_status == VrpAlignmentStatus::Conflict {
                        disconnects.push(pseudonym.clone());
                        updates.push((pseudonym, old_alignment_str, report, false)); // active = false
                    } else {
                        updates.push((pseudonym, old_alignment_str, report, true)); // active = true
                    }
                }
            }
            (updates, disconnects)
        };

        // Publish presence only after the signed event and mutation commit.
        let mut presence_events = Vec::new();
        // Apply updates within the transaction
        for (pseudonym, previous_status, report, active) in agents_to_update {
             let active_int = if active { 1 } else { 0 };
             tx.execute(
                "UPDATE agent_registrations SET
                    alignment_status = ?1,
                    transfer_scope = ?2,
                    active = ?3,
                    updated_at = datetime('now')
                 WHERE server_id = ?4 AND pseudonym_id = ?5",
                rusqlite::params![
                    report.alignment_status.to_string(),
                    report.transfer_scope.to_string(),
                    active_int,
                    state_clone.server_id,
                    pseudonym
                ],
            ).map_err(|e| ApiError::InternalServerError(format!("update failed: {e}")))?;

            // A deactivated agent's TOKENS have to stop verifying too.
            //
            // The sweep used to set `active = 0` and close the current socket,
            // and stop there. `platform_identities.active` was untouched, so
            // `auth_middleware` still accepted the agent's session token; it
            // reconnected and carried on. `AgentDisconnected` went into the
            // audit log about an agent that had not been disconnected in any
            // durable sense. Bumping the token epoch inside THIS transaction
            // means the deactivation and the revocation commit together —
            // revoking afterwards would leave a window in which the row says
            // inactive and the token still works.
            if !active {
                crate::rtx_authority::retire_pseudonym(&tx, &state_clone, &pseudonym)
                    .map_err(|_| ApiError::Unauthorized("Author retirement did not commit".into()))?;
                match annex_identity::platform::bump_token_epoch(
                    &tx,
                    state_clone.server_id,
                    &pseudonym,
                ) {
                    Ok(epoch) => tracing::info!(
                        agent = %pseudonym,
                        token_epoch = epoch,
                        "conflict-aligned agent's sessions revoked",
                    ),
                    // An agent registration with no platform identity is a
                    // broken row, not a reason to abandon the sweep.
                    Err(e) => tracing::warn!(
                        agent = %pseudonym,
                        "could not revoke sessions for a deactivated agent: {e}",
                    ),
                }
            }

            presence_events.push(PresenceEvent::NodeUpdated {
                pseudonym_id: pseudonym.clone(),
                active,
            });

            // Emit to persistent event log
            if active {
                let observe_payload = EventPayload::AgentRealigned {
                    pseudonym_id: pseudonym.clone(),
                    alignment_status: report.alignment_status.to_string(),
                    previous_status,
                };
                crate::emit_and_broadcast(
                    &tx,
                    state_clone.server_id,
                    &pseudonym,
                    &observe_payload,
                    &state_clone.observe_tx,
                    &state_clone,
                ).map_err(|e| ApiError::InternalServerError(format!("event publication failed: {e}")))?;
            } else {
                let observe_payload = EventPayload::AgentDisconnected {
                    pseudonym_id: pseudonym.clone(),
                    reason: "policy_conflict".to_string(),
                };
                crate::emit_and_broadcast(
                    &tx,
                    state_clone.server_id,
                    &pseudonym,
                    &observe_payload,
                    &state_clone.observe_tx,
                    &state_clone,
                ).map_err(|e| ApiError::InternalServerError(format!("event publication failed: {e}")))?;
            }
        }

        crate::federation_authority::before_commit(&state_clone)
            .map_err(|_| ApiError::Unauthorized("Authority changed before policy commit".into()))?;
        tx.commit().map_err(|e| {
            ApiError::InternalServerError(format!("failed to commit transaction: {e}"))
        })?;

        for event in presence_events {
            let _ = state_clone.presence_tx.send(event);
        }
        Ok(agents_to_disconnect)
       })().map_err(anyhow::Error::from)
      }).map_err(|error| match error.downcast::<ApiError>() {
          Ok(error) => error,
          Err(_) => ApiError::Unauthorized("Current authority is required for policy changes".into()),
      })
    })
    .await
    .map_err(|e| ApiError::InternalServerError(format!("task join error: {e}")))??;

    // Disconnect users (must be done in async context)
    for pseudonym in agents_to_disconnect {
        state.connection_manager.disconnect_user(&pseudonym).await;
    }

    Ok(())
}

/// Recalculates alignment for all active federation agreements based on the current server policy.
pub async fn recalculate_federation_agreements(state: Arc<AppState>) -> Result<(), ApiError> {
    // 1. Get Server Policy (Read Lock)
    let policy = state
        .policy
        .read()
        .map_err(|_| ApiError::InternalServerError("policy lock poisoned".to_string()))?
        .clone();

    // 2. Prepare Validation Context
    let local_root = ServerPolicyRoot::from_policy(&policy);
    let local_anchor = local_root.to_anchor_snapshot().map_err(|e| {
        ApiError::InternalServerError(format!("failed to create anchor snapshot: {e}"))
    })?;

    let mut offered_capabilities = Vec::new();
    if policy.voice_enabled {
        offered_capabilities.push("VOICE".to_string());
    }
    if policy.federation_enabled {
        offered_capabilities.push("FEDERATION".to_string());
    }
    offered_capabilities.push("TEXT".to_string());
    offered_capabilities.push("VRP".to_string());

    let local_contract = VrpCapabilitySharingContract {
        required_capabilities: policy.agent_required_capabilities.clone(),
        offered_capabilities,
        redacted_topics: vec![],
        ..VrpCapabilitySharingContract::from_policy(&policy)
    };

    let alignment_config = VrpAlignmentConfig {
        semantic_alignment_required: true,
        min_alignment_score: policy.agent_min_alignment_score,
    };

    let transfer_config = VrpTransferAcceptanceConfig {
        allow_reflection_summaries: policy.federation_enabled && policy.allow_reflection_summaries,
        allow_full_knowledge: policy.federation_enabled && policy.allow_full_knowledge,
    };

    let state_clone = state.clone();

    // 3. Process in Background (wrapped in a transaction for atomicity)
    let affected_peers = tokio::task::spawn_blocking(move || {
      crate::federation_authority::with_transaction(&state_clone, || {
       (|| -> Result<Vec<(String, i64)>, ApiError> {
        let mut presence_events = Vec::new();
        let mut conn = state_clone
            .pool
            .get()
            .map_err(|e| ApiError::InternalServerError(format!("db connection failed: {e}")))?;

        // IMMEDIATE. Every write transaction in this codebase takes the
        // RESERVED lock at BEGIN: a DEFERRED one reads a WAL snapshot first
        // and then has to upgrade, and if another connection committed in
        // between SQLite answers SQLITE_BUSY_SNAPSHOT immediately — the busy
        // handler is never called, so `busy_timeout` cannot help. That is
        // what made message sends fail intermittently with "database is
        // locked"; see `ws_send_immediate_tx.rs`.
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| {
            ApiError::InternalServerError(format!("failed to begin transaction: {e}"))
        })?;

        let updates = {
            let mut stmt = tx
                .prepare(
                    "SELECT fa.id, i.base_url, fa.alignment_status, fa.transfer_scope, fa.remote_handshake_json, fa.remote_instance_id
                     FROM federation_agreements fa
                     JOIN instances i ON fa.remote_instance_id = i.id
                     WHERE fa.active = 1 AND fa.local_server_id = ?1",
                )
                .map_err(|e| ApiError::InternalServerError(format!("prepare failed: {e}")))?;

            let iter = stmt
                .query_map(rusqlite::params![state_clone.server_id], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                })
                .map_err(|e| ApiError::InternalServerError(format!("query failed: {e}")))?;

            let mut updates = Vec::new();

            for row in iter {
                let (id, base_url, old_alignment_str, old_scope_str, handshake_json, remote_instance_id) =
                    row.map_err(|e| ApiError::InternalServerError(format!("row error: {e}")))?;

                let handshake_json = match handshake_json {
                    Some(json) => json,
                    None => {
                        tracing::warn!(
                            "Federation agreement {} ({}) has no handshake data, skipping re-evaluation",
                            id,
                            base_url
                        );
                        continue;
                    }
                };

                // As above: a missing handshake is skipped with a warning, so a
                // malformed one must be too rather than aborting every other
                // agreement's re-evaluation.
                let handshake: VrpFederationHandshake =
                    match serde_json::from_str(&handshake_json) {
                        Ok(h) => h,
                        Err(e) => {
                            tracing::warn!(
                                agreement = id,
                                peer = %base_url,
                                "handshake data is malformed, skipping re-evaluation: {e}"
                            );
                            continue;
                        }
                    };

                let report = validate_federation_handshake(
                    &local_anchor,
                    &local_contract,
                    &handshake,
                    &alignment_config,
                    &transfer_config,
                );

                let new_alignment_str = report.alignment_status.to_string();
                let new_scope_str = report.transfer_scope.to_string();

                if new_alignment_str != old_alignment_str || new_scope_str != old_scope_str {
                    updates.push((id, base_url, old_alignment_str, report, remote_instance_id));
                }
            }
            updates
        };

        // Apply updates within the transaction
        let mut affected_peers: Vec<(String, i64)> = Vec::new();
        for (id, base_url, previous_status, report, remote_instance_id) in updates {
            let active_int = if report.alignment_status == VrpAlignmentStatus::Conflict {
                0
            } else {
                1
            };

            // Serialize updated report
            let report_json = serde_json::to_string(&report).map_err(|e| {
                ApiError::InternalServerError(format!("failed to serialize report: {e}"))
            })?;

            tx.execute(
                "UPDATE federation_agreements SET
                    alignment_status = ?1,
                    transfer_scope = ?2,
                    agreement_json = ?3,
                    active = ?4,
                    updated_at = datetime('now')
                 WHERE id = ?5",
                rusqlite::params![
                    report.alignment_status.to_string(),
                    report.transfer_scope.to_string(),
                    report_json,
                    active_int,
                    id
                ],
            )
            .map_err(|e| ApiError::InternalServerError(format!("update failed: {e}")))?;

            // Emit Event (SSE broadcast + persistent log)
            if report.alignment_status == VrpAlignmentStatus::Conflict {
                tracing::info!(
                    "Federation severed with {} due to policy conflict",
                    base_url
                );
                presence_events.push(PresenceEvent::FederationSevered {
                    remote_base_url: base_url.clone(),
                });

                let observe_payload = EventPayload::FederationSevered {
                    remote_url: base_url.clone(),
                    reason: "policy_conflict".to_string(),
                };
                crate::emit_and_broadcast(
                    &tx,
                    state_clone.server_id,
                    &base_url,
                    &observe_payload,
                    &state_clone.observe_tx,
                    &state_clone,
                ).map_err(|e| ApiError::InternalServerError(format!("event publication failed: {e}")))?;
            } else {
                tracing::info!(
                    "Federation realigned with {}: {}",
                    base_url,
                    report.alignment_status
                );
                // Map VrpAlignmentStatus to annex_types::AlignmentStatus
                let status = match report.alignment_status {
                    VrpAlignmentStatus::Aligned => annex_types::AlignmentStatus::Aligned,
                    VrpAlignmentStatus::Partial => annex_types::AlignmentStatus::Partial,
                    VrpAlignmentStatus::Conflict => annex_types::AlignmentStatus::Conflict,
                };

                presence_events.push(PresenceEvent::FederationRealigned {
                        remote_base_url: base_url.clone(),
                        alignment_status: status,
                    });

                let observe_payload = EventPayload::FederationRealigned {
                    remote_url: base_url.clone(),
                    alignment_status: report.alignment_status.to_string(),
                    previous_status,
                };
                crate::emit_and_broadcast(
                    &tx,
                    state_clone.server_id,
                    &base_url,
                    &observe_payload,
                    &state_clone.observe_tx,
                    &state_clone,
                ).map_err(|e| ApiError::InternalServerError(format!("event publication failed: {e}")))?;
            }

            // Track this peer for outbound re-handshake notification
            affected_peers.push((base_url, remote_instance_id));
        }

        crate::federation_authority::before_commit(&state_clone)
            .map_err(|_| ApiError::Unauthorized("Authority changed before federation policy commit".into()))?;
        tx.commit().map_err(|e| {
            ApiError::InternalServerError(format!("failed to commit transaction: {e}"))
        })?;

        for event in presence_events {
            let _ = state_clone.presence_tx.send(event);
        }
        Ok(affected_peers)
       })().map_err(anyhow::Error::from)
      }).map_err(|error| match error.downcast::<ApiError>() {
          Ok(error) => error,
          Err(_) => ApiError::Unauthorized("Current authority is required for federation policy changes".into()),
      })
    })
    .await
    .map_err(|e| ApiError::InternalServerError(format!("task join error: {e}")))??;

    // Initiate outbound re-handshakes to peers whose alignment changed
    if !affected_peers.is_empty() {
        let state_for_notify = state.clone();
        tokio::spawn(async move {
            notify_federation_peers_of_policy_change(state_for_notify, affected_peers).await;
        });
    }

    Ok(())
}

/// The exact existing handshake payload is signed only by current native custody.
pub fn handshake_payload(
    state: &AppState,
    handshake: &VrpFederationHandshake,
) -> Result<serde_json::Value, String> {
    let public_url = state.get_public_url();
    let handshake_json = serde_json::to_string(handshake).map_err(|e| e.to_string())?;
    let signature = crate::federation_authority::sign(
        state, "annex-federation", format!("{public_url}\n{handshake_json}").as_bytes(),
    ).map_err(|_| "current native issuer refused the handshake".to_string())?;
    let mut body = serde_json::to_value(handshake).map_err(|e| e.to_string())?;
    let object = body.as_object_mut().ok_or("invalid handshake object")?;
    object.insert("base_url".into(), serde_json::Value::String(public_url));
    object.insert("signature".into(), serde_json::Value::String(signature));
    Ok(body)
}

fn current_handshake(policy: &annex_types::ServerPolicy) -> Result<VrpFederationHandshake, String> {
    if !policy.federation_enabled { return Err("federation is disabled by current policy".into()); }
    let local_anchor = ServerPolicyRoot::from_policy(policy).to_anchor_snapshot().map_err(|e| e.to_string())?;
    let mut offered_capabilities = vec!["FEDERATION".to_string(), "TEXT".to_string(), "VRP".to_string()];
    if policy.voice_enabled { offered_capabilities.insert(0, "VOICE".to_string()); }
    Ok(VrpFederationHandshake {
        anchor_snapshot: local_anchor,
        capability_contract: VrpCapabilitySharingContract {
            required_capabilities: policy.agent_required_capabilities.clone(), offered_capabilities,
            redacted_topics: vec![], ..VrpCapabilitySharingContract::from_policy(policy)
        },
        scorer: Some(annex_vrp::scorer::active_fingerprint()),
    })
}

struct HandshakePolicyFence { state: Arc<AppState>, expected: Vec<u8>, public_url: String }
impl annex_federation::host_authority::HostAuthorityFence for HandshakePolicyFence {
    fn with_current(&self, effect: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String> {
        let policy = self.state.policy.read().map_err(|_| "policy lock poisoned")?;
        let actual = serde_json::to_vec(&current_handshake(&policy)?).map_err(|e| e.to_string())?;
        if actual != self.expected || self.state.get_public_url() != self.public_url {
            return Err("handshake policy or public origin changed before transport effect".into());
        }
        effect()
    }
}

pub async fn send_federation_handshake(
    state: Arc<AppState>, peer_id: i64,
) -> Result<annex_vrp::VrpValidationReport, String> {
    send_handshake(state, peer_id, None).await
}

pub async fn send_federation_handshake_guarded(
    state: Arc<AppState>, peer_id: i64, extra: annex_federation::host_authority::EffectGate,
) -> Result<annex_vrp::VrpValidationReport, String> {
    send_handshake(state, peer_id, Some(extra)).await
}

async fn send_handshake(
    state: Arc<AppState>, peer_id: i64, extra: Option<annex_federation::host_authority::EffectGate>,
) -> Result<annex_vrp::VrpValidationReport, String> {
    use annex_federation::host_authority::EffectGate;
    let handshake = {
        let policy = state.policy.read().map_err(|_| "policy lock poisoned")?;
        current_handshake(&policy)?
    };
    let expected = serde_json::to_vec(&handshake).map_err(|e| e.to_string())?;
    let public_url = state.get_public_url();
    let not_after = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "invalid authority clock")?.as_secs().checked_add(120).ok_or("invalid authority deadline")?;
    let gate = EffectGate::from_fence(Arc::new(HandshakePolicyFence { state: state.clone(), expected, public_url }), not_after);
    let gate = if let Some(extra) = extra { gate.and(extra) } else { gate };
    let body = crate::federation_authority::with_transaction(&state, || {
        gate.with_current(|| handshake_payload(&state, &handshake).map(|value| value.to_string()))
            .map_err(anyhow::Error::msg)
    }).map_err(|_| "current native, moderator, or policy authority refused the handshake".to_string())?;
    let response = crate::services::federation_delivery::request_typed_guarded(
        state, peer_id, "/api/federation/handshake", &body, gate,
    ).await.map_err(|e| e.to_string())?;
    serde_json::from_str(&response).map_err(|_| "invalid authenticated handshake response".into())
}

/// Each notification reacquires current policy and native custody immediately
/// before dispatch. A queued policy update cannot send a stale signed grant.
pub async fn notify_federation_peers_of_policy_change(state: Arc<AppState>, peers: Vec<(String, i64)>) {
    for (_, peer_id) in peers {
        let state = state.clone();
        tokio::spawn(async move {
            if send_federation_handshake(state, peer_id).await.is_err() {
                tracing::warn!(peer_id, "current federation handshake was not acknowledged");
            }
        });
    }
}

/// Recalculates alignments for both agents and federation agreements.
pub async fn recalculate_all_alignments(state: Arc<AppState>) -> Result<(), ApiError> {
    recalculate_agent_alignments(state.clone()).await?;
    recalculate_federation_agreements(state).await?;
    Ok(())
}
