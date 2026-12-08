//! VRP Handshake API handlers.

use crate::{api::ApiError, api_ws::verify_ws_token_for_auth, AppState};
use annex_graph::update_node_activity;
use annex_observe::EventPayload;
use annex_types::PresenceEvent;
use annex_vrp::{
    apply_reputation_gate, check_reputation_score, record_vrp_outcome,
    validate_federation_handshake, ServerPolicyRoot, VrpAlignmentConfig, VrpAlignmentStatus,
    VrpCapabilitySharingContract, VrpFederationHandshake, VrpTransferAcceptanceConfig,
    VrpValidationReport,
};
use axum::{
    extract::Extension,
    http::{HeaderMap, StatusCode},
    Json,
};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Request body for agent VRP handshake.
#[derive(Debug, Deserialize)]
pub struct AgentHandshakeRequest {
    /// The agent's pseudonym ID (or temporary ID).
    #[serde(rename = "pseudonymId")]
    pub pseudonym_id: String,
    /// The VRP handshake payload (anchor + contract).
    pub handshake: VrpFederationHandshake,
    /// Retained solely to reject the retired classical registration explicitly.
    #[serde(rename = "signingPubkey", default)]
    pub signing_pubkey: Option<String>,
    /// Exact dual author possession and current device enrollment.
    #[serde(rename = "authorEnrollment", default)]
    pub author_enrollment: Option<annex_rtx::author::AuthorRegistration>,
}

/// The existing report fields remain at the top level for older clients.
/// Authors must sign the returned reference into subsequent RTX bundles.
#[derive(Debug, Serialize)]
pub struct AgentHandshakeResponse {
    #[serde(flatten)]
    pub report: VrpValidationReport,
    #[serde(rename = "handshakeRef")]
    pub handshake_ref: Option<String>,
    #[serde(rename = "authorEnrollment", skip_serializing_if = "Option::is_none")]
    pub author_enrollment: Option<annex_rtx::author::AuthorEnrollment>,
}

pub(crate) fn accepted_handshake_ref(server_id: i64, handshake_id: i64) -> String {
    format!("vrp:{server_id}:{handshake_id}")
}

/// Verifies a `Authorization: Bearer <session-token>` header and returns the
/// pseudonym bound by the token. Used to gate re-handshakes against
/// hijacking from unauthenticated callers.
fn verified_token_from_authorization_header(
    headers: &HeaderMap,
    secret: &[u8; 32],
) -> Result<Option<crate::api_ws::VerifiedToken>, ApiError> {
    let Some(val) = headers.get("Authorization") else {
        return Ok(None);
    };
    let val_str = val
        .to_str()
        .map_err(|_| ApiError::Forbidden("invalid Authorization header".to_string()))?;
    let Some(token) = val_str.strip_prefix("Bearer ") else {
        return Ok(None);
    };
    match verify_ws_token_for_auth(token, secret) {
        // The WHOLE verified token, epoch included.
        //
        // This returned only the pseudonym, with a comment asserting that the
        // route ran behind `auth_middleware` and that the middleware compared
        // the epoch. It does not: `/api/vrp/agent-handshake` is mounted in
        // `public_routes`, deliberately, so a brand-new agent can make its
        // first handshake before any identity row exists. The comment
        // described a route that was never there.
        //
        // The consequence was that `POST /api/admin/members/{id}/revoke-sessions`
        // — and deactivation, which also bumps the epoch — stopped a revoked
        // token everywhere EXCEPT here, where it still authorised rewriting the
        // agent's capability contract, alignment status, transfer scope and
        // signing public key, or forcing it into Conflict (which deactivates
        // the registration and cuts its socket). Revoking a credential has to
        // mean it cannot keep exercising authority through a different door.
        Ok(verified) => Ok(Some(verified)),
        Err(StatusCode::UNAUTHORIZED) => Err(ApiError::Forbidden(
            "agent handshake rejected: invalid or expired session token".to_string(),
        )),
        Err(_) => Err(ApiError::InternalServerError(
            "session token verification failed".to_string(),
        )),
    }
}

/// Handler for `POST /api/vrp/agent-handshake`.
pub async fn agent_handshake_handler(
    Extension(state): Extension<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<AgentHandshakeRequest>,
) -> Result<Json<AgentHandshakeResponse>, ApiError> {
    // Validate Authorization header up-front (before any DB I/O) so a
    // malformed token never produces a partial state change. The token is
    // optional here — pre-registration handshakes do not have one yet —
    // but if present it must be valid.
    let presented_token =
        verified_token_from_authorization_header(&headers, &state.ws_token_secret)?;

    if payload.signing_pubkey.is_some() {
        return Err(ApiError::Unauthorized("Classical author registration requires explicit legacy recovery".into()));
    }
    if let Some(author) = &payload.author_enrollment {
        author.validate().map_err(|_| ApiError::Unauthorized("Current dual author enrollment is required".into()))?;
        if author.subject != payload.pseudonym_id || presented_token.is_none() {
            return Err(ApiError::Unauthorized("Author enrollment requires its current authenticated subject".into()));
        }
    }
    let validated_signing_pubkey: Option<String> = None;

    let pseudonym_id_for_disconnect = payload.pseudonym_id.clone();
    let state_for_disconnect = state.clone();
    let callback_state = state.clone();
    let result = crate::federation_application::spawn_blocking(state, move || {
      let state = callback_state;
      crate::federation_authority::with_transaction(&state, || {
       (|| -> Result<AgentHandshakeResponse, ApiError> {
        // 1. Get DB connection
        let mut conn = state
            .pool
            .get()
            .map_err(|e| ApiError::InternalServerError(format!("db connection failed: {e}")))?;

        // 1b. Validate that the pseudonym belongs to an AI agent identity.
        // Without this check, human identities could register as agents and
        // gain agent-specific capabilities (RTX, voice profiles).
        //
        // This endpoint is unauthenticated by design so newly-spun-up agents
        // can establish their first handshake before any identity row
        // exists. But once a platform_identities row DOES exist for the
        // pseudonym, allowing unauthenticated re-handshakes is identity
        // hijacking: any caller who knows a public agent pseudonym (visible
        // in `/api/public/agents`, channel listings, the events stream)
        // could submit a fresh anchor + contract and silently rewrite the
        // agent's `agent_registrations` row, including capability
        // contracts, alignment status, and transfer scope. They could also
        // force the agent into Conflict alignment, which deactivates the
        // row and cuts the agent's WebSocket session.
        //
        // Mitigation: when the pseudonym is already registered as an
        // AI_AGENT, REQUIRE a valid `Authorization: Bearer <token>` whose
        // bound pseudonym matches `payload.pseudonym_id`. Pre-registration
        // (no platform_identities row yet) keeps the existing
        // unauthenticated path.
        //
        // Note on the column type: `platform_identities.participant_type`
        // is TEXT — populated by `create_platform_identity` with the
        // label-form (`"HUMAN"`, `"AI_AGENT"`, …), not the role-code
        // integer. Reading it as `u8` (as the previous version did) would
        // silently turn a successful row read into a rusqlite type-coercion
        // error, masking the lookup as a 500. We compare strings instead.
        {
            // NO `active = 1` filter.
            //
            // With it, a deactivated identity read as absent and fell straight
            // into the pre-registration branch below — the unauthenticated
            // one. So deactivating an agent did not protect its registration;
            // it OPENED it, to anyone who knew the pseudonym. Pseudonyms are
            // public: they appear in `/api/public/agents`, channel listings
            // and the events stream.
            //
            // "A row exists" and "the row is usable" are different questions
            // and have to be asked separately.
            let existing: Option<(String, bool, i64)> = conn
                .query_row(
                    "SELECT pi.participant_type, pi.active, pi.token_epoch
                     FROM platform_identities pi
                     WHERE pi.server_id = ?1 AND pi.pseudonym_id = ?2",
                    rusqlite::params![state.server_id, &payload.pseudonym_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)? != 0,
                            row.get::<_, i64>(2)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| ApiError::InternalServerError(format!("db query failed: {e}")))?;

            match existing {
                Some((label, active, token_epoch))
                    if label == annex_types::RoleCode::AiAgent.label() =>
                {
                    // Re-handshake path. Every one of these must hold, and
                    // each was a way in on its own.
                    let Some(token) = presented_token.as_ref() else {
                        return Err(ApiError::Forbidden(
                            "agent handshake rejected: registered agent must present a valid \
                             session token for re-handshake"
                                .to_string(),
                        ));
                    };
                    if token.pseudonym != payload.pseudonym_id {
                        return Err(ApiError::Forbidden(
                            "agent handshake rejected: session token does not match pseudonymId"
                                .to_string(),
                        ));
                    }
                    if token.epoch != token_epoch {
                        // The check this endpoint never made. Same wording as
                        // the middleware's, so an operator reading either log
                        // sees the same event.
                        return Err(ApiError::Forbidden(
                            "agent handshake rejected: session token has been revoked".to_string(),
                        ));
                    }
                    if !active {
                        return Err(ApiError::Forbidden(
                            "agent handshake rejected: identity is deactivated".to_string(),
                        ));
                    }
                }
                Some((_, _, _)) => {
                    return Err(ApiError::Forbidden(
                        "agent handshake rejected: identity is not registered as AI_AGENT"
                            .to_string(),
                    ));
                }
                None => {
                    // Genuinely unregistered: no row at all. This is the only
                    // case the unauthenticated path is for.
                    tracing::debug!(
                        pseudonym_id = %payload.pseudonym_id,
                        "agent handshake from unregistered pseudonym (pre-registration)"
                    );
                }
            }
        }

        // 2. Get Server Policy (Read Lock)
        let policy = state.policy.read().map_err(|_| {
            ApiError::InternalServerError("server policy lock poisoned".to_string())
        })?;

        // 3. Construct Local Anchor from Policy
        let local_root = ServerPolicyRoot::from_policy(&policy);
        let local_anchor = local_root.to_anchor_snapshot().map_err(|e| {
            ApiError::InternalServerError(format!("failed to create anchor snapshot: {e}"))
        })?;

        // 4. Construct Local Capability Contract from Policy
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

        // 5. Construct Alignment Config
        let alignment_config = VrpAlignmentConfig {
            semantic_alignment_required: true,
            min_alignment_score: policy.agent_min_alignment_score,
        };

        // 6. Construct Transfer Acceptance Config
        let transfer_config = VrpTransferAcceptanceConfig {
            allow_reflection_summaries: policy.allow_reflection_summaries,
            allow_full_knowledge: policy.allow_full_knowledge,
        };

        // 7. Validate Handshake
        let report = validate_federation_handshake(
            &local_anchor,
            &local_contract,
            &payload.handshake,
            &alignment_config,
            &transfer_config,
        );

        // 8-10. Record outcome, check reputation, and upsert registration atomically.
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

        // 9. Check longitudinal reputation FROM PRIOR HISTORY — before the
        // current outcome is recorded — so a sustained history of
        // Partial/Conflict outcomes can gate this handshake's verdict.
        let reputation_score =
            check_reputation_score(&tx, state.server_id, &payload.pseudonym_id).map_err(
                |e| ApiError::InternalServerError(format!("failed to check reputation: {e}")),
            )?;

        // Gate the freshly-computed alignment by reputation: a poor track
        // record downgrades the verdict one step (Aligned->Partial->Conflict).
        // This is what makes reputation actually affect the outcome.
        let report = apply_reputation_gate(report, reputation_score, &transfer_config);

        let prepared_id = match (&payload.author_enrollment, &presented_token) {
            (Some(author), Some(token)) => crate::rtx_authority::prepared_handshake_id(&tx, &state, author, token.epoch, &report)
                .map_err(|_| ApiError::Unauthorized("Prepared author custody no longer matches its accepted decision".into()))?,
            _ => None,
        };
        let handshake_id = if let Some(id) = prepared_id { id } else {
            record_vrp_outcome(&tx, state.server_id, &payload.pseudonym_id, "AI_AGENT", &report)
                .map_err(|e| ApiError::InternalServerError(format!("failed to log vrp outcome: {e}")))?;
            tx.last_insert_rowid()
        };
        let accepted = matches!(report.alignment_status, VrpAlignmentStatus::Aligned | VrpAlignmentStatus::Partial);
        let mut handshake_ref = accepted.then(|| accepted_handshake_ref(state.server_id, handshake_id));
        let mut author_enrollment = None;

        let mut node_reactivated = false;
        // 10. Upsert Agent Registration
        if report.alignment_status == VrpAlignmentStatus::Aligned
            || report.alignment_status == VrpAlignmentStatus::Partial
        {
            // Update graph node activity if it exists
            match update_node_activity(&tx, state.server_id, &payload.pseudonym_id) {
                Ok(true) => {
                    node_reactivated = true;

                    let observe_payload = EventPayload::NodeReactivated {
                        pseudonym_id: payload.pseudonym_id.clone(),
                    };
                    crate::emit_and_broadcast(
                        &tx,
                        state.server_id,
                        &payload.pseudonym_id,
                        &observe_payload,
                        &state.observe_tx,
                        &state,
                    ).map_err(|e| ApiError::InternalServerError(format!("event publication failed: {e}")))?;
                }
                Ok(false) => {
                    // Node does not exist or was already active; no action needed
                }
                Err(e) => {
                    tracing::warn!(
                        pseudonym_id = %payload.pseudonym_id,
                        "failed to update graph node activity during VRP handshake: {}", e
                    );
                }
            }

            let contract_json = serde_json::to_string(&payload.handshake.capability_contract)
                .map_err(|e| {
                    ApiError::InternalServerError(format!("failed to serialize contract: {e}"))
                })?;

            let anchor_json = serde_json::to_string(&payload.handshake.anchor_snapshot)
                .map_err(|e| {
                    ApiError::InternalServerError(format!("failed to serialize anchor: {e}"))
                })?;

            let now = annex_types::clock::Timestamp::now().to_rfc3339();

            tx.execute(
                "INSERT INTO agent_registrations (
                    server_id, pseudonym_id, alignment_status, transfer_scope,
                    capability_contract_json, anchor_snapshot_json, reputation_score, last_handshake_at, signing_pubkey, current_handshake_id, active, created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, datetime('now'), datetime('now'))
                ON CONFLICT(server_id, pseudonym_id) DO UPDATE SET
                    alignment_status = excluded.alignment_status,
                    transfer_scope = excluded.transfer_scope,
                    capability_contract_json = excluded.capability_contract_json,
                    anchor_snapshot_json = excluded.anchor_snapshot_json,
                    reputation_score = excluded.reputation_score,
                    last_handshake_at = excluded.last_handshake_at,
                    -- Preserve an existing signing key when a re-handshake omits
                    -- one, so an agent cannot silently drop author-signature
                    -- enforcement by re-handshaking without its key.
                    signing_pubkey = COALESCE(excluded.signing_pubkey, agent_registrations.signing_pubkey),
                    current_handshake_id = excluded.current_handshake_id,
                    active = 1,
                    updated_at = datetime('now')
                ",
                rusqlite::params![
                    state.server_id,
                    payload.pseudonym_id,
                    report.alignment_status.to_string(),
                    report.transfer_scope.to_string(),
                    contract_json,
                    anchor_json,
                    reputation_score,
                    now,
                    validated_signing_pubkey,
                    handshake_id,
                ],
            )
            .map_err(|e| {
                ApiError::InternalServerError(format!("failed to upsert registration: {e}"))
            })?;

            if let Some(author) = &payload.author_enrollment {
                let token = presented_token.as_ref().ok_or_else(|| ApiError::Unauthorized("Current author session is required".into()))?;
                let enrolled = crate::rtx_authority::activate_registration(&tx, &state, &payload.pseudonym_id,
                    &payload.handshake, handshake_id, author, token.epoch)
                    .map_err(|_| ApiError::Unauthorized("Current author possession or custody was not admitted".into()))?;
                handshake_ref = Some(enrolled.accepted_handshake_ref.clone());
                author_enrollment = Some(enrolled);
            } else {
                crate::rtx_authority::retire_pseudonym(&tx, &state, &payload.pseudonym_id)
                    .map_err(|_| ApiError::Unauthorized("Prior author retirement did not commit".into()))?;
            }
            // Commit the admission and its signed event together.
            let observe_payload = EventPayload::AgentConnected {
                pseudonym_id: payload.pseudonym_id.clone(),
                alignment_status: report.alignment_status.to_string(),
            };
            crate::emit_and_broadcast(
                &tx,
                state.server_id,
                &payload.pseudonym_id,
                &observe_payload,
                &state.observe_tx,
                &state,
            ).map_err(|e| ApiError::InternalServerError(format!("event publication failed: {e}")))?;
            crate::federation_authority::before_commit(&state)
                .map_err(|_| ApiError::Unauthorized("Authority changed before handshake commit".into()))?;
            tx.commit().map_err(|e| {
                ApiError::InternalServerError(format!("failed to commit transaction: {e}"))
            })?;
            if node_reactivated {
                let _ = state.presence_tx.send(PresenceEvent::NodeUpdated {
                    pseudonym_id: payload.pseudonym_id.clone(),
                    active: true,
                });
            }
        } else if report.alignment_status == VrpAlignmentStatus::Conflict {
            // If an existing agent re-handshakes and gets Conflict, update their
            // status in the DB and deactivate them. New agents with Conflict are
            // simply not inserted (they never had a row).
            // `VrpAlignmentStatus::Conflict.to_string()`, not the literal
            // `'Conflict'`. This branch wrote a different spelling from every
            // other writer of the column — the success path above and
            // `policy.rs` both use `.to_string()`, which produces `CONFLICT` —
            // so a row this branch touched read back as an unparseable status
            // in `api_agent.rs` and 500'd there. The tolerant two-step parse in
            // `agent_policy` and `channel_policy` exists because of exactly
            // this, and one fewer spelling is better than a more tolerant
            // parser.
            let updated = tx
                .execute(
                    "UPDATE agent_registrations
                     SET alignment_status = ?3,
                         transfer_scope = 'NO_TRANSFER',
                         active = 0,
                         current_handshake_id = NULL,
                         updated_at = datetime('now')
                     WHERE server_id = ?1 AND pseudonym_id = ?2",
                    rusqlite::params![
                        state.server_id,
                        payload.pseudonym_id,
                        VrpAlignmentStatus::Conflict.to_string()
                    ],
                )
                .map_err(|e| {
                    ApiError::InternalServerError(format!(
                        "failed to deactivate conflict agent: {e}"
                    ))
                })?;

            // Revoke the agent's sessions in the SAME transaction, so a
            // Conflict verdict survives a reconnect. Without this the row said
            // `active = 0` while the agent's existing token still verified.
            if updated > 0 {
                crate::rtx_authority::retire_pseudonym(&tx, &state, &payload.pseudonym_id)
                    .map_err(|_| ApiError::Unauthorized("Author retirement did not commit".into()))?;
                match annex_identity::platform::bump_token_epoch(
                    &tx,
                    state.server_id,
                    &payload.pseudonym_id,
                ) {
                    Ok(epoch) => tracing::info!(
                        agent = %payload.pseudonym_id,
                        token_epoch = epoch,
                        "conflict-aligned agent's sessions revoked",
                    ),
                    Err(e) => tracing::warn!(
                        agent = %payload.pseudonym_id,
                        "could not revoke sessions for a conflict agent: {e}",
                    ),
                }
            }

            if updated > 0 {
                let observe_payload = EventPayload::AgentDisconnected {
                    pseudonym_id: payload.pseudonym_id.clone(),
                    reason: "VRP handshake resulted in Conflict alignment".to_string(),
                };
                crate::emit_and_broadcast(
                    &tx,
                    state.server_id,
                    &payload.pseudonym_id,
                    &observe_payload,
                    &state.observe_tx,
                    &state,
                ).map_err(|e| ApiError::InternalServerError(format!("event publication failed: {e}")))?;
            }
            crate::federation_authority::before_commit(&state)
                .map_err(|_| ApiError::Unauthorized("Authority changed before handshake commit".into()))?;
            tx.commit().map_err(|e| {
                ApiError::InternalServerError(format!("failed to commit transaction: {e}"))
            })?;
        } else {
            crate::federation_authority::before_commit(&state)
                .map_err(|_| ApiError::Unauthorized("Authority changed before handshake commit".into()))?;
            tx.commit().map_err(|e| {
                ApiError::InternalServerError(format!("failed to commit transaction: {e}"))
            })?;
        }

        Ok(AgentHandshakeResponse { report, handshake_ref, author_enrollment })
       })().map_err(anyhow::Error::from)
      }).map_err(|error| match error.downcast::<ApiError>() {
          Ok(error) => error,
          Err(_) => ApiError::Unauthorized("Current author and issuer authority is required".into()),
      })
    })
    .await
    .map_err(|e| ApiError::InternalServerError(format!("task join error: {e}")))??;

    // If the agent was deactivated due to Conflict alignment, disconnect their
    // WebSocket session so they cannot continue sending/receiving messages.
    if result.report.alignment_status == VrpAlignmentStatus::Conflict {
        state_for_disconnect
            .connection_manager
            .disconnect_user(&pseudonym_id_for_disconnect)
            .await;
    }

    Ok(Json(result))
}

/// Current public author scope for the authenticated agent. This response never
/// selects the caller's root and contains no signing or encryption secret.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorContextQuery {pub nonce:String}
pub async fn agent_authority_handler(
    Extension(state): Extension<Arc<AppState>>,
    Extension(crate::middleware::IdentityContext(identity)): Extension<crate::middleware::IdentityContext>,
    axum::extract::Query(query):axum::extract::Query<AuthorContextQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let value = tokio::task::spawn_blocking(move || {
        crate::federation_authority::with_transaction(&state, || {
            crate::federation_application::with_effect_database(&state, |conn|
                crate::rtx_authority::registration_context(conn, &state, &identity.pseudonym_id, identity.token_epoch, &query.nonce))
        }).map_err(|_| ApiError::Unauthorized("Current authenticated author custody is required".into()))
    }).await.map_err(|_| ApiError::InternalServerError("Author context task failed".into()))??;
    Ok(Json(value))
}
