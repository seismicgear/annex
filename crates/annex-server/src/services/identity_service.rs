//! Orchestration for the identity-plane HTTP surface (register / path /
//! current-root / verify-membership).
//!
//! Each public method is the entire orchestration that the matching
//! handler in `api.rs` used to do inline:
//!
//!   * Acquire DB connection from the pool.
//!   * Acquire (or wait on) the Merkle lock.
//!   * Run policy / access-mode checks.
//!   * Drive `annex_identity::register_identity`, the ZK verifier, and
//!     the platform-identity / graph-node writers, all under one
//!     transaction where the data model permits.
//!   * Emit observe/presence events on success.
//!
//! Handlers in `api.rs` are reduced to: extract `Extension<Arc<AppState>>`,
//! deserialize the request, call into here, map [`IdentityServiceError`]
//! to [`crate::api::ApiError`] (via the `From` impl in `services/mod.rs`),
//! and serialize the response.

// The orchestration docstrings below use deeply nested numbered/lettered
// lists so each transactional sub-step is named in place. Clippy's
// `doc_overindented_list_items` lint wants tighter indentation, but
// flattening the nesting would erase the (step / sub-step) hierarchy that
// matters when auditing the order of DB writes.
#![allow(clippy::doc_overindented_list_items)]

use std::sync::Arc;

use annex_graph::{ensure_graph_node, role_code_to_node_type};
use annex_identity::{
    create_platform_identity, derive_nullifier_hex, derive_pseudonym_id, get_path_for_commitment,
    insert_nullifier, register_identity,
    zk::{
        fr_to_canonical_hex, parse_fr_from_hex, parse_proof, parse_public_signals,
        topic_hash_for_v2, verify_proof,
    },
    RegistrationResult, RoleCode,
};
use annex_observe::EventPayload;
use annex_types::PresenceEvent;
use rusqlite::OptionalExtension;
use thiserror::Error;

use crate::api::{
    GetPathResponse, GetRootResponse, RegisterRequest, RegisterResponse, VerifyMembershipRequest,
    VerifyMembershipResponse,
};
use crate::AppState;

/// Errors returned by [`IdentityService`]. Translated to HTTP statuses by
/// the `From<IdentityServiceError> for ApiError` impl in `services/mod.rs`.
///
/// Variants intentionally mirror the HTTP status families the previous
/// inline handlers produced — keeping the wire shape unchanged across the
/// refactor.
#[derive(Debug, Error)]
pub enum IdentityServiceError {
    /// 400 — caller-induced format / value problem.
    #[error("{0}")]
    BadRequest(String),
    /// 403 — caller authenticated/identified, but access policy rejected
    /// the request (invite-only, password-required, max members reached).
    #[error("{0}")]
    Forbidden(String),
    /// 404 — referenced resource (commitment, identity) does not exist.
    #[error("{0}")]
    NotFound(String),
    /// 409 — duplicate-state collision: stale Merkle root, double-join
    /// nullifier, etc.
    #[error("{0}")]
    Conflict(String),
    /// 401 — proof verification failed.
    #[error("{0}")]
    Unauthorized(String),
    /// 500 — internal error. Always logged before being returned.
    #[error("{0}")]
    Internal(String),
}

/// Identity-plane orchestration. Holds an `Arc<AppState>` so it can be
/// constructed cheaply per-request from a handler's `Extension<Arc<AppState>>`.
pub struct IdentityService {
    state: Arc<AppState>,
}

impl IdentityService {
    pub fn new(state: Arc<AppState>) -> Self {
        Self { state }
    }

    /// `POST /api/registry/register` orchestration.
    ///
    /// Steps:
    ///   1. Validate the role code on the request body.
    ///   2. Read the access-mode policy and pre-validate the supplied
    ///      `invite_code` / `server_password` (light validation only — the
    ///      authoritative invite check happens inside the blocking task).
    ///   3. Spawn a blocking task that holds the connection + Merkle lock:
    ///        a. Enforce `max_members`.
    ///        b. Re-check the invite (max_uses, expires_at).
    ///        c. Call `annex_identity::register_identity`. On
    ///           `DuplicateCommitment`, fall back to `get_path_for_commitment`
    ///           and return the existing path — preserves idempotent
    ///           re-registration.
    ///        c-pre. CLAIM a seat on the invite, refusing if none is left.
    ///        d. Release the seat again if nothing was created.
    ///        e. Emit `IdentityRegistered` to the observe bus.
    ///
    /// Invite atomicity: the seat is claimed BEFORE `register_identity`, not
    /// after. The claim's `use_count < max_uses` predicate is atomic on its
    /// own, so of two requests racing for the last seat exactly one wins and
    /// the loser is refused while refusing is still free — before any identity
    /// exists.
    ///
    /// This replaces a documented compensation path in which a claim that
    /// affected zero rows was logged and the registration accepted anyway,
    /// which meant a one-use invite could admit two identities with only a
    /// warning to show for it. The old comment said a true atomic claim would
    /// need a signature change in `annex-identity`; it needed an ordering
    /// change here.
    ///
    /// The seat is released on any path that ends without a NEW identity: a
    /// registration error, and an idempotent replay of a commitment that
    /// already exists. Without that second one, retrying a request whose
    /// response was lost would silently burn an invitation use while
    /// returning the same identity — idempotent in its result, not in its
    /// cost.
    /// Is this commitment already a leaf in this server's registry?
    ///
    /// The question that separates admission from re-authentication. Read
    /// against `vrp_identities` rather than `platform_identities` because that
    /// is what `register_identity` writes and what the duplicate-commitment
    /// branch keys on — a commitment can be enrolled in the tree and not yet
    /// have verified into a platform identity, and such a caller is still not
    /// a new registration.
    ///
    /// Deliberately NOT a permission: it says nothing about whether the
    /// identity is active or its sessions are live, and it is used only to
    /// skip the new-member gates. Everything that governs whether the holder
    /// may DO anything is enforced at verification and afterwards.
    async fn commitment_is_enrolled(
        &self,
        commitment_hex: &str,
    ) -> Result<bool, IdentityServiceError> {
        let state = self.state.clone();
        let commitment = commitment_hex.to_ascii_lowercase();
        tokio::task::spawn_blocking(move || -> Result<bool, IdentityServiceError> {
            let conn = state.pool.get().map_err(|e| {
                IdentityServiceError::Internal(format!("db connection failed: {e}"))
            })?;
            let found: Option<i64> = conn
                .query_row(
                    "SELECT rowid FROM vrp_identities WHERE commitment_hex = ?1",
                    rusqlite::params![commitment],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| {
                    IdentityServiceError::Internal(format!("enrollment lookup failed: {e}"))
                })?;
            Ok(found.is_some())
        })
        .await
        .map_err(|e| IdentityServiceError::Internal(format!("task join error: {e}")))?
    }

    pub async fn register_identity(
        &self,
        payload: RegisterRequest,
    ) -> Result<RegisterResponse, IdentityServiceError> {
        // 1. Validate role code (cheap, do it before any I/O).
        let role = RoleCode::from_u8(payload.role_code).ok_or_else(|| {
            IdentityServiceError::BadRequest(format!("invalid role code: {}", payload.role_code))
        })?;

        // 2. Is this commitment already enrolled?
        //
        // Everything below — the invite requirement, the server password, the
        // member cap, the invite seat claim — is ADMISSION: the decision about
        // whether to let a NEW person in. An enrolled member arriving here is
        // not asking to be admitted; they are asking for their Merkle path so
        // they can re-prove membership they already hold.
        //
        // Conflating the two locked members out of servers they belong to, and
        // it did not take anything exotic. A cached proof binds to one Merkle
        // root; the client re-proves whenever the root has moved on, which
        // happens every time anyone else registers. That re-prove routes
        // through this endpoint. So: the server fills up, or an invite reaches
        // its use limit, or the operator switches to invite_only — and every
        // existing member is refused the next time the tree changes under them,
        // by a check that was never about them.
        //
        // Deactivation and revocation are NOT part of admission and are not
        // skipped: an inactive identity is refused at verification (see
        // `verify_membership`), and its sessions stay dead through the token
        // epoch. What this branch skips is only the "may a stranger join"
        // question, for someone who is not a stranger.
        let already_enrolled = self.commitment_is_enrolled(&payload.commitment_hex).await?;

        let access_mode = self.read_access_mode()?;
        let invite_code_for_registration = if access_mode == "invite_only" && !already_enrolled {
            let invite_code = payload.invite_code.as_deref().unwrap_or("").trim();
            if invite_code.is_empty() {
                return Err(IdentityServiceError::Forbidden(
                    "This server requires an invite code to register.".to_string(),
                ));
            }
            Some(invite_code.to_string())
        } else {
            None
        };

        if access_mode == "password" && !already_enrolled {
            let expected_password = self.read_access_password()?;
            let provided = payload.server_password.as_deref().unwrap_or("").trim();
            // Constant-time compare: prevent rate-limited timing attacks from
            // recovering byte prefixes of the access password. `String::eq`
            // is short-circuiting; `subtle::ConstantTimeEq::ct_eq` runs in
            // time independent of where the bytes diverge. Differing lengths
            // also fail the check (returns false without comparing bytes).
            use subtle::ConstantTimeEq;
            let match_ok = !provided.is_empty()
                && provided.len() == expected_password.len()
                && bool::from(provided.as_bytes().ct_eq(expected_password.as_bytes()));
            if !match_ok {
                return Err(IdentityServiceError::Forbidden(
                    "This server requires a password to register.".to_string(),
                ));
            }
        }

        let state = self.state.clone();
        let result = tokio::task::spawn_blocking(move || -> Result<_, IdentityServiceError> {
            let mut conn = state
                .pool
                .get()
                .map_err(|e| IdentityServiceError::Internal(format!("db connection failed: {e}")))?;

            // 3a. Enforce max_members — for new members only.
            //
            // The count reads `platform_identities WHERE active = 1`, which
            // INCLUDES the returning member, so a full server refused its own
            // members on the path they use to get back in. The cap itself is
            // not weakened by skipping it here: `verify_membership` re-checks
            // it inside the same transaction that creates the
            // `platform_identities` row, which is the authoritative moment —
            // this one is a cheap early refusal, and refusing early is only
            // friendly when the answer would have been the same later.
            if !already_enrolled {
                let max_members = state
                    .policy
                    .read()
                    .map_err(|_| IdentityServiceError::Internal("policy lock poisoned".to_string()))?
                    .max_members;
                let current_count: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM platform_identities WHERE server_id = ?1 AND active = 1",
                        rusqlite::params![state.server_id],
                        |row| row.get(0),
                    )
                    .map_err(|e| IdentityServiceError::Internal(format!("member count query failed: {e}")))?;
                if current_count >= max_members as i64 {
                    return Err(IdentityServiceError::Forbidden(
                        "This server has reached its maximum member limit.".to_string(),
                    ));
                }
            }

            // 3b. Validate invite (max_uses + expires_at) before the
            // mutating registration. The use_count bump is deferred to
            // (3d) so a registration failure doesn't burn an invite seat.
            if let Some(ref code) = invite_code_for_registration.as_ref().filter(|_| !already_enrolled) {
                let row: Result<(Option<i64>, i64, Option<String>), _> = conn.query_row(
                    "SELECT max_uses, use_count, expires_at FROM invite_codes WHERE server_id = ?1 AND code = ?2",
                    rusqlite::params![state.server_id, code],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                );
                let (max_uses, use_count, expires_at) = row.map_err(|_| {
                    IdentityServiceError::Forbidden("Invalid or expired invite code.".to_string())
                })?;
                if let Some(ref exp) = expires_at {
                    let now = annex_types::clock::Timestamp::now();
                    if crate::api_invite::invite_expires_at_is_past(exp, now) {
                        return Err(IdentityServiceError::Forbidden(
                            "Invalid or expired invite code.".to_string(),
                        ));
                    }
                }
                if let Some(max) = max_uses {
                    if use_count >= max {
                        return Err(IdentityServiceError::Forbidden(
                            "Invalid or expired invite code.".to_string(),
                        ));
                    }
                }
            }

            // 3c. Lock the Merkle tree and run the actual registration.
            let mut tree = state.merkle_tree.lock().map_err(|_| {
                IdentityServiceError::Internal("merkle tree lock poisoned".to_string())
            })?;

            // 3c-pre. CLAIM the invite seat before creating anything.
            //
            // This used to run AFTER `register_identity`, and when the claim
            // affected zero rows — because a concurrent request had taken the
            // last seat between the check and the claim — the code logged a
            // warning and accepted the registration anyway. The comment called
            // it a documented compensation path. It is an over-issue: a
            // one-use invite admits two identities, and the only record is a
            // warning in a log.
            //
            // Inverting the order makes the invariant hold instead of being
            // apologised for. The UPDATE's `use_count < max_uses` predicate is
            // itself atomic, so exactly one of two racing requests gets the
            // last seat; the loser is refused BEFORE any identity exists, which
            // is the moment refusal is still free. If registration then fails,
            // or turns out to be an idempotent replay that created nothing, the
            // seat is handed back below.
            //
            // No signature change in `annex_identity::register_identity` was
            // needed after all — the ordering was the whole problem.
            // An enrolled member spends no seat: they took theirs when they
            // joined, and `invite_code_for_registration` is already `None` for
            // them, so this is belt and braces rather than a second decision.
            let claimed_seat = if let Some(ref code) =
                invite_code_for_registration.as_ref().filter(|_| !already_enrolled)
            {
                let updated = conn
                    .execute(
                        "UPDATE invite_codes SET use_count = use_count + 1 \
                         WHERE server_id = ?1 AND code = ?2 \
                         AND (max_uses IS NULL OR use_count < max_uses)",
                        rusqlite::params![state.server_id, code],
                    )
                    .map_err(|e| {
                        IdentityServiceError::Internal(format!("invite claim failed: {e}"))
                    })?;
                if updated == 0 {
                    return Err(IdentityServiceError::Forbidden(
                        "This invite code has already been used the maximum number of times."
                            .to_string(),
                    ));
                }
                true
            } else {
                false
            };

            // Hand the seat back. Used on every path that ends without a NEW
            // identity having been created.
            let release_seat = |conn: &rusqlite::Connection| {
                if let Some(ref code) = invite_code_for_registration {
                    if let Err(e) = conn.execute(
                        "UPDATE invite_codes SET use_count = use_count - 1 \
                         WHERE server_id = ?1 AND code = ?2 AND use_count > 0",
                        rusqlite::params![state.server_id, code],
                    ) {
                        // Worth a loud log: the seat is lost until an operator
                        // adjusts it. Still better than the alternative, which
                        // was handing out a seat that was never claimed.
                        tracing::error!(
                            code = %code,
                            error = %e,
                            "could not release an invite seat after a registration that \
                             created no identity; the invite has one fewer use than it should"
                        );
                    }
                }
            };

            let registration_result = match register_identity(
                &mut tree,
                &mut conn,
                &payload.commitment_hex,
                role,
                payload.node_id,
            ) {
                Ok(result) => result,
                Err(annex_identity::IdentityError::DuplicateCommitment(_)) => {
                    // Idempotent re-registration: client retried (or app
                    // restarted) but the commitment is already in the
                    // tree. Surface the existing leaf + path so the
                    // caller can proceed with proof generation.
                    let commitment = payload.commitment_hex.to_ascii_lowercase();
                    let (leaf_index, root_hex, path_elements, path_indices) =
                        get_path_for_commitment(&tree, &conn, &commitment).map_err(|e| {
                            IdentityServiceError::Internal(format!(
                                "duplicate commitment lookup failed: {e}"
                            ))
                        })?;
                    let identity_id: i64 = conn
                        .query_row(
                            "SELECT rowid FROM vrp_identities WHERE commitment_hex = ?1",
                            rusqlite::params![commitment],
                            |row| row.get(0),
                        )
                        .map_err(|e| {
                            IdentityServiceError::Internal(format!(
                                "duplicate commitment id lookup failed: {e}"
                            ))
                        })?;
                    // A replay created no identity, so it must not spend a
                    // seat. Returning the same identity is not idempotent if
                    // the retry costs an invitation use — a client retrying a
                    // request whose response was lost would silently burn the
                    // invite.
                    if claimed_seat {
                        release_seat(&conn);
                    }
                    tracing::info!(
                        commitment = %commitment,
                        leaf_index,
                        "idempotent re-registration: commitment already exists, returning existing path"
                    );
                    RegistrationResult {
                        identity_id,
                        leaf_index,
                        root_hex,
                        path_elements,
                        path_indices,
                    }
                }
                Err(e) => {
                    if claimed_seat {
                        release_seat(&conn);
                    }
                    return Err(match e {
                        annex_identity::IdentityError::InvalidCommitmentFormat
                        | annex_identity::IdentityError::InvalidRoleCode(_)
                        | annex_identity::IdentityError::InvalidHex => {
                            IdentityServiceError::BadRequest(e.to_string())
                        }
                        annex_identity::IdentityError::TreeFull => {
                            IdentityServiceError::Internal(e.to_string())
                        }
                        _ => IdentityServiceError::Internal(e.to_string()),
                    });
                }
            };

            // 3e. Audit-log emission.
            //
            // Only for an actual registration. `IdentityRegistered` records the
            // moment someone joined this server; a member fetching their Merkle
            // path to re-prove did not join again, and emitting it here wrote a
            // false entry into the signed, hash-chained audit log once per
            // sign-in. `verify_membership` already makes this distinction for
            // `PseudonymDerived` and `NodeAdded`; this site was the one left
            // behind.
            if !already_enrolled {
                let observe_payload = EventPayload::IdentityRegistered {
                    commitment_hex: payload.commitment_hex.clone(),
                    role_code: role.as_u8(),
                };
                crate::emit_and_broadcast(
                    &conn,
                    state.server_id,
                    &payload.commitment_hex,
                    &observe_payload,
                    &state.observe_tx,
                    &state.signing_key,
                );
            }

            Ok(registration_result)
        })
        .await
        .map_err(|e| IdentityServiceError::Internal(format!("task join error: {e}")))??;

        Ok(RegisterResponse {
            identity_id: result.identity_id,
            leaf_index: result.leaf_index,
            root_hex: result.root_hex,
            path_elements: result.path_elements,
            path_indices: result.path_indices,
        })
    }

    /// `GET /api/registry/path/:commitmentHex` orchestration.
    pub async fn get_merkle_path(
        &self,
        commitment_hex: String,
    ) -> Result<GetPathResponse, IdentityServiceError> {
        let state = self.state.clone();
        let result = tokio::task::spawn_blocking(move || -> Result<_, IdentityServiceError> {
            let conn = state.pool.get().map_err(|e| {
                IdentityServiceError::Internal(format!("db connection failed: {e}"))
            })?;

            let tree = state.merkle_tree.lock().map_err(|_| {
                IdentityServiceError::Internal("merkle tree lock poisoned".to_string())
            })?;

            get_path_for_commitment(&tree, &conn, &commitment_hex).map_err(|e| match e {
                annex_identity::IdentityError::CommitmentNotFound(_) => {
                    IdentityServiceError::NotFound(format!(
                        "commitment not found: {commitment_hex}"
                    ))
                }
                _ => IdentityServiceError::Internal(e.to_string()),
            })
        })
        .await
        .map_err(|e| IdentityServiceError::Internal(format!("task join error: {e}")))??;

        Ok(GetPathResponse {
            leaf_index: result.0,
            root_hex: result.1,
            path_elements: result.2,
            path_indices: result.3,
        })
    }

    /// `GET /api/registry/current-root` orchestration.
    pub async fn get_current_root(&self) -> Result<GetRootResponse, IdentityServiceError> {
        let state = self.state.clone();
        let result = tokio::task::spawn_blocking(move || -> Result<_, IdentityServiceError> {
            let conn = state.pool.get().map_err(|e| {
                IdentityServiceError::Internal(format!("db connection failed: {e}"))
            })?;

            let (root_hex, leaf_count) = {
                let tree = state.merkle_tree.lock().map_err(|_| {
                    IdentityServiceError::Internal("merkle tree lock poisoned".to_string())
                })?;
                (tree.root_hex(), tree.next_index)
            };

            let updated_at: Option<String> = conn
                .query_row(
                    "SELECT created_at FROM vrp_roots WHERE root_hex = ?1",
                    [&root_hex],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| IdentityServiceError::Internal(format!("db query failed: {e}")))?;

            Ok((root_hex, leaf_count, updated_at))
        })
        .await
        .map_err(|e| IdentityServiceError::Internal(format!("task join error: {e}")))??;

        Ok(GetRootResponse {
            root_hex: result.0,
            leaf_count: result.1,
            updated_at: result.2,
        })
    }

    /// `POST /api/zk/verify-membership` orchestration.
    ///
    /// Steps:
    ///   1. Resolve `protocolVersion` (`v1` default, `v2` opt-in) BEFORE
    ///      any DB or proof work so an unknown version surfaces as 400
    ///      regardless of state.
    ///   2. Confirm the claimed root is currently active (legacy
    ///      `vrp_roots` table — kept compatible with prior behaviour).
    ///   3. Parse + verify the Groth16 proof against the version-matched
    ///      vkey. Cross-check `publicSignals[0..2]` against the claimed
    ///      root + commitment; for v2, also cross-check the prover-bound
    ///      nullifier and topicHash.
    ///   4. Resolve the canonical `nullifier_hex` (v1 = commitment-derived;
    ///      v2 = secret-derived from the proof).
    ///   5. Derive the topic-scoped pseudonym id.
    ///   6. Open a transaction and atomically:
    ///        - insert the nullifier (rejects double-joins),
    ///        - emit `PseudonymDerived`,
    ///        - upsert the platform identity,
    ///        - upsert the graph node,
    ///        - emit `NodeAdded`.
    ///   7. Broadcast a `PresenceEvent::NodeUpdated` after commit.
    ///   8. Issue an HMAC-signed session token.
    pub async fn verify_membership(
        &self,
        payload: VerifyMembershipRequest,
    ) -> Result<VerifyMembershipResponse, IdentityServiceError> {
        let state = self.state.clone();
        let ws_token_secret = state.ws_token_secret.clone();
        // Returns the epoch alongside the pseudonym so the session token below
        // is minted against the identity's CURRENT revocation epoch. Minting
        // against 0 would hand a returning member whose sessions had been
        // revoked a token that verifies — re-authentication would silently undo
        // the revocation.
        let (pseudonym_id, token_epoch) = tokio::task::spawn_blocking(
            move || -> Result<(String, i64), IdentityServiceError> {
            let protocol_version = payload.protocol_version.as_deref().unwrap_or("v1");
            let (vkey_for_proof, expected_signals_len) = match protocol_version {
                "v1" => (state.membership_vkey.clone(), 2usize),
                "v2" => {
                    let v2_key = state.membership_vkey_v2.clone().ok_or_else(|| {
                        IdentityServiceError::Conflict(
                            "membership v2 is not enabled on this server (security.enabled_zk_versions \
                             does not include \"v2\")".to_string(),
                        )
                    })?;
                    (v2_key, 5usize)
                }
                other => {
                    return Err(IdentityServiceError::BadRequest(format!(
                        "unsupported protocol_version '{other}' (expected \"v1\" or \"v2\")"
                    )));
                }
            };

            let mut conn = state
                .pool
                .get()
                .map_err(|e| IdentityServiceError::Internal(format!("db connection failed: {e}")))?;

            // 2. Reject roots that are neither the current active root nor a
            //    recently retired root inside the grace window.
            //
            // The legacy `vrp_roots WHERE active = 1` check rejected EVERY
            // proof not built against the latest root. With registrations
            // bumping the root, that race-conditioned any in-flight prover —
            // a client whose proof was generated against root_N gets a 409
            // the moment a different client registers and produces root_N+1.
            // `is_root_acceptable` consults `vrp_root_epochs` and accepts
            // the active root plus the grace window (`accepted_until`)
            // recorded at rotation time. See
            // `annex_identity::merkle::ROOT_EPOCH_GRACE_SECONDS`.
            let root_acceptable =
                annex_identity::merkle::is_root_acceptable(&conn, &payload.root)
                    .map_err(|e| IdentityServiceError::Internal(format!("root check failed: {e}")))?;
            if !root_acceptable {
                return Err(IdentityServiceError::Conflict(format!(
                    "stale or invalid root: {}",
                    payload.root
                )));
            }

            // 3. Parse + verify Groth16 proof.
            let proof = parse_proof(&payload.proof.to_string())
                .map_err(|e| IdentityServiceError::BadRequest(format!("invalid proof format: {e}")))?;

            let public_signals_json = serde_json::to_string(&payload.public_signals).map_err(|e| {
                IdentityServiceError::BadRequest(format!("failed to serialize public signals: {e}"))
            })?;
            let public_signals = parse_public_signals(&public_signals_json).map_err(|e| {
                IdentityServiceError::BadRequest(format!("invalid public signals format: {e}"))
            })?;

            if public_signals.len() != expected_signals_len {
                return Err(IdentityServiceError::BadRequest(format!(
                    "invalid number of public signals: expected {} for protocol_version '{}', got {}",
                    expected_signals_len,
                    protocol_version,
                    public_signals.len()
                )));
            }

            // v2-specific: the single-use challenge.
            //
            // Checked BEFORE the pairing check, because a request with no
            // challenge cannot succeed however good its proof is, and a
            // Groth16 verification is the most expensive thing on this path —
            // an unauthenticated caller should not be able to spend it by
            // sending a structurally incomplete body.
            //
            // The challenge is only SPENT further down, inside the same
            // IMMEDIATE transaction that mints the session. Spending it here
            // would leave a window where a challenge is burned but the caller
            // gets no session, turning a transient database error into "sign
            // in again, and again".
            let challenge_hex = if protocol_version == "v2" {
                let claimed = payload.challenge_hex.as_deref().map(str::trim).unwrap_or("");
                if claimed.is_empty() {
                    return Err(IdentityServiceError::BadRequest(
                        "this server requires a fresh authentication challenge: request one from \
                         POST /api/zk/challenge and include it as challengeHex and as the \
                         circuit's challenge public input"
                            .to_string(),
                    ));
                }
                let claimed = claimed.to_ascii_lowercase();
                let claimed_fr = parse_fr_from_hex(&claimed).map_err(|e| {
                    IdentityServiceError::BadRequest(format!("invalid challengeHex: {e}"))
                })?;
                if public_signals[4] != claimed_fr {
                    return Err(IdentityServiceError::BadRequest(
                        "the proof's challenge public signal does not match challengeHex — the \
                         proof was produced for a different authentication attempt"
                            .to_string(),
                    ));
                }
                // Canonicalised through the field element rather than trusting
                // the caller's spelling, so the row lookup below uses the same
                // encoding the issuer wrote.
                Some(fr_to_canonical_hex(claimed_fr))
            } else {
                None
            };

            let valid = verify_proof(&vkey_for_proof, &proof, &public_signals).map_err(|e| {
                IdentityServiceError::Unauthorized(format!("proof verification failed: {e}"))
            })?;
            if !valid {
                return Err(IdentityServiceError::Unauthorized("invalid proof".to_string()));
            }

            // Cross-check public signals against the claimed root + commitment.
            let claimed_root = parse_fr_from_hex(&payload.root)
                .map_err(|e| IdentityServiceError::BadRequest(format!("invalid root hex: {e}")))?;
            let claimed_commitment = parse_fr_from_hex(&payload.commitment).map_err(|e| {
                IdentityServiceError::BadRequest(format!("invalid commitment hex: {e}"))
            })?;
            if public_signals[0] != claimed_root {
                return Err(IdentityServiceError::BadRequest(
                    "proof root does not match claimed root".to_string(),
                ));
            }
            if public_signals[1] != claimed_commitment {
                return Err(IdentityServiceError::BadRequest(
                    "proof commitment does not match claimed commitment".to_string(),
                ));
            }

            // v2-specific: extract the secret-derived nullifier and topicHash
            // from publicSignals[2]/[3], and bind them to `payload.topic`.
            //
            // The server MUST recompute the expected topicHash from the
            // caller's claimed `payload.topic` and reject the request if it
            // does not match `publicSignals[3]`. Without this binding a
            // malicious prover could produce a v2 proof for topic A and
            // submit it as a v2 proof for topic B — getting a
            // nullifier-bound pseudonym in topic B without ever proving
            // membership for topic B. See
            // `annex_identity::zk::topic_hash_for_v2` for the canonical
            // mapping.
            let nullifier_v2_hex = if protocol_version == "v2" {
                let nh = fr_to_canonical_hex(public_signals[2]);
                if let Some(claimed) = payload.nullifier_hex.as_deref() {
                    if claimed.to_ascii_lowercase() != nh {
                        return Err(IdentityServiceError::BadRequest(
                            "claimed nullifierHex does not match proof's public signal".to_string(),
                        ));
                    }
                }
                let expected_topic_hash = topic_hash_for_v2(&payload.topic).map_err(|e| {
                    IdentityServiceError::BadRequest(format!(
                        "failed to derive topicHash for v2 proof: {e}"
                    ))
                })?;
                if public_signals[3] != expected_topic_hash {
                    return Err(IdentityServiceError::BadRequest(
                        "v2 proof's topicHash public signal does not match the canonical \
                         hash of payload.topic — the proof is bound to a different topic"
                            .to_string(),
                    ));
                }
                if let Some(claimed_topic_hash) = payload.topic_hash_hex.as_deref() {
                    let claimed_th = parse_fr_from_hex(claimed_topic_hash).map_err(|e| {
                        IdentityServiceError::BadRequest(format!("invalid topicHashHex: {e}"))
                    })?;
                    if claimed_th != expected_topic_hash {
                        return Err(IdentityServiceError::BadRequest(
                            "claimed topicHashHex does not match the canonical hash of \
                             payload.topic"
                                .to_string(),
                        ));
                    }
                }
                Some(nh)
            } else {
                None
            };

            // Audit-log: identity_verified (post-validation, pre-mutation).
            let observe_payload = EventPayload::IdentityVerified {
                commitment_hex: payload.commitment.clone(),
                topic: payload.topic.clone(),
            };
            crate::emit_and_broadcast(
                &conn,
                state.server_id,
                &payload.commitment,
                &observe_payload,
                &state.observe_tx,
                &state.signing_key,
            );

            // 4. Resolve canonical nullifier_hex per protocol version.
            let nullifier_hex = match protocol_version {
                "v1" => derive_nullifier_hex(&payload.commitment, &payload.topic).map_err(|e| {
                    IdentityServiceError::BadRequest(format!("failed to derive nullifier: {e}"))
                })?,
                "v2" => nullifier_v2_hex
                    .clone()
                    .expect("v2 path always populates nullifier_v2_hex"),
                other => {
                    return Err(IdentityServiceError::BadRequest(format!(
                        "unsupported protocol_version '{other}'"
                    )));
                }
            };

            // 5. Derive pseudonym id.
            let pseudonym_id = derive_pseudonym_id(&payload.topic, &nullifier_hex).map_err(|e| {
                IdentityServiceError::Internal(format!("failed to derive pseudonym: {e}"))
            })?;

            // Pre-fetch role (read-only, cheap, before transaction).
            let role_code_int: u8 = conn
                .query_row(
                    "SELECT role_code FROM vrp_identities WHERE commitment_hex = ?1",
                    [&payload.commitment],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| IdentityServiceError::Internal(format!("db query failed: {e}")))?
                .ok_or_else(|| {
                    IdentityServiceError::NotFound("identity not found in registry".to_string())
                })?;
            let role_code = RoleCode::from_u8(role_code_int).ok_or_else(|| {
                IdentityServiceError::Internal(format!("invalid role code in db: {role_code_int}"))
            })?;

            let server_id: i64 = conn
                .query_row("SELECT id FROM servers LIMIT 1", [], |row| row.get(0))
                .optional()
                .map_err(|e| IdentityServiceError::Internal(format!("db query failed: {e}")))?
                .ok_or_else(|| {
                    IdentityServiceError::Internal("no server configured".to_string())
                })?;

            let node_type = role_code_to_node_type(role_code);
            let metadata_json = if role_code == RoleCode::AiAgent {
                let agent_data: Option<(String, String, String, f64)> = conn
                    .query_row(
                        "SELECT alignment_status, transfer_scope, capability_contract_json, reputation_score
                         FROM agent_registrations
                         WHERE server_id = ?1 AND pseudonym_id = ?2",
                        rusqlite::params![server_id, pseudonym_id],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .optional()
                    .map_err(|e| IdentityServiceError::Internal(format!("db query failed: {e}")))?;
                if let Some((alignment, scope, contract, reputation)) = agent_data {
                    let parsed_contract: serde_json::Value =
                        serde_json::from_str(&contract).map_err(|e| {
                            tracing::error!(
                                pseudonym_id = %pseudonym_id,
                                raw_contract = %contract,
                                error = %e,
                                "corrupted capability_contract_json in agent_registrations; refusing to propagate"
                            );
                            IdentityServiceError::Internal(
                                "corrupted agent capability contract in database".to_string(),
                            )
                        })?;
                    let metadata = serde_json::json!({
                        "alignment_status": alignment,
                        "transfer_scope": scope,
                        "capability_contract": parsed_contract,
                        "reputation_score": reputation,
                    });
                    Some(metadata.to_string())
                } else {
                    None
                }
            } else {
                None
            };

            // 6. Atomic mutation block.
            // IMMEDIATE — this block reads the nullifier and the tree before
            // writing both, which is the snapshot-conflict shape.
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| {
                IdentityServiceError::Internal(format!("failed to start transaction: {e}"))
            })?;

            // Spend the challenge FIRST, inside this transaction.
            //
            // Before the nullifier bookkeeping on purpose: the branch below
            // deliberately treats a repeat nullifier as re-authentication (see
            // its comment), which is correct and is also exactly what made a
            // captured request replayable. The challenge is the thing that
            // makes re-authentication require a live prover, so it has to be
            // the first gate, not a later one.
            if let Some(ref challenge) = challenge_hex {
                let now = annex_types::clock::Timestamp::now().timestamp();
                let outcome = crate::api_zk_challenge::consume_challenge(
                    &tx,
                    state.server_id,
                    challenge,
                    &payload.commitment,
                    &payload.topic,
                    now,
                )
                .map_err(|e| {
                    IdentityServiceError::Internal(format!("challenge lookup failed: {e}"))
                })?;
                if let Err(rejection) = outcome {
                    // Logged apart, answered the same. An attacker must not be
                    // able to distinguish "never issued" from "already spent"
                    // by the response, but an operator has to be able to see a
                    // replay happening — `already_consumed` against a valid
                    // proof is what that looks like.
                    tracing::warn!(
                        reason = rejection.as_str(),
                        topic = %payload.topic,
                        "membership proof rejected: authentication challenge not spendable"
                    );
                    return Err(IdentityServiceError::Unauthorized(
                        "authentication challenge is invalid, expired, or already used — request                          a fresh one and prove against it"
                            .to_string(),
                    ));
                }
            }

            // The nullifier is single-use per topic — that is what stops one
            // identity claiming two pseudonyms in the same topic. But it is
            // ALSO presented every time an existing member re-authenticates,
            // and treating that as an error locked members out permanently:
            //
            //   1. Alice joins; her cached proof binds to Merkle root R1.
            //   2. Bob joins; the root becomes R2.
            //   3. Alice returns. Her cached proof no longer matches the
            //      current root, so the client re-proves against R2 and
            //      re-submits here.
            //   4. Her nullifier is already consumed -> 409 -> she can never
            //      get back in, on a server she is a legitimate member of.
            //
            // On any multi-user server that locked out every member except
            // the most recent joiner.
            //
            // Re-presenting the nullifier grants no new capability: the
            // caller has already produced a valid Groth16 proof against an
            // acceptable root, with `publicSignals` cross-checked against the
            // claimed commitment, so they have demonstrated knowledge of the
            // preimage. The pseudonym derives deterministically from
            // (topic, nullifier), so a re-verification necessarily resolves
            // to the SAME pseudonym — the double-join property is preserved.
            //
            // A different commitment arriving on an already-consumed
            // nullifier is a real conflict and still rejected.
            let reauthenticating = match insert_nullifier(
                &tx,
                &payload.topic,
                &nullifier_hex,
                Some(&pseudonym_id),
                Some(&payload.commitment),
            ) {
                Ok(()) => false,
                Err(annex_identity::IdentityError::DuplicateNullifier(_)) => {
                    let owner = annex_identity::existing_nullifier_owner(
                        &tx,
                        &payload.topic,
                        &nullifier_hex,
                    )
                    .map_err(|e| {
                        IdentityServiceError::Internal(format!(
                            "failed to resolve existing nullifier owner: {e}"
                        ))
                    })?
                    .ok_or_else(|| {
                        IdentityServiceError::Internal(
                            "nullifier reported as duplicate but no row found".to_string(),
                        )
                    })?;

                    match owner.commitment_hex.as_deref() {
                        Some(existing)
                            if !existing.eq_ignore_ascii_case(&payload.commitment) =>
                        {
                            tracing::warn!(
                                topic = %payload.topic,
                                "nullifier presented by a different commitment than the one that \
                                 consumed it; rejecting"
                            );
                            return Err(IdentityServiceError::Conflict(
                                "nullifier already bound to a different identity".to_string(),
                            ));
                        }
                        Some(_) => {}
                        None => {
                            // Pre-migration-024 row: no denormalised binding
                            // to compare against. The proof already
                            // established ownership, so record it now.
                            annex_identity::backfill_nullifier_owner(
                                &tx,
                                &payload.topic,
                                &nullifier_hex,
                                &pseudonym_id,
                                &payload.commitment,
                            )
                            .map_err(|e| {
                                IdentityServiceError::Internal(format!(
                                    "failed to backfill nullifier owner: {e}"
                                ))
                            })?;
                        }
                    }
                    true
                }
                Err(e) => {
                    return Err(IdentityServiceError::Internal(format!(
                        "failed to insert nullifier: {e}"
                    )));
                }
            };

            // A deactivated identity does not get back in by re-proving.
            //
            // Nothing checked this. `verify_membership` read the identity only
            // to pick up its `token_epoch` and never looked at `active`, so a
            // banned member who re-proved received a well-formed session token
            // — dead at every consumer, which is why this was survivable, but
            // two things still happened that should not: `ensure_graph_node`
            // below is an upsert that forces `active = 1` on the graph node,
            // and the post-commit presence broadcast announced them as online.
            // A moderator watching the member list saw a banned account come
            // back and light up.
            //
            // Placed on the re-authentication branch only: a first-time
            // verification has no `platform_identities` row to be inactive.
            if reauthenticating {
                match annex_identity::get_platform_identity(&tx, state.server_id, &pseudonym_id) {
                    Ok(existing) if !existing.active => {
                        return Err(IdentityServiceError::Forbidden(
                            "This identity has been deactivated on this server.".to_string(),
                        ));
                    }
                    Ok(_) => {}
                    // No row yet: the commitment consumed its nullifier on an
                    // earlier attempt that did not reach `create_platform_identity`.
                    // Not a deactivation, and not this check's business.
                    Err(annex_identity::IdentityError::DatabaseError(
                        rusqlite::Error::QueryReturnedNoRows,
                    )) => {}
                    Err(e) => {
                        return Err(IdentityServiceError::Internal(format!(
                            "failed to read platform identity: {e}"
                        )));
                    }
                }
            }

            // `PseudonymDerived` records the moment a pseudonym came into
            // existence. A returning member's pseudonym was derived on their
            // first visit, so re-emitting it on every re-authentication would
            // put a false "derived" entry in the signed, hash-chained audit
            // log once per login.
            if !reauthenticating {
                let observe_payload = EventPayload::PseudonymDerived {
                    pseudonym_id: pseudonym_id.clone(),
                    topic: payload.topic.clone(),
                };
                crate::emit_and_broadcast(
                    &tx,
                    state.server_id,
                    &pseudonym_id,
                    &observe_payload,
                    &state.observe_tx,
                    &state.signing_key,
                );
            }

            // `create_platform_identity` is a plain INSERT (its founder
            // election is a TOCTOU-free sub-SELECT that only makes sense on
            // first insert), so it must not run again for a returning member.
            // `ensure_graph_node` below IS an upsert and should still run —
            // it refreshes `last_seen_at`, which is exactly what a returning
            // member's presence needs.
            if !reauthenticating {
                // Enforce `max_members` HERE, not only at registration.
                //
                // Registration counts `platform_identities` and refuses when
                // the server is full — but the identity row is created at this
                // point, during proof verification, which can be minutes later
                // and is a separate request. So N commitments could all pass
                // the registration check while the count sat below the cap,
                // and then all activate, putting the server past the limit it
                // advertises.
                //
                // This is the authoritative moment: the check and the INSERT
                // are in the same transaction, so a concurrent verification
                // cannot slip between them. The registration-time check stays
                // as a cheap early refusal — it is friendlier to fail before a
                // user has generated a proof — but it is not the guarantee.
                let max_members = state
                    .policy
                    .read()
                    .map_err(|_| {
                        IdentityServiceError::Internal("policy lock poisoned".to_string())
                    })?
                    .max_members;
                let current_count: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM platform_identities \
                         WHERE server_id = ?1 AND active = 1",
                        rusqlite::params![server_id],
                        |row| row.get(0),
                    )
                    .map_err(|e| {
                        IdentityServiceError::Internal(format!("member count query failed: {e}"))
                    })?;
                if current_count >= max_members as i64 {
                    return Err(IdentityServiceError::Forbidden(
                        "This server has reached its maximum member limit.".to_string(),
                    ));
                }

                create_platform_identity(&tx, server_id, &pseudonym_id, role_code).map_err(|e| {
                    IdentityServiceError::Internal(format!(
                        "failed to create platform identity: {e}"
                    ))
                })?;
            }

            ensure_graph_node(&tx, server_id, &pseudonym_id, node_type, metadata_json).map_err(
                |e| IdentityServiceError::Internal(format!("failed to ensure graph node: {e}")),
            )?;

            // Likewise `NodeAdded` — the node is added once. Re-authentication
            // refreshes it (via the `ensure_graph_node` upsert above) and is
            // reported by the post-commit `NodeUpdated` presence broadcast.
            if !reauthenticating {
                let observe_payload = EventPayload::NodeAdded {
                    pseudonym_id: pseudonym_id.clone(),
                    node_type: format!("{node_type:?}"),
                };
                crate::emit_and_broadcast(
                    &tx,
                    server_id,
                    &pseudonym_id,
                    &observe_payload,
                    &state.observe_tx,
                    &state.signing_key,
                );
            }

            tx.commit().map_err(|e| {
                IdentityServiceError::Internal(format!("failed to commit transaction: {e}"))
            })?;

            // 7. Presence broadcast (post-commit, no DB write).
            let event = PresenceEvent::NodeUpdated {
                pseudonym_id: pseudonym_id.clone(),
                active: true,
            };
            let _ = state.presence_tx.send(event);

            let token_epoch =
                annex_identity::get_platform_identity(&conn, state.server_id, &pseudonym_id)
                    .map(|i| i.token_epoch)
                    .unwrap_or(0);

            Ok((pseudonym_id, token_epoch))
            },
        )
        .await
        .map_err(|e| IdentityServiceError::Internal(format!("task join error: {e}")))??;

        // 8. Mint session token. Pure computation; lives in api_ws so we
        //    keep the constants and HMAC keying in one place.
        let session_token = crate::api_ws::generate_session_token(
            &pseudonym_id,
            &ws_token_secret,
            crate::api_ws::SESSION_TOKEN_TTL_SECS,
            token_epoch,
        );

        Ok(VerifyMembershipResponse {
            ok: true,
            pseudonym_id,
            session_token,
        })
    }

    // ── helpers ──────────────────────────────────────────────────────────

    fn read_access_mode(&self) -> Result<String, IdentityServiceError> {
        let policy = self
            .state
            .policy
            .read()
            .map_err(|_| IdentityServiceError::Internal("policy lock poisoned".to_string()))?;
        Ok(policy.access_mode.clone())
    }

    fn read_access_password(&self) -> Result<String, IdentityServiceError> {
        let policy = self
            .state
            .policy
            .read()
            .map_err(|_| IdentityServiceError::Internal("policy lock poisoned".to_string()))?;
        Ok(policy.access_password.clone())
    }
}
