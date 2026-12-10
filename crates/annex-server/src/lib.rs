//! Annex server library logic.
//!
//! Top-level public API:
//!
//! * [`AppState`]   — shared request-handler state ([`state`]).
//! * [`prepare_server`], [`init_tracing`], [`StartupError`] — server boot
//!   path ([`startup`]).
//! * [`app`] — Axum router assembly ([`routes`]).
//!
//! Per-feature handler modules (`api`, `api_admin`, `api_channels`, …) and
//! the cross-cutting helpers (`config`, `middleware`, `policy`, `retention`,
//! `services`) are exposed unchanged so existing call sites and integration
//! tests keep their current paths.

pub mod api;
pub mod api_admin;
pub mod api_agent;
pub mod api_channels;
pub mod api_content_migration;
pub mod api_native_federation;
pub mod api_native_carrier;
pub mod api_tablerock_transport;
mod tablerock_provider;
pub mod api_e2e;
pub mod api_federated_uploads;
pub mod api_federation;
pub mod api_graph;
pub mod api_health;
pub mod api_invite;
pub mod api_link_preview;
pub mod api_members;
pub mod api_metrics;
pub mod api_observe;
pub mod api_rtx;
pub mod api_sse;
pub mod api_upload;
pub mod api_upload_lifecycle;
pub mod api_upload_policy;
pub mod api_uploads_access;
pub mod api_usernames;
pub mod api_voice_profiles;
pub mod api_vrp;
pub mod api_ws;
pub mod api_zk_challenge;
pub mod api_zk_circuits;
pub mod at_rest;
pub mod background;
pub mod build_profile;
pub mod config;
pub mod device_certificates;
pub mod device_authority;
pub mod device_authority_peer;
pub mod device_authority_provisioning;
pub mod device_proof_transfer;
pub mod federation_authority;
pub mod federation_application;
pub mod authority_history;
pub mod proof_assertions;
pub mod rtx_authority;
pub mod http;
mod legacy_host_identity;
pub mod middleware;
pub mod native_media;
pub mod native_https;
pub mod policy;
pub mod retention;
pub mod routes;
pub mod services;
pub mod shared_rate_limit;
pub mod startup;
pub mod state;
pub mod storage_health;
pub mod ws;

pub use routes::app;
pub use startup::migrate_only;
pub use startup::{init_tracing, prepare_server, PreparedServer, StartupError};
pub use state::AppState;

use tokio::sync::broadcast;

/// Persist an event using the independently enrolled dual-signature issuer.
/// The caller retains its transaction authority guard through COMMIT; autocommit
/// callers are committed inside emit_event_authorized. Broadcasts are hints only.
pub fn emit_and_broadcast(
    conn: &rusqlite::Connection,
    server_id: i64,
    entity_id: &str,
    payload: &annex_observe::EventPayload,
    observe_tx: &broadcast::Sender<annex_observe::PublicEvent>,
    authority_state: &AppState,
) -> anyhow::Result<()> {
    anyhow::ensure!(server_id == authority_state.server_id, "observe event belongs to another server");
    let authority = device_authority::current(authority_state)?;
    let event = authority.with_current(|lease| {
        lease.require_purpose("annex-observe")?;
        let event = annex_observe::emit_event_authorized(
            conn, server_id, payload.domain(), payload.event_type(), payload.entity_type(), entity_id, payload,
            &|bytes| federation_authority::sign(authority_state, "annex-observe", bytes)
                .map_err(|error| annex_observe::ObserveError::Authority(error.to_string())),
        )?;
        lease.check()?;
        Ok(event)
    })?;
    // A broadcast is only a wake-up hint. Readers fetch the committed row and
    // verify its original dual signature under the independently retained issuer.
    let _ = observe_tx.send(event);
    Ok(())
}

/// Parses a transfer scope string from the database into a [`VrpTransferScope`].
///
/// Returns `None` for unrecognized strings.
pub(crate) fn parse_transfer_scope(s: &str) -> Option<annex_vrp::VrpTransferScope> {
    s.parse().ok()
}
