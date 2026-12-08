//! Public observe feeds carry independently rooted dual signatures over both
//! retained event rows and fresh, request-bound pages.
use crate::{device_authority, federation_authority, AppState};
use annex_observe::{query_events_authorized, EventDomain, EventFilter, PublicEvent};
use annex_pq::signatures::DualPublic;
use anyhow::{bail, Context};
use axum::{
    extract::{Extension, Query},
    http::StatusCode,
    response::{sse::{Event, KeepAlive}, IntoResponse, Response, Sse},
    Json,
};
use futures_util::Stream;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::{convert::Infallible, sync::Arc, time::Duration};

const OBSERVE_PURPOSE: &str = "annex-observe";
const MAX_PAGE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    pub domain: Option<String>,
    pub event_type: Option<String>,
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    pub since: Option<String>,
    pub limit: Option<i64>,
    pub nonce: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct EventPageAuthority {
    pub version: u8,
    pub server_identity: String,
    pub scope: serde_json::Value,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Earlier rows remain legacy material; they are never silently promoted.
    pub history_start_seq: Option<i64>,
    pub next_from_seq: Option<i64>,
    pub attestation: String,
}
#[derive(Debug, Serialize)]
pub struct EventsResponse {
    #[serde(flatten)]
    pub authority: EventPageAuthority,
    pub events: Vec<PublicEvent>,
    pub count: usize,
}
#[derive(Debug, Deserialize)]
pub struct ChainQuery {
    pub from_seq: Option<i64>,
    pub limit: Option<i64>,
    pub nonce: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct ChainResponse {
    #[serde(flatten)]
    pub authority: EventPageAuthority,
    pub signing_domain: String,
    pub rows: Vec<PublicEvent>,
    pub count: usize,
}
#[derive(Debug, Deserialize)]
pub struct StreamQuery {
    pub domain: Option<String>,
    pub nonce: Option<String>,
}

fn bad_request(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":message}))).into_response()
}
fn unavailable(error: impl std::fmt::Display) -> Response {
    tracing::warn!("public event authority unavailable: {}", error);
    (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({"error":"Public event authority is unavailable."}))).into_response()
}
fn request_nonce(value: Option<String>) -> Result<String, Response> {
    let value = value.ok_or_else(|| bad_request("A fresh 32-byte lowercase-hex nonce is required."))?;
    device_authority::decode_hex(&value, 32).map_err(|_| bad_request("Invalid public-event nonce."))?;
    Ok(value)
}
fn filter_text(value: &Option<String>, maximum: usize) -> Result<(), Response> {
    if value.as_ref().is_some_and(|value| value.is_empty() || value.len() > maximum || value.chars().any(char::is_control)) {
        return Err(bad_request("Public-event filter exceeds its bound."));
    }
    Ok(())
}
fn parse_domain(value: &Option<String>) -> Result<Option<EventDomain>, Response> {
    value.as_ref().map(|value| value.parse().map_err(|_| bad_request("Invalid public-event domain."))).transpose()
}
fn history_start(conn: &rusqlite::Connection, server_id: i64) -> anyhow::Result<Option<i64>> {
    Ok(conn.query_row(
        "SELECT MIN(seq) FROM public_event_log WHERE server_id = ?1 AND substr(event_signature, 1, 1) = '{'",
        params![server_id], |row| row.get(0))?)
}
fn read_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<PublicEvent> {
    Ok(PublicEvent {
        id: row.get(0)?, server_id: row.get(1)?, domain: row.get(2)?,
        event_type: row.get(3)?, entity_type: row.get(4)?, entity_id: row.get(5)?,
        seq: row.get(6)?, payload_json: row.get(7)?, occurred_at: row.get(8)?,
        prev_hash: row.get(9)?, event_hash: row.get(10)?, event_signature: row.get(11)?,
    })
}

/// Historical signatures prove the immutable row's original issuance. Only this
/// fresh, current-purpose page admission makes the exact retained rows public.
/// Retired issuer keys cannot issue a page or authorize a live operation.
fn retained_row(
    lease: &device_authority::DeviceAuthorityLease<'_>,
    server_id: i64,
    event: &PublicEvent,
) -> anyhow::Result<serde_json::Value> {
    lease.require_purpose(OBSERVE_PURPOSE)?;
    if event.server_id != server_id || event.id < 1 || event.id > 9_007_199_254_740_991 {
        bail!("public event belongs to another server");
    }
    let bytes = annex_observe::event_authority_input(event)?;
    let signature = event.event_signature.as_deref().context("legacy event is migration-only")?;
    let token = federation_authority::parse_token(signature)?;
    let checkpoint = lease.chain().checkpoints.iter()
        .find(|checkpoint| checkpoint.trust_epoch == token.trust_epoch)
        .context("original event issuer checkpoint is not retained")?;
    if token.issuer != lease.server_identity() || token.tenant != lease.checkpoint().tenant
        || token.audience != OBSERVE_PURPOSE || token.purpose != OBSERVE_PURPOSE
        || token.key_id != checkpoint.issuer_key_id
        || token.checkpoint_sha256 != device_authority::checkpoint_digest(checkpoint)
        || !checkpoint.authorized_purposes.iter().any(|purpose| purpose == OBSERVE_PURPOSE)
        || token.payload_bytes != bytes.len() || token.payload_sha512 != hex::encode(Sha512::digest(&bytes))
        || lease.checkpoint().revoked_certificates.contains(&hex::encode(Sha256::digest(serde_json::to_vec(
            &serde_json::json!(["annex-public-event-authority-id-v3", hex::encode(token.canonical()), token.signature_hex]))?))) {
        bail!("retained event authority binding is invalid");
    }
    DualPublic::from_bytes(&device_authority::decode_hex(&checkpoint.issuer_public_hex, 2624)?)?
        .verify(&token.canonical(), &device_authority::decode_hex(&token.signature_hex, 4691)?)?;
    lease.check()?;
    Ok(serde_json::json!([event.id, serde_json::from_slice::<serde_json::Value>(&bytes)?, signature]))
}
fn attest_page(
    state: &AppState, scope: serde_json::Value, start: Option<i64>,
    next: Option<i64>, events: &[PublicEvent],
) -> anyhow::Result<EventPageAuthority> {
    device_authority::current(state)?.with_current(|lease| {
        lease.require_purpose(OBSERVE_PURPOSE)?;
        let rows = events.iter().map(|event| retained_row(lease, state.server_id, event))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let issued_at = device_authority::now()?;
        let expires_at = issued_at.saturating_add(30).min(lease.checkpoint().expires_at);
        let server_identity = lease.server_identity().to_owned();
        let bytes = serde_json::to_vec(&serde_json::json!([
            "annex-public-event-page-v3", 3, server_identity, scope, issued_at, expires_at, start, next, rows
        ]))?;
        if bytes.len() > MAX_PAGE_BYTES + 64 * 1024 || expires_at <= issued_at {
            bail!("public event page exceeds its authority bound");
        }
        let attestation = federation_authority::sign(state, OBSERVE_PURPOSE, &bytes)?;
        lease.check()?;
        Ok(EventPageAuthority { version: 3, server_identity, scope, issued_at, expires_at,
            history_start_seq: start, next_from_seq: next, attestation })
    })
}

pub async fn get_events_handler(
    Extension(state): Extension<Arc<AppState>>, Query(query): Query<EventsQuery>,
) -> Result<Json<EventsResponse>, Response> {
    let nonce = request_nonce(query.nonce)?;
    let domain = parse_domain(&query.domain)?;
    filter_text(&query.event_type, 128)?; filter_text(&query.entity_type, 128)?;
    filter_text(&query.entity_id, 4096)?; filter_text(&query.since, 64)?;
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let scope = serde_json::json!(["events", query.domain, query.event_type, query.entity_type,
        query.entity_id, query.since, limit, nonce]);
    let filter = EventFilter { domain, event_type: query.event_type, entity_type: query.entity_type,
        entity_id: query.entity_id, since: query.since, limit: Some(limit) };
    let value = tokio::task::spawn_blocking(move || -> anyhow::Result<EventsResponse> {
        let conn = state.pool.get_timeout(Duration::from_secs(2))?;
        let tx = rusqlite::Transaction::new_unchecked(&conn, rusqlite::TransactionBehavior::Deferred)?;
        let events = query_events_authorized(&tx, state.server_id, &filter)?;
        let start = history_start(&tx, state.server_id)?;
        let authority = attest_page(&state, scope, start, None, &events)?;
        tx.commit()?;
        Ok(EventsResponse { count: events.len(), events, authority })
    }).await.map_err(unavailable)?.map_err(unavailable)?;
    Ok(Json(value))
}

pub async fn get_events_chain_handler(
    Extension(state): Extension<Arc<AppState>>, Query(query): Query<ChainQuery>,
) -> Result<Json<ChainResponse>, Response> {
    let nonce = request_nonce(query.nonce)?;
    let from = query.from_seq.unwrap_or(1);
    if !(1..=9_007_199_254_740_991).contains(&from) { return Err(bad_request("Invalid event-chain cursor.")); }
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let scope = serde_json::json!(["chain", from, limit, nonce]);
    let value = tokio::task::spawn_blocking(move || -> anyhow::Result<ChainResponse> {
        let conn = state.pool.get_timeout(Duration::from_secs(2))?;
        let tx = rusqlite::Transaction::new_unchecked(&conn, rusqlite::TransactionBehavior::Deferred)?;
        let start = history_start(&tx, state.server_id)?;
        let (rows, next) = {
            let mut statement = tx.prepare(
                "SELECT id, server_id, domain, event_type, entity_type, entity_id, seq,
                        payload_json, occurred_at, prev_hash, event_hash, event_signature
                 FROM public_event_log WHERE server_id = ?1 AND seq >= ?2 AND seq >= ?3
                 ORDER BY seq ASC LIMIT ?4")?;
            let mapped = statement.query_map(params![state.server_id, from,
                start.unwrap_or(9_007_199_254_740_991), limit + 1], read_event)?;
            let mut rows: Vec<PublicEvent> = Vec::new();
            let mut bytes = 0usize;
            let mut next = None;
            for row in mapped {
                let event = row?;
                let size = serde_json::to_vec(&event)?.len();
                if size > 2 * 1024 * 1024 { bail!("event exceeds its storage bound"); }
                if rows.len() as i64 == limit || bytes + size > MAX_PAGE_BYTES {
                    next = Some(event.seq); break;
                }
                if rows.last().is_some_and(|prior| event.seq != prior.seq + 1 || event.prev_hash != prior.event_hash) {
                    bail!("event-chain page has a missing or modified predecessor");
                }
                bytes += size; rows.push(event);
            }
            (rows, next)
        };
        let authority = attest_page(&state, scope, start, next, &rows)?;
        tx.commit()?;
        Ok(ChainResponse { authority, signing_domain: annex_observe::EVENT_AUTHORITY_DOMAIN.into(),
            count: rows.len(), rows })
    }).await.map_err(unavailable)?.map_err(unavailable)?;
    Ok(Json(value))
}

async fn committed_stream_page(
    state: Arc<AppState>, hint: Option<PublicEvent>, scope: serde_json::Value,
) -> anyhow::Result<Option<EventsResponse>> {
    tokio::task::spawn_blocking(move || -> anyhow::Result<Option<EventsResponse>> {
        let conn = state.pool.get_timeout(Duration::from_secs(2))?;
        let tx = rusqlite::Transaction::new_unchecked(&conn, rusqlite::TransactionBehavior::Deferred)?;
        let events = if let Some(hint) = hint {
            let row = tx.query_row(
                "SELECT id, server_id, domain, event_type, entity_type, entity_id, seq,
                        payload_json, occurred_at, prev_hash, event_hash, event_signature
                 FROM public_event_log WHERE server_id = ?1 AND id = ?2",
                params![state.server_id, hint.id], read_event).optional()?;
            let Some(event) = row else { return Ok(None); };
            if event.seq != hint.seq || event.event_hash != hint.event_hash || event.event_signature != hint.event_signature {
                return Ok(None);
            }
            vec![event]
        } else { Vec::new() };
        let authority = attest_page(&state, scope, history_start(&tx, state.server_id)?, None, &events)?;
        tx.commit()?;
        Ok(Some(EventsResponse { count: events.len(), events, authority }))
    }).await?
}

pub async fn get_event_stream_handler(
    Extension(state): Extension<Arc<AppState>>, Query(query): Query<StreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, Response> {
    let nonce = request_nonce(query.nonce)?;
    let domain = parse_domain(&query.domain)?.map(|domain| domain.as_str().to_owned());
    let initial_state = state.clone();
    tokio::task::spawn_blocking(move || device_authority::current(&initial_state)?
        .with_current(|lease| lease.require_purpose(OBSERVE_PURPOSE)))
        .await.map_err(unavailable)?.map_err(unavailable)?;
    let receiver = state.observe_tx.subscribe();
    let stream = futures_util::stream::unfold(
        (receiver, state, domain, nonce, false),
        |(mut receiver, state, domain, nonce, closed)| async move {
            if closed { return None; }
            loop {
                let result = receiver.recv().await;
                let (hint, missed) = match result {
                    Ok(event) => {
                        if domain.as_ref().is_some_and(|domain| *domain != event.domain) { continue; }
                        (Some(event), 0u64)
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => (None, count),
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                };
                let scope = serde_json::json!(["stream", domain, nonce, missed]);
                let mut page = None;
                let mut failure = None;
                // Hints can arrive before a caller's guarded COMMIT. Read a new
                // committed snapshot each time; a rollback never becomes data.
                for attempt in 0..5u32 {
                    match committed_stream_page(state.clone(), hint.clone(), scope.clone()).await {
                        Ok(Some(value)) => { page = Some(value); break; }
                        Ok(None) => tokio::time::sleep(Duration::from_millis(10u64 << attempt)).await,
                        Err(error) => { failure = Some(error); break; }
                    }
                }
                if page.is_none() && failure.is_none() {
                    match committed_stream_page(state.clone(), None,
                        serde_json::json!(["stream", domain, nonce, 1])).await {
                        Ok(value) => page = value,
                        Err(error) => failure = Some(error),
                    }
                }
                let event = if let Some(page) = page {
                    match serde_json::to_string(&page) {
                        Ok(data) => Event::default().event(if page.events.is_empty() { "lagged" } else { "message" }).data(data),
                        Err(error) => {
                            failure = Some(error.into());
                            Event::default().event("authority-unavailable").data("{\"error\":\"Public event authority is unavailable.\"}")
                        }
                    }
                } else {
                    Event::default().event("authority-unavailable").data("{\"error\":\"Public event authority is unavailable.\"}")
                };
                let closed = failure.is_some();
                if let Some(error) = failure { tracing::warn!("observe stream ended: {}", error); }
                return Some((Ok(event), (receiver, state, domain, nonce, closed)));
            }
        },
    );
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

// ── Server Summary ──────────────────────────────────────────────────

/// Response for `GET /api/public/server/summary`.
#[derive(Debug, Serialize)]
pub struct ServerSummaryResponse {
    /// The server's slug identifier.
    pub slug: String,
    /// The server's display label.
    pub label: String,
    /// The server's description (used for OG meta tag previews on invite links).
    pub description: String,
    /// The server's public URL (may be auto-detected from request headers).
    pub public_url: String,
    /// Member counts by node type (e.g., `{"Human": 5, "AiAgent": 3}`).
    pub members_by_type: serde_json::Value,
    /// Total number of active members.
    pub total_active_members: i64,
    /// Total number of channels.
    pub channel_count: i64,
    /// Number of active federation peers.
    pub federation_peer_count: i64,
    /// Number of active agents.
    pub active_agent_count: i64,
    /// Server access mode: "public", "invite_only", or "password".
    /// Exposed so clients can show appropriate UI (e.g., password prompt)
    /// before attempting registration.
    pub access_mode: String,
}

/// Handler for `GET /api/public/server/summary`.
///
/// Returns aggregate metadata about the server: member counts by type,
/// channel count, federation peer count, and active agent count.
pub async fn get_server_summary_handler(
    Extension(state): Extension<Arc<AppState>>,
) -> Result<Json<ServerSummaryResponse>, Response> {
    let pool = state.pool.clone();
    let server_id = state.server_id;

    let summary = tokio::task::spawn_blocking(move || {
        let conn = pool.get().map_err(|e| e.to_string())?;

        // Server metadata
        let (slug, label, description): (String, String, String) = conn
            .query_row(
                "SELECT slug, label, description FROM servers WHERE id = ?1",
                params![server_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|e| format!("failed to query server: {e}"))?;

        // Member counts by node type
        let mut members_map = serde_json::Map::new();
        let mut total_active: i64 = 0;
        {
            let mut stmt = conn
                .prepare(
                    "SELECT node_type, COUNT(*) FROM graph_nodes
                     WHERE server_id = ?1 AND active = 1
                     GROUP BY node_type",
                )
                .map_err(|e| format!("failed to prepare node query: {e}"))?;
            let rows = stmt
                .query_map(params![server_id], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })
                .map_err(|e| format!("failed to query nodes: {e}"))?;
            for row in rows {
                let (node_type, count) = row.map_err(|e| format!("row error: {e}"))?;
                total_active += count;
                members_map.insert(node_type, serde_json::Value::Number(count.into()));
            }
        }

        // Channel count
        let channel_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM channels WHERE server_id = ?1",
                params![server_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("failed to count channels: {e}"))?;

        // Federation peer count
        let federation_peer_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM federation_agreements
                 WHERE local_server_id = ?1 AND active = 1",
                params![server_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("failed to count federation peers: {e}"))?;

        // Active agent count
        let active_agent_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM agent_registrations
                 WHERE server_id = ?1 AND active = 1",
                params![server_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("failed to count agents: {e}"))?;

        Ok::<_, String>((
            slug,
            label,
            description,
            members_map,
            total_active,
            channel_count,
            federation_peer_count,
            active_agent_count,
        ))
    })
    .await
    .map_err(|e| {
        tracing::error!("task join error in server summary handler: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "internal server error" })),
        )
            .into_response()
    })?
    .map_err(|e| {
        tracing::error!("database error in server summary handler: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "internal server error" })),
        )
            .into_response()
    })?;

    let (
        slug,
        label,
        description,
        members_map,
        total_active,
        channel_count,
        federation_peer_count,
        active_agent_count,
    ) = summary;

    let access_mode = state
        .policy
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .access_mode
        .clone();

    Ok(Json(ServerSummaryResponse {
        slug,
        label,
        description,
        public_url: state.get_public_url(),
        members_by_type: serde_json::Value::Object(members_map),
        total_active_members: total_active,
        channel_count,
        federation_peer_count,
        active_agent_count,
        access_mode,
    }))
}

// ── Federation Peers ────────────────────────────────────────────────

/// A single federation peer in the public summary.
#[derive(Debug, Serialize)]
pub struct FederationPeerEntry {
    /// Id of the agreement this peer row comes from.
    ///
    /// Two things needed it and neither could have it. The client's
    /// `FederationPeer` type declared an `instance_id` that this struct has
    /// never sent, and `FederationPanel` used it as the React key — so every
    /// row in the peer list rendered with `key={undefined}`. And
    /// `DELETE /api/admin/federation/{id}` takes an agreement id, which no
    /// endpoint returned, so revoking a federation agreement was unreachable
    /// from any client.
    ///
    /// There is no unique constraint on `(local_server_id, remote_instance_id)`,
    /// so `base_url` is not a safe key either: a re-handshake can leave two
    /// active rows for one instance. The agreement id is the only thing that
    /// identifies a row here.
    ///
    /// This endpoint is public. The id is an autoincrement row id for a peer
    /// whose URL, label, alignment and transfer scope are already published
    /// beside it; it reveals only a lower bound on how many agreements this
    /// server has made.
    pub agreement_id: i64,
    /// The base URL of the remote instance.
    pub base_url: String,
    /// The display label of the remote instance.
    pub label: String,
    /// The alignment status (e.g., `Aligned`, `Partial`, `Conflict`).
    pub alignment_status: String,
    /// The negotiated transfer scope.
    pub transfer_scope: String,
    /// Whether the agreement is currently active.
    pub active: bool,
}

/// Response for `GET /api/public/federation/peers`.
#[derive(Debug, Serialize)]
pub struct FederationPeersResponse {
    /// List of federation peers.
    pub peers: Vec<FederationPeerEntry>,
    /// Total number of peers returned.
    pub count: usize,
}

/// Handler for `GET /api/public/federation/peers`.
///
/// Returns a list of federation peers with their alignment status and
/// transfer scope. Only active agreements are returned.
pub async fn get_federation_peers_handler(
    Extension(state): Extension<Arc<AppState>>,
) -> Result<Json<FederationPeersResponse>, Response> {
    let pool = state.pool.clone();
    let server_id = state.server_id;

    let peers = tokio::task::spawn_blocking(move || {
        let conn = pool.get().map_err(|e| e.to_string())?;

        let mut stmt = conn
            .prepare(
                "SELECT fa.id, i.base_url, i.label, fa.alignment_status, fa.transfer_scope, \
                 fa.active
                 FROM federation_agreements fa
                 JOIN instances i ON fa.remote_instance_id = i.id
                 WHERE fa.local_server_id = ?1 AND fa.active = 1
                 ORDER BY i.label ASC, fa.id ASC",
            )
            .map_err(|e| format!("failed to prepare federation query: {e}"))?;

        let rows = stmt
            .query_map(params![server_id], |row| {
                Ok(FederationPeerEntry {
                    agreement_id: row.get(0)?,
                    base_url: row.get(1)?,
                    label: row.get(2)?,
                    alignment_status: row.get(3)?,
                    transfer_scope: row.get(4)?,
                    active: row.get::<_, i64>(5)? == 1,
                })
            })
            .map_err(|e| format!("failed to query federation peers: {e}"))?;

        let mut peers = Vec::new();
        for row in rows {
            peers.push(row.map_err(|e| format!("row error: {e}"))?);
        }

        Ok::<_, String>(peers)
    })
    .await
    .map_err(|e| {
        tracing::error!("task join error in federation peers handler: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "internal server error" })),
        )
            .into_response()
    })?
    .map_err(|e| {
        tracing::error!("database error in federation peers handler: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "internal server error" })),
        )
            .into_response()
    })?;

    let count = peers.len();
    Ok(Json(FederationPeersResponse { peers, count }))
}

// ── Active Agents ───────────────────────────────────────────────────

/// A single agent entry in the public summary.
#[derive(Debug, Serialize)]
pub struct AgentEntry {
    /// The agent's pseudonym identifier.
    pub pseudonym_id: String,
    /// The alignment status (e.g., `Aligned`, `Partial`).
    pub alignment_status: String,
    /// The negotiated transfer scope.
    pub transfer_scope: String,
    /// The agent's capability contract (parsed JSON).
    pub capability_contract: serde_json::Value,
    /// The agent's reputation score.
    pub reputation_score: f64,
}

/// Response for `GET /api/public/agents`.
#[derive(Debug, Serialize)]
pub struct AgentsResponse {
    /// List of active agents.
    pub agents: Vec<AgentEntry>,
    /// Total number of agents returned.
    pub count: usize,
}

/// Handler for `GET /api/public/agents`.
///
/// Returns a list of active agents with their alignment status,
/// capability summaries, and reputation scores.
pub async fn get_agents_handler(
    Extension(state): Extension<Arc<AppState>>,
) -> Result<Json<AgentsResponse>, Response> {
    let pool = state.pool.clone();
    let server_id = state.server_id;

    let agents = tokio::task::spawn_blocking(move || {
        let conn = pool.get().map_err(|e| e.to_string())?;

        let mut stmt = conn
            .prepare(
                "SELECT pseudonym_id, alignment_status, transfer_scope,
                        capability_contract_json, reputation_score
                 FROM agent_registrations
                 WHERE server_id = ?1 AND active = 1
                 ORDER BY reputation_score DESC
                 LIMIT 1000",
            )
            .map_err(|e| format!("failed to prepare agents query: {e}"))?;

        let rows = stmt
            .query_map(params![server_id], |row| {
                let contract_json: String = row.get(3)?;
                let contract: serde_json::Value =
                    serde_json::from_str(&contract_json).unwrap_or_else(|e| {
                        tracing::warn!(
                            "corrupted capability_contract_json in agent listing, returning raw string: {}",
                            e
                        );
                        serde_json::Value::String(contract_json)
                    });
                Ok(AgentEntry {
                    pseudonym_id: row.get(0)?,
                    alignment_status: row.get(1)?,
                    transfer_scope: row.get(2)?,
                    capability_contract: contract,
                    reputation_score: row.get(4)?,
                })
            })
            .map_err(|e| format!("failed to query agents: {e}"))?;

        let mut agents = Vec::new();
        for row in rows {
            agents.push(row.map_err(|e| format!("row error: {e}"))?);
        }

        Ok::<_, String>(agents)
    })
    .await
    .map_err(|e| {
        tracing::error!("task join error in agents handler: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "internal server error" })),
        )
            .into_response()
    })?
    .map_err(|e| {
        tracing::error!("database error in agents handler: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "internal server error" })),
        )
            .into_response()
    })?;

    let count = agents.len();
    Ok(Json(AgentsResponse { agents, count }))
}
