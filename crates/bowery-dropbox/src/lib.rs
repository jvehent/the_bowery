//! Zero-knowledge DMZ QUIC dead-drop broker for untrusted Bowery edge hosts.
//!
//! `bowery-dropbox` listens on `UDP/443` with `max_concurrent_bidi_streams = 0`
//! and serves two cryptographically separated populations:
//!
//! - **Untrusted edge hosts** presenting an operator-signed
//!   `GrantRole::EdgeIngress` certificate extension: permitted only to push
//!   ML-KEM-768-encrypted [`bowery_proto::DropboxPush`] frames into their own
//!   quota-isolated ring buffer (and, when opted in, answer single-target
//!   operator-delegated SQL queries down the same outbound QUIC connection).
//! - **Trusted control callers** (mesh bridges and operators): bridges pull
//!   opaque [`bowery_proto::DropboxDrainChunk`] streams outbound from inside
//!   the protected network; operators can push revocations (`RevokePush`) and
//!   issue explicit single-target SQL queries (`peers.len() == 1`).

#![forbid(unsafe_code)]

pub mod config;
pub mod store;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use bowery_crypto::{Fingerprint, Identity, VerifyingKey};
use bowery_proto::{
    Body, DropboxDrainChunk, DropboxDrainRequest, DropboxItem, DropboxPush, OperatorAuthorization,
    OperatorCommand, OperatorCommandBody, OperatorError, OperatorResult, OperatorResultBody,
    Revocation, RevokeReport, SqlQuery, WhisperPayload,
};
use bowery_whisper::FingerprintResolver;
use bowery_whisper::forwarding::{command_body_digest, verify_operator_authorization};
use bowery_whisper::mesh_trust::{RevocationStore, verify_revocation};
use bowery_whisper::tls::DropboxClientCertVerifier;
use bowery_whisper::transport::{BoweryConnection, BoweryEndpoint, TransportOptions};
use bowery_whisper::{Sealer, StaticResolver, Verifier};
use prost::Message as _;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::config::DropboxConfig;
use crate::store::{DropboxStore, EdgeRateLimiter, MAX_SEALED_BOX_BYTES, SenderCredentials};

/// Byte budget per `DropboxDrainChunk` envelope, keeping serialized envelopes
/// safely below `bowery_whisper`'s 128 KiB `MAX_FRAME_BYTES` ceiling.
const DRAIN_CHUNK_BUDGET_BYTES: usize = 54 * 1024;
const DEFAULT_DRAIN_MAX_ITEMS: usize = 256;
const MAX_INFLIGHT_SQL_PER_EDGE: usize = 2;
const REVOKED_CLOSE_CODE: u32 = 0x4252_564B; // "BRVK"

/// Running `bowery-dropbox` broker handle.
pub struct Dropbox {
    endpoint: BoweryEndpoint,
    local_addr: SocketAddr,
    fingerprint: Fingerprint,
    verifying_key: VerifyingKey,
    store: Arc<DropboxStore>,
    revocations: Arc<RevocationStore>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl std::fmt::Debug for Dropbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dropbox")
            .field("local_addr", &self.local_addr)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl Dropbox {
    /// Start a `bowery-dropbox` broker from `config`.
    pub fn start(config: &DropboxConfig) -> Result<Self> {
        let (id, generated) =
            Identity::load_or_generate(&config.identity_path).with_context(|| {
                format!(
                    "loading dropbox identity {}",
                    config.identity_path.display()
                )
            })?;
        let identity = Arc::new(id);
        let fingerprint = identity.fingerprint();
        let verifying_key = identity.verifying_key();
        if generated {
            info!(
                fingerprint = %fingerprint,
                path = %config.identity_path.display(),
                "generated new dropbox identity"
            );
        }

        let operators = Arc::new(config.build_operators_resolver()?);
        let control = Arc::new(config.build_control_resolver()?);

        let ops_for_rev = operators.clone();
        let revocations = Arc::new(
            RevocationStore::load_signed(
                &config.revocations_path,
                &config.cluster_id,
                &move |fp| ops_for_rev.resolve(fp),
            )
            .with_context(|| {
                format!(
                    "loading revocations from {}",
                    config.revocations_path.display()
                )
            })?,
        );

        let client_verifier = Arc::new(DropboxClientCertVerifier::new(
            control.clone(),
            operators.clone(),
            revocations.clone(),
            config.cluster_id.clone(),
        ));

        let endpoint = BoweryEndpoint::bind_with_options(
            identity.clone(),
            client_verifier,
            config.bind_addr,
            TransportOptions::dropbox_server(),
        )
        .context("binding dropbox QUIC endpoint")?;
        let local_addr = endpoint.local_addr().context("reading local_addr")?;

        let store = Arc::new(DropboxStore::new(
            config.per_sender_max_items,
            config.per_sender_max_bytes,
            config.max_tracked_senders,
        ));
        let limiter = Arc::new(EdgeRateLimiter::new(
            config.edge_rate_per_sec,
            config.edge_burst,
        ));
        let sealer = Arc::new(Sealer::new(identity));
        let active_edges: ActiveEdgeMap = Arc::new(Mutex::new(HashMap::new()));

        let ctx = Arc::new(BrokerContext {
            cluster_id: config.cluster_id.clone(),
            dropbox_fp: fingerprint,
            sealer,
            operators,
            control,
            revocations: revocations.clone(),
            store: store.clone(),
            limiter,
            active_edges,
            reverse_sql_max_timeout: config.reverse_sql_max_timeout,
            reverse_sql_max_chunks: config.reverse_sql_max_chunks.max(1),
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let accept_task = spawn_accept_loop(endpoint.clone(), ctx, shutdown_rx);

        info!(
            addr = %local_addr,
            fingerprint = %fingerprint,
            cluster_id = %config.cluster_id,
            "bowery-dropbox listening"
        );

        Ok(Self {
            endpoint,
            local_addr,
            fingerprint,
            verifying_key,
            store,
            revocations,
            shutdown_tx,
            accept_task,
        })
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key.clone()
    }

    #[must_use]
    pub fn store(&self) -> &Arc<DropboxStore> {
        &self.store
    }

    #[must_use]
    pub fn revocations(&self) -> &Arc<RevocationStore> {
        &self.revocations
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.endpoint.close().await;
        let _ = self.accept_task.await;
    }
}

type ActiveEdgeMap = Arc<Mutex<HashMap<Fingerprint, Arc<ActiveEdgeSession>>>>;

struct BrokerContext {
    cluster_id: String,
    dropbox_fp: Fingerprint,
    sealer: Arc<Sealer>,
    operators: Arc<StaticResolver>,
    control: Arc<StaticResolver>,
    revocations: Arc<RevocationStore>,
    store: Arc<DropboxStore>,
    limiter: Arc<EdgeRateLimiter>,
    active_edges: ActiveEdgeMap,
    reverse_sql_max_timeout: Duration,
    reverse_sql_max_chunks: usize,
}

struct ActiveEdgeSession {
    conn: BoweryConnection,
    allow_reverse_sql: AtomicBool,
    sql_slots: Mutex<HashMap<String, InflightSqlSlot>>,
}

struct InflightSqlSlot {
    verifier: Arc<Verifier<StaticResolver>>,
    tx: mpsc::Sender<SqlRelayFrame>,
}

struct SqlRelayFrame {
    raw_bytes: Vec<u8>,
    is_terminal: bool,
}

/// RAII guard removing an [`InflightSqlSlot`] on timeout, completion, or
/// operator disconnect.
struct SqlSlotGuard {
    session: Arc<ActiveEdgeSession>,
    request_id: String,
}

impl Drop for SqlSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut slots) = self.session.sql_slots.lock() {
            slots.remove(&self.request_id);
        }
    }
}

fn spawn_accept_loop(
    endpoint: BoweryEndpoint,
    ctx: Arc<BrokerContext>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                incoming = endpoint.accept() => {
                    let Some(res) = incoming else { break };
                    match res {
                        Ok(conn) => {
                            let ctx_clone = ctx.clone();
                            tokio::spawn(async move {
                                dispatch_connection(conn, ctx_clone).await;
                            });
                        }
                        Err(e) => debug!(error = %e, "dropbox handshake rejected"),
                    }
                }
                _ = shutdown_rx.changed() => break,
            }
        }
    })
}

async fn dispatch_connection(conn: BoweryConnection, ctx: Arc<BrokerContext>) {
    let (peer_fp, peer_vk) = match conn.peer_verifying_key() {
        Ok(pair) => pair,
        Err(e) => {
            warn!(error = %e, "accepted connection missing ML-DSA-65 peer cert");
            conn.close(1, b"bad cert");
            return;
        }
    };

    if ctx.revocations.is_revoked(&peer_fp) {
        conn.close(REVOKED_CLOSE_CODE, b"revoked");
        return;
    }

    if ctx.control.resolve(&peer_fp).is_some() {
        handle_control_connection(conn, peer_fp, ctx).await;
    } else {
        handle_edge_connection(conn, peer_fp, peer_vk, ctx).await;
    }
}

async fn handle_edge_connection(
    conn: BoweryConnection,
    edge_fp: Fingerprint,
    edge_vk: VerifyingKey,
    ctx: Arc<BrokerContext>,
) {
    let session = Arc::new(ActiveEdgeSession {
        conn: conn.clone(),
        allow_reverse_sql: AtomicBool::new(false),
        sql_slots: Mutex::new(HashMap::new()),
    });
    let conn_id = conn.stable_id();
    {
        let mut g = ctx.active_edges.lock().expect("active_edges poisoned");
        g.insert(edge_fp, session.clone());
    }

    let grant_bytes = conn
        .peer_cert()
        .and_then(|c| {
            bowery_whisper::tls::extract_membership_grant(&c)
                .ok()
                .flatten()
        })
        .map(|g| g.encode_to_vec())
        .unwrap_or_default();
    let creds = SenderCredentials {
        pubkey_bytes: edge_vk.as_bytes().to_vec(),
        grant_bytes,
    };

    let mut single_peer_resolver = StaticResolver::new();
    single_peer_resolver.insert(edge_vk);
    let dropbox_verifier = Verifier::new(single_peer_resolver.clone(), ctx.dropbox_fp);

    while let Ok(raw_bytes) = conn.recv_envelope().await {
        if ctx.revocations.is_revoked(&edge_fp) {
            conn.close(REVOKED_CLOSE_CODE, b"revoked");
            break;
        }
        match dropbox_verifier.open(&raw_bytes) {
            Ok(env) => match env.payload.body {
                Some(Body::DropboxPush(push)) => {
                    handle_dropbox_push(&ctx, &session, edge_fp, &creds, push);
                }
                Some(Body::Heartbeat(_)) => {}
                other => {
                    warn!(
                        edge = %edge_fp,
                        body = ?other.as_ref().map(Body::kind_name),
                        "rejecting disallowed body from untrusted edge sender"
                    );
                }
            },
            Err(bowery_whisper::Error::BadSignature) => {
                // If an operator SQL query is in flight on this connection, the
                // edge host seals `OperatorResult` envelopes directly for the
                // operator fingerprint rather than `dropbox_fp`.
                if !try_route_reverse_sql_reply(&session, &raw_bytes) {
                    warn!(edge = %edge_fp, "edge envelope failed signature check");
                }
            }
            Err(e) => {
                warn!(edge = %edge_fp, error = %e, "edge envelope verification failed");
            }
        }
    }

    let mut g = ctx.active_edges.lock().expect("active_edges poisoned");
    if g.get(&edge_fp)
        .is_some_and(|s| s.conn.stable_id() == conn_id)
    {
        g.remove(&edge_fp);
    }
}

fn handle_dropbox_push(
    ctx: &BrokerContext,
    session: &ActiveEdgeSession,
    edge_fp: Fingerprint,
    creds: &SenderCredentials,
    push: DropboxPush,
) {
    session
        .allow_reverse_sql
        .store(push.allow_reverse_sql, Ordering::Relaxed);
    if !ctx.limiter.try_acquire(&edge_fp) {
        warn!(edge = %edge_fp, "edge push rate limit exceeded; shedding");
        return;
    }
    if push.sealed_box.is_empty() {
        // Pure registration / capability advertisement frame with no payload.
        return;
    }
    if let Err(reason) =
        ctx.store
            .push(edge_fp, creds, push.recipient_fp, push.seq, push.sealed_box)
    {
        warn!(edge = %edge_fp, ?reason, "dropbox store rejected edge push");
    }
}

fn try_route_reverse_sql_reply(session: &ActiveEdgeSession, raw_bytes: &[u8]) -> bool {
    let candidates: Vec<(
        String,
        Arc<Verifier<StaticResolver>>,
        mpsc::Sender<SqlRelayFrame>,
    )> = {
        let Ok(slots) = session.sql_slots.lock() else {
            return false;
        };
        if slots.is_empty() {
            return false;
        }
        slots
            .iter()
            .map(|(id, s)| (id.clone(), s.verifier.clone(), s.tx.clone()))
            .collect()
    };

    for (req_id, verifier, tx) in candidates {
        let Ok(opened) = verifier.open(raw_bytes) else {
            continue;
        };
        let Some(Body::OperatorResult(res)) = opened.payload.body else {
            continue;
        };
        if res.request_id != req_id {
            continue;
        }
        let is_terminal = matches!(
            &res.result,
            Some(OperatorResultBody::SqlChunk(c)) if c.end
        ) || matches!(&res.result, Some(OperatorResultBody::Error(_)));
        let _ = tx.try_send(SqlRelayFrame {
            raw_bytes: raw_bytes.to_vec(),
            is_terminal,
        });
        return true;
    }
    false
}

async fn handle_control_connection(
    conn: BoweryConnection,
    caller_fp: Fingerprint,
    ctx: Arc<BrokerContext>,
) {
    let verifier = Verifier::new(ctx.control.clone(), ctx.dropbox_fp);
    while let Ok(raw_bytes) = conn.recv_envelope().await {
        if ctx.revocations.is_revoked(&caller_fp) {
            conn.close(REVOKED_CLOSE_CODE, b"revoked");
            break;
        }
        let env = match verifier.open(&raw_bytes) {
            Ok(env) => env,
            Err(e) => {
                warn!(caller = %caller_fp, error = %e, "control envelope verification failed");
                continue;
            }
        };
        match env.payload.body {
            Some(Body::DropboxDrainRequest(req)) => {
                // Bridges drain items encrypted for their own fingerprint;
                // operators may drain across recipients if not also registered
                // solely as a bridge, or filtered to their own fp when
                // draining directly. If caller is in `operators` and not a
                // bridge-only key, allow unfiltered drain only when
                // `since_seq` is requested by an operator? Safer: filter to
                // `caller_fp` whenever items exist for `caller_fp` or when
                // caller is not an operator; actually an edge node always sets
                // `recipient_fp = bridge_fp`, so a bridge draining passes its
                // own identity (`caller_fp == bridge_fp`). Allowing operators
                // to drain all items (no recipient filter) while filtering
                // bridge keys to `Some(&caller_fp)` lets both `bowery-agent`
                // bridges and offline operator rescue drains work cleanly.
                let is_operator = ctx.operators.resolve(&caller_fp).is_some();
                let filter = (!is_operator).then_some(&caller_fp);
                if let Err(e) = respond_to_drain(&conn, &ctx, caller_fp, req, filter).await {
                    warn!(caller = %caller_fp, error = %e, "drain response failed");
                    break;
                }
            }
            Some(Body::OperatorCommand(cmd)) => {
                if ctx.operators.resolve(&caller_fp).is_none() {
                    warn!(caller = %caller_fp, "rejecting OperatorCommand from non-operator bridge");
                    continue;
                }
                if let Err(e) = handle_operator_command(&conn, &ctx, caller_fp, cmd).await {
                    warn!(caller = %caller_fp, error = %e, "operator command failed");
                    break;
                }
            }
            Some(Body::Heartbeat(_)) => {}
            other => {
                warn!(
                    caller = %caller_fp,
                    body = ?other.as_ref().map(Body::kind_name),
                    "unexpected body on control connection"
                );
            }
        }
    }
}

async fn respond_to_drain(
    conn: &BoweryConnection,
    ctx: &BrokerContext,
    caller_fp: Fingerprint,
    req: DropboxDrainRequest,
    recipient_filter: Option<&Fingerprint>,
) -> Result<(), bowery_whisper::transport::Error> {
    let max_items = if req.max_items == 0 {
        DEFAULT_DRAIN_MAX_ITEMS
    } else {
        usize::try_from(req.max_items).unwrap_or(DEFAULT_DRAIN_MAX_ITEMS)
    };
    let (items, cursor_seq) = ctx
        .store
        .read_since(req.since_seq, max_items, recipient_filter);
    let batches = chunk_drain_items(items, DRAIN_CHUNK_BUDGET_BYTES);
    let last_idx = batches.len() - 1;
    for (idx, batch) in batches.into_iter().enumerate() {
        let end = idx == last_idx;
        let chunk = DropboxDrainChunk {
            items: batch,
            cursor_seq: if end { cursor_seq } else { 0 },
            end,
        };
        let bytes = ctx
            .sealer
            .seal_for(&caller_fp, &WhisperPayload::dropbox_drain_chunk(chunk));
        conn.send_envelope(&bytes).await?;
    }
    Ok(())
}

fn chunk_drain_items(items: Vec<DropboxItem>, budget_bytes: usize) -> Vec<Vec<DropboxItem>> {
    if items.is_empty() {
        return vec![Vec::new()];
    }
    let budget = budget_bytes.max(MAX_SEALED_BOX_BYTES + 512);
    let mut out = Vec::new();
    let mut current = Vec::new();
    let mut current_bytes = 0usize;
    for item in items {
        let item_len = item.encoded_len();
        if !current.is_empty() && current_bytes.saturating_add(item_len) > budget {
            out.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current_bytes = current_bytes.saturating_add(item_len);
        current.push(item);
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

async fn handle_operator_command(
    conn: &BoweryConnection,
    ctx: &BrokerContext,
    operator_fp: Fingerprint,
    cmd: OperatorCommand,
) -> Result<(), bowery_whisper::transport::Error> {
    match &cmd.command {
        Some(OperatorCommandBody::RevokePush(push)) => {
            handle_revoke_push(conn, ctx, operator_fp, &cmd.request_id, &push.revocation).await
        }
        Some(OperatorCommandBody::Sql(query)) => {
            handle_single_target_sql(conn, ctx, operator_fp, &cmd, query).await
        }
        Some(
            OperatorCommandBody::YaraPush(_)
            | OperatorCommandBody::SilencePush(_)
            | OperatorCommandBody::ResponseControl(_),
        )
        | None => send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "policy_denied",
            "bowery-dropbox refuses YARA, silence, or empty commands toward untrusted edge hosts",
        )
        .await,
    }
}

async fn handle_revoke_push(
    conn: &BoweryConnection,
    ctx: &BrokerContext,
    operator_fp: Fingerprint,
    request_id: &str,
    revocation_bytes: &[u8],
) -> Result<(), bowery_whisper::transport::Error> {
    let Ok(revocation) = Revocation::decode(revocation_bytes) else {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            request_id,
            "invalid_request",
            "malformed Revocation protobuf",
        )
        .await;
    };
    let ops = ctx.operators.clone();
    let target_fp =
        match verify_revocation(&revocation, &ctx.cluster_id, &move |fp| ops.resolve(fp)) {
            Ok(fp) => fp,
            Err(e) => {
                return send_operator_error(
                    conn,
                    &ctx.sealer,
                    &operator_fp,
                    request_id,
                    "policy_denied",
                    &format!("revocation verification failed: {e}"),
                )
                .await;
            }
        };

    let newly_applied = match ctx.revocations.insert(target_fp, &revocation) {
        Ok(applied) => applied,
        Err(e) => {
            return send_operator_error(
                conn,
                &ctx.sealer,
                &operator_fp,
                request_id,
                "internal",
                &format!("persisting revocation failed: {e}"),
            )
            .await;
        }
    };

    // Immediately sever any live QUIC session held by the revoked identity.
    let evicted = if let Some(session) = ctx
        .active_edges
        .lock()
        .expect("active_edges poisoned")
        .remove(&target_fp)
    {
        session.conn.close(REVOKED_CLOSE_CODE, b"revoked");
        true
    } else {
        false
    };

    let report = OperatorResult {
        request_id: request_id.to_string(),
        result: Some(OperatorResultBody::RevokeReport(RevokeReport {
            agent_fp: ctx.dropbox_fp.as_bytes().to_vec(),
            accepted: true,
            already_known: !newly_applied,
            evicted,
            error: String::new(),
            end: true,
        })),
    };
    let sealed = ctx
        .sealer
        .seal_for(&operator_fp, &WhisperPayload::operator_result(report));
    conn.send_envelope(&sealed).await
}

#[allow(clippy::too_many_lines)]
async fn handle_single_target_sql(
    conn: &BoweryConnection,
    ctx: &BrokerContext,
    operator_fp: Fingerprint,
    cmd: &OperatorCommand,
    query: &SqlQuery,
) -> Result<(), bowery_whisper::transport::Error> {
    // Gate 1: explicit single target only — never broadcast across edge nodes.
    if query.peers.len() != 1 {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "policy_denied",
            "bowery-dropbox requires exactly one target peer fingerprint for reverse SQL",
        )
        .await;
    }
    let Ok(target_arr) = <[u8; 32]>::try_from(query.peers[0].as_slice()) else {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "invalid_request",
            "target peer fingerprint must be 32 bytes",
        )
        .await;
    };
    let target_fp = Fingerprint::from_bytes(target_arr);

    // Gate 2: end-to-end operator authorization must verify and bind to this
    // exact SQL command so the edge node can authenticate the operator directly.
    let Some(operator_vk) = ctx.operators.resolve(&operator_fp) else {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "policy_denied",
            "unknown operator",
        )
        .await;
    };
    let Ok(auth) = OperatorAuthorization::decode(cmd.forwarded_from_operator.as_slice()) else {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "invalid_request",
            "reverse SQL via bowery-dropbox requires forwarded_from_operator authorization",
        )
        .await;
    };
    let Ok(auth_fp) = verify_operator_authorization(&auth, &operator_vk) else {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "policy_denied",
            "OperatorAuthorization signature verification failed",
        )
        .await;
    };
    if auth_fp != operator_fp || auth.request_id != cmd.request_id {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "policy_denied",
            "OperatorAuthorization identity or request_id mismatch",
        )
        .await;
    }
    let Some(body_ref) = &cmd.command else {
        return Ok(());
    };
    let expected_digest = command_body_digest(body_ref);
    if auth.command_digest.as_slice() != expected_digest.as_slice() {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "policy_denied",
            "OperatorAuthorization command_digest mismatch",
        )
        .await;
    }

    // Gate 3: target edge host must be currently connected and opted in.
    let session = {
        let g = ctx.active_edges.lock().expect("active_edges poisoned");
        g.get(&target_fp).cloned()
    };
    let Some(session) = session else {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "peer_unreachable",
            "target edge host has no active connection to bowery-dropbox",
        )
        .await;
    };
    if session.conn.is_closed() {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "peer_unreachable",
            "target edge connection is closed",
        )
        .await;
    }
    if !session.allow_reverse_sql.load(Ordering::Relaxed) {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "policy_denied",
            "target edge host has allow_reverse_sql disabled",
        )
        .await;
    }

    let Ok((_, edge_vk)) = session.conn.peer_verifying_key() else {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "internal",
            "missing edge peer verifying key",
        )
        .await;
    };

    let (tx, mut rx) = mpsc::channel::<SqlRelayFrame>(32);
    let slot_registered = {
        let mut slots = session.sql_slots.lock().expect("sql_slots poisoned");
        if slots.len() >= MAX_INFLIGHT_SQL_PER_EDGE || slots.contains_key(&cmd.request_id) {
            false
        } else {
            let mut edge_resolver = StaticResolver::new();
            edge_resolver.insert(edge_vk);
            slots.insert(
                cmd.request_id.clone(),
                InflightSqlSlot {
                    verifier: Arc::new(Verifier::new(edge_resolver, operator_fp)),
                    tx,
                },
            );
            true
        }
    };
    if !slot_registered {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "rate_limited",
            "target edge host already at max concurrent reverse SQL queries",
        )
        .await;
    }
    let _slot_guard = SqlSlotGuard {
        session: session.clone(),
        request_id: cmd.request_id.clone(),
    };

    let requested = if cmd.timeout_ms == 0 {
        ctx.reverse_sql_max_timeout
    } else {
        Duration::from_millis(u64::from(cmd.timeout_ms)).min(ctx.reverse_sql_max_timeout)
    };
    let onward = OperatorCommand {
        request_id: cmd.request_id.clone(),
        timeout_ms: u32::try_from(requested.as_millis()).unwrap_or(30_000),
        forwarded_from_operator: cmd.forwarded_from_operator.clone(),
        command: Some(OperatorCommandBody::Sql(SqlQuery {
            sql: query.sql.clone(),
            fanout: false,
            peers: Vec::new(),
        })),
    };
    let forward_bytes = ctx
        .sealer
        .seal_for(&target_fp, &WhisperPayload::operator_command(onward));
    if let Err(e) = session.conn.send_envelope(&forward_bytes).await {
        return send_operator_error(
            conn,
            &ctx.sealer,
            &operator_fp,
            &cmd.request_id,
            "peer_unreachable",
            &format!("forwarding SQL to edge failed: {e}"),
        )
        .await;
    }

    let deadline = tokio::time::Instant::now() + requested + Duration::from_secs(2);
    let mut chunks_forwarded = 0usize;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return send_operator_error(
                conn,
                &ctx.sealer,
                &operator_fp,
                &cmd.request_id,
                "timeout",
                "target edge host timed out answering reverse SQL query",
            )
            .await;
        }
        let Ok(maybe_frame) = tokio::time::timeout(remaining, rx.recv()).await else {
            return send_operator_error(
                conn,
                &ctx.sealer,
                &operator_fp,
                &cmd.request_id,
                "timeout",
                "target edge host timed out answering reverse SQL query",
            )
            .await;
        };
        let Some(frame) = maybe_frame else {
            return send_operator_error(
                conn,
                &ctx.sealer,
                &operator_fp,
                &cmd.request_id,
                "peer_unreachable",
                "target edge connection closed mid-query",
            )
            .await;
        };
        conn.send_envelope(&frame.raw_bytes).await?;
        chunks_forwarded += 1;
        if frame.is_terminal {
            return Ok(());
        }
        if chunks_forwarded >= ctx.reverse_sql_max_chunks {
            return send_operator_error(
                conn,
                &ctx.sealer,
                &operator_fp,
                &cmd.request_id,
                "resource_exhausted",
                "reverse SQL response exceeded max chunk budget",
            )
            .await;
        }
    }
}

async fn send_operator_error(
    conn: &BoweryConnection,
    sealer: &Sealer,
    operator_fp: &Fingerprint,
    request_id: &str,
    kind: &str,
    message: &str,
) -> Result<(), bowery_whisper::transport::Error> {
    let payload = WhisperPayload::operator_result(OperatorResult {
        request_id: request_id.to_string(),
        result: Some(OperatorResultBody::Error(OperatorError {
            kind: kind.to_string(),
            message: message.to_string(),
        })),
    });
    let bytes = sealer.seal_for(operator_fp, &payload);
    conn.send_envelope(&bytes).await
}
