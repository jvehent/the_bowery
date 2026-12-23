//! Untrusted edge-host outbound streamer (`[edge]`).
//!
//! Runs on hosts deployed in untrusted networks with **no** `chitchat` gossip
//! socket (`9901`) and **no** inbound QUIC server (`9902`). Every alert,
//! whisper corroboration candidate, and configured high-signal
//! `bowery-eventlog` row is micro-batched, stamped with [`EdgeChainSigner`]
//! (monotonic `seq` + `prev_digest` + forward-secure symmetric key ratchet),
//! signed in an inner [`bowery_proto::WhisperEnvelope`] for `bridge_fp`,
//! encrypted with ML-KEM-768 + ChaCha20-Poly1305 ([`bowery_crypto::SealPublicKey`]),
//! and pushed over an outbound QUIC connection to `bowery-dropbox` on
//! `UDP/443`.
//!
//! When `[edge] allow_reverse_sql = true`, a narrow unidirectional reader runs
//! on the same outbound connection accepting **only** single-target
//! `OperatorCommandBody::Sql` delegations signed directly by a key in
//! `[operators]`.

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bowery_baseline::Baseline;
use bowery_crypto::ratchet::EdgeChainSigner;
use bowery_crypto::{Fingerprint, SealPublicKey, VerifyingKey};
use bowery_eventlog::{
    KIND_CONNECT, KIND_EXEC, KIND_EXIT, KIND_FILE_ACCESS, KIND_FILE_CHANGE, KIND_FILE_OPEN,
    KIND_MODULE_LOAD, KIND_PTRACE,
};
use bowery_events::{Event, FileOp, NetFamily};
use bowery_proto::{
    Alert, Body, DropboxPush, EdgeBatch, EdgeBatchContent, EdgeEvent, EdgeWhisperCandidate,
    MembershipGrant, OperatorAuthorization, OperatorCommandBody, SqlChunk, WhisperPayload,
};
use bowery_whisper::FingerprintResolver;
use bowery_whisper::fingerprint::Tier1Fingerprint;
use bowery_whisper::forwarding::{command_body_digest, verify_operator_authorization};
use bowery_whisper::tls::PinnedCertVerifier;
use bowery_whisper::transport::{BoweryConnection, BoweryEndpoint};
use bowery_whisper::{Sealer, StaticResolver, Verifier};
use prost::Message as _;
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::agent::{SQL_CHUNK_ROW_LIMIT, encode_row, send_chunk, send_sql_error};
use crate::config::EdgeConfig;
use crate::inbox::current_unix_ms;
use crate::whisper_qa::WhisperQaTrigger;

/// Maximum serialized `EdgeBatchContent` bytes before forcing an early batch
/// split so the outer `SealedBox` stays well below `MAX_SEALED_BOX_BYTES`.
const MAX_BATCH_CONTENT_BYTES: usize = 36 * 1024;
const MAX_PENDING_OUTBOUND_BATCHES: usize = 64;
const MAX_AUTH_SKEW_MS: u64 = 5 * 60 * 1000;

/// Domain prefix for `SealedBox` associated data.
pub(crate) fn edge_seal_aad(edge_fp: &Fingerprint, bridge_fp: &Fingerprint, seq: u64) -> Vec<u8> {
    format!("bowery/edge-seal/v1|{edge_fp}|{bridge_fp}|{seq}").into_bytes()
}

/// Validated runtime material parsed from [`EdgeConfig`].
#[derive(Debug, Clone)]
pub(crate) struct ValidatedEdgeMaterial {
    pub dropbox_addr: SocketAddr,
    pub dropbox_fp: Fingerprint,
    pub dropbox_vk: VerifyingKey,
    pub grant_bytes: Vec<u8>,
    pub bridge_fp: Fingerprint,
    pub bridge_seal_pk: SealPublicKey,
    pub sni: String,
    pub flush_interval: Duration,
    pub max_batch_events: usize,
    pub allow_reverse_sql: bool,
}

pub(crate) fn validate_edge_config(cfg: &EdgeConfig) -> Result<ValidatedEdgeMaterial, String> {
    let dropbox_addr = cfg
        .dropbox_addr
        .ok_or_else(|| "[edge] dropbox_addr is required when edge.enabled = true".to_string())?;
    let dropbox_fp_hex = cfg
        .dropbox_fp
        .as_deref()
        .ok_or_else(|| "[edge] dropbox_fp is required when edge.enabled = true".to_string())?;
    let dropbox_fp = Fingerprint::from_hex(dropbox_fp_hex)
        .map_err(|e| format!("[edge] invalid dropbox_fp: {e}"))?;

    let dropbox_pk_b64 = cfg.dropbox_pubkey_b64.as_deref().ok_or_else(|| {
        "[edge] dropbox_pubkey_b64 is required when edge.enabled = true".to_string()
    })?;
    let dropbox_vk = parse_verifying_key(dropbox_pk_b64, "[edge] dropbox_pubkey_b64")?;
    if Fingerprint::from_verifying_key(&dropbox_vk) != dropbox_fp {
        return Err("[edge] dropbox_pubkey_b64 does not match dropbox_fp".into());
    }

    let grant_path = cfg
        .grant_path
        .as_deref()
        .ok_or_else(|| "[edge] grant_path is required when edge.enabled = true".to_string())?;
    let grant_bytes = load_grant_proto_bytes(grant_path)?;

    let bridge_fp_hex = cfg
        .bridge_fp
        .as_deref()
        .ok_or_else(|| "[edge] bridge_fp is required when edge.enabled = true".to_string())?;
    let bridge_fp = Fingerprint::from_hex(bridge_fp_hex)
        .map_err(|e| format!("[edge] invalid bridge_fp: {e}"))?;

    let seal_b64 = cfg.bridge_seal_pubkey_b64.as_deref().ok_or_else(|| {
        "[edge] bridge_seal_pubkey_b64 is required when edge.enabled = true".to_string()
    })?;
    let bridge_seal_pk = SealPublicKey::from_base64(seal_b64)
        .map_err(|e| format!("[edge] invalid bridge_seal_pubkey_b64: {e}"))?;

    Ok(ValidatedEdgeMaterial {
        dropbox_addr,
        dropbox_fp,
        dropbox_vk,
        grant_bytes,
        bridge_fp,
        bridge_seal_pk,
        sni: cfg.sni.clone(),
        flush_interval: cfg.flush_interval.max(Duration::from_millis(10)),
        max_batch_events: cfg.max_batch_events.clamp(1, 256),
        allow_reverse_sql: cfg.allow_reverse_sql,
    })
}

fn load_grant_proto_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let raw_b64 = std::fs::read_to_string(path)
        .map_err(|e| format!("[edge] reading grant {}: {e}", path.display()))?;
    let bytes = BASE64
        .decode(raw_b64.trim().as_bytes())
        .map_err(|e| format!("[edge] grant {} is not valid base64: {e}", path.display()))?;
    let _ = MembershipGrant::decode(bytes.as_slice()).map_err(|e| {
        format!(
            "[edge] grant {} is not a valid MembershipGrant: {e}",
            path.display()
        )
    })?;
    Ok(bytes)
}

pub(crate) fn parse_verifying_key(b64: &str, label: &str) -> Result<VerifyingKey, String> {
    VerifyingKey::from_base64(b64.trim()).map_err(|e| format!("{label}: {e}"))
}

#[derive(Debug)]
pub(crate) struct QueuedEdgeEvent {
    pub event: EdgeEvent,
    pub urgent: bool,
}

/// Non-blocking pipeline tap collecting configured high-signal events for
/// [`spawn_edge_streamer`].
#[derive(Debug, Clone)]
pub(crate) struct EdgeEventTap {
    tx: mpsc::Sender<QueuedEdgeEvent>,
    dropped: Arc<AtomicU64>,
    kinds: Arc<HashSet<String>>,
}

impl EdgeEventTap {
    pub(crate) fn new(
        capacity: usize,
        stream_kinds: &[String],
    ) -> (Self, mpsc::Receiver<QueuedEdgeEvent>, Arc<AtomicU64>) {
        let (tx, rx) = mpsc::channel(capacity.max(16));
        let dropped = Arc::new(AtomicU64::new(0));
        let kinds: HashSet<String> = stream_kinds.iter().cloned().collect();
        (
            Self {
                tx,
                dropped: dropped.clone(),
                kinds: Arc::new(kinds),
            },
            rx,
            dropped,
        )
    }

    /// Record a pipeline [`Event`] if its kind is enabled in `[edge] stream_kinds`.
    pub(crate) fn record_event(&self, event: &Event) {
        let Some((edge_ev, urgent)) = encode_pipeline_event(event) else {
            return;
        };
        if !self.kinds.contains(&edge_ev.kind) {
            return;
        }
        if self
            .tx
            .try_send(QueuedEdgeEvent {
                event: edge_ev,
                urgent,
            })
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Record an attributed `file_access` observation directly from the file
    /// watch / honeytoken pipeline path.
    pub(crate) fn record_file_access(
        &self,
        pid: u32,
        comm: &str,
        exe_path: &str,
        target_path: &str,
        is_read: bool,
        ts: SystemTime,
    ) {
        if !self.kinds.contains(KIND_FILE_ACCESS) {
            return;
        }
        let ev = EdgeEvent {
            ts_unix_ms: sys_time_ms(ts),
            kind: KIND_FILE_ACCESS.to_string(),
            pid: Some(pid),
            ppid: None,
            uid: None,
            comm: comm.to_string(),
            parent_comm: String::new(),
            exe_path: exe_path.to_string(),
            args: Vec::new(),
            exit_code: None,
            net_family: String::new(),
            dst_addr: String::new(),
            dst_port: None,
            local_port: None,
            local_addr: String::new(),
            direction: String::new(),
            path: target_path.to_string(),
            file_op: if is_read { "read" } else { "write" }.to_string(),
            open_flags: None,
            exe_sha256_hex: String::new(),
            pkg: String::new(),
            module_name: String::new(),
            taint_mask: None,
            target_pid: None,
            ptrace_request: None,
        };
        if self
            .tx
            .try_send(QueuedEdgeEvent {
                event: ev,
                urgent: true,
            })
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[allow(clippy::too_many_lines)] // one arm per Event variant
fn encode_pipeline_event(event: &Event) -> Option<(EdgeEvent, bool)> {
    match event {
        Event::ProcessExec(e) => Some((
            EdgeEvent {
                ts_unix_ms: sys_time_ms(e.ts),
                kind: KIND_EXEC.to_string(),
                pid: Some(e.pid),
                ppid: Some(e.ppid),
                uid: Some(e.uid),
                comm: e.comm.clone(),
                parent_comm: e.parent_comm.clone(),
                exe_path: e
                    .exe_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                args: e.args.clone(),
                ..empty_edge_event()
            },
            false,
        )),
        Event::ProcessExit(e) => Some((
            EdgeEvent {
                ts_unix_ms: sys_time_ms(e.ts),
                kind: KIND_EXIT.to_string(),
                pid: Some(e.pid),
                exit_code: Some(e.exit_code),
                ..empty_edge_event()
            },
            false,
        )),
        Event::NetworkConnect(n) => Some((
            EdgeEvent {
                ts_unix_ms: sys_time_ms(n.ts),
                kind: KIND_CONNECT.to_string(),
                pid: (n.pid != 0).then_some(n.pid),
                comm: n.comm.clone(),
                net_family: match n.family {
                    NetFamily::V4 => "ipv4".into(),
                    NetFamily::V6 => "ipv6".into(),
                },
                dst_addr: n.daddr.to_string(),
                dst_port: Some(u32::from(n.dport)),
                local_port: (n.local_port != 0).then_some(u32::from(n.local_port)),
                local_addr: n.local_addr.to_string(),
                direction: n.direction.label().to_string(),
                ..empty_edge_event()
            },
            false,
        )),
        Event::FileOpen(f) => Some((
            EdgeEvent {
                ts_unix_ms: sys_time_ms(f.ts),
                kind: KIND_FILE_OPEN.to_string(),
                pid: Some(f.pid),
                comm: f.comm.clone(),
                path: f.path.display().to_string(),
                file_op: if f.sensitive_read { "read" } else { "write" }.into(),
                open_flags: i32::try_from(f.flags).ok(),
                ..empty_edge_event()
            },
            f.sensitive_read,
        )),
        Event::FileChange(c) => Some((
            EdgeEvent {
                ts_unix_ms: sys_time_ms(c.ts),
                kind: KIND_FILE_CHANGE.to_string(),
                path: c.path.display().to_string(),
                file_op: file_op_label(c.op).to_string(),
                ..empty_edge_event()
            },
            true,
        )),
        Event::FileMut(m) => Some((
            EdgeEvent {
                ts_unix_ms: sys_time_ms(m.ts),
                kind: KIND_FILE_CHANGE.to_string(),
                pid: Some(m.pid),
                comm: m.comm.clone(),
                path: m.path.display().to_string(),
                file_op: m.op.label().to_string(),
                open_flags: i32::try_from(m.mode).ok(),
                ..empty_edge_event()
            },
            matches!(
                m.op,
                bowery_events::FileMutOp::Unlink | bowery_events::FileMutOp::ChmodSetid
            ),
        )),
        Event::ModuleLoad(m) => Some((
            EdgeEvent {
                ts_unix_ms: sys_time_ms(m.ts),
                kind: KIND_MODULE_LOAD.to_string(),
                pid: Some(m.pid),
                comm: m.comm.clone(),
                path: m.name.clone(),
                module_name: m.name.clone(),
                taint_mask: Some(u64::from(m.taints)),
                ..empty_edge_event()
            },
            true,
        )),
        Event::Ptrace(p) => Some((
            EdgeEvent {
                ts_unix_ms: sys_time_ms(p.ts),
                kind: KIND_PTRACE.to_string(),
                pid: Some(p.pid),
                comm: p.comm.clone(),
                target_pid: Some(p.target_pid),
                ptrace_request: Some(p.request),
                ..empty_edge_event()
            },
            true,
        )),
        Event::Fork(_) => None,
    }
}

fn empty_edge_event() -> EdgeEvent {
    EdgeEvent {
        ts_unix_ms: 0,
        kind: String::new(),
        pid: None,
        ppid: None,
        uid: None,
        comm: String::new(),
        parent_comm: String::new(),
        exe_path: String::new(),
        args: Vec::new(),
        exit_code: None,
        net_family: String::new(),
        dst_addr: String::new(),
        dst_port: None,
        local_port: None,
        local_addr: String::new(),
        direction: String::new(),
        path: String::new(),
        file_op: String::new(),
        open_flags: None,
        exe_sha256_hex: String::new(),
        pkg: String::new(),
        module_name: String::new(),
        taint_mask: None,
        target_pid: None,
        ptrace_request: None,
    }
}

fn file_op_label(op: FileOp) -> &'static str {
    match op {
        FileOp::Modify => "modify",
        FileOp::Attrib => "attrib",
        FileOp::Create => "create",
        FileOp::Delete => "delete",
        FileOp::Move => "move",
    }
}

pub(crate) struct EdgeStreamerDeps {
    pub material: ValidatedEdgeMaterial,
    pub endpoint: BoweryEndpoint,
    pub sealer: Arc<Sealer>,
    pub baseline: Arc<Baseline>,
    pub operators: Arc<StaticResolver>,
    pub sql_engine: Arc<bowery_sql::Sql>,
    pub sql_max_timeout: Duration,
    pub alert_rx: mpsc::Receiver<Alert>,
    pub event_rx: mpsc::Receiver<QueuedEdgeEvent>,
    pub whisper_rx: mpsc::Receiver<WhisperQaTrigger>,
    pub dropped_counter: Arc<AtomicU64>,
    pub shutdown_rx: watch::Receiver<bool>,
}

#[allow(clippy::too_many_lines)]
pub(crate) fn spawn_edge_streamer(deps: EdgeStreamerDeps) -> JoinHandle<()> {
    tokio::spawn(async move {
        let EdgeStreamerDeps {
            material,
            endpoint,
            sealer,
            baseline,
            operators,
            sql_engine,
            sql_max_timeout,
            mut alert_rx,
            mut event_rx,
            mut whisper_rx,
            dropped_counter,
            mut shutdown_rx,
        } = deps;

        let edge_fp = sealer.fingerprint();
        let mut dropbox_pin = StaticResolver::new();
        dropbox_pin.insert(material.dropbox_vk);
        let dial_verifier = Arc::new(PinnedCertVerifier::expecting(
            dropbox_pin.clone(),
            material.dropbox_fp,
        ));

        let mut chain = EdgeChainSigner::new();
        let mut pending_wire: VecDeque<Vec<u8>> = VecDeque::new();
        let mut staged_alerts: Vec<Alert> = Vec::new();
        let mut staged_events: Vec<EdgeEvent> = Vec::new();
        let mut staged_candidates: Vec<EdgeWhisperCandidate> = Vec::new();
        let mut staged_bytes = 0usize;

        let mut active_conn: Option<BoweryConnection> = None;
        let mut flush_tick = tokio::time::interval(material.flush_interval);
        flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut heartbeat_tick = tokio::time::interval(Duration::from_secs(15));
        heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            // Best-effort dial + registration on cold or closed connection.
            if active_conn.as_ref().is_none_or(BoweryConnection::is_closed)
                && let Ok(conn) = endpoint
                    .dial(dial_verifier.clone(), material.dropbox_addr)
                    .await
            {
                if material.allow_reverse_sql {
                    tokio::spawn(handle_edge_reverse_sql(
                        conn.clone(),
                        dropbox_pin.clone(),
                        sealer.clone(),
                        operators.clone(),
                        sql_engine.clone(),
                        sql_max_timeout,
                    ));
                }
                // Send capability registration frame so reverse SQL is
                // immediately addressable even before the first alert fires.
                let reg = sealer.seal_for(
                    &material.dropbox_fp,
                    &WhisperPayload::dropbox_push(DropboxPush {
                        recipient_fp: material.bridge_fp.as_bytes().to_vec(),
                        seq: 0,
                        sealed_box: Vec::new(),
                        allow_reverse_sql: material.allow_reverse_sql,
                    }),
                );
                if conn.send_envelope(&reg).await.is_ok() {
                    active_conn = Some(conn);
                }
            }

            // Drain any previously sealed frames awaiting reconnection.
            if let Some(conn) = active_conn.as_ref() {
                while let Some(front) = pending_wire.front() {
                    if conn.send_envelope(front).await.is_ok() {
                        pending_wire.pop_front();
                    } else {
                        active_conn = None;
                        break;
                    }
                }
            }

            let mut flush_now = false;
            let mut stopping = false;

            tokio::select! {
                 biased;
                _ = shutdown_rx.changed() => {
                    flush_now = true;
                    stopping = true;
                }
                Some(alert) = alert_rx.recv() => {
                    staged_bytes = staged_bytes.saturating_add(alert.encoded_len());
                    staged_alerts.push(alert);
                    flush_now = true;
                }
                Some(trigger) = whisper_rx.recv() => {
                    let cand = build_candidate(&baseline, &trigger).await;
                    staged_bytes = staged_bytes.saturating_add(cand.encoded_len());
                    staged_candidates.push(cand);
                    flush_now = true;
                }
                Some(qev) = event_rx.recv() => {
                    staged_bytes = staged_bytes.saturating_add(qev.event.encoded_len());
                    staged_events.push(qev.event);
                    if qev.urgent
                        || staged_events.len() >= material.max_batch_events
                        || staged_bytes >= MAX_BATCH_CONTENT_BYTES
                    {
                        flush_now = true;
                    }
                }
                _ = flush_tick.tick() => {
                    if !staged_alerts.is_empty()
                        || !staged_events.is_empty()
                        || !staged_candidates.is_empty()
                    {
                        flush_now = true;
                    }
                }
                _ = heartbeat_tick.tick() => {
                    if let Some(conn) = active_conn.as_ref() {
                        let hb = sealer.seal_for(
                            &material.dropbox_fp,
                            &WhisperPayload::heartbeat("edge"),
                        );
                        if conn.send_envelope(&hb).await.is_err() {
                            active_conn = None;
                        }
                    }
                }
            }

            if flush_now
                && (!staged_alerts.is_empty()
                    || !staged_events.is_empty()
                    || !staged_candidates.is_empty())
            {
                let dropped = dropped_counter.swap(0, Ordering::Relaxed);
                let content = EdgeBatchContent {
                    dropped_events: dropped,
                    sent_unix_ms: current_unix_ms(),
                    alerts: std::mem::take(&mut staged_alerts),
                    events: std::mem::take(&mut staged_events),
                    candidates: std::mem::take(&mut staged_candidates),
                    log_report: None,
                };
                staged_bytes = 0;

                if let Some(wire) = seal_edge_batch(
                    &mut chain,
                    &sealer,
                    &edge_fp,
                    &material.bridge_fp,
                    &material.bridge_seal_pk,
                    &material.dropbox_fp,
                    material.allow_reverse_sql,
                    &content,
                ) {
                    if pending_wire.len() >= MAX_PENDING_OUTBOUND_BATCHES {
                        pending_wire.pop_front();
                    }
                    pending_wire.push_back(wire);
                }

                if let Some(conn) = active_conn.as_ref() {
                    while let Some(front) = pending_wire.front() {
                        if conn.send_envelope(front).await.is_ok() {
                            pending_wire.pop_front();
                        } else {
                            active_conn = None;
                            break;
                        }
                    }
                }
            }

            if stopping {
                break;
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn seal_edge_batch(
    chain: &mut EdgeChainSigner,
    sealer: &Sealer,
    edge_fp: &Fingerprint,
    bridge_fp: &Fingerprint,
    bridge_seal_pk: &SealPublicKey,
    dropbox_fp: &Fingerprint,
    allow_reverse_sql: bool,
    content: &EdgeBatchContent,
) -> Option<Vec<u8>> {
    let content_bytes = content.encode_to_vec();
    let payload_digest: [u8; 32] = Sha256::digest(&content_bytes).into();
    let stamp = chain.advance(&payload_digest);
    let batch = EdgeBatch {
        boot_id: stamp.boot_id.to_vec(),
        seq: stamp.seq,
        prev_digest: stamp.prev_digest.to_vec(),
        ratchet_seed: stamp.ratchet_seed.map_or_else(Vec::new, |s| s.to_vec()),
        ratchet_tag: stamp.ratchet_tag.to_vec(),
        content_bytes,
    };
    let inner_envelope = sealer.seal_for(bridge_fp, &WhisperPayload::edge_batch(batch));
    let aad = edge_seal_aad(edge_fp, bridge_fp, stamp.seq);
    let sealed_box = match bridge_seal_pk.seal(&aad, &inner_envelope) {
        Ok(sb) => sb.to_bytes(),
        Err(e) => {
            warn!(error = %e, "sealing edge batch failed");
            return None;
        }
    };
    Some(sealer.seal_for(
        dropbox_fp,
        &WhisperPayload::dropbox_push(DropboxPush {
            recipient_fp: bridge_fp.as_bytes().to_vec(),
            seq: stamp.seq,
            sealed_box,
            allow_reverse_sql,
        }),
    ))
}

async fn build_candidate(
    baseline: &Arc<Baseline>,
    trigger: &WhisperQaTrigger,
) -> EdgeWhisperCandidate {
    let sha = trigger.sha;
    let tier1 = Tier1Fingerprint::derive(&sha);
    let baseline_clone = baseline.clone();
    let desc = tokio::task::spawn_blocking(move || baseline_clone.descriptor(&sha))
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
    let pkg = desc
        .as_ref()
        .and_then(|d| d.pkg.clone())
        .unwrap_or_default();
    let exe_path = desc
        .and_then(|d| d.exe_path)
        .or_else(|| {
            trigger
                .ctx
                .exe_path
                .as_ref()
                .map(|p| p.display().to_string())
        })
        .unwrap_or_default();
    EdgeWhisperCandidate {
        episode_id: trigger.episode_id.clone(),
        exe_sha256: sha.to_vec(),
        tier1_fp: tier1.as_bytes().to_vec(),
        pkg,
        exe_path,
        platform: bowery_proto::platform_key(),
    }
}

/// Narrow reverse-stream SQL responder when `[edge] allow_reverse_sql = true`.
///
/// Accepts **only** `OperatorCommandBody::Sql` (`fanout = false`) backed by a
/// fresh `OperatorAuthorization` signed directly by a key in `[operators]`.
/// Seals every `SqlChunk` directly for `operator_fp`.
async fn handle_edge_reverse_sql(
    conn: BoweryConnection,
    dropbox_pin: StaticResolver,
    sealer: Arc<Sealer>,
    operators: Arc<StaticResolver>,
    sql_engine: Arc<bowery_sql::Sql>,
    max_timeout: Duration,
) {
    let verifier = Verifier::new(dropbox_pin, sealer.fingerprint());
    while let Ok(raw) = conn.recv_envelope().await {
        let Ok(env) = verifier.open(&raw) else {
            debug!("reverse stream envelope failed dropbox signature check");
            continue;
        };
        let Some(Body::OperatorCommand(cmd)) = env.payload.body else {
            warn!("ignoring non-OperatorCommand on reverse edge stream");
            continue;
        };
        let Some(body_ref) = &cmd.command else {
            continue;
        };
        let OperatorCommandBody::Sql(query) = body_ref else {
            warn!("rejecting non-SQL command on reverse edge stream");
            continue;
        };
        if query.fanout {
            warn!("rejecting fanout=true command on reverse edge stream");
            continue;
        }
        let Ok(auth) = OperatorAuthorization::decode(cmd.forwarded_from_operator.as_slice()) else {
            warn!("reverse SQL missing valid OperatorAuthorization");
            continue;
        };
        let Ok(op_arr) = <[u8; 32]>::try_from(auth.operator_fp.as_slice()) else {
            continue;
        };
        let operator_fp = Fingerprint::from_bytes(op_arr);
        let Some(operator_vk) = operators.resolve(&operator_fp) else {
            warn!(operator = %operator_fp, "reverse SQL signed by untrusted operator");
            continue;
        };
        if verify_operator_authorization(&auth, &operator_vk).is_err() {
            warn!(operator = %operator_fp, "reverse SQL OperatorAuthorization bad signature");
            continue;
        }
        let now_ms = current_unix_ms();
        if now_ms.abs_diff(auth.ts_unix_ms) > MAX_AUTH_SKEW_MS {
            let _ = send_sql_error(
                &conn,
                &sealer,
                &operator_fp,
                &cmd.request_id,
                "policy_denied",
                "OperatorAuthorization timestamp outside skew window",
            )
            .await;
            continue;
        }
        if auth.request_id != cmd.request_id
            || auth.command_digest.as_slice() != command_body_digest(body_ref).as_slice()
        {
            let _ = send_sql_error(
                &conn,
                &sealer,
                &operator_fp,
                &cmd.request_id,
                "policy_denied",
                "OperatorAuthorization digest or request_id mismatch",
            )
            .await;
            continue;
        }

        let effective_timeout = if cmd.timeout_ms == 0 {
            max_timeout
        } else {
            Duration::from_millis(u64::from(cmd.timeout_ms)).min(max_timeout)
        };
        info!(operator = %operator_fp, request_id = %cmd.request_id, "serving reverse SQL query");
        if let Err(e) = execute_and_stream_reverse_sql(
            &conn,
            &sealer,
            operator_fp,
            &cmd.request_id,
            &sql_engine,
            &query.sql,
            effective_timeout,
        )
        .await
        {
            warn!(error = %e, "reverse SQL stream send failed");
            break;
        }
    }
}

async fn execute_and_stream_reverse_sql(
    conn: &BoweryConnection,
    sealer: &Arc<Sealer>,
    operator: Fingerprint,
    request_id: &str,
    engine: &Arc<bowery_sql::Sql>,
    sql: &str,
    timeout: Duration,
) -> Result<(), bowery_whisper::transport::Error> {
    let rows = match engine.query(sql, timeout).await {
        Ok(rows) => rows,
        Err(e) => {
            let kind = match &e {
                bowery_sql::SqlError::Timeout(_) => "timeout",
                bowery_sql::SqlError::RowCapExceeded { .. } => "row_cap_exceeded",
                bowery_sql::SqlError::Sqlite(_) => "sql_error",
                _ => "handler_error",
            };
            return send_sql_error(conn, sealer, &operator, request_id, kind, &e.to_string()).await;
        }
    };

    let columns: Vec<String> = rows
        .first()
        .map(|r| r.columns.iter().map(|(name, _)| name.clone()).collect())
        .unwrap_or_default();
    let agent_fp_bytes = sealer.fingerprint().as_bytes().to_vec();

    if rows.is_empty() {
        let chunk = SqlChunk {
            columns,
            rows: Vec::new(),
            end: true,
            agent_fp: agent_fp_bytes,
        };
        return send_chunk(conn, sealer, &operator, request_id, chunk).await;
    }

    let mut sent = 0usize;
    while sent < rows.len() {
        let take = SQL_CHUNK_ROW_LIMIT.min(rows.len() - sent);
        let batch = &rows[sent..sent + take];
        let proto_rows = batch.iter().map(encode_row).collect();
        let chunk = SqlChunk {
            columns: if sent == 0 {
                columns.clone()
            } else {
                Vec::new()
            },
            rows: proto_rows,
            end: sent + take == rows.len(),
            agent_fp: agent_fp_bytes.clone(),
        };
        send_chunk(conn, sealer, &operator, request_id, chunk).await?;
        sent += take;
    }
    Ok(())
}

fn sys_time_ms(ts: SystemTime) -> u64 {
    ts.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
