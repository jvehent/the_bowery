//! Trusted mesh bridge puller (`[bridge]`).
//!
//! Dials `bowery-dropbox` **outbound** from inside the protected network,
//! drains X25519-encrypted [`bowery_proto::DropboxItem`] frames, verifies
//! operator-signed `EdgeIngress` grants and [`RevocationStore`] status
//! end-to-end without trusting `bowery-dropbox`, validates per-host
//! forward-ratcheted hash chains ([`EdgeChainVerifier`]), mirrors high-signal
//! events into `edge_logs_dir/<edge_fp>.db` (`bowery-eventlog` `SQLite` schema),
//! and runs proxy `whisper_qa` rounds against the trusted mesh on the edge
//! host's behalf — returning zero information back across the diode.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bowery_crypto::ratchet::{
    BOOT_ID_LEN, ChainAnomaly, DIGEST_LEN, EdgeChainVerifier, RATCHET_KEY_LEN, RATCHET_TAG_LEN,
};
use bowery_crypto::{Fingerprint, Identity, SealKey, SealedBox};
use bowery_eventlog::{EventLog, RawEventRow};
use bowery_proto::{
    Body, DropboxDrainRequest, DropboxItem, EdgeBatch, EdgeBatchContent, EdgeEvent, GrantRole,
    MembershipGrant, WhisperPayload,
};
use bowery_whisper::FingerprintResolver;
use bowery_whisper::mesh_trust::{RevocationStore, verify_grant_for_role};
use bowery_whisper::tls::PinnedCertVerifier;
use bowery_whisper::transport::{BoweryConnection, BoweryEndpoint, TransportOptions};
use bowery_whisper::{Sealer, StaticResolver, Verifier};
use ed25519_dalek::VerifyingKey;
use prost::Message as _;
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::agent::AgentEvent;
use crate::alert_builder::{AlertBuilder, PRE_FILTER_BACKEND};
use crate::config::BridgeConfig;
use crate::detection_stats::DetectionStats;
use crate::edge::{edge_seal_aad, parse_ed25519_vk};
use crate::inbox::{AlertInbox, sanitize_untrusted_text};
use crate::whisper_qa::{ProxyWhisperDeps, corroborate_edge_candidate};

pub const RULE_EDGE_CHAIN_ANOMALY: &str = "evade.edge_chain_anomaly";

#[derive(Debug)]
pub(crate) struct ValidatedBridgeMaterial {
    pub dropbox_addr: SocketAddr,
    pub dropbox_fp: Fingerprint,
    pub dropbox_vk: VerifyingKey,
    pub seal_key: Arc<SealKey>,
    pub edge_logs_dir: PathBuf,
    pub poll_interval: Duration,
    pub drain_batch_size: u32,
    pub per_edge_inbox_capacity: usize,
    pub explicit_edges: StaticResolver,
}

pub(crate) fn validate_bridge_config(
    cfg: &BridgeConfig,
) -> Result<ValidatedBridgeMaterial, String> {
    let dropbox_addr = cfg.dropbox_addr.ok_or_else(|| {
        "[bridge] dropbox_addr is required when bridge.enabled = true".to_string()
    })?;
    let dropbox_fp_hex = cfg
        .dropbox_fp
        .as_deref()
        .ok_or_else(|| "[bridge] dropbox_fp is required when bridge.enabled = true".to_string())?;
    let dropbox_fp = Fingerprint::from_hex(dropbox_fp_hex)
        .map_err(|e| format!("[bridge] invalid dropbox_fp: {e}"))?;

    let dropbox_pk_b64 = cfg.dropbox_pubkey_b64.as_deref().ok_or_else(|| {
        "[bridge] dropbox_pubkey_b64 is required when bridge.enabled = true".to_string()
    })?;
    let dropbox_vk = parse_ed25519_vk(dropbox_pk_b64, "[bridge] dropbox_pubkey_b64")?;
    if Fingerprint::from_verifying_key(&dropbox_vk) != dropbox_fp {
        return Err("[bridge] dropbox_pubkey_b64 does not match dropbox_fp".into());
    }

    let (seal_key, generated) = SealKey::load_or_generate(&cfg.seal_key_path).map_err(|e| {
        format!(
            "[bridge] loading seal key {}: {e}",
            cfg.seal_key_path.display()
        )
    })?;
    info!(
        path = %cfg.seal_key_path.display(),
        generated,
        seal_pubkey_b64 = %seal_key.public_key().to_base64(),
        "bridge X25519 seal key ready"
    );

    let mut explicit_edges = StaticResolver::new();
    for key_b64 in &cfg.edge_pubkeys_b64 {
        let vk = parse_ed25519_vk(key_b64, "[bridge] edge_pubkeys_b64")?;
        explicit_edges.insert(vk);
    }

    Ok(ValidatedBridgeMaterial {
        dropbox_addr,
        dropbox_fp,
        dropbox_vk,
        seal_key: Arc::new(seal_key),
        edge_logs_dir: cfg.edge_logs_dir.clone(),
        poll_interval: cfg.poll_interval.max(Duration::from_millis(25)),
        drain_batch_size: cfg.drain_batch_size.max(1),
        per_edge_inbox_capacity: cfg.per_edge_inbox_capacity.max(16),
        explicit_edges,
    })
}

pub(crate) struct BridgePullerDeps {
    pub material: ValidatedBridgeMaterial,
    pub identity: Arc<Identity>,
    pub cluster_id: String,
    pub operators: Arc<StaticResolver>,
    pub revocations: Arc<RevocationStore>,
    pub inbox: Arc<AlertInbox>,
    pub detections: Arc<DetectionStats>,
    pub events_tx: broadcast::Sender<AgentEvent>,
    pub proxy_whisper: ProxyWhisperDeps,
    pub shutdown_rx: watch::Receiver<bool>,
}

struct PerEdgeState {
    verifier: Verifier<StaticResolver>,
    chain: EdgeChainVerifier,
    event_log: Option<Arc<EventLog>>,
}

pub(crate) fn spawn_bridge_puller(deps: BridgePullerDeps) -> Result<JoinHandle<()>, String> {
    let pull_endpoint = BoweryEndpoint::bind_client_only(
        deps.identity.clone(),
        "0.0.0.0:0".parse().expect("wildcard parses"),
        TransportOptions::default(),
    )
    .map_err(|e| format!("[bridge] binding outbound QUIC client failed: {e}"))?;

    Ok(tokio::spawn(async move {
        run_bridge_loop(pull_endpoint, deps).await;
    }))
}

#[allow(clippy::too_many_lines)]
async fn run_bridge_loop(endpoint: BoweryEndpoint, deps: BridgePullerDeps) {
    let BridgePullerDeps {
        material,
        identity,
        cluster_id,
        operators,
        revocations,
        inbox,
        detections,
        events_tx,
        proxy_whisper,
        mut shutdown_rx,
    } = deps;

    let bridge_fp = identity.fingerprint();
    let sealer = Sealer::new(identity);
    let mut dropbox_pin = StaticResolver::new();
    dropbox_pin.insert(material.dropbox_vk);
    let dial_verifier = Arc::new(PinnedCertVerifier::expecting(
        dropbox_pin.clone(),
        material.dropbox_fp,
    ));
    let dropbox_verifier = Verifier::new(dropbox_pin, bridge_fp);

    let mut active_conn: Option<BoweryConnection> = None;
    let mut cursor_seq = 0u64;
    let mut edge_states: HashMap<Fingerprint, PerEdgeState> = HashMap::new();
    let mut anomaly_counter = 0u64;

    let mut tick = tokio::time::interval(material.poll_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = tick.tick() => {}
        }

        if active_conn.as_ref().is_none_or(BoweryConnection::is_closed) {
            match endpoint
                .dial(dial_verifier.clone(), material.dropbox_addr)
                .await
            {
                Ok(c) => active_conn = Some(c),
                Err(e) => {
                    debug!(error = %e, "bridge failed to dial dropbox; will retry");
                    continue;
                }
            }
        }
        let Some(conn) = active_conn.as_ref() else {
            continue;
        };

        let req = sealer.seal_for(
            &material.dropbox_fp,
            &WhisperPayload::dropbox_drain_request(DropboxDrainRequest {
                since_seq: cursor_seq,
                max_items: material.drain_batch_size,
            }),
        );
        if conn.send_envelope(&req).await.is_err() {
            active_conn = None;
            continue;
        }

        loop {
            let Ok(Ok(raw)) =
                tokio::time::timeout(Duration::from_secs(5), conn.recv_envelope()).await
            else {
                active_conn = None;
                break;
            };
            let Ok(opened) = dropbox_verifier.open(&raw) else {
                warn!("dropbox drain chunk failed signature verification");
                active_conn = None;
                break;
            };
            let Some(Body::DropboxDrainChunk(chunk)) = opened.payload.body else {
                warn!("unexpected body during dropbox drain");
                active_conn = None;
                break;
            };

            for item in chunk.items {
                ingest_dropbox_item(
                    &item,
                    &bridge_fp,
                    &cluster_id,
                    &material,
                    &operators,
                    &revocations,
                    &inbox,
                    &detections,
                    &events_tx,
                    &proxy_whisper,
                    &mut edge_states,
                    &mut anomaly_counter,
                )
                .await;
            }

            if chunk.end {
                if chunk.cursor_seq > cursor_seq {
                    cursor_seq = chunk.cursor_seq;
                }
                break;
            }
        }
    }

    endpoint.close().await;
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn ingest_dropbox_item(
    item: &DropboxItem,
    bridge_fp: &Fingerprint,
    cluster_id: &str,
    material: &ValidatedBridgeMaterial,
    operators: &Arc<StaticResolver>,
    revocations: &Arc<RevocationStore>,
    inbox: &Arc<AlertInbox>,
    detections: &Arc<DetectionStats>,
    events_tx: &broadcast::Sender<AgentEvent>,
    proxy_whisper: &ProxyWhisperDeps,
    edge_states: &mut HashMap<Fingerprint, PerEdgeState>,
    anomaly_counter: &mut u64,
) {
    let Ok(fp_arr) = <[u8; 32]>::try_from(item.sender_fp.as_slice()) else {
        return;
    };
    let sender_fp = Fingerprint::from_bytes(fp_arr);
    if revocations.is_revoked(&sender_fp) {
        debug!(edge = %sender_fp, "skipping buffered batch from revoked edge identity");
        return;
    }

    let Some(sender_vk) = authenticate_edge_sender(
        &sender_fp,
        &item.sender_pubkey,
        &item.sender_grant,
        cluster_id,
        &material.explicit_edges,
        operators,
    ) else {
        warn!(edge = %sender_fp, "dropping batch: edge sender failed end-to-end grant verification");
        return;
    };

    let aad = edge_seal_aad(&sender_fp, bridge_fp, item.edge_seq);
    let Ok(sealed_box) = SealedBox::from_bytes(&item.sealed_box) else {
        warn!(edge = %sender_fp, "malformed SealedBox from edge host");
        return;
    };
    let Ok(inner_bytes) = material.seal_key.open(&aad, &sealed_box) else {
        warn!(edge = %sender_fp, seq = item.edge_seq, "SealedBox decryption failed");
        return;
    };

    let state = edge_states.entry(sender_fp).or_insert_with(|| {
        let mut r = StaticResolver::new();
        r.insert(sender_vk);
        let log_path = material
            .edge_logs_dir
            .join(format!("{}.db", sender_fp.to_hex()));
        let event_log = match EventLog::open(&log_path) {
            Ok(log) => Some(Arc::new(log)),
            Err(e) => {
                warn!(
                    edge = %sender_fp,
                    path = %log_path.display(),
                    error = %e,
                    "could not open mirrored edge event log"
                );
                None
            }
        };
        PerEdgeState {
            verifier: Verifier::new(r, *bridge_fp),
            chain: EdgeChainVerifier::new(),
            event_log,
        }
    });

    let Ok(inner_env) = state.verifier.open(&inner_bytes) else {
        warn!(edge = %sender_fp, "inner edge envelope failed Ed25519 or replay check");
        return;
    };
    if inner_env.sender != sender_fp {
        warn!(edge = %sender_fp, inner = %inner_env.sender, "outer/inner edge sender mismatch");
        return;
    }
    let Some(Body::EdgeBatch(batch)) = inner_env.payload.body else {
        warn!(edge = %sender_fp, "inner edge payload was not EdgeBatch");
        return;
    };

    let Some(outcome) = verify_batch_chain(&mut state.chain, &batch, item.edge_seq) else {
        emit_chain_anomaly_alert(
            sender_fp,
            "malformed chain header fields or outer/inner sequence mismatch",
            inbox,
            detections,
            events_tx,
            material.per_edge_inbox_capacity,
            anomaly_counter,
        );
        return;
    };

    for anomaly in &outcome.anomalies {
        emit_chain_anomaly_alert(
            sender_fp,
            &describe_anomaly(anomaly),
            inbox,
            detections,
            events_tx,
            material.per_edge_inbox_capacity,
            anomaly_counter,
        );
    }

    if !outcome.authentic {
        return;
    }

    let Ok(content) = EdgeBatchContent::decode(batch.content_bytes.as_slice()) else {
        warn!(edge = %sender_fp, "EdgeBatchContent failed protobuf decode");
        return;
    };

    // 1. Mirror high-signal events into `edge_logs_dir/<edge_fp>.db`.
    if !content.events.is_empty()
        && let Some(log) = state.event_log.as_ref()
    {
        let rows: Vec<RawEventRow> = content.events.iter().map(to_raw_event_row).collect();
        let log_clone = log.clone();
        if let Ok(Err(e)) =
            tokio::task::spawn_blocking(move || log_clone.append_raw_rows(&rows)).await
        {
            warn!(edge = %sender_fp, error = %e, "writing mirrored edge events failed");
        }
    }

    // 2. Append alerts into the sender's quota-isolated inbox partition.
    for alert in content.alerts {
        let ep_id = sanitize_untrusted_text(&alert.episode_id, 128);
        let suspicion = alert.suspicion;
        let appended = inbox.append_edge(sender_fp, alert, material.per_edge_inbox_capacity);
        if appended.stored() {
            let _ = events_tx.send(AgentEvent::AlertEmitted {
                episode_id: ep_id,
                suspicion,
            });
        }
    }

    // 3. Execute bridge-side proxy whisper corroboration against the trusted
    //    mesh for every candidate (zero traffic sent back to the edge host).
    for cand in content.candidates {
        if let Some((verdict, note)) = corroborate_edge_candidate(proxy_whisper, &cand).await {
            let ep_id = sanitize_untrusted_text(&cand.episode_id, 128);
            inbox.attach_edge_confirmation(sender_fp, &ep_id, verdict, Some(&note));
        }
    }
}

fn authenticate_edge_sender(
    sender_fp: &Fingerprint,
    pubkey_bytes: &[u8],
    grant_bytes: &[u8],
    cluster_id: &str,
    explicit_edges: &StaticResolver,
    operators: &Arc<StaticResolver>,
) -> Option<VerifyingKey> {
    if let Some(vk) = explicit_edges.resolve(sender_fp) {
        return Some(vk);
    }
    let pk_arr: [u8; 32] = pubkey_bytes.try_into().ok()?;
    let vk = VerifyingKey::from_bytes(&pk_arr).ok()?;
    if Fingerprint::from_verifying_key(&vk) != *sender_fp {
        return None;
    }
    let grant = MembershipGrant::decode(grant_bytes).ok()?;
    verify_grant_for_role(
        &grant,
        sender_fp,
        cluster_id,
        &|op_fp| operators.resolve(op_fp),
        SystemTime::now(),
        GrantRole::EdgeIngress,
    )
    .ok()?;
    Some(vk)
}

fn verify_batch_chain(
    verifier: &mut EdgeChainVerifier,
    batch: &EdgeBatch,
    outer_seq: u64,
) -> Option<bowery_crypto::ratchet::ChainCheckOutcome> {
    if batch.seq != outer_seq {
        return None;
    }
    let boot_id: [u8; BOOT_ID_LEN] = batch.boot_id.as_slice().try_into().ok()?;
    let prev_digest: [u8; DIGEST_LEN] = batch.prev_digest.as_slice().try_into().ok()?;
    let ratchet_tag: [u8; RATCHET_TAG_LEN] = batch.ratchet_tag.as_slice().try_into().ok()?;
    let ratchet_seed = if batch.ratchet_seed.is_empty() {
        None
    } else {
        let arr: [u8; RATCHET_KEY_LEN] = batch.ratchet_seed.as_slice().try_into().ok()?;
        Some(arr)
    };
    let payload_digest: [u8; DIGEST_LEN] = Sha256::digest(&batch.content_bytes).into();
    Some(verifier.verify_and_advance(
        boot_id,
        batch.seq,
        prev_digest,
        ratchet_seed,
        &ratchet_tag,
        &payload_digest,
    ))
}

fn describe_anomaly(anomaly: &ChainAnomaly) -> String {
    match anomaly {
        ChainAnomaly::SessionReset {
            previous_boot_id,
            previous_next_seq,
            new_boot_id,
        } => format!(
            "edge stream started a new boot session ({} -> {}) after seq {}; \
             the agent restarted or a second sender used its identity key",
            hex::encode(previous_boot_id),
            hex::encode(new_boot_id),
            previous_next_seq.saturating_sub(1),
        ),
        ChainAnomaly::UnanchoredSession { boot_id, first_seq } => format!(
            "edge stream for boot {} first observed at seq {first_seq} without initial ratchet seed",
            hex::encode(boot_id),
        ),
        ChainAnomaly::Rollback {
            expected_seq,
            got_seq,
        } => format!(
            "edge stream sequence rolled back: expected seq {expected_seq}, received {got_seq}"
        ),
        ChainAnomaly::SequenceGap {
            expected_seq,
            got_seq,
            missed_batches,
        } => format!(
            "edge stream skipped {missed_batches} batch(es) ({expected_seq} -> {got_seq}); \
             forward ratchet verified authentic session continuity"
        ),
        ChainAnomaly::GapTooLarge {
            expected_seq,
            got_seq,
            max_skip,
        } => format!(
            "edge stream sequence jump ({expected_seq} -> {got_seq}) exceeded max skip {max_skip}"
        ),
        ChainAnomaly::DigestMismatch { seq } => {
            format!("edge stream prev_digest mismatch at seq {seq}")
        }
        ChainAnomaly::InvalidRatchetTag { seq } => {
            format!("edge stream forward-ratchet HMAC verification failed at seq {seq}")
        }
    }
}

fn emit_chain_anomaly_alert(
    edge_fp: Fingerprint,
    detail: &str,
    inbox: &Arc<AlertInbox>,
    detections: &Arc<DetectionStats>,
    events_tx: &broadcast::Sender<AgentEvent>,
    per_edge_cap: usize,
    counter: &mut u64,
) {
    *counter = counter.saturating_add(1);
    detections.record(RULE_EDGE_CHAIN_ANOMALY);
    let episode_id = format!("edge-chain-{}-{counter}", &edge_fp.to_hex()[..12]);
    let alert = AlertBuilder::new(
        edge_fp,
        PRE_FILTER_BACKEND,
        RULE_EDGE_CHAIN_ANOMALY,
        episode_id.clone(),
        1.0,
        detail,
    )
    .build();
    if inbox.append_edge(edge_fp, alert, per_edge_cap).stored() {
        let _ = events_tx.send(AgentEvent::AlertEmitted {
            episode_id,
            suspicion: 1.0,
        });
    }
}

fn to_raw_event_row(ev: &EdgeEvent) -> RawEventRow {
    let non_empty = |s: &str, cap: usize| -> Option<String> {
        let cleaned = sanitize_untrusted_text(s, cap);
        (!cleaned.is_empty()).then_some(cleaned)
    };
    let joined_args = if ev.args.is_empty() {
        None
    } else {
        let parts: Vec<String> = ev
            .args
            .iter()
            .take(64)
            .map(|a| sanitize_untrusted_text(a, 512))
            .collect();
        Some(parts.join(" "))
    };

    RawEventRow {
        ts_unix_ms: i64::try_from(ev.ts_unix_ms).unwrap_or(i64::MAX),
        kind: sanitize_untrusted_text(&ev.kind, 32),
        pid: ev.pid,
        ppid: ev.ppid,
        uid: ev.uid,
        comm: non_empty(&ev.comm, 64),
        exe_path: non_empty(&ev.exe_path, 512),
        args: joined_args,
        exit_code: ev.exit_code,
        net_family: non_empty(&ev.net_family, 16),
        dst_addr: non_empty(&ev.dst_addr, 128),
        dst_port: ev.dst_port.and_then(|p| u16::try_from(p).ok()),
        local_port: ev.local_port.and_then(|p| u16::try_from(p).ok()),
        local_addr: non_empty(&ev.local_addr, 128),
        direction: non_empty(&ev.direction, 16),
        path: non_empty(&ev.path, 512),
        file_op: non_empty(&ev.file_op, 32),
        open_flags: ev.open_flags,
    }
}
