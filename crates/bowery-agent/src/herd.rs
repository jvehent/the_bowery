//! Mesh-wide herd immunity: quorum-signed `HerdBlock` verification,
//! local safety vetoes, cycle-free propagation, and TTL-bounded storage.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use bowery_analysis::provenance::{Provenance, ProvenanceCache};
use bowery_baseline::Baseline;
use bowery_crypto::{Fingerprint, Identity, Signature};
use bowery_mesh::PeerInfo;
#[cfg(test)]
use bowery_proto::{HerdBlock, HerdWitness, WhisperPayload};
#[cfg(not(test))]
use bowery_proto::{HerdBlock, WhisperPayload};
use bowery_whisper::FingerprintResolver;
use bowery_whisper::Sealer;
use bowery_whisper::fingerprint::Tier1Fingerprint;
use bowery_whisper::known_neighbors::KnownNeighbors;
use bowery_whisper::mesh_trust::RevocationStore;
use bowery_whisper::pool::PeerConnections;
use bowery_whisper::tls::PinnedCertVerifier;
use tracing::{debug, info, warn};

use crate::config::HerdImmunityConfig;
use crate::inbox::current_unix_ms;

/// Rule ID emitted when a verified `HerdBlock` arrives from the mesh.
pub const RULE_RECEIVED: &str = "herd.block_received";
/// Rule ID emitted when a local exec matches an active `HerdBlock`.
pub const RULE_BLOCKED: &str = "herd.blocked_artifact";

/// Freshness skew window allowed for `HerdBlock.issued_unix_ms`.
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;
const MAX_ACTIVE_BLOCKS: usize = 1024;
const MAX_SEEN_KEYS: usize = 4096;

/// Verified, active herd-immunity block held in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveHerdBlock {
    pub artifact_sha256: [u8; 32],
    pub artifact_sha256_hex: String,
    pub exe_path_hint: String,
    pub originator_fp_hex: String,
    pub rule_id: String,
    pub episode_id: String,
    pub witness_count: usize,
    pub issued_unix_ms: u64,
    pub expires_unix_ms: u64,
    pub enforced: bool,
}

#[derive(Default)]
struct StoreInner {
    active: HashMap<[u8; 32], ActiveHerdBlock>,
    seen: HashMap<([u8; 32], [u8; 32], u64), u64>,
}

/// Thread-safe, bounded, TTL-expiring store of active herd blocks and
/// propagation seen-set keys `(originator_fp, artifact_sha256, issued_unix_ms)`.
#[derive(Clone, Default)]
pub struct HerdBlockStore {
    inner: Arc<Mutex<StoreInner>>,
}

impl std::fmt::Debug for HerdBlockStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let len = self.inner.lock().map_or(0, |g| g.active.len());
        f.debug_struct("HerdBlockStore")
            .field("active", &len)
            .finish_non_exhaustive()
    }
}

impl HerdBlockStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if this exact `(originator_fp, artifact_sha256, issued_unix_ms)`
    /// block has not been seen yet (and records it). Used for cycle-free flooding.
    pub fn mark_seen(
        &self,
        originator_fp: [u8; 32],
        sha256: [u8; 32],
        issued_unix_ms: u64,
    ) -> bool {
        let now = current_unix_ms();
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        g.seen.retain(|_, exp| *exp > now);
        let key = (originator_fp, sha256, issued_unix_ms);
        if g.seen.contains_key(&key) {
            return false;
        }
        if g.seen.len() >= MAX_SEEN_KEYS
            && let Some(oldest) = g.seen.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| *k)
        {
            g.seen.remove(&oldest);
        }
        g.seen.insert(key, now.saturating_add(30 * 60 * 1000));
        true
    }

    /// Insert or refresh an active verified block.
    pub fn insert(&self, block: ActiveHerdBlock) {
        let now = current_unix_ms();
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        g.active.retain(|_, b| b.expires_unix_ms > now);
        if g.active.len() >= MAX_ACTIVE_BLOCKS
            && !g.active.contains_key(&block.artifact_sha256)
            && let Some(oldest) = g
                .active
                .iter()
                .min_by_key(|(_, b)| b.expires_unix_ms)
                .map(|(k, _)| *k)
        {
            g.active.remove(&oldest);
        }
        g.active.insert(block.artifact_sha256, block);
    }

    /// Look up an active non-expired block for `sha256`.
    #[must_use]
    pub fn get(&self, sha256: &[u8; 32]) -> Option<ActiveHerdBlock> {
        let now = current_unix_ms();
        let Ok(mut g) = self.inner.lock() else {
            return None;
        };
        let expired = g
            .active
            .get(sha256)
            .is_some_and(|b| b.expires_unix_ms <= now);
        if expired {
            g.active.remove(sha256);
            return None;
        }
        g.active.get(sha256).cloned()
    }

    /// Snapshot all non-expired blocks for `bowery_herd_blocks`.
    #[must_use]
    pub fn snapshot(&self) -> Vec<ActiveHerdBlock> {
        let now = current_unix_ms();
        let Ok(mut g) = self.inner.lock() else {
            return Vec::new();
        };
        g.active.retain(|_, b| b.expires_unix_ms > now);
        let mut out: Vec<_> = g.active.values().cloned().collect();
        out.sort_by_key(|b| std::cmp::Reverse(b.issued_unix_ms));
        out
    }

    /// Clear all active herd blocks (e.g. via operator `ResponseControl`).
    pub fn clear(&self) -> usize {
        self.inner.lock().map_or(0, |mut g| {
            let n = g.active.len();
            g.active.clear();
            n
        })
    }
}

/// Verified outcome of inspecting an incoming [`HerdBlock`].
#[derive(Debug, Clone)]
pub struct VerifiedHerdBlock {
    pub artifact_sha256: [u8; 32],
    pub originator_fp: Fingerprint,
    pub clamped_ttl_secs: u64,
    pub verified_witnesses: usize,
}

/// Verify a [`HerdBlock`] cryptographically against pinned, non-revoked peers.
///
/// Enforces:
/// 1. `artifact_sha256` and `originator_fp` are 32 bytes.
/// 2. Freshness (`|now - issued_unix_ms| <= MAX_CLOCK_SKEW_MS`).
/// 3. Originator is pinned, non-revoked, and `originator_sig` verifies.
/// 4. At least `min_quorum` **distinct** pinned, non-revoked peers (excluding
///    the originator) carry valid ML-DSA-65 `HerdWitness` signatures bound to
///    `Tier1Fingerprint::from_sha256_bytes(&artifact_sha256)` and `episode_id`.
pub fn verify_herd_block<R: FingerprintResolver>(
    hb: &HerdBlock,
    resolver: &R,
    revocations: &RevocationStore,
    cfg: &HerdImmunityConfig,
    now_unix_ms: u64,
) -> Result<VerifiedHerdBlock, String> {
    let sha: [u8; 32] = hb
        .artifact_sha256
        .as_slice()
        .try_into()
        .map_err(|_| "invalid artifact_sha256 length".to_string())?;
    let orig_bytes: [u8; 32] = hb
        .originator_fp
        .as_slice()
        .try_into()
        .map_err(|_| "invalid originator_fp length".to_string())?;
    let originator_fp = Fingerprint::from_bytes(orig_bytes);

    let skew = now_unix_ms.abs_diff(hb.issued_unix_ms);
    if skew > MAX_CLOCK_SKEW_MS {
        return Err(format!("herd block timestamp skew too large ({skew}ms)"));
    }
    if revocations.is_revoked(&originator_fp) {
        return Err("originator is revoked".into());
    }
    let orig_vk = resolver
        .resolve(&originator_fp)
        .ok_or_else(|| "originator is not a pinned peer".to_string())?;
    let orig_sig = Signature::from_slice(&hb.originator_sig)
        .map_err(|_| "malformed originator signature".to_string())?;
    Identity::verify(&orig_vk, &hb.originator_signing_input(), &orig_sig)
        .map_err(|_| "originator signature verification failed".to_string())?;

    let expected_tier1 = Tier1Fingerprint::derive(&sha);
    let mut valid_witnesses: HashSet<[u8; 32]> = HashSet::new();
    for w in &hb.witnesses {
        let Ok(w_bytes) = <[u8; 32]>::try_from(w.peer_fp.as_slice()) else {
            continue;
        };
        if w_bytes == orig_bytes || valid_witnesses.contains(&w_bytes) {
            continue;
        }
        let w_fp = Fingerprint::from_bytes(w_bytes);
        if revocations.is_revoked(&w_fp) {
            continue;
        }
        let Some(w_vk) = resolver.resolve(&w_fp) else {
            continue;
        };
        let Ok(w_sig) = Signature::from_slice(&w.signature) else {
            continue;
        };
        let input = HerdBlock::witness_signing_input(
            expected_tier1.as_bytes(),
            hb.episode_id.as_bytes(),
            w.ts_unix_ms,
        );
        if Identity::verify(&w_vk, &input, &w_sig).is_ok() {
            valid_witnesses.insert(w_bytes);
        }
    }

    let min_quorum = cfg.min_quorum.max(1);
    if valid_witnesses.len() < min_quorum {
        return Err(format!(
            "insufficient valid distinct witnesses ({} < {min_quorum})",
            valid_witnesses.len()
        ));
    }

    let max_ttl_secs = cfg.max_ttl.as_secs().max(1);
    let clamped_ttl_secs = hb.ttl_secs.clamp(1, max_ttl_secs);
    Ok(VerifiedHerdBlock {
        artifact_sha256: sha,
        originator_fp,
        clamped_ttl_secs,
        verified_witnesses: valid_witnesses.len(),
    })
}

/// Local safety veto: never let a mesh block disable a packaged intact binary,
/// a protected critical path, or a binary this host runs routinely.
#[must_use]
pub fn local_veto_reason(
    sha256: &[u8; 32],
    exe_path_hint: &str,
    baseline: &Baseline,
    packages: &ProvenanceCache,
    cfg: &HerdImmunityConfig,
) -> Option<String> {
    if !exe_path_hint.is_empty() && bowery_response::action::is_protected_exec_path(exe_path_hint) {
        return Some(format!("protected executable path: {exe_path_hint}"));
    }
    if let Ok(Some(rec)) = baseline.get_binary(sha256)
        && rec.seen_count >= cfg.local_veto_seen_count
    {
        return Some(format!(
            "local baseline has seen this artifact {} time(s) (>= {})",
            rec.seen_count, cfg.local_veto_seen_count
        ));
    }
    if let Ok(Some(desc)) = baseline.descriptor(sha256)
        && let Some(path) = desc.exe_path.as_deref()
        && !path.is_empty()
    {
        if bowery_response::action::is_protected_exec_path(path) {
            return Some(format!("protected local executable path: {path}"));
        }
        if packages.classify(std::path::Path::new(path), sha256) == Provenance::PackagedIntact {
            return Some(format!("local copy is packaged and intact: {path}"));
        }
    }
    if !exe_path_hint.is_empty()
        && std::path::Path::new(exe_path_hint).is_file()
        && packages.classify(std::path::Path::new(exe_path_hint), sha256)
            == Provenance::PackagedIntact
    {
        return Some(format!(
            "local binary at {exe_path_hint} is packaged and intact"
        ));
    }
    None
}

/// Best-effort fan-out of a [`HerdBlock`] to pinned peers over the persistent
/// QUIC pool, excluding `exclude_fp` (typically sender or originator).
pub async fn fan_out_herd_block(
    pool: &PeerConnections,
    kn: &Arc<KnownNeighbors>,
    sealer: &Sealer,
    peers: &[PeerInfo],
    block: &HerdBlock,
    exclude_fps: &[Fingerprint],
) {
    let self_fp = sealer.fingerprint();
    let payload = WhisperPayload::herd_block(block.clone());
    for peer in peers {
        if peer.fingerprint == self_fp || exclude_fps.contains(&peer.fingerprint) {
            continue;
        }
        if kn.resolve(&peer.fingerprint).is_none() {
            continue;
        }
        let verifier = Arc::new(PinnedCertVerifier::expecting(kn.clone(), peer.fingerprint));
        let conn = match pool
            .get_or_dial(peer.fingerprint, peer.whisper_addr, verifier)
            .await
        {
            Ok(c) => c,
            Err(e) => {
                debug!(peer = %peer.fingerprint, error = %e, "herd block dial failed");
                continue;
            }
        };
        let bytes = sealer.seal_for(&peer.fingerprint, &payload);
        if let Err(e) = conn.send_envelope(&bytes).await {
            warn!(peer = %peer.fingerprint, error = %e, "herd block send failed");
        } else {
            info!(
                peer = %peer.fingerprint,
                episode = %block.episode_id,
                hops = block.ttl_hops,
                "propagated herd block"
            );
        }
    }
}

/// Context held by `operator.rs` to verify, store, enforce, and forward
/// incoming peer `HerdBlock` messages.
#[derive(Clone)]
pub struct HerdContext {
    pub store: HerdBlockStore,
    pub cfg: HerdImmunityConfig,
    pub kn: Arc<KnownNeighbors>,
    pub revocations: Arc<RevocationStore>,
    pub baseline: Arc<Baseline>,
    pub packages: Arc<ProvenanceCache>,
    pub pool: PeerConnections,
    pub sealer: Arc<Sealer>,
    pub mesh: Arc<bowery_mesh::Mesh>,
    pub inbox: Arc<crate::inbox::AlertInbox>,
    pub detections: Arc<crate::detection_stats::DetectionStats>,
    pub response_engine: Arc<dyn bowery_response::ResponseEngine>,
    pub audit_sink: Arc<dyn bowery_response::AuditSink>,
    pub identity: Arc<Identity>,
    pub events_tx: tokio::sync::broadcast::Sender<crate::agent::AgentEvent>,
    pub backend_label: String,
}

impl std::fmt::Debug for HerdContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HerdContext")
            .field("enabled", &self.cfg.enabled)
            .finish_non_exhaustive()
    }
}

/// Context held by `whisper_qa.rs` to publish verified `HerdBlock`s when a
/// whisper Q&A round reaches quorum with signed unseen witnesses.
#[derive(Clone)]
pub struct HerdPublishContext {
    pub store: HerdBlockStore,
    pub cfg: HerdImmunityConfig,
    pub packages: Arc<ProvenanceCache>,
    pub kn: Arc<KnownNeighbors>,
    pub pool: PeerConnections,
    pub sealer: Arc<Sealer>,
    pub mesh: Arc<bowery_mesh::Mesh>,
}

impl std::fmt::Debug for HerdPublishContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HerdPublishContext")
            .field("enabled", &self.cfg.enabled)
            .finish_non_exhaustive()
    }
}

/// Handle one incoming peer-signed `HerdBlock`: dedup, verify quorum and
/// local safety veto, record, optionally enforce, and propagate.
#[allow(clippy::too_many_lines)]
pub async fn handle_incoming_herd_block(ctx: &HerdContext, sender: Fingerprint, hb: &HerdBlock) {
    if !ctx.cfg.enabled {
        return;
    }
    if ctx.kn.resolve(&sender).is_none() || ctx.revocations.is_revoked(&sender) {
        warn!(sender = %sender, "ignoring HerdBlock from unpinned or revoked peer");
        return;
    }
    let Ok(orig_bytes) = <[u8; 32]>::try_from(hb.originator_fp.as_slice()) else {
        return;
    };
    let Ok(sha_bytes) = <[u8; 32]>::try_from(hb.artifact_sha256.as_slice()) else {
        return;
    };
    if !ctx
        .store
        .mark_seen(orig_bytes, sha_bytes, hb.issued_unix_ms)
    {
        return;
    }
    let now = current_unix_ms();
    let verified =
        match verify_herd_block(hb, ctx.kn.as_ref(), ctx.revocations.as_ref(), &ctx.cfg, now) {
            Ok(v) => v,
            Err(reason) => {
                warn!(sender = %sender, reason, "rejecting invalid HerdBlock");
                return;
            }
        };
    if let Some(veto) = local_veto_reason(
        &verified.artifact_sha256,
        &hb.exe_path_hint,
        &ctx.baseline,
        &ctx.packages,
        &ctx.cfg,
    ) {
        info!(
            sender = %sender,
            episode = %hb.episode_id,
            veto,
            "local safety veto declined HerdBlock"
        );
        return;
    }

    let sha_hex = hex::encode(verified.artifact_sha256);
    let mut enforced = false;
    // Best-effort proactive inode block if this host already holds a copy on disk.
    let candidate_path = ctx
        .baseline
        .descriptor(&verified.artifact_sha256)
        .ok()
        .flatten()
        .and_then(|d| d.exe_path)
        .or_else(|| (!hb.exe_path_hint.is_empty()).then(|| hb.exe_path_hint.clone()));
    if let Some(ref path) = candidate_path
        && let Some(action) = bowery_response::action::block_exec_by_inode_for(path, &hb.episode_id)
    {
        match ctx.response_engine.execute(&action).await {
            Ok(outcome) => {
                enforced = outcome.changed_the_host();
                let _ = ctx
                    .events_tx
                    .send(crate::agent::AgentEvent::ActionAttempted {
                        episode_id: hb.episode_id.clone(),
                        action_id: action.id(),
                        outcome: outcome.clone(),
                    });
                bowery_response::audit::record(
                    &ctx.audit_sink,
                    &ctx.identity,
                    ctx.response_engine.name(),
                    &hb.episode_id,
                    action,
                    outcome,
                )
                .await;
            }
            Err(e) => {
                warn!(error = %e, path, "herd block proactive enforcement failed");
            }
        }
    }

    let expires_unix_ms = now.saturating_add(verified.clamped_ttl_secs * 1000);
    ctx.store.insert(ActiveHerdBlock {
        artifact_sha256: verified.artifact_sha256,
        artifact_sha256_hex: sha_hex.clone(),
        exe_path_hint: hb.exe_path_hint.clone(),
        originator_fp_hex: verified.originator_fp.to_hex(),
        rule_id: hb.rule_id.clone(),
        episode_id: hb.episode_id.clone(),
        witness_count: verified.verified_witnesses,
        issued_unix_ms: hb.issued_unix_ms,
        expires_unix_ms,
        enforced,
    });
    ctx.detections.record(RULE_RECEIVED);
    let rationale = format!(
        "herd immunity block accepted from {} ({} verified distinct witness(es), ttl={}s, enforced={enforced}) for artifact {}",
        &verified.originator_fp.to_hex()[..16],
        verified.verified_witnesses,
        verified.clamped_ttl_secs,
        &sha_hex[..16],
    );
    let appended = ctx.inbox.append(
        crate::alert_builder::AlertBuilder::new(
            ctx.sealer.fingerprint(),
            &ctx.backend_label,
            RULE_RECEIVED,
            hb.episode_id.clone(),
            0.9,
            rationale,
        )
        .subject(hb.exe_path_hint.clone())
        .exe_sha256_hex(sha_hex)
        .build(),
    );
    if appended.stored() {
        let _ = ctx.events_tx.send(crate::agent::AgentEvent::AlertEmitted {
            episode_id: hb.episode_id.clone(),
            suspicion: 0.9,
        });
    }

    let next_hops = hb.ttl_hops.min(ctx.cfg.max_hops);
    if next_hops > 0 {
        let mut onward = hb.clone();
        onward.ttl_hops = next_hops - 1;
        let peers = ctx.mesh.peers();
        fan_out_herd_block(
            &ctx.pool,
            &ctx.kn,
            &ctx.sealer,
            &peers,
            &onward,
            &[sender, verified.originator_fp],
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign_block(
        orig: &Identity,
        witnesses: &[&Identity],
        sha: [u8; 32],
        episode_id: &str,
        issued_ms: u64,
    ) -> HerdBlock {
        let tier1 = Tier1Fingerprint::derive(&sha);
        let ws = witnesses
            .iter()
            .map(|w| {
                let ts = issued_ms;
                let sig = w.sign(&HerdBlock::witness_signing_input(
                    tier1.as_bytes(),
                    episode_id.as_bytes(),
                    ts,
                ));
                HerdWitness {
                    peer_fp: w.fingerprint().as_bytes().to_vec(),
                    ts_unix_ms: ts,
                    signature: sig.to_vec(),
                }
            })
            .collect();
        let mut hb = HerdBlock {
            artifact_sha256: sha.to_vec(),
            exe_path_hint: "/tmp/evil".into(),
            platform: "x86_64/linux".into(),
            episode_id: episode_id.into(),
            rule_id: "baseline.rarity".into(),
            originator_fp: orig.fingerprint().as_bytes().to_vec(),
            issued_unix_ms: issued_ms,
            ttl_secs: 600,
            ttl_hops: 2,
            originator_sig: Vec::new(),
            witnesses: ws,
        };
        hb.originator_sig = orig.sign(&hb.originator_signing_input()).to_vec();
        hb
    }

    #[test]
    fn verifies_valid_quorum_and_rejects_duplicate_or_unpinned_witnesses() {
        let orig = Identity::generate();
        let w1 = Identity::generate();
        let w2 = Identity::generate();
        let stranger = Identity::generate();

        let dir = tempfile::tempdir().unwrap();
        let kn = KnownNeighbors::open(
            dir.path().join("kn.json"),
            std::time::Duration::from_hours(1),
        )
        .unwrap();
        kn.pin_authorized(&orig.verifying_key()).unwrap();
        kn.pin_authorized(&w1.verifying_key()).unwrap();
        kn.pin_authorized(&w2.verifying_key()).unwrap();

        let rev = RevocationStore::in_memory();
        let cfg = HerdImmunityConfig {
            enabled: true,
            min_quorum: 2,
            ..HerdImmunityConfig::default()
        };
        let now = current_unix_ms();
        let sha = [0x42u8; 32];

        let valid = sign_block(&orig, &[&w1, &w2], sha, "ep-1", now);
        let ok = verify_herd_block(&valid, &kn, &rev, &cfg, now).expect("valid herd block");
        assert_eq!(ok.verified_witnesses, 2);

        let dup = sign_block(&orig, &[&w1, &w1], sha, "ep-2", now);
        assert!(verify_herd_block(&dup, &kn, &rev, &cfg, now).is_err());

        let unpinned = sign_block(&orig, &[&w1, &stranger], sha, "ep-3", now);
        assert!(verify_herd_block(&unpinned, &kn, &rev, &cfg, now).is_err());

        let self_witness = sign_block(&orig, &[&orig, &w1], sha, "ep-4", now);
        assert!(verify_herd_block(&self_witness, &kn, &rev, &cfg, now).is_err());
    }

    #[test]
    fn local_veto_protects_high_prevalence_and_system_paths() {
        let dir = tempfile::tempdir().unwrap();
        let baseline = Baseline::open(dir.path().join("b.db")).unwrap();
        let sha = [0x99u8; 32];
        for _ in 0..5 {
            let _ = baseline.upsert_binary(&sha);
        }
        let cfg = HerdImmunityConfig {
            enabled: true,
            local_veto_seen_count: 5,
            ..HerdImmunityConfig::default()
        };
        let packages = ProvenanceCache::empty();
        assert!(local_veto_reason(&sha, "/usr/bin/bash", &baseline, &packages, &cfg).is_some());
        assert!(local_veto_reason(&sha, "/tmp/tool", &baseline, &packages, &cfg).is_some());
        let rare_sha = [0x77u8; 32];
        assert!(local_veto_reason(&rare_sha, "/tmp/dropper", &baseline, &packages, &cfg).is_none());
    }
}
