//! Peer-witnessed agent integrity, probe liveness, and audit-log witnessing.
//!
//! `peer_watchdog` catches an agent that stops gossiping, and `log_witness`
//! catches an event log that loses sequence numbers. Neither catches the
//! quieter attack: an agent left *running* and still gossiping while its
//! binary on disk is replaced, its BPF object swapped, a probe silently
//! detached, or its response audit log truncated/rewritten.
//!
//! This module compares each pinned peer's signed [`AttestationSnapshot`]
//! against what this host previously witnessed, plus tracks consecutive
//! active nonce-bound challenge failures for peers that remain alive in
//! gossip.

use std::collections::HashMap;

pub const RULE_BINARY_CHANGED: &str = "evade.agent_binary_changed";
pub const RULE_BPF_CHANGED: &str = "evade.agent_bpf_changed";
pub const RULE_AUDIT_ROLLBACK: &str = "evade.audit_log_rollback";
pub const RULE_ATTESTATION_FAILED: &str = "evade.attestation_failed";

/// Consecutive active challenge failures before alerting on a still-gossiping peer.
pub const CHALLENGE_FAILURE_THRESHOLD: u32 = 3;

/// Every rule id this module can emit.
#[must_use]
pub const fn rule_ids() -> &'static [&'static str] {
    &[
        RULE_BINARY_CHANGED,
        RULE_BPF_CHANGED,
        RULE_AUDIT_ROLLBACK,
        RULE_ATTESTATION_FAILED,
    ]
}

/// Verified attestation claims reported by a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationSnapshot {
    pub reported_unix_ms: u64,
    pub agent_exe_sha256: [u8; 32],
    pub bpf_obj_sha256: [u8; 32],
    pub probes_expected: u32,
    pub probes_attached: u32,
    pub event_log_seq: u64,
    pub audit_log_seq: u64,
    pub audit_tip_sha256: [u8; 32],
    pub binary_modified_on_disk: bool,
}

/// One anomaly discovered when comparing a peer's attestation to prior state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationFinding {
    pub rule_id: &'static str,
    pub host_fp_hex: String,
    pub detail: String,
}

impl AttestationFinding {
    #[must_use]
    pub fn suspicion(&self) -> f32 {
        match self.rule_id {
            RULE_ATTESTATION_FAILED => 0.90,
            _ => 0.95,
        }
    }
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Snapshot row exposed via `bowery_peer_attestations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAttestationRow {
    pub peer_fp_hex: String,
    pub reported_unix_ms: u64,
    pub agent_exe_sha256_hex: String,
    pub bpf_obj_sha256_hex: String,
    pub probes_expected: u32,
    pub probes_attached: u32,
    pub event_log_seq: u64,
    pub audit_log_seq: u64,
    pub audit_tip_sha256_hex: String,
    pub binary_modified_on_disk: bool,
    pub consecutive_challenge_failures: u32,
}

/// Operator-facing rationale for an attestation finding.
#[must_use]
pub fn rationale(f: &AttestationFinding) -> String {
    let short = &f.host_fp_hex[..f.host_fp_hex.len().min(16)];
    match f.rule_id {
        RULE_BINARY_CHANGED => format!(
            "peer {short} reports its agent binary changed ({}). A replaced binary on a running \
             agent can mean tampering, or an in-place upgrade performed before restarting the service",
            f.detail
        ),
        RULE_BPF_CHANGED => format!(
            "peer {short} reports degraded or altered kernel sensors ({}). A swapped BPF object \
             or silently detached probe blinds the host while leaving gossip alive",
            f.detail
        ),
        RULE_AUDIT_ROLLBACK => format!(
            "peer {short} reports a response audit-log discontinuity ({}). Audit sequence numbers \
             and chain-tip digests only advance monotonically; a rollback or fork indicates the log \
             was truncated, restored, or rewritten",
            f.detail
        ),
        _ => format!(
            "peer {short} remains visible in gossip yet failed {CHALLENGE_FAILURE_THRESHOLD} \
             consecutive active attestation challenges ({}). A running agent that refuses or fails \
             live challenges may be wedged or tampered with",
            f.detail
        ),
    }
}

#[derive(Debug, Clone)]
struct TrackedPeer {
    snapshot: AttestationSnapshot,
    consecutive_failures: u32,
    failure_alerted: bool,
    binary_mod_alerted: bool,
}

/// Bounded per-peer witness of signed attestation snapshots and challenge health.
#[derive(Debug)]
pub struct AttestationWitness {
    seen: HashMap<String, TrackedPeer>,
    max_tracked: usize,
}

impl Default for AttestationWitness {
    fn default() -> Self {
        Self::new()
    }
}

impl AttestationWitness {
    #[must_use]
    pub fn new() -> Self {
        Self {
            seen: HashMap::new(),
            max_tracked: 1024,
        }
    }

    /// Observe a verified snapshot from `host_fp_hex`. Returns zero or more
    /// findings; adopts the newer state afterward so each transition alerts once.
    pub fn observe_snapshot(
        &mut self,
        host_fp_hex: &str,
        snap: AttestationSnapshot,
    ) -> Vec<AttestationFinding> {
        let mut findings = Vec::new();
        if self.seen.len() >= self.max_tracked && !self.seen.contains_key(host_fp_hex) {
            return findings;
        }
        let Some(entry) = self.seen.get_mut(host_fp_hex) else {
            let binary_mod_alerted = snap.binary_modified_on_disk;
            if snap.binary_modified_on_disk {
                findings.push(AttestationFinding {
                    rule_id: RULE_BINARY_CHANGED,
                    host_fp_hex: host_fp_hex.to_string(),
                    detail: "on-disk executable digest differs from startup digest".into(),
                });
            }
            self.seen.insert(
                host_fp_hex.to_string(),
                TrackedPeer {
                    snapshot: snap,
                    consecutive_failures: 0,
                    failure_alerted: false,
                    binary_mod_alerted,
                },
            );
            return findings;
        };

        let prev = &entry.snapshot;
        // Ignore stale redeliveries from eventually-consistent gossip.
        if snap.reported_unix_ms < prev.reported_unix_ms {
            return findings;
        }

        let prev_exe_nonzero = prev.agent_exe_sha256 != [0u8; 32];
        if (snap.binary_modified_on_disk && !entry.binary_mod_alerted)
            || (prev_exe_nonzero
                && snap.agent_exe_sha256 != [0u8; 32]
                && snap.agent_exe_sha256 != prev.agent_exe_sha256)
        {
            let detail = if snap.binary_modified_on_disk {
                "on-disk executable digest differs from startup digest".to_string()
            } else {
                format!(
                    "sha256 changed {} -> {}",
                    &to_hex(&prev.agent_exe_sha256)[..16],
                    &to_hex(&snap.agent_exe_sha256)[..16]
                )
            };
            findings.push(AttestationFinding {
                rule_id: RULE_BINARY_CHANGED,
                host_fp_hex: host_fp_hex.to_string(),
                detail,
            });
            entry.binary_mod_alerted = snap.binary_modified_on_disk;
        } else if !snap.binary_modified_on_disk {
            entry.binary_mod_alerted = false;
        }

        let prev_bpf_nonzero = prev.bpf_obj_sha256 != [0u8; 32];
        if prev_bpf_nonzero && snap.bpf_obj_sha256 != prev.bpf_obj_sha256 {
            findings.push(AttestationFinding {
                rule_id: RULE_BPF_CHANGED,
                host_fp_hex: host_fp_hex.to_string(),
                detail: format!(
                    "bpf sha256 changed {} -> {}",
                    &to_hex(&prev.bpf_obj_sha256)[..16],
                    &to_hex(&snap.bpf_obj_sha256)[..16]
                ),
            });
        } else if snap.probes_attached < prev.probes_attached {
            findings.push(AttestationFinding {
                rule_id: RULE_BPF_CHANGED,
                host_fp_hex: host_fp_hex.to_string(),
                detail: format!(
                    "attached probes dropped {} -> {} (expected {})",
                    prev.probes_attached, snap.probes_attached, snap.probes_expected
                ),
            });
        }

        if snap.audit_log_seq < prev.audit_log_seq {
            findings.push(AttestationFinding {
                rule_id: RULE_AUDIT_ROLLBACK,
                host_fp_hex: host_fp_hex.to_string(),
                detail: format!(
                    "audit seq went backwards {} -> {}",
                    prev.audit_log_seq, snap.audit_log_seq
                ),
            });
        } else if snap.audit_log_seq == prev.audit_log_seq
            && snap.audit_log_seq > 0
            && snap.audit_tip_sha256 != prev.audit_tip_sha256
        {
            findings.push(AttestationFinding {
                rule_id: RULE_AUDIT_ROLLBACK,
                host_fp_hex: host_fp_hex.to_string(),
                detail: format!(
                    "audit chain tip changed at seq {} ({} -> {})",
                    snap.audit_log_seq,
                    &to_hex(&prev.audit_tip_sha256)[..16],
                    &to_hex(&snap.audit_tip_sha256)[..16]
                ),
            });
        }

        entry.snapshot = snap;
        findings
    }

    /// Clear consecutive active challenge failure state after a valid reply.
    pub fn record_challenge_success(&mut self, host_fp_hex: &str) {
        if let Some(entry) = self.seen.get_mut(host_fp_hex) {
            entry.consecutive_failures = 0;
            entry.failure_alerted = false;
        }
    }

    /// Record an active attestation challenge failure for a live gossiping peer.
    /// Fires once when consecutive failures reach [`CHALLENGE_FAILURE_THRESHOLD`].
    pub fn record_challenge_failure(
        &mut self,
        host_fp_hex: &str,
        reason: &str,
    ) -> Option<AttestationFinding> {
        let entry = self.seen.get_mut(host_fp_hex)?;
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if entry.consecutive_failures >= CHALLENGE_FAILURE_THRESHOLD && !entry.failure_alerted {
            entry.failure_alerted = true;
            return Some(AttestationFinding {
                rule_id: RULE_ATTESTATION_FAILED,
                host_fp_hex: host_fp_hex.to_string(),
                detail: reason.to_string(),
            });
        }
        None
    }

    /// Snapshot all witnessed peers for `bowery_peer_attestations`.
    #[must_use]
    pub fn snapshot_rows(&self) -> Vec<PeerAttestationRow> {
        let mut rows: Vec<_> = self
            .seen
            .iter()
            .map(|(fp, t)| PeerAttestationRow {
                peer_fp_hex: fp.clone(),
                reported_unix_ms: t.snapshot.reported_unix_ms,
                agent_exe_sha256_hex: to_hex(&t.snapshot.agent_exe_sha256),
                bpf_obj_sha256_hex: to_hex(&t.snapshot.bpf_obj_sha256),
                probes_expected: t.snapshot.probes_expected,
                probes_attached: t.snapshot.probes_attached,
                event_log_seq: t.snapshot.event_log_seq,
                audit_log_seq: t.snapshot.audit_log_seq,
                audit_tip_sha256_hex: to_hex(&t.snapshot.audit_tip_sha256),
                binary_modified_on_disk: t.snapshot.binary_modified_on_disk,
                consecutive_challenge_failures: t.consecutive_failures,
            })
            .collect();
        rows.sort_by(|a, b| a.peer_fp_hex.cmp(&b.peer_fp_hex));
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_snap(ts: u64) -> AttestationSnapshot {
        AttestationSnapshot {
            reported_unix_ms: ts,
            agent_exe_sha256: [1u8; 32],
            bpf_obj_sha256: [2u8; 32],
            probes_expected: 8,
            probes_attached: 8,
            event_log_seq: 100,
            audit_log_seq: 10,
            audit_tip_sha256: [3u8; 32],
            binary_modified_on_disk: false,
        }
    }

    #[test]
    fn first_clean_snapshot_raises_nothing_and_stale_is_ignored() {
        let mut w = AttestationWitness::new();
        assert!(w.observe_snapshot("aa", base_snap(2_000)).is_empty());
        let mut stale = base_snap(1_000);
        stale.agent_exe_sha256 = [9u8; 32];
        assert!(w.observe_snapshot("aa", stale).is_empty());
    }

    #[test]
    fn detects_binary_change_bpf_change_probe_drop_and_audit_discontinuity() {
        let mut w = AttestationWitness::new();
        w.observe_snapshot("aa", base_snap(1_000));

        let mut mod_bin = base_snap(2_000);
        mod_bin.agent_exe_sha256 = [9u8; 32];
        let f = w.observe_snapshot("aa", mod_bin);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, RULE_BINARY_CHANGED);

        let mut bpf_drop = base_snap(3_000);
        bpf_drop.agent_exe_sha256 = [9u8; 32];
        bpf_drop.probes_attached = 7;
        let f = w.observe_snapshot("aa", bpf_drop);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, RULE_BPF_CHANGED);

        let mut bpf_swap = base_snap(4_000);
        bpf_swap.agent_exe_sha256 = [9u8; 32];
        bpf_swap.probes_attached = 7;
        bpf_swap.bpf_obj_sha256 = [8u8; 32];
        let f = w.observe_snapshot("aa", bpf_swap);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, RULE_BPF_CHANGED);

        let mut audit_fork = base_snap(5_000);
        audit_fork.agent_exe_sha256 = [9u8; 32];
        audit_fork.bpf_obj_sha256 = [8u8; 32];
        audit_fork.probes_attached = 7;
        audit_fork.audit_tip_sha256 = [7u8; 32];
        let f = w.observe_snapshot("aa", audit_fork);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, RULE_AUDIT_ROLLBACK);

        let mut audit_back = base_snap(6_000);
        audit_back.agent_exe_sha256 = [9u8; 32];
        audit_back.bpf_obj_sha256 = [8u8; 32];
        audit_back.probes_attached = 7;
        audit_back.audit_log_seq = 5;
        let f = w.observe_snapshot("aa", audit_back);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, RULE_AUDIT_ROLLBACK);
    }

    #[test]
    fn active_challenge_failure_alerts_once_after_threshold() {
        let mut w = AttestationWitness::new();
        w.observe_snapshot("aa", base_snap(1_000));
        assert!(w.record_challenge_failure("aa", "timeout").is_none());
        assert!(w.record_challenge_failure("aa", "timeout").is_none());
        let f = w
            .record_challenge_failure("aa", "timeout")
            .expect("third failure alerts");
        assert_eq!(f.rule_id, RULE_ATTESTATION_FAILED);
        assert!(w.record_challenge_failure("aa", "timeout").is_none());

        w.record_challenge_success("aa");
        assert!(w.record_challenge_failure("aa", "bad sig").is_none());
    }
}
