//! Active peer attestation responder & challenger (`"agent.attest"`).
//!
//! Deliberately **not** registered in `corroboration::KINDS` because it is
//! an active peer-integrity challenge driven by `spawn_attestation_task`
//! rather than a `ClaimSink` detection claim.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bowery_analysis::attestation::AttestationSnapshot;
use bowery_crypto::{Fingerprint, Identity, Signature};
use bowery_eventlog::EventLog;
use bowery_events::source::ProbeHealth;
use bowery_mesh::PeerInfo;
use bowery_proto::{
    Attribute, Body, Corroboration, CorroborationAnswer, CorroborationQuery, PeerAttestation,
    WhisperPayload,
};
use bowery_response::AuditSink;
use bowery_whisper::known_neighbors::KnownNeighbors;
use bowery_whisper::pool::PeerConnections;
use bowery_whisper::tls::PinnedCertVerifier;
use bowery_whisper::{Sealer, Verifier, corroborate};
use rand::RngCore as _;

use crate::corroboration::CorroborationResponder;
use crate::inbox::current_unix_ms;

/// Wire kind for active nonce-bound agent integrity challenges.
pub const KIND: &str = "agent.attest";

/// Collected local integrity snapshot shared by gossip publisher and responder.
#[derive(Debug, Clone)]
pub struct LocalAttestation {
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

impl LocalAttestation {
    #[must_use]
    pub fn into_signed_proto(self, sealer: &Sealer) -> PeerAttestation {
        let fp = sealer.fingerprint();
        let input = PeerAttestation::signing_input_for(
            fp.as_bytes(),
            self.reported_unix_ms,
            &self.agent_exe_sha256,
            &self.bpf_obj_sha256,
            self.probes_expected,
            self.probes_attached,
            self.event_log_seq,
            self.audit_log_seq,
            &self.audit_tip_sha256,
            self.binary_modified_on_disk,
        );
        let sig = sealer.sign_raw(&input);
        PeerAttestation {
            host_fp: fp.as_bytes().to_vec(),
            reported_unix_ms: self.reported_unix_ms,
            agent_exe_sha256: self.agent_exe_sha256.to_vec(),
            bpf_obj_sha256: self.bpf_obj_sha256.to_vec(),
            probes_expected: self.probes_expected,
            probes_attached: self.probes_attached,
            event_log_seq: self.event_log_seq,
            audit_log_seq: self.audit_log_seq,
            audit_tip_sha256: self.audit_tip_sha256.to_vec(),
            binary_modified_on_disk: self.binary_modified_on_disk,
            signature: sig.to_vec(),
        }
    }
}

/// Lazy, metadata-cached digest tracker for the running agent executable.
///
/// Hashing a large debug test binary synchronously inside `Agent::start`
/// blocks startup for seconds after the mesh and pin tasks begin running.
/// Deferring the first hash to attestation time and caching by `(len, mtime, ino)`
/// keeps startup instantaneous and avoids re-hashing unchanged binaries on
/// every gossip tick.
#[derive(Debug, Default)]
pub struct ExeDigestTracker {
    startup: std::sync::OnceLock<[u8; 32]>,
    cached: std::sync::Mutex<Option<CachedExeDigest>>,
}

#[derive(Debug, Clone, Copy)]
struct CachedExeDigest {
    len: u64,
    modified: Option<std::time::SystemTime>,
    ino: u64,
    sha256: [u8; 32],
}

impl ExeDigestTracker {
    #[cfg(unix)]
    fn meta_ino(meta: &std::fs::Metadata) -> u64 {
        use std::os::unix::fs::MetadataExt as _;
        meta.ino()
    }

    #[cfg(not(unix))]
    fn meta_ino(_meta: &std::fs::Metadata) -> u64 {
        0
    }

    /// Sample the running executable's SHA-256 and whether it changed from the
    /// first observed non-zero digest. Intended to run inside `spawn_blocking`.
    #[must_use]
    pub fn sample_blocking(&self) -> ([u8; 32], bool) {
        let current = std::env::current_exe()
            .ok()
            .and_then(|path| {
                let meta = std::fs::metadata(&path).ok()?;
                let len = meta.len();
                let modified = meta.modified().ok();
                let ino = Self::meta_ino(&meta);
                if let Ok(guard) = self.cached.lock()
                    && let Some(prev) = *guard
                    && prev.len == len
                    && prev.modified == modified
                    && prev.ino == ino
                {
                    return Some(prev.sha256);
                }
                let sha256 = bowery_events::enrich::sha256_file(&path).ok()?;
                if let Ok(mut guard) = self.cached.lock() {
                    *guard = Some(CachedExeDigest {
                        len,
                        modified,
                        ino,
                        sha256,
                    });
                }
                Some(sha256)
            })
            .unwrap_or([0u8; 32]);

        let startup = if current == [0u8; 32] {
            self.startup.get().copied().unwrap_or([0u8; 32])
        } else {
            *self.startup.get_or_init(|| current)
        };

        let modified_on_disk = startup != [0u8; 32] && current != [0u8; 32] && current != startup;
        let reported = if current == [0u8; 32] {
            startup
        } else {
            current
        };
        (reported, modified_on_disk)
    }
}

/// Collect live runtime integrity, probe health, event-log height, and
/// response audit-log chain tip on the current host.
pub async fn collect_local_attestation(
    exe_digest: &Arc<ExeDigestTracker>,
    probe_health: Option<&Arc<ProbeHealth>>,
    event_log: Option<&Arc<EventLog>>,
    audit_sink: &Arc<dyn AuditSink>,
) -> LocalAttestation {
    let tracker = exe_digest.clone();
    let (agent_exe_sha256, binary_modified_on_disk) =
        tokio::task::spawn_blocking(move || tracker.sample_blocking())
            .await
            .unwrap_or(([0u8; 32], false));

    let (probes_expected, probes_attached, bpf_obj_sha256) = if let Some(h) = probe_health {
        let snap = h.snapshot();
        let expected = u32::try_from(snap.len()).unwrap_or(u32::MAX);
        let attached =
            u32::try_from(snap.iter().filter(|p| p.attached).count()).unwrap_or(u32::MAX);
        let obj_sha = h
            .object()
            .and_then(|o| hex::decode(&o.sha256).ok())
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .unwrap_or([0u8; 32]);
        (expected, attached, obj_sha)
    } else {
        (0, 0, [0u8; 32])
    };

    let event_log_seq = if let Some(log) = event_log.cloned() {
        tokio::task::spawn_blocking(move || log.stats().map_or(0, |s| s.highest_seq))
            .await
            .unwrap_or(0)
    } else {
        0
    };

    let (audit_log_seq, audit_tip_opt) = audit_sink.chain_tip().await;
    let audit_tip_sha256 = audit_tip_opt.unwrap_or([0u8; 32]);

    LocalAttestation {
        reported_unix_ms: current_unix_ms(),
        agent_exe_sha256,
        bpf_obj_sha256,
        probes_expected,
        probes_attached,
        event_log_seq,
        audit_log_seq,
        audit_tip_sha256,
        binary_modified_on_disk,
    }
}

/// Corroboration responder answering nonce-bound `"agent.attest"` challenges.
pub struct AttestResponder {
    sealer: Arc<Sealer>,
    exe_digest: Arc<ExeDigestTracker>,
    probe_health: Option<Arc<ProbeHealth>>,
    event_log: Option<Arc<EventLog>>,
    audit_sink: Arc<dyn AuditSink>,
}

impl std::fmt::Debug for AttestResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttestResponder")
            .field("kind", &KIND)
            .finish_non_exhaustive()
    }
}

impl AttestResponder {
    pub fn new(
        sealer: Arc<Sealer>,
        exe_digest: Arc<ExeDigestTracker>,
        probe_health: Option<Arc<ProbeHealth>>,
        event_log: Option<Arc<EventLog>>,
        audit_sink: Arc<dyn AuditSink>,
    ) -> Self {
        Self {
            sealer,
            exe_digest,
            probe_health,
            event_log,
            audit_sink,
        }
    }
}

fn attr<'a>(attrs: &'a [Attribute], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.key == key)
        .map(|a| a.value.as_str())
}

#[async_trait]
impl CorroborationResponder for AttestResponder {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn respond(
        &self,
        _asker: Fingerprint,
        query: &CorroborationQuery,
    ) -> CorroborationAnswer {
        let Some(nonce_hex) = attr(&query.subject, "nonce") else {
            return corroborate::refuse(query, "missing nonce");
        };
        if !(16..=64).contains(&nonce_hex.len())
            || !nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return corroborate::refuse(query, "invalid nonce format");
        }
        let local = collect_local_attestation(
            &self.exe_digest,
            self.probe_health.as_ref(),
            self.event_log.as_ref(),
            &self.audit_sink,
        )
        .await;
        let fp = self.sealer.fingerprint();
        let sig_input = PeerAttestation::challenge_signing_input(
            fp.as_bytes(),
            nonce_hex,
            local.reported_unix_ms,
            &local.agent_exe_sha256,
            &local.bpf_obj_sha256,
            local.probes_expected,
            local.probes_attached,
            local.event_log_seq,
            local.audit_log_seq,
            &local.audit_tip_sha256,
            local.binary_modified_on_disk,
        );
        let sig_b64 = BASE64.encode(self.sealer.sign_raw(&sig_input).to_bytes());
        corroborate::answer(
            query,
            Corroboration::Corroborated,
            vec![
                Attribute::new("ts_unix_ms", local.reported_unix_ms.to_string()),
                Attribute::new("agent_exe_sha256", hex::encode(local.agent_exe_sha256)),
                Attribute::new("bpf_obj_sha256", hex::encode(local.bpf_obj_sha256)),
                Attribute::new("probes_expected", local.probes_expected.to_string()),
                Attribute::new("probes_attached", local.probes_attached.to_string()),
                Attribute::new("event_log_seq", local.event_log_seq.to_string()),
                Attribute::new("audit_log_seq", local.audit_log_seq.to_string()),
                Attribute::new("audit_tip_sha256", hex::encode(local.audit_tip_sha256)),
                Attribute::new(
                    "binary_modified_on_disk",
                    if local.binary_modified_on_disk {
                        "1"
                    } else {
                        "0"
                    },
                ),
                Attribute::new("signature", sig_b64),
            ],
        )
    }
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(s).map_err(|_| "invalid hex digest".to_string())?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "expected 32-byte digest".to_string())
}

/// Issue an active nonce-bound `"agent.attest"` challenge to a pinned peer and
/// verify its ML-DSA-65 signature over the returned snapshot + nonce.
pub async fn challenge_peer(
    pool: &PeerConnections,
    kn: &Arc<KnownNeighbors>,
    sealer: &Sealer,
    peer: &PeerInfo,
    timeout: Duration,
) -> Result<AttestationSnapshot, String> {
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let nonce_hex = hex::encode(nonce);
    let now_ms = current_unix_ms();
    let query = CorroborationQuery {
        query_id: nonce_hex.clone(),
        kind: KIND.to_string(),
        subject: vec![Attribute::new("nonce", nonce_hex.clone())],
        deadline_unix_ms: now_ms
            .saturating_add(u64::try_from(timeout.as_millis()).unwrap_or(5_000)),
        window_start_unix_ms: now_ms,
        window_end_unix_ms: now_ms,
    };

    let cert_verifier = Arc::new(PinnedCertVerifier::expecting(kn.clone(), peer.fingerprint));
    let conn = pool
        .get_or_dial(peer.fingerprint, peer.whisper_addr, cert_verifier)
        .await
        .map_err(|e| format!("dial failed: {e}"))?;
    let outbound = sealer.seal_for(
        &peer.fingerprint,
        &WhisperPayload::corroboration_query(query),
    );
    let reply_bytes = tokio::time::timeout(timeout, conn.request(&outbound))
        .await
        .map_err(|_| "challenge timed out".to_string())?
        .map_err(|e| format!("challenge transport failed: {e}"))?;
    let env_verifier = Verifier::new(kn.clone(), sealer.fingerprint());
    let opened = env_verifier
        .open(&reply_bytes)
        .map_err(|e| format!("envelope verify failed: {e}"))?;
    if opened.sender != peer.fingerprint {
        return Err("responder fingerprint mismatch".into());
    }
    let Some(Body::CorroborationAnswer(answer)) = opened.payload.body else {
        return Err("unexpected reply body".into());
    };
    if answer.outcome() == Corroboration::Refused {
        return Err(format!("peer refused challenge: {}", answer.reason));
    }
    let ev = &answer.evidence;
    let reported_unix_ms = attr(ev, "ts_unix_ms")
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| "missing ts_unix_ms".to_string())?;
    let agent_exe_sha256 = decode_hex_32(attr(ev, "agent_exe_sha256").ok_or("missing exe sha")?)?;
    let bpf_obj_sha256 = decode_hex_32(attr(ev, "bpf_obj_sha256").ok_or("missing bpf sha")?)?;
    let probes_expected = attr(ev, "probes_expected")
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| "missing probes_expected".to_string())?;
    let probes_attached = attr(ev, "probes_attached")
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| "missing probes_attached".to_string())?;
    let event_log_seq = attr(ev, "event_log_seq")
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| "missing event_log_seq".to_string())?;
    let audit_log_seq = attr(ev, "audit_log_seq")
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| "missing audit_log_seq".to_string())?;
    let audit_tip_sha256 = decode_hex_32(attr(ev, "audit_tip_sha256").ok_or("missing audit tip")?)?;
    let binary_modified_on_disk = attr(ev, "binary_modified_on_disk") == Some("1");
    let sig_b64 = attr(ev, "signature").ok_or("missing signature")?;
    let sig_bytes = BASE64
        .decode(sig_b64.as_bytes())
        .map_err(|_| "invalid signature base64".to_string())?;
    let sig =
        Signature::from_slice(&sig_bytes).map_err(|_| "invalid signature bytes".to_string())?;

    let input = PeerAttestation::challenge_signing_input(
        peer.fingerprint.as_bytes(),
        &nonce_hex,
        reported_unix_ms,
        &agent_exe_sha256,
        &bpf_obj_sha256,
        probes_expected,
        probes_attached,
        event_log_seq,
        audit_log_seq,
        &audit_tip_sha256,
        binary_modified_on_disk,
    );
    Identity::verify(&peer.verifying_key, &input, &sig)
        .map_err(|_| "challenge signature verification failed".to_string())?;

    Ok(AttestationSnapshot {
        reported_unix_ms,
        agent_exe_sha256,
        bpf_obj_sha256,
        probes_expected,
        probes_attached,
        event_log_seq,
        audit_log_seq,
        audit_tip_sha256,
        binary_modified_on_disk,
    })
}
