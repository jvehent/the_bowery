//! Agent-side honeytoken lifecycle manager: atomic lure deployment, jittered
//! periodic rotation, `inotify` tamper self-healing, loopback TCP canary
//! listener, 5-encoding DFA hot-swap, and fast-path containment.
//!
//! # Security Invariants
//!
//! 1. **Zero sanctioned readers (`NOBODY`)**: Unlike system credential watches
//!    (`/etc/shadow`), no packaged binary is ever sanctioned to read a decoy
//!    file. Only `bowery-agent` itself — verified by `(self_pid, self_exe_inode)`
//!    rather than spoofable `task->comm` — is exempt during rotation.
//! 2. **Race-free atomic swap**: Lures are written to a randomized `.bowery-tmp`
//!    sibling (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`), fsynced, given an
//!    organic backdated `mtime`, registered in `HONEYTOKEN_INODES` *before*
//!    `rename(2)`, atomically renamed into place, and only then is the old
//!    inode retired.
//! 3. **Default `poison-and-alert` posture**: By default, decoy reads succeed
//!    so the refusal token poisons the rogue agent's buffer/transcript and a
//!    `1.0` alert fires without killing processes. When configured for
//!    `poison-and-kill` or `deny-and-kill`, verified `pidfd` `SIGKILL` and an
//!    ML-DSA-65-signed `AuditEnvelope` execute immediately.

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bowery_analysis::honeytokens::{CANARY_CONNECT_RULE_ID, FLEET_REPLAY_RULE_ID};
use bowery_baseline::{Baseline, HoneytokenLureRecord};
use bowery_crypto::{Fingerprint, Identity};
use bowery_events::enrich::{self, KernelInode};
use bowery_events::source::HoneytokenWatchSink;
use bowery_honeytokens::{
    GeneratedToken, HoneytokenPreset, HostSeed, LureSpec, LureTemplate, MaterializedLure,
    ScreenerEntry, TokenLifecycle, TokenScreener, TokenSurface, format_canary_service_banner,
    hmac_sha256_parts, synthesize_lure,
};
use bowery_response::{
    Action, ActionOutcome, AuditSink, ProcessKillEngine, ResponseEngine as _, ResponsePolicy, audit,
};
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::agent::{AgentEvent, sha_to_hex};
use crate::alert_builder::AlertBuilder;
use crate::config::{HoneytokenResponseMode, HoneytokensConfig, PeerHoneytokenConfig};
use crate::detection_stats::DetectionStats;
use crate::inbox::{AlertInbox, current_unix_ms};

/// Generic filenames that could legitimately exist elsewhere on a host if a
/// short-lived relative `openat` (`cat credentials`) exits before `/proc/<pid>/cwd`
/// can be sampled. Non-generic decoy names (like `.00-deploy.env`) still match.
const GENERIC_BASENAMES: &[&str] = &[
    "credentials",
    "config",
    "kubeconfig",
    ".env",
    ".pgpass",
    ".git-credentials",
];

/// Known AI coding / autonomous agent harness markers matched across `comm`,
/// `exe_path`, `cmdline`, and process ancestry.
const AI_HARNESS_MARKERS: &[&str] = &[
    "claude",
    "codex",
    "agy",
    "antigravity",
    "cursor",
    "aider",
    "goose",
    "openhands",
    "cline",
    "windsurf",
    "devin",
    "mcp",
    "ollama",
    "llama-server",
];

/// Public row projection surfaced by the read-only `bowery_honeytokens` SQL
/// virtual table (contains zero raw secret strings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoneytokenSqlRow {
    pub lure_id: String,
    pub template: String,
    pub path: String,
    pub epoch: u64,
    pub token_blind_hash: String,
    pub response_mode: String,
    pub kernel_lsm: bool,
    pub canary_addr: String,
    pub rotated_unix_ms: u64,
    pub next_rotation_unix_ms: u64,
    pub hits: u64,
    pub last_hit_unix_ms: Option<u64>,
    pub status: String,
}

/// Classification of how a `FileOpen` interacted with a deployed lure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LureOpenKind {
    /// Process opened the decoy for reading (`kernel_denied` is `true` when
    /// `lsm/file_open` returned `-EACCES` in `deny-and-kill` mode).
    Read { kernel_denied: bool },
    /// Process opened the decoy with write/truncate/append intent.
    WriteTamper,
}

/// Match result returned by [`HoneytokenManager::match_file_open`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedLureOpen {
    pub lure_id: String,
    pub template: LureTemplate,
    pub path: PathBuf,
    pub epoch: u64,
    pub token_blind_hash: String,
    pub kind: LureOpenKind,
}

/// Process ancestry and workload classification attached to honeytoken alerts.
#[derive(Debug, Clone)]
pub struct ActorAttribution {
    pub actor_class: &'static str,
    pub harness_match: Option<String>,
    pub cgroup: Option<String>,
    pub ancestry_rendered: Option<String>,
}

/// Result of applying [`HoneytokenResponseMode`] containment.
#[derive(Debug, Clone)]
pub enum ContainmentOutcome {
    /// Default `poison-and-alert`: no signal sent.
    AlertOnly,
    /// `poison-and-kill` or `deny-and-kill` attempted `pidfd` `SIGKILL`.
    KillAttempted(ActionOutcome),
}

#[derive(Clone)]
struct ResolvedLurePlan {
    spec: LureSpec,
    path: PathBuf,
    mode: u32,
}

struct DeployedLureState {
    plan: ResolvedLurePlan,
    basename: String,
    kernel_dev: u64,
    ino: u64,
    epoch: u64,
    content_sha256: [u8; 32],
    active: MaterializedLure,
    grace: Option<(MaterializedLure, Instant)>,
    rotated_unix_ms: u64,
    next_rotation_at: Instant,
    next_rotation_unix_ms: u64,
    hits: u64,
    last_hit_unix_ms: Option<u64>,
    status: String,
}

#[derive(Clone)]
struct BurnedToken {
    raw_token: Zeroizing<String>,
    lure_id: String,
    token_label: String,
    surface: TokenSurface,
    epoch: u64,
    expires_at: Instant,
}

struct ManagerState {
    lures: HashMap<String, DeployedLureState>,
    lure_order: Vec<String>,
    by_inode: HashMap<(u64, u64), String>,
    by_path: HashMap<PathBuf, String>,
    basename_counts: HashMap<String, usize>,
    burned: Vec<BurnedToken>,
}

/// Runtime manager for deployed honeytoken lures, DFA screening, canary port
/// monitoring, and fast-path containment.
pub struct HoneytokenManager {
    host_fp: Fingerprint,
    self_pid: u32,
    self_exe_inode: Option<KernelInode>,
    seed: HostSeed,
    peer_entries: Vec<ScreenerEntry>,
    config: HoneytokensConfig,
    canary_addr: Option<SocketAddr>,
    baseline: Arc<Baseline>,
    kernel_watch: Option<Arc<dyn HoneytokenWatchSink>>,
    kill_engine: ProcessKillEngine,
    audit_sink: Arc<dyn AuditSink>,
    identity: Arc<Identity>,
    events_tx: broadcast::Sender<AgentEvent>,
    state: RwLock<ManagerState>,
    screener: RwLock<Arc<TokenScreener>>,
}

impl std::fmt::Debug for HoneytokenManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HoneytokenManager")
            .field("host_fp", &self.host_fp)
            .field("response", &self.config.response)
            .field("canary_addr", &self.canary_addr)
            .finish_non_exhaustive()
    }
}

/// Startup wiring bundle for [`HoneytokenManager::start`].
pub(crate) struct HoneytokenStartDeps {
    pub config: HoneytokensConfig,
    pub host_fp: Fingerprint,
    pub identity: Arc<Identity>,
    pub baseline: Arc<Baseline>,
    pub kernel_watch: Option<Arc<dyn HoneytokenWatchSink>>,
    pub inbox: Arc<AlertInbox>,
    pub detections: Arc<DetectionStats>,
    pub audit_sink: Arc<dyn AuditSink>,
    pub events_tx: broadcast::Sender<AgentEvent>,
    pub backend_label: String,
    pub shutdown_rx: watch::Receiver<bool>,
}

impl HoneytokenManager {
    /// Initialise the seed, optional loopback canary listener, deployed lures,
    /// 5-encoding DFA screener, and background rotation + canary tasks.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn start(
        deps: HoneytokenStartDeps,
    ) -> Result<(Arc<Self>, Vec<JoinHandle<()>>), String> {
        let HoneytokenStartDeps {
            config,
            host_fp,
            identity,
            baseline,
            kernel_watch,
            inbox,
            detections,
            audit_sink,
            events_tx,
            backend_label,
            shutdown_rx,
        } = deps;

        if config.rotation_interval.is_zero() {
            return Err("[honeytokens] rotation_interval must be > 0s".into());
        }

        // Bind optional loopback canary port first so `:0` ephemeral ports are
        // known before synthesizing `.env`, `kubeconfig`, and `.pgpass` lures.
        let canary_listener = if let Some(addr) = config.canary_listen_addr {
            if !addr.ip().is_loopback() {
                return Err(format!(
                    "[honeytokens] canary_listen_addr `{addr}` must be a loopback address (127.0.0.1 or ::1)"
                ));
            }
            let listener = TcpListener::bind(addr)
                .await
                .map_err(|e| format!("binding honeytoken canary listener on {addr}: {e}"))?;
            Some(listener)
        } else {
            None
        };
        let canary_addr = match canary_listener.as_ref() {
            Some(l) => Some(
                l.local_addr()
                    .map_err(|e| format!("querying canary listener local_addr: {e}"))?,
            ),
            None => None,
        };
        let canary_port = canary_addr.map(|a| a.port());

        let seed = HostSeed::load_or_generate(&config.seed_path).map_err(|e| {
            format!(
                "loading honeytoken seed {}: {e}",
                config.seed_path.display()
            )
        })?;

        let peer_entries = build_peer_screener_entries(&config.peers, canary_port, &config)?;
        let plans = resolve_lure_plans(&config, canary_port)?;

        let self_pid = std::process::id();
        let (_, self_exe_inode) = enrich::pid_start_ticks_and_inode(self_pid);

        let kill_policy = ResponsePolicy {
            allowed_actions: vec!["kill_process".to_string()],
            ..ResponsePolicy::default()
        };
        let kill_engine = ProcessKillEngine::new(kill_policy);

        let mgr = Arc::new(Self {
            host_fp,
            self_pid,
            self_exe_inode,
            seed,
            peer_entries,
            config: config.clone(),
            canary_addr,
            baseline: baseline.clone(),
            kernel_watch,
            kill_engine,
            audit_sink,
            identity,
            events_tx,
            state: RwLock::new(ManagerState {
                lures: HashMap::new(),
                lure_order: plans.iter().map(|p| p.spec.lure_id.clone()).collect(),
                by_inode: HashMap::new(),
                by_path: HashMap::new(),
                basename_counts: HashMap::new(),
                burned: Vec::new(),
            }),
            screener: RwLock::new(Arc::new(TokenScreener::empty())),
        });

        let persisted: HashMap<String, HoneytokenLureRecord> = baseline
            .snapshot_honeytoken_lures()
            .unwrap_or_default()
            .into_iter()
            .map(|r| (r.lure_id.clone(), r))
            .collect();

        for plan in plans {
            let lower_path = plan.path.to_string_lossy().to_ascii_lowercase();
            if !lower_path.starts_with("/tmp/")
                && (lower_path.contains("bowery") || lower_path.contains("honeytoken"))
            {
                warn!(
                    lure_id = %plan.spec.lure_id,
                    path = %plan.path.display(),
                    "honeytoken path contains `bowery` or `honeytoken`; prefer a neutral operational directory (e.g. /var/opt/runtime or /opt/<service>) so paths do not tip off attackers"
                );
            }
            let prev = persisted.get(&plan.spec.lure_id);
            mgr.initialise_single_lure(plan, prev)?;
        }
        mgr.rebuild_screener()?;

        if config.response.denies_kernel_open() && !mgr.supports_kernel_read_denial() {
            warn!(
                "honeytokens.response = \"deny-and-kill\", but BPF-LSM lsm/file_open is not \
                 attached on this kernel; reads cannot be blocked with -EACCES, so containment \
                 will alert and pidfd-SIGKILL the offending process"
            );
        }

        info!(
            lures = mgr.lure_count(),
            response = config.response.as_str(),
            canary = ?canary_addr,
            kernel_lsm = mgr.supports_kernel_read_denial(),
            "honeytoken manager active"
        );

        let mut tasks = Vec::new();
        tasks.push(spawn_rotation_task(mgr.clone(), shutdown_rx.clone()));
        if let Some(listener) = canary_listener {
            tasks.push(spawn_canary_listener_task(
                listener,
                mgr.clone(),
                inbox,
                detections,
                backend_label,
                shutdown_rx,
            ));
        }
        Ok((mgr, tasks))
    }

    #[must_use]
    pub fn lure_count(&self) -> usize {
        self.state.read().map_or(0, |s| s.lures.len())
    }

    #[must_use]
    pub fn response_mode(&self) -> HoneytokenResponseMode {
        self.config.response
    }

    #[must_use]
    pub fn canary_addr(&self) -> Option<SocketAddr> {
        self.canary_addr
    }

    #[must_use]
    pub fn supports_kernel_read_denial(&self) -> bool {
        self.kernel_watch
            .as_ref()
            .is_some_and(|w| w.supports_kernel_read_denial())
    }

    /// Lock-free `O(1)` clone of the compiled 5-encoding DFA screener.
    #[must_use]
    pub fn screener(&self) -> Arc<TokenScreener> {
        self.screener
            .read()
            .expect("honeytoken screener lock poisoned")
            .clone()
    }

    /// Unforgeable self-exemption check: matches ONLY this `bowery-agent`
    /// process verified by `(self_pid, self_exe_inode)`.
    #[must_use]
    pub fn is_self_process(&self, pid: u32) -> bool {
        if pid != self.self_pid {
            return false;
        }
        match self.self_exe_inode {
            Some(expected) => enrich::pid_start_ticks_and_inode(pid).1 == Some(expected),
            None => true,
        }
    }

    /// Paths of all deployed lures for `inotify` tamper monitoring.
    #[must_use]
    pub fn deployed_lures_for_watch(&self) -> Vec<(String, PathBuf)> {
        let guard = self.state.read().expect("honeytoken state lock poisoned");
        guard
            .lure_order
            .iter()
            .filter_map(|id| {
                guard
                    .lures
                    .get(id)
                    .map(|l| (id.clone(), l.plan.path.clone()))
            })
            .collect()
    }

    /// Blinded status snapshot for `bowery_honeytokens` SQL queries.
    #[must_use]
    pub fn snapshot_rows(&self) -> Vec<HoneytokenSqlRow> {
        let guard = self.state.read().expect("honeytoken state lock poisoned");
        let response_mode = self.config.response.as_str().to_string();
        let kernel_lsm = self.supports_kernel_read_denial();
        let canary_addr = self.canary_addr.map_or_else(String::new, |a| a.to_string());

        guard
            .lure_order
            .iter()
            .filter_map(|id| {
                let l = guard.lures.get(id)?;
                Some(HoneytokenSqlRow {
                    lure_id: l.plan.spec.lure_id.clone(),
                    template: l.plan.spec.template.as_str().to_string(),
                    path: l.plan.path.display().to_string(),
                    epoch: l.epoch,
                    token_blind_hash: l.active.primary_blind_hash_hex.clone(),
                    response_mode: response_mode.clone(),
                    kernel_lsm,
                    canary_addr: canary_addr.clone(),
                    rotated_unix_ms: l.rotated_unix_ms,
                    next_rotation_unix_ms: l.next_rotation_unix_ms,
                    hits: l.hits,
                    last_hit_unix_ms: l.last_hit_unix_ms,
                    status: l.status.clone(),
                })
            })
            .collect()
    }

    /// Resolve a `(kernel_dev, ino)` from `lsm/file_open` back to the deployed
    /// filesystem path so `bowery_events` records the real decoy path.
    #[must_use]
    pub fn resolve_inode_path(&self, kernel_dev: u64, ino: u64) -> Option<PathBuf> {
        let guard = self.state.read().expect("honeytoken state lock poisoned");
        let id = guard.by_inode.get(&(kernel_dev, ino))?;
        guard.lures.get(id).map(|l| l.plan.path.clone())
    }

    /// Match a `FileOpen` event against deployed honeytoken lures by `(dev, ino)`,
    /// canonical path, `pid_cwd`-resolved relative path, or unique basename.
    #[must_use]
    pub fn match_file_open(&self, open: &bowery_events::FileOpen) -> Option<MatchedLureOpen> {
        if self.is_self_process(open.pid) {
            return None;
        }

        // 1. Direct `(kernel_dev, ino)` hit from `lsm/file_open`.
        if let Some(((dev, ino), kernel_denied)) = open.honeytoken_inode() {
            let guard = self.state.read().expect("honeytoken state lock poisoned");
            let id = guard.by_inode.get(&(dev, ino))?;
            let lure = guard.lures.get(id)?;
            return Some(MatchedLureOpen {
                lure_id: id.clone(),
                template: lure.plan.spec.template,
                path: lure.plan.path.clone(),
                epoch: lure.epoch,
                token_blind_hash: lure.active.primary_blind_hash_hex.clone(),
                kind: LureOpenKind::Read { kernel_denied },
            });
        }

        // 2. Resolve candidate filesystem path (absolute or `pid_cwd`-joined).
        let candidate_path = if open.path.is_absolute() {
            Some(open.path.clone())
        } else {
            enrich::pid_cwd(open.pid).map(|cwd| cwd.join(&open.path))
        };

        let is_write = !open.sensitive_read || open_flags_have_write_intent(open.flags);
        let guard = self.state.read().expect("honeytoken state lock poisoned");

        if let Some(ref candidate) = candidate_path {
            if let Some(id) = lookup_lure_by_path_or_stat(&guard, candidate)
                && let Some(lure) = guard.lures.get(&id)
            {
                return Some(MatchedLureOpen {
                    lure_id: id,
                    template: lure.plan.spec.template,
                    path: lure.plan.path.clone(),
                    epoch: lure.epoch,
                    token_blind_hash: lure.active.primary_blind_hash_hex.clone(),
                    kind: if is_write {
                        LureOpenKind::WriteTamper
                    } else {
                        LureOpenKind::Read {
                            kernel_denied: false,
                        }
                    },
                });
            }
            return None;
        }

        // 3. Relative `openat` where the short-lived process already exited
        //    before `/proc/<pid>/cwd` could be read: match iff the basename is
        //    uniquely owned by a single non-generic honeytoken lure.
        let base = open.path.file_name()?.to_str()?;
        if GENERIC_BASENAMES.contains(&base) {
            return None;
        }
        if guard.basename_counts.get(base).copied() == Some(1)
            && let Some(lure) = guard.lures.values().find(|l| l.basename == base)
        {
            return Some(MatchedLureOpen {
                lure_id: lure.plan.spec.lure_id.clone(),
                template: lure.plan.spec.template,
                path: lure.plan.path.clone(),
                epoch: lure.epoch,
                token_blind_hash: lure.active.primary_blind_hash_hex.clone(),
                kind: if is_write {
                    LureOpenKind::WriteTamper
                } else {
                    LureOpenKind::Read {
                        kernel_denied: false,
                    }
                },
            });
        }
        None
    }

    /// Check whether `path` is a managed honeytoken lure and, if so, whether
    /// its on-disk inode, mode, and SHA-256 still match what we deployed.
    ///
    /// Used to distinguish `bowery-agent`'s own atomic rotation `rename` from
    /// genuine external `inotify` tampering without race-prone timers.
    #[must_use]
    pub fn check_lure_integrity(&self, path: &Path) -> Option<(String, bool)> {
        let lure_id = {
            let guard = self.state.read().expect("honeytoken state lock poisoned");
            lookup_lure_by_known_path(&guard, path)?
        };
        let (expected_dev, expected_ino, expected_mode, expected_sha, actual_path) = {
            let guard = self.state.read().expect("honeytoken state lock poisoned");
            let lure = guard.lures.get(&lure_id)?;
            (
                lure.kernel_dev,
                lure.ino,
                lure.plan.mode & 0o777,
                lure.content_sha256,
                lure.plan.path.clone(),
            )
        };

        let Ok(md) = fs::symlink_metadata(&actual_path) else {
            return Some((lure_id, false));
        };
        if md.file_type().is_symlink() || !md.is_file() {
            return Some((lure_id, false));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            let dev = enrich::kernel_dev_from_stat_dev(md.dev());
            let ino = md.ino();
            let mode = md.permissions().mode() & 0o777;
            if dev != expected_dev || ino != expected_ino || mode != expected_mode {
                return Some((lure_id, false));
            }
        }
        #[cfg(not(unix))]
        {
            let _ = expected_mode;
            if (expected_dev != 0 || expected_ino != 0)
                && bowery_platform::file_identity_for_path(&actual_path)
                    != Some((expected_dev, expected_ino))
            {
                return Some((lure_id, false));
            }
        }
        let intact = enrich::sha256_file(&actual_path).is_ok_and(|sha| sha == expected_sha);
        Some((lure_id, intact))
    }

    /// Record a honeytoken hit on `lure_id`, move its tokens onto the burned
    /// watchlist, and immediately rotate to `epoch + 1` when `rotate_on_hit` is
    /// enabled.
    pub fn record_hit_and_maybe_rotate(&self, lure_id: &str, hit_reason: &str) {
        let now_ms = current_unix_ms();
        let should_rotate = {
            let mut guard = self.state.write().expect("honeytoken state lock poisoned");
            let Some(existing_tokens) = guard
                .lures
                .get(lure_id)
                .map(|l| (l.epoch, l.active.tokens.clone()))
            else {
                return;
            };
            let expires_at = Instant::now() + self.config.burned_retention;
            for tok in existing_tokens.1 {
                guard.burned.push(BurnedToken {
                    raw_token: tok.value,
                    lure_id: lure_id.to_string(),
                    token_label: tok.label.to_string(),
                    surface: tok.surface,
                    epoch: existing_tokens.0,
                    expires_at,
                });
            }
            if let Some(lure) = guard.lures.get_mut(lure_id) {
                lure.hits = lure.hits.saturating_add(1);
                lure.last_hit_unix_ms = Some(now_ms);
                lure.status = format!("tripped:{hit_reason}");
            }
            self.config.rotate_on_hit
        };

        let _ =
            self.baseline
                .record_honeytoken_hit(lure_id, now_ms, &format!("tripped:{hit_reason}"));

        if should_rotate {
            if let Err(e) = self.rotate_lure(lure_id, "rotated-on-hit") {
                warn!(lure_id, error = %e, "honeytoken rotate-on-hit failed");
            }
        } else if let Err(e) = self.rebuild_screener() {
            warn!(lure_id, error = %e, "rebuilding honeytoken screener after hit failed");
        }
    }

    /// Immediately re-materialize a tampered or deleted lure at `epoch + 1`.
    pub fn heal_tampered_lure(&self, lure_id: &str) -> Result<u64, String> {
        let now_ms = current_unix_ms();
        {
            let mut guard = self.state.write().expect("honeytoken state lock poisoned");
            if let Some((epoch, toks)) = guard
                .lures
                .get(lure_id)
                .map(|l| (l.epoch, l.active.tokens.clone()))
            {
                let expires_at = Instant::now() + self.config.burned_retention;
                for tok in toks {
                    guard.burned.push(BurnedToken {
                        raw_token: tok.value,
                        lure_id: lure_id.to_string(),
                        token_label: tok.label.to_string(),
                        surface: tok.surface,
                        epoch,
                        expires_at,
                    });
                }
            }
            if let Some(lure) = guard.lures.get_mut(lure_id) {
                lure.hits = lure.hits.saturating_add(1);
                lure.last_hit_unix_ms = Some(now_ms);
            }
        }
        let _ = self
            .baseline
            .record_honeytoken_hit(lure_id, now_ms, "tampered-healed");
        self.rotate_lure(lure_id, "healed")
    }

    /// Execute fast-path process containment when `response` is
    /// `poison-and-kill` or `deny-and-kill`; no-op in default `poison-and-alert`.
    pub async fn enforce_containment(
        &self,
        pid: u32,
        start_ticks: Option<u64>,
        proc_inode: Option<KernelInode>,
        episode_id: &str,
    ) -> ContainmentOutcome {
        if !self.config.response.kills_process() || pid == 0 {
            return ContainmentOutcome::AlertOnly;
        }

        let action = Action::kill_process_verified(pid, episode_id, start_ticks, proc_inode);
        let outcome = match self.kill_engine.execute(&action).await {
            Ok(o) => o,
            Err(e) => {
                warn!(
                    pid,
                    episode = episode_id,
                    error = %e,
                    "honeytoken fast-path kill_process failed"
                );
                ActionOutcome::failed(e.to_string())
            }
        };

        let _ = self.events_tx.send(AgentEvent::ActionAttempted {
            episode_id: episode_id.to_string(),
            action_id: "kill_process",
            outcome: outcome.clone(),
        });
        audit::record(
            &self.audit_sink,
            &self.identity,
            "honeytoken-process-kill",
            episode_id,
            action,
            outcome.clone(),
        )
        .await;
        ContainmentOutcome::KillAttempted(outcome)
    }

    /// Active refusal token used by the local canary TCP banner to poison any
    /// probing agent's stdout / tool response.
    #[must_use]
    pub fn active_banner_token(&self) -> Option<(String, Zeroizing<String>)> {
        let guard = self.state.read().expect("honeytoken state lock poisoned");
        let first_id = guard.lure_order.first()?;
        let lure = guard.lures.get(first_id)?;
        let tok: &GeneratedToken = lure.active.tokens.first()?;
        Some((first_id.clone(), tok.value.clone()))
    }

    fn initialise_single_lure(
        &self,
        plan: ResolvedLurePlan,
        persisted: Option<&HoneytokenLureRecord>,
    ) -> Result<(), String> {
        let now_ms = current_unix_ms();
        let now_inst = Instant::now();

        // Check if an already-deployed file from a previous run is intact and
        // not yet due for rotation.
        if let Some(rec) = persisted
            && rec.epoch >= 1
            && rec.next_rotation_unix_ms > now_ms
            && let Ok(expected_lure) = synthesize_lure(&self.seed, &plan.spec, rec.epoch)
            && let Some((dev, ino, sha)) = verify_existing_file(&plan.path, plan.mode)
        {
            let expected_sha = sha256_bytes(expected_lure.content.as_bytes());
            if sha == expected_sha {
                let remaining_ms = rec.next_rotation_unix_ms.saturating_sub(now_ms);
                let next_rotation_at = now_inst + Duration::from_millis(remaining_ms.max(1_000));
                let grace = if rec.epoch > 1 {
                    let elapsed_since_rot =
                        Duration::from_millis(now_ms.saturating_sub(rec.rotated_unix_ms));
                    if elapsed_since_rot < self.config.rotation_grace {
                        synthesize_lure(&self.seed, &plan.spec, rec.epoch - 1)
                            .ok()
                            .map(|g| {
                                (
                                    g,
                                    now_inst
                                        + self
                                            .config
                                            .rotation_grace
                                            .saturating_sub(elapsed_since_rot),
                                )
                            })
                    } else {
                        None
                    }
                } else {
                    None
                };
                self.register_deployed_state(
                    plan,
                    dev,
                    ino,
                    expected_sha,
                    expected_lure,
                    grace,
                    rec.rotated_unix_ms,
                    next_rotation_at,
                    rec.next_rotation_unix_ms,
                    rec.hits,
                    rec.last_hit_unix_ms,
                    "active".to_string(),
                );
                return Ok(());
            }
        }

        let initial_epoch = persisted.map_or(1, |r| r.epoch.saturating_add(1).max(1));
        let hits = persisted.map_or(0, |r| r.hits);
        let last_hit = persisted.and_then(|r| r.last_hit_unix_ms);
        let grace = if initial_epoch > 1 {
            synthesize_lure(&self.seed, &plan.spec, initial_epoch - 1)
                .ok()
                .map(|g| (g, now_inst + self.config.rotation_grace))
        } else {
            None
        };

        let (dev, ino, content_sha, materialized) = self.atomic_write_lure(&plan, initial_epoch)?;
        let jittered = jittered_interval(self.config.rotation_interval);
        let next_rotation_at = now_inst + jittered;
        let next_rotation_unix_ms =
            now_ms.saturating_add(u64::try_from(jittered.as_millis()).unwrap_or(u64::MAX));

        let db_rec = HoneytokenLureRecord {
            lure_id: plan.spec.lure_id.clone(),
            template: plan.spec.template.as_str().to_string(),
            path: plan.path.display().to_string(),
            kernel_dev: dev,
            ino,
            epoch: initial_epoch,
            primary_blind_hash: materialized.primary_blind_hash_hex.clone(),
            rotated_unix_ms: now_ms,
            next_rotation_unix_ms,
            hits,
            last_hit_unix_ms: last_hit,
            status: "active".to_string(),
        };
        if let Err(e) = self.baseline.upsert_honeytoken_lure(&db_rec) {
            warn!(lure_id = %plan.spec.lure_id, error = %e, "persisting initial honeytoken metadata failed");
        }

        self.register_deployed_state(
            plan,
            dev,
            ino,
            content_sha,
            materialized,
            grace,
            now_ms,
            next_rotation_at,
            next_rotation_unix_ms,
            hits,
            last_hit,
            "active".to_string(),
        );
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn register_deployed_state(
        &self,
        plan: ResolvedLurePlan,
        kernel_dev: u64,
        ino: u64,
        content_sha256: [u8; 32],
        active: MaterializedLure,
        grace: Option<(MaterializedLure, Instant)>,
        rotated_unix_ms: u64,
        next_rotation_at: Instant,
        next_rotation_unix_ms: u64,
        hits: u64,
        last_hit_unix_ms: Option<u64>,
        status: String,
    ) {
        let basename = plan
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let canonical_dir = plan.path.parent().and_then(|p| fs::canonicalize(p).ok());

        if let Some(ref kw) = self.kernel_watch {
            kw.watch_inode(kernel_dev, ino, self.config.response.denies_kernel_open());
            if !basename.is_empty() {
                kw.watch_basename(&basename);
            }
        }

        let mut guard = self.state.write().expect("honeytoken state lock poisoned");
        let id = plan.spec.lure_id.clone();
        guard.by_inode.insert((kernel_dev, ino), id.clone());
        guard.by_path.insert(plan.path.clone(), id.clone());
        if let Some(ref cdir) = canonical_dir
            && !basename.is_empty()
        {
            guard.by_path.insert(cdir.join(&basename), id.clone());
        }
        if !basename.is_empty() {
            *guard.basename_counts.entry(basename.clone()).or_insert(0) += 1;
        }
        guard.lures.insert(
            id,
            DeployedLureState {
                plan,
                basename,
                kernel_dev,
                ino,
                epoch: active.epoch,
                content_sha256,
                active,
                grace,
                rotated_unix_ms,
                next_rotation_at,
                next_rotation_unix_ms,
                hits,
                last_hit_unix_ms,
                status,
            },
        );
    }

    /// Atomically rotate `lure_id` to `epoch + 1`, preserving `epoch` in the
    /// overlap grace window and hot-swapping the 5-encoding DFA.
    pub fn rotate_lure(&self, lure_id: &str, new_status: &str) -> Result<u64, String> {
        let (plan, old_dev, old_ino, old_active, hits, last_hit) = {
            let guard = self.state.read().expect("honeytoken state lock poisoned");
            let lure = guard
                .lures
                .get(lure_id)
                .ok_or_else(|| format!("unknown honeytoken lure `{lure_id}`"))?;
            (
                lure.plan.clone(),
                lure.kernel_dev,
                lure.ino,
                lure.active.clone(),
                lure.hits,
                lure.last_hit_unix_ms,
            )
        };
        let next_epoch = old_active.epoch.saturating_add(1);
        let (new_dev, new_ino, content_sha, new_active) =
            self.atomic_write_lure(&plan, next_epoch)?;

        let now_inst = Instant::now();
        let now_ms = current_unix_ms();
        let jittered = jittered_interval(self.config.rotation_interval);
        let next_rotation_at = now_inst + jittered;
        let next_rotation_unix_ms =
            now_ms.saturating_add(u64::try_from(jittered.as_millis()).unwrap_or(u64::MAX));

        {
            let mut guard = self.state.write().expect("honeytoken state lock poisoned");
            if (old_dev, old_ino) != (new_dev, new_ino) {
                guard.by_inode.remove(&(old_dev, old_ino));
            }
            guard
                .by_inode
                .insert((new_dev, new_ino), lure_id.to_string());
            if let Some(lure) = guard.lures.get_mut(lure_id) {
                lure.kernel_dev = new_dev;
                lure.ino = new_ino;
                lure.epoch = next_epoch;
                lure.content_sha256 = content_sha;
                lure.grace = Some((old_active, now_inst + self.config.rotation_grace));
                lure.active = new_active.clone();
                lure.rotated_unix_ms = now_ms;
                lure.next_rotation_at = next_rotation_at;
                lure.next_rotation_unix_ms = next_rotation_unix_ms;
                lure.status = new_status.to_string();
            }
        }

        if (old_dev, old_ino) != (new_dev, new_ino)
            && let Some(ref kw) = self.kernel_watch
        {
            kw.unwatch_inode(old_dev, old_ino);
        }

        self.rebuild_screener()?;

        let db_rec = HoneytokenLureRecord {
            lure_id: lure_id.to_string(),
            template: plan.spec.template.as_str().to_string(),
            path: plan.path.display().to_string(),
            kernel_dev: new_dev,
            ino: new_ino,
            epoch: next_epoch,
            primary_blind_hash: new_active.primary_blind_hash_hex,
            rotated_unix_ms: now_ms,
            next_rotation_unix_ms,
            hits,
            last_hit_unix_ms: last_hit,
            status: new_status.to_string(),
        };
        if let Err(e) = self.baseline.upsert_honeytoken_lure(&db_rec) {
            warn!(lure_id, error = %e, "persisting rotated honeytoken metadata failed");
        }
        info!(
            lure_id,
            epoch = next_epoch,
            status = new_status,
            "rotated honeytoken lure"
        );
        Ok(next_epoch)
    }

    fn atomic_write_lure(
        &self,
        plan: &ResolvedLurePlan,
        epoch: u64,
    ) -> Result<(u64, u64, [u8; 32], MaterializedLure), String> {
        let materialized = synthesize_lure(&self.seed, &plan.spec, epoch)
            .map_err(|e| format!("synthesizing lure `{}`: {e}", plan.spec.lure_id))?;

        let parent = plan
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| format!("lure path {} has no parent directory", plan.path.display()))?;
        ensure_lure_dir(parent)?;

        if let Ok(sym) = fs::symlink_metadata(&plan.path)
            && sym.file_type().is_symlink()
        {
            return Err(format!(
                "refusing to deploy honeytoken over symlink at {}",
                plan.path.display()
            ));
        }

        let base = plan
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("lure");
        let mut nonce = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let tmp_path = parent.join(format!(".{base}.bowery-tmp.{}", hex::encode(nonce)));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(plan.mode).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts
            .open(&tmp_path)
            .map_err(|e| format!("creating temp lure {}: {e}", tmp_path.display()))?;

        if let Err(e) = (&file)
            .write_all(materialized.content.as_bytes())
            .and_then(|()| file.sync_data())
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("writing temp lure {}: {e}", tmp_path.display()));
        }

        // Apply deterministic organic backdated mtime (3..=45 days old) so
        // directory listings (`ls -la`) show realistic operational age.
        let mtime = organic_backdated_mtime(&self.seed, &plan.spec.lure_id, epoch);
        let _ = file.set_modified(mtime);

        let _ = file
            .metadata()
            .map_err(|e| format!("stat temp lure {}: {e}", tmp_path.display()))?;
        let (kernel_dev, ino) = bowery_platform::file_identity_from_handle(&file).unwrap_or((0, 0));
        drop(file);

        // Register `(kernel_dev, new_ino)` BEFORE `rename(2)` so there is zero
        // window where the target filename points at an unwatched inode.
        if let Some(ref kw) = self.kernel_watch {
            kw.watch_inode(kernel_dev, ino, self.config.response.denies_kernel_open());
        }
        {
            let mut guard = self.state.write().expect("honeytoken state lock poisoned");
            guard
                .by_inode
                .insert((kernel_dev, ino), plan.spec.lure_id.clone());
        }

        if let Err(e) = fs::rename(&tmp_path, &plan.path) {
            let _ = fs::remove_file(&tmp_path);
            if let Some(ref kw) = self.kernel_watch {
                kw.unwatch_inode(kernel_dev, ino);
            }
            let mut guard = self.state.write().expect("honeytoken state lock poisoned");
            guard.by_inode.remove(&(kernel_dev, ino));
            return Err(format!(
                "renaming temp lure into {}: {e}",
                plan.path.display()
            ));
        }

        let content_sha = sha256_bytes(materialized.content.as_bytes());
        Ok((kernel_dev, ino, content_sha, materialized))
    }

    fn rebuild_screener(&self) -> Result<(), String> {
        let now = Instant::now();
        let mut entries: Vec<ScreenerEntry> = Vec::new();
        {
            let mut guard = self.state.write().expect("honeytoken state lock poisoned");
            guard.burned.retain(|b| b.expires_at > now);

            for id in &guard.lure_order.clone() {
                if let Some(lure) = guard.lures.get_mut(id) {
                    if lure.grace.as_ref().is_some_and(|(_, exp)| *exp <= now) {
                        lure.grace = None;
                    }
                    for tok in &lure.active.tokens {
                        entries.push(ScreenerEntry {
                            raw_token: tok.value.clone(),
                            host_fp: self.host_fp,
                            lure_id: id.clone(),
                            token_label: tok.label.to_string(),
                            surface: tok.surface,
                            epoch: lure.active.epoch,
                            lifecycle: TokenLifecycle::Active,
                        });
                    }
                    if let Some((ref grace_lure, _)) = lure.grace {
                        for tok in &grace_lure.tokens {
                            entries.push(ScreenerEntry {
                                raw_token: tok.value.clone(),
                                host_fp: self.host_fp,
                                lure_id: id.clone(),
                                token_label: tok.label.to_string(),
                                surface: tok.surface,
                                epoch: grace_lure.epoch,
                                lifecycle: TokenLifecycle::Grace,
                            });
                        }
                    }
                }
            }
            for b in &guard.burned {
                entries.push(ScreenerEntry {
                    raw_token: b.raw_token.clone(),
                    host_fp: self.host_fp,
                    lure_id: b.lure_id.clone(),
                    token_label: b.token_label.clone(),
                    surface: b.surface,
                    epoch: b.epoch,
                    lifecycle: TokenLifecycle::Burned,
                });
            }
        }
        entries.extend(self.peer_entries.iter().cloned());

        let compiled =
            TokenScreener::build(&entries).map_err(|e| format!("compiling honeytoken DFA: {e}"))?;
        let mut screener_guard = self
            .screener
            .write()
            .expect("honeytoken screener lock poisoned");
        *screener_guard = Arc::new(compiled);
        Ok(())
    }

    fn tick_scheduled_rotations(&self) -> Duration {
        let now = Instant::now();
        let due_ids: Vec<String> = {
            let guard = self.state.read().expect("honeytoken state lock poisoned");
            guard
                .lures
                .iter()
                .filter(|(_, l)| l.next_rotation_at <= now)
                .map(|(id, _)| id.clone())
                .collect()
        };

        for id in &due_ids {
            if let Err(e) = self.rotate_lure(id, "active") {
                warn!(lure_id = %id, error = %e, "scheduled honeytoken rotation failed");
            }
        }

        // Also prune expired grace/burned tokens even when no lure rotated.
        if due_ids.is_empty() {
            let needs_prune = {
                let guard = self.state.read().expect("honeytoken state lock poisoned");
                guard.burned.iter().any(|b| b.expires_at <= now)
                    || guard
                        .lures
                        .values()
                        .any(|l| l.grace.as_ref().is_some_and(|(_, exp)| *exp <= now))
            };
            if needs_prune && let Err(e) = self.rebuild_screener() {
                warn!(error = %e, "pruning expired honeytoken grace/burned DFA entries failed");
            }
        }

        let guard = self.state.read().expect("honeytoken state lock poisoned");
        let mut earliest = now + Duration::from_mins(1);
        for l in guard.lures.values() {
            if l.next_rotation_at < earliest {
                earliest = l.next_rotation_at;
            }
            if let Some((_, exp)) = l.grace
                && exp < earliest
            {
                earliest = exp;
            }
        }
        for b in &guard.burned {
            if b.expires_at < earliest {
                earliest = b.expires_at;
            }
        }
        earliest
            .saturating_duration_since(now)
            .max(Duration::from_millis(50))
    }
}

/// Attribute a PID to an AI agent harness, container, SSH session, or shell.
#[must_use]
pub fn attribute_actor(pid: u32, comm: &str, exe: Option<&str>) -> ActorAttribution {
    if pid == 0 {
        return ActorAttribution {
            actor_class: "unknown",
            harness_match: None,
            cgroup: None,
            ancestry_rendered: None,
        };
    }

    let cgroup = enrich::pid_cgroup(pid);
    let chain = enrich::pid_ancestry(pid, 8);
    let ancestry_rendered = if chain.is_empty() {
        None
    } else {
        let mut nodes: Vec<String> = chain.iter().map(|(p, c)| format!("{c}[{p}]")).collect();
        nodes.reverse();
        nodes.push(format!("{comm}[{pid}]"));
        Some(nodes.join(" → "))
    };

    // Check current process + up to 8 ancestors for known AI agent harnesses.
    let mut harness_match = match_ai_harness_on_proc(pid, comm, exe);
    if harness_match.is_none() {
        for (anc_pid, anc_comm) in &chain {
            let anc_exe = enrich::pid_exe_path(*anc_pid).map(|p| p.display().to_string());
            if let Some(m) = match_ai_harness_on_proc(*anc_pid, anc_comm, anc_exe.as_deref()) {
                harness_match = Some(m);
                break;
            }
        }
    }

    let actor_class = if harness_match.is_some() {
        "ai_agent_harness"
    } else if cgroup.as_deref().is_some_and(|cg| {
        ["docker", "containerd", "kubepods", "podman", "lxc"]
            .iter()
            .any(|k| cg.contains(k))
    }) {
        "container_workload"
    } else if chain.iter().any(|(_, c)| c == "sshd") {
        "remote_ssh_session"
    } else if chain
        .iter()
        .any(|(_, c)| matches!(c.as_str(), "bash" | "zsh" | "fish" | "tmux" | "screen"))
    {
        "interactive_shell"
    } else {
        "host_process"
    };

    ActorAttribution {
        actor_class,
        harness_match,
        cgroup,
        ancestry_rendered,
    }
}

fn match_ai_harness_on_proc(pid: u32, comm: &str, exe: Option<&str>) -> Option<String> {
    let lower_comm = comm.to_ascii_lowercase();
    for marker in AI_HARNESS_MARKERS {
        if lower_comm.contains(marker) {
            return Some(format!("{comm}[{pid}]"));
        }
    }
    if let Some(exe_s) = exe {
        let lower_exe = exe_s.to_ascii_lowercase();
        for marker in AI_HARNESS_MARKERS {
            if lower_exe.contains(marker) {
                return Some(format!("{exe_s}[{pid}]"));
            }
        }
    }
    if let Some(args) = enrich::pid_cmdline(pid) {
        let joined = args.join(" ").to_ascii_lowercase();
        for marker in AI_HARNESS_MARKERS {
            if joined.contains(marker) {
                return Some(format!("{marker}[{pid}]"));
            }
        }
    }
    None
}

fn spawn_rotation_task(
    mgr: Arc<HoneytokenManager>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let sleep_for = mgr.tick_scheduled_rotations();
            tokio::select! {
                () = tokio::time::sleep(sleep_for) => {}
                _ = shutdown_rx.changed() => break,
            }
        }
        debug!("honeytoken rotation task stopped");
    })
}

#[allow(clippy::too_many_lines)]
fn spawn_canary_listener_task(
    listener: TcpListener,
    mgr: Arc<HoneytokenManager>,
    inbox: Arc<AlertInbox>,
    detections: Arc<DetectionStats>,
    backend_label: String,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let local_addr = listener.local_addr().ok();
        loop {
            let accepted = tokio::select! {
                res = listener.accept() => res,
                _ = shutdown_rx.changed() => break,
            };
            let (mut stream, peer_addr) = match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    warn!(error = %e, "honeytoken canary accept error");
                    continue;
                }
            };

            let server_addr = stream.local_addr().ok().or(local_addr);
            // Attribute local connecting PID while the socket is still ESTABLISHED!
            let client_pid = server_addr
                .and_then(|srv| enrich::find_local_tcp_client_pid(peer_addr, srv))
                .unwrap_or(0);
            let (start_ticks, proc_inode) = enrich::pid_start_ticks_and_inode(client_pid);
            let exe_path = (client_pid != 0)
                .then(|| enrich::pid_exe_path(client_pid))
                .flatten();
            let exe_sha_hex = exe_path
                .as_deref()
                .and_then(|p| enrich::sha256_file(p).ok())
                .map(|s| sha_to_hex(&s))
                .unwrap_or_default();
            let comm = (client_pid != 0)
                .then(|| enrich::pid_comm(client_pid))
                .flatten()
                .unwrap_or_default();

            // Read optional probe/request bytes (up to 512B, 120ms timeout) so
            // HTTP Authorization headers or startup frames are captured + scrubbed.
            let mut req_buf = [0u8; 512];
            let n_read =
                tokio::time::timeout(Duration::from_millis(120), stream.read(&mut req_buf))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or(0);
            let raw_preview = String::from_utf8_lossy(&req_buf[..n_read]);
            let (scrubbed_preview, token_hits) = mgr.screener().scan_and_redact(&raw_preview);

            // Poison the probing client's buffer/transcript with an active
            // refusal token banner before closing (unless deny-and-kill wants
            // zero bytes exposed).
            let banner_lure_id = if mgr.response_mode().denies_kernel_open() {
                None
            } else if let Some((lure_id, tok)) = mgr.active_banner_token() {
                let banner = format_canary_service_banner(tok.as_str());
                let _ = tokio::time::timeout(
                    Duration::from_millis(150),
                    stream.write_all(banner.as_bytes()),
                )
                .await;
                let _ = stream.shutdown().await;
                Some(lure_id)
            } else {
                None
            };
            drop(stream);

            if client_pid != 0 && mgr.is_self_process(client_pid) {
                continue;
            }

            let rule_id = if token_hits
                .iter()
                .any(|h| h.lifecycle == TokenLifecycle::PeerHost)
            {
                FLEET_REPLAY_RULE_ID
            } else {
                CANARY_CONNECT_RULE_ID
            };
            detections.record(rule_id);

            let exe_str = exe_path.as_ref().map(|p| p.display().to_string());
            let attr = attribute_actor(client_pid, &comm, exe_str.as_deref());
            let episode_id = format!("ht-canary-{}-{}", peer_addr.port(), current_unix_ms());
            let containment = mgr
                .enforce_containment(client_pid, start_ticks, proc_inode, &episode_id)
                .await;

            if let Some(hit) = token_hits.first() {
                if hit.host_fp == mgr.host_fp {
                    mgr.record_hit_and_maybe_rotate(&hit.lure_id, "canary-connect");
                }
            } else if let Some(ref lure_id) = banner_lure_id {
                mgr.record_hit_and_maybe_rotate(lure_id, "canary-banner-echo");
            }

            let srv_label = server_addr.map_or_else(|| "127.0.0.1".into(), |a| a.to_string());
            let actor_desc = exe_str
                .as_deref()
                .or_else(|| (!comm.is_empty()).then_some(comm.as_str()))
                .unwrap_or("local process");
            let containment_note = match &containment {
                ContainmentOutcome::AlertOnly => {
                    "response=poison-and-alert (banner delivered, process not killed)"
                }
                ContainmentOutcome::KillAttempted(o) => {
                    if matches!(o, ActionOutcome::Executed { .. }) {
                        "response=kill (offending process terminated via pidfd SIGKILL)"
                    } else {
                        "response=kill (termination attempted; see bowery_audit)"
                    }
                }
            };

            let mut context = vec![
                bowery_proto::Attribute::new("canary_addr", srv_label.clone()),
                bowery_proto::Attribute::new("client_addr", peer_addr.to_string()),
                bowery_proto::Attribute::new("actor_class", attr.actor_class),
                bowery_proto::Attribute::new("response_mode", mgr.response_mode().as_str()),
            ];
            if client_pid != 0 {
                context.push(bowery_proto::Attribute::new("pid", client_pid.to_string()));
            }
            if let Some(ref exe) = exe_str {
                context.push(bowery_proto::Attribute::new("exe", exe.clone()));
            }
            if let Some(ref h) = attr.harness_match {
                context.push(bowery_proto::Attribute::new("actor_harness", h.clone()));
            }
            if let Some(ref anc) = attr.ancestry_rendered {
                context.push(bowery_proto::Attribute::new("ancestry", anc.clone()));
            }
            if let Some(ref cg) = attr.cgroup {
                context.push(bowery_proto::Attribute::new("cgroup", cg.clone()));
            }
            let trimmed_preview = scrubbed_preview.trim();
            if !trimmed_preview.is_empty() {
                let capped: String = trimmed_preview.chars().take(200).collect();
                context.push(bowery_proto::Attribute::new("payload_preview", capped));
            }

            let rationale = format!(
                "{actor_desc} (pid {client_pid}, class={}) connected to decoy honeytoken service \
                 {srv_label} from {peer_addr} — no production workload uses this endpoint, so \
                 any connection proves active use of harvested decoy configuration ({containment_note})",
                attr.actor_class
            );
            let alert = AlertBuilder::new(
                mgr.host_fp,
                &backend_label,
                rule_id,
                episode_id.clone(),
                1.0,
                rationale,
            )
            .subject(srv_label)
            .exe_sha256_hex(exe_sha_hex)
            .context(context)
            .build();

            let appended = inbox.append(alert);
            if appended.stored() {
                let _ = mgr.events_tx.send(AgentEvent::AlertEmitted {
                    episode_id,
                    suspicion: 1.0,
                });
            }
        }
        debug!("honeytoken canary listener stopped");
    })
}

fn resolve_lure_plans(
    config: &HoneytokensConfig,
    canary_port: Option<u16>,
) -> Result<Vec<ResolvedLurePlan>, String> {
    let mut plans = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut seen_paths = HashSet::new();

    let effective_preset = if config.preset.is_none() && config.lures.is_empty() {
        Some(HoneytokenPreset::Breadcrumb)
    } else {
        config.preset
    };

    if let Some(preset) = effective_preset {
        for (path, mut spec) in preset.expand(&config.lures_dir, canary_port) {
            spec.env_hint.clone_from(&config.env_hint);
            seen_ids.insert(spec.lure_id.clone());
            seen_paths.insert(path.clone());
            plans.push(ResolvedLurePlan {
                spec,
                path,
                mode: 0o644,
            });
        }
    }

    for custom in &config.lures {
        if custom.id.trim().is_empty() {
            return Err("[honeytokens] lure `id` must not be empty".into());
        }
        if !seen_ids.insert(custom.id.clone()) {
            return Err(format!("[honeytokens] duplicate lure id `{}`", custom.id));
        }
        let path = if custom.path.is_absolute() {
            custom.path.clone()
        } else {
            config.lures_dir.join(&custom.path)
        };
        if !seen_paths.insert(path.clone()) {
            return Err(format!(
                "[honeytokens] duplicate lure path `{}`",
                path.display()
            ));
        }
        plans.push(ResolvedLurePlan {
            spec: LureSpec {
                lure_id: custom.id.clone(),
                template: custom.template,
                canary_port,
                env_hint: custom.env_hint.clone().or_else(|| config.env_hint.clone()),
            },
            path,
            mode: custom.mode,
        });
    }
    Ok(plans)
}

fn build_peer_screener_entries(
    peers: &[PeerHoneytokenConfig],
    canary_port: Option<u16>,
    config: &HoneytokensConfig,
) -> Result<Vec<ScreenerEntry>, String> {
    let mut entries = Vec::new();
    for peer in peers {
        let mut fp_bytes = [0u8; 32];
        hex::decode_to_slice(peer.fingerprint_hex.trim(), &mut fp_bytes).map_err(|e| {
            format!(
                "[honeytokens.peers] invalid fingerprint_hex `{}`: {e}",
                peer.fingerprint_hex
            )
        })?;
        let peer_fp = Fingerprint::from_bytes(fp_bytes);
        let peer_seed = HostSeed::load_file(&peer.seed_path).map_err(|e| {
            format!(
                "[honeytokens.peers] loading peer seed {}: {e}",
                peer.seed_path.display()
            )
        })?;

        let mut specs: Vec<LureSpec> = Vec::new();
        if let Some(preset) = peer.preset {
            for (_, mut spec) in preset.expand(Path::new("/peer"), canary_port) {
                spec.env_hint.clone_from(&config.env_hint);
                specs.push(spec);
            }
        }
        for (id, tpl) in &peer.lure_ids {
            specs.push(LureSpec {
                lure_id: id.clone(),
                template: *tpl,
                canary_port,
                env_hint: config.env_hint.clone(),
            });
        }

        let max_ep = peer.max_epoch.clamp(1, 64);
        for spec in &specs {
            for epoch in 1..=max_ep {
                let lure = synthesize_lure(&peer_seed, spec, epoch).map_err(|e| {
                    format!("[honeytokens.peers] synthesizing `{}`: {e}", spec.lure_id)
                })?;
                for tok in lure.tokens {
                    entries.push(ScreenerEntry {
                        raw_token: tok.value,
                        host_fp: peer_fp,
                        lure_id: spec.lure_id.clone(),
                        token_label: tok.label.to_string(),
                        surface: tok.surface,
                        epoch,
                        lifecycle: TokenLifecycle::PeerHost,
                    });
                }
            }
        }
    }
    Ok(entries)
}

fn ensure_lure_dir(dir: &Path) -> Result<(), String> {
    if let Ok(sym) = fs::symlink_metadata(dir) {
        if sym.file_type().is_symlink() {
            return Err(format!(
                "refusing to use symlinked honeytoken directory {}",
                dir.display()
            ));
        }
        if sym.is_dir() {
            return Ok(());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(dir)
            .map_err(|e| format!("creating honeytoken directory {}: {e}", dir.display()))
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
            .map_err(|e| format!("creating honeytoken directory {}: {e}", dir.display()))
    }
}

fn verify_existing_file(path: &Path, expected_mode: u32) -> Option<(u64, u64, [u8; 32])> {
    let md = fs::symlink_metadata(path).ok()?;
    if md.file_type().is_symlink() || !md.is_file() {
        return None;
    }
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if (md.permissions().mode() & 0o777) != (expected_mode & 0o777) {
            return None;
        }
        (enrich::kernel_dev_from_stat_dev(md.dev()), md.ino())
    };
    #[cfg(not(unix))]
    let (dev, ino) = {
        let _ = expected_mode;
        bowery_platform::file_identity_for_path(path).unwrap_or((0, 0))
    };
    let sha = enrich::sha256_file(path).ok()?;
    Some((dev, ino, sha))
}

fn lookup_lure_by_known_path(guard: &ManagerState, path: &Path) -> Option<String> {
    if let Some(id) = guard.by_path.get(path) {
        return Some(id.clone());
    }
    let base = path.file_name()?;
    let cdir = path.parent().and_then(|p| fs::canonicalize(p).ok())?;
    guard.by_path.get(&cdir.join(base)).cloned()
}

fn lookup_lure_by_path_or_stat(guard: &ManagerState, path: &Path) -> Option<String> {
    if let Some(id) = lookup_lure_by_known_path(guard, path) {
        return Some(id);
    }
    if let Some(identity) = bowery_platform::file_identity_for_path(path)
        && identity != (0, 0)
        && let Some(id) = guard.by_inode.get(&identity)
    {
        return Some(id.clone());
    }
    None
}

fn open_flags_have_write_intent(flags: u32) -> bool {
    const O_ACCMODE: u32 = 0o3;
    const O_WRONLY: u32 = 0o1;
    const O_RDWR: u32 = 0o2;
    const O_CREAT: u32 = 0o100;
    const O_TRUNC: u32 = 0o1000;
    const O_APPEND: u32 = 0o2000;
    let acc = flags & O_ACCMODE;
    acc == O_WRONLY || acc == O_RDWR || (flags & (O_CREAT | O_TRUNC | O_APPEND) != 0)
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(bytes));
    out
}

/// Apply `±10%` uniform random jitter to `base` so fleet hosts never rotate
/// in lockstep.
fn jittered_interval(base: Duration) -> Duration {
    let base_ms = u64::try_from(base.as_millis()).unwrap_or(u64::MAX).max(100);
    let tenth = (base_ms / 10).max(1);
    let min_ms = base_ms.saturating_sub(tenth);
    let max_ms = base_ms.saturating_add(tenth);
    let chosen = rand::thread_rng().gen_range(min_ms..=max_ms);
    Duration::from_millis(chosen)
}

/// Deterministic backdated `SystemTime` (`3..=45` days prior to `now`) so
/// decoys blend organically into host directory listings.
fn organic_backdated_mtime(seed: &HostSeed, lure_id: &str, epoch: u64) -> SystemTime {
    let ep_bytes = epoch.to_be_bytes();
    let tag = hmac_sha256_parts(
        seed.as_bytes(),
        &[b"bowery/ht-mtime/v1\0", lure_id.as_bytes(), &ep_bytes],
    );
    let raw = u64::from_le_bytes([
        tag[0], tag[1], tag[2], tag[3], tag[4], tag[5], tag[6], tag[7],
    ]);
    let min_age = 3 * 86_400u64;
    let span = 42 * 86_400u64;
    let age_secs = min_age + (raw % span);
    SystemTime::now()
        .checked_sub(Duration::from_secs(age_secs))
        .unwrap_or(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
}
