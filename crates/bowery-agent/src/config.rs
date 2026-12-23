//! Agent configuration file.
//!
//! Loaded from a TOML file. Missing config files yield safe defaults; extra
//! unknown fields are rejected so typos don't silently no-op.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use bowery_analysis::RuleSeverity;
use bowery_events::FileOp;
use serde::{Deserialize, Serialize};

fn default_state_file(name: &str) -> PathBuf {
    Path::new(bowery_platform::default_agent_state_dir()).join(name)
}

fn default_identity_path() -> PathBuf {
    default_state_file("identity.key")
}

fn default_known_neighbors_path() -> PathBuf {
    default_state_file("known_neighbors.json")
}

fn default_baseline_path() -> PathBuf {
    default_state_file("baseline.db")
}
// Phase-8 hardening (H4): a 7-day default TOFU window meant any
// attacker on the chitchat UDP port had a week to race-publish a
// synthetic identity and get permanently pinned. 2 hours is short
// enough that bootstrap must be a deliberate operator activity but
// long enough that fleet-wide rolling restarts don't all need to
// happen within minutes.
const DEFAULT_BOOTSTRAP_WINDOW_HOURS: u64 = 2;
const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 30;
const DEFAULT_ROLE_PUBLISH_INTERVAL_SECS: u64 = 60;
const DEFAULT_LLM_INVOCATION_THRESHOLD: f32 = 0.7;
const DEFAULT_LLM_QUEUE_CAPACITY: usize = 32;
const DEFAULT_LLM_REQUEST_DEADLINE_SECS: u64 = 10;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub identity: IdentityConfig,
    #[serde(default)]
    pub known_neighbors: KnownNeighborsConfig,
    #[serde(default)]
    pub mesh: MeshConfig,
    #[serde(default)]
    pub whisper: WhisperConfig,
    #[serde(default)]
    pub heartbeat: HeartbeatConfig,
    #[serde(default)]
    pub baseline: BaselineConfig,
    #[serde(default)]
    pub role: RoleConfig,
    #[serde(default)]
    pub llm: LlmConfig,
    #[serde(default)]
    pub operators: OperatorsConfig,
    #[serde(default)]
    pub inbox: InboxConfig,
    #[serde(default)]
    pub alerts: AlertsConfig,
    #[serde(default)]
    pub bloom: BloomConfig,
    #[serde(default)]
    pub response: ResponseConfig,
    #[serde(default)]
    pub sql: SqlConfig,
    #[serde(default)]
    pub monitor: MonitorConfig,
    #[serde(default)]
    pub yara: YaraConfig,
    #[serde(default)]
    pub eventlog: EventLogConfig,
    #[serde(default)]
    pub detection: DetectionConfig,
    #[serde(default)]
    pub honeytokens: HoneytokensConfig,
    #[serde(default)]
    pub edge: EdgeConfig,
    #[serde(default)]
    pub bridge: BridgeConfig,
    #[serde(default)]
    pub location: LocationConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// Path to the agent's ML-DSA-65 identity key file (mode 0600).
    pub path: PathBuf,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            path: default_identity_path(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownNeighborsConfig {
    /// Path to the persistent TOFU pinning store (mode 0600).
    pub path: PathBuf,
    /// Window during which newly-discovered peers are auto-pinned. Recorded
    /// on disk so restarts don't reset it.
    #[serde(with = "humantime_serde", default = "default_bootstrap_window")]
    pub bootstrap_window: Duration,
    /// Hard cap on the number of pinned peers. Defends against
    /// chitchat-mesh-flood attacks that race-publish synthetic
    /// identities during the bootstrap window. Default 1024.
    #[serde(default = "default_max_pinned_peers")]
    pub max_pinned_peers: usize,
    /// How a peer earns a pin. See [`EnrollmentPolicy`].
    #[serde(default)]
    pub enrollment: EnrollmentPolicy,
    /// Path to this agent's own operator-signed membership grant
    /// (`bowery enroll grant` writes one). Published into the mesh KV so
    /// peers can verify it. Absent under `tofu`; required under `grant`
    /// or no peer will pin this agent.
    #[serde(default)]
    pub grant_path: Option<PathBuf>,
    /// File of operator-signed revocations — one base64 `Revocation`
    /// per line, exactly as `bowery trust revoke` emits. Every line is
    /// re-verified against the configured operator keys on load, so the
    /// file carries no authority of its own: editing it can remove a
    /// revocation but cannot manufacture one. Consulted on every pin,
    /// and revoked peers are evicted at startup.
    #[serde(default = "default_revocations_path")]
    pub revocations_path: PathBuf,
}

/// How a peer earns a pin.
///
/// `Tofu` is the historical behaviour and remains the default so that
/// upgrading an existing fleet doesn't partition it — but it is the
/// weaker mode, and deliberately so named that it reads as a choice
/// rather than an absence of one. Gossip is unauthenticated UDP, so
/// under `Tofu` "can reach port 9901 during the bootstrap window" *is*
/// the admission control.
///
/// `Grant` requires an operator-signed [`bowery_proto::MembershipGrant`]
/// naming the peer's own fingerprint and this cluster. Migration is
/// gradual: issue grants to every agent first, confirm via
/// `SELECT fingerprint_hex, grant_state FROM bowery_mesh_peers`, then
/// flip the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnrollmentPolicy {
    /// Pin any peer seen gossiping during the bootstrap window.
    #[default]
    Tofu,
    /// Pin only peers presenting a valid operator-signed grant.
    Grant,
}

fn default_revocations_path() -> PathBuf {
    default_state_file("revocations.b64")
}

impl Default for KnownNeighborsConfig {
    fn default() -> Self {
        Self {
            path: default_known_neighbors_path(),
            bootstrap_window: default_bootstrap_window(),
            max_pinned_peers: default_max_pinned_peers(),
            enrollment: EnrollmentPolicy::default(),
            grant_path: None,
            revocations_path: default_revocations_path(),
        }
    }
}

fn default_max_pinned_peers() -> usize {
    1024
}

fn default_bootstrap_window() -> Duration {
    Duration::from_secs(DEFAULT_BOOTSTRAP_WINDOW_HOURS * 3600)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshConfig {
    /// UDP socket the chitchat gossip server listens on. `0.0.0.0:9901` by default.
    #[serde(default = "default_mesh_listen_addr")]
    pub listen_addr: SocketAddr,
    /// Address other peers should use to reach us. Defaults to `listen_addr`.
    #[serde(default)]
    pub advertise_addr: Option<SocketAddr>,
    /// Seed nodes (`host:port`).
    #[serde(default)]
    pub seeds: Vec<String>,
    /// Cluster identifier; peers with mismatched cluster ids ignore each other.
    #[serde(default)]
    pub cluster_id: Option<String>,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_mesh_listen_addr(),
            advertise_addr: None,
            seeds: Vec::new(),
            cluster_id: None,
        }
    }
}

fn default_mesh_listen_addr() -> SocketAddr {
    "0.0.0.0:9901".parse().expect("static addr parses")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhisperConfig {
    /// UDP socket the QUIC server binds to. `0.0.0.0:9902` by default.
    #[serde(default = "default_whisper_bind_addr")]
    pub bind_addr: SocketAddr,
    /// Address gossiped to mesh peers as this node's whisper dial target
    /// (what a relay dials for fan-out). Defaults to the bound socket's
    /// `local_addr()` when unset — which is unroutable if `bind_addr` is a
    /// wildcard like `0.0.0.0:9902`. On a tailnet, bind the wildcard for
    /// boot robustness and set this to the node's routable `100.x:9902`.
    #[serde(default)]
    pub advertise_addr: Option<SocketAddr>,
    #[serde(default)]
    pub qa: WhisperQaConfig,
    #[serde(default)]
    pub corroboration: CorroborationConfig,
}

impl Default for WhisperConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_whisper_bind_addr(),
            advertise_addr: None,
            qa: WhisperQaConfig::default(),
            corroboration: CorroborationConfig::default(),
        }
    }
}

fn default_whisper_bind_addr() -> SocketAddr {
    "0.0.0.0:9902".parse().expect("static addr parses")
}

/// Phase-5 whisper Q&A tunables.
///
/// On a verdict whose suspicion meets or exceeds `threshold`, the agent
/// asks `fanout` of its most role-similar pinned peers whether they've
/// observed the same artifact, with a hard `timeout` per peer. Lowering
/// the threshold yields more queries (and more privacy spend); raising
/// the fanout yields more corroboration but slower aggregation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhisperQaConfig {
    /// Verdict suspicion at which we trigger a Q&A round. Defaults to
    /// `0.6`, which is high enough to be uncommon during steady state
    /// but low enough that something the LLM might want to weigh in on
    /// will also trigger neighborhood corroboration.
    #[serde(default = "default_whisper_qa_threshold")]
    pub threshold: f32,
    /// Number of peers to ask per round.
    #[serde(default = "default_whisper_qa_fanout")]
    pub fanout: usize,
    /// Per-peer ask timeout.
    #[serde(with = "humantime_serde", default = "default_whisper_qa_timeout")]
    pub timeout: Duration,
    /// Minimum cosine similarity for a peer to be considered. `0.0`
    /// means "anything not anti-correlated"; raise it for stricter
    /// neighborhood scoping.
    #[serde(default = "default_whisper_qa_min_similarity")]
    pub min_similarity: f32,
    /// How many peers must report **never seen it** for an alert to be
    /// confirmed by the neighbourhood.
    ///
    /// Polarity is deliberate and easy to get backwards: a peer that
    /// *has* seen the binary argues it's a normal fleet artifact, so
    /// confirmation is driven by peers that have NOT. Non-responders
    /// never count — silence isn't evidence. Set to 0 to disable
    /// confirmation entirely.
    #[serde(default = "default_whisper_qa_quorum")]
    pub quorum: usize,
    /// Ceiling on Q&A rounds in flight at once. Each round dials up to
    /// `fanout` peers, so an exec storm on a busy host would otherwise
    /// spawn unbounded concurrent rounds and turn one noisy machine into
    /// a mesh-wide amplifier. Rounds over the ceiling are shed, not
    /// queued — a late confirmation is worth less than a responsive
    /// agent, and the underlying alert is already delivered either way.
    #[serde(default = "default_whisper_qa_max_concurrent_rounds")]
    pub max_concurrent_rounds: usize,
    /// Distinct binaries this host must have observed before it will
    /// answer a peer's question with "never seen it".
    ///
    /// Below this, the honest answer is *"I have not observed enough to
    /// say"*, and the responder refuses instead. A refusal never counts
    /// toward a peer's quorum.
    ///
    /// This exists because of a live failure, not a hypothetical. Two
    /// agents were running with no working event source, so their
    /// baselines were empty, so they answered `seen_count: 0` to every
    /// question — and since a quorum of "never seen it" is exactly what
    /// confirms an alert, every alert on their neighbour was being
    /// confirmed unanimously by two hosts that had observed nothing.
    /// `/usr/bin/ssh` was a CONFIRMED anomaly.
    ///
    /// The default is low: any host with a working sensor passes it
    /// within a minute of boot, while a host with a broken one never
    /// does. Setting it to `0` restores the old behaviour and with it
    /// the bug.
    #[serde(default = "default_whisper_qa_min_baseline_binaries")]
    pub min_baseline_binaries: u64,
    /// How long this host's baseline must have been accumulating —
    /// measured from its oldest observation — before it will answer
    /// "never seen it".
    ///
    /// The count above is a floor against a just-booted agent; **this**
    /// is the bound that makes a "no" mean something. A host that has
    /// been watching for eighteen hours has run a few dozen binaries and
    /// truthfully reports "never seen it" about nearly everything its
    /// neighbours run — which is not evidence of rarity, it is evidence
    /// of youth. Observed live: two agents nineteen hours old
    /// quorum-confirmed `/usr/bin/pkexec`, `/usr/bin/nice` and
    /// `/usr/bin/flock` as anomalies, having genuinely never executed
    /// them.
    ///
    /// A peer below either bound refuses, and a refusal never counts
    /// toward a quorum. Set to `0` to disable the age bound.
    #[serde(
        with = "humantime_serde",
        default = "default_whisper_qa_min_baseline_age"
    )]
    pub min_baseline_age: Duration,
}

impl Default for WhisperQaConfig {
    fn default() -> Self {
        Self {
            threshold: default_whisper_qa_threshold(),
            fanout: default_whisper_qa_fanout(),
            timeout: default_whisper_qa_timeout(),
            min_similarity: default_whisper_qa_min_similarity(),
            quorum: default_whisper_qa_quorum(),
            max_concurrent_rounds: default_whisper_qa_max_concurrent_rounds(),
            min_baseline_binaries: default_whisper_qa_min_baseline_binaries(),
            min_baseline_age: default_whisper_qa_min_baseline_age(),
        }
    }
}

fn default_whisper_qa_threshold() -> f32 {
    0.6
}
fn default_whisper_qa_fanout() -> usize {
    5
}
fn default_whisper_qa_timeout() -> Duration {
    Duration::from_secs(5)
}
fn default_whisper_qa_min_similarity() -> f32 {
    0.0
}
/// Two independent neighbours that have never seen the binary. One is
/// too easy to satisfy on a small mesh; the default `fanout` of 5 makes
/// two reachable without demanding a large fleet.
const fn default_whisper_qa_max_concurrent_rounds() -> usize {
    4
}

fn default_whisper_qa_quorum() -> usize {
    2
}
/// A floor, not a maturity test — that is `min_baseline_age`'s job.
///
/// Raised from 16 after watching 16 fail in production: a host clears it
/// within a minute of boot, which is exactly when its opinion is worth
/// least. 64 still admits a genuinely small host (a Pi running one
/// service plateaus well above it) while excluding one that started this
/// afternoon.
const fn default_whisper_qa_min_baseline_binaries() -> u64 {
    64
}
/// Three days. Long enough that a host has seen its own daily and weekly
/// jobs run at least once, so "I have never executed that" reflects what
/// the host does rather than how recently it booted. Short enough that a
/// rebuilt node rejoins the quorum the same week.
fn default_whisper_qa_min_baseline_age() -> Duration {
    Duration::from_hours(72)
}

/// `[whisper.corroboration]` — asking the mesh to account for something
/// this host saw but cannot judge alone.
///
/// Generic by construction: these knobs govern the *round*, not any
/// particular detection. A new kind of suspicion registers a handler
/// and inherits all of them — the queue, the concurrency ceiling, the
/// dedup window, the timeout — rather than growing its own.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorroborationConfig {
    /// Run corroboration rounds at all.
    ///
    /// On by default. The rounds only fire for traffic between hosts
    /// that are already mesh peers, and the answer is the only way to
    /// see a whole class of lateral movement.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Per-peer deadline for one query.
    #[serde(with = "humantime_serde", default = "default_corroboration_timeout")]
    pub timeout: Duration,
    /// Claims buffered between the detection pipeline and the round
    /// engine. Over-full sheds rather than blocking: connect events
    /// arrive far faster than execs, and a detector that blocked here
    /// would stall the whole pipeline behind the mesh.
    #[serde(default = "default_corroboration_queue_capacity")]
    pub queue_capacity: usize,
    /// Ceiling on rounds in flight. Rounds over the ceiling are shed,
    /// not queued — a late answer is worth less than a responsive
    /// agent.
    #[serde(default = "default_corroboration_max_concurrent_rounds")]
    pub max_concurrent_rounds: usize,
    /// How long the same claim is remembered, so a repeat is not asked
    /// again.
    ///
    /// This is the knob that decides whether a port scan costs one mesh
    /// round or one per probe. Raising it is cheap; lowering it below a
    /// minute is asking for amplification.
    #[serde(
        with = "humantime_serde",
        default = "default_corroboration_dedup_window"
    )]
    pub dedup_window: Duration,
    /// Distinct claims remembered at once. Bounded so a flood of
    /// distinct sources can't grow the set without limit.
    #[serde(default = "default_corroboration_dedup_entries")]
    pub dedup_entries: usize,
    /// How far either side of the observation the peer is asked to
    /// search.
    ///
    /// This absorbs clock skew between two hosts, and it is deliberately
    /// generous: a window that is too *narrow* produces false denials —
    /// the peer really did make the connection, but its clock says
    /// otherwise — and a false denial is an accusation. Too *wide*
    /// produces false corroborations, which merely suppress an alert.
    /// Erring toward the harmless failure is the whole reason for the
    /// default. Capped by the responder at 10 minutes total regardless.
    #[serde(
        with = "humantime_serde",
        default = "default_corroboration_half_window"
    )]
    pub half_window: Duration,
    /// Suspicion stamped on an alert a round confirms.
    #[serde(default = "default_corroboration_suspicion")]
    pub suspicion: f32,
    /// Suspicion for a finding the neighbourhood **explains**.
    ///
    /// When peers report the same binary touching the same file, the
    /// behaviour is how this fleet is built rather than something one
    /// host is doing alone, and a superseding alert re-scores it here.
    /// Deliberately low but non-zero: the finding is downgraded, never
    /// deleted, because "every host does this" is also what a fleet-wide
    /// compromise looks like.
    #[serde(default = "default_explained_suspicion")]
    pub explained_suspicion: f32,
}

impl Default for CorroborationConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            timeout: default_corroboration_timeout(),
            queue_capacity: default_corroboration_queue_capacity(),
            max_concurrent_rounds: default_corroboration_max_concurrent_rounds(),
            dedup_window: default_corroboration_dedup_window(),
            dedup_entries: default_corroboration_dedup_entries(),
            half_window: default_corroboration_half_window(),
            suspicion: default_corroboration_suspicion(),
            explained_suspicion: default_explained_suspicion(),
        }
    }
}

fn default_corroboration_timeout() -> Duration {
    Duration::from_secs(5)
}
const fn default_corroboration_queue_capacity() -> usize {
    256
}
const fn default_corroboration_max_concurrent_rounds() -> usize {
    4
}
/// Five minutes. Long enough that a scan or a chatty client collapses to
/// one round, short enough that a connection recurring later in the day
/// is asked about again.
fn default_corroboration_dedup_window() -> Duration {
    Duration::from_mins(5)
}
const fn default_corroboration_dedup_entries() -> usize {
    4096
}
/// Five minutes either side, which is exactly the responder's 10-minute
/// cap. Matches the envelope's clock-skew tolerance, so two hosts that
/// can whisper to each other at all can correlate with each other.
fn default_corroboration_half_window() -> Duration {
    Duration::from_mins(5)
}
/// High. A peer denying a connection it is the recorded source of means
/// its agent is blind or the address was spoofed; neither is routine.
fn default_explained_suspicion() -> f32 {
    0.15
}
fn default_corroboration_suspicion() -> f32 {
    0.85
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineConfig {
    /// Path to the `SQLite` baseline database. The literal string `:memory:`
    /// keeps the baseline in RAM (useful for tests and ephemeral agents).
    pub path: PathBuf,
}

/// `[eventlog]` — the append-only local history the SQL surface queries.
///
/// On by default: an event log that ships disabled records nothing on
/// the day you need it, and the whole point is that history exists
/// *before* the investigation starts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventLogConfig {
    /// Record events at all. Turning this off keeps the SQL views
    /// registered (queries return zero rows) rather than making them
    /// vanish, so a query written against a recording host doesn't
    /// error out against a non-recording one.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Path to the `SQLite` event log. `:memory:` keeps it in RAM.
    #[serde(default = "default_eventlog_path")]
    pub path: PathBuf,
    /// Drop rows older than this. `0s` disables the age bound.
    #[serde(with = "humantime_serde", default = "default_eventlog_retention")]
    pub retention: Duration,
    /// Hard row ceiling, oldest-first. This is the bound that actually
    /// protects a small disk — age alone is unbounded in the bad case,
    /// since an exec storm can write more in an hour than a quiet week.
    ///
    /// At roughly 200 bytes/row, the 500k default is ~100 MB. Raise it
    /// on a server; on an SD-card-backed Pi, consider lowering it (and
    /// note that sustained recording is write wear regardless).
    #[serde(default = "default_eventlog_max_rows")]
    pub max_rows: u64,
    /// How often retention + WAL checkpointing run.
    ///
    /// This is not a query-lag window: the SQL surface reads
    /// un-checkpointed rows too, so events are queryable within
    /// milliseconds of being written. The interval only governs how
    /// promptly retention reclaims space and how large the WAL is
    /// allowed to grow.
    #[serde(with = "humantime_serde", default = "default_eventlog_maintenance")]
    pub maintenance_interval: Duration,
    /// In-flight buffer between the event pipeline and the disk writer.
    ///
    /// When full, events are *dropped* rather than blocking the
    /// pipeline — a stalled sensor is worse than a gap, and the drop
    /// count is exposed via `bowery_eventlog_status` so the gap is
    /// never silent.
    #[serde(default = "default_eventlog_queue")]
    pub queue_capacity: usize,
}

impl Default for EventLogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: default_eventlog_path(),
            retention: default_eventlog_retention(),
            max_rows: default_eventlog_max_rows(),
            maintenance_interval: default_eventlog_maintenance(),
            queue_capacity: default_eventlog_queue(),
        }
    }
}

const fn default_true() -> bool {
    true
}

fn default_eventlog_path() -> PathBuf {
    default_state_file("events.db")
}

const fn default_eventlog_retention() -> Duration {
    // `from_days` is not const-stable yet; hours is.
    Duration::from_hours(7 * 24)
}

const fn default_eventlog_max_rows() -> u64 {
    500_000
}

const fn default_eventlog_maintenance() -> Duration {
    Duration::from_mins(5)
}

const fn default_eventlog_queue() -> usize {
    4096
}

impl Default for BaselineConfig {
    fn default() -> Self {
        Self {
            path: default_baseline_path(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatConfig {
    /// Interval between heartbeat sweeps. 30s by default.
    #[serde(with = "humantime_serde", default = "default_heartbeat_interval")]
    pub interval: Duration,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self {
            interval: default_heartbeat_interval(),
        }
    }
}

fn default_heartbeat_interval() -> Duration {
    Duration::from_secs(DEFAULT_HEARTBEAT_INTERVAL_SECS)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    /// Interval at which the agent recomputes and publishes its role
    /// vector via the mesh KV. 60s by default.
    #[serde(with = "humantime_serde", default = "default_role_publish_interval")]
    pub publish_interval: Duration,
}

impl Default for RoleConfig {
    fn default() -> Self {
        Self {
            publish_interval: default_role_publish_interval(),
        }
    }
}

fn default_role_publish_interval() -> Duration {
    Duration::from_secs(DEFAULT_ROLE_PUBLISH_INTERVAL_SECS)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmConfig {
    /// Pre-filter suspicion above which the LLM is invoked. Below this,
    /// the analyzer's verdict is taken as final.
    #[serde(default = "default_llm_threshold")]
    pub invocation_threshold: f32,
    /// Maximum pending LLM requests. New requests beyond this drop the
    /// oldest pending one to keep the pipeline unblocked.
    #[serde(default = "default_llm_queue_capacity")]
    pub queue_capacity: usize,
    /// Per-request deadline. Requests slower than this are abandoned.
    #[serde(with = "humantime_serde", default = "default_llm_request_deadline")]
    pub request_deadline: Duration,
    /// Optional: switch from the default mock backend to a real local
    /// LLM. When set and the binary was built with `--features
    /// llm-llama-cpp`, the agent loads the configured GGUF
    /// (Qwen3.5-0.8B for edge / Qwen3.5-2B for servers) and runs
    /// inference via llama.cpp.
    #[serde(default)]
    pub llama_cpp: Option<LlamaCppConfigToml>,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            invocation_threshold: default_llm_threshold(),
            queue_capacity: default_llm_queue_capacity(),
            request_deadline: default_llm_request_deadline(),
            llama_cpp: None,
        }
    }
}

/// Mirror of `bowery_llm::LlamaCppConfig` shaped for TOML deserialisation.
/// Kept separate so the agent's config crate doesn't pull in the llama-cpp
/// build dep just to define this struct.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlamaCppConfigToml {
    /// Path to the GGUF model file (e.g. Qwen3.5-0.8B or Qwen3.5-2B).
    pub model_path: PathBuf,
    /// Context window in tokens.
    #[serde(default = "default_llama_n_ctx")]
    pub n_ctx: u32,
    /// CPU threads. 0 → llama.cpp default.
    #[serde(default)]
    pub n_threads: i32,
    /// GPU layers to offload (`0` = pure CPU). Defaults to `999` (all layers)
    /// when compiled with `llm-vulkan`, `llm-cuda`, or `llm-metal`, and `0`
    /// on CPU-only builds. Set `n_gpu_layers = 0` explicitly to force CPU.
    #[serde(default = "default_llama_n_gpu_layers")]
    pub n_gpu_layers: u32,
    /// Maximum tokens generated per request.
    #[serde(default = "default_llama_max_tokens")]
    pub max_tokens: usize,
    /// Sampling temperature.
    #[serde(default = "default_llama_temperature")]
    pub temperature: f32,
}

fn default_llama_n_ctx() -> u32 {
    4096
}
const fn default_llama_n_gpu_layers() -> u32 {
    bowery_llm::default_n_gpu_layers()
}
fn default_llama_max_tokens() -> usize {
    256
}
fn default_llama_temperature() -> f32 {
    0.2
}

fn default_llm_threshold() -> f32 {
    DEFAULT_LLM_INVOCATION_THRESHOLD
}

fn default_llm_queue_capacity() -> usize {
    DEFAULT_LLM_QUEUE_CAPACITY
}

fn default_llm_request_deadline() -> Duration {
    Duration::from_secs(DEFAULT_LLM_REQUEST_DEADLINE_SECS)
}

// ---------------------------------------------------------------------------
// Operator I/O — Phase 6a.
// ---------------------------------------------------------------------------

/// Trusted operator public keys. Each entry is a base64-encoded
/// 1,952-byte ML-DSA-65 verifying key (the same format `bowery key
/// fingerprint` prints alongside the fingerprint). The agent will
/// accept signed `Subscribe` envelopes from any of these keys; all
/// other senders are rejected, even if the connection's TLS cert
/// successfully completed (operators can ride the same accept loop
/// as peer agents thanks to `CompositeResolver`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorsConfig {
    /// Base64-encoded operator verifying keys.
    #[serde(default)]
    pub pubkeys_b64: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxConfig {
    /// Maximum number of buffered alerts. Older entries are evicted
    /// FIFO at capacity.
    #[serde(default = "default_inbox_capacity")]
    pub capacity: usize,
    /// Per-alert TTL in the inbox.
    #[serde(with = "humantime_serde", default = "default_inbox_retention")]
    pub retention: Duration,
}

impl Default for InboxConfig {
    fn default() -> Self {
        Self {
            capacity: default_inbox_capacity(),
            retention: default_inbox_retention(),
        }
    }
}

fn default_inbox_capacity() -> usize {
    crate::inbox::DEFAULT_CAPACITY
}
fn default_inbox_retention() -> Duration {
    crate::inbox::DEFAULT_RETENTION
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsConfig {
    /// Suspicion threshold (in `[0, 1]`) at which an LLM verdict is
    /// transcribed into an Alert and pushed to the operator inbox.
    /// Defaults to `0.7` — high enough that low-noise verdicts don't
    /// fill the inbox during steady state.
    #[serde(default = "default_alert_threshold")]
    pub threshold: f32,
    /// Where operator-signed alert silences are kept.
    ///
    /// Re-verified against `[operators]` on every load, because the file
    /// sits on a host root can edit — a silence believed merely because
    /// it was on disk would let an attacker write their own. An agent
    /// with no readable file here honours no silences and suppresses
    /// nothing, which is the right default for a feature whose whole
    /// effect is absence.
    #[serde(default = "default_silences_path")]
    pub silences_path: std::path::PathBuf,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            threshold: default_alert_threshold(),
            silences_path: default_silences_path(),
        }
    }
}

fn default_silences_path() -> std::path::PathBuf {
    default_state_file("silences.b64")
}

fn default_alert_threshold() -> f32 {
    0.7
}

/// Built-in behavioural detections that have knobs worth exposing.
///
/// Unlike [`MonitorConfig`], which is empty until an operator writes a
/// rule, everything here is **on by default** — these are detections the
/// agent should be running on a host nobody has configured. The keys
/// exist to tune sensitivity, and to switch a detection off on a host
/// where it is structurally noisy (a build box that runs `uname` in
/// every script, say).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
// Six independent on/off switches, one per detection. Clippy would
// prefer a bitflags-style type; an operator editing agent.toml would
// not, and this struct's whole job is to be a readable TOML block.
#[allow(clippy::struct_excessive_bools)]
pub struct DetectionConfig {
    /// Alert when a process reaches uid 0 from a non-root parent without
    /// going through a packaged, unmodified setuid helper.
    #[serde(default = "default_true")]
    pub uid_transitions: bool,
    /// Alert when one parent runs several *different* reconnaissance
    /// commands in quick succession.
    #[serde(default = "default_true")]
    pub discovery_bursts: bool,
    /// How long a recon command stays counted against its parent.
    #[serde(with = "humantime_serde", default = "default_discovery_window")]
    pub discovery_window: Duration,
    /// How many *distinct* recon commands within the window constitute a
    /// burst. Distinct is the operative word: a script running `id` in a
    /// loop is not reconnaissance, and never trips this no matter how
    /// many times it runs.
    ///
    /// Five is deliberately above what an interactive human typically
    /// runs in a minute while still well under what an enumeration
    /// script does in seconds.
    #[serde(default = "default_discovery_threshold")]
    pub discovery_threshold: usize,
    /// Alert when a command switches a host defence off wholesale —
    /// flushing the firewall, stopping the audit daemon, putting `SELinux`
    /// into permissive mode.
    ///
    /// Deliberately only the wholesale acts: adding or removing one
    /// firewall rule is what Docker, libvirt and fail2ban do all day.
    /// See [`bowery_analysis::defense`].
    #[serde(default = "default_true")]
    pub defense_tampering: bool,
    /// Report one process writing many files, across many directories,
    /// that share an extension normal software does not produce.
    ///
    /// Volume alone is deliberately not the signal — that fires on every
    /// build, unpack and backup. See [`bowery_analysis::mass_write`].
    #[serde(default = "default_true")]
    pub mass_writes: bool,
    /// Window a mass-write burst is measured over.
    #[serde(with = "humantime_serde", default = "default_mass_write_window")]
    pub mass_write_window: Duration,
    /// Distinct files, and distinct directories, needed before the
    /// extension test is even applied.
    #[serde(default = "default_mass_write_min_files")]
    pub mass_write_min_files: usize,
    #[serde(default = "default_mass_write_min_dirs")]
    pub mass_write_min_dirs: usize,
    /// Report a process calling home on a timer to a destination this
    /// host has not known for long.
    ///
    /// Periodicity alone is not the signal — see
    /// [`bowery_analysis::beacon`].
    #[serde(default = "default_true")]
    pub beacons: bool,
    /// How long a destination must have been known before its
    /// regularity stops being interesting.
    ///
    /// This is what excludes NTP and the package mirror without naming
    /// them. On a freshly installed agent every destination is new, so
    /// beacons are effectively suppressed until the baseline has this
    /// much history — the same standing requirement peers have before
    /// they may vote.
    #[serde(default = "default_beacon_min_novelty_hours")]
    pub beacon_min_novelty_hours: u64,
    /// Report a peer that stops gossiping while other peers remain
    /// visible.
    ///
    /// A host cannot report its own death; its neighbours can. Every
    /// other detection is void on an agent that is not running, and
    /// stopping it is the first thing an attacker who finds it does.
    #[serde(default = "default_true")]
    pub peer_liveness: bool,
    /// How long a peer may be missing before it is a finding.
    ///
    /// Sits on top of chitchat's own failure detector, and is sized to
    /// cover the two ordinary reasons a healthy peer disappears: a
    /// reboot and an agent upgrade.
    #[serde(with = "humantime_serde", default = "default_peer_grace")]
    pub peer_grace: Duration,
    /// How long an identical file finding — same rule, same path, same
    /// reader binary — is folded into one alert.
    ///
    /// A repeat is **counted, not discarded**: the next report states
    /// how many occurrences it stands for, because "sshd read a host
    /// key" and "sshd read a host key 4,000 times in the last hour" are
    /// different events and the second is the interesting one.
    ///
    /// Set to zero to report every occurrence, which is what the agent
    /// did before — and which produced 61 near-identical alerts in 24
    /// minutes on a three-host fleet.
    #[serde(with = "humantime_serde", default = "default_repeat_window")]
    pub repeat_window: Duration,
    /// Periodically publish signed self-attestations (binary/BPF digests,
    /// probe counts, event/audit chain tips) and issue active nonce-bound
    /// challenges to pinned peers to catch running-but-tampered agents.
    #[serde(default = "default_true")]
    pub peer_attestation: bool,
    /// Run a bounded Linux boot-time sweep over `/etc/systemd/system`,
    /// `/etc/cron.d`, and executable/temp directories for suspicious units
    /// and unowned set-id binaries planted before the agent started.
    #[serde(default = "default_true")]
    pub startup_sweep: bool,
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            defense_tampering: true,
            uid_transitions: true,
            discovery_bursts: true,
            discovery_window: default_discovery_window(),
            discovery_threshold: default_discovery_threshold(),
            repeat_window: default_repeat_window(),
            beacons: true,
            beacon_min_novelty_hours: default_beacon_min_novelty_hours(),
            peer_liveness: true,
            peer_grace: default_peer_grace(),
            mass_writes: true,
            mass_write_window: default_mass_write_window(),
            mass_write_min_files: default_mass_write_min_files(),
            mass_write_min_dirs: default_mass_write_min_dirs(),
            peer_attestation: true,
            startup_sweep: true,
        }
    }
}

fn default_discovery_window() -> Duration {
    Duration::from_mins(1)
}
fn default_discovery_threshold() -> usize {
    5
}
fn default_mass_write_window() -> Duration {
    Duration::from_mins(1)
}
fn default_mass_write_min_files() -> usize {
    50
}
fn default_mass_write_min_dirs() -> usize {
    5
}
fn default_beacon_min_novelty_hours() -> u64 {
    72
}
fn default_peer_grace() -> Duration {
    crate::peer_watchdog::DEFAULT_GRACE
}
fn default_repeat_window() -> Duration {
    Duration::from_hours(1)
}

/// Operator-configurable monitoring: watch specific files (via userspace
/// inotify) and add operator-defined process detections to the analyzer.
/// Both lists default empty — the feature is off until the operator adds
/// rules. Query the effective rules over SQL via `bowery_monitor_rules`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonitorConfig {
    /// File-integrity rules: a change to `path` matching any of `ops` emits
    /// an alert. Always alerts on match (an operator watch is explicit).
    #[serde(default)]
    pub file_rules: Vec<FileRule>,
    /// Process-detection rules layered onto the analyzer's built-in rules;
    /// they contribute to the exec suspicion score (so `[alerts] threshold`
    /// applies via their severity, like the built-ins).
    #[serde(default)]
    pub process_rules: Vec<ProcessRule>,
}

/// One watched-file rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRule {
    /// Stable id used in the alert rationale. Derived from `path` if omitted.
    #[serde(default)]
    pub id: Option<String>,
    /// Absolute path to watch (a specific file — not a glob or directory).
    pub path: PathBuf,
    /// Which change classes fire. Default: modify/attrib/delete/move.
    #[serde(default = "default_file_ops")]
    pub ops: Vec<FileOp>,
    /// Severity carried on the emitted alert. Default `high`.
    #[serde(default = "default_monitor_severity")]
    pub severity: RuleSeverity,
}

/// One operator process-detection rule. Every matcher that is set must hit
/// (AND); an all-empty rule is rejected at load so it can't match everything.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessRule {
    /// Stable id used in the rule-hit rationale. Derived if omitted.
    #[serde(default)]
    pub id: Option<String>,
    /// `exe_path` starts with this prefix (e.g. `/usr/bin/nc`).
    #[serde(default)]
    pub exe_prefix: Option<String>,
    /// `task->comm` equals this exactly (kernel truncates comm to 15 bytes).
    #[serde(default)]
    pub comm: Option<String>,
    /// Any argv element contains this substring.
    #[serde(default)]
    pub arg_substr: Option<String>,
    /// Severity → suspicion weight (high=0.9, medium=0.6, …). Default `high`.
    #[serde(default = "default_monitor_severity")]
    pub severity: RuleSeverity,
}

/// Operator-distributed YARA rules: where they're stored and the caps that
/// bound how much an operator (or a compromised relay replaying a push) can
/// make an agent hold and scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct YaraConfig {
    /// Directory holding distributed rules + their index. Written 0600.
    #[serde(default = "default_yara_path")]
    pub path: PathBuf,
    /// Maximum rules retained. A push beyond this is refused rather than
    /// silently evicting detection content an operator is relying on.
    #[serde(default = "default_yara_max_rules")]
    pub max_rules: usize,
    /// Per-rule byte cap. Must stay well under the 128 KiB transport frame
    /// cap, since the rule travels inside a signed operator command.
    #[serde(default = "default_yara_max_rule_bytes")]
    pub max_rule_bytes: usize,
    /// Hard cap on hops a `fanout` push may traverse, applied even if an
    /// operator asks for more — the structural bound on mesh amplification.
    #[serde(default = "default_yara_max_ttl")]
    pub max_ttl: u32,
    /// Concurrent scan jobs. Scanning is CPU-heavy and runs on the blocking
    /// pool; this keeps a fleet-wide push from pinning every core.
    #[serde(default = "default_yara_max_concurrent_scans")]
    pub max_concurrent_scans: usize,
    /// Per-file size cap when scanning; larger files are skipped and noted
    /// in the report's `errors`.
    #[serde(default = "default_yara_max_file_bytes")]
    pub max_file_bytes: u64,
    /// Maximum files visited per scan target.
    #[serde(default = "default_yara_max_files_per_scan")]
    pub max_files_per_scan: usize,
    /// Maximum directory recursion depth per scan target.
    #[serde(default = "default_yara_max_depth")]
    pub max_depth: usize,
}

impl Default for YaraConfig {
    fn default() -> Self {
        Self {
            path: default_yara_path(),
            max_rules: default_yara_max_rules(),
            max_rule_bytes: default_yara_max_rule_bytes(),
            max_ttl: default_yara_max_ttl(),
            max_concurrent_scans: default_yara_max_concurrent_scans(),
            max_file_bytes: default_yara_max_file_bytes(),
            max_files_per_scan: default_yara_max_files_per_scan(),
            max_depth: default_yara_max_depth(),
        }
    }
}

fn default_yara_path() -> PathBuf {
    default_state_file("yara")
}

fn default_yara_max_rules() -> usize {
    256
}

/// 48 KiB — comfortably inside the 128 KiB frame cap once the envelope
/// signature, operator authorization, and proto framing are accounted for.
fn default_yara_max_rule_bytes() -> usize {
    48 * 1024
}

fn default_yara_max_ttl() -> u32 {
    8
}

fn default_yara_max_concurrent_scans() -> usize {
    2
}

fn default_yara_max_file_bytes() -> u64 {
    64 * 1024 * 1024
}

fn default_yara_max_files_per_scan() -> usize {
    20_000
}

fn default_yara_max_depth() -> usize {
    16
}

fn default_file_ops() -> Vec<FileOp> {
    vec![FileOp::Modify, FileOp::Attrib, FileOp::Delete, FileOp::Move]
}

fn default_monitor_severity() -> RuleSeverity {
    RuleSeverity::High
}

/// Phase-5 bloom-advert publisher tunables.
///
/// Each agent periodically gossips a bloom filter of its local tier-1
/// fingerprints via the mesh KV. Receivers compare epoch counters and
/// keep only the highest-epoch advert per peer; the rest are
/// discarded.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BloomConfig {
    /// How often to recompute and re-publish the local advert.
    /// Default 60s — same cadence as role-vector publication.
    #[serde(with = "humantime_serde", default = "default_bloom_publish_interval")]
    pub publish_interval: Duration,
    /// Filter size in bits. Must be a multiple of 8 and within
    /// `bowery_whisper::fingerprint::MAX_BIT_COUNT`. Defaults to
    /// 65 536 bits (8 KiB on the wire), tuned for ~1 % FP rate at
    /// ~6 800 inserted items.
    #[serde(default = "default_bloom_bit_count")]
    pub bit_count: usize,
    /// Number of hash positions per insert (k). Tuned alongside
    /// `bit_count` for the same target FP rate. Defaults to 6.
    #[serde(default = "default_bloom_k")]
    pub k: u8,
}

impl Default for BloomConfig {
    fn default() -> Self {
        Self {
            publish_interval: default_bloom_publish_interval(),
            bit_count: default_bloom_bit_count(),
            k: default_bloom_k(),
        }
    }
}

fn default_bloom_publish_interval() -> Duration {
    Duration::from_mins(1)
}

/// Phase-7 response-engine config.
///
/// `engine` selects the executor implementation:
/// - `"noop"` (default) — observe-only. Records every action request
///   as `Suppressed { reason }` and never touches the host. The right
///   default for any newly-rolled host until the operator has
///   validated the LLM's `suggested_actions` quality.
/// - `"process-kill"` — uses `pidfd_open(2)` + `pidfd_send_signal(2)`
///   after `/proc/<pid>/stat` + `/proc/<pid>/exe` verification. On a
///   permitted `KillProcess` action, sends `SIGKILL` to the target
///   pid. The agent process needs `CAP_KILL` (root) to signal
///   processes it doesn't own.
///
/// `policy_path` points at a TOML policy file. When unset, the
/// agent uses `ResponsePolicy::default()` (deny-all) — i.e. even the
/// `process-kill` engine never actually signals anyone until an
/// operator has spelled out which action ids are permitted.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseConfig {
    #[serde(default)]
    pub policy_path: Option<PathBuf>,
    #[serde(default)]
    pub engine: ResponseEngineKind,
    /// Whether the engine may actually touch the host.
    ///
    /// Separate from `engine`, and deliberately so. `engine` says *how*
    /// a host would be acted on; this says *whether*. Conflating them
    /// meant the only way to find out what enforcement would do was to
    /// turn it on, so the honest choice was between running blind and
    /// running armed — and most operators sensibly choose blind
    /// forever.
    ///
    /// Defaults to [`ResponseMode::Off`]. Arming a host is an explicit
    /// act, and an upgrade must never perform it on an operator's
    /// behalf.
    #[serde(default)]
    pub mode: ResponseMode,
    /// Phase-7 slice 4: signed audit-envelope log. When set, every
    /// `execute(&action)` call produces an ML-DSA-65-signed
    /// [`AuditEnvelope`](bowery_response::AuditEnvelope) appended to
    /// this newline-delimited JSON file. When unset, the agent uses
    /// the [`NoopSink`](bowery_response::NoopSink) and emits no
    /// audit log.
    #[serde(default)]
    pub audit_log_path: Option<PathBuf>,
    /// Mesh-wide herd immunity: when a whisper Q&A round reaches quorum with
    /// signed unseen witnesses, broadcast a [`bowery_proto::HerdBlock`] so
    /// peers can enforce against the same artifact without a console round trip.
    #[serde(default)]
    pub herd_immunity: HerdImmunityConfig,
}

/// Configuration for peer-to-peer herd immunity (`[response.herd_immunity]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HerdImmunityConfig {
    /// Disabled by default: arming fleet-wide automated blocking is an
    /// explicit operator choice.
    #[serde(default)]
    pub enabled: bool,
    /// Distinct pinned witness signatures required before activating a
    /// `HerdBlock` (must also satisfy the originator's signature).
    #[serde(default = "default_herd_min_quorum")]
    pub min_quorum: usize,
    /// Maximum TTL accepted for an incoming `HerdBlock` (seconds are clamped).
    #[serde(with = "humantime_serde", default = "default_herd_max_ttl")]
    pub max_ttl: Duration,
    /// Local safety veto: reject a herd block if this host's own baseline
    /// has already executed the artifact at least this many times.
    #[serde(default = "default_herd_local_veto_seen")]
    pub local_veto_seen_count: u64,
    /// Maximum multi-hop propagation TTL for `HerdBlock` messages.
    #[serde(default = "default_herd_max_hops")]
    pub max_hops: u32,
}

impl Default for HerdImmunityConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_quorum: default_herd_min_quorum(),
            max_ttl: default_herd_max_ttl(),
            local_veto_seen_count: default_herd_local_veto_seen(),
            max_hops: default_herd_max_hops(),
        }
    }
}

fn default_herd_min_quorum() -> usize {
    2
}

fn default_herd_max_ttl() -> Duration {
    Duration::from_mins(30)
}

fn default_herd_local_veto_seen() -> u64 {
    5
}

fn default_herd_max_hops() -> u32 {
    3
}

/// Phase-9: native SQL surface tunables. All fields
/// default-friendly so an existing `agent.toml` without a
/// `[sql]` block keeps working.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlConfig {
    /// SECURITY-AUDIT-PHASE9 F-8: when `true`, the `processes`
    /// table populates the `cmdline` column with the full argv.
    /// argv routinely contains DB connection strings, API
    /// tokens passed via `--token=…`, secrets, and `$HOME`
    /// paths — exposing it across a fan-out leaks credentials
    /// to operators authorised on the relay but not the peer.
    /// Default `false`.
    #[serde(default)]
    pub expose_cmdline: bool,
    /// SECURITY-AUDIT-PHASE9 F-13: maximum number of operator
    /// queries that may run concurrently per agent. Each query
    /// builds a fresh in-memory `SQLite` + registers all 13+ tables;
    /// concurrent operators scale that linearly. The semaphore
    /// holds back queries past the cap until earlier ones drain.
    /// Default `4`.
    #[serde(default = "default_max_concurrent_queries")]
    pub max_concurrent_queries: usize,
    /// Hard ceiling on per-query wall-clock timeout. The
    /// operator's requested timeout is clamped to
    /// `min(operator_request, max_timeout)`; defends against a
    /// compromised operator key hanging the host with a
    /// deliberately long-running query. Default `30s`.
    #[serde(with = "humantime_serde", default = "default_sql_max_timeout")]
    pub max_timeout: Duration,
}

impl Default for SqlConfig {
    fn default() -> Self {
        Self {
            expose_cmdline: false,
            max_concurrent_queries: default_max_concurrent_queries(),
            max_timeout: default_sql_max_timeout(),
        }
    }
}

fn default_max_concurrent_queries() -> usize {
    4
}

fn default_sql_max_timeout() -> Duration {
    Duration::from_secs(30)
}

/// Whether the response engine may change the host.
///
/// Separate from which engine is configured, and deliberately so:
/// `engine` says *how* a host would be acted on, this says *whether*.
/// Collapsing them meant the only way to learn what enforcement would do
/// was to turn it on, so the real choice was between running blind and
/// running armed — and most operators sensibly choose blind forever.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ResponseMode {
    /// Nothing is decided and nothing is done. The default; arming a
    /// host is an explicit act and an upgrade must never do it for you.
    #[default]
    Off,
    /// Every gate runs and only the final effect is skipped. The audit
    /// log records what arming this host *would* have done, against
    /// this host's real traffic.
    ///
    /// Recorded as `would_execute`, never `suppressed` — those are
    /// opposite facts, and reading an approved action as a policy
    /// refusal is exactly what would make a dry run worse than useless.
    DryRun,
    /// Armed. The engine acts.
    Enforce,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ResponseEngineKind {
    /// Observe-only. Never executes.
    #[default]
    Noop,
    /// `SIGKILL` via `pidfd_open(2)` + `pidfd_send_signal(2)`. Real enforcement. Requires `CAP_KILL`.
    ProcessKill,
    /// BPF-LSM `bprm_check_security` + `socket_connect` hooks.
    /// Implements `block_exec`, `block_exec_by_inode`, `block_connect`,
    /// and `quarantine_host` on Linux.
    BpfLsm,
    /// Combined Linux enforcement engine: `process-kill` + `bpf-lsm`
    /// (kill, exec blocking, and network isolation together).
    Full,
}
fn default_bloom_bit_count() -> usize {
    bowery_whisper::fingerprint::DEFAULT_BIT_COUNT
}
fn default_bloom_k() -> u8 {
    bowery_whisper::fingerprint::DEFAULT_K
}

// ---------------------------------------------------------------------------
// Honeytokens (`[honeytokens]`)
// ---------------------------------------------------------------------------

/// Neutral operational path: avoids both the agent's private state directory
/// (`0700` / protected NTFS DACL) and giveaway `"bowery"` / `"honeytoken"`
/// path tokens that tip off reasoning LLM attackers.
#[cfg(windows)]
const DEFAULT_HONEYTOKEN_LURES_DIR: &str = r"C:\ProgramData\Runtime";
#[cfg(not(windows))]
const DEFAULT_HONEYTOKEN_LURES_DIR: &str = "/var/opt/runtime";
const DEFAULT_HONEYTOKEN_FILE_MODE: u32 = 0o644;

/// Containment posture when a deployed honeytoken lure is read, replayed in
/// `argv`, or dialled on the local canary port.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HoneytokenResponseMode {
    /// Default: allow the decoy read to succeed so the active refusal string
    /// poisons the reader's buffer/transcript, emit a `1.0` alert, and rotate
    /// if `rotate_on_hit = true`. Does **not** kill the offending process.
    #[default]
    PoisonAndAlert,
    /// Allow the decoy read to succeed (poisoning the reader's transcript),
    /// emit a `1.0` alert, AND immediately `pidfd` `SIGKILL` the offending
    /// process with a signed `AuditEnvelope`.
    PoisonAndKill,
    /// On BPF-LSM hosts (`lsm/file_open`), synchronously deny `openat` with
    /// `-EACCES` so zero decoy bytes are read, emit a `1.0` alert, AND
    /// immediately `pidfd` `SIGKILL` the offending process with a signed
    /// `AuditEnvelope` (degrades gracefully to `pidfd` `SIGKILL` + alert on
    /// non-LSM kernels).
    DenyAndKill,
}

impl HoneytokenResponseMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PoisonAndAlert => "poison-and-alert",
            Self::PoisonAndKill => "poison-and-kill",
            Self::DenyAndKill => "deny-and-kill",
        }
    }

    #[must_use]
    pub const fn kills_process(self) -> bool {
        matches!(self, Self::PoisonAndKill | Self::DenyAndKill)
    }

    #[must_use]
    pub const fn denies_kernel_open(self) -> bool {
        matches!(self, Self::DenyAndKill)
    }
}

/// `[honeytokens]` — cryptographic decoy credentials, periodic rotation, and
/// kernel/exec/canary tripwires.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoneytokensConfig {
    /// Opt-in: deploy and watch honeytoken lures on this host.
    #[serde(default)]
    pub enabled: bool,
    /// Path to this host's `0600` 256-bit `HostSeed` file (auto-generated on
    /// first start if absent, or provisioned offline from `OrgMasterSeed`).
    #[serde(default = "default_honeytoken_seed_path")]
    pub seed_path: PathBuf,
    /// Base directory for preset lures and relative `lures[].path` entries.
    #[serde(default = "default_honeytoken_lures_dir")]
    pub lures_dir: PathBuf,
    /// Optional built-in lure bundle (`"breadcrumb"`, `"workstation"`, `"server"`).
    #[serde(default)]
    pub preset: Option<bowery_honeytokens::HoneytokenPreset>,
    /// Containment mode on honeytoken hit. Defaults to `"poison-and-alert"`.
    #[serde(default)]
    pub response: HoneytokenResponseMode,
    /// Base rotation cadence (`±10%` per-host jitter applied automatically).
    #[serde(
        with = "humantime_serde",
        default = "default_honeytoken_rotation_interval"
    )]
    pub rotation_interval: Duration,
    /// Overlap grace window keeping `epoch - 1` active in the DFA screener.
    #[serde(
        with = "humantime_serde",
        default = "default_honeytoken_rotation_grace"
    )]
    pub rotation_grace: Duration,
    /// Retention window keeping tripped/burned tokens on watchlist for replay detection.
    #[serde(
        with = "humantime_serde",
        default = "default_honeytoken_burned_retention"
    )]
    pub burned_retention: Duration,
    /// Immediately rotate a lure to `epoch + 1` once tripped.
    #[serde(default = "default_true")]
    pub rotate_on_hit: bool,
    /// Optional loopback TCP canary service (`127.0.0.1:<port>`), referenced in
    /// `.env`, `kubeconfig`, `.pgpass`, and SSH lures.
    #[serde(default)]
    pub canary_listen_addr: Option<SocketAddr>,
    /// Narrative environment hint embedded in decoys (e.g. `"prod-us-east"`).
    #[serde(default)]
    pub env_hint: Option<String>,
    /// Explicit custom lure placements (combined with `preset` if both are set).
    #[serde(default)]
    pub lures: Vec<HoneytokenLureConfig>,
    /// Optional peer host lure descriptors so this host's 5-encoding DFA can
    /// detect lateral-movement credential replay (`honeytoken.fleet_replay`).
    #[serde(default)]
    pub peers: Vec<PeerHoneytokenConfig>,
}

impl Default for HoneytokensConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            seed_path: default_honeytoken_seed_path(),
            lures_dir: default_honeytoken_lures_dir(),
            preset: None,
            response: HoneytokenResponseMode::PoisonAndAlert,
            rotation_interval: default_honeytoken_rotation_interval(),
            rotation_grace: default_honeytoken_rotation_grace(),
            burned_retention: default_honeytoken_burned_retention(),
            rotate_on_hit: true,
            canary_listen_addr: None,
            env_hint: None,
            lures: Vec::new(),
            peers: Vec::new(),
        }
    }
}

/// One explicit decoy file placement under `[[honeytokens.lures]]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoneytokenLureConfig {
    pub id: String,
    pub path: PathBuf,
    pub template: bowery_honeytokens::LureTemplate,
    /// Unix file permissions (default `0o644` so unprivileged local processes
    /// and coding agents can read the decoy and ingest the refusal token).
    #[serde(default = "default_honeytoken_file_mode")]
    pub mode: u32,
    #[serde(default)]
    pub env_hint: Option<String>,
}

/// Optional peer host seed entry under `[[honeytokens.peers]]` enabling
/// deterministic `honeytoken.fleet_replay` detection across hosts without
/// storing `org_master_seed`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerHoneytokenConfig {
    pub fingerprint_hex: String,
    /// Path to a `0600` hex file holding the peer's derived `HostSeed`.
    pub seed_path: PathBuf,
    #[serde(default)]
    pub preset: Option<bowery_honeytokens::HoneytokenPreset>,
    #[serde(default)]
    pub lure_ids: Vec<(String, bowery_honeytokens::LureTemplate)>,
    /// Epoch window (`1..=max_epoch`, default `8`) pre-indexed for peer replay.
    #[serde(default = "default_peer_max_epoch")]
    pub max_epoch: u64,
}

fn default_honeytoken_seed_path() -> PathBuf {
    default_state_file("honeytoken.seed")
}

fn default_honeytoken_lures_dir() -> PathBuf {
    PathBuf::from(DEFAULT_HONEYTOKEN_LURES_DIR)
}

const fn default_honeytoken_file_mode() -> u32 {
    DEFAULT_HONEYTOKEN_FILE_MODE
}

const fn default_honeytoken_rotation_interval() -> Duration {
    Duration::from_hours(24)
}

const fn default_honeytoken_rotation_grace() -> Duration {
    Duration::from_hours(2)
}

const fn default_honeytoken_burned_retention() -> Duration {
    Duration::from_hours(24)
}

const fn default_peer_max_epoch() -> u64 {
    8
}

impl Config {
    /// Load the config file (`O_NOFOLLOW`), refusing symlinks and tightening
    /// group/world-accessible permissions to `0600` so unprivileged processes
    /// and local coding agents cannot enumerate watch rules or honeytoken paths.
    /// If the file does not exist, returns defaults.
    pub fn load(path: &Path) -> Result<Self> {
        use std::io::Read as _;

        match fs::symlink_metadata(path) {
            Ok(sym) if sym.file_type().is_symlink() => {
                anyhow::bail!(
                    "refusing to load symlinked agent config at {}",
                    path.display()
                );
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
        }

        let mut file = match bowery_platform::open_nofollow_read(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
        };

        if let Err(reason) = bowery_platform::verify_private_file(path, false) {
            tracing::warn!(
                path = %path.display(),
                reason = ?reason,
                "agent config allows non-owner access (exposes watch rules and honeytoken paths); tightening permissions"
            );
            if let Err(e) = bowery_platform::touch_private_file(path) {
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "could not tighten agent config permissions"
                );
            }
        }

        let mut contents = String::new();
        file.read_to_string(&mut contents)
            .with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&contents).with_context(|| format!("parsing {}", path.display()))
    }
}

/// Untrusted edge-host diode mode (`[edge]`).
///
/// When `enabled = true`, the agent binds **no** `chitchat` UDP gossip socket
/// (`9901`) and **no** inbound QUIC server (`9902`). Instead, it opens a
/// client-only QUIC connection to `dropbox_addr` (`UDP/443`) using an
/// operator-signed `EdgeIngress` grant and streams ML-KEM-768-sealed,
/// forward-ratcheted batches of alerts, whisper candidates, and high-signal
/// `bowery-eventlog` events.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub dropbox_addr: Option<SocketAddr>,
    #[serde(default)]
    pub dropbox_fp: Option<String>,
    #[serde(default)]
    pub dropbox_pubkey_b64: Option<String>,
    /// Path to the base64 `GrantRole::EdgeIngress` `MembershipGrant`.
    #[serde(default)]
    pub grant_path: Option<PathBuf>,
    /// 64-hex fingerprint of the target trusted bridge.
    #[serde(default)]
    pub bridge_fp: Option<String>,
    /// Base64 static ML-KEM-768 [`bowery_crypto::SealPublicKey`] of the bridge.
    #[serde(default)]
    pub bridge_seal_pubkey_b64: Option<String>,
    /// TLS SNI sent on outbound `UDP/443` QUIC connections.
    #[serde(default = "default_edge_sni")]
    pub sni: String,
    /// Micro-batch linger ceiling for routine high-signal events (`Alert`s and
    /// critical events flush immediately in `0ms`).
    #[serde(with = "humantime_serde", default = "default_edge_flush_interval")]
    pub flush_interval: Duration,
    #[serde(default = "default_edge_max_batch_events")]
    pub max_batch_events: usize,
    #[serde(default = "default_edge_queue_capacity")]
    pub queue_capacity: usize,
    /// Event kinds mirrored off-host into the bridge's `edge-logs/<fp>.db`.
    #[serde(default = "default_edge_stream_kinds")]
    pub stream_kinds: Vec<String>,
    /// Opt-in single-target reverse SQL over the existing outbound connection.
    /// Off by default (`0` inbound QUIC stream credit).
    #[serde(default)]
    pub allow_reverse_sql: bool,
}

impl Default for EdgeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dropbox_addr: None,
            dropbox_fp: None,
            dropbox_pubkey_b64: None,
            grant_path: None,
            bridge_fp: None,
            bridge_seal_pubkey_b64: None,
            sni: default_edge_sni(),
            flush_interval: default_edge_flush_interval(),
            max_batch_events: default_edge_max_batch_events(),
            queue_capacity: default_edge_queue_capacity(),
            stream_kinds: default_edge_stream_kinds(),
            allow_reverse_sql: false,
        }
    }
}

fn default_edge_sni() -> String {
    "bowery.local".to_string()
}

fn default_edge_flush_interval() -> Duration {
    Duration::from_millis(250)
}

fn default_edge_max_batch_events() -> usize {
    64
}

fn default_edge_queue_capacity() -> usize {
    4096
}

fn default_edge_stream_kinds() -> Vec<String> {
    vec![
        "exec".to_string(),
        "connect".to_string(),
        "file_access".to_string(),
        "file_change".to_string(),
        "module_load".to_string(),
        "ptrace".to_string(),
    ]
}

/// Trusted mesh bridge puller (`[bridge]`).
///
/// Dials `dropbox_addr` outbound from inside the protected network, drains
/// ML-KEM-768-sealed `EdgeBatch`es, verifies operator `EdgeIngress` grants plus
/// per-host hash/ratchet chains, mirrors high-signal events into
/// `edge_logs_dir/<edge_fp>.db`, and executes proxy `whisper_qa` rounds against
/// the trusted mesh on the edge host's behalf.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub dropbox_addr: Option<SocketAddr>,
    #[serde(default)]
    pub dropbox_fp: Option<String>,
    #[serde(default)]
    pub dropbox_pubkey_b64: Option<String>,
    #[serde(default = "default_bridge_seal_key_path")]
    pub seal_key_path: PathBuf,
    #[serde(default = "default_bridge_edge_logs_dir")]
    pub edge_logs_dir: PathBuf,
    #[serde(with = "humantime_serde", default = "default_bridge_poll_interval")]
    pub poll_interval: Duration,
    #[serde(default = "default_bridge_drain_batch_size")]
    pub drain_batch_size: u32,
    #[serde(default = "default_bridge_per_edge_inbox_capacity")]
    pub per_edge_inbox_capacity: usize,
    /// Optional explicit ML-DSA-65 verifying keys for edge hosts (in addition to
    /// operator-signed `EdgeIngress` grants verified end-to-end).
    #[serde(default)]
    pub edge_pubkeys_b64: Vec<String>,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dropbox_addr: None,
            dropbox_fp: None,
            dropbox_pubkey_b64: None,
            seal_key_path: default_bridge_seal_key_path(),
            edge_logs_dir: default_bridge_edge_logs_dir(),
            poll_interval: default_bridge_poll_interval(),
            drain_batch_size: default_bridge_drain_batch_size(),
            per_edge_inbox_capacity: default_bridge_per_edge_inbox_capacity(),
            edge_pubkeys_b64: Vec::new(),
        }
    }
}

fn default_bridge_seal_key_path() -> PathBuf {
    default_state_file("bridge-seal.key")
}

fn default_bridge_edge_logs_dir() -> PathBuf {
    default_state_file("edge-logs")
}

fn default_bridge_poll_interval() -> Duration {
    Duration::from_millis(500)
}

fn default_bridge_drain_batch_size() -> u32 {
    128
}

fn default_bridge_per_edge_inbox_capacity() -> usize {
    1024
}

/// How the agent discovers its own geographic location for advertising
/// in gossip (`KEY_LOCATION`) and exposing in `bowery_location`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocationMode {
    /// Zero third-party internet calls (default): explicit config
    /// override -> Tailscale local DERP region -> link-local cloud
    /// IMDS -> system timezone.
    #[default]
    Local,
    /// Opt-in external HTTPS IP geolocation (cached on disk): explicit
    /// config override -> link-local cloud IMDS -> HTTPS IP-geo ->
    /// Tailscale DERP region -> system timezone.
    Auto,
    /// Disable discovery and do not advertise a location.
    Off,
}

/// Self-location discovery and gossip advertisement (`[location]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocationConfig {
    /// Discovery posture (`"local"`, `"auto"`, or `"off"`).
    #[serde(default)]
    pub mode: LocationMode,
    /// Explicit latitude override (requires `lon`). Never rounded.
    #[serde(default)]
    pub lat: Option<f64>,
    /// Explicit longitude override (requires `lat`). Never rounded.
    #[serde(default)]
    pub lon: Option<f64>,
    /// Optional human-readable label override (e.g. `"Miami, US"`).
    #[serde(default)]
    pub label: Option<String>,
    /// HTTPS endpoint used only when `mode = "auto"`.
    #[serde(default = "default_location_geoip_url")]
    pub geoip_url: String,
    /// Disk cache path for IP-geo responses (`mode = "auto"`).
    #[serde(default = "default_location_cache_path")]
    pub cache_path: PathBuf,
    /// Cache TTL for IP-geo responses.
    #[serde(with = "humantime_serde", default = "default_location_cache_ttl")]
    pub cache_ttl: Duration,
    /// How often to re-check dynamic location sources.
    #[serde(
        with = "humantime_serde",
        default = "default_location_refresh_interval"
    )]
    pub refresh_interval: Duration,
    /// Rounding step in degrees applied to auto-discovered coordinates
    /// (`0.1` ≈ 11 km city-level granularity). Set to `0.0` to disable.
    #[serde(default = "default_location_round_degrees")]
    pub round_degrees: f64,
}

impl Default for LocationConfig {
    fn default() -> Self {
        Self {
            mode: LocationMode::default(),
            lat: None,
            lon: None,
            label: None,
            geoip_url: default_location_geoip_url(),
            cache_path: default_location_cache_path(),
            cache_ttl: default_location_cache_ttl(),
            refresh_interval: default_location_refresh_interval(),
            round_degrees: default_location_round_degrees(),
        }
    }
}

impl LocationConfig {
    /// Validate coordinate overrides, rounding step, and IP-geo URL.
    ///
    /// # Errors
    /// Returns a human-readable message describing the first invalid field.
    pub fn validate(&self) -> std::result::Result<(), String> {
        match (self.lat, self.lon) {
            (Some(_), None) | (None, Some(_)) => {
                return Err("[location] requires both lat and lon when overriding coords".into());
            }
            (Some(lat), Some(lon)) => {
                if !lat.is_finite() || !(-90.0..=90.0).contains(&lat) {
                    return Err(format!("[location] lat must be in [-90, 90], got {lat}"));
                }
                if !lon.is_finite() || !(-180.0..=180.0).contains(&lon) {
                    return Err(format!("[location] lon must be in [-180, 180], got {lon}"));
                }
            }
            (None, None) => {}
        }
        if !self.round_degrees.is_finite() || !(0.0..=10.0).contains(&self.round_degrees) {
            return Err(format!(
                "[location] round_degrees must be in [0, 10], got {}",
                self.round_degrees
            ));
        }
        if self.mode == LocationMode::Auto && self.lat.is_none() {
            let url = self.geoip_url.trim();
            let allowed = url.starts_with("https://")
                || url.starts_with("http://127.0.0.1")
                || url.starts_with("http://localhost");
            if !allowed {
                return Err(format!(
                    "[location] geoip_url must use https:// (got {url:?})"
                ));
            }
        }
        Ok(())
    }
}

fn default_location_geoip_url() -> String {
    "https://ipinfo.io/json".to_string()
}

fn default_location_cache_path() -> PathBuf {
    default_state_file("location_cache.json")
}

fn default_location_cache_ttl() -> Duration {
    Duration::from_hours(24)
}

fn default_location_refresh_interval() -> Duration {
    Duration::from_hours(6)
}

fn default_location_round_degrees() -> f64 {
    0.1
}

// Tiny inline `humantime_serde` shim — accepts strings like "30s" or "7d".
mod humantime_serde {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S>(d: &Duration, ser: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if d.subsec_millis() == 0 {
            ser.serialize_str(&format!("{}s", d.as_secs()))
        } else {
            ser.serialize_str(&format!("{}ms", d.as_millis()))
        }
    }

    pub(super) fn deserialize<'de, D>(de: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(de)?;
        parse_duration(&s).map_err(serde::de::Error::custom)
    }

    fn parse_duration(s: &str) -> Result<Duration, String> {
        let s = s.trim();
        if s.is_empty() {
            return Err("empty duration".into());
        }
        if let Some(num) = s.strip_suffix("ms") {
            let n: u64 = num
                .parse()
                .map_err(|e| format!("invalid duration `{s}`: {e}"))?;
            return Ok(Duration::from_millis(n));
        }
        let (num, suffix) = s.split_at(s.len() - 1);
        let n: u64 = num
            .parse()
            .map_err(|e| format!("invalid duration `{s}`: {e}"))?;
        let secs = match suffix {
            "s" => n,
            "m" => n * 60,
            "h" => n * 3600,
            "d" => n * 86_400,
            other => return Err(format!("unknown duration suffix `{other}` in `{s}`")),
        };
        Ok(Duration::from_secs(secs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_when_file_absent() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::load(&dir.path().join("missing.toml")).unwrap();
        assert_eq!(cfg.identity.path, default_identity_path());
        assert_eq!(cfg.known_neighbors.path, default_known_neighbors_path());
        assert_eq!(
            cfg.heartbeat.interval,
            Duration::from_secs(DEFAULT_HEARTBEAT_INTERVAL_SECS)
        );
    }

    /// The `[whisper.corroboration]` block exactly as `INSTALL.md`
    /// documents it.
    ///
    /// `deny_unknown_fields` means a key that drifts from the docs isn't
    /// ignored — it refuses to start the agent. An operator who copies
    /// the documented block has to get a running agent out of it.
    #[test]
    fn parses_the_documented_corroboration_block() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        fs::write(
            &path,
            r#"
[whisper.corroboration]
enabled        = true
timeout        = "5s"
half_window    = "5m"
dedup_window   = "5m"
dedup_entries  = 4096
queue_capacity = 256
max_concurrent_rounds = 4
suspicion      = 0.85
"#,
        )
        .unwrap();
        let cfg = Config::load(&path).expect("the documented block must parse");
        let c = &cfg.whisper.corroboration;
        assert!(c.enabled);
        assert_eq!(c.timeout, Duration::from_secs(5));
        assert_eq!(c.half_window, Duration::from_mins(5));
        assert_eq!(c.dedup_window, Duration::from_mins(5));
        assert_eq!(c.max_concurrent_rounds, 4);
    }

    #[test]
    fn corroboration_defaults_are_on_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::load(&dir.path().join("missing.toml")).unwrap();
        let c = &cfg.whisper.corroboration;
        assert!(c.enabled, "shipping this off means it never runs");
        // The half-window must fit inside the responder's clamp, or the
        // asker would routinely ask for more than it can get and the
        // difference would show up as unexplained false denials.
        let half_ms = u64::try_from(c.half_window.as_millis()).unwrap();
        assert!(
            half_ms * 2 <= crate::corroboration::net_inbound::MAX_WINDOW_MS,
            "default window {half_ms}ms either side exceeds the responder's clamp"
        );
        assert!(c.queue_capacity > 0 && c.max_concurrent_rounds > 0);
    }

    /// The `[detection]` block exactly as `INSTALL.md` documents it.
    ///
    /// Same reason as the corroboration block above: `deny_unknown_fields`
    /// turns a key that drifts from the docs into a refusal to start.
    #[test]
    fn parses_the_documented_detection_block() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        fs::write(
            &path,
            r#"
[detection]
defense_tampering   = true
uid_transitions     = true
discovery_bursts    = true
discovery_window    = "1m"
discovery_threshold = 5
"#,
        )
        .unwrap();
        let cfg = Config::load(&path).expect("the documented block must parse");
        assert!(cfg.detection.uid_transitions);
        assert!(cfg.detection.discovery_bursts);
        assert_eq!(cfg.detection.discovery_window, Duration::from_mins(1));
        assert_eq!(cfg.detection.discovery_threshold, 5);
    }

    #[test]
    fn detections_are_on_for_a_host_nobody_configured() {
        // These are not operator rules like `[monitor]`; they are what
        // the agent should be doing out of the box. A default of off
        // would mean every host silently ships without them.
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::load(&dir.path().join("missing.toml")).unwrap();
        assert!(cfg.detection.uid_transitions);
        assert!(cfg.detection.discovery_bursts);
        assert!(cfg.detection.discovery_threshold >= 2);
    }

    /// Arming a host must be an explicit act. An upgrade that silently
    /// started killing processes because a default changed is the
    /// failure this pins.
    #[test]
    fn response_is_off_unless_an_operator_says_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::load(&dir.path().join("missing.toml")).unwrap();
        assert_eq!(cfg.response.mode, ResponseMode::Off);
        // And the historical switch still defaults to observe-only, so
        // neither knob alone can arm anything.
        assert_eq!(cfg.response.engine, ResponseEngineKind::Noop);
    }

    /// The `[response]` block exactly as `INSTALL.md` documents it.
    #[test]
    fn parses_the_documented_response_block() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        fs::write(
            &path,
            r#"
[response]
mode   = "dry-run"
engine = "process-kill"
"#,
        )
        .unwrap();
        let cfg = Config::load(&path).expect("the documented block must parse");
        assert_eq!(cfg.response.mode, ResponseMode::DryRun);
        assert_eq!(cfg.response.engine, ResponseEngineKind::ProcessKill);
    }

    /// `mode` and `engine` answer different questions — *whether* and
    /// *how* — so choosing a real engine must not by itself arm the
    /// host.
    #[test]
    fn naming_an_engine_does_not_arm_the_host() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        fs::write(&path, "[response]\nengine = \"process-kill\"\n").unwrap();
        let cfg = Config::load(&path).expect("parses");
        assert_eq!(cfg.response.engine, ResponseEngineKind::ProcessKill);
        assert_eq!(
            cfg.response.mode,
            ResponseMode::Off,
            "an engine choice alone must never arm enforcement"
        );
    }

    #[test]
    fn parses_bootstrap_window_human_string() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        fs::write(
            &path,
            r#"
[identity]
path = "/tmp/id"

[known_neighbors]
path = "/tmp/kn"
bootstrap_window = "7d"

[heartbeat]
interval = "5s"
"#,
        )
        .unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(
            cfg.known_neighbors.bootstrap_window,
            Duration::from_hours(7 * 24)
        );
        assert_eq!(cfg.heartbeat.interval, Duration::from_secs(5));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        fs::write(&path, "nonsense = 1\n").unwrap();
        assert!(Config::load(&path).is_err());
    }

    #[test]
    fn honeytokens_defaults_to_disabled_and_poison_and_alert() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::load(&dir.path().join("missing.toml")).unwrap();
        assert!(!cfg.honeytokens.enabled);
        assert_eq!(
            cfg.honeytokens.lures_dir,
            PathBuf::from(DEFAULT_HONEYTOKEN_LURES_DIR),
            "default lures_dir must avoid private agent dir and giveaway path names"
        );
        assert_eq!(
            cfg.honeytokens.response,
            HoneytokenResponseMode::PoisonAndAlert,
            "default response MUST alert and poison without killing"
        );
        assert!(cfg.honeytokens.rotate_on_hit);
        assert_eq!(cfg.honeytokens.rotation_interval, Duration::from_hours(24));
        assert_eq!(cfg.honeytokens.rotation_grace, Duration::from_hours(2));
    }

    #[test]
    fn parses_documented_honeytokens_block_and_all_three_response_modes() {
        let dir = tempfile::tempdir().unwrap();
        for (mode_str, expected) in [
            ("poison-and-alert", HoneytokenResponseMode::PoisonAndAlert),
            ("poison-and-kill", HoneytokenResponseMode::PoisonAndKill),
            ("deny-and-kill", HoneytokenResponseMode::DenyAndKill),
        ] {
            let path = dir.path().join(format!("ht-{mode_str}.toml"));
            fs::write(
                &path,
                format!(
                    r#"
[honeytokens]
enabled            = true
seed_path          = "/var/lib/bowery/honeytoken.seed"
lures_dir          = "/var/opt/runtime"
preset             = "workstation"
response           = "{mode_str}"
rotation_interval  = "12h"
rotation_grace     = "1h"
burned_retention   = "24h"
rotate_on_hit      = true
canary_listen_addr = "127.0.0.1:15432"
env_hint           = "prod-us-east"

[[honeytokens.lures]]
id       = "extra-aws"
path     = "/opt/app/.aws/credentials"
template = "aws-credentials"
"#
                ),
            )
            .unwrap();
            let cfg = Config::load(&path).expect("documented honeytokens block must parse");
            assert!(cfg.honeytokens.enabled);
            assert_eq!(cfg.honeytokens.response, expected);
            assert_eq!(
                cfg.honeytokens.preset,
                Some(bowery_honeytokens::HoneytokenPreset::Workstation)
            );
            assert_eq!(cfg.honeytokens.lures.len(), 1);
            assert_eq!(cfg.honeytokens.lures[0].mode, 0o644);
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_load_tightens_world_readable_mode_to_0600_and_refuses_symlinks() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        fs::write(&path, "[heartbeat]\ninterval = \"15s\"\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        let cfg = Config::load(&path).expect("loads and tightens");
        assert_eq!(cfg.heartbeat.interval, Duration::from_secs(15));
        let mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "Config::load must tighten 0644 -> 0600");

        let link = dir.path().join("agent-link.toml");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            Config::load(&link).is_err(),
            "Config::load must refuse symlinked config files"
        );
    }

    #[test]
    fn example_agent_toml_parses_cleanly() {
        let raw = include_str!("../../../deploy/agent.toml.example");
        let parsed: Config =
            toml::from_str(raw).expect("deploy/agent.toml.example must match Config schema");
        assert_eq!(parsed.response.mode, ResponseMode::Off);
    }

    #[test]
    fn windows_example_agent_toml_parses_cleanly() {
        let raw = include_str!("../../../deploy/windows/agent.toml.example");
        let parsed: Config = toml::from_str(raw)
            .expect("deploy/windows/agent.toml.example must match Config schema");
        assert_eq!(parsed.response.mode, ResponseMode::Off);
    }
}
