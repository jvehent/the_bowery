//! Phase 3–7 detection pipeline: the path from a kernel event to an
//! alert.
//!
//! Split out of `agent.rs`, which had grown to 5,168 lines across five
//! unrelated concerns. This is one of them: everything that happens
//! *after* an event arrives and *before* it reaches the inbox.
//!
//! # Why a context struct
//!
//! Every detection added over the last stretch needed one or two more
//! pieces of shared state — a tracker, a config field, a counter — and
//! each one was threaded by hand through four signatures. `spawn` took
//! **27 parameters** and `process_event` **25**, both under
//! `#[allow(clippy::too_many_arguments)]`, and adding a detection meant
//! editing four parameter lists and six call sites in the right order.
//!
//! That was not merely ugly. Three separate bugs in one session came
//! from it: a parameter bound twice in the same signature, a value
//! passed at the wrong position, and a field constructed after the line
//! that used it. The compiler caught all three, but only because the
//! types happened to differ; two `Arc<...>` of different inner types in
//! the wrong order would have compiled.
//!
//! `PipelineContext` holds it once. Adding a detection is now a field
//! and a use, not a transcription exercise.

use std::sync::Arc;
use std::time::Duration;

use bowery_analysis::{AlertSuppressor, Analyzer, DiscoveryTracker, Episode, MassWriteTracker};
use bowery_baseline::Baseline;
use bowery_crypto::Fingerprint;
use bowery_events::{Event, ProcessExec, enrich};
use bowery_llm::{AnalysisContext, Submitter};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::agent::{
    AgentEvent, leading_rule_id, leading_rule_message, parent_privilege_helper, sha_to_hex,
};
use crate::config::{CorroborationConfig, DetectionConfig};
use crate::detection_stats::DetectionStats;
use crate::eventlog_writer::EventLogHandle;
use crate::inbox::AlertInbox;
use crate::inbox::current_unix_ms;
use crate::monitor::MonitorRules;
use crate::proc_table::ProcTable;
use crate::whisper_qa::WhisperQaTrigger;

/// Everything the pipeline needs, assembled once at startup.
///
/// Cloneable because each task holds its own handle; every field is
/// already an `Arc` or a small `Copy`/config value, so a clone is cheap.
#[derive(Clone)]
pub(crate) struct PipelineContext {
    // -- stores and engines -------------------------------------------
    pub baseline: Arc<Baseline>,
    /// Keeps per-hash enrichment (the binary descriptor) to once per
    /// hash per TTL rather than once per exec.
    pub described: Arc<crate::seen::RecentlySeen>,
    pub analyzer: Arc<Analyzer>,
    pub packages: Arc<bowery_analysis::provenance::ProvenanceCache>,
    pub eventlog: Option<EventLogHandle>,
    /// The queryable log, distinct from the write handle above: the
    /// handle records asynchronously, this reads.
    pub eventlog_store: Option<Arc<bowery_eventlog::EventLog>>,

    // -- operator-facing ----------------------------------------------
    pub inbox: Arc<AlertInbox>,
    pub monitor_rules: Arc<MonitorRules>,
    pub originator_fp: Fingerprint,
    pub backend_label: String,
    pub alert_threshold: f32,
    pub events_tx: broadcast::Sender<AgentEvent>,

    // -- LLM + mesh ---------------------------------------------------
    pub llm_submitter: Submitter,
    pub llm_threshold: f32,
    pub role_summary: Arc<std::sync::RwLock<String>>,
    pub bundler: Arc<crate::bundler::AlertBundler>,
    pub whisper_threshold: f32,
    pub whisper_qa_tx: mpsc::Sender<WhisperQaTrigger>,
    pub claims: Option<crate::corroboration::ClaimSink>,
    pub corroboration: CorroborationConfig,

    // -- detection state ----------------------------------------------
    pub detection: DetectionConfig,
    pub detections: Arc<DetectionStats>,
    pub discovery: Arc<DiscoveryTracker>,
    pub suppressor: Arc<AlertSuppressor>,
    pub suppress_window: Duration,
    pub procs: Arc<ProcTable>,
    pub mass_writes: Option<Arc<MassWriteTracker>>,
    pub beacons: Option<Arc<bowery_analysis::BeaconTracker>>,
    pub honeytokens: Option<Arc<crate::honeytokens::HoneytokenManager>>,
    pub edge_tap: Option<crate::edge::EdgeEventTap>,
    pub herd_store: Option<crate::herd::HerdBlockStore>,
    pub response_engine: Option<Arc<dyn bowery_response::ResponseEngine>>,
    pub audit_sink: Option<Arc<dyn bowery_response::AuditSink>>,
    pub identity: Option<Arc<bowery_crypto::Identity>>,
}

impl std::fmt::Debug for PipelineContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineContext")
            .field("backend_label", &self.backend_label)
            .field("alert_threshold", &self.alert_threshold)
            .finish_non_exhaustive()
    }
}

/// Drive both event sources until shutdown.
pub(crate) fn spawn(
    ctx: PipelineContext,
    mut events: mpsc::Receiver<Event>,
    mut file_events: mpsc::Receiver<Event>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        // Each source can end independently, and a closed channel returns
        // `None` on every poll — which would spin the select. Track both and
        // disable the drained branch; exit only when BOTH are done. Notably
        // a dead kernel event source (e.g. the BPF source exiting) must not
        // take operator file monitoring down with it, and vice versa.
        let mut events_open = true;
        let mut file_events_open = true;
        loop {
            if !events_open && !file_events_open {
                break;
            }
            tokio::select! {
                event = events.recv(), if events_open => {
                    let Some(event) = event else { events_open = false; continue };
                    process_event(&ctx, event).await;
                }
                // Operator-configured file watches (inotify) fan in here.
                file_event = file_events.recv(), if file_events_open => {
                    match file_event {
                        Some(event) => {
                            process_event(&ctx, event).await;
                        }
                        None => file_events_open = false,
                    }
                }
                _ = shutdown_rx.changed() => break,
            }
        }
    })
}

async fn process_event(ctx: &PipelineContext, mut event: Event) {
    // Mandatory DLP scrubbing + inode path resolution BEFORE persisting to
    // `EventLog` so `bowery_events` never stores raw/encoded honeytoken secrets
    // and `lsm/file_open` hits record the real decoy filesystem path.
    let mut exec_token_hits: Vec<bowery_honeytokens::TokenHit> = Vec::new();
    let mut matched_ht_open: Option<crate::honeytokens::MatchedLureOpen> = None;

    if let Some(ht) = ctx.honeytokens.as_ref() {
        match &mut event {
            Event::ProcessExec(exec) if !ht.is_self_process(exec.pid) => {
                let (scrubbed, hits) = ht.screener().scan_and_redact_args(&exec.args);
                if !hits.is_empty() {
                    exec.args = scrubbed;
                    exec_token_hits = hits;
                }
            }
            Event::FileOpen(open) => {
                matched_ht_open = ht.match_file_open(open);
                if let Some(((dev, ino), _)) = open.honeytoken_inode()
                    && let Some(resolved) = ht.resolve_inode_path(dev, ino)
                {
                    open.path = resolved;
                }
            }
            _ => {}
        }
    }

    // Record first, analyse second. Every event goes to the log
    // regardless of whether anything downstream scores it — the whole
    // value of a history is that it contains the things nobody thought
    // were interesting at the time. This is also the only consumer of
    // ProcessExit / NetworkConnect / FileOpen, which the ctx.analyzer
    // pipeline still has no scoring path for.
    if let Some(log) = ctx.eventlog.as_ref() {
        log.record(event.clone());
    }
    if let Some(edge_tap) = ctx.edge_tap.as_ref() {
        edge_tap.record_event(&event);
    }

    // Remember pid → exe *before* dispatching, so a file access by a
    // process that has already exited can still name its binary. Done
    // here rather than by querying the event log because the log is
    // written through an mpsc drained by a writer task: the exec row is
    // usually not committed yet when the file-open for the same pid
    // arrives, and the lookup would lose exactly the short-lived
    // processes it exists to catch.
    match &event {
        Event::ProcessExec(e) => {
            if let Some(exe) = e.exe_path.as_deref() {
                ctx.procs.record(e.pid, exe, e.ts);
            }
        }
        // Recorded and not otherwise processed: a fork is not an
        // observation about behaviour, it is the only record that a pid
        // which never execs came from one that did.
        Event::Fork(e) => {
            ctx.procs.record_fork(e.parent_pid, e.child_pid, e.ts);
        }
        // Close the pid-reuse window as soon as the kernel tells us,
        // rather than waiting out the TTL.
        Event::ProcessExit(e) => {
            ctx.procs.forget(e.pid, e.ts);
            if let Some(m) = ctx.mass_writes.as_ref() {
                m.forget(e.pid);
            }
        }
        _ => {}
    }

    // ProcessExec drives the full ctx.analyzer pipeline; FileChange is the
    // operator-configured file-integrity signal. The rest are recorded
    // above and carry no scoring path yet.
    match event {
        Event::ProcessExec(exec) => {
            process_exec(ctx, exec, exec_token_hits).await;
        }
        Event::FileChange(change) => {
            process_file_change(ctx, change).await;
        }
        Event::ModuleLoad(m) => process_module_load(ctx, &m).await,
        Event::Ptrace(t) => process_ptrace(ctx, &t).await,
        Event::NetworkConnect(conn) => {
            process_network_connect(ctx, &conn).await;
        }
        Event::FileOpen(open) => {
            process_file_open(ctx, &open, matched_ht_open).await;
        }
        Event::FileMut(fmut) => {
            process_file_mut(ctx, &fmut).await;
        }
        // Both are recorded above and have no analyzer path. A fork is
        // attribution for something that execs later, not an
        // observation about behaviour; an exit is history.
        Event::ProcessExit(_) | Event::Fork(_) => {}
    }
}

/// Handle a connection event: fold outbound into the destination
/// ctx.baseline, and raise a ctx.corroboration claim for inbound.
///
/// The two directions carry different information and get different
/// treatment, which is the point of measuring direction at all.
///
/// **Outbound** is the local half of a fleet-wide rarity signal. On its
/// own, "this host has never contacted this endpoint" is weak — every
/// legitimate first connection looks the same. It becomes strong when
/// the same question is asked across the mesh, because an endpoint *no
/// host in the fleet* has ever contacted is the shape of C2, exfil, or
/// lateral movement to somewhere new.
///
/// **Inbound** is somebody else's choice, and this host cannot judge
/// it. It never touches the destination ctx.baseline — a host that gets
/// scanned would otherwise accumulate hundreds of "destinations" it
/// never contacted, and every one of them would then look normal
/// fleet-wide. Instead it becomes a claim: the host it came from is
/// asked whether it made the connection, and a denial is the finding.
/// One process took control of another.
///
/// The kernel probe already filtered to the requests that write to or
/// seize a process, so what remains is a judgement about *who* is doing
/// it. `ptrace` is how debuggers work and a host that never runs one is
/// not a host anyone develops on — so a packaged debugger at a path this
/// rule names is exempt, on the same two-condition footing as the
/// credential readers.
///
/// What the agent remembers about a parent pid's binary.
///
/// Two sources, in order: the exec we watched for that pid, and — for a
/// pid that never exec'd at all — the exec of whatever forked it.
///
/// The second is the `sudo` shape. `sudo` forks before its child execs
/// and the fork inherits an image without exec-ing, so the intermediate
/// pid appears in no exec event and `/proc` has nothing left once it
/// exits.
///
/// A free function over the table so it can be tested. Asserting
/// through `process_exec` is not reachable: the rule needs a readable
/// parent uid before it consults this, and a pid `/proc` cannot answer
/// for has no readable uid either — so the condition cannot be built on
/// a live system. That is the same reason it cannot be observed on the
/// fleet, where the only producer is a deploy that restarts the agent
/// between the fork and the exec.
pub(crate) fn remembered_parent_exe(
    procs: &ProcTable,
    ppid: u32,
    ts: std::time::SystemTime,
) -> Option<std::path::PathBuf> {
    procs.exe_at(ppid, ts).or_else(|| {
        let origin = procs.forked_from(ppid, ts)?;
        procs.exe_at(origin, ts)
    })
}

/// Did this pid become root by exec'ing a set-id helper in place?
///
/// `Some` only when the previous exec of this same pid was a packaged,
/// unmodified set-id-root binary — the `pkexec` shape. `None` means
/// "this does not apply", leaving the parent check to answer, and never
/// "this is suspicious": an unknown previous exec is not evidence.
async fn self_exec_privilege_helper(
    ctx: &PipelineContext,
    exec: &bowery_events::ProcessExec,
) -> Option<crate::agent::HelperCheck> {
    let previous = ctx.procs.previous_exe(exec.pid, exec.ts)?;
    let (setuid, _) = bowery_analysis::provenance::setid_bits(&previous)?;
    if !setuid {
        return None;
    }
    let packages = ctx.packages.clone();
    tokio::task::spawn_blocking(move || {
        let shown = previous.display().to_string();
        let sha = bowery_events::enrich::sha256_file(&previous).ok()?;
        let provenance = packages.classify(&previous, &sha);
        bowery_analysis::provenance::is_privilege_helper(true, provenance)
            .then_some(crate::agent::HelperCheck::SelfExecHelper { exe: shown })
    })
    .await
    .ok()
    .flatten()
}

/// What this host can say about the binary it just recorded.
///
/// Deliberately cheap: a `stat`, a map lookup, and two compile-time
/// constants. Anything requiring a file parse belongs in a later slice
/// — this runs inside the exec path, and the descriptor exists to make
/// cross-host comparison possible, not to make exec slower.
fn describe_binary(
    exec: &bowery_events::ProcessExec,
    ctx: &PipelineContext,
) -> bowery_baseline::BinaryDescriptor {
    let path = exec.exe_path.as_ref();
    bowery_baseline::BinaryDescriptor {
        exe_path: path.map(|p| p.display().to_string()),
        size_bytes: path
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len()),
        pkg: path.and_then(|p| ctx.packages.package_for(p)),
        platform: Some(bowery_proto::platform_key()),
    }
}

/// Resolving the caller's provenance costs a sha256, and it runs only
/// here, on a syscall the kernel filter has already made rare.
async fn process_ptrace(ctx: &PipelineContext, t: &bowery_events::Ptrace) {
    let exe = bowery_events::enrich::pid_exe_path(t.pid).or_else(|| ctx.procs.exe_at(t.pid, t.ts));
    let (_, provenance) = hash_and_classify(ctx, exe.as_ref()).await;
    let exe_str = exe.as_ref().map(|p| p.display().to_string());
    if bowery_analysis::injection::is_sanctioned_debugger(exe_str.as_deref(), provenance) {
        debug!(
            pid = t.pid,
            target = t.target_pid,
            exe = exe_str.as_deref().unwrap_or("<unresolved>"),
            "packaged debugger; not a finding"
        );
        return;
    }
    // Repeats fold: a debugger-shaped tool stepping through a process
    // issues thousands of these, and restating each one is the noise
    // this project keeps removing.
    let subject = format!("{}->{}", t.pid, t.target_pid);
    let folded = match ctx.suppressor.observe(
        bowery_analysis::injection::RULE_ID,
        &subject,
        exe_str.as_deref(),
        std::time::Instant::now(),
    ) {
        bowery_analysis::SuppressDecision::Suppress => return,
        bowery_analysis::SuppressDecision::Report { folded } => folded,
    };
    let note = bowery_analysis::suppress::folded_note(folded, ctx.suppress_window);
    let request = bowery_analysis::injection::request_name(t.request);
    ctx.detections.record(bowery_analysis::injection::RULE_ID);
    warn!(
        rule = bowery_analysis::injection::RULE_ID,
        pid = t.pid,
        target = t.target_pid,
        request = t.request,
        "process injection attempt"
    );
    let episode_id = format!("inject-{}-{}", t.pid, current_unix_ms());
    let summary = format!(
        "{} (pid {}) issued ptrace {request} against pid {} and is not a packaged \
         debugger. Code injected this way inherits the identity of the process it \
         lands in, so every provenance and lineage check here would keep vouching \
         for that process afterwards — which is what makes this worth reading even \
         though the target may be entirely ordinary{note}",
        exe_str.as_deref().unwrap_or(&t.comm),
        t.pid,
        t.target_pid
    );
    let alert = crate::alert_builder::AlertBuilder::new(
        ctx.originator_fp,
        &ctx.backend_label,
        bowery_analysis::injection::RULE_ID,
        episode_id.clone(),
        0.9,
        summary.clone(),
    )
    .subject(exe_str.clone().unwrap_or_else(|| t.comm.clone()))
    .context(vec![
        bowery_proto::Attribute::new("pid", t.pid.to_string()),
        bowery_proto::Attribute::new("target_pid", t.target_pid.to_string()),
        bowery_proto::Attribute::new("request", request),
        bowery_proto::Attribute::new("comm", t.comm.clone()),
    ])
    .build();
    let appended = ctx.inbox.append(alert);
    if appended.stored() {
        let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
            episode_id: episode_id.clone(),
            suspicion: 0.9,
        });
        submit_in_place_triage(
            ctx,
            InPlaceTriage {
                rule_id: bowery_analysis::injection::RULE_ID,
                episode_id: &episode_id,
                suspicion: 0.9,
                why: &summary,
                subject: Some(exe_str.clone().unwrap_or_else(|| t.comm.clone())),
                pid: Some(t.pid),
                ppid: None,
                exe_path: exe.clone(),
                comm: Some(t.comm.clone()),
                extra: vec![
                    ("target_pid".to_string(), t.target_pid.to_string()),
                    ("request".to_string(), request.to_string()),
                ],
            },
        )
        .await;
        maybe_emit_bundle(
            ctx,
            crate::bundler::BundleObservation {
                episode_id,
                rule_id: bowery_analysis::injection::RULE_ID.to_string(),
                suspicion: 0.9,
                summary: format!("ptrace {request} against pid {}", t.target_pid),
                pid: Some(t.pid),
                exe_path: exe_str,
                ts: std::time::Instant::now(),
            },
        )
        .await;
    }
}

/// A kernel module entered the kernel.
///
/// Reported only when the kernel itself declines to vouch for it —
/// out-of-tree or unsigned. A stock host loads modules constantly: at
/// boot, on hotplug, the first time a filesystem is mounted. Alerting on
/// all of them would bury the operator on every reboot, and the taint
/// flags already draw the line the kernel itself draws.
///
/// The severity is high because of what a module *is*. Every other
/// detection in this agent runs in userspace and can be lied to by code
/// running in the kernel — including the probe that reported this. The
/// load is the last moment anything here is trustworthy about it.
use bowery_analysis::kmod::RULE_ID as MODULE_RULE_ID;

async fn process_module_load(ctx: &PipelineContext, m: &bowery_events::ModuleLoad) {
    let Some(reason) = m.taint_reason() else {
        return;
    };
    ctx.detections.record(MODULE_RULE_ID);
    warn!(
        rule = MODULE_RULE_ID,
        module = %m.name,
        comm = %m.comm,
        pid = m.pid,
        taints = m.taints,
        "untrusted kernel module loaded"
    );
    let episode_id = format!("mod-{}-{}", m.name, current_unix_ms());
    let summary = format!(
        "kernel module `{}` was loaded by {} (pid {}) and is {reason}. A module runs in \
         kernel context: it can hide processes, files and sockets from every other \
         detection here, including the probe that reported it, so this is the last \
         point at which anything this agent says about it can be trusted. A stock host \
         loads only in-tree signed modules, so this is either a driver someone \
         installed deliberately or something that should not be there",
        m.name, m.comm, m.pid
    );
    let alert = crate::alert_builder::AlertBuilder::new(
        ctx.originator_fp,
        &ctx.backend_label,
        bowery_analysis::kmod::RULE_ID,
        episode_id.clone(),
        0.95,
        summary.clone(),
    )
    .subject(m.name.clone())
    .context(vec![
        bowery_proto::Attribute::new("module", m.name.clone()),
        bowery_proto::Attribute::new("loaded_by", m.comm.clone()),
        bowery_proto::Attribute::new("pid", m.pid.to_string()),
        bowery_proto::Attribute::new("taints", format!("{:#x}", m.taints)),
        bowery_proto::Attribute::new("taint_reason", reason),
    ])
    .build();
    let appended = ctx.inbox.append(alert);
    if appended.stored() {
        let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
            episode_id: episode_id.clone(),
            suspicion: 0.95,
        });
        submit_in_place_triage(
            ctx,
            InPlaceTriage {
                rule_id: bowery_analysis::kmod::RULE_ID,
                episode_id: &episode_id,
                suspicion: 0.95,
                why: &summary,
                subject: Some(m.name.clone()),
                pid: (m.pid > 0).then_some(m.pid),
                ppid: None,
                exe_path: None,
                comm: Some(m.comm.clone()),
                extra: vec![
                    ("module".to_string(), m.name.clone()),
                    ("taint_reason".to_string(), reason.to_string()),
                ],
            },
        )
        .await;
        maybe_emit_bundle(
            ctx,
            crate::bundler::BundleObservation {
                episode_id,
                rule_id: bowery_analysis::kmod::RULE_ID.to_string(),
                suspicion: 0.95,
                summary: format!("loaded kernel module {} ({reason})", m.name),
                pid: (m.pid > 0).then_some(m.pid),
                exe_path: Some(m.name.clone()),
                ts: std::time::Instant::now(),
            },
        )
        .await;
    }
}

#[allow(clippy::too_many_lines)]
async fn process_network_connect(ctx: &PipelineContext, conn: &bowery_events::NetworkConnect) {
    if conn.direction != bowery_events::NetDirection::Outbound {
        if let Some(claims) = ctx.claims.as_ref()
            && let Some(claim) = crate::corroboration::net_inbound::claim_for(
                conn,
                ctx.corroboration.half_window,
                ctx.corroboration.suspicion,
            )
        {
            claims.raise(claim);
        }
        // The inbound record still reaches the event log, which is where
        // the peer's own correlating question gets answered from.
        return;
    }
    let _baseline = ctx.baseline.clone();
    let baseline = ctx.baseline.clone();
    let addr = conn.daddr.to_string();
    let port = conn.dport;
    // spawn_blocking: SQLite is synchronous, and connect events arrive
    // at a much higher rate than execs on a busy host.
    // Beaconing, judged before the upsert so the destination's age is
    // what it was *before* this connection.
    //
    // Periodicity alone is not the finding — NTP, package mirrors and
    // monitoring agents all beacon, and a rule that fired on regularity
    // would fire on every host forever. Novelty is what separates them,
    // and it is answered from the baseline rather than from a list of
    // known-good endpoints, which would be endless and an evasion
    // target both.
    if let Some(beacons) = ctx.beacons.as_ref()
        && let Some(beacon) = beacons.observe(
            &conn.daddr.to_string(),
            conn.dport,
            std::time::Instant::now(),
        )
    {
        let known = ctx
            .baseline
            .net_destination(&beacon.dst_addr, beacon.dst_port)
            .ok()
            .flatten();
        let age_hours = known.as_ref().and_then(|r| {
            std::time::SystemTime::now()
                .duration_since(r.first_seen)
                .ok()
                .map(|d| d.as_secs() / 3600)
        });
        // Established infrastructure: this host has been talking to it
        // for long enough that its regularity says nothing. Forgotten
        // rather than merely unreported, so the series does not sit in
        // memory re-deciding the same thing.
        let established = age_hours.is_some_and(|h| h >= ctx.detection.beacon_min_novelty_hours);
        if established {
            beacons.forget(&beacon.dst_addr, beacon.dst_port);
        } else {
            let why = bowery_analysis::beacon::rationale(&beacon, age_hours);
            ctx.detections.record(bowery_analysis::beacon::RULE_ID);
            warn!(
                rule = bowery_analysis::beacon::RULE_ID,
                dst = %beacon.dst_addr,
                port = beacon.dst_port,
                interval_s = beacon.interval.as_secs(),
                "possible C2 beaconing"
            );
            let episode_id = format!("net-c2.beacon-{}", current_unix_ms());
            let alert = crate::alert_builder::AlertBuilder::new(
                ctx.originator_fp,
                &ctx.backend_label,
                bowery_analysis::beacon::RULE_ID,
                episode_id.clone(),
                0.85,
                why.clone(),
            )
            .subject(format!("{}:{}", beacon.dst_addr, beacon.dst_port))
            .context(vec![
                bowery_proto::Attribute::new("dst_addr", beacon.dst_addr.clone()),
                bowery_proto::Attribute::new("dst_port", beacon.dst_port.to_string()),
                bowery_proto::Attribute::new("interval_s", beacon.interval.as_secs().to_string()),
                bowery_proto::Attribute::new("jitter_pct", format!("{:.0}", beacon.jitter * 100.0)),
                bowery_proto::Attribute::new("connections", beacon.samples.to_string()),
            ])
            .build();
            let appended = ctx.inbox.append(alert);
            if appended.stored() {
                let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
                    episode_id: episode_id.clone(),
                    suspicion: 0.85,
                });
                let conn_pid = (conn.pid > 0).then_some(conn.pid);
                let conn_exe = conn_pid.and_then(bowery_events::enrich::pid_exe_path);
                let conn_exe_str = conn_exe.as_ref().map(|p| p.display().to_string());
                let dst_label = format!("{}:{}", beacon.dst_addr, beacon.dst_port);
                submit_in_place_triage(
                    ctx,
                    InPlaceTriage {
                        rule_id: bowery_analysis::beacon::RULE_ID,
                        episode_id: &episode_id,
                        suspicion: 0.85,
                        why: &why,
                        subject: Some(dst_label.clone()),
                        pid: conn_pid,
                        ppid: None,
                        exe_path: conn_exe,
                        comm: (!conn.comm.is_empty()).then(|| conn.comm.clone()),
                        extra: vec![
                            ("remote_addr".to_string(), beacon.dst_addr.clone()),
                            ("remote_port".to_string(), beacon.dst_port.to_string()),
                            (
                                "interval_s".to_string(),
                                beacon.interval.as_secs().to_string(),
                            ),
                            (
                                "jitter_pct".to_string(),
                                format!("{:.0}", beacon.jitter * 100.0),
                            ),
                            ("connections".to_string(), beacon.samples.to_string()),
                        ],
                    },
                )
                .await;
                maybe_emit_bundle(
                    ctx,
                    crate::bundler::BundleObservation {
                        episode_id,
                        rule_id: bowery_analysis::beacon::RULE_ID.to_string(),
                        suspicion: 0.85,
                        summary: format!("beaconing to {dst_label}"),
                        pid: conn_pid,
                        exe_path: conn_exe_str.or(Some(dst_label)),
                        ts: std::time::Instant::now(),
                    },
                )
                .await;
            }
        }
    }

    let outcome =
        tokio::task::spawn_blocking(move || baseline.upsert_net_destination(&addr, port)).await;
    match outcome {
        Ok(Ok(bowery_baseline::UpsertOutcome::Inserted)) => {
            debug!(dst = %conn.daddr, port = conn.dport, "first contact with destination");
        }
        Ok(Ok(bowery_baseline::UpsertOutcome::Updated { .. })) => {}
        Ok(Err(e)) => warn!(error = %e, "recording network destination failed"),
        Err(e) => warn!(error = %e, "destination upsert task panicked"),
    }
}

/// Alert on a write to a path the built-in watch set covers.
///
/// The kernel sensor reports every write-intent open; this is what makes
/// the ones that matter reach an operator. Persistence, privilege
/// escalation, credential and log-tampering paths are built in rather
/// than configured, because an operator should not have to know in
/// advance that `/etc/ld.so.preload` is how a host gets owned.
///
/// # Two filters stand between a match and an operator
///
/// A live three-host fleet produced 63 alerts in 24 minutes, 61 of which
/// were `sshd` and `unix_chkpwd` doing their job. Two different
/// mechanisms produced that flood and they need different answers.
///
/// **The sanctioned reader.** `sshd` reads host keys and `/etc/shadow`
/// because that is what it is for; the rule's own text already said so
/// and alerted anyway. So the reader's exe is resolved from `/proc` and
/// checked against the rule's sanctioned set — but only when package
/// provenance vouches for that binary, so a trojanised or impostor
/// `sshd` is not covered. Resolved from `/proc/<pid>/exe`, never from
/// `comm`: `comm` is 16 bytes any process sets with `prctl`, so keying
/// the exemption on it would be an instruction for reading every key on
/// the host in silence.
///
/// **The repeat.** The same pid read the same host key twice in the same
/// second and produced two alerts. Repeats inside a window are folded
/// into the next report, which states how many it stands for — a
/// suppressed run is counted, never discarded, because "read a host key"
/// and "read a host key 4,000 times" are different events.
///
/// No whisper confirmation is attached. "Did anyone else write this
/// file" is a question the ctx.corroboration substrate could answer — and a
/// package upgrade writing the same unit on every host is exactly what
/// it would explain away — but the kind is not registered yet, and
/// stamping an unconfirmed block on the alert would imply a check that
/// never ran.
/// Turn an impact finding into the rule and rationale to report, or
/// `None` when it should not be reported at all.
///
/// The exemption lives here rather than in the tracker because it costs a
/// sha256: the writer's provenance is resolved only once a finding has
/// already been produced, which on an ordinary host is close to never.
/// The same shape the privilege-transition rule uses — the cheap
/// conjunction first, the expensive check only where an alert was about
/// to be raised.
async fn impact_finding_to_report(
    ctx: &PipelineContext,
    open: &bowery_events::FileOpen,
    finding: &bowery_analysis::mass_write::ImpactFinding,
) -> Option<(&'static str, String)> {
    use bowery_analysis::mass_write;
    match finding {
        mass_write::ImpactFinding::Sweep(burst) => {
            warn!(
                rule = mass_write::RULE_ID,
                pid = burst.pid,
                files = burst.files,
                dirs = burst.dirs,
                extension = %burst.extension,
                "possible ransomware"
            );
            Some((mass_write::RULE_ID, mass_write::rationale(burst)))
        }
        mass_write::ImpactFinding::Note(note) => {
            let exe = bowery_events::enrich::pid_exe_path(open.pid);
            let exe_str = exe.as_ref().map(|p| p.display().to_string());
            let (_, provenance) = hash_and_classify(ctx, exe.as_ref()).await;
            if mass_write::writer_is_package_tool(exe_str.as_deref(), provenance) {
                debug!(
                    rule = mass_write::NOTE_RULE_ID,
                    exe = exe_str.as_deref().unwrap_or("?"),
                    name = %note.name,
                    "fan-out by a package tool, not reported"
                );
                return None;
            }
            warn!(
                rule = mass_write::NOTE_RULE_ID,
                pid = note.pid,
                name = %note.name,
                dirs = note.dirs,
                ancestor = %note.common_ancestor,
                "possible ransom note"
            );
            Some((mass_write::NOTE_RULE_ID, mass_write::note_rationale(note)))
        }
    }
}

/// Hash a binary and classify it against the package database.
///
/// Returns the hash too, because two of the three callers want it and
/// recomputing would double the cost of the expensive half. Runs on a
/// blocking thread: it reads the whole file, and the pipeline it is
/// called from is what the sensor feeds.
///
/// Extracted at the third copy. Provenance is the exemption every rule
/// anchors on — a binary a package vouches for and has not changed — so
/// the number of places computing it only grows, and three hand-written
/// versions is where that becomes a liability rather than a repetition.
async fn hash_and_classify(
    ctx: &PipelineContext,
    exe: Option<&std::path::PathBuf>,
) -> (Option<[u8; 32]>, bowery_analysis::provenance::Provenance) {
    let unknown = bowery_analysis::provenance::Provenance::Unknown;
    let Some(exe) = exe.cloned() else {
        return (None, unknown);
    };
    let packages = ctx.packages.clone();
    tokio::task::spawn_blocking(move || {
        let sha = enrich::sha256_file(&exe).ok()?;
        let provenance = packages.classify(&exe, &sha);
        Some((sha, provenance))
    })
    .await
    .ok()
    .flatten()
    .map_or((None, unknown), |(sha, p)| (Some(sha), p))
}

#[allow(clippy::too_many_lines)] // one linear scoring path
/// Read up to 4 KiB of each candidate regular file (refusing symlinks on
/// Unix via `O_NOFOLLOW`) and return paths whose Shannon entropy meets
/// [`bowery_analysis::mass_write::HIGH_ENTROPY_THRESHOLD`].
fn sample_high_entropy_files(candidates: &[String]) -> Vec<String> {
    use std::io::Read as _;
    let mut hits = Vec::new();
    for p in candidates {
        let Ok(md) = std::fs::symlink_metadata(p) else {
            continue;
        };
        if !md.is_file() || md.len() < 256 {
            continue;
        }
        let Ok(mut f) = bowery_platform::open_nofollow_read(std::path::Path::new(p)) else {
            continue;
        };
        let mut buf = [0u8; 4096];
        let Ok(n) = f.read(&mut buf) else {
            continue;
        };
        if n >= 256
            && bowery_analysis::mass_write::shannon_entropy(&buf[..n])
                >= bowery_analysis::mass_write::HIGH_ENTROPY_THRESHOLD
        {
            hits.push(p.clone());
        }
    }
    hits
}

/// Score kernel-observed file mutations (`rename`, `unlink`, set-id `chmod`).
#[allow(clippy::too_many_lines)]
async fn process_file_mut(ctx: &PipelineContext, fmut: &bowery_events::FileMut) {
    use bowery_events::FileMutOp;
    let path = fmut.path.display().to_string();
    let now = std::time::Instant::now();

    // 1. Mass rename / unlink wiper tracking.
    if let Some(mass) = ctx.mass_writes.as_ref() {
        match fmut.op {
            FileMutOp::Rename => {
                if let Some(burst) = mass.observe_rename(fmut.pid, &path, now) {
                    let rule_id = bowery_analysis::mass_write::MASS_RENAME_RULE_ID;
                    ctx.detections.record(rule_id);
                    let episode_id = format!("file-{rule_id}-{}", current_unix_ms());
                    let why = format!(
                        "process {} (pid {}) renamed {} files across {} directories into `.{}` \
                         (possible ransomware). Samples: {}",
                        fmut.comm,
                        fmut.pid,
                        burst.files,
                        burst.dirs,
                        burst.extension,
                        burst
                            .samples
                            .iter()
                            .take(3)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", "),
                    );
                    let appended = ctx.inbox.append(
                        crate::alert_builder::AlertBuilder::new(
                            ctx.originator_fp,
                            &ctx.backend_label,
                            rule_id,
                            episode_id.clone(),
                            0.95,
                            why.clone(),
                        )
                        .subject(path.clone())
                        .build(),
                    );
                    if appended.stored() {
                        let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
                            episode_id: episode_id.clone(),
                            suspicion: 0.95,
                        });
                        submit_in_place_triage(
                            ctx,
                            InPlaceTriage {
                                rule_id,
                                episode_id: &episode_id,
                                suspicion: 0.95,
                                why: &why,
                                subject: Some(path.clone()),
                                pid: Some(fmut.pid),
                                ppid: None,
                                exe_path: None,
                                comm: Some(fmut.comm.clone()),
                                extra: vec![("file".to_string(), path.clone())],
                            },
                        )
                        .await;
                        maybe_emit_bundle(
                            ctx,
                            crate::bundler::BundleObservation {
                                episode_id,
                                rule_id: rule_id.to_string(),
                                suspicion: 0.95,
                                summary: format!("mass rename touching {path}"),
                                pid: Some(fmut.pid),
                                exe_path: Some(path.clone()),
                                ts: std::time::Instant::now(),
                            },
                        )
                        .await;
                    }
                }
            }
            FileMutOp::Unlink => {
                if let Some(burst) = mass.observe_unlink(fmut.pid, &path, now) {
                    let rule_id = bowery_analysis::mass_write::MASS_UNLINK_RULE_ID;
                    ctx.detections.record(rule_id);
                    let episode_id = format!("file-{rule_id}-{}", current_unix_ms());
                    let why = format!(
                        "process {} (pid {}) unlinked {} files across {} directories (possible wiper \
                         or destructive cleanup). Samples: {}",
                        fmut.comm,
                        fmut.pid,
                        burst.files,
                        burst.dirs,
                        burst
                            .samples
                            .iter()
                            .take(3)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", "),
                    );
                    let appended = ctx.inbox.append(
                        crate::alert_builder::AlertBuilder::new(
                            ctx.originator_fp,
                            &ctx.backend_label,
                            rule_id,
                            episode_id.clone(),
                            0.92,
                            why.clone(),
                        )
                        .subject(path.clone())
                        .build(),
                    );
                    if appended.stored() {
                        let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
                            episode_id: episode_id.clone(),
                            suspicion: 0.92,
                        });
                        submit_in_place_triage(
                            ctx,
                            InPlaceTriage {
                                rule_id,
                                episode_id: &episode_id,
                                suspicion: 0.92,
                                why: &why,
                                subject: Some(path.clone()),
                                pid: Some(fmut.pid),
                                ppid: None,
                                exe_path: None,
                                comm: Some(fmut.comm.clone()),
                                extra: vec![("file".to_string(), path.clone())],
                            },
                        )
                        .await;
                        maybe_emit_bundle(
                            ctx,
                            crate::bundler::BundleObservation {
                                episode_id,
                                rule_id: rule_id.to_string(),
                                suspicion: 0.92,
                                summary: format!("mass unlink touching {path}"),
                                pid: Some(fmut.pid),
                                exe_path: Some(path.clone()),
                                ts: std::time::Instant::now(),
                            },
                        )
                        .await;
                    }
                }
            }
            FileMutOp::ChmodSetid => {}
        }
    }

    // 2. Targeted watch rules (rename over watched path, sensitive unlink, set-id chmod).
    let hit = match fmut.op {
        FileMutOp::Rename => bowery_analysis::file_watch::classify(&path),
        FileMutOp::Unlink => bowery_analysis::file_watch::classify_unlink(&path),
        FileMutOp::ChmodSetid => {
            bowery_analysis::file_watch::classify_chmod_setid(&path, fmut.mode)
        }
    };
    let Some(hit) = hit else {
        return;
    };

    let exe = bowery_events::enrich::pid_exe_path(fmut.pid)
        .or_else(|| ctx.procs.exe_at(fmut.pid, fmut.ts));
    let (_, provenance) = hash_and_classify(ctx, exe.as_ref()).await;
    let exe_str = exe.as_ref().map(|p| p.display().to_string());

    if bowery_analysis::file_watch::reader_is_sanctioned(&hit, exe_str.as_deref(), provenance) {
        return;
    }
    if fmut.op == FileMutOp::ChmodSetid
        && ctx.packages.transaction_active()
        && provenance == bowery_analysis::provenance::Provenance::PackagedIntact
    {
        return;
    }
    let folded = match ctx
        .suppressor
        .observe(hit.rule_id, &path, exe_str.as_deref(), now)
    {
        bowery_analysis::SuppressDecision::Suppress => return,
        bowery_analysis::SuppressDecision::Report { folded } => folded,
    };
    let note = bowery_analysis::suppress::folded_note(folded, ctx.suppress_window);
    ctx.detections.record(hit.rule_id);
    let episode_id = format!("fmut-{}-{}", hit.rule_id, current_unix_ms());
    let why = format!(
        "{} (pid {}, exe {}) performed {} on {path}: {}{note}",
        fmut.comm,
        fmut.pid,
        exe_str.as_deref().unwrap_or("<unresolved>"),
        fmut.op.label(),
        hit.why,
    );
    let appended = ctx.inbox.append(
        crate::alert_builder::AlertBuilder::new(
            ctx.originator_fp,
            &ctx.backend_label,
            hit.rule_id,
            episode_id.clone(),
            hit.severity,
            why.clone(),
        )
        .subject(path.clone())
        .build(),
    );
    if appended.stored() {
        let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
            episode_id: episode_id.clone(),
            suspicion: hit.severity,
        });
        submit_in_place_triage(
            ctx,
            InPlaceTriage {
                rule_id: hit.rule_id,
                episode_id: &episode_id,
                suspicion: hit.severity,
                why: &why,
                subject: Some(path.clone()),
                pid: Some(fmut.pid),
                ppid: None,
                exe_path: exe,
                comm: Some(fmut.comm.clone()),
                extra: vec![
                    ("file".to_string(), path.clone()),
                    ("op".to_string(), fmut.op.label().to_string()),
                ],
            },
        )
        .await;
        maybe_emit_bundle(
            ctx,
            crate::bundler::BundleObservation {
                episode_id,
                rule_id: hit.rule_id.to_string(),
                suspicion: hit.severity,
                summary: format!("{} on {path}", fmut.op.label()),
                pid: Some(fmut.pid),
                exe_path: exe_str,
                ts: std::time::Instant::now(),
            },
        )
        .await;
    }
}

#[allow(clippy::too_many_lines)]
async fn process_file_open(
    ctx: &PipelineContext,
    open: &bowery_events::FileOpen,
    matched_ht: Option<crate::honeytokens::MatchedLureOpen>,
) {
    if let (Some(ht), Some(matched)) = (ctx.honeytokens.as_ref(), matched_ht) {
        process_honeytoken_file_open(ctx, ht, open, matched).await;
        return;
    }

    let path = open.path.display().to_string();

    // Mass writes are scored before rule matching, because a ransomware
    // sweep touches files no watch rule names — the whole point is that
    // it goes after a user's documents, not `/etc/ld.so.preload`. Every
    // write-intent open feeds the tracker; only the conjunction it
    // looks for produces an alert.
    if !open.sensitive_read
        && let Some(mass) = ctx.mass_writes.as_ref()
    {
        let now = std::time::Instant::now();
        if let Some(finding) = mass.observe(open.pid, &path, now)
            && let Some((rule_id, why)) = impact_finding_to_report(ctx, open, &finding).await
        {
            ctx.detections.record(rule_id);
            let episode_id = format!("file-{rule_id}-{}", current_unix_ms());
            let exe_opt = bowery_events::enrich::pid_exe_path(open.pid);
            let exe_str_opt = exe_opt.as_ref().map(|p| p.display().to_string());
            let alert = crate::alert_builder::AlertBuilder::new(
                ctx.originator_fp,
                &ctx.backend_label,
                rule_id,
                episode_id.clone(),
                0.95,
                why.clone(),
            )
            .subject(path.clone())
            .context(file_open_context(open, exe_str_opt.as_deref()))
            .build();
            let appended = ctx.inbox.append(alert);
            if appended.stored() {
                let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
                    episode_id: episode_id.clone(),
                    suspicion: 0.95,
                });
                submit_in_place_triage(
                    ctx,
                    InPlaceTriage {
                        rule_id,
                        episode_id: &episode_id,
                        suspicion: 0.95,
                        why: &why,
                        subject: Some(path.clone()),
                        pid: Some(open.pid),
                        ppid: None,
                        exe_path: exe_opt,
                        comm: Some(open.comm.clone()),
                        extra: vec![("file".to_string(), path.clone())],
                    },
                )
                .await;
                maybe_emit_bundle(
                    ctx,
                    crate::bundler::BundleObservation {
                        episode_id,
                        rule_id: rule_id.to_string(),
                        suspicion: 0.95,
                        summary: format!("mass write impact on {path}"),
                        pid: Some(open.pid),
                        exe_path: exe_str_opt,
                        ts: std::time::Instant::now(),
                    },
                )
                .await;
            }
        } else if let Some(candidates) = mass.observe_inplace_write_candidates(open.pid, &path, now)
        {
            let high_ent =
                tokio::task::spawn_blocking(move || sample_high_entropy_files(&candidates))
                    .await
                    .unwrap_or_default();
            if high_ent.len() >= 6 {
                let rule_id = bowery_analysis::mass_write::HIGH_ENTROPY_RULE_ID;
                ctx.detections.record(rule_id);
                let episode_id = format!("file-{rule_id}-{}", current_unix_ms());
                let why = format!(
                    "process {} (pid {}) wrote {} non-compressed files across multiple directories \
                     with Shannon entropy >= {:.1} bits/byte (possible in-place ransomware). Samples: {}",
                    open.comm,
                    open.pid,
                    high_ent.len(),
                    bowery_analysis::mass_write::HIGH_ENTROPY_THRESHOLD,
                    high_ent
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", "),
                );
                let alert = crate::alert_builder::AlertBuilder::new(
                    ctx.originator_fp,
                    &ctx.backend_label,
                    rule_id,
                    episode_id.clone(),
                    0.93,
                    why.clone(),
                )
                .subject(path.clone())
                .build();
                let appended = ctx.inbox.append(alert);
                if appended.stored() {
                    let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
                        episode_id: episode_id.clone(),
                        suspicion: 0.93,
                    });
                    submit_in_place_triage(
                        ctx,
                        InPlaceTriage {
                            rule_id,
                            episode_id: &episode_id,
                            suspicion: 0.93,
                            why: &why,
                            subject: Some(path.clone()),
                            pid: Some(open.pid),
                            ppid: None,
                            exe_path: None,
                            comm: Some(open.comm.clone()),
                            extra: vec![("file".to_string(), path.clone())],
                        },
                    )
                    .await;
                    maybe_emit_bundle(
                        ctx,
                        crate::bundler::BundleObservation {
                            episode_id,
                            rule_id: rule_id.to_string(),
                            suspicion: 0.93,
                            summary: format!("high-entropy writes touching {path}"),
                            pid: Some(open.pid),
                            exe_path: Some(path.clone()),
                            ts: std::time::Instant::now(),
                        },
                    )
                    .await;
                }
            }
        }
    }

    // The same path means different things read and written: reading
    // /etc/shadow is credential theft, writing it is an account change.
    let hit = if open.sensitive_read {
        bowery_analysis::file_watch::classify_read(&path)
    } else {
        bowery_analysis::file_watch::classify(&path)
    };
    let Some(hit) = hit else {
        return;
    };

    // Never self-alert if this `bowery-agent` process itself re-reads its own
    // config or state files; any other PID (including root shells, coding
    // agents, or unprivileged processes hitting EACCES) still fires.
    if matches!(
        hit.rule_id,
        "recon.read_bowery_config" | "evade.bowery_config" | "cred.read_bowery_secret"
    ) && open.pid == std::process::id()
    {
        return;
    }

    // Who read it, and does a package vouch for them?
    //
    // Both answers are best-effort and both fail towards alerting: a
    // process that exited before /proc could be read earns no exemption.
    // That is the opposite default from the uid-transition rule, where an
    // unreadable parent reports nothing — there a fact could not be
    // established, here an exemption could not be earned, and a ctx.detection
    // that goes quiet whenever it cannot look is one an attacker only has
    // to outrun.
    // /proc first — it is authoritative for a process that still
    // exists. When the process has already gone, fall back to the exec
    // we recorded for that pid.
    //
    // That fallback is the whole reason `unix_chkpwd` was the last
    // source of credential-read noise on the fleet: PAM forks it, it
    // reads /etc/shadow, it exits, and /proc/<pid>/exe is gone before
    // the agent can look. Failing closed made that an alert every time,
    // which was correct but useless — the exemption could not be earned
    // because the question could not be asked.
    //
    // This does not weaken failing closed. It improves the agent's
    // ability to *look*; when neither source can name the binary, the
    // finding is still raised.
    let exe = bowery_events::enrich::pid_exe_path(open.pid)
        .or_else(|| ctx.procs.exe_at(open.pid, open.ts))
        // Third: the binary the *parent* was running.
        //
        // Between fork and exec a child is running its parent's image.
        // That is a kernel fact, not an inference — a child cannot run
        // different code until it execs, and if it does exec we have
        // its own record and never reach here.
        //
        // Without this, a forked child that never execs has no exe at
        // all: `/proc/<pid>/exe` is gone the moment it exits, and
        // there is no exec record because there was no exec. The
        // exemption then fails closed and the read is a finding.
        //
        // Which is what otter1 was doing. `cron` forks a child, PAM
        // reads `/etc/shadow` to open the session, and the child exits
        // — pid 1284830 read the file twice and was gone **3ms**
        // later, with zero exec events. Meanwhile 1,359 cron reads
        // that *did* resolve were exempted correctly, because
        // `/usr/sbin/cron` is a sanctioned reader. Same daemon, same
        // file, same legitimate purpose, and the only difference was
        // whether the agent could still name the binary.
        //
        // This resolves the name; it does not widen the exemption.
        // Sanctioning still needs the resolved path to be on the list
        // *and* provenance to vouch for it, so a trojanised cron is
        // still a finding.
        .or_else(|| {
            ctx.procs
                .forked_from(open.pid, open.ts)
                .and_then(|parent| ctx.procs.exe_at(parent, open.ts))
        });
    let (exe_sha, provenance) = hash_and_classify(ctx, exe.as_ref()).await;
    let exe_str = exe.as_ref().map(|p| p.display().to_string());

    // Record the attributed access BEFORE the sanctioned check, and
    // regardless of whether it becomes an alert.
    //
    // The ctx.corroboration question a peer asks is "does this happen on
    // your host", not "is it a finding there". A host whose own sshd is
    // sanctioned must still be able to say that its sshd reads host
    // keys — otherwise the only agents able to corroborate are the ones
    // with the same problem you are asking about.
    if let (Some(log), Some(exe)) = (ctx.eventlog_store.as_ref(), exe_str.as_deref())
        && let Err(e) = log.record_file_access(
            open.pid,
            &open.comm,
            exe,
            &path,
            open.sensitive_read,
            open.ts,
        )
    {
        debug!(error = %e, "recording attributed file access failed");
    }
    if let (Some(edge_tap), Some(exe)) = (ctx.edge_tap.as_ref(), exe_str.as_deref()) {
        edge_tap.record_file_access(
            open.pid,
            &open.comm,
            exe,
            &path,
            open.sensitive_read,
            open.ts,
        );
    }

    if bowery_analysis::file_watch::reader_is_sanctioned(&hit, exe_str.as_deref(), provenance) {
        debug!(
            rule = hit.rule_id,
            path = %path,
            exe = exe_str.as_deref().unwrap_or("<unresolved>"),
            "sanctioned reader; not a finding"
        );
        return;
    }

    // The package manager rewriting a file the package owns, during a
    // transaction, is not a finding about the file. See
    // `ProvenanceCache::housekeeping` for the three conditions and for
    // the gap this deliberately leaves open.
    let housekeeping = ctx
        .packages
        .housekeeping(std::path::Path::new(&path), Some(provenance));

    // Repeats of an identical finding are folded rather than restated.
    let folded = match ctx.suppressor.observe(
        hit.rule_id,
        &path,
        exe_str.as_deref(),
        std::time::Instant::now(),
    ) {
        bowery_analysis::SuppressDecision::Suppress => {
            debug!(rule = hit.rule_id, path = %path, "repeat folded into the open window");
            return;
        }
        bowery_analysis::SuppressDecision::Report { folded } => folded,
    };
    let folded_note = bowery_analysis::suppress::folded_note(folded, ctx.suppress_window);
    // A truncated path may have matched a prefix rule on the part we
    // did see. Say so rather than quoting a path that is not the whole
    // one — an investigator matching against it needs to know.
    let path_note = if open.truncated {
        " (path truncated by the sensor)"
    } else {
        ""
    };
    let episode_id = format!("file-{}-{}", hit.rule_id, current_unix_ms());
    // Built once and shared with the LLM submission below, exactly as
    // the exec path shares `exec_context`: it samples /proc for
    // ancestry, cmdline and open connections, and by the time inference
    // returns the process is usually gone.
    let file_context = file_open_context(open, exe_str.as_deref());
    let severity = if housekeeping.is_some() {
        bowery_analysis::provenance::damp_housekeeping(hit.severity)
    } else {
        hit.severity
    };
    let housekeeping_note = housekeeping
        .as_deref()
        .map(|why| format!(" — {why}"))
        .unwrap_or_default();
    let alert = crate::alert_builder::AlertBuilder::new(
        ctx.originator_fp,
        &ctx.backend_label,
        hit.rule_id,
        episode_id.clone(),
        severity,
        format!(
            "{} {} {path}{path_note} by {} (pid {}) — {}{folded_note}{housekeeping_note}",
            hit.category.label(),
            if open.sensitive_read {
                "read of"
            } else {
                "write to"
            },
            // The resolved binary, because `comm` is 16 bytes any
            // process can set to whatever it likes. It is still reported
            // in the context, where a human can weigh it.
            exe_str.as_deref().unwrap_or(if open.comm.is_empty() {
                "an unnamed process"
            } else {
                open.comm.as_str()
            }),
            open.pid,
            hit.why
        ),
    )
    .subject(path.clone())
    .exe_sha256_hex(exe_sha.as_ref().map(sha_to_hex).unwrap_or_default())
    .context(file_context.clone())
    .build();
    ctx.detections.record(hit.rule_id);
    let log_comm = if open.comm.is_empty() {
        exe.as_ref()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("")
    } else {
        open.comm.as_str()
    };
    warn!(
        rule = hit.rule_id,
        path = %path,
        comm = %log_comm,
        pid = open.pid,
        housekeeping = housekeeping.is_some(),
        "file watch hit"
    );
    let appended = ctx.inbox.append(alert);
    if appended.stored() {
        let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
            episode_id: episode_id.clone(),
            suspicion: severity,
        });
    }

    // Ask the local model what it makes of this.
    //
    // Until now the LLM stage saw only exec episodes, so every file
    // finding — which is most of what an operator actually reads —
    // reached them with no model having looked at it. That is the half
    // where a model earns its keep: `file_context` above already
    // carries six levels of ancestry, the command line and the open
    // connections, and reading a process tree to say "this is
    // `apt.systemd.daily` running `unattended-upgrade` on the `sudo`
    // package" is exactly the world knowledge that is expensive to
    // encode as rules and that a model already has.
    //
    // Three gates, and none of them is new machinery:
    //
    // - the finding must clear the same `llm_threshold` an exec does;
    // - it must not already be explained. Provenance housekeeping is a
    //   deterministic answer, and spending inference to re-derive one
    //   we already have is the cost with none of the benefit;
    // - it must have survived the repeat fold above, so a process
    //   reading the same key four thousand times buys one inference
    //   rather than four thousand.
    //
    // Overload beyond that is the queue's job: `submit` sheds and says
    // why, the same as for execs.
    if appended.stored() && housekeeping.is_none() && severity >= ctx.llm_threshold {
        let (open_start_ticks, open_proc_inode) = enrich::pid_start_ticks_and_inode(open.pid);
        let mut llm_ctx = bowery_llm::AnalysisContext::new(bowery_analysis::Verdict {
            episode_id: episode_id.clone(),
            suspicion: severity,
            score: bowery_analysis::BinaryScore {
                value: severity,
                baseline_seen_count: 0,
                reason: format!("file watch rule `{}`", hit.rule_id),
            },
            rule_hits: vec![bowery_analysis::RuleHit {
                rule_id: hit.rule_id,
                severity: bowery_analysis::RuleSeverity::from_weight(severity),
                reason: hit.why.to_string(),
            }],
        })
        .with_exe_pid(open.pid)
        .with_exe_comm(open.comm.clone())
        .with_exe_start_ticks(open_start_ticks)
        .with_exe_proc_inode(open_proc_inode)
        .with_exe_file_inode(open_proc_inode)
        .with_role_summary(crate::agent::current_role_summary(&ctx.role_summary))
        .with_recent_events(fetch_recent_events(ctx, open.pid, None).await)
        .with_subject(path.clone())
        .refining_in_place();
        if let Some(exe) = exe.as_ref() {
            llm_ctx = llm_ctx.with_exe_path(exe.clone());
        }
        if let Some(sha) = exe_sha.as_ref() {
            llm_ctx = llm_ctx.with_exe_sha256(sha);
        }
        // The path is the subject of a file finding, so it has to be in
        // the prompt — an exec's subject is its exe, and this one's is
        // not.
        llm_ctx.extra.push(("file".to_string(), path.clone()));
        llm_ctx.extra.push((
            "access".to_string(),
            if open.sensitive_read { "read" } else { "write" }.to_string(),
        ));
        llm_ctx
            .extra
            .push(("provenance".to_string(), provenance.label().to_string()));
        for a in &file_context {
            llm_ctx.extra.push((a.key.clone(), a.value.clone()));
        }
        if let Err(reason) = ctx.llm_submitter.submit(llm_ctx) {
            let _ = ctx.events_tx.send(AgentEvent::LlmShed {
                episode_id: episode_id.clone(),
                reason: reason.into(),
            });
        }
    }
    if appended.stored() && housekeeping.is_none() {
        maybe_emit_bundle(
            ctx,
            crate::bundler::BundleObservation {
                episode_id: episode_id.clone(),
                rule_id: hit.rule_id.to_string(),
                suspicion: severity,
                summary: format!(
                    "{} {}",
                    if open.sensitive_read { "read" } else { "write" },
                    path
                ),
                pid: Some(open.pid),
                exe_path: exe.as_ref().map(|p| p.display().to_string()),
                ts: std::time::Instant::now(),
            },
        )
        .await;
    }

    // Ask the neighbourhood whether this is just what the fleet does.
    //
    // Raised *after* the alert, never instead of it. A ctx.detection that
    // waits for the mesh says nothing on a single-node install, on a
    // partitioned network, or when every peer is down — which are
    // exactly the moments it matters most. The round can only supersede
    // what was already reported, with a lower score, and only when peers
    // actually answered.
    if let Some(claims) = ctx.claims.as_ref()
        && let Some(claim) = crate::corroboration::file_access::claim_for(
            exe_str.as_deref(),
            // What program this is, so a peer can recognise its own
            // copy wherever that copy lives.
            exe_str
                .as_deref()
                .map(std::path::Path::new)
                .and_then(|p| ctx.packages.package_for(p))
                .as_deref(),
            &path,
            open.sensitive_read,
            episode_id,
            open.ts,
            ctx.corroboration.half_window,
            ctx.corroboration.explained_suspicion,
        )
    {
        claims.raise(claim);
    }
}

/// Everything an operator needs to judge an exec alert without logging
/// in to the host.
///
/// "A rare binary ran" is not actionable. "`sshd → bash → curl`, run by
/// uid 1000 from /tmp, with `curl -s http://…/x.sh | sh`, holding a
/// socket to 203.0.113.9:80" is. The pieces are cheap — most are
/// already on the event, the rest are one `/proc` read each — and
/// without them the operator's next step is always the same manual
/// investigation.
///
/// Best-effort throughout. A short-lived process is gone before the
/// `/proc` reads happen, so anything unavailable is **omitted rather
/// than reported as empty**: "no open files" and "the process had
/// already exited" must not look the same.
fn exec_context(exec: &ProcessExec) -> Vec<bowery_proto::Attribute> {
    use bowery_proto::Attribute;

    let mut ctx = Vec::new();
    ctx.push(Attribute::new("uid", exec.uid.to_string()));
    if !exec.args.is_empty() {
        // The full command line, not the first argument. Arguments are
        // where the intent usually is — a downloader's URL, an
        // interpreter's inline script.
        ctx.push(Attribute::new("cmdline", exec.args.join(" ")));
    }
    if let Some(cwd) = bowery_events::enrich::pid_cwd(exec.pid) {
        ctx.push(Attribute::new("cwd", cwd.display().to_string()));
    }

    // Ancestry, nearest first. Depth 6 reaches init on any normal tree
    // and bounds the walk on a pathological one.
    let chain = bowery_events::enrich::pid_ancestry(exec.pid, 6);
    if !chain.is_empty() {
        let rendered: Vec<String> = std::iter::once(format!("{}[{}]", exec.comm, exec.pid))
            .chain(chain.iter().map(|(pid, comm)| format!("{comm}[{pid}]")))
            .collect();
        // Root-first reads the way an operator thinks about it.
        ctx.push(Attribute::new(
            "ancestry",
            rendered.into_iter().rev().collect::<Vec<_>>().join(" → "),
        ));
    }

    // What the process had open at this instant. Distinguishing "could
    // not look" from "had nothing open" is the whole reason this is an
    // Option.
    match bowery_events::enrich::pid_open_files(exec.pid, 12) {
        Some((paths, sockets)) => {
            if !paths.is_empty() {
                let listed: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();
                ctx.push(Attribute::new("open_files", listed.join(", ")));
            }
            // Resolving the inode is what turns "held 3 sockets" into
            // somewhere to look next.
            let peers = bowery_events::enrich::resolve_tcp_sockets(&sockets, 8);
            if !peers.is_empty() {
                ctx.push(Attribute::new("connections", peers.join(", ")));
            } else if !sockets.is_empty() {
                ctx.push(Attribute::new(
                    "connections",
                    format!("{} socket(s), none resolvable to a TCP peer", sockets.len()),
                ));
            }
        }
        None => ctx.push(Attribute::new(
            "open_files",
            "not sampled — the process had already exited",
        )),
    }
    ctx
}

/// Handle a read or write-tamper `FileOpen` against a deployed honeytoken lure.
///
/// Zero `PackagedIntact` or `reader_is_sanctioned` exemptions apply here: any
/// non-agent process (`/usr/bin/cat`, `/usr/bin/base64`, `/usr/bin/python3`,
/// `/usr/bin/rg`, MCP server, shell) touching a decoy is a `1.0` finding.
#[allow(clippy::too_many_lines)]
async fn process_honeytoken_file_open(
    ctx: &PipelineContext,
    ht: &Arc<crate::honeytokens::HoneytokenManager>,
    open: &bowery_events::FileOpen,
    matched: crate::honeytokens::MatchedLureOpen,
) {
    let (open_start_ticks, open_proc_inode) = enrich::pid_start_ticks_and_inode(open.pid);
    let (rule_id, is_read, kernel_denied) = match matched.kind {
        crate::honeytokens::LureOpenKind::Read { kernel_denied } => (
            bowery_analysis::honeytokens::FILE_READ_RULE_ID,
            true,
            kernel_denied,
        ),
        crate::honeytokens::LureOpenKind::WriteTamper => {
            (bowery_analysis::honeytokens::TAMPERED_RULE_ID, false, false)
        }
    };

    let path_str = matched.path.display().to_string();
    let episode_id = format!(
        "ht-{}-{}-{}-{}",
        rule_id,
        matched.lure_id,
        open.pid,
        current_unix_ms()
    );

    // Execute fast-path containment immediately when `poison-and-kill` or
    // `deny-and-kill` is configured (no-op in default `poison-and-alert`).
    let containment = ht
        .enforce_containment(open.pid, open_start_ticks, open_proc_inode, &episode_id)
        .await;

    let exe = enrich::pid_exe_path(open.pid)
        .or_else(|| ctx.procs.exe_at(open.pid, open.ts))
        .or_else(|| {
            ctx.procs
                .forked_from(open.pid, open.ts)
                .and_then(|parent| ctx.procs.exe_at(parent, open.ts))
        });
    let exe_sha = match exe.clone() {
        Some(p) => tokio::task::spawn_blocking(move || enrich::sha256_file(&p).ok())
            .await
            .ok()
            .flatten(),
        None => None,
    };
    let exe_str = exe.as_ref().map(|p| p.display().to_string());

    if let (Some(log), Some(exe_s)) = (ctx.eventlog_store.as_ref(), exe_str.as_deref()) {
        let _ = log.record_file_access(open.pid, &open.comm, exe_s, &path_str, is_read, open.ts);
    }
    if let (Some(edge_tap), Some(exe_s)) = (ctx.edge_tap.as_ref(), exe_str.as_deref()) {
        edge_tap.record_file_access(open.pid, &open.comm, exe_s, &path_str, is_read, open.ts);
    }

    let folded = match ctx.suppressor.observe(
        rule_id,
        &path_str,
        exe_str.as_deref(),
        std::time::Instant::now(),
    ) {
        bowery_analysis::SuppressDecision::Suppress => return,
        bowery_analysis::SuppressDecision::Report { folded } => folded,
    };
    let folded_note = bowery_analysis::suppress::folded_note(folded, ctx.suppress_window);

    if is_read {
        ht.record_hit_and_maybe_rotate(
            &matched.lure_id,
            if kernel_denied {
                "file-read-denied"
            } else {
                "file-read"
            },
        );
    } else if let Err(e) = ht.heal_tampered_lure(&matched.lure_id) {
        warn!(lure_id = %matched.lure_id, error = %e, "healing write-tampered honeytoken failed");
    }

    let attr = crate::honeytokens::attribute_actor(open.pid, &open.comm, exe_str.as_deref());
    let mut context = file_open_context_scrubbed(open, exe_str.as_deref(), Some(ht));
    context.push(bowery_proto::Attribute::new(
        "lure_id",
        matched.lure_id.clone(),
    ));
    context.push(bowery_proto::Attribute::new(
        "lure_template",
        matched.template.as_str(),
    ));
    context.push(bowery_proto::Attribute::new(
        "lure_epoch",
        matched.epoch.to_string(),
    ));
    context.push(bowery_proto::Attribute::new(
        "token_blind_hash",
        matched.token_blind_hash.clone(),
    ));
    context.push(bowery_proto::Attribute::new(
        "actor_class",
        attr.actor_class,
    ));
    if let Some(ref h) = attr.harness_match {
        context.push(bowery_proto::Attribute::new("actor_harness", h.clone()));
    }
    if let Some(ref cg) = attr.cgroup {
        context.push(bowery_proto::Attribute::new("cgroup", cg.clone()));
    }
    context.push(bowery_proto::Attribute::new(
        "response_mode",
        ht.response_mode().as_str(),
    ));
    context.push(bowery_proto::Attribute::new(
        "kernel_read_denied",
        kernel_denied.to_string(),
    ));

    let actor_label = exe_str.as_deref().unwrap_or(if open.comm.is_empty() {
        "an unnamed process"
    } else {
        open.comm.as_str()
    });
    let action_note = match &containment {
        crate::honeytokens::ContainmentOutcome::AlertOnly => {
            "response=poison-and-alert (decoy read allowed to poison transcript; process not killed)"
        }
        crate::honeytokens::ContainmentOutcome::KillAttempted(o) => {
            if matches!(o, bowery_response::ActionOutcome::Executed { .. }) {
                "response=kill (offending process terminated via pidfd SIGKILL)"
            } else {
                "response=kill (termination attempted; see bowery_audit)"
            }
        }
    };
    let denial_note = if kernel_denied {
        " (kernel lsm/file_open denied open with -EACCES)"
    } else {
        ""
    };
    let rationale = if is_read {
        format!(
            "honeytoken decoy `{}` ({path_str}, template={}, gen-{}) was opened for read by \
             {actor_label} (pid {}, class={}{}) — zero production processes are authorised to \
             read decoy credentials ({action_note}){denial_note}{folded_note}",
            matched.lure_id,
            matched.template.as_str(),
            matched.epoch,
            open.pid,
            attr.actor_class,
            attr.harness_match
                .as_deref()
                .map(|h| format!(", harness={h}"))
                .unwrap_or_default(),
        )
    } else {
        format!(
            "honeytoken decoy `{}` ({path_str}, gen-{}) was opened with write intent by \
             {actor_label} (pid {}, class={}) — decoy immediately self-healed to the next \
             generation ({action_note}){folded_note}",
            matched.lure_id, matched.epoch, open.pid, attr.actor_class
        )
    };

    ctx.detections.record(rule_id);
    warn!(
        rule = rule_id,
        lure_id = %matched.lure_id,
        path = %path_str,
        pid = open.pid,
        actor_class = attr.actor_class,
        "honeytoken file tripwire hit"
    );

    let alert = crate::alert_builder::AlertBuilder::new(
        ctx.originator_fp,
        &ctx.backend_label,
        rule_id,
        episode_id.clone(),
        1.0,
        rationale,
    )
    .subject(path_str)
    .exe_sha256_hex(exe_sha.as_ref().map(sha_to_hex).unwrap_or_default())
    .context(context)
    .build();

    let appended = ctx.inbox.append(alert);
    if appended.stored() {
        let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
            episode_id,
            suspicion: 1.0,
        });
    }
}

/// Context for a file-watch alert: who touched it, and what else they
/// had open at the time.
fn file_open_context(
    open: &bowery_events::FileOpen,
    exe: Option<&str>,
) -> Vec<bowery_proto::Attribute> {
    file_open_context_scrubbed(open, exe, None)
}

fn file_open_context_scrubbed(
    open: &bowery_events::FileOpen,
    exe: Option<&str>,
    ht: Option<&Arc<crate::honeytokens::HoneytokenManager>>,
) -> Vec<bowery_proto::Attribute> {
    use bowery_proto::Attribute;

    let mut ctx = vec![Attribute::new("pid", open.pid.to_string())];
    // The resolved binary, which is what the sanctioned-reader check
    // ran against. `comm` travels beside it rather than instead of it:
    // a disagreement between the two ("comm sshd, exe /tmp/x") is itself
    // the finding, and collapsing them would hide it.
    if let Some(exe) = exe {
        ctx.push(Attribute::new("exe", exe.to_string()));
    }
    if !open.comm.is_empty() {
        ctx.push(Attribute::new("comm", open.comm.clone()));
    }
    if let Some(cmdline) = bowery_events::enrich::pid_cmdline(open.pid)
        && !cmdline.is_empty()
    {
        let joined = cmdline.join(" ");
        let clean = match ht {
            Some(mgr) => mgr.screener().scan_and_redact(&joined).0,
            None => joined,
        };
        ctx.push(Attribute::new("cmdline", clean));
    }
    let chain = bowery_events::enrich::pid_ancestry(open.pid, 6);
    if !chain.is_empty() {
        let mut rendered: Vec<String> = chain
            .iter()
            .map(|(pid, comm)| format!("{comm}[{pid}]"))
            .collect();
        rendered.reverse();
        rendered.push(format!("{}[{}]", open.comm, open.pid));
        ctx.push(Attribute::new("ancestry", rendered.join(" → ")));
    }
    if let Some((_, sockets)) = bowery_events::enrich::pid_open_files(open.pid, 0) {
        let peers = bowery_events::enrich::resolve_tcp_sockets(&sockets, 8);
        if !peers.is_empty() {
            ctx.push(Attribute::new("connections", peers.join(", ")));
        }
    }
    ctx
}

/// Emit an alert for a change to an operator-watched file.
///
/// Unlike exec events there's no scoring step: the operator explicitly asked
/// to be told about this file, so a matching change always alerts. The rule's
/// severity becomes the alert's suspicion so existing consumers (ctx.inbox
/// ordering, the console, `bowery_alerts`) rank it sensibly.
///
/// The file is hashed after the change so the operator sees what it became;
/// a deleted (or unreadable) file yields an empty hash rather than dropping
/// the alert — "it's gone" is exactly what you want to hear about.
fn handle_honeytoken_file_change(
    ctx: &PipelineContext,
    ht: &Arc<crate::honeytokens::HoneytokenManager>,
    change: &bowery_events::FileChange,
    lure_id: String,
    intact: bool,
) {
    if intact {
        debug!(
            lure_id = %lure_id,
            path = %change.path.display(),
            "ignoring inotify event matching intact honeytoken state"
        );
        return;
    }
    let op = crate::monitor::file_op_label(change.op);
    let heal_note = match ht.heal_tampered_lure(&lure_id) {
        Ok(new_epoch) => format!("self-healed immediately to gen-{new_epoch}"),
        Err(e) => {
            warn!(lure_id = %lure_id, error = %e, "honeytoken self-heal failed");
            format!("self-heal failed: {e}")
        }
    };
    let rule_id = bowery_analysis::honeytokens::TAMPERED_RULE_ID;
    ctx.detections.record(rule_id);
    let episode_id = format!("ht-tamper-{lure_id}-{}", current_unix_ms());
    let alert = crate::alert_builder::AlertBuilder::new(
        ctx.originator_fp,
        &ctx.backend_label,
        rule_id,
        episode_id.clone(),
        1.0,
        format!(
            "honeytoken decoy `{lure_id}` ({}) was {op} outside agent rotation ({heal_note})",
            change.path.display()
        ),
    )
    .subject(change.path.display().to_string())
    .context(vec![
        bowery_proto::Attribute::new("lure_id", lure_id),
        bowery_proto::Attribute::new("file_op", op),
        bowery_proto::Attribute::new("response_mode", ht.response_mode().as_str()),
    ])
    .build();
    warn!(rule = rule_id, path = %change.path.display(), op, "honeytoken tampered");
    let appended = ctx.inbox.append(alert);
    if appended.stored() {
        let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
            episode_id,
            suspicion: 1.0,
        });
    }
}

async fn process_file_change(ctx: &PipelineContext, change: bowery_events::FileChange) {
    if let Some(ht) = ctx.honeytokens.as_ref()
        && let Some((lure_id, intact)) = ht.check_lure_integrity(&change.path)
    {
        handle_honeytoken_file_change(ctx, ht, &change, lure_id, intact);
        return;
    }

    // The watcher only emits changes that already matched a rule, but
    // re-resolve here so the alert can name it (and so a future producer
    // can't inject unmatched paths).
    let Some(rule) = ctx
        .monitor_rules
        .file_rules()
        .iter()
        .find(|r| r.path == change.path && r.ops.contains(&change.op))
    else {
        return;
    };

    let path_for_hash = change.path.clone();
    let sha_hex =
        match tokio::task::spawn_blocking(move || enrich::sha256_file(&path_for_hash)).await {
            Ok(Ok(sha)) => sha_to_hex(&sha),
            // Deleted/unreadable file: still alert, just without a hash.
            Ok(Err(_)) | Err(_) => String::new(),
        };

    let op = crate::monitor::file_op_label(change.op);
    // The inotify watcher reports that a path changed and never who
    // changed it, so the actor is unknown here by construction — hence
    // `None`. The conffile and transaction conditions still apply.
    let housekeeping = ctx.packages.housekeeping(&change.path, None);
    let suspicion = match &housekeeping {
        Some(_) => bowery_analysis::provenance::damp_housekeeping(crate::monitor::severity_weight(
            rule.severity,
        )),
        None => crate::monitor::severity_weight(rule.severity),
    };
    let alert = crate::alert_builder::AlertBuilder::for_operator_rule(
        ctx.originator_fp,
        &ctx.backend_label,
        rule.id.clone(),
        format!("file-{}-{}", rule.id, current_unix_ms()),
        suspicion,
        format!(
            "file rule `{}`: {} was {}{}",
            rule.id,
            change.path.display(),
            op,
            housekeeping
                .as_deref()
                .map(|why| format!(" — {why}"))
                .unwrap_or_default()
        ),
    )
    .subject(change.path.display().to_string())
    .exe_sha256_hex(sha_hex)
    .build();
    let episode_id = alert.episode_id.clone();
    info!(rule = %rule.id, path = %change.path.display(), op, "file monitor alert");
    let appended = ctx.inbox.append(alert);
    if appended.stored() {
        let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
            episode_id,
            suspicion,
        });
    }
}

/// Fold a directly-scored finding into an exec's verdict.
///
/// Four detections used to do this by hand, and all four did it the same
/// way: raise `suspicion`, append to `score.reason`, bump the counter.
/// None of them recorded a [`RuleHit`] — and that is the only channel the
/// alert rationale and the model prompt read. The result was an alert
/// whose entire explanation was the fallback string "pre-filter score
/// above threshold", and a prompt that told the model "Rule hits: none"
/// while asking it to judge an episode scored 0.9.
///
/// One function, so a fifth detection cannot rediscover the same gap.
fn fold_finding(
    ctx: &PipelineContext,
    verdict: &mut bowery_analysis::Verdict,
    rule_id: &'static str,
    severity: f32,
    why: String,
) {
    if severity > verdict.suspicion {
        verdict.suspicion = severity;
    }
    verdict.score.reason = format!("{} | {why}", verdict.score.reason);
    verdict.rule_hits.push(bowery_analysis::RuleHit {
        rule_id,
        severity: bowery_analysis::RuleSeverity::from_weight(severity),
        reason: why,
    });
    ctx.detections.record(rule_id);
}

#[allow(clippy::too_many_lines)] // one linear scoring path
async fn process_exec(
    ctx: &PipelineContext,
    exec: ProcessExec,
    token_hits: Vec<bowery_honeytokens::TokenHit>,
) {
    // Pin `starttime` and `/proc/<pid>/exe` inode while the process is
    // most likely still alive, and hash via `/proc/<pid>/exe` when
    // `exe_path` is absent, `(deleted)`, or `memfd:`. Crucially, do NOT
    // return early when `exe_path` or SHA-256 is unavailable — an
    // attacker running via `memfd_create` + `fexecve` or unlinking a
    // short-lived dropper must still traverse rule, privilege,
    // discovery, defense-tampering, lineage, LLM, and alert scoring.
    let (exe_start_ticks, exe_proc_inode) = enrich::pid_start_ticks_and_inode(exec.pid);
    let episode = Episode::from_exec(exec.clone());

    // Fast-path honeytoken containment BEFORE blocking SHA-256 disk reads so
    // `poison-and-kill` / `deny-and-kill` terminates `curl` / exfil commands
    // before network I/O completes.
    let ht_containment = if !token_hits.is_empty()
        && let Some(ht) = ctx.honeytokens.as_ref()
    {
        Some(
            ht.enforce_containment(exec.pid, exe_start_ticks, exe_proc_inode, &episode.id)
                .await,
        )
    } else {
        None
    };

    let exec_pid = exec.pid;
    let exe_path_for_hash = exec.exe_path.clone();
    let (sha_opt, exe_file_inode) = match tokio::task::spawn_blocking(move || {
        enrich::sha256_for_exec(exec_pid, exe_path_for_hash.as_deref())
    })
    .await
    {
        Ok(Ok((sha, ino))) => (Some(sha), ino),
        Ok(Err(e)) => {
            debug!(
                pid = exec.pid,
                error = %e,
                "exe sha256 unavailable; continuing rule analysis without baseline rarity"
            );
            (None, None)
        }
        Err(e) => {
            warn!(pid = exec.pid, error = %e, "sha256 task panicked");
            return;
        }
    };

    // Phase 3 ordering: build the episode and analyze BEFORE upserting,
    // so the ctx.baseline scorer sees the prior history (count = 0 for a
    // first-time exec, not 1).
    if let (Some(sha), Some(herd_store)) = (sha_opt, ctx.herd_store.as_ref())
        && let Some(active) = herd_store.get(&sha)
    {
        ctx.detections.record(crate::herd::RULE_BLOCKED);
        let sha_hex = hex::encode(sha);
        let exe_str = exec
            .exe_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let why = format!(
            "executable {} ({}) matched an active mesh herd-immunity block from {} ({} witness(es), episode {})",
            if exe_str.is_empty() {
                &exec.comm
            } else {
                &exe_str
            },
            &sha_hex[..16],
            &active.originator_fp_hex[..16.min(active.originator_fp_hex.len())],
            active.witness_count,
            active.episode_id,
        );
        let alert = crate::alert_builder::AlertBuilder::new(
            ctx.originator_fp,
            &ctx.backend_label,
            crate::herd::RULE_BLOCKED,
            episode.id.clone(),
            0.95,
            why,
        )
        .subject(exe_str.clone())
        .exe_sha256_hex(sha_hex)
        .build();
        let appended = ctx.inbox.append(alert);
        if appended.stored() {
            let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
                episode_id: episode.id.clone(),
                suspicion: 0.95,
            });
        }
        if let (Some(engine), Some(audit_sink), Some(identity)) = (
            ctx.response_engine.as_ref(),
            ctx.audit_sink.as_ref(),
            ctx.identity.as_ref(),
        ) {
            let mut actions = Vec::new();
            if let Some((dev, ino)) = exe_file_inode
                && let Some(a) = bowery_response::action::block_exec_by_resolved_inode(
                    dev,
                    ino,
                    &exe_str,
                    &episode.id,
                )
            {
                actions.push(a);
            }
            actions.push(bowery_response::Action::kill_process_verified(
                exec.pid,
                &episode.id,
                exe_start_ticks,
                exe_proc_inode,
            ));
            for action in actions {
                let engine = engine.clone();
                let audit_sink = audit_sink.clone();
                let identity = identity.clone();
                let events_tx = ctx.events_tx.clone();
                let ep = episode.id.clone();
                tokio::spawn(async move {
                    let id = action.id();
                    let engine_name = engine.name();
                    let outcome = match engine.execute(&action).await {
                        Ok(o) => o,
                        Err(e) => bowery_response::ActionOutcome::failed(e.to_string()),
                    };
                    let _ = events_tx.send(AgentEvent::ActionAttempted {
                        episode_id: ep.clone(),
                        action_id: id,
                        outcome: outcome.clone(),
                    });
                    bowery_response::audit::record(
                        &audit_sink,
                        &identity,
                        engine_name,
                        &ep,
                        action,
                        outcome,
                    )
                    .await;
                });
            }
        }
    }

    let analyzer_for_call = ctx.analyzer.clone();
    let episode_for_call = episode.clone();
    let verdict = match tokio::task::spawn_blocking(move || match sha_opt {
        Some(ref sha) => analyzer_for_call.analyze(&episode_for_call, sha),
        None => analyzer_for_call.analyze_without_hash(&episode_for_call),
    })
    .await
    {
        Ok(v) => v,
        Err(e) => {
            warn!(pid = exec.pid, error = %e, "ctx.analyzer task panicked");
            return;
        }
    };

    // Count what the pre-filter rules found. `fold_finding` counts the
    // directly-scored detections below, but these three come back from
    // `analyze` and nothing had ever counted them — so `bowery_detections`
    // had no row for the three oldest rules in the agent, and asking
    // whether the writable-path rule had ever fired returned nothing
    // rather than a number.
    for hit in &verdict.rule_hits {
        ctx.detections.record(hit.rule_id);
    }

    // Provenance: was this on the disk before anyone logged in?
    //
    // Consulted on EVERY execution, not just the first. The rarity curve
    // decays slowly — seen once, twice, three times still scores 0.89,
    // 0.80, 0.73 — so gating this on "never seen before" left every one
    // of those above the alert threshold. It did, and `/usr/bin/column`
    // alerted at 0.80 on a host whose index had loaded correctly. The
    // hash is memoised per path, so the cost after warm-up is a map
    // lookup.
    let mut verdict = verdict;
    let mut exec_provenance = bowery_analysis::provenance::Provenance::Unknown;
    if let (Some(exe), Some(sha)) = (exec.exe_path.clone(), sha_opt)
        && !enrich::is_deleted_or_memfd_path(&exe)
    {
        let index = ctx.packages.clone();
        if let Ok(provenance) =
            tokio::task::spawn_blocking(move || index.classify(&exe, &sha)).await
        {
            exec_provenance = provenance;
            let (adjusted, why) =
                bowery_analysis::provenance::adjust_score(verdict.suspicion, provenance);
            if (adjusted - verdict.suspicion).abs() > f32::EPSILON {
                debug!(
                    pid = exec.pid,
                    from = verdict.suspicion,
                    to = adjusted,
                    provenance = provenance.label(),
                    "provenance adjusted the verdict"
                );
            }
            verdict.suspicion = adjusted;
            verdict.score.reason = format!("{} ({why})", verdict.score.reason);
        }
    }
    // Honeytoken DFA hit on `argv` (raw, 3-offset base64, or hex). Folded
    // *after* `provenance::adjust_score` so packaged `/usr/bin/curl` or
    // `/usr/bin/python3` is never damped below `1.0`, and *before* lower-ranked
    // findings so `leading_rule_id` names the honeytoken rule.
    if let (Some(ht), Some(lead_hit)) = (ctx.honeytokens.as_ref(), token_hits.first()) {
        let is_peer_replay = token_hits
            .iter()
            .any(|h| h.lifecycle == bowery_honeytokens::TokenLifecycle::PeerHost);
        let rule_id = if is_peer_replay {
            bowery_analysis::honeytokens::FLEET_REPLAY_RULE_ID
        } else {
            bowery_analysis::honeytokens::TOKEN_USED_IN_EXEC_RULE_ID
        };

        let mut rotated_ids = std::collections::HashSet::new();
        for hit in &token_hits {
            if hit.host_fp == ctx.originator_fp && rotated_ids.insert(hit.lure_id.clone()) {
                ht.record_hit_and_maybe_rotate(&hit.lure_id, "used-in-exec");
            }
        }

        let action_note = match ht_containment.as_ref() {
            Some(crate::honeytokens::ContainmentOutcome::KillAttempted(
                bowery_response::ActionOutcome::Executed { .. },
            )) => "response=kill (process terminated via pidfd SIGKILL)",
            Some(crate::honeytokens::ContainmentOutcome::KillAttempted(_)) => {
                "response=kill (termination attempted; see bowery_audit)"
            }
            _ => "response=poison-and-alert (token scrubbed from logs; process not killed)",
        };
        let why = if is_peer_replay {
            format!(
                "command line carried peer host {}'s honeytoken `{}` (gen-{}, encoding={}, \
                 surface={:?}) — cross-host decoy replay indicates lateral credential theft \
                 ({action_note})",
                lead_hit.host_short,
                lead_hit.lure_id,
                lead_hit.epoch,
                lead_hit.encoding.as_str(),
                lead_hit.surface
            )
        } else {
            format!(
                "command line carried honeytoken `{}` (gen-{}, lifecycle={}, encoding={}, \
                 surface={:?}) — active decoy credential use or exfiltration ({action_note})",
                lead_hit.lure_id,
                lead_hit.epoch,
                lead_hit.lifecycle.as_str(),
                lead_hit.encoding.as_str(),
                lead_hit.surface
            )
        };
        warn!(
            rule = rule_id,
            pid = exec.pid,
            lure_id = %lead_hit.lure_id,
            encoding = lead_hit.encoding.as_str(),
            lifecycle = lead_hit.lifecycle.as_str(),
            "honeytoken matched in ProcessExec.args"
        );
        // Prepend as leading rule hit at 1.0 so `leading_rule_id` reports it.
        verdict.suspicion = 1.0;
        verdict.score.reason = format!("{} | {why}", verdict.score.reason);
        verdict.rule_hits.insert(
            0,
            bowery_analysis::RuleHit {
                rule_id,
                severity: bowery_analysis::RuleSeverity::High,
                reason: why,
            },
        );
        ctx.detections.record(rule_id);
    }

    // Set-id: a setuid-root binary is how an unprivileged process
    // becomes root. The distribution ships a short, known list of them;
    // one that arrived any other way is a foothold made permanent.
    // Composes with provenance, which is what tells the two apart.
    let setid = exec
        .exe_path
        .as_ref()
        .and_then(|exe| bowery_analysis::provenance::setid_bits(exe));
    let setid_reported = if let Some(exe) = exec.exe_path.as_ref()
        && let Some((setuid, setgid)) = setid
        && let Some((rule_id, severity, why)) =
            bowery_analysis::provenance::setid_finding(setuid, setgid, exec_provenance)
    {
        warn!(
            rule = rule_id,
            exe = %exe.display(),
            pid = exec.pid,
            "set-id binary finding"
        );
        fold_finding(ctx, &mut verdict, rule_id, severity, why.to_string());
        true
    } else {
        false
    };

    // A packaged binary that no longer matches its package is a finding
    // in its own right, and has to say so. `adjust_score` above raises
    // suspicion to 1.0 without recording a rule hit, so the alert was
    // attributed to whatever score it overwrote — `baseline.rarity` —
    // and thirty days of "a system binary was rewritten" reached the
    // operator labelled "this host has not run this before".
    //
    // Skipped when the set-id rule already fired: that one describes the
    // same file more precisely, and two hits at 1.0 would leave which of
    // them names the alert down to the order they were pushed in.
    if exec_provenance == bowery_analysis::provenance::Provenance::PackagedModified
        && !setid_reported
    {
        let (rule_id, severity, why) = bowery_analysis::provenance::modified_finding();
        warn!(
            rule = rule_id,
            exe = exec.exe_path.as_ref().map(|e| e.display().to_string()),
            pid = exec.pid,
            "packaged binary no longer matches what the package installed"
        );
        fold_finding(ctx, &mut verdict, rule_id, severity, why.to_string());
    }

    // Privilege transition: did this process reach root, and if so, how?
    //
    // The uid on the event is the *real* uid — `bpf_get_current_uid_gid`
    // returns `current_uid()`, not the effective one — which is the same
    // thing `pid_uid` reads for the parent, so the two are comparable.
    // That matters: a setuid binary changes the effective uid while the
    // real one still names whoever ran it, and comparing across the two
    // would call every `sudo` a transition and every real one nothing.
    //
    // Read *before* the parent can exit. Even so it is often gone, which
    // is why an unknown parent reports nothing rather than guessing.
    if ctx.detection.uid_transitions && exec.uid == 0 {
        let parent_uid = bowery_events::enrich::pid_uid(exec.ppid);
        // Resolving the parent's provenance costs a sha256 and a package
        // lookup, so it is done only once the cheap preconditions hold:
        // a root process whose parent is not root. That is rare — on an
        // ordinary host it is `sudo` and little else — so the expensive
        // half runs only where an alert was otherwise about to be
        // raised.
        let helper = if parent_uid.is_some_and(|u| u != 0) {
            // Two sanctioned shapes, and the second was missing.
            //
            // `sudo` forks, so the helper is the parent. `pkexec` execs
            // in place, so the helper is *this pid's previous exec* and
            // neither the parent nor the current binary is set-id:
            //
            //   pid 563558  uid 1000  /usr/bin/pkexec  <- the helper
            //   pid 563558  uid 0     /usr/bin/dash    <- the transition
            //
            // The parent there is `update-notifier`, which is not set-id,
            // so the rule fired. On this fleet that shape accounts for a
            // large share of `privesc.uid_transition_no_helper` — 206
            // fires in a fortnight, and Ubuntu's update-notifier runs on
            // a timer.
            if let Some(check) = self_exec_privilege_helper(ctx, &exec).await {
                check
            } else {
                // The parent's binary, from three sources in order
                // of directness: /proc while it lives, the exec we
                // watched for that pid, and — for a pid that never
                // exec'd at all — the fork that created it.
                //
                // That last one is the `sudo` shape and it is the
                // whole of what remained: sudo forks, the fork
                // execs the target as root, and the intermediate
                // pid is in no exec event because inheriting an
                // image through fork is not an exec.
                let remembered = remembered_parent_exe(&ctx.procs, exec.ppid, exec.ts);
                parent_privilege_helper(exec.ppid, &ctx.packages, remembered).await
            }
        } else {
            crate::agent::HelperCheck::Helper
        };
        if let Some(hit) = bowery_analysis::uid_transition(
            exec.uid,
            parent_uid,
            exec_provenance,
            setid.is_some_and(|(setuid, _)| setuid),
            helper.is_helper(),
        ) {
            // Say which check declined the exemption. Without it, an
            // ordinary `sudo`-driven deploy and a real escalation
            // produce identical lines.
            warn!(
                rule = hit.rule_id,
                pid = exec.pid,
                ppid = exec.ppid,
                parent_uid,
                declined = ?helper,
                "privilege transition to root"
            );
            let why = format!("{}{}", hit.why, helper.why());
            fold_finding(ctx, &mut verdict, hit.rule_id, hit.severity, why);
        }
    }

    // Discovery: one recon command is nothing; five different ones from
    // the same parent in a minute is someone working out where they are.
    //
    // Folded into this exec's verdict rather than emitted separately —
    // the command that completes the burst is the one an operator wants
    // to see, and it already carries the ancestry that says who ran it.
    if ctx.detection.discovery_bursts
        && let Some(name) = exec
            .exe_path
            .as_ref()
            .map(|p| p.display().to_string())
            .or_else(|| (!exec.comm.is_empty()).then(|| exec.comm.clone()))
        && let Some(burst) = ctx
            .discovery
            .observe(exec.ppid, &name, std::time::Instant::now())
    {
        warn!(
            rule = bowery_analysis::escalation::DISCOVERY_RULE_ID,
            pid = exec.pid,
            ppid = exec.ppid,
            commands = %burst.commands.join(","),
            "reconnaissance burst"
        );
        fold_finding(
            ctx,
            &mut verdict,
            bowery_analysis::escalation::DISCOVERY_RULE_ID,
            0.75,
            bowery_analysis::escalation::discovery_rationale(&burst),
        );
    }

    // Switching a defence off. Read from the arguments, which the
    // sensor has carried all along and nothing scored — `iptables` and
    // `nft` were only ever counted as reconnaissance, so a bare
    // `iptables -F` needed four other recon commands to be noticed.
    let child_label = exec
        .exe_path
        .as_ref()
        .map(|p| {
            let s = p.display().to_string();
            s.strip_suffix(" (deleted)").unwrap_or(&s).to_string()
        })
        .or_else(|| (!exec.comm.is_empty()).then(|| exec.comm.clone()));

    if ctx.detection.defense_tampering
        && let Some(ref child_exe) = child_label
        && let Some(hit) = bowery_analysis::defense::classify(child_exe, &exec.args)
    {
        warn!(
            rule = hit.rule_id,
            pid = exec.pid,
            exe = %child_exe,
            "a host defence was switched off"
        );
        fold_finding(ctx, &mut verdict, hit.rule_id, hit.severity(), hit.why);
    }

    // Lineage: who asked for this?
    //
    // Every binary a lineage rule names is legitimate somewhere — `sh`
    // and `curl` are not suspicious. The parent is the signal, and it is
    // one comparison against data the sensor now carries.
    //
    // Applied after provenance on purpose: `/bin/sh` is a packaged,
    // unmodified binary and would otherwise be damped to 15% precisely
    // when nginx started it.
    if !exec.parent_comm.is_empty()
        && let Some(ref child) = child_label
        && let Some(hit) =
            bowery_analysis::lineage::classify_exec(&exec.parent_comm, child, &exec.args)
    {
        warn!(
            rule = hit.rule_id,
            parent = %exec.parent_comm,
            child = %child,
            pid = exec.pid,
            "lineage hit"
        );
        fold_finding(
            ctx,
            &mut verdict,
            hit.rule_id,
            hit.severity,
            format!("{} spawned {}: {}", exec.parent_comm, child, hit.why),
        );
    }
    let verdict = verdict;

    if let Some(sha) = sha_opt {
        let baseline_for_write = ctx.baseline.clone();
        let outcome =
            match tokio::task::spawn_blocking(move || baseline_for_write.upsert_binary(&sha)).await
            {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(e)) => {
                    warn!(pid = exec.pid, error = %e, "ctx.baseline upsert failed");
                    return;
                }
                Err(e) => {
                    warn!(pid = exec.pid, error = %e, "ctx.baseline task panicked");
                    return;
                }
            };

        if ctx
            .described
            .check_and_record("descriptor", &sha_to_hex(&sha))
        {
            let descriptor = describe_binary(&exec, ctx);
            let baseline = ctx.baseline.clone();
            if let Ok(Err(e)) =
                tokio::task::spawn_blocking(move || baseline.record_descriptor(&sha, &descriptor))
                    .await
            {
                debug!(pid = exec.pid, error = %e, "binary descriptor write failed");
            }
        }

        let _ = ctx
            .events_tx
            .send(AgentEvent::BinaryRecorded { sha, outcome });
    }

    let mut context = exec_context(&exec);
    if let (Some(ht), Some(lead_hit)) = (ctx.honeytokens.as_ref(), token_hits.first()) {
        let exe_s = exec.exe_path.as_ref().map(|p| p.display().to_string());
        let attr = crate::honeytokens::attribute_actor(exec.pid, &exec.comm, exe_s.as_deref());
        context.push(bowery_proto::Attribute::new(
            "lure_id",
            lead_hit.lure_id.clone(),
        ));
        context.push(bowery_proto::Attribute::new(
            "token_encoding",
            lead_hit.encoding.as_str(),
        ));
        context.push(bowery_proto::Attribute::new(
            "token_lifecycle",
            lead_hit.lifecycle.as_str(),
        ));
        context.push(bowery_proto::Attribute::new(
            "token_epoch",
            lead_hit.epoch.to_string(),
        ));
        context.push(bowery_proto::Attribute::new(
            "token_blind_hash",
            lead_hit.blind_hash_hex.clone(),
        ));
        context.push(bowery_proto::Attribute::new(
            "actor_class",
            attr.actor_class,
        ));
        if let Some(ref h) = attr.harness_match {
            context.push(bowery_proto::Attribute::new("actor_harness", h.clone()));
        }
        context.push(bowery_proto::Attribute::new(
            "response_mode",
            ht.response_mode().as_str(),
        ));
    }

    let mut llm_ctx = AnalysisContext::new(verdict.clone())
        .with_exe_pid(exec.pid)
        .with_exe_comm(exec.comm.clone())
        .with_exe_start_ticks(exe_start_ticks)
        .with_exe_proc_inode(exe_proc_inode)
        .with_exe_file_inode(exe_file_inode.or(exe_proc_inode))
        .with_role_summary(crate::agent::current_role_summary(&ctx.role_summary));
    if verdict.suspicion >= ctx.llm_threshold || verdict.suspicion >= ctx.whisper_threshold {
        llm_ctx =
            llm_ctx.with_recent_events(fetch_recent_events(ctx, exec.pid, Some(exec.ppid)).await);
    }
    if let Some(sha) = sha_opt.as_ref() {
        llm_ctx = llm_ctx.with_exe_sha256(sha);
    }
    for a in &context {
        llm_ctx.extra.push((a.key.clone(), a.value.clone()));
    }
    if let Some(p) = exec.exe_path.as_ref() {
        llm_ctx = llm_ctx.with_exe_path(p.clone());
    }
    if !exec.args.is_empty() {
        llm_ctx = llm_ctx.with_args(exec.args.clone());
    }

    // Phase 4 + 5 routing: when the whisper threshold is met AND we have
    // a SHA-256 to ask peers about, defer the LLM submission to
    // whisper_qa_task so the LLM sees peer sightings. Otherwise submit
    // directly with no neighborhood context.
    let going_through_whisper = sha_opt.is_some() && verdict.suspicion >= ctx.whisper_threshold;
    if !going_through_whisper && verdict.suspicion >= ctx.llm_threshold {
        let episode_id = verdict.episode_id.clone();
        if let Err(reason) = ctx.llm_submitter.submit(llm_ctx.clone()) {
            let _ = ctx.events_tx.send(AgentEvent::LlmShed {
                episode_id,
                reason: reason.into(),
            });
        }
    }

    if let (true, Some(sha)) = (going_through_whisper, sha_opt)
        && let Err(e) = ctx
            .whisper_qa_tx
            .send(WhisperQaTrigger {
                episode_id: verdict.episode_id.clone(),
                sha,
                ctx: llm_ctx.clone(),
            })
            .await
    {
        debug!(error = %e, "whisper Q&A trigger channel closed");
    }

    if verdict.suspicion >= ctx.alert_threshold {
        let rationale = leading_rule_message(&verdict)
            .unwrap_or_else(|| "pre-filter score above threshold".to_string());
        let alert = crate::alert_builder::AlertBuilder::new(
            ctx.originator_fp,
            &ctx.backend_label,
            leading_rule_id(&verdict),
            verdict.episode_id.clone(),
            verdict.suspicion,
            rationale,
        )
        .subject(
            exec.exe_path
                .as_ref()
                .map_or_else(|| exec.comm.clone(), |p| p.display().to_string()),
        )
        .exe_sha256_hex(sha_opt.as_ref().map(sha_to_hex).unwrap_or_default())
        .context(context.clone())
        .build();
        let episode_id = alert.episode_id.clone();
        let suspicion = alert.suspicion;
        let appended = ctx.inbox.append(alert);
        if appended.stored() {
            let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
                episode_id: episode_id.clone(),
                suspicion,
            });
            maybe_emit_bundle(
                ctx,
                crate::bundler::BundleObservation {
                    episode_id,
                    rule_id: leading_rule_id(&verdict).clone(),
                    suspicion,
                    summary: leading_rule_message(&verdict)
                        .unwrap_or_else(|| "suspicious exec".to_string()),
                    pid: Some(exec.pid),
                    exe_path: exec.exe_path.as_ref().map(|p| p.display().to_string()),
                    ts: std::time::Instant::now(),
                },
            )
            .await;
        }
    }

    let _ = ctx.events_tx.send(AgentEvent::EpisodeAnalyzed { verdict });
}

struct InPlaceTriage<'a> {
    rule_id: &'static str,
    episode_id: &'a str,
    suspicion: f32,
    why: &'a str,
    subject: Option<String>,
    pid: Option<u32>,
    ppid: Option<u32>,
    exe_path: Option<std::path::PathBuf>,
    comm: Option<String>,
    extra: Vec<(String, String)>,
}

/// Fetch a bounded 60-second process-tree window from `bowery_eventlog`.
/// Returns an empty vector cleanly if the event log is disabled or busy.
async fn fetch_recent_events(
    ctx: &PipelineContext,
    pid: u32,
    parent_pid: Option<u32>,
) -> Vec<String> {
    let Some(store) = ctx.eventlog_store.clone() else {
        return Vec::new();
    };
    let ref_ts = current_unix_ms();
    let since_ts = ref_ts.saturating_sub(60_000);
    tokio::task::spawn_blocking(move || {
        store
            .recent_process_window(pid, parent_pid, since_ts, 8)
            .map(|rows| {
                rows.into_iter()
                    .map(|r| r.format_for_prompt(ref_ts))
                    .collect()
            })
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default()
}

/// Submit a secondary, non-blocking `refine_in_place` LLM triage pass with
/// real host role summary and recent process activity.
async fn submit_in_place_triage(ctx: &PipelineContext, req: InPlaceTriage<'_>) {
    if req.suspicion < ctx.llm_threshold {
        return;
    }
    let mut llm_ctx = AnalysisContext::new(bowery_analysis::Verdict {
        episode_id: req.episode_id.to_string(),
        suspicion: req.suspicion,
        score: bowery_analysis::BinaryScore {
            value: req.suspicion,
            baseline_seen_count: 0,
            reason: format!("rule `{}`", req.rule_id),
        },
        rule_hits: vec![bowery_analysis::RuleHit {
            rule_id: req.rule_id,
            severity: bowery_analysis::RuleSeverity::from_weight(req.suspicion),
            reason: req.why.to_string(),
        }],
    })
    .with_role_summary(crate::agent::current_role_summary(&ctx.role_summary))
    .refining_in_place();

    if let Some(pid) = req.pid {
        llm_ctx = llm_ctx
            .with_exe_pid(pid)
            .with_recent_events(fetch_recent_events(ctx, pid, req.ppid).await);
    }
    if let Some(comm) = req.comm {
        llm_ctx = llm_ctx.with_exe_comm(comm);
    }
    if let Some(exe) = req.exe_path {
        llm_ctx = llm_ctx.with_exe_path(exe);
    }
    if let Some(subject) = req.subject {
        llm_ctx = llm_ctx.with_subject(subject);
    }
    llm_ctx.extra = req.extra;

    if let Err(reason) = ctx.llm_submitter.submit(llm_ctx) {
        let _ = ctx.events_tx.send(AgentEvent::LlmShed {
            episode_id: req.episode_id.to_string(),
            reason: reason.into(),
        });
    }
}

/// Feed an alert into [`crate::bundler::AlertBundler`], emitting a single
/// deterministic `incident.bundle` alert when a multi-rule burst crosses the
/// threshold and optionally asking the LLM for one cohesive incident summary.
async fn maybe_emit_bundle(ctx: &PipelineContext, obs: crate::bundler::BundleObservation) {
    let Some(bundle) = ctx.bundler.observe(obs) else {
        return;
    };
    ctx.detections.record(crate::bundler::BUNDLE_RULE_ID);
    let count = bundle.member_episodes.len();
    let rules_csv = bundle.rules.join(", ");
    let episodes_csv = bundle.member_episodes.join(", ");
    let why = format!(
        "correlated {count} alerts across {} rules for {} within 60s: {rules_csv}",
        bundle.rules.len(),
        bundle.key
    );
    let alert = crate::alert_builder::AlertBuilder::new(
        ctx.originator_fp,
        &ctx.backend_label,
        crate::bundler::BUNDLE_RULE_ID,
        bundle.episode_id.clone(),
        bundle.max_suspicion,
        why.clone(),
    )
    .subject(
        bundle
            .exe_path
            .clone()
            .unwrap_or_else(|| bundle.key.clone()),
    )
    .context(vec![
        bowery_proto::Attribute::new("bundle_key", bundle.key.clone()),
        bowery_proto::Attribute::new("bundle_count", count.to_string()),
        bowery_proto::Attribute::new("bundle_rules", rules_csv.clone()),
        bowery_proto::Attribute::new("bundle_episodes", episodes_csv.clone()),
    ])
    .build();
    let appended = ctx.inbox.append(alert);
    if appended.stored() {
        let _ = ctx.events_tx.send(AgentEvent::AlertEmitted {
            episode_id: bundle.episode_id.clone(),
            suspicion: bundle.max_suspicion,
        });
        let mut extra = vec![
            ("bundle_key".to_string(), bundle.key),
            ("bundle_count".to_string(), count.to_string()),
            ("bundle_rules".to_string(), rules_csv),
            ("bundle_episodes".to_string(), episodes_csv),
        ];
        for (i, s) in bundle.summaries.iter().take(6).enumerate() {
            extra.push((format!("member_{}", i + 1), s.clone()));
        }
        submit_in_place_triage(
            ctx,
            InPlaceTriage {
                rule_id: crate::bundler::BUNDLE_RULE_ID,
                episode_id: &bundle.episode_id,
                suspicion: bundle.max_suspicion,
                why: &why,
                subject: bundle.exe_path.clone(),
                pid: bundle.pid,
                ppid: None,
                exe_path: bundle.exe_path.map(std::path::PathBuf::from),
                comm: None,
                extra,
            },
        )
        .await;
    }
}

#[cfg(test)]
mod remembered_parent_exe_tests {
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use super::remembered_parent_exe;
    use crate::proc_table::ProcTable;

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    /// The `sudo` shape, as the fleet produced it:
    ///
    ///     578630  ppid=577587  uid=1000  /usr/bin/sudo
    ///     578632  ppid=578631  uid=0     /usr/bin/install
    ///
    /// pid 578631 execs nothing. Resolving it needs the fork.
    #[test]
    fn a_forked_parent_resolves_through_the_pid_that_forked_it() {
        let procs = ProcTable::new(Duration::from_mins(5));
        procs.record(578_630, Path::new("/usr/bin/sudo"), at(1000));
        procs.record_fork(578_630, 578_631, at(1001));

        assert_eq!(
            remembered_parent_exe(&procs, 578_631, at(1002)).as_deref(),
            Some(Path::new("/usr/bin/sudo")),
            "the helper that granted the privilege must be reachable"
        );
    }

    /// A parent that exec'd itself needs no fork record — that is the
    /// direct case and it must keep working.
    #[test]
    fn a_parent_that_exec_d_is_resolved_directly() {
        let procs = ProcTable::new(Duration::from_mins(5));
        procs.record(4242, Path::new("/usr/bin/sudo"), at(1000));
        assert_eq!(
            remembered_parent_exe(&procs, 4242, at(1001)).as_deref(),
            Some(Path::new("/usr/bin/sudo"))
        );
    }

    /// Nothing observed, nothing claimed. This value *exempts* a
    /// privilege transition, so inventing one is a missed escalation.
    #[test]
    fn an_unobserved_parent_resolves_to_nothing() {
        let procs = ProcTable::new(Duration::from_mins(5));
        assert!(remembered_parent_exe(&procs, 578_631, at(1002)).is_none());

        // A fork whose parent never exec'd is equally useless: the
        // chain has to end at a binary.
        procs.record_fork(111, 222, at(1000));
        assert!(
            remembered_parent_exe(&procs, 222, at(1001)).is_none(),
            "a fork of something we never saw exec explains nothing"
        );
    }

    /// Stale records must not vouch: past the TTL the pid may have been
    /// reused, and a reused pid would exempt a transition nothing
    /// granted.
    #[test]
    fn a_stale_fork_resolves_to_nothing() {
        let procs = ProcTable::new(Duration::from_mins(5));
        procs.record(578_630, Path::new("/usr/bin/sudo"), at(1000));
        procs.record_fork(578_630, 578_631, at(1000));
        assert!(remembered_parent_exe(&procs, 578_631, at(1000 + 600)).is_none());
    }
}
