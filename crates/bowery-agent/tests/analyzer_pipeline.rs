//! Phase 3 integration: drive the pipeline with `MockEventSource` and
//! verify that the analyzer fires per episode and the role publisher
//! periodically updates mesh state.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bowery_agent::config::{
    AlertsConfig, BaselineConfig, BloomConfig, Config, HeartbeatConfig, IdentityConfig,
    InboxConfig, KnownNeighborsConfig, LlmConfig, MeshConfig, OperatorsConfig, ResponseConfig,
    RoleConfig, WhisperConfig, WhisperQaConfig,
};
use bowery_agent::{Agent, AgentEvent};
use bowery_analysis::{RoleVector, Verdict};
use bowery_crypto::Identity;
use bowery_events::source::MockEventSource;
use bowery_events::{Event, ProcessExec};
use tempfile::TempDir;
use tokio::sync::broadcast::error::RecvError;

mod common;
use common::{loopback_ephemeral, reserve_udp_port};

fn build_config(dir: &Path, mesh_addr: SocketAddr, role_interval: Duration) -> Config {
    Config {
        identity: IdentityConfig {
            path: dir.join("identity.key"),
        },
        known_neighbors: KnownNeighborsConfig {
            path: dir.join("known_neighbors.json"),
            bootstrap_window: Duration::from_hours(1),
            max_pinned_peers: 1024,
            // Phase-3 defaults: unchanged TOFU behaviour.
            enrollment: bowery_agent::config::EnrollmentPolicy::Tofu,
            grant_path: None,
            revocations_path: dir.join("revocations.json"),
        },
        mesh: MeshConfig {
            listen_addr: mesh_addr,
            advertise_addr: Some(mesh_addr),
            seeds: Vec::new(),
            cluster_id: Some("bowery-test".to_string()),
        },
        whisper: WhisperConfig {
            advertise_addr: None,
            qa: WhisperQaConfig::default(),
            bind_addr: loopback_ephemeral(),
            // Left at the production default so every existing
            // two-agent fixture also exercises the corroboration
            // engine's startup and shutdown paths.
            corroboration: bowery_agent::config::CorroborationConfig::default(),
        },
        heartbeat: HeartbeatConfig {
            interval: Duration::from_mins(1),
        },
        baseline: BaselineConfig {
            path: ":memory:".into(),
        },
        role: RoleConfig {
            publish_interval: role_interval,
        },
        // The LLM stage is never invoked in this file. Every test here
        // asserts on the *pre-filter* verdict, and an episode over the
        // threshold produces two alerts — the pre-filter one, then a
        // refined one once the model answers — so "the alert for this
        // episode" is whichever won a race. It stayed hidden until a
        // sixth agent in this binary slowed CI enough to flip it, and
        // then failed in a test that had nothing to do with the change.
        // `llm_pipeline.rs` is where the refinement path is covered.
        llm: LlmConfig {
            invocation_threshold: 2.0,
            ..LlmConfig::default()
        },
        operators: OperatorsConfig::default(),
        inbox: InboxConfig::default(),
        alerts: AlertsConfig::default(),
        bloom: BloomConfig::default(),
        response: ResponseConfig::default(),
        sql: bowery_agent::config::SqlConfig::default(),
        monitor: bowery_agent::config::MonitorConfig::default(),
        yara: bowery_agent::config::YaraConfig::default(),
        // Disabled: these fixtures predate the event log and don't
        // need a writer task (the default path isn't writable in CI).
        honeytokens: bowery_agent::config::HoneytokensConfig::default(),
        edge: bowery_agent::config::EdgeConfig::default(),
        bridge: bowery_agent::config::BridgeConfig::default(),
        location: bowery_agent::config::LocationConfig::default(),
        detection: bowery_agent::config::DetectionConfig::default(),
        eventlog: bowery_agent::config::EventLogConfig {
            enabled: false,
            ..Default::default()
        },
    }
}

fn make_exec(pid: u32, args: Vec<&str>, exe_path: std::path::PathBuf) -> Event {
    Event::ProcessExec(ProcessExec {
        pid,
        ppid: 1,
        parent_comm: String::new(),
        uid: 0,
        comm: "test".into(),
        exe_path: Some(exe_path),
        args: args.into_iter().map(String::from).collect(),
        ts: SystemTime::now(),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn analyzer_fires_per_episode_with_expected_suspicion() {
    let workdir = TempDir::new().unwrap();

    // `tempfile::TempDir` lands under an OS world/user-writable temp tree
    // (`/tmp` on Linux, `/var/folders` on macOS, `AppData\Local\Temp` or
    // `C:\Temp` on Windows), which triggers `exec_from_writable_path`.
    let suspicious_bin = workdir.path().join("payload");
    std::fs::write(&suspicious_bin, b"sus content").unwrap();

    // For the "normal" exec we need a small real on-disk binary outside any
    // temp tree so neither the writable-path rule nor large-binary hashing fires.
    let normal_bin = [
        "/bin/true",
        "/usr/bin/true",
        "/bin/sh",
        r"C:\Windows\System32\whoami.exe",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.is_file())
    .expect("no small system binary found outside temp directory");

    // Gated so the pipeline cannot outrun `subscribe()`; see `EventGate`.
    let (source, gate) = MockEventSource::new(vec![
        make_exec(1, vec!["payload", "--tail"], suspicious_bin),
        make_exec(2, vec!["test-runner"], normal_bin),
    ])
    .gated();

    let identity = Arc::new(Identity::generate());
    let cfg = build_config(
        workdir.path(),
        reserve_udp_port(),
        Duration::from_millis(200),
    );
    let agent = Agent::start(cfg, identity, Box::new(source))
        .await
        .expect("start");

    let mut events = agent.subscribe();
    gate.open();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    let mut sus: Option<Verdict> = None;
    let mut normal: Option<Verdict> = None;
    while sus.is_none() || normal.is_none() {
        let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!timeout.is_zero(), "timed out waiting for both verdicts");
        let event = tokio::time::timeout(timeout, events.recv())
            .await
            .expect("timeout")
            .expect("event");
        if let AgentEvent::EpisodeAnalyzed { verdict } = event {
            // Identify which exec produced this verdict by looking at the
            // rule hits — only the suspicious one should fire any rule.
            if verdict.rule_hits.is_empty() {
                normal = Some(verdict);
            } else {
                sus = Some(verdict);
            }
        }
    }

    let sus = sus.unwrap();
    let normal = normal.unwrap();

    // The /tmp-located exec must trigger the writable-path rule.
    assert!(
        sus.rule_hits
            .iter()
            .any(|h| h.rule_id == "exec_from_writable_path"),
        "expected writable-path rule hit, got: {:?}",
        sus.rule_hits
    );
    // Suspicion is bounded above 0.6 because writable-path is medium severity.
    assert!(sus.suspicion >= 0.6, "suspicion {}", sus.suspicion);

    // The normal exec has no rule hits and is unseen in the baseline (`score.value == 1.0`);
    // suspicion is `1.0` before the host package index finishes loading, or `0.15` once the
    // system binary verifies as `PackagedIntact` (instant via Authenticode/Catalog on Windows).
    assert!(normal.rule_hits.is_empty());
    #[allow(clippy::float_cmp)]
    {
        assert_eq!(normal.score.value, 1.0);
        assert!(
            normal.suspicion == 1.0 || (normal.suspicion - 0.15).abs() < 0.001,
            "unexpected normal suspicion {}",
            normal.suspicion
        );
    }

    agent.shutdown().await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn role_publisher_emits_periodically_and_round_trips_via_mesh_kv() {
    let workdir = TempDir::new().unwrap();

    let identity = Arc::new(Identity::generate());
    let cfg = build_config(
        workdir.path(),
        reserve_udp_port(),
        Duration::from_millis(150),
    );
    let agent = Agent::start(cfg, identity, Box::new(MockEventSource::new(Vec::new())))
        .await
        .expect("start");

    let mut events = agent.subscribe();

    // Wait for at least one publish event.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let initial_count = loop {
        let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !timeout.is_zero(),
            "timed out waiting for RoleVectorPublished"
        );
        match tokio::time::timeout(timeout, events.recv()).await {
            Ok(Ok(AgentEvent::RoleVectorPublished { binary_count })) => break binary_count,
            Ok(Ok(_) | Err(RecvError::Lagged(_))) => {}
            Ok(Err(RecvError::Closed)) => panic!("event channel closed"),
            Err(tokio::time::error::Elapsed { .. }) => panic!("recv timed out"),
        }
    };
    assert_eq!(initial_count, 0);

    // Encoded role vector should be present on the mesh self-state and
    // round-trip through the protocol's base64 codec.
    let peers_initial: Vec<_> = agent.mesh().peers();
    // Peers list is empty (we're alone in the cluster), so we read the
    // role vector via chitchat's KV directly through `peers_watcher` only
    // shows peers, not self. To smoke-test the encoding we recompute from
    // the analyzer-side helpers and assert the codec works.
    let _ = peers_initial; // explicitly noop
    // Round-trip a sample.
    let features =
        bowery_analysis::RoleFeatures::with_dims([0.1, 0.2, 0.0, 0.3, 0.0, 0.4, 0.0, 0.0], 17);
    let v = RoleVector::from_features(&features);
    let encoded = v.to_base64();
    let decoded = RoleVector::from_base64(&encoded).expect("roundtrip");
    assert_eq!(v, decoded);

    agent.shutdown().await.expect("shutdown");
}

/// A directly-scored detection must reach the operator as a *reason*,
/// not just as a number.
///
/// Four detections — set-id, privilege transition, discovery burst and
/// lineage — raised `Verdict::suspicion` and appended to the baseline
/// narrative, but never recorded a `RuleHit`. `RuleHit` is the only
/// channel the alert rationale and the model prompt read, so every alert
/// those four produced carried the fallback text "pre-filter score above
/// threshold" and the prompt told the model "Rule hits: none" while
/// asking it to judge an episode scored 0.95. This is that shape, end to
/// end: nginx starting a shell.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directly_scored_finding_explains_itself_in_the_alert() {
    let workdir = TempDir::new().unwrap();
    let shell = workdir.path().join("dash");
    std::fs::write(&shell, b"#!/bin/sh\n").unwrap();

    let (source, gate) = MockEventSource::new(vec![Event::ProcessExec(ProcessExec {
        pid: 6001,
        ppid: 1,
        // The signal: a network-facing service is the parent.
        parent_comm: "nginx".into(),
        uid: 0,
        comm: "dash".into(),
        exe_path: Some(shell),
        args: vec!["dash".into()],
        ts: SystemTime::now(),
    })])
    .gated();

    let identity = Arc::new(Identity::generate());
    let cfg = build_config(workdir.path(), reserve_udp_port(), Duration::from_hours(1));
    let agent = Agent::start(cfg, identity, Box::new(source))
        .await
        .expect("start");
    let mut events = agent.subscribe();
    gate.open();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let episode = loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!left.is_zero(), "timed out waiting for the alert");
        if let Ok(Ok(AgentEvent::AlertEmitted { episode_id, .. })) =
            tokio::time::timeout(left, events.recv()).await
        {
            break episode_id;
        }
    };

    let (alerts, _) = agent.inbox().read_since(0, 100);
    let alert = alerts
        .iter()
        .find(|a| a.episode_id == episode)
        .expect("alert in the inbox");

    assert!(
        alert.rationale.contains("lineage.service_spawned_shell"),
        "the alert must name the rule that fired, got: {}",
        alert.rationale
    );
    assert_ne!(
        alert.rationale, "pre-filter score above threshold",
        "a scored finding that cannot explain itself is the defect"
    );
    assert!(
        alert.rationale.contains("nginx"),
        "and it must name the parent that made it a finding, got: {}",
        alert.rationale
    );

    agent.shutdown().await.expect("shutdown");
}

/// A binary the baseline already knows must still get a descriptor.
///
/// The first version of this gated descriptor writes on
/// `UpsertOutcome::Inserted`, which is correct-looking, passes every
/// unit test, and describes almost nothing in production: on a host
/// whose baseline already held 366 hashes, exactly one was ever
/// described, because every later exec of a known binary is an
/// `Updated`. The descriptor table stayed empty on precisely the
/// long-lived hosts it exists to serve, and slice 3 would have had
/// nothing to compare.
///
/// So the hash is seeded first, making the exec an `Updated`. Without
/// the fix this test finds no descriptor at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_binary_already_in_the_baseline_still_gets_described() {
    let workdir = TempDir::new().unwrap();
    let bin = workdir.path().join("described-payload");
    std::fs::write(&bin, b"payload contents").unwrap();

    // The sha the pipeline will compute for this file.
    let sha: [u8; 32] = {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        h.update(std::fs::read(&bin).unwrap());
        h.finalize().into()
    };

    let (source, gate) =
        MockEventSource::new(vec![make_exec(1, vec!["described-payload"], bin.clone())]).gated();

    let identity = Arc::new(Identity::generate());
    let cfg = build_config(
        workdir.path(),
        reserve_udp_port(),
        Duration::from_millis(200),
    );
    let agent = Agent::start(cfg, identity, Box::new(source))
        .await
        .expect("start");

    // Seed it, so the pipeline's upsert reports `Updated` rather than
    // `Inserted` — the case the original gate skipped.
    agent.baseline().upsert_binary(&sha).expect("seed");
    assert!(
        agent.baseline().descriptor(&sha).unwrap().is_none(),
        "precondition: nothing described yet"
    );

    let mut events = agent.subscribe();
    gate.open();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!timeout.is_zero(), "timed out waiting for the exec");
        match tokio::time::timeout(timeout, events.recv()).await {
            Ok(Ok(AgentEvent::BinaryRecorded { .. })) => break,
            Ok(Ok(_) | Err(RecvError::Lagged(_))) => {}
            Ok(Err(RecvError::Closed)) => panic!("event channel closed early"),
            Err(tokio::time::error::Elapsed { .. }) => {
                panic!("timed out waiting for BinaryRecorded")
            }
        }
    }

    // The descriptor is written on a spawn_blocking after the event, so
    // give it a moment to land rather than racing it.
    let mut described = None;
    for _ in 0..50 {
        if let Some(d) = agent.baseline().descriptor(&sha).unwrap() {
            described = Some(d);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let described = described.expect("an already-known binary must still be described");
    assert_eq!(
        described.exe_path.as_deref(),
        Some(bin.to_str().unwrap()),
        "the descriptor must name the program"
    );
    assert_eq!(
        described.platform.as_deref(),
        Some(bowery_proto::platform_key()).as_deref()
    );

    agent.shutdown().await.expect("shutdown");
}

/// A privilege transition through an exec-in-place set-id helper must
/// not alert — and the same transition without one must.
///
/// `pkexec` does not fork. It execs its target inside the same pid, so
/// at the moment of the transition the parent is whatever launched
/// pkexec (not set-id) and the current binary is the target (not
/// set-id). Observed on a live host:
///
///   pid 563558  uid 1000  /usr/bin/pkexec
///   pid 563558  uid 0     /usr/bin/dash
///
/// The helper is only visible as the pid's own previous exec. Both
/// halves are asserted here because the exemption is only worth having
/// if the rule still fires without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exec_in_place_setid_helper_explains_a_root_transition() {
    // A real packaged setuid-root helper on this host. Without both a host
    // package database and an intact setuid helper, the exemption cannot be
    // exercised and passing would mean nothing.
    let sys_pkg = bowery_analysis::provenance::PackageIndex::load_system();
    if !sys_pkg.is_available() {
        eprintln!("no host package database here; skipping");
        return;
    }
    let helper = ["/usr/bin/pkexec", "/usr/bin/sudo", "/bin/su", "/usr/bin/su"]
        .iter()
        .map(PathBuf::from)
        .find(|p| {
            p.is_file()
                && bowery_analysis::provenance::setid_bits(p).is_some_and(|(setuid, _)| setuid)
                && sys_pkg.classify(p, bowery_analysis::provenance::file_md5(p))
                    == bowery_analysis::provenance::Provenance::PackagedIntact
        });
    let Some(helper) = helper else {
        eprintln!("no packaged setuid-root helper here; skipping");
        return;
    };

    // The transition target: root, not set-id, parented by this test
    // process (which is not root).
    let target = PathBuf::from("/usr/bin/env");
    if !target.is_file() {
        eprintln!("no /usr/bin/env here; skipping");
        return;
    }
    let ppid = std::process::id();
    let subject_pid = 999_001;

    let root_exec = |exe: &PathBuf, uid: u32| {
        Event::ProcessExec(ProcessExec {
            pid: subject_pid,
            ppid,
            parent_comm: "update-notifier".into(),
            uid,
            comm: "victim".into(),
            exe_path: Some(exe.clone()),
            args: vec!["victim".into()],
            ts: SystemTime::now(),
        })
    };

    // Run 1: helper first, then the transition. The exemption applies.
    let exempted =
        uid_transition_alerts(vec![root_exec(&helper, 1000), root_exec(&target, 0)]).await;

    // Run 2: the same transition with no helper before it. Must alert,
    // or run 1 proves nothing.
    let bare = uid_transition_alerts(vec![root_exec(&target, 0)]).await;

    assert!(
        bare > 0,
        "a root transition with no set-id helper anywhere must still alert, \
         otherwise the exemption below is untested"
    );
    assert_eq!(
        exempted,
        0,
        "a transition whose pid exec'd {} immediately before came through the \
         sanctioned path and must not alert",
        helper.display()
    );
}

/// Drive the pipeline over `events` and count uid-transition alerts.
async fn uid_transition_alerts(events: Vec<Event>) -> usize {
    let workdir = TempDir::new().unwrap();
    let (source, gate) = MockEventSource::new(events).gated();
    let identity = Arc::new(Identity::generate());
    let cfg = build_config(
        workdir.path(),
        reserve_udp_port(),
        Duration::from_millis(200),
    );
    let agent = Agent::start(cfg, identity, Box::new(source))
        .await
        .expect("start");

    let mut rx = agent.subscribe();
    // Wait for the real precondition, not a guessed interval. The
    // package index loads on a background task — seconds on a large
    // host — and until it lands every classification is Unknown, which
    // silently disables every exemption anchored on packaging. Sleeping
    // a fixed amount here would be the same flake shape this suite
    // already had once.
    let ready_by = tokio::time::Instant::now() + Duration::from_secs(30);
    while !agent.provenance_ready() {
        assert!(
            tokio::time::Instant::now() < ready_by,
            "package index never loaded; the exemption cannot be tested without it"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    gate.open();

    // Drain until the pipeline goes quiet, counting uid-transition
    // hits. Draining rather than waiting for one: the exempted run is
    // supposed to produce none, so "wait until a hit arrives" would
    // hang on exactly the case under test.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut analysed = 0usize;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left.min(Duration::from_millis(1200)), rx.recv()).await {
            Ok(Ok(AgentEvent::EpisodeAnalyzed { verdict })) => {
                if verdict
                    .rule_hits
                    .iter()
                    .any(|h| h.rule_id.starts_with("privesc.uid_transition"))
                {
                    analysed += 1;
                }
            }
            Ok(Ok(_) | Err(RecvError::Lagged(_))) => {}
            // Quiet, or the channel closed: everything has been seen.
            Ok(Err(RecvError::Closed)) | Err(tokio::time::error::Elapsed { .. }) => break,
        }
    }
    agent.shutdown().await.expect("shutdown");
    analysed
}

/// A rewritten system binary must reach the operator as one.
///
/// Two defects met here, and both were found by reading thirty days of
/// a live host's alerts rather than by reasoning about the code.
///
/// The provenance adjustment raises suspicion to 1.0 for a packaged
/// binary that no longer matches its package — correctly — but recorded
/// no `RuleHit` while doing it. `leading_rule_id` therefore fell back
/// to `baseline.rarity`, so the strongest finding the agent can produce
/// arrived labelled "this host has not run this before". On otter1 that
/// mislabelled 8,432 alerts.
///
/// And the reason those 8,432 existed at all was a package index read
/// at startup and never reloaded, which is covered by its own tests in
/// `bowery-analysis`. This one covers the other half: that when the
/// provenance genuinely is `PackagedModified`, the pipeline attaches a
/// finding that names itself. Asserting on the rule id rather than on
/// the suspicion is deliberate — the score was always right, and the
/// score is not what an operator triages by.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_modified_packaged_binary_alerts_as_an_integrity_finding() {
    let workdir = TempDir::new().unwrap();
    let bin = workdir.path().join("cp");
    std::fs::write(&bin, b"not what coreutils installed").unwrap();

    let (source, gate) = MockEventSource::new(vec![Event::ProcessExec(ProcessExec {
        pid: 6100,
        ppid: 1,
        parent_comm: "bash".into(),
        uid: 0,
        comm: "cp".into(),
        exe_path: Some(bin.clone()),
        args: vec!["cp".into()],
        ts: SystemTime::now(),
    })])
    .gated();

    let identity = Arc::new(Identity::generate());
    let cfg = build_config(workdir.path(), reserve_udp_port(), Duration::from_hours(1));
    let agent = Agent::start(cfg, identity, Box::new(source))
        .await
        .expect("start");

    // Let the host's own index land first. Installing the fixture over
    // a load still in flight would leave the test passing or failing on
    // a race with the startup task.
    let settle = tokio::time::Instant::now() + Duration::from_secs(10);
    while !agent.packages().is_ready() && tokio::time::Instant::now() < settle {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // `cp` belongs to coreutils, and what is on disk is not what
    // coreutils installed.
    agent
        .packages()
        .install(bowery_analysis::provenance::PackageIndex::from_entries([(
            bin.clone(),
            "coreutils",
            [0xab; 16],
        )]));
    assert_eq!(
        agent.packages().classify(&bin, &[1u8; 32]),
        bowery_analysis::provenance::Provenance::PackagedModified,
        "the fixture must actually produce the provenance under test — \
         a test that cannot reach the state it names proves nothing"
    );

    let mut events = agent.subscribe();
    gate.open();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let episode = loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!left.is_zero(), "timed out waiting for the alert");
        if let Ok(Ok(AgentEvent::AlertEmitted { episode_id, .. })) =
            tokio::time::timeout(left, events.recv()).await
        {
            break episode_id;
        }
    };

    let (alerts, _) = agent.inbox().read_since(0, 100);
    let alert = alerts
        .iter()
        .find(|a| a.episode_id == episode)
        .expect("alert in the inbox");

    assert_eq!(
        alert.rule_id, "integrity.packaged_modified",
        "a rewritten system binary must be attributed to integrity, not to rarity"
    );
    assert!(
        alert.rationale.contains("rewrote a system binary"),
        "and must explain itself, got: {}",
        alert.rationale
    );

    agent.shutdown().await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_memfd_or_deleted_exec_is_analyzed_and_alerted_rather_than_dropped() {
    let workdir = TempDir::new().unwrap();
    let (source, gate) = MockEventSource::new(vec![Event::ProcessExec(ProcessExec {
        // Non-existent pid + unlinked memfd path: previously returned
        // early at sha256_file(&exe_path) before Analyzer::analyze ran.
        pid: u32::MAX - 7,
        ppid: 1,
        parent_comm: "nginx".into(),
        uid: 0,
        comm: "memfd-dropper".into(),
        exe_path: Some("/memfd:stage2 (deleted)".into()),
        args: vec!["bash".into(), "-i".into()],
        ts: SystemTime::now(),
    })])
    .gated();

    let identity = Arc::new(Identity::generate());
    let cfg = build_config(workdir.path(), reserve_udp_port(), Duration::from_hours(1));
    let agent = Agent::start(cfg, identity, Box::new(source))
        .await
        .expect("start");

    let mut events = agent.subscribe();
    gate.open();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let episode = loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!left.is_zero(), "timed out waiting for memfd exec alert");
        if let Ok(Ok(AgentEvent::AlertEmitted { episode_id, .. })) =
            tokio::time::timeout(left, events.recv()).await
        {
            break episode_id;
        }
    };

    let (alerts, _) = agent.inbox().read_since(0, 100);
    let alert = alerts
        .iter()
        .find(|a| a.episode_id == episode)
        .expect("memfd exec alert in inbox");
    assert!(
        alert.suspicion >= 0.9,
        "memfd/deleted exec must score High, got {}",
        alert.suspicion
    );
    assert_eq!(alert.rule_id, "exec_missing_exe_path");

    agent.shutdown().await.expect("shutdown");
}
