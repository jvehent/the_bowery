//! Phase-7 response engine integration: a high-suspicion exec
//! produces an LLM verdict whose `suggested_actions` list contains
//! `kill_process`. The agent routes that through the response engine
//! (default deny-all `NoopEngine` on a fresh agent) and emits
//! `ActionAttempted` with the resulting outcome.
//!
//! Two shapes covered:
//! - default policy → `Suppressed { reason: "policy denied" }`
//! - permissive policy with `allowed_actions = ["kill_process"]` →
//!   `Suppressed { reason: "observe-only engine" }` (`NoopEngine`
//!   never executes; the real-kill executor lands in a follow-up)

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bowery_agent::config::{
    AlertsConfig, BaselineConfig, BloomConfig, Config, HeartbeatConfig, IdentityConfig,
    InboxConfig, KnownNeighborsConfig, LlmConfig, MeshConfig, OperatorsConfig, ResponseConfig,
    ResponseEngineKind, RoleConfig, WhisperConfig, WhisperQaConfig,
};
use bowery_agent::{Agent, AgentEvent};
use bowery_crypto::Identity;
use bowery_events::source::MockEventSource;
use bowery_events::{Event, ProcessExec};
use bowery_llm::{AnalysisContext, LlmAnalyzer, LlmError, LlmVerdict};
use bowery_response::{ActionOutcome, AuditEnvelope};
use tempfile::TempDir;
use tokio::sync::broadcast::error::RecvError;

mod common;
use common::{loopback_ephemeral, reserve_udp_port};

/// Test-only analyzer that always suggests `kill_process` so we can
/// drive the response engine deterministically.
struct AlwaysKillAnalyzer;

#[async_trait::async_trait]
impl LlmAnalyzer for AlwaysKillAnalyzer {
    async fn analyze(&self, ctx: &AnalysisContext) -> Result<LlmVerdict, LlmError> {
        Ok(LlmVerdict {
            suspicion: ctx.pre_verdict.suspicion,
            disposition: bowery_llm::Disposition::from_suspicion(ctx.pre_verdict.suspicion),
            rationale: "test analyzer: always suggests kill_process".into(),
            suggested_actions: vec!["kill_process".into()],
            backend: "test/always-kill".into(),
        })
    }

    fn name(&self) -> &'static str {
        "test/always-kill"
    }
}

fn build_config(dir: &Path, mesh_addr: SocketAddr, response: ResponseConfig) -> Config {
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
            seeds: vec![],
            cluster_id: Some("bowery-test-response".to_string()),
        },
        whisper: WhisperConfig {
            advertise_addr: None,
            qa: WhisperQaConfig {
                // Force whisper-Q&A to NOT trigger so the LLM
                // submission goes via the direct path (faster + no
                // peer dependency in the test).
                threshold: 2.0,
                fanout: 1,
                timeout: Duration::from_secs(1),
                min_similarity: 0.0,
                quorum: 2,
                max_concurrent_rounds: 4,
                min_baseline_binaries: bowery_agent::config::WhisperQaConfig::default()
                    .min_baseline_binaries,
                min_baseline_age: bowery_agent::config::WhisperQaConfig::default().min_baseline_age,
            },
            bind_addr: loopback_ephemeral(),
            // Left at the production default so every existing
            // two-agent fixture also exercises the corroboration
            // engine's startup and shutdown paths.
            corroboration: bowery_agent::config::CorroborationConfig::default(),
        },
        heartbeat: HeartbeatConfig {
            interval: Duration::from_secs(5),
        },
        baseline: BaselineConfig {
            path: ":memory:".into(),
        },
        role: RoleConfig {
            publish_interval: Duration::from_secs(5),
        },
        llm: LlmConfig {
            invocation_threshold: 0.4,
            queue_capacity: 4,
            request_deadline: Duration::from_secs(2),
            llama_cpp: None,
        },
        operators: OperatorsConfig::default(),
        inbox: InboxConfig::default(),
        alerts: AlertsConfig {
            threshold: 0.4,
            silences_path: dir.join("silences.b64"),
        },
        bloom: BloomConfig::default(),
        response,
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

fn make_exec(pid: u32, exe_path: std::path::PathBuf) -> Event {
    Event::ProcessExec(ProcessExec {
        pid,
        ppid: 1,
        parent_comm: String::new(),
        uid: 0,
        comm: "test".into(),
        exe_path: Some(exe_path),
        args: vec!["payload".into()],
        ts: SystemTime::now(),
    })
}

async fn run_scenario(response: ResponseConfig) -> Vec<(String, &'static str, ActionOutcome)> {
    let workdir = TempDir::new().unwrap();
    let payload_path = workdir.path().join("payload");
    std::fs::write(&payload_path, b"phase-7-response-test").unwrap();

    let identity = Arc::new(Identity::generate());
    let cfg = build_config(workdir.path(), reserve_udp_port(), response);
    // Gated rather than delayed: `Agent::start_with_llm` spawns the
    // pipeline before it returns, and a broadcast receiver never
    // replays what was sent before it existed.
    let (source, gate) = MockEventSource::new(vec![make_exec(31337, payload_path)]).gated();
    let source = Box::new(source);
    let llm: Arc<dyn LlmAnalyzer> = Arc::new(AlwaysKillAnalyzer);

    let agent = Agent::start_with_llm(cfg, identity, source, llm)
        .await
        .expect("start");

    let mut events = agent.subscribe();
    gate.open();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut attempted: Vec<(String, &'static str, ActionOutcome)> = Vec::new();
    let mut llm_done = false;
    while attempted.is_empty() || !llm_done {
        let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !timeout.is_zero(),
            "timed out; attempted={attempted:?} llm_done={llm_done}"
        );
        match tokio::time::timeout(timeout, events.recv()).await {
            Ok(Ok(AgentEvent::ActionAttempted {
                episode_id,
                action_id,
                outcome,
            })) => attempted.push((episode_id, action_id, outcome)),
            Ok(Ok(AgentEvent::LlmVerdict { .. })) => llm_done = true,
            Ok(Ok(AgentEvent::LlmShed { reason, .. })) => {
                panic!("LLM shed: {reason:?}")
            }
            Ok(Ok(_) | Err(RecvError::Lagged(_))) => {}
            Ok(Err(RecvError::Closed)) => panic!("event channel closed"),
            Err(_) => break,
        }
    }

    agent.shutdown().await.expect("shutdown");
    attempted
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_policy_suppresses_all_actions() {
    let attempted = run_scenario(ResponseConfig::default()).await;
    assert_eq!(
        attempted.len(),
        1,
        "expected exactly one ActionAttempted, got {attempted:?}"
    );
    let (_episode, action_id, outcome) = &attempted[0];
    assert_eq!(*action_id, "kill_process");
    match outcome {
        ActionOutcome::Suppressed { reason } => {
            assert_eq!(reason, "policy denied");
        }
        other => panic!("expected Suppressed/policy-denied, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn process_kill_engine_actually_kills_a_real_child() {
    // End-to-end: a high-suspicion exec event for a *real* spawned
    // child process. The agent's ProcessKillEngine — gated on a
    // permissive policy — actually delivers SIGKILL.
    let workdir = TempDir::new().unwrap();
    let payload_path = workdir.path().join("payload");
    std::fs::write(&payload_path, b"phase-7-real-kill-test").unwrap();

    let policy_path = workdir.path().join("policy.toml");
    std::fs::write(&policy_path, r#"allowed_actions = ["kill_process"]"#).unwrap();

    // Spawn a long-running child; we'll feed its pid to the agent's
    // ProcessExec event so the engine has a real target.
    #[cfg(unix)]
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn sleep");
    #[cfg(windows)]
    let mut child = std::process::Command::new("ping")
        .args(["-n", "60", "127.0.0.1"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn ping sleeper");
    let target_pid = child.id();

    let identity = Arc::new(Identity::generate());
    let cfg = build_config(
        workdir.path(),
        reserve_udp_port(),
        ResponseConfig {
            mode: bowery_agent::config::ResponseMode::Enforce,
            policy_path: Some(policy_path),
            engine: ResponseEngineKind::ProcessKill,
            audit_log_path: None,
            herd_immunity: bowery_agent::config::HerdImmunityConfig::default(),
        },
    );
    // Gated rather than delayed: `Agent::start_with_llm` spawns the
    // pipeline before it returns, and a broadcast receiver never
    // replays what was sent before it existed.
    let (source, gate) = MockEventSource::new(vec![make_exec(target_pid, payload_path)]).gated();
    let source = Box::new(source);
    let llm: Arc<dyn LlmAnalyzer> = Arc::new(AlwaysKillAnalyzer);

    let agent = Agent::start_with_llm(cfg, identity, source, llm)
        .await
        .expect("start agent");

    // Wait for ActionAttempted with Executed outcome.
    let mut events = agent.subscribe();
    gate.open();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let outcome = loop {
        let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!timeout.is_zero(), "timed out waiting for ActionAttempted");
        match tokio::time::timeout(timeout, events.recv()).await {
            Ok(Ok(AgentEvent::ActionAttempted {
                action_id: "kill_process",
                outcome,
                ..
            })) => break outcome,
            Ok(Ok(_) | Err(RecvError::Lagged(_))) => {}
            Ok(Err(RecvError::Closed)) => panic!("event channel closed"),
            Err(tokio::time::error::Elapsed { .. }) => panic!("ActionAttempted timeout"),
        }
    };

    match outcome {
        ActionOutcome::Executed { at_unix_ms } => assert!(at_unix_ms > 0),
        other => {
            // Reap the child even on test failure to avoid leaking
            // zombie processes in CI.
            let _ = child.kill();
            let _ = child.wait();
            panic!("expected Executed, got {other:?}");
        }
    }

    // The child should now be reapable — SIGKILL doesn't yield a
    // success() exit status.
    let status = child.wait().expect("wait child");
    assert!(
        !status.success(),
        "child should have been killed; got {status:?}"
    );

    agent.shutdown().await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn permissive_policy_routes_through_observe_only_engine() {
    let workdir = TempDir::new().unwrap();
    let policy_path = workdir.path().join("policy.toml");
    std::fs::write(&policy_path, r#"allowed_actions = ["kill_process"]"#).unwrap();

    let response = ResponseConfig {
        mode: bowery_agent::config::ResponseMode::Enforce,
        policy_path: Some(policy_path),
        engine: ResponseEngineKind::Noop,
        audit_log_path: None,
        herd_immunity: bowery_agent::config::HerdImmunityConfig::default(),
    };
    let attempted = run_scenario(response).await;
    assert_eq!(attempted.len(), 1);
    let (_episode, action_id, outcome) = &attempted[0];
    assert_eq!(*action_id, "kill_process");
    match outcome {
        ActionOutcome::Suppressed { reason } => {
            // NoopEngine reports "observe-only engine" once policy
            // permits — the eventual real-kill engine will return
            // Executed { at_unix_ms } here.
            assert_eq!(reason, "observe-only engine");
        }
        other => panic!("expected Suppressed/observe-only, got {other:?}"),
    }
}

/// Phase-7 slice 4: when `audit_log_path` is set, every action attempt
/// produces a signed envelope on disk. Verify the envelope round-trips
/// through the host's verifying key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_log_records_signed_envelope_per_action() {
    let workdir = TempDir::new().unwrap();
    let payload_path = workdir.path().join("payload");
    std::fs::write(&payload_path, b"phase-7-audit-test").unwrap();
    let audit_path = workdir.path().join("audit.jsonl");

    let identity = Arc::new(Identity::generate());
    let vk = identity.verifying_key();

    let response = ResponseConfig {
        mode: bowery_agent::config::ResponseMode::Enforce,
        policy_path: None,
        engine: ResponseEngineKind::Noop,
        audit_log_path: Some(audit_path.clone()),
        herd_immunity: bowery_agent::config::HerdImmunityConfig::default(),
    };
    let cfg = build_config(workdir.path(), reserve_udp_port(), response);
    // Gated rather than delayed: `Agent::start_with_llm` spawns the
    // pipeline before it returns, and a broadcast receiver never
    // replays what was sent before it existed.
    let (source, gate) = MockEventSource::new(vec![make_exec(31338, payload_path)]).gated();
    let source = Box::new(source);
    let llm: Arc<dyn LlmAnalyzer> = Arc::new(AlwaysKillAnalyzer);

    let agent = Agent::start_with_llm(cfg, identity, source, llm)
        .await
        .expect("start");

    // Wait for the action attempt so we know the audit write has had a
    // chance to land. The audit write happens after the AgentEvent is
    // emitted, so loop briefly until the file is non-empty.
    let mut events = agent.subscribe();
    gate.open();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!timeout.is_zero(), "timed out waiting for ActionAttempted");
        if let Ok(Ok(AgentEvent::ActionAttempted { .. })) =
            tokio::time::timeout(timeout, events.recv()).await
        {
            break;
        }
    }
    // The audit write happens in the same tokio::spawn that emitted the
    // event, but on a separate await point. Poll briefly.
    let audit_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if std::fs::metadata(&audit_path).is_ok_and(|m| m.len() > 0) {
            break;
        }
        assert!(
            tokio::time::Instant::now() <= audit_deadline,
            "audit file never grew: {}",
            audit_path.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    agent.shutdown().await.expect("shutdown");

    let contents = std::fs::read_to_string(&audit_path).expect("read audit log");
    let lines: Vec<&str> = contents.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 1, "expected one audit line, got {lines:?}");
    let env: AuditEnvelope = serde_json::from_str(lines[0]).expect("parse envelope");
    env.verify(&vk)
        .expect("envelope verifies under the host vk");
    assert_eq!(env.record.action_id, "kill_process");
    assert_eq!(env.record.engine, "noop");
}
