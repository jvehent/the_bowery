//! End-to-end integration tests for `[edge]` → `bowery-dropbox` → `[bridge]`
//! streaming, off-host `bowery-eventlog` mirroring (`bowery_edge_events`), and
//! bridge-side proxy `whisper_qa` corroboration.

#![allow(clippy::similar_names, clippy::too_many_lines)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bowery_agent::{Agent, Config};
use bowery_cli::mesh_trust::{CliGrantRole, mint_grant_with_role};
use bowery_crypto::{Identity, SealKey};
use bowery_dropbox::Dropbox;
use bowery_dropbox::config::DropboxConfig;
use bowery_eventlog::EventLog;
use bowery_events::source::{MockEventSource, NoopEventSource};
use bowery_events::{
    Event, ModuleLoad, NetDirection, NetFamily, NetworkConnect, ProcessExec, Ptrace,
};
use bowery_sql::Sql;
use bowery_whisper::FingerprintResolver as _;

fn loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn ephemeral_udp_port() -> SocketAddr {
    let sock = std::net::UdpSocket::bind(loopback()).unwrap();
    sock.local_addr().unwrap()
}

fn seed_mature_baseline(agent: &Agent, count: u64) {
    for i in 0..count {
        let mut sha = [0u8; 32];
        sha[..8].copy_from_slice(&i.to_le_bytes());
        sha[31] = 0xEE;
        agent.baseline().upsert_binary(&sha).unwrap();
    }
}

#[tokio::test]
async fn edge_streams_alerts_and_eventlog_via_dropbox_to_bridge_with_proxy_whisper_corroboration() {
    let dir = tempfile::tempdir().unwrap();
    let operator = Identity::generate();
    let op_key_path = dir.path().join("operator.key");
    operator.save(&op_key_path).unwrap();
    let op_pk_b64 = BASE64.encode(operator.verifying_key().as_bytes());

    let bridge_id = Arc::new(Identity::generate());
    let bridge_pk_b64 = BASE64.encode(bridge_id.verifying_key().as_bytes());
    let bridge_seal_path = dir.path().join("bridge-seal.key");
    let bridge_seal = SealKey::generate();
    bridge_seal.save(&bridge_seal_path).unwrap();

    let peer_id = Arc::new(Identity::generate());
    let edge_id = Arc::new(Identity::generate());

    // Mint an operator-signed EdgeIngress grant for edge_id.
    let edge_grant_path = dir.path().join("edge-grant.b64");
    mint_grant_with_role(
        &op_key_path,
        &edge_id.fingerprint().to_hex(),
        "prod-cluster",
        CliGrantRole::Edge,
        None,
        Some(edge_grant_path.clone()),
    )
    .unwrap();

    // 1. Start the standalone DMZ dropbox broker.
    let dropbox = Dropbox::start(&DropboxConfig {
        identity_path: dir.path().join("dropbox.key"),
        bind_addr: loopback(),
        cluster_id: "prod-cluster".into(),
        revocations_path: dir.path().join("dropbox-rev.b64"),
        operators_pubkeys_b64: vec![op_pk_b64.clone()],
        bridges_pubkeys_b64: vec![bridge_pk_b64],
        ..DropboxConfig::default()
    })
    .unwrap();
    let dropbox_addr = dropbox.local_addr();
    let dropbox_fp = dropbox.fingerprint().to_hex();
    let dropbox_pk_b64 = BASE64.encode(dropbox.verifying_key().as_bytes());

    // 2. Start a 2-node trusted internal mesh (bridge + peer) with mature baselines.
    let bridge_mesh_addr = ephemeral_udp_port();
    let peer_mesh_addr = ephemeral_udp_port();
    let edge_logs_dir = dir.path().join("edge-logs");

    let mut peer_cfg = Config::default();
    peer_cfg.known_neighbors.path = dir.path().join("peer-kn.json");
    peer_cfg.known_neighbors.revocations_path = dir.path().join("peer-rev.b64");
    peer_cfg.baseline.path = PathBuf::from(":memory:");
    peer_cfg.eventlog.enabled = false;
    peer_cfg.mesh.listen_addr = peer_mesh_addr;
    peer_cfg.mesh.seeds = vec![bridge_mesh_addr.to_string()];
    peer_cfg.mesh.cluster_id = Some("prod-cluster".into());
    peer_cfg.whisper.bind_addr = loopback();
    peer_cfg.whisper.qa.min_baseline_binaries = 5;
    peer_cfg.whisper.qa.min_baseline_age = Duration::ZERO;
    peer_cfg.whisper.qa.min_similarity = -1.0;
    peer_cfg.role.publish_interval = Duration::from_millis(100);
    peer_cfg.operators.pubkeys_b64 = vec![op_pk_b64.clone()];

    let mut bridge_cfg = Config::default();
    bridge_cfg.known_neighbors.path = dir.path().join("bridge-kn.json");
    bridge_cfg.known_neighbors.revocations_path = dir.path().join("bridge-rev.b64");
    bridge_cfg.baseline.path = PathBuf::from(":memory:");
    bridge_cfg.eventlog.enabled = false;
    bridge_cfg.mesh.listen_addr = bridge_mesh_addr;
    bridge_cfg.mesh.seeds = vec![peer_mesh_addr.to_string()];
    bridge_cfg.mesh.cluster_id = Some("prod-cluster".into());
    bridge_cfg.whisper.bind_addr = loopback();
    bridge_cfg.whisper.qa.quorum = 2;
    bridge_cfg.whisper.qa.min_baseline_binaries = 5;
    bridge_cfg.whisper.qa.min_baseline_age = Duration::ZERO;
    bridge_cfg.whisper.qa.min_similarity = -1.0;
    bridge_cfg.role.publish_interval = Duration::from_millis(100);
    bridge_cfg.operators.pubkeys_b64 = vec![op_pk_b64.clone()];
    bridge_cfg.bridge.enabled = true;
    bridge_cfg.bridge.dropbox_addr = Some(dropbox_addr);
    bridge_cfg.bridge.dropbox_fp = Some(dropbox_fp.clone());
    bridge_cfg.bridge.dropbox_pubkey_b64 = Some(dropbox_pk_b64.clone());
    bridge_cfg.bridge.seal_key_path = bridge_seal_path;
    bridge_cfg.bridge.edge_logs_dir = edge_logs_dir.clone();
    bridge_cfg.bridge.poll_interval = Duration::from_millis(60);

    let peer_agent = Agent::start(peer_cfg, peer_id.clone(), Box::new(NoopEventSource))
        .await
        .unwrap();
    let bridge_agent = Agent::start(bridge_cfg, bridge_id.clone(), Box::new(NoopEventSource))
        .await
        .unwrap();

    seed_mature_baseline(&peer_agent, 12);
    seed_mature_baseline(&bridge_agent, 12);

    // Wait for bridge and peer to pin each other in the internal mesh.
    let pin_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while bridge_agent.pinned_count() == 0 || peer_agent.pinned_count() == 0 {
        assert!(
            tokio::time::Instant::now() < pin_deadline,
            "internal mesh failed to pin"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 3. Start the untrusted edge agent (no chitchat, no inbound QUIC server).
    let rogue_exe = dir.path().join("unseen-implant");
    std::fs::write(&rogue_exe, b"#!/bin/sh\necho edge\n").unwrap();

    let mut edge_cfg = Config::default();
    edge_cfg.known_neighbors.path = dir.path().join("edge-kn.json");
    edge_cfg.known_neighbors.revocations_path = dir.path().join("edge-rev.b64");
    edge_cfg.baseline.path = PathBuf::from(":memory:");
    edge_cfg.eventlog.enabled = false;
    edge_cfg.alerts.threshold = 0.5;
    edge_cfg.whisper.qa.threshold = 0.5;
    edge_cfg.edge.enabled = true;
    edge_cfg.edge.dropbox_addr = Some(dropbox_addr);
    edge_cfg.edge.dropbox_fp = Some(dropbox_fp);
    edge_cfg.edge.dropbox_pubkey_b64 = Some(dropbox_pk_b64);
    edge_cfg.edge.grant_path = Some(edge_grant_path);
    edge_cfg.edge.bridge_fp = Some(bridge_id.fingerprint().to_hex());
    edge_cfg.edge.bridge_seal_pubkey_b64 = Some(bridge_seal.public_key().to_base64());
    edge_cfg.edge.flush_interval = Duration::from_millis(40);
    edge_cfg.edge.allow_reverse_sql = false;

    let now = SystemTime::now();
    let initial_events = vec![
        Event::ProcessExec(ProcessExec {
            pid: 9_100_001,
            ppid: 1,
            parent_comm: "systemd".into(),
            uid: 0,
            comm: "unseen-implant".into(),
            exe_path: Some(rogue_exe.clone()),
            args: vec![rogue_exe.display().to_string(), "--beacon".into()],
            ts: now,
        }),
        Event::NetworkConnect(NetworkConnect {
            pid: 9_100_001,
            comm: "unseen-implant".into(),
            family: NetFamily::V4,
            daddr: "198.51.100.77".parse().unwrap(),
            local_addr: "192.0.2.15".parse().unwrap(),
            dport: 8443,
            local_port: 51234,
            direction: NetDirection::Outbound,
            ts: now,
        }),
        Event::ModuleLoad(ModuleLoad {
            pid: 9_100_002,
            comm: "insmod".into(),
            name: "unsigned_kmod".into(),
            taints: ModuleLoad::TAINT_OOT | ModuleLoad::TAINT_UNSIGNED,
            ts: now,
        }),
        Event::Ptrace(Ptrace {
            pid: 9_100_001,
            comm: "unseen-implant".into(),
            target_pid: 1,
            request: 0x10,
            ts: now,
        }),
    ];
    let edge_agent = Agent::start(
        edge_cfg,
        edge_id.clone(),
        Box::new(MockEventSource::new(initial_events)),
    )
    .await
    .unwrap();
    assert!(edge_agent.is_edge_mode());
    assert!(edge_agent.try_mesh().is_none());

    // 4. Wait for the bridge to drain, decrypt, mirror events, and complete
    //    proxy whisper corroboration (`quorum = 2`: bridge + peer both unseen).
    let edge_fp_bytes = edge_id.fingerprint().as_bytes().to_vec();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let confirmed_exec_alert = loop {
        let (alerts, _) = bridge_agent.inbox().read_since(0, 0);
        if let Some(found) = alerts.into_iter().find(|a| {
            a.originator_fp == edge_fp_bytes
                && a.exe_path == rogue_exe.display().to_string()
                && a.confirmation
                    .is_some_and(|c| c.confirmed && c.peers_unseen >= 2)
        }) {
            break found;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for bridge-corroborated edge alert"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
    };
    assert_eq!(confirmed_exec_alert.originator_fp, edge_fp_bytes);

    // 5. Verify off-host mirrored `bowery-eventlog` SQLite file and
    //    `bowery_edge_events` SQL table on the bridge.
    let mirrored_db_path = edge_logs_dir.join(format!("{}.db", edge_id.fingerprint().to_hex()));
    let wait_log_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while !mirrored_db_path.exists()
        || EventLog::open(&mirrored_db_path)
            .unwrap()
            .stats()
            .unwrap()
            .rows
            < 4
    {
        assert!(
            tokio::time::Instant::now() < wait_log_deadline,
            "mirrored edge event log did not receive all 4 high-signal events"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let sql = Sql::new().with_extra_table(Arc::new(
        bowery_agent::sql_tables::BoweryEdgeEventsTable::new(Some(edge_logs_dir)),
    ));
    let rows = sql
        .query(
            "SELECT edge_fp, kind, comm, dst_addr FROM bowery_edge_events ORDER BY seq ASC",
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(rows.len() >= 4);

    // Edge agent remained completely unknown to the internal mesh.
    assert!(
        peer_agent
            .known_neighbors()
            .resolve(&edge_id.fingerprint())
            .is_none()
    );
    assert!(
        bridge_agent
            .known_neighbors()
            .resolve(&edge_id.fingerprint())
            .is_none()
    );

    edge_agent.shutdown().await.unwrap();
    bridge_agent.shutdown().await.unwrap();
    peer_agent.shutdown().await.unwrap();
    dropbox.shutdown().await;
}

#[tokio::test]
async fn reverse_sql_via_dropbox_enforces_opt_in_and_sanitizes_terminal_output() {
    use bowery_cli::exec::{CollectSink, ViaDropbox, sql_via_dropbox};
    use bowery_proto::SqlValueKind;

    let dir = tempfile::tempdir().unwrap();
    let operator = Identity::generate();
    let op_key_path = dir.path().join("operator.key");
    operator.save(&op_key_path).unwrap();
    let op_pk_b64 = BASE64.encode(operator.verifying_key().as_bytes());

    let bridge_id = Identity::generate();
    let bridge_seal = SealKey::generate();

    let edge_closed_id = Arc::new(Identity::generate());
    let edge_open_id = Arc::new(Identity::generate());

    let closed_grant_path = dir.path().join("closed-grant.b64");
    mint_grant_with_role(
        &op_key_path,
        &edge_closed_id.fingerprint().to_hex(),
        "sql-cluster",
        CliGrantRole::Edge,
        None,
        Some(closed_grant_path.clone()),
    )
    .unwrap();

    let open_grant_path = dir.path().join("open-grant.b64");
    mint_grant_with_role(
        &op_key_path,
        &edge_open_id.fingerprint().to_hex(),
        "sql-cluster",
        CliGrantRole::Edge,
        None,
        Some(open_grant_path.clone()),
    )
    .unwrap();

    let dropbox = Dropbox::start(&DropboxConfig {
        identity_path: dir.path().join("dropbox.key"),
        bind_addr: loopback(),
        cluster_id: "sql-cluster".into(),
        revocations_path: dir.path().join("dropbox-rev.b64"),
        operators_pubkeys_b64: vec![op_pk_b64.clone()],
        bridges_pubkeys_b64: Vec::new(),
        ..DropboxConfig::default()
    })
    .unwrap();
    let via = ViaDropbox {
        addr: dropbox.local_addr(),
        fp_hex: dropbox.fingerprint().to_hex(),
        pubkey_b64: BASE64.encode(dropbox.verifying_key().as_bytes()),
    };

    let make_edge_cfg = |tag: &str, grant_path: PathBuf, allow_reverse_sql: bool| {
        let mut cfg = Config::default();
        cfg.known_neighbors.path = dir.path().join(format!("{tag}-kn.json"));
        cfg.known_neighbors.revocations_path = dir.path().join(format!("{tag}-rev.b64"));
        cfg.baseline.path = PathBuf::from(":memory:");
        cfg.eventlog.enabled = false;
        cfg.operators.pubkeys_b64 = vec![op_pk_b64.clone()];
        cfg.edge.enabled = true;
        cfg.edge.dropbox_addr = Some(via.addr);
        cfg.edge.dropbox_fp = Some(via.fp_hex.clone());
        cfg.edge.dropbox_pubkey_b64 = Some(via.pubkey_b64.clone());
        cfg.edge.grant_path = Some(grant_path);
        cfg.edge.bridge_fp = Some(bridge_id.fingerprint().to_hex());
        cfg.edge.bridge_seal_pubkey_b64 = Some(bridge_seal.public_key().to_base64());
        cfg.edge.flush_interval = Duration::from_millis(50);
        cfg.edge.allow_reverse_sql = allow_reverse_sql;
        cfg
    };

    let edge_closed = Agent::start(
        make_edge_cfg("closed", closed_grant_path, false),
        edge_closed_id.clone(),
        Box::new(NoopEventSource),
    )
    .await
    .unwrap();

    let edge_open = Agent::start(
        make_edge_cfg("open", open_grant_path, true),
        edge_open_id.clone(),
        Box::new(NoopEventSource),
    )
    .await
    .unwrap();

    let closed_pk_b64 = BASE64.encode(edge_closed_id.verifying_key().as_bytes());
    let open_pk_b64 = BASE64.encode(edge_open_id.verifying_key().as_bytes());

    // Wait for edge_open's outbound registration frame to land on dropbox, then
    // verify the end-to-end signed SQL round-trip and terminal escape stripping.
    let reg_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    let open_sink = loop {
        let mut sink = CollectSink::default();
        let res = sql_via_dropbox(
            op_key_path.clone(),
            via.clone(),
            edge_open_id.fingerprint().to_hex(),
            open_pk_b64.clone(),
            "SELECT 42 AS answer, char(27) || '[31mRED' || char(27) || ']52;c;YWJj' || char(7) || 'clean' AS untrusted"
                .into(),
            Duration::from_secs(3),
            false,
            &mut sink,
        )
        .await;
        match res {
            Ok(()) => break sink,
            Err(e) if e.to_string().contains("peer_unreachable") => {
                assert!(
                    tokio::time::Instant::now() < reg_deadline,
                    "edge_open failed to register with dropbox in time"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("unexpected reverse SQL failure for opted-in edge: {e:#}"),
        }
    };

    assert_eq!(open_sink.columns, vec!["answer", "untrusted"]);
    assert_eq!(open_sink.rows.len(), 1);
    assert_eq!(
        open_sink.rows[0].agent_fp,
        edge_open_id.fingerprint().as_bytes()
    );
    assert_eq!(
        open_sink.rows[0].values[0].value,
        Some(SqlValueKind::Integer(42))
    );
    assert_eq!(
        open_sink.rows[0].values[1].value,
        Some(SqlValueKind::Text("REDclean".into()))
    );

    // Wait for edge_closed to connect (not `peer_unreachable`), and prove that
    // `allow_reverse_sql = false` rejects reverse SQL with `policy_denied`.
    let closed_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        let mut closed_sink = CollectSink::default();
        let err = sql_via_dropbox(
            op_key_path.clone(),
            via.clone(),
            edge_closed_id.fingerprint().to_hex(),
            closed_pk_b64.clone(),
            "SELECT 1".into(),
            Duration::from_secs(3),
            false,
            &mut closed_sink,
        )
        .await
        .expect_err("edge with allow_reverse_sql = false must refuse reverse SQL");
        let msg = err.to_string();
        if msg.contains("peer_unreachable") {
            assert!(
                tokio::time::Instant::now() < closed_deadline,
                "edge_closed failed to connect to dropbox in time"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        }
        assert!(
            msg.contains("policy_denied"),
            "expected policy_denied error, got: {msg}"
        );
        assert!(closed_sink.rows.is_empty());
        break;
    }

    edge_closed.shutdown().await.unwrap();
    edge_open.shutdown().await.unwrap();
    dropbox.shutdown().await;
}
