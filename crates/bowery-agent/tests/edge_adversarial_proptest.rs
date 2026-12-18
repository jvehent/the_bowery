//! Adversarial and property-based verification for the untrusted-edge
//! communication diode (`bowery-crypto` chain/ratchet/seal, `bowery-dropbox`,
//! `[edge]`/`[bridge]` agents, mesh role isolation, and terminal sanitization).

#![allow(clippy::similar_names, clippy::too_many_lines)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bowery_agent::config::EnrollmentPolicy;
use bowery_agent::inbox::sanitize_untrusted_text;
use bowery_agent::{Agent, Config};
use bowery_cli::exec::{sanitize_terminal_cell, sanitize_terminal_multiline};
use bowery_cli::mesh_trust::{CliGrantRole, mint_grant_with_role, mint_revocation};
use bowery_crypto::ratchet::{
    BOOT_ID_LEN, ChainAnomaly, DIGEST_LEN, EdgeChainSigner, EdgeChainVerifier, RATCHET_KEY_LEN,
};
use bowery_crypto::{Fingerprint, Identity, SealKey, SealedBox};
use bowery_dropbox::Dropbox;
use bowery_dropbox::config::DropboxConfig;
use bowery_events::source::{MockEventSource, NoopEventSource};
use bowery_events::{Event, ProcessExec};
use bowery_whisper::FingerprintResolver as _;
use proptest::prelude::*;
use sha2::{Digest, Sha256};

fn loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn ephemeral_udp_port() -> SocketAddr {
    let sock = std::net::UdpSocket::bind(loopback()).unwrap();
    sock.local_addr().unwrap()
}

fn test_batch_aad(sender: &Fingerprint, recipient: &Fingerprint, seq: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(19 + 32 + 32 + 8);
    aad.extend_from_slice(b"bowery/edge-seal/v1");
    aad.extend_from_slice(sender.as_bytes());
    aad.extend_from_slice(recipient.as_bytes());
    aad.extend_from_slice(&seq.to_be_bytes());
    aad
}

fn contains_bidi_control(s: &str) -> bool {
    s.chars().any(|ch| {
        matches!(
            ch,
            '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{061c}'
        )
    })
}

#[derive(Clone, Debug)]
enum StreamAction {
    Deliver([u8; DIGEST_LEN]),
    DropThenDeliver {
        drop_count: u8,
        payload: [u8; DIGEST_LEN],
    },
    ReplayIndex(usize),
    TamperPayload {
        flip_byte: u8,
        payload: [u8; DIGEST_LEN],
    },
    TamperRatchetTag {
        flip_byte: u8,
        payload: [u8; DIGEST_LEN],
    },
    TamperPrevDigest {
        flip_byte: u8,
        payload: [u8; DIGEST_LEN],
    },
    GapBeyondMaxSkip {
        extra: u8,
    },
    Reboot {
        new_boot_id: [u8; BOOT_ID_LEN],
        new_seed: [u8; RATCHET_KEY_LEN],
        payload: [u8; DIGEST_LEN],
    },
}

fn arb_stream_action() -> impl Strategy<Value = StreamAction> {
    prop_oneof![
        4 => any::<[u8; DIGEST_LEN]>().prop_map(StreamAction::Deliver),
        2 => (1u8..=12u8, any::<[u8; DIGEST_LEN]>())
            .prop_map(|(drop_count, payload)| StreamAction::DropThenDeliver { drop_count, payload }),
        2 => (0usize..64usize).prop_map(StreamAction::ReplayIndex),
        2 => (1u8..=255u8, any::<[u8; DIGEST_LEN]>())
            .prop_map(|(flip_byte, payload)| StreamAction::TamperPayload { flip_byte, payload }),
        2 => (1u8..=255u8, any::<[u8; DIGEST_LEN]>())
            .prop_map(|(flip_byte, payload)| StreamAction::TamperRatchetTag { flip_byte, payload }),
        2 => (1u8..=255u8, any::<[u8; DIGEST_LEN]>())
            .prop_map(|(flip_byte, payload)| StreamAction::TamperPrevDigest { flip_byte, payload }),
        1 => (1u8..=16u8).prop_map(|extra| StreamAction::GapBeyondMaxSkip { extra }),
        1 => (
            any::<[u8; BOOT_ID_LEN]>(),
            any::<[u8; RATCHET_KEY_LEN]>(),
            any::<[u8; DIGEST_LEN]>(),
        )
            .prop_map(|(new_boot_id, new_seed, payload)| StreamAction::Reboot {
                new_boot_id,
                new_seed,
                payload,
            }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn ratchet_chain_rejects_all_forgeries_and_preserves_state_across_arbitrary_streams(
        init_boot in any::<[u8; BOOT_ID_LEN]>(),
        init_seed in any::<[u8; RATCHET_KEY_LEN]>(),
        first_payload in any::<[u8; DIGEST_LEN]>(),
        actions in prop::collection::vec(arb_stream_action(), 1..40),
    ) {
        const MAX_SKIP: u64 = 32;
        let mut signer = EdgeChainSigner::from_parts(init_boot, init_seed);
        let mut verifier = EdgeChainVerifier::with_max_skip(MAX_SKIP);

        let first_stamp = signer.advance(&first_payload);
        let first_out = verifier.verify_and_advance(
            first_stamp.boot_id,
            first_stamp.seq,
            first_stamp.prev_digest,
            first_stamp.ratchet_seed,
            &first_stamp.ratchet_tag,
            &first_payload,
        );
        prop_assert!(first_out.authentic);
        prop_assert!(first_out.anomalies.is_empty());

        let mut history = vec![(first_stamp, first_payload)];

        for action in actions {
            match action {
                StreamAction::Deliver(payload) => {
                    let stamp = signer.advance(&payload);
                    let out = verifier.verify_and_advance(
                        stamp.boot_id,
                        stamp.seq,
                        stamp.prev_digest,
                        stamp.ratchet_seed,
                        &stamp.ratchet_tag,
                        &payload,
                    );
                    prop_assert!(out.authentic);
                    prop_assert!(out.anomalies.is_empty());
                    history.push((stamp, payload));
                }
                StreamAction::DropThenDeliver { drop_count, payload } => {
                    let expected_before = verifier.expected_seq();
                    for idx in 0..drop_count {
                        let dropped_digest: [u8; 32] = Sha256::digest([idx]).into();
                        let _ = signer.advance(&dropped_digest);
                    }
                    let stamp = signer.advance(&payload);
                    let out = verifier.verify_and_advance(
                        stamp.boot_id,
                        stamp.seq,
                        stamp.prev_digest,
                        stamp.ratchet_seed,
                        &stamp.ratchet_tag,
                        &payload,
                    );
                    prop_assert!(out.authentic);
                    prop_assert_eq!(
                        out.anomalies,
                        vec![ChainAnomaly::SequenceGap {
                            expected_seq: expected_before,
                            got_seq: stamp.seq,
                            missed_batches: u64::from(drop_count),
                        }]
                    );
                    history.push((stamp, payload));
                }
                StreamAction::ReplayIndex(raw_idx) => {
                    let same_boot: Vec<_> = history
                        .iter()
                        .filter(|(s, _)| &s.boot_id == signer.boot_id())
                        .collect();
                    if same_boot.is_empty() {
                        continue;
                    }
                    let (old_stamp, old_payload) = same_boot[raw_idx % same_boot.len()];
                    let expected_before = verifier.expected_seq();
                    let out = verifier.verify_and_advance(
                        old_stamp.boot_id,
                        old_stamp.seq,
                        old_stamp.prev_digest,
                        old_stamp.ratchet_seed,
                        &old_stamp.ratchet_tag,
                        old_payload,
                    );
                    prop_assert!(!out.authentic);
                    prop_assert_eq!(
                        out.anomalies,
                        vec![ChainAnomaly::Rollback {
                            expected_seq: expected_before,
                            got_seq: old_stamp.seq,
                        }]
                    );
                    prop_assert_eq!(verifier.expected_seq(), expected_before);
                }
                StreamAction::TamperPayload { flip_byte, payload } => {
                    let stamp = signer.advance(&payload);
                    let mut bad_payload = payload;
                    bad_payload[0] ^= flip_byte;
                    let expected_before = verifier.expected_seq();

                    let forged = verifier.verify_and_advance(
                        stamp.boot_id,
                        stamp.seq,
                        stamp.prev_digest,
                        stamp.ratchet_seed,
                        &stamp.ratchet_tag,
                        &bad_payload,
                    );
                    prop_assert!(!forged.authentic);
                    prop_assert_eq!(
                        forged.anomalies,
                        vec![ChainAnomaly::InvalidRatchetTag { seq: stamp.seq }]
                    );
                    prop_assert_eq!(verifier.expected_seq(), expected_before);

                    // Subsequent delivery of the genuine frame still succeeds cleanly.
                    let genuine = verifier.verify_and_advance(
                        stamp.boot_id,
                        stamp.seq,
                        stamp.prev_digest,
                        stamp.ratchet_seed,
                        &stamp.ratchet_tag,
                        &payload,
                    );
                    prop_assert!(genuine.authentic);
                    prop_assert!(genuine.anomalies.is_empty());
                    history.push((stamp, payload));
                }
                StreamAction::TamperRatchetTag { flip_byte, payload } => {
                    let stamp = signer.advance(&payload);
                    let mut bad_tag = stamp.ratchet_tag;
                    bad_tag[31] ^= flip_byte;
                    let expected_before = verifier.expected_seq();

                    let forged = verifier.verify_and_advance(
                        stamp.boot_id,
                        stamp.seq,
                        stamp.prev_digest,
                        stamp.ratchet_seed,
                        &bad_tag,
                        &payload,
                    );
                    prop_assert!(!forged.authentic);
                    prop_assert_eq!(
                        forged.anomalies,
                        vec![ChainAnomaly::InvalidRatchetTag { seq: stamp.seq }]
                    );
                    prop_assert_eq!(verifier.expected_seq(), expected_before);

                    let genuine = verifier.verify_and_advance(
                        stamp.boot_id,
                        stamp.seq,
                        stamp.prev_digest,
                        stamp.ratchet_seed,
                        &stamp.ratchet_tag,
                        &payload,
                    );
                    prop_assert!(genuine.authentic);
                    prop_assert!(genuine.anomalies.is_empty());
                    history.push((stamp, payload));
                }
                StreamAction::TamperPrevDigest { flip_byte, payload } => {
                    let stamp = signer.advance(&payload);
                    let mut bad_prev = stamp.prev_digest;
                    bad_prev[0] ^= flip_byte;
                    let expected_before = verifier.expected_seq();

                    let forged = verifier.verify_and_advance(
                        stamp.boot_id,
                        stamp.seq,
                        bad_prev,
                        stamp.ratchet_seed,
                        &stamp.ratchet_tag,
                        &payload,
                    );
                    prop_assert!(!forged.authentic);
                    prop_assert_eq!(
                        forged.anomalies,
                        vec![ChainAnomaly::DigestMismatch { seq: stamp.seq }]
                    );
                    prop_assert_eq!(verifier.expected_seq(), expected_before);

                    let genuine = verifier.verify_and_advance(
                        stamp.boot_id,
                        stamp.seq,
                        stamp.prev_digest,
                        stamp.ratchet_seed,
                        &stamp.ratchet_tag,
                        &payload,
                    );
                    prop_assert!(genuine.authentic);
                    prop_assert!(genuine.anomalies.is_empty());
                    history.push((stamp, payload));
                }
                StreamAction::GapBeyondMaxSkip { extra } => {
                    let expected_before = verifier.expected_seq();
                    let far_seq = expected_before + MAX_SKIP + u64::from(extra);
                    let bogus_tag = [0x5Au8; 32];
                    let bogus_prev = [0x11u8; 32];
                    let bogus_payload = [0x22u8; 32];
                    let out = verifier.verify_and_advance(
                        *signer.boot_id(),
                        far_seq,
                        bogus_prev,
                        None,
                        &bogus_tag,
                        &bogus_payload,
                    );
                    prop_assert!(!out.authentic);
                    prop_assert_eq!(
                        out.anomalies,
                        vec![ChainAnomaly::GapTooLarge {
                            expected_seq: expected_before,
                            got_seq: far_seq,
                            max_skip: MAX_SKIP,
                        }]
                    );
                    prop_assert_eq!(verifier.expected_seq(), expected_before);
                }
                StreamAction::Reboot {
                    mut new_boot_id,
                    new_seed,
                    payload,
                } => {
                    let prev_boot = *signer.boot_id();
                    if new_boot_id == prev_boot {
                        new_boot_id[0] ^= 0xFF;
                    }
                    let prev_expected = verifier.expected_seq();
                    signer = EdgeChainSigner::from_parts(new_boot_id, new_seed);
                    let stamp = signer.advance(&payload);
                    let out = verifier.verify_and_advance(
                        stamp.boot_id,
                        stamp.seq,
                        stamp.prev_digest,
                        stamp.ratchet_seed,
                        &stamp.ratchet_tag,
                        &payload,
                    );
                    prop_assert!(out.authentic);
                    prop_assert_eq!(
                        out.anomalies,
                        vec![ChainAnomaly::SessionReset {
                            previous_boot_id: prev_boot,
                            previous_next_seq: prev_expected,
                            new_boot_id,
                        }]
                    );
                    history.push((stamp, payload));
                }
            }
        }
    }

    #[test]
    fn sealed_box_round_trips_and_rejects_any_bit_flip_or_wrong_aad(
        plaintext in prop::collection::vec(any::<u8>(), 0..1024),
        sender_bytes in any::<[u8; 32]>(),
        recipient_bytes in any::<[u8; 32]>(),
        seq in any::<u64>(),
        flip_pos in 0usize..4096usize,
        flip_mask in 1u8..=255u8,
    ) {
        let recipient_key = SealKey::generate();
        let wrong_key = SealKey::generate();
        let sender_fp = Fingerprint::from_bytes(sender_bytes);
        let recipient_fp = Fingerprint::from_bytes(recipient_bytes);
        let aad = test_batch_aad(&sender_fp, &recipient_fp, seq);

        let sealed = recipient_key
            .public_key()
            .seal(&aad, &plaintext)
            .expect("seal succeeds");
        let mut wire = sealed.to_bytes();

        let decoded = SealedBox::from_bytes(&wire).expect("decode succeeds");
        let opened = recipient_key
            .open(&aad, &decoded)
            .expect("authentic open succeeds");
        prop_assert_eq!(&opened, &plaintext);

        // Wrong recipient private key always fails.
        prop_assert!(wrong_key.open(&aad, &decoded).is_err());

        // Swapped AAD fingerprints or sequence number fail.
        let wrong_seq_aad = test_batch_aad(&sender_fp, &recipient_fp, seq.wrapping_add(1));
        prop_assert!(recipient_key.open(&wrong_seq_aad, &decoded).is_err());
        if sender_fp != recipient_fp {
            let swapped_aad = test_batch_aad(&recipient_fp, &sender_fp, seq);
            prop_assert!(recipient_key.open(&swapped_aad, &decoded).is_err());
        }

        // Flipping any byte on the wire (version, ephemeral pubkey, nonce, or
        // AEAD tag/ciphertext) must fail decoding or authenticated decryption.
        let idx = flip_pos % wire.len();
        wire[idx] ^= flip_mask;
        let tampered_open = SealedBox::from_bytes(&wire)
            .and_then(|tampered| recipient_key.open(&aad, &tampered));
        prop_assert!(tampered_open.is_err());
    }

    #[test]
    fn terminal_and_inbox_sanitizers_never_emit_escape_or_bidi_controls(
        s in "\\PC*(?:\x1b\\[[0-9;?]*[a-zA-Z]|\x1b\\][^\x07]*\x07|\u{009b}[0-9;]*[a-zA-Z]|[\u{202a}-\u{202e}\u{2066}-\u{2069}\r\x00\x07\x08\t\n])*\\PC*",
        cap in 1usize..128usize,
    ) {
        let inbox_clean = sanitize_untrusted_text(&s, cap);
        prop_assert!(inbox_clean.chars().count() <= cap);
        prop_assert!(!inbox_clean.contains('\x1b'));
        prop_assert!(!contains_bidi_control(&inbox_clean));
        prop_assert!(
            inbox_clean
                .chars()
                .all(|c| !c.is_control() || c == '\t' || c == '\n')
        );

        let multiline = sanitize_terminal_multiline(&s);
        prop_assert!(!multiline.contains('\x1b'));
        prop_assert!(!contains_bidi_control(&multiline));
        prop_assert!(
            multiline
                .chars()
                .all(|c| !c.is_control() || c == '\t' || c == '\n')
        );

        let cell = sanitize_terminal_cell(&s);
        prop_assert!(!cell.contains('\x1b'));
        prop_assert!(!contains_bidi_control(&cell));
        prop_assert!(cell.chars().all(|c| !c.is_control()));
    }
}

#[tokio::test]
async fn cloned_edge_identity_triggers_edge_chain_anomaly_alert_on_bridge() {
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

    // Shared edge identity + EdgeIngress grant reused by a second sender process.
    let stolen_edge_id = Arc::new(Identity::generate());
    let edge_grant_path = dir.path().join("edge-grant.b64");
    mint_grant_with_role(
        &op_key_path,
        &stolen_edge_id.fingerprint().to_hex(),
        "anomaly-cluster",
        CliGrantRole::Edge,
        None,
        Some(edge_grant_path.clone()),
    )
    .unwrap();

    let dropbox = Dropbox::start(&DropboxConfig {
        identity_path: dir.path().join("dropbox.key"),
        bind_addr: loopback(),
        cluster_id: "anomaly-cluster".into(),
        revocations_path: dir.path().join("dropbox-rev.b64"),
        operators_pubkeys_b64: vec![op_pk_b64.clone()],
        bridges_pubkeys_b64: vec![bridge_pk_b64],
        ..DropboxConfig::default()
    })
    .unwrap();
    let dropbox_addr = dropbox.local_addr();
    let dropbox_fp = dropbox.fingerprint().to_hex();
    let dropbox_pk_b64 = BASE64.encode(dropbox.verifying_key().as_bytes());

    let mut bridge_cfg = Config::default();
    bridge_cfg.known_neighbors.path = dir.path().join("bridge-kn.json");
    bridge_cfg.known_neighbors.revocations_path = dir.path().join("bridge-rev.b64");
    bridge_cfg.baseline.path = PathBuf::from(":memory:");
    bridge_cfg.eventlog.enabled = false;
    bridge_cfg.mesh.listen_addr = ephemeral_udp_port();
    bridge_cfg.mesh.cluster_id = Some("anomaly-cluster".into());
    bridge_cfg.whisper.bind_addr = loopback();
    bridge_cfg.operators.pubkeys_b64 = vec![op_pk_b64];
    bridge_cfg.bridge.enabled = true;
    bridge_cfg.bridge.dropbox_addr = Some(dropbox_addr);
    bridge_cfg.bridge.dropbox_fp = Some(dropbox_fp.clone());
    bridge_cfg.bridge.dropbox_pubkey_b64 = Some(dropbox_pk_b64.clone());
    bridge_cfg.bridge.seal_key_path = bridge_seal_path;
    bridge_cfg.bridge.edge_logs_dir = dir.path().join("edge-logs");
    bridge_cfg.bridge.poll_interval = Duration::from_millis(50);

    let bridge_agent = Agent::start(bridge_cfg, bridge_id.clone(), Box::new(NoopEventSource))
        .await
        .unwrap();

    let test_bin = dir.path().join("probe-bin");
    std::fs::write(&test_bin, b"#!/bin/sh\nexit 0\n").unwrap();

    let build_edge_cfg = |tag: &str| {
        let mut cfg = Config::default();
        cfg.known_neighbors.path = dir.path().join(format!("{tag}-kn.json"));
        cfg.known_neighbors.revocations_path = dir.path().join(format!("{tag}-rev.b64"));
        cfg.baseline.path = PathBuf::from(":memory:");
        cfg.eventlog.enabled = false;
        cfg.edge.enabled = true;
        cfg.edge.dropbox_addr = Some(dropbox_addr);
        cfg.edge.dropbox_fp = Some(dropbox_fp.clone());
        cfg.edge.dropbox_pubkey_b64 = Some(dropbox_pk_b64.clone());
        cfg.edge.grant_path = Some(edge_grant_path.clone());
        cfg.edge.bridge_fp = Some(bridge_id.fingerprint().to_hex());
        cfg.edge.bridge_seal_pubkey_b64 = Some(bridge_seal.public_key().to_base64());
        cfg.edge.flush_interval = Duration::from_millis(35);
        cfg
    };

    // Process 1 boots and streams its initial batch (`boot_id_1`, `seq = 0`).
    let edge_one = Agent::start(
        build_edge_cfg("edge-1"),
        stolen_edge_id.clone(),
        Box::new(MockEventSource::new(vec![Event::ProcessExec(
            ProcessExec {
                pid: 4101,
                ppid: 1,
                parent_comm: "init".into(),
                uid: 0,
                comm: "first\x1b[31m-proc".into(),
                exe_path: Some(test_bin.clone()),
                args: vec![test_bin.display().to_string()],
                ts: SystemTime::now(),
            },
        )])),
    )
    .await
    .unwrap();

    // Wait for bridge to mirror Process 1's event before starting Process 2.
    let edge_db = dir
        .path()
        .join("edge-logs")
        .join(format!("{}.db", stolen_edge_id.fingerprint().to_hex()));
    let first_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while !edge_db.exists() {
        assert!(
            tokio::time::Instant::now() < first_deadline,
            "first edge batch never reached bridge"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    // Process 2 starts concurrently using the SAME edge identity (`boot_id_2`, `seq = 0`),
    // causing a deterministic `SessionReset` chain discontinuity on the bridge.
    let edge_two = Agent::start(
        build_edge_cfg("edge-2"),
        stolen_edge_id.clone(),
        Box::new(MockEventSource::new(vec![Event::ProcessExec(
            ProcessExec {
                pid: 4102,
                ppid: 1,
                parent_comm: "init".into(),
                uid: 0,
                comm: "cloned-proc".into(),
                exe_path: Some(test_bin),
                args: vec!["--clone".into()],
                ts: SystemTime::now(),
            },
        )])),
    )
    .await
    .unwrap();

    let anomaly_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    let anomaly_alert = loop {
        let (alerts, _) = bridge_agent.inbox().read_since(0, 0);
        if let Some(a) = alerts
            .into_iter()
            .find(|a| a.rule_id == "evade.edge_chain_anomaly")
        {
            break a;
        }
        assert!(
            tokio::time::Instant::now() < anomaly_deadline,
            "bridge did not raise evade.edge_chain_anomaly on cloned edge identity"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    assert_eq!(
        anomaly_alert.originator_fp,
        stolen_edge_id.fingerprint().as_bytes()
    );
    assert!(
        (anomaly_alert.suspicion - 1.0).abs() < f32::EPSILON,
        "chain discontinuity must alert at 1.0, got {}",
        anomaly_alert.suspicion
    );
    assert!(
        anomaly_alert
            .rationale
            .contains("started a new boot session"),
        "rationale should explain new boot session / second sender: {}",
        anomaly_alert.rationale
    );

    // Also verify that the ANSI escape sequence in Process 1's `comm`
    // (`first\x1b[31m-proc`) was stripped before landing in the mirrored SQLite DB.
    let conn =
        rusqlite::Connection::open_with_flags(&edge_db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let mirrored_comm: String = conn
        .query_row(
            "SELECT comm FROM events WHERE pid = 4101 LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(mirrored_comm, "first-proc");

    edge_one.shutdown().await.unwrap();
    edge_two.shutdown().await.unwrap();
    bridge_agent.shutdown().await.unwrap();
    dropbox.shutdown().await;
}

#[tokio::test]
async fn edge_ingress_grant_cannot_join_gossip_mesh_under_grant_or_tofu_policy() {
    let dir = tempfile::tempdir().unwrap();
    let operator = Identity::generate();
    let op_key_path = dir.path().join("operator.key");
    operator.save(&op_key_path).unwrap();
    let op_pk_b64 = BASE64.encode(operator.verifying_key().as_bytes());

    let strict_peer_id = Arc::new(Identity::generate());
    let tofu_peer_id = Arc::new(Identity::generate());
    let edge_impostor_id = Arc::new(Identity::generate());

    // Mint MeshPeer grants for the two legitimate internal peers, and an
    // EdgeIngress grant for `edge_impostor_id`.
    let strict_grant = dir.path().join("strict-grant.b64");
    mint_grant_with_role(
        &op_key_path,
        &strict_peer_id.fingerprint().to_hex(),
        "mesh-only",
        CliGrantRole::Mesh,
        None,
        Some(strict_grant.clone()),
    )
    .unwrap();

    let tofu_grant = dir.path().join("tofu-grant.b64");
    mint_grant_with_role(
        &op_key_path,
        &tofu_peer_id.fingerprint().to_hex(),
        "mesh-only",
        CliGrantRole::Mesh,
        None,
        Some(tofu_grant.clone()),
    )
    .unwrap();

    let edge_grant = dir.path().join("edge-grant.b64");
    mint_grant_with_role(
        &op_key_path,
        &edge_impostor_id.fingerprint().to_hex(),
        "mesh-only",
        CliGrantRole::Edge,
        None,
        Some(edge_grant.clone()),
    )
    .unwrap();

    let strict_addr = ephemeral_udp_port();
    let tofu_addr = ephemeral_udp_port();
    let impostor_addr = ephemeral_udp_port();

    let make_mesh_cfg = |tag: &str,
                         listen: SocketAddr,
                         seeds: Vec<String>,
                         policy: EnrollmentPolicy,
                         grant_path: PathBuf| {
        let mut cfg = Config::default();
        cfg.known_neighbors.path = dir.path().join(format!("{tag}-kn.json"));
        cfg.known_neighbors.revocations_path = dir.path().join(format!("{tag}-rev.b64"));
        cfg.known_neighbors.enrollment = policy;
        cfg.known_neighbors.grant_path = Some(grant_path);
        cfg.baseline.path = PathBuf::from(":memory:");
        cfg.eventlog.enabled = false;
        cfg.mesh.listen_addr = listen;
        cfg.mesh.seeds = seeds;
        cfg.mesh.cluster_id = Some("mesh-only".into());
        cfg.whisper.bind_addr = loopback();
        cfg.operators.pubkeys_b64 = vec![op_pk_b64.clone()];
        cfg
    };

    let strict_agent = Agent::start(
        make_mesh_cfg(
            "strict",
            strict_addr,
            vec![tofu_addr.to_string(), impostor_addr.to_string()],
            EnrollmentPolicy::Grant,
            strict_grant,
        ),
        strict_peer_id.clone(),
        Box::new(NoopEventSource),
    )
    .await
    .unwrap();

    let tofu_agent = Agent::start(
        make_mesh_cfg(
            "tofu",
            tofu_addr,
            vec![strict_addr.to_string(), impostor_addr.to_string()],
            EnrollmentPolicy::Tofu,
            tofu_grant,
        ),
        tofu_peer_id.clone(),
        Box::new(NoopEventSource),
    )
    .await
    .unwrap();

    // Rogue node runs standard mesh gossip presenting its EdgeIngress grant.
    let impostor_agent = Agent::start(
        make_mesh_cfg(
            "impostor",
            impostor_addr,
            vec![strict_addr.to_string(), tofu_addr.to_string()],
            EnrollmentPolicy::Tofu,
            edge_grant,
        ),
        edge_impostor_id.clone(),
        Box::new(NoopEventSource),
    )
    .await
    .unwrap();

    // Wait for strict_agent and tofu_agent to pin each other AND observe the
    // impostor in chitchat gossip so its grant has definitely been evaluated.
    let gossip_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        let legitimate_pinned = strict_agent
            .known_neighbors()
            .resolve(&tofu_peer_id.fingerprint())
            .is_some()
            && tofu_agent
                .known_neighbors()
                .resolve(&strict_peer_id.fingerprint())
                .is_some();
        let strict_saw_impostor = strict_agent
            .mesh()
            .peers()
            .iter()
            .any(|p| p.fingerprint == edge_impostor_id.fingerprint());
        let tofu_saw_impostor = tofu_agent
            .mesh()
            .peers()
            .iter()
            .any(|p| p.fingerprint == edge_impostor_id.fingerprint());
        if legitimate_pinned && strict_saw_impostor && tofu_saw_impostor {
            break;
        }
        assert!(
            tokio::time::Instant::now() < gossip_deadline,
            "mesh peers did not converge on gossip view in time"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    // Give the enrollment pin loop an extra cycle after gossip convergence and
    // verify NEITHER Grant-mode NOR Tofu-mode pinned the EdgeIngress identity.
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(
        strict_agent
            .known_neighbors()
            .resolve(&edge_impostor_id.fingerprint())
            .is_none(),
        "Grant-mode mesh peer must refuse EdgeIngress grant"
    );
    assert!(
        tofu_agent
            .known_neighbors()
            .resolve(&edge_impostor_id.fingerprint())
            .is_none(),
        "Tofu-mode mesh peer must also refuse an explicit EdgeIngress grant"
    );

    impostor_agent.shutdown().await.unwrap();
    tofu_agent.shutdown().await.unwrap();
    strict_agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn revoking_edge_identity_on_dropbox_and_bridge_halts_ingestion() {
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

    let edge_id = Arc::new(Identity::generate());
    let edge_grant_path = dir.path().join("edge-grant.b64");
    mint_grant_with_role(
        &op_key_path,
        &edge_id.fingerprint().to_hex(),
        "revoke-cluster",
        CliGrantRole::Edge,
        None,
        Some(edge_grant_path.clone()),
    )
    .unwrap();

    let dropbox = Dropbox::start(&DropboxConfig {
        identity_path: dir.path().join("dropbox.key"),
        bind_addr: loopback(),
        cluster_id: "revoke-cluster".into(),
        revocations_path: dir.path().join("dropbox-rev.b64"),
        operators_pubkeys_b64: vec![op_pk_b64.clone()],
        bridges_pubkeys_b64: vec![bridge_pk_b64.clone()],
        ..DropboxConfig::default()
    })
    .unwrap();
    let dropbox_addr = dropbox.local_addr();
    let dropbox_fp = dropbox.fingerprint().to_hex();
    let dropbox_pk_b64 = BASE64.encode(dropbox.verifying_key().as_bytes());

    let mut bridge_cfg = Config::default();
    bridge_cfg.known_neighbors.path = dir.path().join("bridge-kn.json");
    bridge_cfg.known_neighbors.revocations_path = dir.path().join("bridge-rev.b64");
    bridge_cfg.baseline.path = PathBuf::from(":memory:");
    bridge_cfg.eventlog.enabled = false;
    bridge_cfg.mesh.listen_addr = ephemeral_udp_port();
    bridge_cfg.mesh.cluster_id = Some("revoke-cluster".into());
    bridge_cfg.whisper.bind_addr = loopback();
    bridge_cfg.operators.pubkeys_b64 = vec![op_pk_b64.clone()];
    bridge_cfg.bridge.enabled = true;
    bridge_cfg.bridge.dropbox_addr = Some(dropbox_addr);
    bridge_cfg.bridge.dropbox_fp = Some(dropbox_fp.clone());
    bridge_cfg.bridge.dropbox_pubkey_b64 = Some(dropbox_pk_b64.clone());
    bridge_cfg.bridge.seal_key_path = bridge_seal_path;
    bridge_cfg.bridge.edge_logs_dir = dir.path().join("edge-logs");
    bridge_cfg.bridge.poll_interval = Duration::from_millis(60);

    let bridge_agent = Agent::start(bridge_cfg, bridge_id.clone(), Box::new(NoopEventSource))
        .await
        .unwrap();
    let bridge_whisper_addr = bridge_agent.whisper_addr().unwrap();

    let mut edge_cfg = Config::default();
    edge_cfg.known_neighbors.path = dir.path().join("edge-kn.json");
    edge_cfg.known_neighbors.revocations_path = dir.path().join("edge-rev.b64");
    edge_cfg.baseline.path = PathBuf::from(":memory:");
    edge_cfg.eventlog.enabled = false;
    edge_cfg.operators.pubkeys_b64 = vec![op_pk_b64];
    edge_cfg.edge.enabled = true;
    edge_cfg.edge.dropbox_addr = Some(dropbox_addr);
    edge_cfg.edge.dropbox_fp = Some(dropbox_fp.clone());
    edge_cfg.edge.dropbox_pubkey_b64 = Some(dropbox_pk_b64.clone());
    edge_cfg.edge.grant_path = Some(edge_grant_path);
    edge_cfg.edge.bridge_fp = Some(bridge_id.fingerprint().to_hex());
    edge_cfg.edge.bridge_seal_pubkey_b64 = Some(bridge_seal.public_key().to_base64());
    edge_cfg.edge.flush_interval = Duration::from_millis(40);
    edge_cfg.edge.allow_reverse_sql = true;

    let edge_agent = Agent::start(edge_cfg, edge_id.clone(), Box::new(NoopEventSource))
        .await
        .unwrap();

    // Wait until edge_agent is live on dropbox via reverse SQL ping.
    let via = bowery_cli::exec::ViaDropbox {
        addr: dropbox_addr,
        fp_hex: dropbox_fp.clone(),
        pubkey_b64: dropbox_pk_b64.clone(),
    };
    let edge_pk_b64 = BASE64.encode(edge_id.verifying_key().as_bytes());
    let connect_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        let mut sink = bowery_cli::exec::CollectSink::default();
        if bowery_cli::exec::sql_via_dropbox(
            op_key_path.clone(),
            via.clone(),
            edge_id.fingerprint().to_hex(),
            edge_pk_b64.clone(),
            "SELECT 1".into(),
            Duration::from_secs(2),
            false,
            &mut sink,
        )
        .await
        .is_ok()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < connect_deadline,
            "edge failed to connect before revocation"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Mint an operator-signed revocation for `edge_id` and push it to BOTH
    // `bowery-dropbox` and `bridge_agent` over the operator CLI transport.
    let rev_b64 = mint_revocation(
        &op_key_path,
        &edge_id.fingerprint().to_hex(),
        "revoke-cluster",
        "edge host decommissioned",
        None,
        false,
    )
    .unwrap();

    bowery_cli::exec::revoke_push(
        op_key_path.clone(),
        dropbox_addr,
        dropbox_fp,
        dropbox_pk_b64,
        Vec::new(),
        rev_b64.clone(),
        Duration::from_secs(3),
        false,
        1,
    )
    .await
    .unwrap();
    assert!(dropbox.revocations().is_revoked(&edge_id.fingerprint()));

    bowery_cli::exec::revoke_push(
        op_key_path.clone(),
        bridge_whisper_addr,
        bridge_id.fingerprint().to_hex(),
        bridge_pk_b64,
        Vec::new(),
        rev_b64,
        Duration::from_secs(3),
        false,
        1,
    )
    .await
    .unwrap();

    // Reverse SQL against the revoked edge host must immediately fail with
    // `peer_unreachable` because `bowery-dropbox` severed its active session.
    let mut post_revoke_sink = bowery_cli::exec::CollectSink::default();
    let err = bowery_cli::exec::sql_via_dropbox(
        op_key_path,
        via,
        edge_id.fingerprint().to_hex(),
        edge_pk_b64,
        "SELECT 1".into(),
        Duration::from_secs(2),
        false,
        &mut post_revoke_sink,
    )
    .await
    .expect_err("revoked edge session must no longer be reachable via dropbox");
    assert!(
        err.to_string().contains("peer_unreachable"),
        "expected peer_unreachable after revocation, got: {err:#}"
    );

    edge_agent.shutdown().await.unwrap();
    bridge_agent.shutdown().await.unwrap();
    dropbox.shutdown().await;
}
