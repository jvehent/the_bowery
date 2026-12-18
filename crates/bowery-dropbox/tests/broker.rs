//! Integration tests for the `bowery-dropbox` DMZ broker.

#![allow(clippy::similar_names, clippy::too_many_lines)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bowery_crypto::{Identity, SealKey, SealedBox};
use bowery_dropbox::Dropbox;
use bowery_dropbox::config::DropboxConfig;
use bowery_proto::{
    Body, DropboxDrainRequest, DropboxPush, GrantRole, MembershipGrant, OperatorCommand,
    OperatorCommandBody, OperatorResult, OperatorResultBody, Revocation, RevokePush, SqlChunk,
    SqlQuery, WhisperPayload, YaraPush,
};
use bowery_whisper::forwarding::sign_operator_authorization;
use bowery_whisper::tls::PinnedCertVerifier;
use bowery_whisper::transport::{BoweryEndpoint, TransportOptions};
use bowery_whisper::{Sealer, StaticResolver, Verifier};
use prost::Message as _;

fn loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn mint_edge_grant_bytes(operator: &Identity, edge: &Identity, cluster: &str) -> Vec<u8> {
    let input = MembershipGrant::signing_input_with_role(
        edge.fingerprint().as_bytes(),
        cluster,
        1_700_000_000_000,
        0,
        operator.fingerprint().as_bytes(),
        GrantRole::EdgeIngress,
    );
    MembershipGrant {
        agent_fp: edge.fingerprint().as_bytes().to_vec(),
        cluster_id: cluster.to_string(),
        issued_unix_ms: 1_700_000_000_000,
        expires_unix_ms: 0,
        operator_fp: operator.fingerprint().as_bytes().to_vec(),
        sig: operator.sign(&input).to_bytes().to_vec(),
        role: GrantRole::EdgeIngress as i32,
    }
    .encode_to_vec()
}

fn start_test_dropbox(dir: &tempfile::TempDir, operator: &Identity, bridge: &Identity) -> Dropbox {
    let cfg = DropboxConfig {
        identity_path: dir.path().join("dropbox.key"),
        bind_addr: loopback(),
        cluster_id: "prod".into(),
        revocations_path: dir.path().join("revocations.b64"),
        operators_pubkeys_b64: vec![BASE64.encode(operator.verifying_key().as_bytes())],
        bridges_pubkeys_b64: vec![BASE64.encode(bridge.verifying_key().as_bytes())],
        ..DropboxConfig::default()
    };
    Dropbox::start(&cfg).expect("start dropbox")
}

#[tokio::test]
async fn edge_pushes_sealed_boxes_and_bridge_drains_and_decrypts_them() {
    let dir = tempfile::tempdir().unwrap();
    let operator = Arc::new(Identity::generate());
    let bridge = Arc::new(Identity::generate());
    let bridge_seal = SealKey::generate();
    let edge = Arc::new(Identity::generate());

    let dropbox = start_test_dropbox(&dir, &operator, &bridge);
    let dropbox_addr = dropbox.local_addr();
    let dropbox_fp = dropbox.fingerprint();
    let mut dropbox_pin = StaticResolver::new();
    dropbox_pin.insert(dropbox.verifying_key());

    // Edge dials outbound with an EdgeIngress grant and 0 inbound stream credit.
    let grant_bytes = mint_edge_grant_bytes(&operator, &edge, "prod");
    let edge_ep = BoweryEndpoint::bind_client_only(
        edge.clone(),
        loopback(),
        TransportOptions::edge_client(false, grant_bytes),
    )
    .unwrap();
    let edge_conn = edge_ep
        .dial(
            Arc::new(PinnedCertVerifier::expecting(
                dropbox_pin.clone(),
                dropbox_fp,
            )),
            dropbox_addr,
        )
        .await
        .unwrap();

    let edge_sealer = Sealer::new(edge.clone());
    for seq in 0..3u64 {
        let inner = edge_sealer.seal_for(
            &bridge.fingerprint(),
            &WhisperPayload::heartbeat(format!("batch-{seq}")),
        );
        let aad = format!(
            "bowery/edge-seal/v1|{}|{}|{seq}",
            edge.fingerprint(),
            bridge.fingerprint()
        );
        let sealed = bridge_seal
            .public_key()
            .seal(aad.as_bytes(), &inner)
            .unwrap();
        let outer = edge_sealer.seal_for(
            &dropbox_fp,
            &WhisperPayload::dropbox_push(DropboxPush {
                recipient_fp: bridge.fingerprint().as_bytes().to_vec(),
                seq,
                sealed_box: sealed.to_bytes(),
                allow_reverse_sql: false,
            }),
        );
        edge_conn.send_envelope(&outer).await.unwrap();
    }

    // Bridge dials outbound to dropbox and drains all 3 sealed batches.
    let bridge_ep =
        BoweryEndpoint::bind_client_only(bridge.clone(), loopback(), TransportOptions::default())
            .unwrap();
    let bridge_conn = bridge_ep
        .dial(
            Arc::new(PinnedCertVerifier::expecting(
                dropbox_pin.clone(),
                dropbox_fp,
            )),
            dropbox_addr,
        )
        .await
        .unwrap();
    let bridge_sealer = Sealer::new(bridge.clone());
    let req = bridge_sealer.seal_for(
        &dropbox_fp,
        &WhisperPayload::dropbox_drain_request(DropboxDrainRequest {
            since_seq: 0,
            max_items: 100,
        }),
    );
    bridge_conn.send_envelope(&req).await.unwrap();

    let dropbox_verifier = Verifier::new(dropbox_pin, bridge.fingerprint());
    let mut edge_pin = StaticResolver::new();
    edge_pin.insert(edge.verifying_key());
    let inner_verifier = Verifier::new(edge_pin, bridge.fingerprint());

    let raw_reply = bridge_conn.recv_envelope().await.unwrap();
    let opened_reply = dropbox_verifier.open(&raw_reply).unwrap();
    let Some(Body::DropboxDrainChunk(chunk)) = opened_reply.payload.body else {
        panic!("expected DropboxDrainChunk");
    };
    assert!(chunk.end);
    assert_eq!(chunk.items.len(), 3);

    for (idx, item) in chunk.items.iter().enumerate() {
        assert_eq!(item.sender_fp, edge.fingerprint().as_bytes());
        assert_eq!(item.edge_seq, idx as u64);
        let aad = format!(
            "bowery/edge-seal/v1|{}|{}|{}",
            edge.fingerprint(),
            bridge.fingerprint(),
            item.edge_seq
        );
        let sb = SealedBox::from_bytes(&item.sealed_box).unwrap();
        let inner_bytes = bridge_seal.open(aad.as_bytes(), &sb).unwrap();
        let inner_env = inner_verifier.open(&inner_bytes).unwrap();
        assert_eq!(inner_env.sender, edge.fingerprint());
    }

    edge_ep.close().await;
    bridge_ep.close().await;
    dropbox.shutdown().await;
}

#[tokio::test]
async fn revoke_push_immediately_disconnects_live_edge_and_blocks_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    let operator = Arc::new(Identity::generate());
    let bridge = Arc::new(Identity::generate());
    let edge = Arc::new(Identity::generate());

    let dropbox = start_test_dropbox(&dir, &operator, &bridge);
    let dropbox_addr = dropbox.local_addr();
    let dropbox_fp = dropbox.fingerprint();
    let mut dropbox_pin = StaticResolver::new();
    dropbox_pin.insert(dropbox.verifying_key());

    let grant_bytes = mint_edge_grant_bytes(&operator, &edge, "prod");
    let edge_ep = BoweryEndpoint::bind_client_only(
        edge.clone(),
        loopback(),
        TransportOptions::edge_client(false, grant_bytes.clone()),
    )
    .unwrap();
    let edge_conn = edge_ep
        .dial(
            Arc::new(PinnedCertVerifier::expecting(
                dropbox_pin.clone(),
                dropbox_fp,
            )),
            dropbox_addr,
        )
        .await
        .unwrap();
    // Send one heartbeat so the session is registered in active_edges.
    let edge_sealer = Sealer::new(edge.clone());
    edge_conn
        .send_envelope(&edge_sealer.seal_for(&dropbox_fp, &WhisperPayload::heartbeat("edge")))
        .await
        .unwrap();

    // Operator pushes a signed revocation to dropbox.
    let op_ep =
        BoweryEndpoint::bind_client_only(operator.clone(), loopback(), TransportOptions::default())
            .unwrap();
    let op_conn = op_ep
        .dial(
            Arc::new(PinnedCertVerifier::expecting(
                dropbox_pin.clone(),
                dropbox_fp,
            )),
            dropbox_addr,
        )
        .await
        .unwrap();

    let rev_input = Revocation::signing_input(
        edge.fingerprint().as_bytes(),
        "prod",
        1_700_000_200_000,
        "compromised host",
        operator.fingerprint().as_bytes(),
    );
    let rev = Revocation {
        agent_fp: edge.fingerprint().as_bytes().to_vec(),
        cluster_id: "prod".into(),
        issued_unix_ms: 1_700_000_200_000,
        reason: "compromised host".into(),
        operator_fp: operator.fingerprint().as_bytes().to_vec(),
        sig: operator.sign(&rev_input).to_bytes().to_vec(),
    };
    let op_sealer = Sealer::new(operator.clone());
    let cmd = OperatorCommand {
        request_id: "rev-1".into(),
        timeout_ms: 5_000,
        forwarded_from_operator: Vec::new(),
        command: Some(OperatorCommandBody::RevokePush(RevokePush {
            revocation: rev.encode_to_vec(),
            fanout: false,
            ttl: 1,
        })),
    };
    op_conn
        .send_envelope(&op_sealer.seal_for(&dropbox_fp, &WhisperPayload::operator_command(cmd)))
        .await
        .unwrap();

    let dropbox_verifier = Verifier::new(dropbox_pin.clone(), operator.fingerprint());
    let reply = dropbox_verifier
        .open(&op_conn.recv_envelope().await.unwrap())
        .unwrap();
    assert!(matches!(
        reply.payload.body,
        Some(Body::OperatorResult(OperatorResult {
            result: Some(OperatorResultBody::RevokeReport(r)),
            ..
        })) if r.accepted && !r.already_known && r.evicted && r.end
    ));

    // Active edge connection must close promptly.
    tokio::time::timeout(Duration::from_secs(3), edge_conn.closed())
        .await
        .expect("revoked edge connection must be severed immediately");

    // Reconnecting with the same valid EdgeIngress grant must be rejected by
    // dropbox's ClientCertVerifier. In TLS 1.3 over QUIC, the client finishes
    // its handshake flight as it sends ClientCertificate, and then receives the
    // server's CRYPTO_ERROR CONNECTION_CLOSE alert immediately afterwards.
    let edge_ep_2 = BoweryEndpoint::bind_client_only(
        edge.clone(),
        loopback(),
        TransportOptions::edge_client(false, grant_bytes),
    )
    .unwrap();
    if let Ok(conn2) = edge_ep_2
        .dial(
            Arc::new(PinnedCertVerifier::expecting(dropbox_pin, dropbox_fp)),
            dropbox_addr,
        )
        .await
    {
        let close_err = tokio::time::timeout(Duration::from_secs(2), conn2.closed())
            .await
            .expect("server must reject revoked client cert with immediate CONNECTION_CLOSE");
        let push_attempt = conn2
            .send_envelope(&edge_sealer.seal_for(
                &dropbox_fp,
                &WhisperPayload::dropbox_push(DropboxPush {
                    recipient_fp: bridge.fingerprint().as_bytes().to_vec(),
                    seq: 99,
                    sealed_box: vec![0x44; 64],
                    allow_reverse_sql: false,
                }),
            ))
            .await;
        assert!(
            push_attempt.is_err(),
            "revoked client must not deliver any stream after TLS rejection ({close_err:?})"
        );
    }
    assert_eq!(dropbox.store().sender_item_count(&edge.fingerprint()), 0);

    edge_ep.close().await;
    edge_ep_2.close().await;
    op_ep.close().await;
    dropbox.shutdown().await;
}

#[tokio::test]
async fn dropbox_blocks_yara_and_broadcast_sql_and_relays_opted_in_single_target_sql() {
    let dir = tempfile::tempdir().unwrap();
    let operator = Arc::new(Identity::generate());
    let bridge = Arc::new(Identity::generate());
    let edge = Arc::new(Identity::generate());

    let dropbox = start_test_dropbox(&dir, &operator, &bridge);
    let dropbox_addr = dropbox.local_addr();
    let dropbox_fp = dropbox.fingerprint();
    let mut dropbox_pin = StaticResolver::new();
    dropbox_pin.insert(dropbox.verifying_key());

    // Edge connects with allow_reverse_uni = true and advertises allow_reverse_sql = true.
    let grant_bytes = mint_edge_grant_bytes(&operator, &edge, "prod");
    let edge_ep = BoweryEndpoint::bind_client_only(
        edge.clone(),
        loopback(),
        TransportOptions::edge_client(true, grant_bytes),
    )
    .unwrap();
    let edge_conn = edge_ep
        .dial(
            Arc::new(PinnedCertVerifier::expecting(
                dropbox_pin.clone(),
                dropbox_fp,
            )),
            dropbox_addr,
        )
        .await
        .unwrap();
    let edge_sealer = Sealer::new(edge.clone());
    edge_conn
        .send_envelope(&edge_sealer.seal_for(
            &dropbox_fp,
            &WhisperPayload::dropbox_push(DropboxPush {
                recipient_fp: bridge.fingerprint().as_bytes().to_vec(),
                seq: 0,
                sealed_box: Vec::new(),
                allow_reverse_sql: true,
            }),
        ))
        .await
        .unwrap();

    // Simulated edge reverse-SQL responder sealing SqlChunk directly for operator.
    let edge_conn_for_responder = edge_conn.clone();
    let edge_sealer_for_responder = Sealer::new(edge.clone());
    let dropbox_pin_for_edge = dropbox_pin.clone();
    let edge_fp = edge.fingerprint();
    let op_fp = operator.fingerprint();
    let responder = tokio::spawn(async move {
        let verifier = Verifier::new(dropbox_pin_for_edge, edge_fp);
        let raw = edge_conn_for_responder.recv_envelope().await.unwrap();
        let env = verifier.open(&raw).unwrap();
        let Some(Body::OperatorCommand(cmd)) = env.payload.body else {
            panic!("expected forwarded OperatorCommand");
        };
        let chunk = OperatorResult {
            request_id: cmd.request_id,
            result: Some(OperatorResultBody::SqlChunk(SqlChunk {
                columns: vec!["ok".into()],
                rows: Vec::new(),
                end: true,
                agent_fp: edge_fp.as_bytes().to_vec(),
            })),
        };
        let reply_bytes =
            edge_sealer_for_responder.seal_for(&op_fp, &WhisperPayload::operator_result(chunk));
        edge_conn_for_responder
            .send_envelope(&reply_bytes)
            .await
            .unwrap();
    });

    let op_ep =
        BoweryEndpoint::bind_client_only(operator.clone(), loopback(), TransportOptions::default())
            .unwrap();
    let op_conn = op_ep
        .dial(
            Arc::new(PinnedCertVerifier::expecting(
                dropbox_pin.clone(),
                dropbox_fp,
            )),
            dropbox_addr,
        )
        .await
        .unwrap();
    let op_sealer = Sealer::new(operator.clone());
    let mut op_resolver = dropbox_pin;
    op_resolver.insert(edge.verifying_key());
    let op_verifier = Verifier::new(op_resolver, operator.fingerprint());

    // 1. YaraPush must be denied.
    let yara_cmd = OperatorCommand {
        request_id: "yara-1".into(),
        timeout_ms: 5_000,
        forwarded_from_operator: Vec::new(),
        command: Some(OperatorCommandBody::YaraPush(YaraPush {
            rule_id: "r1".into(),
            rules: "rule x { condition: true }".into(),
            targets: Vec::new(),
            fanout: false,
            ttl: 1,
        })),
    };
    op_conn
        .send_envelope(
            &op_sealer.seal_for(&dropbox_fp, &WhisperPayload::operator_command(yara_cmd)),
        )
        .await
        .unwrap();
    let yara_res = op_verifier
        .open(&op_conn.recv_envelope().await.unwrap())
        .unwrap();
    assert!(matches!(
        yara_res.payload.body,
        Some(Body::OperatorResult(OperatorResult {
            result: Some(OperatorResultBody::Error(e)),
            ..
        })) if e.kind == "policy_denied"
    ));

    // 2. Broadcast SQL (`peers = []`) must be denied.
    let bcast_body = OperatorCommandBody::Sql(SqlQuery {
        sql: "SELECT 1".into(),
        fanout: true,
        peers: Vec::new(),
    });
    let bcast_auth = sign_operator_authorization(&operator, "sql-bcast", &bcast_body);
    let bcast_cmd = OperatorCommand {
        request_id: "sql-bcast".into(),
        timeout_ms: 5_000,
        forwarded_from_operator: bcast_auth.encode_to_vec(),
        command: Some(bcast_body),
    };
    op_conn
        .send_envelope(
            &op_sealer.seal_for(&dropbox_fp, &WhisperPayload::operator_command(bcast_cmd)),
        )
        .await
        .unwrap();
    let bcast_res = op_verifier
        .open(&op_conn.recv_envelope().await.unwrap())
        .unwrap();
    assert!(matches!(
        bcast_res.payload.body,
        Some(Body::OperatorResult(OperatorResult {
            result: Some(OperatorResultBody::Error(e)),
            ..
        })) if e.kind == "policy_denied"
    ));

    // 3. Single-target SQL (`peers = [edge_fp]`) routes cleanly and returns edge's signature.
    let sql_body = OperatorCommandBody::Sql(SqlQuery {
        sql: "SELECT 1".into(),
        fanout: false,
        peers: vec![edge.fingerprint().as_bytes().to_vec()],
    });
    let sql_auth = sign_operator_authorization(&operator, "sql-1", &sql_body);
    let sql_cmd = OperatorCommand {
        request_id: "sql-1".into(),
        timeout_ms: 5_000,
        forwarded_from_operator: sql_auth.encode_to_vec(),
        command: Some(sql_body),
    };
    op_conn
        .send_envelope(&op_sealer.seal_for(&dropbox_fp, &WhisperPayload::operator_command(sql_cmd)))
        .await
        .unwrap();
    let sql_res = op_verifier
        .open(&op_conn.recv_envelope().await.unwrap())
        .unwrap();
    assert_eq!(sql_res.sender, edge.fingerprint());
    assert!(matches!(
        sql_res.payload.body,
        Some(Body::OperatorResult(OperatorResult {
            result: Some(OperatorResultBody::SqlChunk(c)),
            ..
        })) if c.end && c.columns == vec!["ok".to_string()]
    ));

    responder.await.unwrap();
    edge_ep.close().await;
    op_ep.close().await;
    dropbox.shutdown().await;
}
