//! `bowery exec` — send typed [`OperatorCommand`]s to an agent.
//!
//! Phase 6b. Mirrors the dial / seal / wait pattern from
//! [`crate::alerts`] — the operator-key authenticates the request,
//! the agent's pinned fingerprint authenticates the response. The
//! only differences:
//!
//! - The outbound envelope carries `OperatorCommand` instead of
//!   `Subscribe`.
//! - The inbound envelope carries `OperatorResult` (with a typed
//!   per-command body) instead of `Alerts`.
//! - One round-trip per invocation; no follow mode.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bowery_crypto::{Fingerprint, Identity};
use bowery_proto::{
    Body, OperatorCommand, OperatorCommandBody, OperatorResultBody, SqlChunk, SqlQuery, SqlRow,
    SqlValueKind, WhisperPayload,
};

use bowery_crypto::VerifyingKey;
use bowery_whisper::tls::PinnedCertVerifier;
use bowery_whisper::transport::{ALPN, ALPN_H3, BoweryEndpoint, TransportOptions};
use bowery_whisper::{Sealer, StaticResolver, Verifier};
use clap::ValueEnum;

/// Connection parameters for routing a single-target reverse-stream SQL query
/// through a standalone `bowery-dropbox` DMZ broker to an opted-in edge host
/// (`[edge] allow_reverse_sql = true`).
#[derive(Debug, Clone)]
pub struct ViaDropbox {
    /// QUIC UDP address of `bowery-dropbox` (e.g. `203.0.113.10:443`).
    pub addr: SocketAddr,
    /// 64-char hex fingerprint of `bowery-dropbox`'s identity key.
    pub fp_hex: String,
    /// Base64-encoded ML-DSA-65 verifying key of `bowery-dropbox`.
    pub pubkey_b64: String,
}

/// Output format for the streamed SQL rows.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum SqlFormat {
    /// Tab-separated values, one row per line. Streams.
    Tsv,
    /// One JSON object per row, column-name array on first line.
    /// Streams.
    Json,
    /// Aligned ASCII table. Buffered — emitted on stream close.
    Table,
}

impl std::fmt::Display for SqlFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Tsv => "tsv",
            Self::Json => "json",
            Self::Table => "table",
        })
    }
}

/// Send a single Phase-9 SQL query and stream the rows back into
/// the caller-provided `sink`. Each chunk envelope arrives on its
/// own QUIC stream; the loop terminates on the first chunk with
/// `end = true` (single-agent mode) or on connection close (fanout
/// mode). The exchange-level deadline is the operator-supplied
/// timeout plus a small slack — the agent enforces its own timeout
/// server-side and is the authority on "how long before this query
/// is killed".
///
/// `sink` is `&mut dyn SqlSink` so callers can pick the rendering:
/// [`make_stdout_sink`] for the CLI, [`CollectSink`] for the
/// ncurses console.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn sql(
    operator_key: PathBuf,
    target_addr: SocketAddr,
    target_fp_hex: String,
    target_pubkey_b64: String,
    peer_pubkeys_b64: Vec<String>,
    sql: String,
    timeout: Duration,
    fanout: bool,
    verbose_whisper: bool,
    sink: &mut dyn SqlSink,
) -> Result<()> {
    let mut trace = WhisperTrace::new(verbose_whisper);
    let identity = Arc::new(
        Identity::load(&operator_key)
            .with_context(|| format!("loading operator key from {}", operator_key.display()))?,
    );

    let target_fp = parse_fingerprint(&target_fp_hex)?;
    let target_vk = parse_verifying_key(&target_pubkey_b64)?;
    let mut resolver = StaticResolver::new();
    let inserted_fp = resolver.insert(target_vk);
    if inserted_fp != target_fp {
        bail!("target_pubkey_b64 fingerprint {inserted_fp} doesn't match --agent-fp {target_fp}");
    }
    // Phase-9 final-1 + final-8: with fanout=true, peers seal
    // their chunks directly for us. The resolver needs each peer's
    // pubkey to verify them. Two sources, in priority order:
    //
    //   1. Operator-side peer manifest at ~/.bowery/peers.toml
    //      (auto-loaded; bowery peers add/list/remove manages it).
    //   2. Explicit --peer-pubkey-b64 flags on the command line
    //      (operator can extend a one-off query without persisting).
    //
    // Peers absent from both surfaces will surface as
    // `BadSignature` envelope-verify errors — visible failure mode
    // rather than silent drop.
    if fanout
        && let Ok(manifest_path) = crate::peers::default_path()
        && let Ok(manifest) = crate::peers::Manifest::load(&manifest_path)
    {
        // fingerprint-hex → operator-assigned name, so fan-out output can
        // show a readable agent name beside each row's fingerprint.
        let mut agent_names: HashMap<String, String> = HashMap::new();
        for peer in &manifest.peers {
            let vk = parse_verifying_key(&peer.pubkey_b64)
                .with_context(|| format!("decoding peer manifest entry {} pubkey", peer.name))?;
            resolver.insert(vk);
            agent_names.insert(peer.fp.to_ascii_lowercase(), peer.name.clone());
        }
        trace.set_names(agent_names.clone());
        sink.set_agent_names(agent_names);
    }
    for b64 in &peer_pubkeys_b64 {
        let vk = parse_verifying_key(b64)
            .with_context(|| format!("parsing --peer-pubkey-b64 {b64:?}"))?;
        resolver.insert(vk);
    }
    let resolver = Arc::new(resolver);

    // Bind the client socket to the unspecified address, NOT loopback, so
    // the kernel selects the correct source interface per destination:
    // loopback for a local target, `tailscale0` for a tailnet peer, `eth0`
    // for a LAN host. A `127.0.0.1`-bound socket can only reach locally
    // deliverable addresses, so it silently strands every remote dial
    // (the packets never egress) — the target's own tailnet IP happens to
    // be local on that host, which is why a self-dial deceptively works.
    // Match the target's address family so an IPv6 tailnet address works.
    let bind_addr: SocketAddr = if target_addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let accept_verifier = Arc::new(PinnedCertVerifier::new(resolver.clone()));
    let endpoint = BoweryEndpoint::bind(identity.clone(), accept_verifier, bind_addr)
        .context("binding operator-side endpoint")?;

    let operator_fp = identity.fingerprint();
    let sealer = Sealer::new(identity.clone());
    let envelope_verifier = Verifier::new(resolver.clone(), operator_fp);

    let dial_verifier = Arc::new(PinnedCertVerifier::expecting(resolver.clone(), target_fp));
    let conn = endpoint
        .dial(dial_verifier, target_addr)
        .await
        .with_context(|| format!("dialing agent at {target_addr}"))?;

    let request_id = format!("op-{}", current_unix_ms());
    let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);

    // Phase-9 final-1: when fanout is requested, sign an
    // OperatorAuthorization that the relay can forward to peers.
    // The peer verifies the operator's signature against its
    // [operators] set — no relay-as-operator trust required.
    let body = OperatorCommandBody::Sql(SqlQuery {
        sql,
        fanout,
        peers: Vec::new(),
    });
    let forwarded = if fanout {
        let auth =
            bowery_whisper::forwarding::sign_operator_authorization(&identity, &request_id, &body);
        prost::Message::encode_to_vec(&auth)
    } else {
        Vec::new()
    };
    let authorized = !forwarded.is_empty();
    let cmd = OperatorCommand {
        forwarded_from_operator: forwarded,
        request_id: request_id.clone(),
        timeout_ms,
        command: Some(body),
    };
    trace.sent_query(&target_fp.to_string(), &request_id, fanout, authorized);
    trace.message(
        &format!(
            "--> full message to {}",
            trace.label(&target_fp.to_string())
        ),
        None,
        &render_command(&cmd),
    );
    let outbound = sealer.seal_for(&target_fp, &WhisperPayload::operator_command(cmd));

    let exchange_timeout = timeout + Duration::from_secs(2);
    let exchange = async {
        conn.send_envelope(&outbound)
            .await
            .context("sending OperatorCommand")?;

        // In fan-out mode the relay multiplexes per-peer streams,
        // each terminated with its own `end = true`; we keep
        // reading until the connection closes (the relay drops it
        // after all peers finished). In single-agent mode we stop
        // on the first `end = true`. We index column lists per
        // agent_fp so each peer's first chunk's column names
        // survive across that peer's batches.
        let mut columns_by_agent: HashMap<Vec<u8>, Vec<String>> = HashMap::new();
        let mut last_columns: Vec<String> = Vec::new();
        loop {
            let recv = conn.recv_envelope().await;
            let bytes = match recv {
                Ok(b) => b,
                Err(e) => {
                    if fanout {
                        // Connection close terminates the fan-out
                        // stream — the relay's done with peers.
                        trace.note(&format!("relay closed the connection ({e})"));
                        trace.summary();
                        return Ok::<(), anyhow::Error>(());
                    }
                    return Err(anyhow::Error::from(e).context("awaiting SqlChunk envelope"));
                }
            };
            let opened = envelope_verifier
                .open(&bytes)
                .context("verifying SqlChunk envelope")?;
            // The authenticated envelope sender — the identity whose key
            // sealed this chunk. Trust THIS, never the self-declared
            // `chunk.agent_fp`: in fan-out every peer's key is in our
            // resolver, so `agent_fp` is attacker-settable but the envelope
            // signature is not.
            let sender = opened.sender;
            // Captured before `opened.payload` is moved out below.
            let env_meta = EnvelopeMeta::from_sealed(&bytes, &opened);
            let result = match opened.payload.body {
                Some(Body::OperatorResult(r)) => r,
                other => bail!("agent replied with unexpected body: {other:?}"),
            };
            if result.request_id != request_id {
                bail!(
                    "agent echoed request_id={:?}, expected {:?}",
                    result.request_id,
                    request_id
                );
            }
            trace.message(
                &format!("<-- full message from {}", trace.label(&sender.to_string())),
                Some(&env_meta),
                &render_result(&result),
            );
            match result.result {
                Some(OperatorResultBody::SqlChunk(chunk)) => {
                    let SqlChunk {
                        columns: chunk_cols,
                        rows,
                        end,
                        agent_fp: declared_fp,
                    } = chunk;
                    // Fan-out completion terminator: an empty-agent_fp,
                    // end=true chunk — but ONLY honored from the relay we
                    // dialled (`sender == target_fp`). The relay seals the
                    // terminator with its own identity, so this holds for the
                    // legitimate one; a compromised fan-out peer cannot forge
                    // a terminator to truncate the fleet-wide result stream
                    // (previously the shape alone ended the loop).
                    if is_fanout_terminator(fanout, end, &declared_fp, sender, target_fp) {
                        trace.note("relay sent the fan-out terminator; all peers finished");
                        trace.summary();
                        return Ok::<(), anyhow::Error>(());
                    }
                    trace.chunk(
                        &sender.to_string(),
                        &hex_fp(&declared_fp),
                        rows.len(),
                        chunk_cols.len(),
                        end,
                        bytes.len(),
                    );
                    // Attribute rows to the authenticated sender, not the
                    // self-declared agent_fp, so a peer cannot stamp another
                    // host's fingerprint onto fabricated rows.
                    let agent_fp = sender.as_bytes().to_vec();
                    let columns: Vec<String> = if chunk_cols.is_empty() {
                        columns_by_agent
                            .get(&agent_fp)
                            .cloned()
                            .unwrap_or_else(|| last_columns.clone())
                    } else {
                        columns_by_agent.insert(agent_fp.clone(), chunk_cols.clone());
                        last_columns.clone_from(&chunk_cols);
                        chunk_cols
                    };
                    sink.header(&columns);
                    for row in rows {
                        sink.row(&columns, &agent_fp, &row);
                    }
                    if end && !fanout {
                        trace.summary();
                        return Ok::<(), anyhow::Error>(());
                    }
                }
                Some(OperatorResultBody::Error(e)) => {
                    let msg = sanitize_terminal_cell(&e.message);
                    let kind = sanitize_terminal_cell(&e.kind);
                    trace.note(&format!(
                        "error from {}: {} ({})",
                        trace.label(&sender.to_string()),
                        msg,
                        kind
                    ));
                    eprintln!("agent refused query: {msg} ({kind})");
                    bail!("sql query failed ({kind}): {msg}");
                }
                Some(OperatorResultBody::RevokeReport(_)) => {
                    bail!("agent replied with a RevokeReport to a SQL request");
                }
                Some(OperatorResultBody::SilenceReport(_)) => {
                    bail!("agent replied with a SilenceReport to a SQL request");
                }
                Some(OperatorResultBody::ResponseControlReport(_)) => {
                    bail!("agent replied with a ResponseControlReport to a SQL request");
                }
                Some(OperatorResultBody::YaraReport(_)) => {
                    // Wrong result type for this request — the agent
                    // echoed our request_id with a YARA body. Treat as a
                    // protocol error rather than silently ignoring it.
                    bail!("agent replied with a YaraReport to a SQL request");
                }
                None => bail!("agent returned an OperatorResult with no body"),
            }
        }
    };
    let outcome = tokio::time::timeout(exchange_timeout, exchange).await;
    drop(conn);
    endpoint.close().await;
    match outcome {
        Ok(Ok(())) => {
            sink.finish();
            Ok(())
        }
        Ok(Err(e)) => Err(e),
        Err(_) => bail!("sql query timed out after {exchange_timeout:?}"),
    }
}

/// Execute a single-target Phase-9 SQL query against an opted-in edge host
/// (`[edge] allow_reverse_sql = true`) relayed over its outbound QUIC
/// connection to `bowery-dropbox`.
///
/// Security invariants:
/// - Single-target only (`fanout` is structurally absent and `SqlQuery.peers`
///   contains strictly `[target_fp]`).
/// - Attaches a fresh `OperatorAuthorization` signed by `operator_key` so
///   both `bowery-dropbox` and the edge agent verify the operator's signature
///   over the exact SQL string directly.
/// - Every `SqlChunk` MUST be signed end-to-end by `target_fp`; a compromised
///   `bowery-dropbox` cannot forge or modify SQL rows (`dropbox_fp` is only
///   permitted to sign `OperatorResultBody::Error` diagnostics such as
///   `policy_denied` or `peer_unreachable`).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn sql_via_dropbox(
    operator_key: PathBuf,
    via: ViaDropbox,
    target_fp_hex: String,
    target_pubkey_b64: String,
    sql: String,
    timeout: Duration,
    verbose_whisper: bool,
    sink: &mut dyn SqlSink,
) -> Result<()> {
    let mut trace = WhisperTrace::new(verbose_whisper);
    let identity = Arc::new(
        Identity::load(&operator_key)
            .with_context(|| format!("loading operator key from {}", operator_key.display()))?,
    );

    let target_fp = parse_fingerprint(&target_fp_hex)?;
    let target_vk = parse_verifying_key(&target_pubkey_b64)?;
    let dropbox_fp = parse_fingerprint(&via.fp_hex)?;
    let dropbox_vk = parse_verifying_key(&via.pubkey_b64)?;

    let mut resolver = StaticResolver::new();
    let inserted_target = resolver.insert(target_vk);
    if inserted_target != target_fp {
        bail!(
            "agent_pubkey_b64 fingerprint {inserted_target} doesn't match --agent-fp {target_fp}"
        );
    }
    let inserted_dropbox = resolver.insert(dropbox_vk);
    if inserted_dropbox != dropbox_fp {
        bail!(
            "dropbox_pubkey_b64 fingerprint {inserted_dropbox} doesn't match --dropbox-fp {dropbox_fp}"
        );
    }
    let resolver = Arc::new(resolver);

    let bind_addr: SocketAddr = if via.addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let transport_opts = TransportOptions {
        alpn_protocols: vec![ALPN_H3.to_vec(), ALPN.to_vec()],
        max_concurrent_bidi_streams: 0,
        ..TransportOptions::default()
    };
    let endpoint = BoweryEndpoint::bind_client_only(identity.clone(), bind_addr, transport_opts)
        .context("binding operator client-only endpoint")?;

    let operator_fp = identity.fingerprint();
    let sealer = Sealer::new(identity.clone());
    let envelope_verifier = Verifier::new(resolver.clone(), operator_fp);

    let dial_verifier = Arc::new(PinnedCertVerifier::expecting(resolver.clone(), dropbox_fp));
    let conn = endpoint
        .dial(dial_verifier, via.addr)
        .await
        .with_context(|| format!("dialing bowery-dropbox at {}", via.addr))?;

    let request_id = format!("op-{}", current_unix_ms());
    let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
    let body = OperatorCommandBody::Sql(SqlQuery {
        sql,
        fanout: false,
        peers: vec![target_fp.as_bytes().to_vec()],
    });
    let auth =
        bowery_whisper::forwarding::sign_operator_authorization(&identity, &request_id, &body);
    let cmd = OperatorCommand {
        forwarded_from_operator: prost::Message::encode_to_vec(&auth),
        request_id: request_id.clone(),
        timeout_ms,
        command: Some(body),
    };
    trace.sent_query(&dropbox_fp.to_string(), &request_id, false, true);
    trace.message(
        &format!(
            "--> full message via dropbox {} -> edge {}",
            trace.label(&dropbox_fp.to_string()),
            trace.label(&target_fp.to_string())
        ),
        None,
        &render_command(&cmd),
    );
    let outbound = sealer.seal_for(&dropbox_fp, &WhisperPayload::operator_command(cmd));

    let exchange_timeout = timeout + Duration::from_secs(2);
    let exchange = async {
        conn.send_envelope(&outbound)
            .await
            .context("sending OperatorCommand to bowery-dropbox")?;

        let mut last_columns: Vec<String> = Vec::new();
        loop {
            let bytes = conn
                .recv_envelope()
                .await
                .context("awaiting reverse SqlChunk envelope via bowery-dropbox")?;
            let opened = envelope_verifier
                .open(&bytes)
                .context("verifying reverse SqlChunk envelope")?;
            let sender = opened.sender;
            let env_meta = EnvelopeMeta::from_sealed(&bytes, &opened);
            let result = match opened.payload.body {
                Some(Body::OperatorResult(r)) => r,
                other => bail!("unexpected body on reverse SQL stream: {other:?}"),
            };
            if result.request_id != request_id {
                bail!(
                    "reverse SQL echoed request_id={:?}, expected {:?}",
                    result.request_id,
                    request_id
                );
            }
            trace.message(
                &format!("<-- full message from {}", trace.label(&sender.to_string())),
                Some(&env_meta),
                &render_result(&result),
            );
            match result.result {
                Some(OperatorResultBody::SqlChunk(chunk)) => {
                    verify_reverse_sql_sender(true, sender, target_fp, dropbox_fp)?;
                    let SqlChunk {
                        columns: chunk_cols,
                        rows,
                        end,
                        agent_fp: declared_fp,
                    } = chunk;
                    trace.chunk(
                        &sender.to_string(),
                        &hex_fp(&declared_fp),
                        rows.len(),
                        chunk_cols.len(),
                        end,
                        bytes.len(),
                    );
                    let agent_fp = sender.as_bytes().to_vec();
                    let columns: Vec<String> = if chunk_cols.is_empty() {
                        last_columns.clone()
                    } else {
                        last_columns.clone_from(&chunk_cols);
                        chunk_cols
                    };
                    sink.header(&columns);
                    for row in rows {
                        sink.row(&columns, &agent_fp, &row);
                    }
                    if end {
                        trace.summary();
                        return Ok::<(), anyhow::Error>(());
                    }
                }
                Some(OperatorResultBody::Error(e)) => {
                    verify_reverse_sql_sender(false, sender, target_fp, dropbox_fp)?;
                    let msg = sanitize_terminal_cell(&e.message);
                    let kind = sanitize_terminal_cell(&e.kind);
                    trace.note(&format!(
                        "error from {}: {} ({})",
                        trace.label(&sender.to_string()),
                        msg,
                        kind
                    ));
                    eprintln!("reverse sql refused: {msg} ({kind})");
                    bail!("sql query failed ({kind}): {msg}");
                }
                other => {
                    bail!("unexpected OperatorResult variant on reverse SQL stream: {other:?}");
                }
            }
        }
    };
    let outcome = tokio::time::timeout(exchange_timeout, exchange).await;
    drop(conn);
    endpoint.close().await;
    match outcome {
        Ok(Ok(())) => {
            sink.finish();
            Ok(())
        }
        Ok(Err(e)) => Err(e),
        Err(_) => bail!("reverse sql query timed out after {exchange_timeout:?}"),
    }
}

fn verify_reverse_sql_sender(
    is_sql_chunk: bool,
    sender: Fingerprint,
    target_fp: Fingerprint,
    dropbox_fp: Fingerprint,
) -> Result<()> {
    if is_sql_chunk {
        if sender != target_fp {
            bail!(
                "refusing SqlChunk signed by {sender}; reverse SQL rows must be signed end-to-end by target edge host {target_fp}"
            );
        }
        return Ok(());
    }
    if sender != target_fp && sender != dropbox_fp {
        bail!("refusing OperatorError from unexpected signer {sender}");
    }
    Ok(())
}

/// Output sink for SQL rows. Streaming sinks (`tsv`, `json`) print
/// directly in `header`/`row`; the buffered `table` sink defers
/// every print until `finish` so it can compute column widths.
///
/// Public so the ncurses console can plug in [`CollectSink`] (which
/// stashes rows in memory for ratatui rendering) instead of writing
/// to stdout.
pub trait SqlSink: Send {
    fn header(&mut self, columns: &[String]);
    fn row(&mut self, columns: &[String], agent_fp: &[u8], row: &SqlRow);
    fn finish(&mut self);
    /// Provide fingerprint-hex → operator-assigned name (from the peer
    /// manifest) so fan-out output can show a readable agent name beside
    /// the raw fingerprint. Default no-op — the ncurses console's
    /// [`CollectSink`] renders attribution itself.
    fn set_agent_names(&mut self, _names: HashMap<String, String>) {}
}

/// Resolve an agent fingerprint to its operator-assigned name from the
/// peer manifest, for fan-out output. Falls back to `"?"` when the
/// fingerprint isn't in `~/.bowery/peers.toml` (the full fingerprint is
/// still shown in the adjacent `_agent_fp` column).
fn agent_name_for(names: &HashMap<String, String>, agent_fp: &[u8]) -> String {
    names
        .get(&hex_fp(agent_fp))
        .cloned()
        .unwrap_or_else(|| "?".to_string())
}

// ---------------------------------------------------------------------------
// Whisper trace (`--verbose-whisper`)
// ---------------------------------------------------------------------------

/// Narrates the envelopes a fan-out query exchanges.
///
/// Fan-out is the one operator path where "it returned fewer rows than I
/// expected" has several very different causes — a peer that never
/// replied, a peer that replied with an error, a relay that closed
/// early — and the normal output cannot tell them apart. This makes the
/// exchange visible without changing it.
///
/// Everything goes to **stderr**, so `bowery exec sql --fanout … >
/// results.tsv` still produces a clean file.
#[derive(Debug)]
pub struct WhisperTrace {
    enabled: bool,
    started: std::time::Instant,
    names: HashMap<String, String>,
    /// Rows attributed to each authenticated sender, for the summary.
    rows_by_sender: HashMap<String, usize>,
    order: Vec<String>,
}

impl WhisperTrace {
    #[must_use]
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            started: std::time::Instant::now(),
            names: HashMap::new(),
            rows_by_sender: HashMap::new(),
            order: Vec::new(),
        }
    }

    fn set_names(&mut self, names: HashMap<String, String>) {
        self.names = names;
    }

    #[must_use]
    pub fn label(&self, fp_hex: &str) -> String {
        let short: String = fp_hex.chars().take(12).collect();
        self.names
            .get(fp_hex)
            .map_or_else(|| short.clone(), |n| format!("{n} ({short})"))
    }

    fn ms(&self) -> u128 {
        self.started.elapsed().as_millis()
    }

    fn say(&self, arrow: &str, msg: &str) {
        if self.enabled {
            eprintln!("[whisper {:>6}ms] {arrow} {msg}", self.ms());
        }
    }

    pub fn sent_query(&self, relay: &str, request_id: &str, fanout: bool, authorized: bool) {
        self.say(
            "-->",
            &format!(
                "OperatorCommand::Sql to {} request_id={request_id} fanout={fanout}{}",
                self.label(relay),
                if authorized {
                    " +OperatorAuthorization"
                } else {
                    ""
                }
            ),
        );
    }

    pub fn chunk(
        &mut self,
        sender_hex: &str,
        declared_hex: &str,
        rows: usize,
        columns: usize,
        end: bool,
        bytes: usize,
    ) {
        if !self.rows_by_sender.contains_key(sender_hex) {
            self.order.push(sender_hex.to_string());
        }
        *self
            .rows_by_sender
            .entry(sender_hex.to_string())
            .or_insert(0) += rows;
        self.say(
            "<--",
            &format!(
                "SqlChunk from {} rows={rows} cols={columns} end={end} {bytes}B",
                self.label(sender_hex)
            ),
        );
        // The one thing worth shouting about. Rows are attributed to the
        // envelope signer, never to this self-declared field, so a
        // mismatch is a peer *trying* to stamp another host's identity
        // onto its rows — defeated, but worth seeing.
        if !declared_hex.is_empty() && declared_hex != sender_hex {
            eprintln!(
                "[whisper {:>6}ms] !!! chunk claims agent_fp={} but was signed by {} \
                 — attributed to the signer",
                self.ms(),
                self.label(declared_hex),
                self.label(sender_hex)
            );
        }
    }

    pub fn note(&self, msg: &str) {
        self.say("   ", msg);
    }

    /// Print the decoded message behind an envelope.
    ///
    /// Rendered field-by-field rather than via `{:#?}`: the derived
    /// Debug for a `SqlChunk` prints every cell of every row, which
    /// buries the thing you opened the trace to see. Rows are elided
    /// past [`Self::MAX_SHOWN_ROWS`] and the count of what was hidden
    /// is stated, because silently showing three of nine hundred is how
    /// a trace misleads.
    ///
    /// The envelope header is shown too — nonce, timestamp, signature
    /// size — since that is the anti-replay and recipient-binding
    /// machinery, and it is otherwise invisible.
    pub fn message(&self, header: &str, env: Option<&EnvelopeMeta>, body: &str) {
        if !self.enabled {
            return;
        }
        eprintln!("[whisper {:>6}ms] {header}", self.ms());
        if let Some(m) = env {
            eprintln!(
                "[whisper        ]   envelope: nonce={} ts={} payload={}B sig={}B",
                m.nonce,
                format_unix_ms(m.ts_unix_ms),
                m.payload_bytes,
                m.signature_bytes
            );
        }
        for line in body.lines() {
            eprintln!("[whisper        ]   {line}");
        }
    }

    /// Rows printed in full before eliding.
    pub const MAX_SHOWN_ROWS: usize = 5;

    /// Final accounting: who answered, and with how much.
    pub fn summary(&self) {
        if !self.enabled {
            return;
        }
        eprintln!(
            "[whisper {:>6}ms] --- {} agent(s) reported",
            self.ms(),
            self.order.len()
        );
        for fp in &self.order {
            eprintln!(
                "[whisper        ]     {} rows={}",
                self.label(fp),
                self.rows_by_sender.get(fp).copied().unwrap_or(0)
            );
        }
    }
}

/// Envelope fields worth showing: the parts that make replay and
/// recipient binding work, which no other output surfaces.
#[derive(Debug, Clone, Copy)]
pub struct EnvelopeMeta {
    pub nonce: u64,
    pub ts_unix_ms: u64,
    pub payload_bytes: usize,
    pub signature_bytes: usize,
}

impl EnvelopeMeta {
    /// Recover the wire-level fields by decoding the sealed bytes.
    ///
    /// The verifier hands back the *opened* payload and drops the
    /// framing, so the signature length and on-wire payload size have to
    /// come from a second decode. It is a trace-only cost, paid only
    /// under `--verbose-whisper`.
    #[must_use]
    pub fn from_sealed(bytes: &[u8], opened: &bowery_whisper::VerifiedEnvelope) -> Self {
        let sig = <bowery_proto::WhisperEnvelope as prost::Message>::decode(bytes)
            .map_or(0, |e| e.signature.len());
        Self {
            nonce: opened.nonce,
            ts_unix_ms: opened.ts_unix_ms,
            payload_bytes: bytes.len(),
            signature_bytes: sig,
        }
    }
}

/// `2026-08-16T20:54:27.579Z`, or the raw number if it is not a sane time.
fn format_unix_ms(ms: u64) -> String {
    let secs = i64::try_from(ms / 1000).unwrap_or(0);
    let millis = ms % 1000;
    time::OffsetDateTime::from_unix_timestamp(secs).map_or_else(
        |_| ms.to_string(),
        |t| {
            format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{millis:03}Z",
                t.year(),
                u8::from(t.month()),
                t.day(),
                t.hour(),
                t.minute(),
                t.second()
            )
        },
    )
}

/// Render an `OperatorCommand` for the trace.
#[must_use]
pub fn render_command(cmd: &OperatorCommand) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "OperatorCommand {{");
    let _ = writeln!(out, "  request_id: {:?}", cmd.request_id);
    let _ = writeln!(out, "  timeout_ms: {}", cmd.timeout_ms);
    if cmd.forwarded_from_operator.is_empty() {
        let _ = writeln!(out, "  forwarded_from_operator: <none>");
    } else {
        let _ = writeln!(
            out,
            "  forwarded_from_operator: {}B (OperatorAuthorization — lets the \
             relay prove to peers that you authorised this)",
            cmd.forwarded_from_operator.len()
        );
    }
    match &cmd.command {
        Some(OperatorCommandBody::Sql(q)) => {
            let _ = writeln!(out, "  Sql {{");
            let _ = writeln!(out, "    sql: {:?}", q.sql);
            let _ = writeln!(out, "    fanout: {}", q.fanout);
            let _ = writeln!(out, "    peers: {}", q.peers.len());
            let _ = writeln!(out, "  }}");
        }
        Some(other) => {
            let _ = writeln!(out, "  {other:?}");
        }
        None => {
            let _ = writeln!(out, "  <no command body>");
        }
    }
    let _ = write!(out, "}}");
    out
}

/// Render an `OperatorResult` for the trace, eliding bulk rows.
#[must_use]
pub fn render_result(result: &bowery_proto::OperatorResult) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "OperatorResult {{");
    let _ = writeln!(out, "  request_id: {:?}", result.request_id);
    match &result.result {
        Some(OperatorResultBody::SqlChunk(c)) => {
            let _ = writeln!(out, "  SqlChunk {{");
            let _ = writeln!(
                out,
                "    agent_fp: {} (self-declared; rows are attributed to the signer)",
                if c.agent_fp.is_empty() {
                    "<empty — fan-out terminator>".to_string()
                } else {
                    hex_fp(&c.agent_fp).chars().take(12).collect()
                }
            );
            let _ = writeln!(out, "    columns: {:?}", c.columns);
            let _ = writeln!(out, "    end: {}", c.end);
            let _ = writeln!(out, "    rows: {}", c.rows.len());
            for row in c.rows.iter().take(WhisperTrace::MAX_SHOWN_ROWS) {
                let cells: Vec<String> = row.values.iter().map(render_value).collect();
                let _ = writeln!(out, "      [{}]", cells.join(", "));
            }
            if c.rows.len() > WhisperTrace::MAX_SHOWN_ROWS {
                let _ = writeln!(
                    out,
                    "      … {} more row(s) not shown",
                    c.rows.len() - WhisperTrace::MAX_SHOWN_ROWS
                );
            }
            let _ = writeln!(out, "  }}");
        }
        Some(OperatorResultBody::Error(e)) => {
            let _ = writeln!(
                out,
                "  Error {{ kind: {:?}, message: {:?} }}",
                e.kind, e.message
            );
        }
        Some(other) => {
            let _ = writeln!(out, "  {other:?}");
        }
        None => {
            let _ = writeln!(out, "  <no result body>");
        }
    }
    let _ = write!(out, "}}");
    out
}

/// One SQL cell, typed the way the wire types it.
fn render_value(v: &bowery_proto::SqlValue) -> String {
    use bowery_proto::SqlValueKind as K;
    match &v.value {
        Some(K::Integer(i)) => i.to_string(),
        Some(K::Real(f)) => format!("{f}"),
        Some(K::Text(t)) => {
            let clean = sanitize_terminal_cell(t);
            if clean.chars().count() > 48 {
                let head: String = clean.chars().take(48).collect();
                format!("{head:?}…")
            } else {
                format!("{clean:?}")
            }
        }
        Some(K::Blob(b)) => format!("<{} bytes>", b.len()),
        // Absent oneof means SQL NULL — prost cannot distinguish an
        // unset field from a zero integer, so absence carries it.
        None => "NULL".to_string(),
    }
}

/// Construct the right stdout-rendering sink for the operator CLI's
/// `--format` flag.
pub fn make_stdout_sink(format: SqlFormat, fanout: bool) -> Box<dyn SqlSink> {
    match format {
        SqlFormat::Tsv => Box::new(TsvSink {
            printed_header: false,
            fanout,
            agent_names: HashMap::new(),
        }),
        SqlFormat::Json => Box::new(JsonSink {
            printed_header: false,
            fanout,
            agent_names: HashMap::new(),
        }),
        SqlFormat::Table => Box::new(TableSink {
            columns: Vec::new(),
            rows: Vec::new(),
            fanout,
            agent_names: HashMap::new(),
        }),
    }
}

/// One row collected from the wire — used by [`CollectSink`].
#[derive(Debug, Clone)]
pub struct CollectedRow {
    /// Fingerprint of the agent that produced this row. Empty for
    /// single-agent mode.
    pub agent_fp: Vec<u8>,
    /// The row's columnar values, in the order declared by the
    /// matching [`CollectSink::columns`] entry.
    pub values: Vec<bowery_proto::SqlValue>,
}

/// In-memory sink — accumulates the column header (set on the first
/// chunk; subsequent chunks reuse it) and every row. Used by the
/// ncurses console so it can paint the table after the stream
/// closes.
#[derive(Debug, Default)]
pub struct CollectSink {
    /// Column names. Set from the first chunk that declares them;
    /// kept stable for the rest of the stream.
    pub columns: Vec<String>,
    pub rows: Vec<CollectedRow>,
}

impl SqlSink for CollectSink {
    fn header(&mut self, columns: &[String]) {
        if self.columns.is_empty() {
            self.columns = columns.iter().map(|c| sanitize_terminal_cell(c)).collect();
        }
    }
    fn row(&mut self, _columns: &[String], agent_fp: &[u8], row: &SqlRow) {
        let values = row
            .values
            .iter()
            .map(|v| match &v.value {
                Some(SqlValueKind::Text(s)) => bowery_proto::SqlValue {
                    value: Some(SqlValueKind::Text(sanitize_terminal_multiline(s))),
                },
                _ => v.clone(),
            })
            .collect();
        self.rows.push(CollectedRow {
            agent_fp: agent_fp.to_vec(),
            values,
        });
    }
    fn finish(&mut self) {}
}

/// In-memory fan-out sink: wraps [`CollectSink`], prepending an
/// `_agent_name` column resolved from `~/.bowery/peers.toml` (falling
/// back to an optional pre-seeded relay label, then the agent's 16-char
/// fingerprint prefix) while preserving each row's raw
/// [`CollectedRow::agent_fp`].
#[derive(Debug, Default)]
pub struct FanoutCollectSink {
    inner: CollectSink,
    agent_names: HashMap<String, String>,
}

impl FanoutCollectSink {
    /// Create a fan-out sink seeded with fallback `fp_hex -> name` labels
    /// (for example, the connected relay when it is absent from its own
    /// `peers.toml`).
    #[must_use]
    pub fn new(fallback_names: HashMap<String, String>) -> Self {
        Self {
            inner: CollectSink::default(),
            agent_names: fallback_names,
        }
    }

    /// Extract the accumulated [`CollectSink`] after the stream finishes.
    #[must_use]
    pub fn into_sink(self) -> CollectSink {
        self.inner
    }
}

impl SqlSink for FanoutCollectSink {
    fn set_agent_names(&mut self, names: HashMap<String, String>) {
        // Manifest entries override fallback labels for matching fps, while
        // preserving fallbacks for agents absent from `peers.toml`.
        for (fp, name) in names {
            self.agent_names.insert(fp.to_ascii_lowercase(), name);
        }
    }

    fn header(&mut self, columns: &[String]) {
        if self.inner.columns.is_empty() && !columns.is_empty() {
            let mut head = Vec::with_capacity(columns.len() + 1);
            head.push("_agent_name".to_string());
            head.extend(columns.iter().map(|c| sanitize_terminal_cell(c)));
            self.inner.columns = head;
        }
    }

    fn row(&mut self, _columns: &[String], agent_fp: &[u8], row: &SqlRow) {
        let fp_hex = hex_fp(agent_fp);
        let label = self.agent_names.get(&fp_hex).cloned().unwrap_or_else(|| {
            if fp_hex.is_empty() {
                "?".to_string()
            } else {
                fp_hex.chars().take(16).collect()
            }
        });
        let mut values = Vec::with_capacity(row.values.len() + 1);
        values.push(bowery_proto::SqlValue {
            value: Some(SqlValueKind::Text(sanitize_terminal_cell(&label))),
        });
        values.extend(row.values.iter().map(|v| match &v.value {
            Some(SqlValueKind::Text(s)) => bowery_proto::SqlValue {
                value: Some(SqlValueKind::Text(sanitize_terminal_multiline(s))),
            },
            _ => v.clone(),
        }));
        self.inner.rows.push(CollectedRow {
            agent_fp: agent_fp.to_vec(),
            values,
        });
    }

    fn finish(&mut self) {}
}

struct TsvSink {
    printed_header: bool,
    fanout: bool,
    agent_names: HashMap<String, String>,
}

impl SqlSink for TsvSink {
    fn set_agent_names(&mut self, names: HashMap<String, String>) {
        self.agent_names = names;
    }

    fn header(&mut self, columns: &[String]) {
        if self.printed_header || columns.is_empty() {
            return;
        }
        let mut head: Vec<String> =
            Vec::with_capacity(columns.len() + 2 * usize::from(self.fanout));
        if self.fanout {
            head.push("_agent_name".to_string());
            head.push("_agent_fp".to_string());
        }
        head.extend(columns.iter().map(|c| sanitize_terminal_cell(c)));
        println!("{}", head.join("\t"));
        self.printed_header = true;
    }

    fn row(&mut self, _columns: &[String], agent_fp: &[u8], row: &SqlRow) {
        let mut cells: Vec<String> =
            Vec::with_capacity(row.values.len() + 2 * usize::from(self.fanout));
        if self.fanout {
            cells.push(agent_name_for(&self.agent_names, agent_fp));
            cells.push(hex_fp(agent_fp));
        }
        cells.extend(row.values.iter().map(value_to_text));
        println!("{}", cells.join("\t"));
    }

    fn finish(&mut self) {}
}

struct JsonSink {
    printed_header: bool,
    fanout: bool,
    agent_names: HashMap<String, String>,
}

impl SqlSink for JsonSink {
    fn set_agent_names(&mut self, names: HashMap<String, String>) {
        self.agent_names = names;
    }

    fn header(&mut self, columns: &[String]) {
        if self.printed_header || columns.is_empty() {
            return;
        }
        let escaped: Vec<String> = columns
            .iter()
            .map(|c| format!("\"{}\"", escape_json_string(c)))
            .collect();
        println!("[{}]", escaped.join(","));
        self.printed_header = true;
    }

    fn row(&mut self, columns: &[String], agent_fp: &[u8], row: &SqlRow) {
        let mut parts: Vec<String> =
            Vec::with_capacity(row.values.len() + 2 * usize::from(self.fanout));
        if self.fanout {
            parts.push(format!(
                "\"_agent_name\":\"{}\"",
                escape_json_string(&agent_name_for(&self.agent_names, agent_fp))
            ));
            parts.push(format!("\"_agent_fp\":\"{}\"", hex_fp(agent_fp)));
        }
        for (i, v) in row.values.iter().enumerate() {
            let key = columns.get(i).map_or("", String::as_str);
            parts.push(format!(
                "\"{}\":{}",
                escape_json_string(key),
                value_to_json(v)
            ));
        }
        println!("{{{}}}", parts.join(","));
    }

    fn finish(&mut self) {}
}

/// Buffered ASCII-table sink. Holds the full result set in memory
/// so it can compute column widths before printing. Don't use
/// against multi-million-row queries — the `tsv` / `json` modes
/// stream and stay constant-memory.
struct TableSink {
    columns: Vec<String>,
    rows: Vec<Vec<String>>,
    fanout: bool,
    agent_names: HashMap<String, String>,
}

impl SqlSink for TableSink {
    fn set_agent_names(&mut self, names: HashMap<String, String>) {
        self.agent_names = names;
    }

    fn header(&mut self, columns: &[String]) {
        if !self.columns.is_empty() || columns.is_empty() {
            return;
        }
        if self.fanout {
            self.columns.push("_agent_name".to_string());
            self.columns.push("_agent_fp".to_string());
        }
        self.columns
            .extend(columns.iter().map(|c| sanitize_terminal_cell(c)));
    }

    fn row(&mut self, _columns: &[String], agent_fp: &[u8], row: &SqlRow) {
        let mut cells: Vec<String> =
            Vec::with_capacity(row.values.len() + 2 * usize::from(self.fanout));
        if self.fanout {
            cells.push(agent_name_for(&self.agent_names, agent_fp));
            cells.push(hex_fp(agent_fp));
        }
        cells.extend(row.values.iter().map(value_to_text));
        self.rows.push(cells);
    }

    fn finish(&mut self) {
        if self.columns.is_empty() {
            return;
        }
        // Compute per-column max width across header + body.
        let mut widths: Vec<usize> = self.columns.iter().map(|c| c.chars().count()).collect();
        for row in &self.rows {
            for (i, cell) in row.iter().enumerate() {
                if i < widths.len() {
                    widths[i] = widths[i].max(cell.chars().count());
                }
            }
        }
        let pad = |s: &str, w: usize| {
            let n = s.chars().count();
            let pad = w.saturating_sub(n);
            format!("{s}{}", " ".repeat(pad))
        };
        let sep: String = widths
            .iter()
            .map(|w| "-".repeat(*w))
            .collect::<Vec<_>>()
            .join("-+-");

        let header_row: String = self
            .columns
            .iter()
            .zip(widths.iter())
            .map(|(c, w)| pad(c, *w))
            .collect::<Vec<_>>()
            .join(" | ");
        println!("{header_row}");
        println!("{sep}");
        for row in &self.rows {
            let line: String = row
                .iter()
                .zip(widths.iter())
                .map(|(c, w)| pad(c, *w))
                .collect::<Vec<_>>()
                .join(" | ");
            println!("{line}");
        }
        println!("({} rows)", self.rows.len());
    }
}

fn hex_fp(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn value_to_text(v: &bowery_proto::SqlValue) -> String {
    match &v.value {
        None => String::new(),
        Some(SqlValueKind::Integer(i)) => i.to_string(),
        Some(SqlValueKind::Real(f)) => f.to_string(),
        Some(SqlValueKind::Text(s)) => sanitize_terminal_cell(s),
        Some(SqlValueKind::Blob(b)) => format!("<{} bytes>", b.len()),
    }
}

/// Strip terminal escape sequences (ANSI CSI, OSC 52 clipboard / OSC 8
/// hyperlinks, DCS/APC, VT100 intermediate sequences, 8-bit C1 controls),
/// non-printable C0/C1 control bytes (preserving `\t` and `\n`), and Unicode
/// Bidi direction-override codepoints from untrusted host strings.
#[must_use]
pub fn sanitize_terminal_multiline(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    while let Some(&c) = chars.peek() {
                        if ('\x20'..='\x3f').contains(&c) {
                            let _ = chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Some(&c) = chars.peek()
                        && ('\x40'..='\x7e').contains(&c)
                    {
                        let _ = chars.next();
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    consume_until_string_terminator(&mut chars);
                }
                Some(c) if ('\x20'..='\x2f').contains(&c) => {
                    while let Some(&ic) = chars.peek() {
                        if ('\x20'..='\x2f').contains(&ic) {
                            let _ = chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Some(&fc) = chars.peek()
                        && ('\x30'..='\x7e').contains(&fc)
                    {
                        let _ = chars.next();
                    }
                }
                Some(c) if ('\x30'..='\x7e').contains(&c) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if ch == '\u{009b}' {
            while let Some(&c) = chars.peek() {
                if ('\x20'..='\x3f').contains(&c) {
                    let _ = chars.next();
                } else {
                    break;
                }
            }
            if let Some(&c) = chars.peek()
                && ('\x40'..='\x7e').contains(&c)
            {
                let _ = chars.next();
            }
            continue;
        }
        if matches!(
            ch,
            '\u{009d}' | '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}'
        ) {
            consume_until_string_terminator(&mut chars);
            continue;
        }
        if (ch.is_control() && ch != '\t' && ch != '\n') || is_bidi_control(ch) {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Sanitize a single-line terminal cell (`tsv`, `table`, column headers, and
/// error lines), folding `\t` and `\n` to spaces so untrusted text cannot
/// forge extra columns or rows.
#[must_use]
pub fn sanitize_terminal_cell(input: &str) -> String {
    sanitize_terminal_multiline(input)
        .chars()
        .map(|c| if c == '\t' || c == '\n' { ' ' } else { c })
        .collect()
}

fn consume_until_string_terminator(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(c) = chars.next() {
        if c == '\x07' || c == '\u{009c}' {
            break;
        }
        if c == '\x1b' && chars.peek() == Some(&'\\') {
            let _ = chars.next();
            break;
        }
    }
}

const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{061c}'
    )
}

fn value_to_json(v: &bowery_proto::SqlValue) -> String {
    match &v.value {
        None => "null".to_string(),
        Some(SqlValueKind::Integer(i)) => i.to_string(),
        Some(SqlValueKind::Real(f)) => {
            // JSON disallows NaN/Inf; emit null for those.
            if f.is_finite() {
                f.to_string()
            } else {
                "null".to_string()
            }
        }
        Some(SqlValueKind::Text(s)) => format!("\"{}\"", escape_json_string(s)),
        Some(SqlValueKind::Blob(b)) => format!("\"<{} bytes>\"", b.len()),
    }
}

fn current_unix_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn parse_fingerprint(s: &str) -> Result<Fingerprint> {
    if s.len() != 64 {
        bail!("fingerprint must be 64 hex chars (got {})", s.len());
    }
    let mut bytes = [0u8; 32];
    for i in 0..32 {
        bytes[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|e| anyhow!("invalid hex at byte {i}: {e}"))?;
    }
    Ok(Fingerprint::from_bytes(bytes))
}

fn parse_verifying_key(b64: &str) -> Result<VerifyingKey> {
    VerifyingKey::from_base64(b64.trim()).map_err(|e| anyhow!("invalid ML-DSA-65 pubkey: {e}"))
}

/// Minimal JSON string escaper — only used for the `--json` envelope
/// shape, where the only attacker-controlled string is the operator's
/// own `request_id` (we generated it). Keeps the dep graph free of a
/// full `serde_json` import for this one use.
fn escape_json_string(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Push a YARA rule to an agent, scan the given targets, and print each
/// reporting agent's results.
///
/// Mirrors [`sql`]'s dial → seal → send → read-until-terminator shape,
/// including the same two integrity rules learned there: attribute a
/// report by the **authenticated envelope sender** (never a self-declared
/// field), and honor the fan-out terminator only from the relay we
/// dialled — otherwise one compromised peer could truncate the fleet's
/// results or impersonate another host.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn yara(
    operator_key: PathBuf,
    target_addr: SocketAddr,
    target_fp_hex: String,
    target_pubkey_b64: String,
    peer_pubkeys_b64: Vec<String>,
    rules_path: PathBuf,
    targets: Vec<String>,
    timeout: Duration,
    fanout: bool,
    ttl: u32,
) -> Result<()> {
    use bowery_proto::YaraPush;
    // Fail here with a clear message rather than letting an oversized
    // envelope tear down the QUIC stream with no explanation.
    const MAX_RULE_BYTES: usize = 48 * 1024;

    let rules = std::fs::read(&rules_path)
        .with_context(|| format!("reading rule file {}", rules_path.display()))?;
    if rules.len() > MAX_RULE_BYTES {
        bail!(
            "rule file is {} bytes; the transport frame cap allows about {} \
             (split the rules across several pushes)",
            rules.len(),
            MAX_RULE_BYTES
        );
    }
    let rule_id = sha256_hex(&rules);

    let identity = Arc::new(
        Identity::load(&operator_key)
            .with_context(|| format!("loading operator key from {}", operator_key.display()))?,
    );
    let target_fp = parse_fingerprint(&target_fp_hex)?;
    let target_vk = parse_verifying_key(&target_pubkey_b64)?;
    let mut resolver = StaticResolver::new();
    let inserted_fp = resolver.insert(target_vk);
    if inserted_fp != target_fp {
        bail!("target_pubkey_b64 fingerprint {inserted_fp} doesn't match --agent-fp {target_fp}");
    }
    // Propagating agents seal their reports for us directly, so we need
    // their pubkeys to verify — same manifest the SQL fan-out uses.
    let mut agent_names: HashMap<String, String> = HashMap::new();
    if let Ok(manifest_path) = crate::peers::default_path()
        && let Ok(manifest) = crate::peers::Manifest::load(&manifest_path)
    {
        for peer in &manifest.peers {
            if let Ok(vk) = parse_verifying_key(&peer.pubkey_b64) {
                resolver.insert(vk);
                agent_names.insert(peer.fp.to_ascii_lowercase(), peer.name.clone());
            }
        }
    }
    for b64 in &peer_pubkeys_b64 {
        let vk = parse_verifying_key(b64)
            .with_context(|| format!("parsing --peer-pubkey-b64 {b64:?}"))?;
        resolver.insert(vk);
    }
    let resolver = Arc::new(resolver);

    let bind_addr: SocketAddr = if target_addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let accept_verifier = Arc::new(PinnedCertVerifier::new(resolver.clone()));
    let endpoint = BoweryEndpoint::bind(identity.clone(), accept_verifier, bind_addr)
        .context("binding operator-side endpoint")?;
    let operator_fp = identity.fingerprint();
    let sealer = Sealer::new(identity.clone());
    let envelope_verifier = Verifier::new(resolver.clone(), operator_fp);
    let dial_verifier = Arc::new(PinnedCertVerifier::expecting(resolver.clone(), target_fp));
    let conn = endpoint
        .dial(dial_verifier, target_addr)
        .await
        .with_context(|| format!("dialing agent at {target_addr}"))?;

    let request_id = format!("op-{}", current_unix_ms());
    let target_count = targets.len();
    let body = OperatorCommandBody::YaraPush(YaraPush {
        rule_id: rule_id.clone(),
        rules,
        targets,
        fanout,
        ttl,
    });
    // Always sign an authorization: unlike SQL, a YARA push can travel
    // several hops, and every agent it reaches verifies this signature.
    let auth =
        bowery_whisper::forwarding::sign_operator_authorization(&identity, &request_id, &body);
    let cmd = OperatorCommand {
        forwarded_from_operator: prost::Message::encode_to_vec(&auth),
        request_id: request_id.clone(),
        timeout_ms: u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
        command: Some(body),
    };
    let outbound = sealer.seal_for(&target_fp, &WhisperPayload::operator_command(cmd));

    println!("pushing rule {} ({target_count} target(s))", &rule_id[..16]);
    let exchange_timeout = timeout + Duration::from_secs(2);
    let exchange = async {
        conn.send_envelope(&outbound)
            .await
            .context("sending YaraPush")?;
        let mut reporting = 0usize;
        let mut total_matches = 0usize;
        loop {
            let bytes = match conn.recv_envelope().await {
                Ok(b) => b,
                Err(e) => {
                    if fanout {
                        break; // connection closed ends a fan-out stream
                    }
                    return Err(anyhow::Error::from(e).context("awaiting YaraReport"));
                }
            };
            let opened = envelope_verifier
                .open(&bytes)
                .context("verifying YaraReport envelope")?;
            let sender = opened.sender;
            let result = match opened.payload.body {
                Some(Body::OperatorResult(r)) => r,
                other => bail!("agent replied with unexpected body: {other:?}"),
            };
            if result.request_id != request_id {
                bail!("agent echoed request_id {:?}", result.request_id);
            }
            match result.result {
                Some(OperatorResultBody::SilenceReport(_)) => {
                    bail!("agent replied with a SilenceReport to a YARA request");
                }
                Some(OperatorResultBody::ResponseControlReport(_)) => {
                    bail!("agent replied with a ResponseControlReport to a YARA request");
                }
                Some(OperatorResultBody::YaraReport(rep)) => {
                    // Fan-out terminator, honored only from the relay.
                    if fanout && rep.end && rep.agent_fp.is_empty() && sender == target_fp {
                        break;
                    }
                    let name = agent_name_for(&agent_names, sender.as_bytes());
                    reporting += 1;
                    total_matches += rep.matches.len();
                    println!(
                        "{name} ({}): {} match(es), {} file(s) scanned",
                        &sender.to_string()[..16],
                        rep.matches.len(),
                        rep.scanned
                    );
                    for m in &rep.matches {
                        println!("    MATCH {} :: {}", m.rule_name, m.path);
                    }
                    for e in &rep.errors {
                        println!("    note: {e}");
                    }
                    if rep.end && !fanout {
                        break;
                    }
                }
                Some(OperatorResultBody::Error(e)) => {
                    eprintln!("agent refused push: {} ({})", e.message, e.kind);
                    bail!("yara push failed: {}", e.kind);
                }
                Some(OperatorResultBody::SqlChunk(_) | OperatorResultBody::RevokeReport(_)) => {
                    bail!("agent replied with an unexpected body to a YARA request");
                }
                None => bail!("agent returned an OperatorResult with no body"),
            }
        }
        println!("{reporting} agent(s) reported, {total_matches} total match(es)");
        Ok::<(), anyhow::Error>(())
    };
    let outcome = tokio::time::timeout(exchange_timeout, exchange).await;
    drop(conn);
    endpoint.close().await;
    match outcome {
        Ok(r) => r,
        Err(_) => bail!("yara push timed out after {exchange_timeout:?}"),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Whether a received chunk is the fan-out completion terminator — an
/// empty declared `agent_fp` with `end = true`, which the relay sends to
/// signal "all peers done". Honored ONLY when it comes from the relay we
/// dialled (`sender == target_fp`), because the relay seals the terminator
/// with its own identity. A compromised fan-out peer's key is in our
/// resolver (so its envelopes verify), but binding the terminator to the
/// authenticated sender stops it from forging one to truncate the
/// fleet-wide result stream.
fn is_fanout_terminator(
    fanout: bool,
    end: bool,
    declared_fp: &[u8],
    sender: Fingerprint,
    target_fp: Fingerprint,
) -> bool {
    fanout && end && declared_fp.is_empty() && sender == target_fp
}

/// Push an operator-signed revocation to an agent and, with `fanout`,
/// through the mesh.
///
/// Mirrors [`yara`]'s transport exactly. The difference is what carries
/// the authority: the revocation is signed over its own fields, so every
/// agent it reaches verifies it directly rather than trusting the chain
/// of peers that relayed it. The `OperatorAuthorization` here only
/// authorises the *relaying*, not the revocation's contents.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // one linear exchange, mirrors `yara`
pub async fn revoke_push(
    operator_key: PathBuf,
    target_addr: SocketAddr,
    target_fp_hex: String,
    target_pubkey_b64: String,
    peer_pubkeys_b64: Vec<String>,
    revocation_b64: String,
    timeout: Duration,
    fanout: bool,
    ttl: u32,
) -> Result<()> {
    use base64::Engine as _;
    use bowery_proto::RevokePush;

    let revocation = base64::prelude::BASE64_STANDARD
        .decode(revocation_b64.trim())
        .context("decoding revocation (expected base64 from `bowery trust revoke`)")?;
    // Decode locally so an operator typo fails here with a clear message
    // rather than as a rejection from every agent in the fleet.
    let decoded = <bowery_proto::Revocation as prost::Message>::decode(revocation.as_slice())
        .context("revocation is not a valid Revocation message")?;
    let target_agent = hex_lower(&decoded.agent_fp);

    let identity = Arc::new(
        Identity::load(&operator_key)
            .with_context(|| format!("loading operator key from {}", operator_key.display()))?,
    );
    let target_fp = parse_fingerprint(&target_fp_hex)?;
    let target_vk = parse_verifying_key(&target_pubkey_b64)?;
    let mut resolver = StaticResolver::new();
    let inserted_fp = resolver.insert(target_vk);
    if inserted_fp != target_fp {
        bail!("target_pubkey_b64 fingerprint {inserted_fp} doesn't match --agent-fp {target_fp}");
    }
    let mut agent_names: HashMap<String, String> = HashMap::new();
    if let Ok(manifest_path) = crate::peers::default_path()
        && let Ok(manifest) = crate::peers::Manifest::load(&manifest_path)
    {
        for peer in &manifest.peers {
            if let Ok(vk) = parse_verifying_key(&peer.pubkey_b64) {
                resolver.insert(vk);
                agent_names.insert(peer.fp.to_ascii_lowercase(), peer.name.clone());
            }
        }
    }
    // Propagating agents seal their reports for us directly, so we need
    // their pubkeys to verify — same manifest the SQL fan-out uses.
    for b64 in &peer_pubkeys_b64 {
        let vk = parse_verifying_key(b64)
            .with_context(|| format!("parsing --peer-pubkey-b64 {b64:?}"))?;
        resolver.insert(vk);
    }
    let resolver = Arc::new(resolver);

    let bind_addr: SocketAddr = if target_addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let accept_verifier = Arc::new(PinnedCertVerifier::new(resolver.clone()));
    let endpoint = BoweryEndpoint::bind(identity.clone(), accept_verifier, bind_addr)
        .context("binding operator-side endpoint")?;
    let operator_fp = identity.fingerprint();
    let sealer = Sealer::new(identity.clone());
    let envelope_verifier = Verifier::new(resolver.clone(), operator_fp);
    let dial_verifier = Arc::new(PinnedCertVerifier::expecting(resolver.clone(), target_fp));
    let conn = endpoint
        .dial(dial_verifier, target_addr)
        .await
        .with_context(|| format!("dialing agent at {target_addr}"))?;

    let request_id = format!("op-{}", current_unix_ms());
    let body = OperatorCommandBody::RevokePush(RevokePush {
        revocation,
        fanout,
        ttl,
    });
    let auth =
        bowery_whisper::forwarding::sign_operator_authorization(&identity, &request_id, &body);
    let cmd = OperatorCommand {
        forwarded_from_operator: prost::Message::encode_to_vec(&auth),
        request_id: request_id.clone(),
        timeout_ms: u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
        command: Some(body),
    };
    let outbound = sealer.seal_for(&target_fp, &WhisperPayload::operator_command(cmd));

    println!(
        "revoking {} (reason: {})",
        &target_agent[..16],
        decoded.reason
    );
    let exchange_timeout = timeout + Duration::from_secs(2);
    let exchange = async {
        conn.send_envelope(&outbound)
            .await
            .context("sending RevokePush")?;
        let mut applied = 0usize;
        let mut already = 0usize;
        loop {
            let bytes = match conn.recv_envelope().await {
                Ok(b) => b,
                Err(e) => {
                    if fanout {
                        break;
                    }
                    return Err(anyhow::Error::from(e).context("awaiting RevokeReport"));
                }
            };
            let opened = envelope_verifier
                .open(&bytes)
                .context("verifying RevokeReport envelope")?;
            let sender = opened.sender;
            let result = match opened.payload.body {
                Some(Body::OperatorResult(r)) => r,
                other => bail!("agent replied with unexpected body: {other:?}"),
            };
            if result.request_id != request_id {
                bail!("agent echoed request_id {:?}", result.request_id);
            }
            match result.result {
                Some(OperatorResultBody::SilenceReport(_)) => {
                    bail!("agent replied with a SilenceReport to a revoke request");
                }
                Some(OperatorResultBody::ResponseControlReport(_)) => {
                    bail!("agent replied with a ResponseControlReport to a revoke request");
                }
                Some(OperatorResultBody::RevokeReport(rep)) => {
                    // Terminator honoured only from the dialled relay,
                    // so a peer can't truncate the fleet's replies.
                    if fanout && rep.end && rep.agent_fp.is_empty() && sender == target_fp {
                        break;
                    }
                    let name = agent_name_for(&agent_names, sender.as_bytes());
                    let short = &sender.to_string()[..16];
                    if rep.error.is_empty() {
                        if rep.already_known {
                            already += 1;
                        } else {
                            applied += 1;
                        }
                        println!(
                            "{name} ({short}): {}{}",
                            if rep.already_known {
                                "already held"
                            } else {
                                "APPLIED"
                            },
                            if rep.evicted { ", peer evicted" } else { "" }
                        );
                    } else {
                        println!("{name} ({short}): REFUSED — {}", rep.error);
                    }
                    if rep.end && !fanout {
                        break;
                    }
                }
                Some(OperatorResultBody::Error(e)) => {
                    eprintln!("agent refused push: {} ({})", e.message, e.kind);
                    bail!("revoke push failed: {}", e.kind);
                }
                other => bail!("agent replied with an unexpected result body: {other:?}"),
            }
        }
        println!("{applied} agent(s) newly applied, {already} already held");
        Ok::<(), anyhow::Error>(())
    };
    let outcome = tokio::time::timeout(exchange_timeout, exchange).await;
    drop(conn);
    endpoint.close().await;
    match outcome {
        Ok(r) => r,
        Err(_) => bail!("revoke push timed out after {exchange_timeout:?}"),
    }
}
fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut acc, b| {
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

/// Push an already-signed [`bowery_proto::AlertSilence`] to an agent, and optionally
/// on through the mesh.
///
/// Takes the record rather than base64 because the caller just minted
/// and signed it — round-tripping through a string would only add a
/// place for it to be corrupted between signing and sending.
#[allow(clippy::too_many_lines)] // one linear exchange, like its neighbours
pub async fn silence_push(
    target: &crate::silence::Target,
    silence: &bowery_proto::AlertSilence,
    fanout: bool,
    ttl: u32,
) -> Result<()> {
    use bowery_proto::SilencePush;

    let identity = Arc::new(Identity::load(&target.operator_key).with_context(|| {
        format!(
            "loading operator key from {}",
            target.operator_key.display()
        )
    })?);
    let target_fp = parse_fingerprint(&target.fp_hex)?;
    let target_vk = parse_verifying_key(&target.pubkey_b64)?;
    let mut resolver = StaticResolver::new();
    let inserted_fp = resolver.insert(target_vk);
    if inserted_fp != target_fp {
        bail!("target_pubkey_b64 fingerprint {inserted_fp} doesn't match --agent-fp {target_fp}");
    }
    let agent_names = crate::silence::agent_names();
    if let Ok(manifest_path) = crate::peers::default_path()
        && let Ok(manifest) = crate::peers::Manifest::load(&manifest_path)
    {
        for peer in &manifest.peers {
            if let Ok(vk) = parse_verifying_key(&peer.pubkey_b64) {
                resolver.insert(vk);
            }
        }
    }
    // Propagating agents seal their reports for us directly, so their
    // keys have to be resolvable or the replies read as unverifiable.
    for b64 in &target.peer_pubkeys_b64 {
        resolver.insert(parse_verifying_key(b64)?);
    }
    let resolver = Arc::new(resolver);

    let bind_addr: SocketAddr = if target.addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let accept_verifier = Arc::new(PinnedCertVerifier::new(resolver.clone()));
    let endpoint = BoweryEndpoint::bind(identity.clone(), accept_verifier, bind_addr)
        .context("binding operator-side endpoint")?;
    let operator_fp = identity.fingerprint();
    let sealer = Sealer::new(identity.clone());
    let envelope_verifier = Verifier::new(resolver.clone(), operator_fp);
    let dial_verifier = Arc::new(PinnedCertVerifier::expecting(resolver.clone(), target_fp));
    let conn = endpoint
        .dial(dial_verifier, target.addr)
        .await
        .with_context(|| format!("dialing agent at {}", target.addr))?;

    let request_id = format!("op-{}", current_unix_ms());
    let body = OperatorCommandBody::SilencePush(SilencePush {
        silence: prost::Message::encode_to_vec(silence),
        fanout,
        ttl,
    });
    let auth =
        bowery_whisper::forwarding::sign_operator_authorization(&identity, &request_id, &body);
    let cmd = OperatorCommand {
        forwarded_from_operator: prost::Message::encode_to_vec(&auth),
        request_id: request_id.clone(),
        timeout_ms: u32::try_from(target.timeout.as_millis()).unwrap_or(u32::MAX),
        command: Some(body),
    };
    let outbound = sealer.seal_for(&target_fp, &WhisperPayload::operator_command(cmd));

    let exchange_timeout = target.timeout + Duration::from_secs(2);
    let exchange = async {
        conn.send_envelope(&outbound)
            .await
            .context("sending SilencePush")?;
        let (mut applied, mut already, mut refused) = (0usize, 0usize, 0usize);
        loop {
            let bytes = match conn.recv_envelope().await {
                Ok(b) => b,
                Err(e) => {
                    if fanout {
                        break;
                    }
                    return Err(anyhow::Error::from(e).context("awaiting SilenceReport"));
                }
            };
            let opened = envelope_verifier
                .open(&bytes)
                .context("verifying SilenceReport envelope")?;
            let sender = opened.sender;
            let result = match opened.payload.body {
                Some(Body::OperatorResult(r)) => r,
                other => bail!("agent replied with unexpected body: {other:?}"),
            };
            if result.request_id != request_id {
                bail!("agent echoed request_id {:?}", result.request_id);
            }
            match result.result {
                Some(OperatorResultBody::SilenceReport(rep)) => {
                    // Terminator honoured only from the dialled relay,
                    // so a peer cannot truncate the fleet's replies.
                    if fanout && rep.end && rep.agent_fp.is_empty() && sender == target_fp {
                        break;
                    }
                    let name = agent_name_for(&agent_names, sender.as_bytes());
                    let short = &sender.to_string()[..16];
                    if rep.error.is_empty() {
                        if rep.already_known {
                            already += 1;
                            println!("{name} ({short}): already held");
                        } else {
                            applied += 1;
                            println!("{name} ({short}): APPLIED");
                        }
                    } else {
                        refused += 1;
                        println!("{name} ({short}): REFUSED — {}", rep.error);
                    }
                    if rep.end && !fanout {
                        break;
                    }
                }
                Some(OperatorResultBody::Error(e)) => {
                    eprintln!("agent refused push: {} ({})", e.message, e.kind);
                    bail!("silence push failed: {}", e.kind);
                }
                other => bail!("agent replied with an unexpected result body: {other:?}"),
            }
        }
        println!("{applied} agent(s) newly applied, {already} already held, {refused} refused");
        // A refusal is not a transport failure, but it is not success
        // either: an operator who thinks a finding is silenced fleet-wide
        // when one host refused has exactly the wrong picture.
        if refused > 0 {
            bail!("{refused} agent(s) refused the silence");
        }
        Ok::<(), anyhow::Error>(())
    };
    let outcome = tokio::time::timeout(exchange_timeout, exchange).await;
    drop(conn);
    endpoint.close().await;
    match outcome {
        Ok(r) => r,
        Err(_) => bail!("silence push timed out after {exchange_timeout:?}"),
    }
}

/// Send a signed `ResponseControl` command (`list`, `lift_quarantine`,
/// `unblock_connect`, `unblock_comm`, `unblock_inode`) directly to an agent.
#[allow(clippy::too_many_arguments)]
pub async fn response_control(
    operator_key: PathBuf,
    agent_addr: SocketAddr,
    agent_fp_hex: String,
    agent_pubkey_b64: String,
    op: String,
    target: String,
    timeout: Duration,
) -> Result<()> {
    use bowery_proto::ResponseControl;

    let identity = Arc::new(
        Identity::load(&operator_key)
            .with_context(|| format!("loading {}", operator_key.display()))?,
    );
    let target_fp = parse_fingerprint(&agent_fp_hex)?;
    let target_vk = parse_verifying_key(&agent_pubkey_b64)?;
    let mut resolver = StaticResolver::new();
    let inserted_fp = resolver.insert(target_vk);
    if inserted_fp != target_fp {
        bail!("--agent-pubkey-b64 fingerprint {inserted_fp} does not match --agent-fp {target_fp}");
    }
    let resolver = Arc::new(resolver);

    let bind_addr: SocketAddr = if agent_addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let accept_verifier = Arc::new(PinnedCertVerifier::new(resolver.clone()));
    let endpoint = BoweryEndpoint::bind(identity.clone(), accept_verifier, bind_addr)
        .context("binding operator-side endpoint")?;
    let operator_fp = identity.fingerprint();
    let sealer = Sealer::new(identity);
    let verifier = Verifier::new(resolver.clone(), operator_fp);
    let dial_verifier = Arc::new(PinnedCertVerifier::expecting(resolver, target_fp));
    let conn = endpoint
        .dial(dial_verifier, agent_addr)
        .await
        .with_context(|| format!("dialling {agent_addr}"))?;

    let request_id = format!("rc-{}", current_unix_ms());
    let cmd = OperatorCommand {
        request_id: request_id.clone(),
        timeout_ms: u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
        forwarded_from_operator: Vec::new(),
        command: Some(OperatorCommandBody::ResponseControl(ResponseControl {
            op,
            target,
        })),
    };

    let outbound = sealer.seal_for(&target_fp, &WhisperPayload::operator_command(cmd));
    let exchange = async {
        conn.send_envelope(&outbound)
            .await
            .context("sending ResponseControl")?;
        let bytes = conn
            .recv_envelope()
            .await
            .context("awaiting ResponseControlReport")?;
        let opened = verifier
            .open(&bytes)
            .context("verifying ResponseControlReport envelope")?;
        let result = match opened.payload.body {
            Some(Body::OperatorResult(r)) => r,
            other => bail!("agent replied with unexpected body: {other:?}"),
        };
        if result.request_id != request_id {
            bail!("agent echoed request_id {:?}", result.request_id);
        }
        match result.result {
            Some(OperatorResultBody::ResponseControlReport(rep)) => {
                println!("{}", rep.message);
                for line in &rep.active_entries {
                    println!("  {line}");
                }
                if !rep.ok {
                    bail!("response control failed: {}", rep.message);
                }
                Ok(())
            }
            Some(OperatorResultBody::Error(e)) => {
                bail!("agent refused response control ({}): {}", e.kind, e.message);
            }
            other => bail!("agent replied with unexpected result body: {other:?}"),
        }
    };
    let res = tokio::time::timeout(timeout, exchange).await;
    drop(conn);
    endpoint.close().await;
    res.map_err(|_| anyhow::anyhow!("response control timed out after {timeout:?}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fanout_terminator_only_honored_from_relay() {
        let relay = Fingerprint::from_bytes([1u8; 32]);
        let peer = Fingerprint::from_bytes([2u8; 32]);

        // The relay's own empty-agent_fp end chunk ends the fan-out stream.
        assert!(is_fanout_terminator(true, true, &[], relay, relay));

        // A compromised fan-out peer CANNOT forge a terminator to truncate
        // the fleet-wide result stream: same shape, but sender != the relay.
        assert!(!is_fanout_terminator(true, true, &[], peer, relay));

        // A non-empty agent_fp is a data chunk, never a terminator.
        assert!(!is_fanout_terminator(true, true, &[7u8; 32], relay, relay));

        // end=false is never a terminator.
        assert!(!is_fanout_terminator(true, false, &[], relay, relay));

        // Single-agent mode never uses the terminator sentinel.
        assert!(!is_fanout_terminator(false, true, &[], relay, relay));
    }

    #[test]
    fn agent_name_resolves_from_manifest_else_question_mark() {
        let mut names = HashMap::new();
        names.insert("aa".repeat(32), "web-1".to_string()); // 64-char fp hex
        // Known fingerprint → operator-assigned name.
        assert_eq!(agent_name_for(&names, &[0xaau8; 32]), "web-1");
        // Unknown fingerprint → "?" (the raw fp is still shown alongside).
        assert_eq!(agent_name_for(&names, &[0xbbu8; 32]), "?");
    }

    #[test]
    fn sanitize_terminal_strips_csi_osc52_c1_bidi_and_folds_cell_whitespace() {
        let hostile = concat!(
            "\x1b[31;1mROOT\x1b[0m",
            "\x1b]52;c;SGVsbG8=\x07",
            "\x1b]8;;https://example.invalid\x1b\\link\x1b]8;;\x1b\\",
            "\x1b(0\x1b(B",
            "\u{009b}2J",
            "\u{009d}0;title\u{009c}",
            "\x08\r\x00",
            "\u{202e}txt.exe",
            "\tcol2\nrow2"
        );
        assert_eq!(
            sanitize_terminal_multiline(hostile),
            "ROOTlinktxt.exe\tcol2\nrow2"
        );
        assert_eq!(sanitize_terminal_cell(hostile), "ROOTlinktxt.exe col2 row2");
    }

    #[test]
    fn collect_sink_sanitizes_headers_and_text_cells() {
        let mut sink = CollectSink::default();
        sink.header(&["col\x1b[31m_a\t1".to_string()]);
        sink.row(
            &["col_a 1".to_string()],
            &[0x11; 32],
            &SqlRow {
                values: vec![bowery_proto::SqlValue {
                    value: Some(SqlValueKind::Text(
                        "ok\x1b]52;c;YWJj\x07\nline2\u{202e}".to_string(),
                    )),
                }],
            },
        );
        assert_eq!(sink.columns, vec!["col_a 1"]);
        assert_eq!(
            sink.rows[0].values[0].value,
            Some(SqlValueKind::Text("ok\nline2".to_string()))
        );
    }

    #[test]
    fn reverse_sql_sender_check_blocks_broker_forged_chunks() {
        let edge = Fingerprint::from_bytes([0xaa; 32]);
        let dropbox = Fingerprint::from_bytes([0xbb; 32]);
        let stranger = Fingerprint::from_bytes([0xcc; 32]);

        // SqlChunk MUST be signed end-to-end by the target edge host.
        assert!(verify_reverse_sql_sender(true, edge, edge, dropbox).is_ok());
        assert!(verify_reverse_sql_sender(true, dropbox, edge, dropbox).is_err());
        assert!(verify_reverse_sql_sender(true, stranger, edge, dropbox).is_err());

        // OperatorError may come from either the target edge host or dropbox.
        assert!(verify_reverse_sql_sender(false, edge, edge, dropbox).is_ok());
        assert!(verify_reverse_sql_sender(false, dropbox, edge, dropbox).is_ok());
        assert!(verify_reverse_sql_sender(false, stranger, edge, dropbox).is_err());
    }

    #[test]
    fn fanout_collect_sink_prepends_agent_name_and_preserves_fp() {
        let fp_peer = [0x11; 32];
        let fp_relay = [0x22; 32];
        let fp_unknown = [0x33; 32];
        let mut fallback = HashMap::new();
        fallback.insert(hex_fp(&fp_relay), "hawk2".to_string());
        fallback.insert(hex_fp(&fp_peer), "old-name".to_string());

        let mut sink = FanoutCollectSink::new(fallback);
        let mut manifest_names = HashMap::new();
        manifest_names.insert(hex_fp(&fp_peer), "otter1".to_string());
        sink.set_agent_names(manifest_names);

        let cols = vec!["name".to_string()];
        sink.header(&cols);
        sink.header(&["ignored_second_header".to_string()]);
        for fp in [fp_peer, fp_relay, fp_unknown] {
            sink.row(
                &cols,
                &fp,
                &SqlRow {
                    values: vec![bowery_proto::SqlValue {
                        value: Some(SqlValueKind::Text("firefox.exe".to_string())),
                    }],
                },
            );
        }
        sink.finish();

        let collected = sink.into_sink();
        assert_eq!(collected.columns, vec!["_agent_name", "name"]);
        assert_eq!(collected.rows.len(), 3);
        assert_eq!(
            collected.rows[0].values[0].value,
            Some(SqlValueKind::Text("otter1".to_string()))
        );
        assert_eq!(collected.rows[0].agent_fp, fp_peer);
        assert_eq!(
            collected.rows[1].values[0].value,
            Some(SqlValueKind::Text("hawk2".to_string()))
        );
        assert_eq!(collected.rows[1].agent_fp, fp_relay);
        assert_eq!(
            collected.rows[2].values[0].value,
            Some(SqlValueKind::Text("3333333333333333".to_string()))
        );
        assert_eq!(collected.rows[2].agent_fp, fp_unknown);
    }
}
