# Edge Diode & Zero-Knowledge DMZ Relay (`bowery-dropbox`)

Public-facing cloud instances, DMZ bastions, CI webhook receivers, and honeypots operate in high-exposure zones where **full root compromise must be assumed**. Admitting such hosts as standard peers into the internal Bowery mesh would violate defense-in-depth in four ways:
1. **Fleet Enumeration**: Gossip (`chitchat` on `UDP/9901`) replicates every internal host's IP address, agent version, platform, role vector, and Bloom advert to every member.
2. **Quorum & Propagation Poisoning**: A compromised mesh peer can cast false votes in Whisper Q&A rounds or replay noisy requests up to rate limits.
3. **Inbound Firewall Holes**: Letting DMZ hosts dial internal `UDP/9902` listeners punches inbound rules from untrusted zones into the protected corporate/tailnet network.
4. **Post-Compromise Evidence Erasure**: Once an attacker roots an exposed host, any telemetry or alert stored solely on that host can be wiped.

The **Edge Diode** architecture solves all four problems using a two-hop, **outbound-only** QUIC transport mediated by **`bowery-dropbox`** — a standalone, zero-knowledge, in-memory DMZ dead-drop broker.

---

## 1. End-to-End Topology & Trust Boundaries

```text
  UNTRUSTED EDGE / PUBLIC CLOUD                 ISOLATED DMZ HOST                    PROTECTED INTERNAL MESH / TAILNET
┌────────────────────────────────┐      ┌─────────────────────────────────┐      ┌───────────────────────────────────────┐
│   bowery-agent ([edge] mode)   │      │     bowery-dropbox (UDP/443)    │      │    bowery-agent ([bridge] + mesh)     │
│                                │      │                                 │      │                                       │
│ • NO UDP/9901 gossip socket    │      │ • NO Tailscale / internal route │      │ • Full internal mesh peer (9901/9902) │
│ • NO UDP/9902 QUIC server      │      │ • ZERO outbound firewall rules  │      │ • Holds static X25519 SealKey (0600)  │
│   (ServerConfig = None)        │      │ • ZERO X25519 SealKey material  │      │                                       │
│ • GrantRole::EdgeIngress cert  │      │ • RAM-only per-sender rings     │      │ 1. Dials dropbox:443 OUTBOUND         │
│ • Forward-ratcheted EdgeBatch  │      │   (2048 items / 16 MiB each)    │      │ 2. Verifies EdgeIngress grant + AAD   │
│ • X25519 SealedBox -> bridge   │      │ • max_concurrent_bidi = 0       │      │ 3. Decrypts SealedBox & checks Ratchet│
│                                │      │ • Token bucket: 8/s, burst 32   │      │ 4. Mirrors -> edge-logs/<fp>.db       │
│   Dials dropbox:443 OUTBOUND   │      │ • Live BRVK QUIC kill on revoke │      │    (queryable via bowery_edge_events) │
│   (QUIC + h3 ALPN + SNI)       │      │                                 │      │ 5. Proxy whisper_qa -> internal peers │
└───────────────┬────────────────┘      └────────▲───────────────▲────────┘      │    (ZERO bytes sent back to edge!)    │
                │                                │               │               └───────────────────┬───────────────────┘
                └─────── Outbound UDP/443 ───────┘               └──────── Outbound UDP/443 ─────────┘
                                                                 ▲
                                                                 │ Opt-in Single-Target Reverse SQL (--via)
                                                        ┌────────┴────────┐
                                                        │  Operator CLI   │
                                                        │  (E2E signed)   │
                                                        └─────────────────┘
```

### Key Architectural Guarantees

- **Zero Inbound Ports on Protected Networks**: Both the untrusted `[edge]` agent and the internal `[bridge]` agent dial `bowery-dropbox` **outbound** on `UDP/443` (`h3` ALPN, customizable TLS SNI such as `telemetry.example.com`). The internal network firewall permits zero inbound connections from the DMZ, and `bowery-dropbox` itself needs zero outbound firewall rules.
- **Zero-Knowledge Broker**: `bowery-dropbox` holds **no** decryption keys (`SealKey`) and **no** signing authority over commands or results. Compromising `root` on the DMZ dropbox yields only opaque ChaCha20-Poly1305 ciphertexts (`SealedBox`). The broker cannot read events, alerts, or ratchet seeds; cannot forge, modify, reorder, or cross-attribute batches; and cannot inject SQL queries into edge hosts.
- **Strict Cryptographic Role Isolation**: Edge agents carry `GrantRole::EdgeIngress` (`bowery/mesh/membership-grant/v2`). Even if an attacker extracts an edge host's key and grant and somehow reaches an internal `UDP/9901` port, internal agents unconditionally reject `EdgeIngress` grants (`GrantError::RoleMismatch`) under both `grant` and `tofu` policies.
- **Off-Host Survival**: Within `0ms`–`250ms`, high-signal edge events and alerts land inside the internal bridge's `<edge_logs_dir>/<edge_fp>.db` (`bowery_edge_events`), remaining SQL-queryable across the internal fleet even after the edge host is rooted, firewalled off, revoked, or destroyed.

---

## 2. Edge Agent Sealing & Streaming (`crates/bowery-agent/src/edge.rs`)

Enabling `[edge] enabled = true` in `/etc/bowery/agent.toml` transforms the daemon's network surface at startup (`Agent::start_with_llm`):
- **Disabled Completely**: `chitchat` UDP gossip (`9901`), inbound QUIC server (`9902`), `KnownNeighbors` TOFU/pin store, inbound/outbound peer Q&A & corroboration listeners, Bloom/Role/LogReport gossip publishers, and peer liveness watchdogs.
- **Client-Only QUIC Endpoint**: Bound via `BoweryEndpoint::bind_client_only` (`ServerConfig = None`), dropping every unsolicited inbound UDP packet at the socket layer. When `allow_reverse_sql = false` (the default), `TransportOptions::edge_client` advertises `max_concurrent_bidi_streams = 0` and `max_concurrent_uni_streams = 0` — the QUIC protocol engine itself rejects any stream opened by the server!

### 2.1 Micro-Batching & `0ms` Urgent Flush

The edge streamer taps three local sources without ever blocking kernel ring-buffer ingestion (`try_send`, `queue_capacity = 4096`, accounting overflow in `EdgeBatchContent.dropped_events`):

1. **`AlertInbox` Append Tap**: Any local `Alert` triggers an **immediate (`0ms`)** batch seal and push.
2. **Whisper Candidate Tap**: Any unfamiliar binary exceeding `whisper.qa.threshold` emits an `EdgeWhisperCandidate` (SHA-256, platform, package, path, episode ID) and flushes **immediately (`0ms`)**.
3. **High-Signal Event Tap (`stream_kinds`)**: Captures `exec`, `connect`, `file_access`, `file_change`, `module_load`, and `ptrace` events:
   - *Urgent events* (`file_access`, `file_change`, `module_load`, `ptrace`, sensitive-read `file_open`) flush **immediately (`0ms`)**.
   - *Routine events* (`exec`, `connect`, `exit`) micro-batch up to `flush_interval` (default `250ms`, min `10ms`), `max_batch_events` (default `64`, max `256`), or `MAX_BATCH_CONTENT_BYTES = 36 KiB`.

### 2.2 The Five-Layer Cryptographic Onion (`seal_edge_batch`)

Every outbound batch is wrapped in five concentric integrity and confidentiality layers before leaving the edge host:

```text
┌─ Layer 5: Outer WhisperEnvelope (Ed25519 signed by edge_fp, recipient-bound to dropbox_fp) ─────────────┐
│  DropboxPush { recipient_fp: bridge_fp, seq, allow_reverse_sql, sealed_box:                             │
│  ┌─ Layer 4: X25519 SealedBox (ChaCha20-Poly1305 encrypted to bridge_seal_pubkey) ────────────────────┐ │
│  │  AAD = "bowery/edge-seal/v1|<edge_fp_hex>|<bridge_fp_hex>|<seq>"                                   │ │
│  │  ┌─ Layer 3: Inner WhisperEnvelope (Ed25519 signed by edge_fp, recipient-bound to bridge_fp) ────┐ │ │
│  │  │  ┌─ Layer 2: Forward-Secure Ratchet (EdgeBatch) ────────────────────────────────────────────┐ │ │ │
│  │  │  │  boot_id (16B) · seq · prev_digest (32B) · ratchet_seed (K_0 on seq=0 ONLY) · ratchet_tag│ │ │ │
│  │  │  │  ┌─ Layer 1: EdgeBatchContent (prost) ─────────────────────────────────────────────────┐ │ │ │ │
│  │  │  │  │  alerts: Vec<Alert> · events: Vec<EdgeEvent> · candidates: Vec<EdgeWhisperCandidate>│ │ │ │ │
│  │  │  │  │  dropped_events: u64                                                                │ │ │ │ │
│  │  │  │  └─────────────────────────────────────────────────────────────────────────────────────┘ │ │ │ │
│  │  │  └──────────────────────────────────────────────────────────────────────────────────────────┘ │ │ │
│  │  └───────────────────────────────────────────────────────────────────────────────────────────────┘ │ │
│  └────────────────────────────────────────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

The moment Layer 2 signs batch `seq`, `EdgeChainSigner` ratchets `K_n → K_{n+1}` and **zeroizes `K_n` in RAM**. Across transient DMZ disconnects, the edge streamer retains up to `MAX_PENDING_OUTBOUND_BATCHES = 64` already-sealed frames in memory; if disconnected longer, oldest frames rotate out and later verify cleanly on the bridge as an authenticated `ChainAnomaly::SequenceGap`.

---

## 3. `bowery-dropbox` Zero-Knowledge DMZ Broker (`crates/bowery-dropbox`)

`bowery-dropbox` is a minimal, single-purpose binary deployed on an isolated DMZ host (`/etc/bowery/dropbox.toml`, listening on `0.0.0.0:443`).

### 3.1 Strict Population Separation in TLS Handshake (`DropboxClientCertVerifier`)

Clients dialing `bowery-dropbox` are partitioned into two disjoint populations during mutual TLS 1.3 handshake:

1. **Revocation Gate First**: Any client fingerprint present in `RevocationStore` (`revocations.b64`) is rejected before TLS completes.
2. **Control Population (`operators_pubkeys_b64 ∪ bridges_pubkeys_b64`)**:
   - Authenticated by pinned Ed25519 verifying key.
   - **Bridges** may issue `DropboxDrainRequest`s — filtered strictly to items where `item.recipient_fp == bridge_fp` (Bridge A cannot drain batches addressed to Bridge B).
   - **Operators** may issue `DropboxDrainRequest`s (unfiltered emergency drain), `RevokePush`, and single-target `OperatorCommand::Sql`.
3. **Edge Ingress Population**:
   - Admitted **only** if the client's self-signed X.509 certificate carries extension `OID 1.3.6.1.4.1.59999.1.1` containing an operator-signed `MembershipGrant` with **`GrantRole::EdgeIngress`**, matching `cluster_id`, unexpired, and bound to `grant.agent_fp == cert_fp`.
   - Permitted **only** to send `DropboxPush`, `Heartbeat`, and responses to an in-flight operator reverse-SQL request on that exact connection.

### 3.2 Per-Sender Ring Isolation & Idempotent Cursors (`DropboxStore`)

A compromised edge node will inevitably attempt to flood the broker to OOM it or evict forensic batches pushed earlier by sibling edge nodes. `DropboxStore` (`crates/bowery-dropbox/src/store.rs`) defeats cross-tenant eviction structurally:

- **Ingress Token Bucket (`EdgeRateLimiter`)**: Limits each `sender_fp` to `edge_rate_per_sec = 8.0` pushes/sec (`edge_burst = 32.0`) and caps individual `SealedBox` payloads at `MAX_SEALED_BOX_BYTES = 52 KiB`.
- **Dedicated Per-Sender Ring (`SenderRing`)**: Each `sender_fp` receives its own bounded `VecDeque<DropboxItem>` capped independently at `per_sender_max_items = 2048` and `per_sender_max_bytes = 16 MiB` (`16,777,216` bytes), up to `max_tracked_senders = 1024`. **Flooding one edge host rotates only that host's own ring and never evicts a single byte belonging to any other edge node.**
- **Non-Destructive Monotonic Cursor Drain**: Every accepted item receives a broker-global monotonic `dropbox_seq` (`1, 2, ...`). Bridge `read_since(cursor_seq)` calls are **idempotent and non-destructive** (streaming `54 KiB`-budgeted `DropboxDrainChunk`s and returning the new authoritative `cursor_seq` on `end = true`). If a bridge crashes mid-drain, restarting from its last committed cursor loses zero batches.

---

## 4. Internal Bridge Ingestion, Mirroring & Proxy Whisper (`bridge.rs`)

An internal mesh agent configured with `[bridge] enabled = true` acts as a full mesh participant **plus** runs `spawn_bridge_puller`, polling `bowery-dropbox` outbound every `poll_interval` (`500ms`).

### 4.1 Zero-Trust Ingestion Pipeline (`ingest_dropbox_item`)

The bridge **never trusts `bowery-dropbox`** to have enforced authentication or integrity:
1. Checks `revocations.is_revoked(&sender_fp)` (dropping pre-revocation leftovers buffered in the broker).
2. Verifies `SHA-256(sender_pubkey) == sender_fp` and **re-verifies the operator-signed `EdgeIngress` grant** (or explicit `edge_pubkeys_b64` allowlist) against `[operators] pubkeys_b64` and `cluster_id`. Even a root-compromised dropbox cannot fabricate an unauthorized edge identity.
3. Reconstructs `aad = "bowery/edge-seal/v1|<sender_fp>|<bridge_fp>|<edge_seq>"` and opens `SealedBox` with its static `0600` X25519 `SealKey` (`/var/lib/bowery/bridge-seal.key`).
4. Verifies the inner `WhisperEnvelope` (Ed25519 signature, `bridge_fp` recipient binding, 5m clock skew, 128-nonce replay window) and asserts `inner_sender == sender_fp` and `batch.seq == item.edge_seq`.
5. Runs `EdgeChainVerifier::verify_and_advance`. Any malformed inner frame or `ChainAnomaly` immediately emits rule **`evade.edge_chain_anomaly`** at **`suspicion = 1.0`** into that edge sender's alert ring. Non-authentic frames are dropped before touching SQLite.

### 4.2 Off-Host SQLite Mirror (`bowery_edge_events`) & Partitioned Alert Rings

- **SQLite Mirror**: Authentic `EdgeEvent`s pass through `sanitize_untrusted_text` and append into `<edge_logs_dir>/<edge_fp_hex>.db` (default `/var/lib/bowery/edge-logs/<fp>.db`). The bridge's SQL engine automatically exposes all mirrored databases via the **`bowery_edge_events`** table (up to `10,000` newest rows per edge host, queryable locally or fleet-wide via `--fanout`).
- **Isolated Alert Rings**: Edge alerts are forced to `alert.originator_fp = sender_fp` (so a compromised edge node cannot spoof alerts claiming to come from internal hosts), sanitized, filtered through `SilenceStore`, and placed in `AlertInbox.edge_rings[sender_fp]` (`per_edge_inbox_capacity = 1024`). A noisy edge host can never evict local bridge alerts or sibling edge alerts, while `bowery alerts tail`, `bowery notify`, and `bowery_alerts` drain them transparently alongside internal alerts.

### 4.3 One-Way Proxy Whisper Q&A

When an edge batch contains an `EdgeWhisperCandidate`, the bridge runs `corroborate_edge_candidate`:
1. Evaluates the binary against the bridge's own `Baseline` + `ProvenanceCache` (`"bridge-local"`).
2. Runs a standard Whisper Q&A round across up to `qa.fanout` cosine-similar internal mesh peers.
3. Attaches the resulting `AlertConfirmation` (quorum confirmation or `Familiar` recognition damping) directly onto the corresponding alert in `edge_rings[sender_fp]`.
4. **Sends zero bytes back to `bowery-dropbox` or the edge host** — preserving strict one-way diode isolation so an attacker on the edge node learns nothing about internal fleet baselines.

---

## 5. Opt-In Single-Target Reverse SQL (`--via`) & Terminal Sanitization

By default (`[edge] allow_reverse_sql = false`), edge nodes grant zero inbound QUIC stream credit and accept no commands whatsoever. For incident triage on an edge host where live `/proc` state (`processes`, `listening_ports`, `process_open_sockets`) is needed without SSHing in, an operator can opt that host in (`allow_reverse_sql = true`, granting `max_concurrent_uni_streams = 2`) and query it end-to-end through `bowery-dropbox`:

```bash
bowery exec sql \
  --operator-key ~/.bowery/operator.key \
  --via 203.0.113.10:443 \
  --dropbox-fp <dropbox-64-hex> \
  --dropbox-pubkey-b64 <dropbox-ed25519-b64> \
  --agent-fp <edge-64-hex> \
  --agent-pubkey-b64 <edge-ed25519-b64> \
  --format table \
  --sql "SELECT pid, uid, name, exe_path FROM processes ORDER BY pid"
```

### End-to-End Security Invariants on Reverse SQL

1. **Dropbox Policy Gate**: `bowery-dropbox` rejects `YaraPush`, `SilencePush`, `--fanout`, multi-peer lists (`peers.len() != 1`), and non-operator callers (`policy_denied`). It limits concurrent queries per edge to `MAX_INFLIGHT_SQL_PER_EDGE = 2`, clamps timeouts to `reverse_sql_max_timeout` (`30s`), and caps relayed response frames at `reverse_sql_max_chunks = 512`.
2. **Edge Direct Operator Verification**: The edge agent **independently verifies `OperatorAuthorization`** (`bowery/operator-authorization/v1` over `operator_fp`, `ts_unix_ms` within 5m skew, `request_id`, and `SHA-256(command_body)`) against its own `[operators] pubkeys_b64`. A compromised dropbox **cannot forge, replay, or modify a single character of SQL**.
3. **Direct-to-Operator Chunk Sealing**: The edge agent seals every `SqlChunk` envelope with `seal_for(&operator_fp)`. The CLI's `verify_reverse_sql_sender` requires **`sender == target_edge_fp`** on every `SqlChunk` (`dropbox_fp` is accepted *only* on `OperatorResultBody::Error` transport errors). A compromised dropbox **cannot read-modify-write or spoof query rows**.
4. **Terminal & Unicode Bidi Sanitization (`sanitize_untrusted_text` / `sanitize_terminal_cell`)**: Because strings returned from an untrusted edge host (`argv`, filenames, process names) render in an operator's terminal emulator, Bowery strips all 7-bit ANSI CSI (`ESC [`), string-terminated OSC/DCS/SOS/PM/APC sequences (including OSC 52 clipboard exfiltration and OSC 8 hyperlink spoofing), 8-bit C1 controls (`U+009B`, `U+009D`, etc.), raw C0 control bytes, and Unicode Bidirectional text-direction override codepoints (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`).
