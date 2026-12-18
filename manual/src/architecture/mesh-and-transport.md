# Gossip Mesh, QUIC Transport & Enrollment

A Bowery fleet separates **peer discovery** from **authenticated communication** across two distinct UDP ports, pins peer certificates by cryptographic fingerprint rather than DNS/CA hierarchy, multiplexes RPCs over a persistent QUIC connection pool, and supports zero-downtime migration from Trust-On-First-Use (`tofu`) to offline operator-signed membership grants (`grant`) with live multi-hop revocation.

---

## 1. Two-Channel Mesh Architecture

| Channel | Default Bind | Protocol | Authentication | What Rides Over It |
|---|---|---|---|---|
| **Gossip (Discovery)** | `UDP 9901` (`[mesh] listen_addr`) | `chitchat` (Scuttlebutt / SWIM failure detection) | **Unauthenticated** (cluster-filtered only) | Node existence, `whisper_addr`, `version`, `platform`, `verifying_key`, 32-D `role_vec`, `bloom_advert`, `membership_grant`, signed `log_report` |
| **Whisper (Transport)** | `UDP 9902` (`[whisper] bind_addr`) | QUIC (`quinn` + `rustls` TLS 1.3 mTLS) | **Mutual Ed25519 SPKI pinning + signed recipient-bound envelopes** | Heartbeats, Whisper Q&A, Corroboration rounds, Operator `Subscribe`, SQL `--fanout`, YARA pushes, Silences, Revocations |

### 1.1 Why Gossip Is Unauthenticated — And Why Nothing Trusts It Directly

`chitchat` (`crates/bowery-mesh/src/lib.rs`) exchanges compact key-value deltas every `500ms` (`marked_for_deletion_grace_period = 1m`) over UDP. Keeping discovery unauthenticated means bootstrapping requires zero pre-shared symmetric cluster secrets that every compromised host could leak.

Instead, every piece of gossiped state is treated strictly as an **untrusted hint** until cryptographically verified:
1. **`build_peer_infos` Identity Cross-Check**: Before a gossip peer is exposed to the agent, `bowery-mesh` decodes its `"verifying_key"` KV entry, computes `SHA-256(vk)`, and rejects the entry unless it equals the 64-hex `ChitchatId.node_id`.
2. **Enrollment Gate**: Gossip discovery alone cannot send or receive a single Whisper message; the peer must pass `EnrollmentContext::admits` to enter `KnownNeighbors` (`PinnedCertVerifier`).
3. **Self-Signed KV Artifacts**: `membership_grant` carries an operator Ed25519 signature; `log_report` carries the peer's own Ed25519 signature over `bowery/mesh/log-report/v1`; and `bloom_advert` automatically stands down whenever quorum confirmation (`whisper.qa.quorum > 0`) is enabled so forged gossip adverts cannot bias alert confirmations.

### 1.2 Wildcard Binding vs. Routable `advertise_addr`

On overlay networks (such as Tailscale `100.64.0.0/10` or WireGuard) where virtual interfaces may come up *after* `network-online.target`, binding a specific `100.x.y.z` IP at boot can fail with `EADDRNOTAVAIL`. Always bind `0.0.0.0` and advertise the routable overlay IP:

```toml
[mesh]
listen_addr    = "0.0.0.0:9901"
advertise_addr = "100.64.0.12:9901"
cluster_id     = "prod-eu"
seeds          = ["100.64.0.10:9901", "100.64.0.11:9901"]

[whisper]
bind_addr      = "0.0.0.0:9902"
advertise_addr = "100.64.0.12:9902"
```

---

## 2. QUIC mTLS, SPKI Pinning & Connection Pooling

### 2.1 Self-Signed Ed25519 Certificates (`bowery-whisper/src/tls.rs`)

Bowery maintains **no TLS Certificate Authority** (which would create a single catastrophic root of trust and complicated certificate renewal outages). At startup, each process generates an ephemeral X.509v3 leaf certificate (`rcgen` + `ring`) wrapping its Ed25519 `Identity` (`OID 1.3.101.112`, `CN=bowery`, SAN `bowery.local`).

During TLS 1.3 mutual authentication, `PinnedCertVerifier<R>`:
1. Parses the peer's SubjectPublicKeyInfo (SPKI) and extracts the raw 32-byte Ed25519 public key.
2. Computes `fp = Fingerprint::from_verifying_key(&vk)`.
3. When dialing a specific peer (`expected = Some(target_fp)`), immediately aborts the handshake if `fp != target_fp`.
4. Queries the local `FingerprintResolver` — on agents, a `CompositeResolver` uniting `KnownNeighbors` (pinned mesh peers) and `StaticResolver` (`[operators] pubkeys_b64`). Unknown keys fail TLS handshake before a single application stream can open.

For `[edge]` nodes dialing `bowery-dropbox`, the leaf certificate additionally embeds the operator-signed `MembershipGrant` inside non-critical X.509 extension `OID 1.3.6.1.4.1.59999.1.1` so `DropboxClientCertVerifier` validates role authorization during the TLS handshake itself.

### 2.2 Transport Profiles & Hardening (`transport.rs`)

All QUIC connections enforce:
- `MAX_FRAME_BYTES = 64 KiB` per framed envelope (`u32` big-endian length prefix).
- `QUIC_IDLE_TIMEOUT = 30s` (anti-slowloris) and `QUIC_KEEPALIVE_INTERVAL = 10s`.
- Clean stream flush (`send.finish()` followed by `send.stopped().await`) so dropping a connection handle never truncates trailing stream bytes.

Three `TransportOptions` profiles tailor QUIC stream credits to the node's trust role:

| Profile | ALPN | Uni Stream Credit | Bidi Stream Credit | Listener Mode |
|---|---|---|---|---|
| **Internal Mesh (`default`)** | `["bowery/1"]` | `8` | `8` | Full client + server (`0.0.0.0:9902`) |
| **DMZ Broker (`dropbox_server`)** | `["h3", "bowery/1"]` | `8` | `0` | Server (`0.0.0.0:443`), zero bidi streams |
| **Untrusted Edge (`edge_client`)** | `["h3", "bowery/1"]` | `0` (`2` if `allow_reverse_sql = true`) | `0` | `bind_client_only` (`ServerConfig = None`, drops all inbound QUIC Initial UDP packets) |

### 2.3 Persistent `PeerConnections` Pool & Disjoint Stream Multiplexing (`pool.rs`)

Early versions opened a fresh QUIC connection per heartbeat or whisper round. Phase 10 introduced `PeerConnections`, caching one persistent `BoweryConnection` per peer `Fingerprint`:

- **Three-Tier Eviction**: Connections are evicted lazily (`conn.is_closed()` on `get_or_dial`), reactively (a background watcher awaiting `conn.closed()` keyed by `stable_id()`), and explicitly (`pool.invalidate(&fp)` on RPC timeout or error).
- **Symmetric Inbound Handling on Outbound Sockets**: `PeerConnections::with_handler` attaches the agent's connection handler (`operator::handle_connection`) to every outbound-dialed socket, allowing peers behind stateful NATs or firewalls to receive reverse streams over connections they initiated.
- **Disjoint Stream Loops (Zero Accept Races)**: `handle_connection` spawns two independent loops over orthogonal QUIC stream types so a concurrent outbound `ask()` never races an inbound stream listener on the same pooled connection:
  1. **Unidirectional Streams (`open_uni` / `accept_uni`)**: Carry one-way `Heartbeat` sweeps (`30s`), operator `Subscribe` requests (answered by `48 KiB`-chunked `Alerts` streams), and `OperatorCommand`s (`Sql`, `YaraPush`, `RevokePush`, `SilencePush` answered by chunked `OperatorResult`s).
  2. **Bidirectional Streams (`open_bi` / `accept_bi`)**: Carry request/response **Whisper Q&A** (`Question` ↔ `Answer`) and **Cross-Host Corroboration** (`CorroborationQuery` ↔ `CorroborationAnswer`), where the responder writes its reply directly on the send-half of the caller's bidirectional stream.

---

## 3. Achlioptas Role Vectors (`bowery-analysis/src/role.rs`)

In a heterogeneous fleet (web frontends, PostgreSQL primaries, CI runners, Raspberry Pi sensors), asking a CI runner whether `/usr/bin/clang` is rare tells a PostgreSQL database nothing useful. Agents automatically discover role-similar neighbors without manual tagging:

1. **8-Dimensional Path-Prefix Feature Vector (`RoleFeatures`)**: Every `60s` (`[role] publish_interval`), the agent buckets its baseline binary distribution across 7 directory prefixes (`/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/opt`, `/home`, `/tmp`, `/var`) plus `other`, L2-normalizes the histogram, and incorporates `ln(1 + total_exec_count)`.
2. **Achlioptas Sparse Random Projection (`RoleVector`)**: Projects the 8-D vector into 32 dimensions (`128` raw bytes) using Achlioptas' (2003) `32 × 8` ternary matrix `R ∈ {-√3, 0, +√3}` with probabilities `{1/6, 2/3, 1/6}`, deterministically generated from SplitMix64 seeded with `ROLE_PROJECTION_SEED = 0xB05E_0000_0001_0001`, then L2-normalizes the result.
3. **Cosine Similarity Ranking**: Published via chitchat KV `"role_vec"`. When whispering, `peer_select` ranks pinned peers by dot product `cos(θ) ∈ [-1.0, 1.0]`, drops any below `[whisper.qa] min_similarity` (default `0.0`), and selects the top `fanout` (default `5`).

---

## 4. Mesh Enrollment (`tofu` vs. `grant`) & Role Isolation

Admission into an agent's `KnownNeighbors` pin store (`/var/lib/bowery/known_neighbors.json`, mode `0600`, capped at `max_pinned_peers = 1024`) is governed by `[known_neighbors] enrollment`:

### 4.1 `tofu` (Bootstrap Convenience)

- Auto-pins peers discovered over gossip during `bootstrap_window` (default `2h` from the first peer pin; `bootstrap_until` is persisted to disk so service restarts never reopen a closed window).
- Because gossip UDP (`9901`) is unauthenticated, `tofu` means *"any host able to send UDP packets to port 9901 during the first 2 hours"* can earn a pin. Use `tofu` only in isolated labs or initial bring-up, then lock the cluster to `grant`.

### 4.2 `grant` (Cryptographic Operator Admission)

An operator mints a per-agent `MembershipGrant` offline using `bowery trust grant`:

```bash
bowery trust grant \
  --operator-key ~/.bowery/operator.key \
  --agent-fp <64-hex-agent-fp> \
  --cluster-id prod-eu \
  --role mesh \
  --valid-for 365d \
  --out /tmp/agent-grant.b64
```

- **Identity & Cluster Binding**: `MembershipGrant` signs `(agent_fp, cluster_id, issued_unix_ms, expires_unix_ms, operator_fp, role)`. Because `grant.agent_fp` must equal the presenting peer's own Ed25519 fingerprint (`IdentityMismatch`), harvesting a peer's base64 grant from plaintext gossip UDP gives an attacker **zero** ability to reuse it for another keypair.
- **Cryptographic Role Isolation (`MeshPeer` vs. `EdgeIngress`)**:
  - `--role mesh` (`GrantRole::MeshPeer = 0`) signs under `bowery/mesh/membership-grant/v1`.
  - `--role edge` (`GrantRole::EdgeIngress = 1`) signs under `bowery/mesh/membership-grant/v2` including the 4-byte role integer.
  - **Cross-Role Bar**: `EnrollmentContext::admits` *always* inspects a presented grant even when `enrollment = "tofu"`. A peer presenting an `EdgeIngress` grant is **unconditionally refused admission to the internal mesh** (`GrantError::RoleMismatch`) under both `grant` and `tofu` policies, and `bowery-dropbox` conversely rejects `MeshPeer` grants on edge ingress connections.
- **Zero-Downtime Migration & Late Node Additions**: Even on a `tofu` node whose 2-hour `bootstrap_window` closed months ago, presenting a valid `MeshPeer` grant immediately pins via `pin_authorized` (bypassing `bootstrap_window`). To migrate an active fleet from `tofu` to `grant` without partitioning:
  1. Mint and deploy `grant_path` to every node first while keeping `enrollment = "tofu"`.
  2. Verify fleet readiness with one fan-out query:
     ```sql
     SELECT _agent_name, fingerprint_hex, pinned, grant_state FROM bowery_mesh_peers
     ```
  3. Once every row reports `grant_state = 'valid'`, flip `enrollment = "grant"` across the fleet.

---

## 5. Permanent Live Revocation (`bowery trust revoke`)

When a host is compromised or decommissioned, its Ed25519 identity must be permanently burned across every mesh peer, bridge, and DMZ dropbox:

```bash
bowery trust revoke \
  --operator-key ~/.bowery/operator.key \
  --agent-fp <compromised-64-hex> \
  --cluster-id prod-eu \
  --reason "compromised web bastion 2026-12-18" \
  --agent-addr 100.64.0.10:9902 \
  --relay-fp <relay-64-hex> \
  --relay-pubkey-b64 <relay-b64> \
  --fanout --ttl 4
```

1. **Permanent & Self-Authenticating**: Signed under `bowery/mesh/revocation/v1`. There is deliberately **no expiry and no un-revoke** — re-admitting a wiped host requires generating a fresh `identity.key`.
2. **Tamper-Resistant Persistence (`RevocationStore`)**: Stored one base64 record per line in `/var/lib/bowery/revocations.b64` (`0600`). Every line is **re-verified against `[operators] pubkeys_b64` on load**, so local file corruption cannot forge revocations against healthy peers.
3. **Convergent Multi-Hop Flood**: Each receiving agent verifies the operator signature directly, persists the revocation, immediately evicts the victim from `KnownNeighbors` (`unpin`), and forwards the push with `ttl - 1` (clamped to `MAX_REVOKE_TTL = 8`) **only if `is_new == true`**, guaranteeing rapid convergence on cyclic graphs.
4. **Immediate Edge Diode Severance**: Pushing the same revocation to `bowery-dropbox` (`--agent-addr <dropbox>:443`) evicts the victim from `active_edges`, terminates its live QUIC connection immediately with application error code `0x4252_564B` (`"BRVK"` / `"revoked"`), blocks reconnects in TLS handshake, and causes `[bridge]` nodes to discard any pre-buffered batches from that sender still sitting in dropbox rings.
5. **Fleet Auditability**: Confirm delivery across every host via `SELECT _agent_name, fingerprint_hex, reason FROM bowery_revocations` (`--fanout`).
