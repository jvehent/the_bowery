# Security Architecture & Threat Model

The Bowery is designed under the assumption that **individual monitored hosts will be rooted**, **gossip networks can be sniffed or flooded**, **DMZ relay hosts sit in hostile zones**, and **monitored process strings (`argv`, paths, `comm`) are chosen adversarially to attack parsers, terminals, email clients, and LLMs**.

---

## 1. Trust Principals & Explicit Authority Boundaries

| Principal | Cryptographic Material Held | What It Is Trusted To Do | What It **Cannot** Do (Even If Compromised) |
|---|---|---|---|
| **Operator Workstation** | `operator.key` (Ed25519), `honeytoken-master.seed`, `notify.toml` / VT keys | Mint `MembershipGrant`s, sign `Revocation`s & `AlertSilence`s, run SQL/YARA, archive alerts | *(Highest trust anchor — protect `~/.bowery` offline/SSH-restricted; agents never hold these keys!)* |
| **Standard Mesh Agent** | Local `identity.key` (Ed25519), local `HostSeed` (`0600`), public `[operators]` keys | Report own telemetry, answer 1 vote in Whisper/Corroboration rounds, relay signed `--fanout` envelopes | Cannot forge operator commands/silences/revocations; cannot derive sibling `HostSeed`s; cannot satisfy a `quorum >= 2` alone; cannot forge peer-sealed `SqlChunk`s |
| **Internal `[bridge]` Agent** | Same as Mesh Agent **+** static X25519 `bridge-seal.key` | Drain & decrypt `EdgeBatch`es addressed to itself, mirror to `<edge_fp>.db`, run 1-way proxy whisper Q&A | Never pins `[edge]` hosts into `KnownNeighbors`; never returns internal fleet answers back to edge hosts |
| **DMZ `bowery-dropbox` Broker** | Broker `identity.key` (Ed25519) **only** (zero `SealKey`, zero operator keys) | Enforce TLS `EdgeIngress` cert checks, buffer opaque `SealedBox` bytes in per-sender RAM rings, relay 1-target reverse SQL | **Zero-knowledge**: cannot decrypt `SealedBox` telemetry/alerts/ratchet seeds; cannot cross-evict sibling sender rings; cannot forge or alter SQL commands or `SqlChunk` results |
| **Untrusted `[edge]` Agent** | Edge `identity.key`, `EdgeIngress` cert grant, local `HostSeed`, ratcheted `K_n` | Stream local batches outbound to `bowery-dropbox` | Cannot join UDP/9901 gossip or dial internal UDP/9902 (`GrantError::RoleMismatch`); cannot retroactively edit/delete batches `< n` (forward ratchet `K_0 .. K_{n-1}` zeroized) |

---

## 2. Adversary Capabilities & Structural Defenses

### 2.1 Unauthenticated Network Attacker on Gossip UDP (`9901`)

- **Attack**: Flood synthetic `ChitchatId`s, spoof `BloomAdvert`s to suppress or manufacture alert confirmations, or harvest plaintext `MembershipGrant`s from gossip KV to join the mesh.
- **Defenses**:
  - `KnownNeighbors` caps pins at `max_pinned_peers = 1024`; under `enrollment = "grant"`, unauthenticated gossip nodes earn **zero** pins.
  - `MembershipGrant` binds `grant.agent_fp == presenter_fp`; replaying a harvested grant from another keypair fails with `GrantError::IdentityMismatch`.
  - `BloomAdvert` pre-filtering automatically **stands down** whenever `whisper.qa.quorum > 0` so unauthenticated gossip never influences alert confirmation.

### 2.2 Root Attacker on a Single Monitored Mesh Peer

- **Attack A — Erase Local History & Alerts**:
  - *Defense*: Operator pollers (`bowery notify`, `bowery-console`) continuously drain alerts to off-host `~/.bowery/alerts.db` before filtering. Truncating or recreating local `/var/lib/bowery/events.db` regresses `AUTOINCREMENT` `highest_seq` below the peer's previously signed gossip `LogReport`, triggering **`evade.event_log_rollback`** on neighbors. Stopping `bowery-agent` triggers **`peer.silent`** (`0.85`) on neighbors after `peer_grace` (`5m`).
- **Attack B — Spoof Process Names (`prctl(PR_SET_NAME)`) to Bypass Detections or DoS `sshd`**:
  - *Defense*: Zero file-watch or credential-read exemptions trust `comm`; all exemptions require resolved `/proc/<pid>/exe` (or `ProcTable` fork ancestry) **plus** `Provenance::PackagedIntact`, failing closed on unreadable processes. `ResponsePolicy` enforces a non-overridable `DEFAULT_BLOCK_EXEC_DENY_LIST` (`sshd`, `systemd`, `bash`, `sudo`, etc.) and `ProcessKillEngine` verifies `pidfd` + `PF_KTHREAD` + `starttime` + `(dev, ino)`.
- **Attack C — Forge Local Silences or Selective Audit Log Deletions**:
  - *Defense*: `/var/lib/bowery/silences.b64` and `revocations.b64` re-verify operator Ed25519 signatures on every load; local file edits carry zero authority. `/var/log/bowery/audit.jsonl` chains monotonic `seq` + `prev_sig_hex` under `bowery/audit/envelope/v1`, caught by `bowery audit verify`.
- **Attack D — Enumerate Neighbors via Corroboration Queries**:
  - *Defense*: `InboundConnectResponder` refuses queries unless `dst_addr` belongs to the asking peer itself; `FileAccessResponder` refuses queries for paths outside `file_watch::classify[_read]`.
- **Attack E — Steal Honeytoken Seed to Map Sibling Hosts**:
  - *Defense*: `/var/lib/bowery/honeytoken.seed` holds only `HMAC-SHA256(OrgMasterSeed, "bowery/ht-host/v1\0" || self_fp)`. `OrgMasterSeed` never leaves the operator workstation.

### 2.3 Root Attacker on an Untrusted `[edge]` Host or DMZ `bowery-dropbox`

- **Edge Compromise**:
  - Prior batches `0 .. n-1` already sealed with `K_0 .. K_{n-1}` cannot be forged or mutated (`EdgeChainSigner` zeroizes `K_i` on every step; anomalies fire `evade.edge_chain_anomaly` at `1.0` on the internal bridge).
  - Events mirrored to `<edge_logs_dir>/<edge_fp>.db` (`bowery_edge_events`) live inside the protected network and survive complete destruction of the edge VM.
  - Flooding `bowery-dropbox` hits per-sender token buckets (`8/s`, burst `32`) and rotates **only** that sender's isolated `16 MiB` / `2048`-item ring, leaving all other edge senders untouched.
  - `bowery trust revoke` terminates the live QUIC socket at `bowery-dropbox` (`0x4252_564B` `"BRVK"`) and blocks TLS reconnects immediately.
- **DMZ `bowery-dropbox` Compromise**:
  - Yields zero plaintext telemetry (`SealKey` lives solely on the internal `[bridge]`).
  - Cannot inject rogue edge identities (bridge independently verifies operator-signed `EdgeIngress` grants and inner Ed25519 envelopes + ChaCha20-Poly1305 AAD `edge_fp|bridge_fp|seq`).
  - Cannot forge `--via` reverse SQL queries (edge independently verifies `OperatorAuthorization`) or spoof SQL rows (CLI enforces `sender == target_edge_fp` on every `SqlChunk`).

### 2.4 Adversarial String Injection (Prompt, Terminal, HTML & Log Injection)

Every string originating on a monitored host (`argv`, `exe_path`, `path`, `comm`, `model_explanation`) is treated as hostile:
- **LLM Prompt Injection**: Bounded by the **40% suspicion damping floor** (cannot erase alerts), strict `rationale` vs. `model_explanation` voice separation, and `Action::known_ids()` allowlisting.
- **Terminal Escape / Clipboard / Bidi Injection**: `sanitize_untrusted_text` and `sanitize_terminal_cell` strip 7-bit CSI/OSC/DCS/APC (blocking OSC 52 clipboard writes and OSC 8 fake links), 8-bit C1 controls, and Unicode Bidi overrides (`U+202A..=U+202E`, `U+2066..=U+2069`).
- **Web & Email XSS / Tracking Beacons**: `bowery-web` compiles all assets in-binary and never assigns API data to `innerHTML`. `bowery notify` constructs `Subject:` headers exclusively from local `peers.toml` names + counts, sanitizes/caps **before** HTML-escaping body fields, and embeds zero remote images/fonts/stylesheets.
- **DLP Self-Exfiltration**: The 5-encoding Aho-Corasick DFA scrubs honeytokens across raw ASCII, 3-phase Base64, and upper/lower hex to `<REDACTED:honeytoken:...>` *before* writing to `events.db`, `bowery_alerts`, logs, or LLM prompts.

---

## 3. Explicit Non-Goals & Residual Evasion Surfaces

Honest threat modeling names what a host sensor **cannot** guarantee:
1. **In-Kernel Rootkits**: Once an adversary loads arbitrary kernel code (before Bowery starts, via a signed vulnerable driver/BYOVD, or via a kernel 0-day), the kernel can tamper with eBPF maps or ring buffers from Ring 0. Off-host signals (`peer.silent`, `evade.event_log_rollback`, `corroborate.net_inbound_connect` denials from healthy peers, and `evade.edge_chain_anomaly` on bridges) remain the primary external indicators of a subverted kernel.
2. **Encrypted Payload Tunneling (`T1572`)**: `inet_sock_set_state` observes TCP 4-tuples and state transitions without inspecting L7 payload bytes; C2 multiplexed over an existing long-lived connection to an established >72h destination is intentionally marked `Uncovered` in `ATTACK-COVERAGE.md`.
3. **`io_uring` File Operations**: File monitoring hooks `sys_enter_openat` (and `lsm/file_open` where `CONFIG_BPF_LSM=y` is active). On non-LSM kernels (`CONFIG_BPF_LSM=n`), `IORING_OP_OPENAT` bypasses syscall tracepoints, whereas on BPF-LSM kernels `lsm/file_open` still intercepts the underlying VFS open.
4. **Malicious Package Maintainer Scripts**: A trojanized `.deb` installed via a real `apt`/`dpkg` transaction updates `.md5sums` and `.conffiles` legitimately by construction — which is why conffile housekeeping *damps* (`0.15x`) rather than deletes telemetry, leaving every event queryable in `bowery_events`.
