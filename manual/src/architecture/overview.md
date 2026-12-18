# System Architecture & Workspace Map

The Bowery is structured as a multi-crate Rust workspace (Edition 2024, MSRV `1.95`, `#![deny(unsafe_code)]` workspace-wide) accompanied by an isolated kernel eBPF workspace (`crates/bowery-ebpf`, targeting `bpfel-unknown-none`) and a libFuzzer harness workspace (`fuzz/`).

---

## 1. High-Level System Data Flow

Every monitored Linux node runs `bowery-agent`. Standard internal fleet nodes participate in a peer-to-peer mesh; untrusted public-facing nodes run in outbound-only **Edge Diode** mode through a zero-knowledge **`bowery-dropbox`** DMZ broker. There is no central server.

```text
                        ┌──────────────────────────────────────────────────────┐
                        │               LINUX KERNEL (eBPF + KRSI)             │
                        │  7 Sensor Slots: exec · exit · connect · file        │
                        │                  module · ptrace · fork              │
                        │  Optional LSM:   lsm/file_open · bprm_check_security │
                        └──────────────────────────┬───────────────────────────┘
                                                   │ Per-probe RingBuf + Per-CPU DROPS
                                                   ▼
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                   bowery-agent (Userspace Daemon)                                │
│                                                                                                  │
│  ┌─────────────────────┐    ┌─────────────────────────┐    ┌──────────────────────────────────┐  │
│  │  /proc Enrichment   │───►│ 5-Encoding Honeytoken   │───►│   EventLog Writer (events.db)    │  │
│  │  exe, sha256, stat, │    │ Aho-Corasick DFA Scrub  │    │   Bounded WAL SQLite (500k/7d)   │  │
│  │  cwd, ancestry, tcp │    │ <REDACTED:honeytoken:…> │    │   + Gossiped LogWitness seq      │  │
│  └─────────────────────┘    └────────────┬────────────┘    └──────────────────────────────────┘  │
│                                          │                                                       │
│                                          ▼                                                       │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────┐  │
│  │                       Deterministic Analysis & Provenance Pipeline                         │  │
│  │  • Hyperbolic Rarity (baseline.db)      • Live-reloading dpkg .md5sums / .conffiles        │  │
│  │  • Service Lineage (nginx -> sh)        • Privilege Escalation (sudo fork + pkexec re-exec)│  │
│  │  • 19 File-Write & 19 Cred-Read Rules   • Recon Bursts · Beacons · Mass-Write · Kmod       │  │
│  │  • Honeytoken Tripwires & Self-Heal     • Repeat Folding (counted, never silently dropped) │  │
│  └───────────────────┬───────────────────────────────────────────────┬────────────────────────┘  │
│                      │ suspicion >= threshold                        │                           │
│                      ▼                                               ▼                           │
│  ┌───────────────────────────────────────┐       ┌────────────────────────────────────────────┐  │
│  │    Whisper & Corroboration Engine     │       │   Embedded LLM Analyzer (Qwen3-0.6B GGUF)  │  │
│  │  • Prevalence Q&A (quorum / familiar) │──────►│  • Dedicated OS worker thread, cap=32      │  │
│  │  • net.inbound_connect (2s SETTLE)    │       │  • Pre-closed <think></think> suppression  │  │
│  │  • file.access (Habitual recognition) │       │  • 40% damping floor & 2-pass peer context │  │
│  └───────────────────┬───────────────────┘       └───────────────────┬────────────────────────┘  │
│                      │                                               │                           │
│                      └───────────────────────┬───────────────────────┘                           │
│                                              ▼                                                   │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────┐  │
│  │                AlertInbox (72h TTL Ring + SilenceStore) & ResponseEngine                   │  │
│  │  • CRDT AlertSilence choke-point        • off / dry-run / enforce (pidfd SIGKILL, BPF-LSM) │  │
│  │  • bowery-sql (30 tables/views)         • Hash-chained Ed25519 AuditEnvelope v2            │  │
│  └───────────────────┬───────────────────────────────────────────────┬────────────────────────┘  │
└──────────────────────┼───────────────────────────────────────────────┼───────────────────────────┘
                       │ Standard Mesh (UDP/9901 + QUIC UDP/9902)      │ Edge Mode (QUIC UDP/443)
                       ▼                                               ▼
        ┌─────────────────────────────┐                 ┌─────────────────────────────┐
        │ Operators & Peer Agents     │                 │ bowery-dropbox (DMZ Broker) │
        │ • bowery CLI (--fanout)     │                 │ Zero-knowledge SealedBox    │
        │ • bowery-console (ratatui)  │                 │ drained by internal [bridge]│
        │ • bowery-web (loopback UI)  │                 └─────────────────────────────┘
        │ • bowery notify (SMTP/VT)   │
        └─────────────────────────────┘
```

---

## 2. Concurrency & Backpressure Model: "Shed, Never Stall"

An endpoint sensor runs on production workloads where stalling the event loop or growing memory without bound is worse than missing a secondary enrichment pass. Every stage in `bowery-agent` enforces explicit capacity ceilings and non-blocking shedding with observable counters:

| Pipeline Boundary | Mechanism & Default Ceiling | Overload Behavior & Observability |
|---|---|---|
| **Kernel → Userspace** | 7 dedicated BPF `RingBuf` maps (`16 KiB`–`256 KiB`) | `RingBuf::reserve` failure increments per-CPU `DROPS` array; polled every `10s` into `bowery_probe_status.kernel_drops` and triggers `probe.sensor_blind` (`0.95`). |
| **Pipeline → `events.db`** | `try_send` MPSC channel (`queue_capacity = 4096`), 512-row batched SQLite WAL transactions | Drops excess events without blocking detection; increments `bowery_eventlog_status.dropped`. Disk errors increment `write_failed` + `last_error`. |
| **Pipeline → Edge Streamer** | `try_send` channel (`queue_capacity = 4096`), `MAX_PENDING_OUTBOUND_BATCHES = 64` | Drops excess events into `EdgeBatchContent.dropped_events`; disconnected ring evicts oldest sealed batch (verified on bridge as authentic `SequenceGap`). |
| **Pipeline → Whisper Q&A** | Outbound semaphore (`max_concurrent_rounds = 4`); inbound per-sender token bucket (`1.0/s`, burst `10.0`) | Sheds excess rounds immediately; local pre-filter alert is already delivered to `AlertInbox`. |
| **Pipeline → Corroboration** | Bounded queue (`256`) + concurrency semaphore (`4`) + `(kind, key)` dedup (`4096` entries, `5m`) | Audience check runs *before* dedup so non-mesh traffic costs `O(peers)` and zero dedup slots; shed rounds increment `bowery_corroboration_status.shed`. |
| **Pipeline → Local LLM** | Bounded queue (`queue_capacity = 32`, `request_deadline = 10s`) feeding 1 OS thread (`bowery-llm-worker`) | Drops oldest/overflow requests (`LlmShed`); Tokio async runtime threads never block on C++ inference. |
| **Operator → SQL Engine** | Per-agent semaphore (`max_concurrent_queries = 4`), `max_timeout = 30s`, SQLite progress-handler cancellation, `16 KiB` cell cap | Queues at QUIC accept layer up to cap; cancels runaway joins via SQLite VM step callback; fan-out rate-limited (`0.2/s`, burst `6.0`). |

---

## 3. Workspace Crate Map

Every crate in the repository has a narrow responsibility and strict dependency direction so pure-Rust logic (`bowery-crypto`, `bowery-analysis`, `bowery-honeytokens`, `bowery-proto`, `bowery-sql`) compiles rapidly and cross-compiles cleanly to `aarch64-unknown-linux-musl`.

### Binaries & Operator Frontends

| Crate | Binary / Artifact | Purpose |
|---|---|---|
| `crates/bowery-agent` | `bowery-agent` | Host daemon (standard mesh peer, `[bridge]` puller, or `[edge]` diode streamer). Wires kernel probes, analysis, honeytokens, LLM, whisper, SQL, and response. |
| `crates/bowery-dropbox` | `bowery-dropbox` | Standalone zero-knowledge DMZ dead-drop broker (`UDP/443`). Buffers X25519-sealed edge batches in per-sender RAM rings for internal bridges and relays opt-in single-target reverse SQL. |
| `crates/bowery-cli` | `bowery` (lib + bin) | Signed operator CLI and shared client library: keys, `doctor`, `alerts` (tail/history/trend/silence/unsilence), `exec` (`sql`/`yara`), `tables`, `hunts`, `peers`, `trust` (`grant`/`revoke`), `honeytokens`, `model`, `audit`, `notify`, and `vt`. |
| `crates/bowery-console` | `bowery-console` | 8-pane `ratatui` terminal workspace with live alert archive browsing, SQL REPL, topology map, detail-overlay single-key pivots, command palette, and optional local Gemma 4 SQL copilot. |
| `crates/bowery-web` | `bowery-web` | Loopback-bound (`127.0.0.1:8787`), zero-CDN browser console embedding all HTML/CSS/JS in the binary. Adds an interactive federated mesh topology graph, hub-and-spoke whisper round diagrams, and a SQL table/field picker. |
| `crates/bowery-ebpf` | `bowery-ebpf` (BPF ELF) | Standalone `#![no_std]` kernel workspace compiled for `bpfel-unknown-none`. Contains all 7 tracepoint sensor programs, `lsm/file_open` honeytoken guard, and `lsm/bprm_check_security` exec blocker. |
| `crates/bowery-prove` | `bowery-prove` | End-to-end live detection verification runner (`scripts/prove-detections`) exercising real attack behaviors against a running agent. |

### Core Libraries

| Crate | Responsibility |
|---|---|
| `crates/bowery-crypto` | Non-cloneable Ed25519 `Identity` (`verify_strict`, `0600` atomic keyfiles), 32-byte `Fingerprint`, ephemeral-static X25519 `SealedBox` (`HKDF-SHA256` + `ChaCha20-Poly1305`), and forward-secure `EdgeChainSigner` / `EdgeChainVerifier` symmetric ratchet. |
| `crates/bowery-proto` | `prost` Protocol Buffer wire definitions: `WhisperEnvelope`, `WhisperPayload`, `Alert`, `Question`/`Answer`, `CorroborationQuery`/`CorroborationAnswer`, `OperatorCommand`/`OperatorResult`, `MembershipGrant` (`MeshPeer` & `EdgeIngress`), `Revocation`, `AlertSilence`, `EdgeBatch`, and `DropboxPush`/`DropboxDrain*`. |
| `crates/bowery-whisper` | Recipient-bound envelope sealing/opening, 128-bit sliding-window `ReplayGuard`, self-signed Ed25519 SPKI-pinned `rustls`/`quinn` transport (`TransportOptions` profiles for mesh, edge client, and dropbox), `PeerConnections` pool, 2-tier fingerprints & Bloom filters, Q&A round driver, corroboration round types, `KnownNeighbors`, and `RevocationStore`. |
| `crates/bowery-mesh` | `chitchat` SWIM/gossip wrapper over UDP (`9901`), advertising peer versions, platforms, `whisper_addr`, Ed25519 public keys, 32-D `RoleVector`, `BloomAdvert`, `MembershipGrant`, and signed `LogReport` witnesses. |
| `crates/bowery-ebpf-loader` | Userspace `aya` loader: non-symlink/root-owned BPF ELF validation, runtime `/sys/kernel/tracing/events/.../format` offset verification, zero-dependency `/sys/kernel/btf/vmlinux` parser (`btf.rs`), concurrent ring-buffer drains, and 10-second per-CPU drop polling. |
| `crates/bowery-events` | Canonical host event types (`ProcessExec`, `ProcessExit`, `NetworkConnect`, `FileOpen`, `FileChange`, `ModuleLoad`, `Ptrace`, `Fork`) and `/proc` enrichment (`rfind(')')`-hardened `stat` parser, unlinked `/proc/<pid>/exe` hashing, ancestry, open sockets). |
| `crates/bowery-eventlog` | Append-only, bounded WAL SQLite history (`events.db`) with monotonic `AUTOINCREMENT` sequence numbers (`sqlite_sequence`) for rollback tamper witnessing and read-only SQL `ATTACH` support. |
| `crates/bowery-baseline` | SQLite observation store (`baseline.db`) tracking executed binary hashes (`seen_count`, first/last seen, `exe_path`, `size_bytes`, `pkg`, `platform`), outbound network destinations, durable detection fire counters, and honeytoken epoch metadata. |
| `crates/bowery-analysis` | Pre-filter rules, hyperbolic rarity scorer, episode aggregator, live-reloading `dpkg` provenance & conffile housekeeping, service lineage, `sudo`/`pkexec` privilege-transition analyzer, recon bursts, 38 file-write/cred-read rules, repeat folding, C2 beacon & mass-write detectors, Achlioptas role vectors, `AlertSilence` lattice, and the self-verifying MITRE ATT&CK table (`attack.rs`). |
| `crates/bowery-honeytokens` | Split-key `OrgMasterSeed` / `HostSeed` derivation, zero-modulo-bias HKDF token stream, 10 high-flatness JSON-safe credential templates, 3 presets, and the 5-encoding `AhoCorasick` DFA screener & pre-storage DLP scrubber. |
| `crates/bowery-llm` | `Analyzer` and `Chat` traits, deterministic mock backend, optional `llama-cpp-2` GGUF backends (`Qwen3-0.6B` verdict refinement with `<think></think>` suppression; `Gemma-4-E2B-it` SQL chat), prompt sanitization, and bounded worker queue. |
| `crates/bowery-yara` | Feature-gated `libyara` bytecode scanner (`--features yara`, compatible with systemd `MemoryDenyWriteExecute=yes`) with strict per-file byte, file-count, and recursion-depth caps; compiles to a clean stub when disabled so rules still store and propagate across musl ARM nodes. |
| `crates/bowery-response` | `ResponsePolicy` (default-deny + critical `comm` deny-list), `ResponseEngine` (`NoopEngine`, race-free `pidfd_open` `ProcessKillEngine`, and BPF-LSM `block_exec` coordination), `DryRunEngine`, and Ed25519 hash-chained `AuditEnvelope` v2 JSONL persistence. |
| `crates/bowery-sql` | Sandboxed in-memory `rusqlite` execution engine with a `SELECT`-only `set_authorizer` callback, progress-handler wall-clock cancellation, and `16 KiB` cell truncation. |
| `crates/bowery-tables` | 13 live Linux host-state virtual/materialized tables (`processes`, `listening_ports`, `process_open_sockets`, `crontab`, `systemd_units`, `users`, `logged_in_users`, `last`, `kernel_modules`, `interfaces`, `mounts`, `os_version`, `system_info`) plus 7 `bowery_file_*` scalar inspection/hashing functions. |
| `crates/bowery-buildinfo` | Build-time git commit + dirty-tree stamp (`0.2.0+<sha>[-dirty]`) embedded in every binary and gossiped via `bowery_mesh_peers.agent_version`. |

---

## 4. Unsafe Code Policy & Fuzzing Harnesses

Workspace lints (`Cargo.toml`) set `unsafe_code = "deny"` along with `clippy::all` and `clippy::pedantic`. Only strictly isolated low-level wrappers opt in with documented `#![allow(unsafe_code)]` safety proofs:

- `crates/bowery-ebpf` — kernel BPF helpers (`bpf_probe_read_*`, ring-buffer reservations) verified by the Linux kernel eBPF verifier.
- `crates/bowery-ebpf-loader` — `aya` BPF object loading and tracepoint attachment.
- `crates/bowery-response/src/process_kill.rs` — thin 20-line syscall wrappers around Linux `SYS_pidfd_open` and `SYS_pidfd_send_signal` turning raw descriptors into RAII `OwnedFd`.

Untrusted network and disk parsers are backed by `proptest` property suites (`bloom_proptest.rs`, `replay_proptest.rs`, `audit_tamper_proptest.rs`, `edge_adversarial_proptest.rs`) and three dedicated `cargo-fuzz` targets under `fuzz/fuzz_targets/`:
1. `whisper_envelope_decode.rs` — malformed protobuf framing and `WhisperEnvelope` wire decoding.
2. `sealer_open.rs` — adversarial signature, timestamp skew, recipient binding, and replay inputs to `Verifier::open`.
3. `audit_envelope_parse.rs` — untrusted JSONL deserialization and hash-chain verification in `bowery-response`.
