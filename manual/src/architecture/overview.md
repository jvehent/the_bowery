# Chapter 1: System Architecture & Workspace Map

To understand how The Bowery works, follow the life of a single process execution on a monitored Linux server—from the microsecond a user types a command in a shell to the moment a corroborated alert lands on an operator's screen.

Along the way, you will see why the codebase is split into twenty-two focused Rust crates, how data flows between kernel space and user space without ever stalling the host, and how three deployment roles—**Mesh Peer**, **Edge Diode Node**, and **Internal Bridge**—let you adapt the exact same `bowery-agent` binary to wildly different trust zones.

---

## 1. Anatomy of an Event: From `execve` to Verdict

Suppose an intruder gains command execution inside a web container and runs `/var/tmp/dropper --connect 198.51.100.42`. Seven distinct stages fire inside `bowery-agent` within milliseconds:

```text
                        ┌──────────────────────────────────────────────────────┐
                        │               1. LINUX KERNEL (eBPF)                 │
                        │  7 Sensor Probes: exec · exit · connect · file       │
                        │                   module · ptrace · fork             │
                        │  Optional KRSI:   lsm/file_open · bprm_check_security│
                        └──────────────────────────┬───────────────────────────┘
                                                   │ Per-probe RingBuf
                                                   ▼
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                   bowery-agent (Userspace Daemon)                                │
│                                                                                                  │
│  ┌──────────────────────┐    ┌─────────────────────────┐    ┌─────────────────────────────────┐  │
│  │ 2. /proc Enrichment  │───►│ 3. 5-Encoding DLP Scrub │───►│ 4. EventLog Writer (events.db)  │  │
│  │ exe, sha256, uid,    │    │ Aho-Corasick DFA hides  │    │ Append-only WAL SQLite history  │  │
│  │ ancestry, open TCP   │    │ any honeytoken in argv  │    │ (7 days / 500k rows, zero-copy) │  │
│  └──────────────────────┘    └────────────┬────────────┘    └─────────────────────────────────┘  │
│                                           │                                                      │
│                                           ▼                                                      │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────┐  │
│  │                        5. Deterministic Local Analysis Pipeline                            │  │
│  │  • Baseline Rarity (seen_count = 0 -> 1.0)    • Package Provenance (/var/lib/dpkg/info)    │  │
│  │  • Service Lineage (nginx -> sh)              • Privilege Transitions (sudo / pkexec)      │  │
│  │  • File-Write & Credential-Read Rules         • Honeytoken Tripwires · Beacons · Recon     │  │
│  └───────────────────┬───────────────────────────────────────────────┬────────────────────────┘  │
│                      │ suspicion >= 0.6                              │ suspicion >= 0.7          │
│                      ▼                                               ▼                           │
│  ┌───────────────────────────────────────┐       ┌────────────────────────────────────────────┐  │
│  │    6. Neighborhood Whisper Round      │       │   7. Local LLM Triage (Optional, Qwen3.5)  │  │
│  │  Asks up to 5 role-similar peers:     │──────►│  Dedicated background thread adds disposition│  │
│  │  "Have you ever seen this binary?"    │       │  + plain-English explanation from 60s window│  │
│  └───────────────────┬───────────────────┘       └───────────────────┬────────────────────────┘  │
│                      └───────────────────────┬───────────────────────┘                           │
│                                              ▼                                                   │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────┐  │
│  │               AlertInbox (72h RAM Ring) · Native SQL Engine · ResponseEngine               │  │
│  └────────────────────────────────────────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

Let's walk through what each stage contributes:

1. **Kernel Capture (`bowery-ebpf`)**: An eBPF program attached to `sched/sched_process_exec` writes a tiny 24-byte `ExecEvent` (`pid`, `ppid`, `uid`, kernel timestamp) into a lock-free kernel ring buffer. No path strings are chased inside `exec` BPF context; keeping the kernel hook tiny ensures negligible syscall overhead.
2. **Immediate `/proc` Enrichment (`bowery-events`)**: Userspace wakes immediately and snapshots the live process while it still exists in `/proc`—resolving `/proc/<pid>/exe`, streaming its SHA-256 hash (even if the file was already unlinked from disk!), walking up to eight levels of parent ancestry (`systemd → containerd-shim → nginx → sh → dropper`), and resolving any open TCP socket descriptors to remote IP:port pairs.
3. **Pre-Storage DLP Redaction (`bowery-honeytokens`)**: Before a single byte of `argv` is written to disk or handed to a model, a linear-time Aho-Corasick automaton scans the command line for any deployed honeytoken decoy across five encodings (raw ASCII, all three Base64 byte alignments, and hex). If `/var/tmp/dropper` passed a stolen decoy key on its command line, the secret is replaced in-place with `<REDACTED:honeytoken:25781c949073:dot_env:gen-1>`—while simultaneously triggering a `1.0` alert.
4. **Record First, Analyze Second (`bowery-eventlog`)**: Every observed event (`exec`, `exit`, `connect`, `file_open`, `file_change`, `module_load`, `ptrace`) is queued non-blockingly into `/var/lib/bowery/events.db`. Even events that score `0.0` suspicion are kept for seven days (up to 500,000 rows). When an alert wakes you up hours later, `events.db` is how you answer *"what else did PID 18422 do right after it launched?"*
5. **Deterministic Local Scoring (`bowery-analysis` & `bowery-baseline`)**: Cheapest checks run first. `/var/tmp/dropper` has never run on this host (`seen_count = 0` → `1.0`), lives in a world-writable path (`exec_from_writable_path` → `0.6`), is not owned by any `dpkg` package, and was spawned by `nginx` (`lineage.service_spawned_shell` → `0.95`). An initial `Alert` is placed into `AlertInbox` right away—if this server is completely cut off from the network, detection is already done.
6. **Neighborhood Whispering (`bowery-whisper`)**: Because suspicion crossed `0.6`, the agent asks up to five role-similar peers over mTLS-pinned QUIC: *"Have you ever seen SHA-256 `9f86d0...`?"* Four healthy web servers answer *"never."* That satisfies the confirmation quorum (`quorum = 2`), appending a superseding **`CONFIRMED (✓4/4)`** alert and releasing any response actions waiting on peer corroboration.
7. **On-Host LLM Explanation (`bowery-llm`, optional)**: If compiled and configured with `Qwen3.5-0.8B` (edge/Pi) or `Qwen3.5-2B` (servers/Windows GPU), a background OS thread receives deterministic rule hits, the host's inferred role summary, a bounded 60-second process-tree window from `bowery_eventlog`, and any peer denial tally. Using GBNF-constrained JSON it emits `suspicion`, `disposition` (`benign_admin` | `needs_review` | `likely_malicious`), `rationale` (`model_explanation`), and filtered `suggested_actions` across exec, file, corroboration, beacon, `ptrace`, kmod, mass-write, startup sweep, YARA, and `incident.bundle` alerts (honeytokens stay outside the LLM path)—never overwriting the agent's deterministic rationale, and floored at 40% so prompt injection in `argv` can never erase an alert. Without an LLM configured, all deterministic detections and `incident.bundle` correlations still run at full strength.

---

## 2. Three Roles, One Daemon Binary

Not every Linux machine in your infrastructure belongs in the same trust tier. By changing three configuration blocks in `/etc/bowery/agent.toml` (plus the standalone `bowery-dropbox` broker), you can compose flat meshes, segmented DMZ diodes, or hybrid topologies:

```text
  INTERNAL / TAILNET FLEET                             DMZ                                PUBLIC EDGE / HONEYPOTS
┌──────────────────────────┐                 ┌──────────────────────┐                 ┌──────────────────────────┐
│  Mesh Peers (default)    │                 │    bowery-dropbox    │                 │  Edge Nodes ([edge])     │
│  • Gossip on UDP/9901    │                 │    • UDP/443 broker  │                 │  • NO inbound listeners  │
│  • Whisper on UDP/9902   │                 │    • RAM rings only  │◄── Outbound ────│  • NO gossip / peer list │
│  • Answer SQL --fanout   │                 │    • Zero keys held  │    QUIC (443)   │  • Seals via ML-KEM-768  │
└────────────▲─────────────┘                 └──────────▲───────────┘                 └──────────────────────────┘
             │                                          │
             │ Gossip + Whisper                         │ Outbound QUIC (443)
             ▼                                          │
┌──────────────────────────┐                            │
│  Bridge Node ([bridge])  │────────────────────────────┘
│  • Full Mesh Peer        │  Drains & decrypts SealedBoxes, mirrors
│  • Holds ML-KEM SealKey  │  into bowery_edge_events, proxies whisper Q&A
└──────────────────────────┘
```

- **Standard Mesh Peer (default)**: Participates in UDP/9901 gossip discovery and UDP/9902 QUIC mTLS whisper rounds. Best for trusted server fleets, homelabs, and corporate LANs or Tailscale tailnets.
- **Edge Diode Node (`[edge] enabled = true`)**: Closes UDP/9901 and UDP/9902 completely. Opens a client-only outbound QUIC connection (`UDP/443`, `h3` ALPN) to `bowery-dropbox`, streaming forward-ratcheted, ML-KEM-768-encrypted batches. Best for public web proxies, bastion hosts, customer-facing VMs, and honeypots where root compromise is assumed.
- **Internal Bridge (`[bridge] enabled = true`)**: A standard internal mesh peer that *also* dials `bowery-dropbox` outbound every `500ms`, decrypts edge batches with its private ML-KEM-768 `SealKey`, mirrors edge telemetry to `/var/lib/bowery/edge-logs/<edge_fp>.db`, and runs one-way proxy whisper rounds on the edge node's behalf.

> **Tip:** `[edge]` and `[bridge]` are mutually exclusive on a single host—an agent will refuse to boot if both are set `enabled = true`, preventing accidental bridging across your own isolation boundary.

---

## 3. Why Everything Is Bounded ("Shed, Never Stall")

Security agents earn a bad reputation when an unexpected workload spike—a `make -j64` build or a Kubernetes node churning containers—causes the monitoring daemon to eat 8 GB of RAM or block kernel threads.

In The Bowery, **every queue has a fixed ceiling, and overflow is always shed and counted rather than queued without bound**:

- **Kernel ring buffers full?** The eBPF probe increments a per-CPU `DROPS` counter and returns immediately. Within 10 seconds, `bowery_probe_status.kernel_drops` reflects the loss and `probe.sensor_blind` alerts you that the host outran its ring buffer.
- **Disk I/O stalled while writing `events.db`?** The pipeline pushes to the SQLite writer with a non-blocking `try_send` (`queue_capacity = 4096`). If your disk hangs, live detection and alerting keep running at full speed in RAM while `bowery_eventlog_status.dropped` counts the gap honestly.
- **An exec storm triggers hundreds of unfamiliar binaries at once?** Outbound Whisper Q&A is gated by a 4-permit semaphore (`max_concurrent_rounds = 4`), and the local LLM runs on a single background OS thread with a 32-item queue and a 10-second deadline. Excess enrichments are shed cleanly; the underlying pre-filter alerts are already safely in `AlertInbox`.
- **An operator runs an expensive SQL cross-join?** Each agent caps concurrent queries at `4`, enforces a `30s` wall-clock ceiling inside SQLite's virtual-machine progress callback, and truncates cells larger than `16 KiB`.

You can audit every one of those health counters across your entire fleet with a single SQL query—no SSH loop required:

```sql
SELECT _agent_name, recording, rows, dropped, write_failed
FROM bowery_eventlog_status;
```

---

## 4. Tour of the Workspace Crates

If you are reading or extending the source tree, the repository is organized so pure-Rust logic stays cleanly separated from Linux kernel hooks and optional C/C++ engines (`llama.cpp` and `libyara`). Workspace-wide lints forbid `unsafe` code by default (`unsafe_code = "deny"`), permitting it only inside the eBPF programs, `aya` loader, and the 20-line `pidfd_open` syscall wrapper.

### Daemons & Operator Binaries

| Crate | Binary | When You Run It |
|---|---|---|
| `crates/bowery-agent` | `bowery-agent` | Runs under `systemd` on every monitored Linux server, Raspberry Pi, edge bastion, or internal bridge. |
| `crates/bowery-dropbox` | `bowery-dropbox` | Runs on an isolated DMZ host (`UDP/443`) to buffer encrypted edge telemetry with zero decryption keys. |
| `crates/bowery-cli` | `bowery` | Runs on your workstation: generates keys, runs `doctor`, executes `--fanout` SQL & YARA, manages trust grants/revocations, archives alerts, and mails digests. |
| `crates/bowery-console` | `bowery-console` | Runs in your terminal: 8-pane `ratatui` workspace with live alert browsing, forensic pivots, and an optional Gemma 4 SQL copilot. |
| `crates/bowery-web` | `bowery-web` | Runs on `127.0.0.1:8787`: zero-CDN browser console adding live federated mesh topology graphs and hub-and-spoke whisper diagrams. |
| `crates/bowery-ebpf` | `bowery-ebpf` (BPF ELF) | Separate `#![no_std]` workspace compiled once to `bpfel-unknown-none`; loaded at runtime by `bowery-agent` on both `x86_64` and `aarch64`. |
| `crates/bowery-prove` | `bowery-prove` | Live red-team verification harness (`scripts/prove-detections`) that exercises real detection rules end to end. |

### Internal Building-Block Crates

- **Sensors & Storage**: `bowery-ebpf-loader` (tracepoint format verifier, custom BTF parser, ring-buffer drains), `bowery-events` (event schema + `/proc` enrichment), `bowery-eventlog` (bounded WAL SQLite history), and `bowery-baseline` (binary & network-destination SQLite baseline).
- **Detection & Deception**: `bowery-analysis` (rarity scorer, `dpkg` provenance, process lineage, `sudo`/`pkexec` escalation, 38 file/credential rules, beacons, mass-writes, Achlioptas role vectors, silences, and the self-checking MITRE ATT&CK table) and `bowery-honeytokens` (split-key HKDF lure synthesis + 5-encoding Aho-Corasick DLP screener).
- **Mesh & Cryptography**: `bowery-crypto` (ML-DSA-65 identities, ML-KEM-768 `SealedBox`, forward-secure key ratchet), `bowery-proto` (Protocol Buffer schemas), `bowery-mesh` (`chitchat` gossip wrapper), and `bowery-whisper` (mTLS SPKI pinning, QUIC connection pool, replay guard, Q&A, corroboration, grants, and revocations).
- **Query, AI & Enforcement**: `bowery-sql` (`SELECT`-only `rusqlite` sandbox), `bowery-tables` (13 `/proc` & `/etc` host tables + 7 `bowery_file_*` functions), `bowery-llm` (Qwen3.5 & Gemma 4 `llama.cpp` adapters with GBNF JSON constraints and multi-template dispatch), `bowery-yara` (`libyara` bytecode scanner), `bowery-response` (`pidfd` process kill, BPF-LSM coordination, hash-chained ML-DSA-65 audit log), and `bowery-buildinfo` (git commit + `-dirty` version stamping).
