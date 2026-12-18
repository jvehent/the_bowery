# The Bowery — Technical Manual

![The Bowery](assets/hero.png)

**The Bowery** (`v0.2.0`) is a distributed, backend-free Linux Endpoint Detection and Response (EDR) system built around a peer-to-peer **whispering protocol**, kernel-level **eBPF telemetry**, **split-key cryptographic honeytokens**, an **embedded local LLM**, a **native federated SQL engine**, and a **zero-knowledge DMZ diode (`bowery-dropbox`)** for untrusted edge hosts.

Instead of streaming every process execution, socket connection, and file open into a centralized cloud data lake, each Bowery agent observes its host locally, records a bounded append-only history on disk, and **validates anomalies directly with role-similar neighbors** before raising or confirming findings.

---

## Core Design Principles

1. **No Central Backend**: There is no cloud SaaS, no central ingestion cluster, and no single database whose compromise surrenders the entire estate. Every agent holds its own history and answers signed queries where the data lives. If your operator workstation is powered off, the fleet continues watching, whispering, rotating decoys, and enforcing policy autonomously.
2. **Cryptographic Identity Over Network Location**: Every agent, bridge, dropbox broker, and human operator is an Ed25519 keypair identified permanently by its 64-character hex SHA-256 fingerprint (`SHA-256(verifying_key)`). Hostnames and IP addresses are routing hints, never trust anchors.
3. **Neighborhood Corroboration ("Whisper, Don't Phone Home")**: Single hosts cannot answer the most important security questions alone:
   - *Rarity across peers*: Has a quorum of role-similar hosts **never** seen this binary? (`whisper.qa`)
   - *Cross-host attribution*: Did peer A actually initiate the TCP connection that peer B just accepted? (`net.inbound_connect`)
   - *Fleet-normal suppression*: Do neighbors run the same program at another build (`Familiar`), or perform the same conffile/daemon file touch on a staggered timer (`Habitual`)? (`file.access`)
   - *Mutual liveness & log witnessing*: Did a peer suddenly go dark while the rest of the fleet remained up (`peer.silent`), or did its local SQLite event log sequence number roll backward (`evade.event_log_rollback`)?
4. **Strict Role Isolation Across Trust Zones**: High-exposure public-cloud nodes, DMZ bastions, and honeypots run in **Edge Diode mode (`[edge]`)** — binding zero UDP gossip or QUIC listener ports, holding zero mesh peer lists, and pushing forward-ratcheted, X25519-sealed batches outbound over `UDP/443` (`h3` ALPN) to a zero-knowledge **`bowery-dropbox`** broker. Internal **`[bridge]`** nodes pull, decrypt, mirror off-host to SQLite, and run one-way proxy whisper rounds on the edge node's behalf with **zero bytes flowing back**.
5. **High-Signal Deception with Zero Secret Sprawl**: The **Honeytokens** subsystem (`bowery-honeytokens`) synthesizes deterministic decoy credentials (`AKIA…`, `sk-ant-api03-…`, `ghp_…`, `glpat-…`, `kubeconfig`, K8s `Secret` YAML, `.pgpass`, OpenSSH keys) from per-host `HMAC-SHA256` split-key seeds so root compromise on Host A reveals zero decoys on Host B. A single-pass **5-encoding Aho-Corasick DFA** screens and redacts `execve` `argv` across raw ASCII, all three Base64 byte-offset phase alignments, and uppercase/lowercase hex *before* any event touches disk, logs, or LLM prompts.
6. **Honest Sensor Self-Attestation & Explicit Safety Floors**:
   - A quiet host is never an alert; a **blind** sensor (`probe.sensor_blind` on missing eBPF objects, detached tracepoints, or kernel ring-buffer drops) always is.
   - Peers without sufficient observation history (`min_baseline_binaries = 64`, `min_baseline_age = 72h`) **refuse** rather than guess.
   - Active response (`[response] mode = "off"`) and policy (`deny-all`) never arm a host implicitly during an upgrade.
   - Prevalence (`Familiar` / `Habitual`) and LLM verdicts (floored at 40% of deterministic pre-filter suspicion) can damp routine noise, **never** override package integrity tampering (`integrity.packaged_modified`), and **never** erase underlying telemetry.

---

## Capability Summary at a Glance

| Layer | Subsystems & Crates | Key Capabilities |
|---|---|---|
| **Kernel Sensing** | `bowery-ebpf`, `bowery-ebpf-loader`, `bowery-events`, `bowery-eventlog` | 7 kernel probe slots (`exec`, `exit`, `connect`, `file`, `module`, `ptrace`, `fork`), runtime tracepoint offset verification, custom `/sys/kernel/btf/vmlinux` parser, 24-suffix in-kernel secret-read filter, per-CPU drop counters, 500k-row WAL SQLite event log |
| **Analysis & Provenance** | `bowery-analysis`, `bowery-baseline` | Hyperbolic baseline rarity, live-reloading `dpkg` `.md5sums` + `.conffiles` provenance, service lineage (`nginx → sh`), `sudo` + `pkexec` privilege-transition tracking, recon bursts, C2 beacon & ransomware mass-write detectors, 73+ detections across 32 ATT&CK techniques |
| **Honeytokens & DLP** | `bowery-honeytokens`, `bowery-agent::honeytokens` | Offline `OrgMasterSeed` → per-host `HostSeed`, 10 JSON-safe credential templates, 3 presets, `lsm/file_open` inode + `sys_enter_openat` basename tripwires, loopback HTTP `401` transcript-poisoning canary, 5-encoding DFA redaction, cross-host `honeytoken.fleet_replay`, `inotify` tamper self-healing |
| **Mesh & Whisper** | `bowery-mesh`, `bowery-whisper`, `bowery-crypto`, `bowery-proto` | `chitchat` UDP/9901 discovery, mTLS-pinned QUIC UDP/9902 (`PeerConnections` pool, uni + bidi streams), recipient-bound Ed25519 envelopes, 128-nonce replay guard, 32-D Achlioptas role vectors, TOFU & signed `MembershipGrant` enrollment, permanent multi-hop revocation |
| **Edge Diode & Relay** | `bowery-dropbox`, `bowery-agent::{edge,bridge}`, `bowery-crypto::{seal,ratchet}` | Outbound-only QUIC UDP/443 (`h3` ALPN), X25519 + HKDF-SHA256 + ChaCha20-Poly1305 `SealedBox`, forward-secure key ratchet, zero-knowledge RAM-only DMZ broker with per-sender rings, off-host `bowery_edge_events` SQLite mirror, proxy whisper Q&A, opt-in E2E-signed reverse SQL (`--via`) |
| **Local AI & YARA** | `bowery-llm`, `bowery-yara` | Embedded `llama.cpp` GGUF analyzer (`Qwen3-0.6B-Q4_K_M`, `<think></think>` suppression, 2-pass peer-informed refinement), console SQL copilot (`Gemma-4-E2B-it`), multi-hop content-addressed YARA distribution (`libyara`, `MemoryDenyWriteExecute=yes` safe) |
| **Response & Silencing** | `bowery-response`, `bowery-agent::silence_store` | `off` / `dry-run` / `enforce` modes, race-free `pidfd_open` + `starttime` + `(dev, ino)` `SIGKILL`, BPF-LSM `bprm_check_security` exec blocking, Ed25519 hash-chained `AuditEnvelope` v2, CRDT-convergent hash-pinned `AlertSilence` |
| **Operator Surfaces** | `bowery-cli`, `bowery-sql`, `bowery-tables`, `bowery-console`, `bowery-web` | 30 SQL tables/views + 7 `bowery_file_*` functions, E2E-signed `--fanout`, 20 curated incident-response hunts, `ratatui` 8-pane TUI, loopback zero-CDN 9-pane browser console with live mesh & whisper graphs, operator-side `alerts.db` archive, `bowery notify` SMTP digests + fail-open VirusTotal screening |

---

## How This Manual Is Organized

- **Part I — Architecture & Protocols** dissects the system end to end: workspace layout, concurrency & backpressure guarantees, cryptographic constructions, `chitchat` + QUIC mTLS transport, enrollment & revocation, whisper Q&A, cross-host corroboration, and the **Edge Diode & `bowery-dropbox` DMZ Relay**.
- **Part II — Sensors, Detection, Deception & Response** covers the 7 eBPF sensor slots, runtime kernel layout verification, `events.db` tamper witnessing, baseline & provenance scoring, the 32-technique ATT&CK map, **Split-Key Honeytokens & 5-Encoding DLP**, local LLM triage, YARA fleet scanning, active response, and alert silencing.
- **Part III — Installation, Deployment & Configuration** walks from `bowery doctor` and source/cross builds (including the architecture-neutral eBPF object and `.deb`/`.rpm` packaging) to systemd sandboxing, Tailscale mesh rollout, `tofu → grant` migration, and a complete key-by-key reference for `agent.toml`, `dropbox.toml`, `notify.toml`, `response-policy.toml`, and `peers.toml`.
- **Part IV — Operator Surfaces & Fleet Queries** documents every `bowery` CLI subcommand, the 30 queryable SQL tables/views, all 20 curated hunts, `bowery-console` (TUI), `bowery-web` (Browser UI), and `bowery notify` + VirusTotal screening.
- **Part V — Playbooks, Security Model & Reference** provides six end-to-end deployment and incident-response playbooks, a formal threat model across trust boundaries, diagnostic runbooks for common operational pitfalls, an extensive FAQ, and a glossary.
