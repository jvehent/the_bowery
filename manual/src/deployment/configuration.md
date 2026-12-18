# Configuration Reference

Every Bowery TOML configuration file uses `#[serde(deny_unknown_fields)]`: **typos or unknown keys fail fast at startup** rather than silently falling back to defaults. Duration fields accept human strings (`"250ms"`, `"30s"`, `"5m"`, `"2h"`, `"7d"`).

`Config::load` opens `/etc/bowery/agent.toml` with `O_NOFOLLOW` (refusing symlinks) and automatically tightens permissions looser than `0600` to `0600` so local unprivileged users and coding agents cannot enumerate watch rules or honeytoken paths.

---

## 1. Agent Configuration (`/etc/bowery/agent.toml`)

### 1.1 `[identity]` & `[operators]`

| Section & Key | Type | Default | Description |
|---|---|---|---|
| `identity.path` | `PathBuf` | `"/var/lib/bowery/identity.key"` | Agent Ed25519 identity key (`0600`). Auto-generated atomically on first boot if absent. |
| `operators.pubkeys_b64` | `Vec<String>` | `[]` | Trusted operator 32-byte Ed25519 public keys (base64). Authorizes `Subscribe`, SQL, YARA, silences, grants, and revocations. |

### 1.2 `[known_neighbors]`, `[mesh]`, `[whisper]` & `[heartbeat]`

| Section & Key | Type | Default | Description |
|---|---|---|---|
| `known_neighbors.path` | `PathBuf` | `"/var/lib/bowery/known_neighbors.json"` | Persistent `0600` peer SPKI pin store. |
| `known_neighbors.enrollment` | `"tofu" \| "grant"` | `"tofu"` | Peer admission policy. Always switch production clusters to `"grant"`. |
| `known_neighbors.grant_path` | `Option<PathBuf>` | `None` | Path to this node's base64 `MembershipGrant` (`MeshPeer`), gossiped to neighbors. Required under `"grant"`. |
| `known_neighbors.bootstrap_window` | `Duration` | `"2h"` | Window after first pin during which `"tofu"` auto-pins discovered peers (persisted across restarts). |
| `known_neighbors.max_pinned_peers` | `usize` | `1024` | Hard cap on pinned peers (anti-flood defense). |
| `known_neighbors.revocations_path` | `PathBuf` | `"/var/lib/bowery/revocations.b64"` | Append-only base64 operator-signed revocations (re-verified against `[operators]` on every load). |
| `mesh.listen_addr` | `SocketAddr` | `"0.0.0.0:9901"` | UDP bind socket for `chitchat` gossip discovery. |
| `mesh.advertise_addr` | `Option<SocketAddr>` | `None` (`listen_addr`) | Routable gossip UDP address advertised to peers (set to `100.x.y.z:9901` on Tailscale). |
| `mesh.seeds` | `Vec<String>` | `[]` | Initial seed peer `host:port` list (`9901`). |
| `mesh.cluster_id` | `Option<String>` | `None` (`"bowery"`) | Cluster partition tag; mismatched peers ignore each other, and grants/silences/revocations bind to it. |
| `whisper.bind_addr` | `SocketAddr` | `"0.0.0.0:9902"` | QUIC mTLS server UDP bind address. |
| `whisper.advertise_addr` | `Option<SocketAddr>` | `None` (`bind_addr`) | Routable QUIC dial address advertised in gossip KV `"whisper_addr"`. |
| `heartbeat.interval` | `Duration` | `"30s"` | Cadence of QUIC unidirectional heartbeat sweeps across pinned neighbors. |

### 1.3 `[whisper.qa]`, `[whisper.corroboration]`, `[role]` & `[bloom]`

| Section & Key | Type | Default | Description |
|---|---|---|---|
| `whisper.qa.threshold` | `f32` | `0.6` | Pre-filter exec suspicion threshold triggering a Whisper Q&A prevalence round. |
| `whisper.qa.fanout` | `usize` | `5` | Maximum cosine-similar peers queried per round. |
| `whisper.qa.timeout` | `Duration` | `"5s"` | Per-peer bidirectional stream RPC deadline. |
| `whisper.qa.min_similarity` | `f32` | `0.0` | Minimum 32-D Achlioptas role-vector cosine similarity (`-1.0..=1.0`). |
| `whisper.qa.quorum` | `usize` | `2` | Comparable peers answering **never seen it** (`peers_unseen`) required to confirm an alert (`0` disables confirmation and re-enables Bloom dial-skipping). |
| `whisper.qa.max_concurrent_rounds` | `usize` | `4` | In-flight outbound Q&A round ceiling (excess shed). |
| `whisper.qa.min_baseline_binaries` | `u64` | `64` | Distinct observed binaries required before this node will vote `seen_count = 0` (below this, answers `Refused`). |
| `whisper.qa.min_baseline_age` | `Duration` | `"72h"` | Minimum baseline history age required before voting `seen_count = 0` (prevents newly booted hosts from rubber-stamping confirmations). |
| `whisper.corroboration.enabled` | `bool` | `true` | Enables cross-host corroboration rounds (`net.inbound_connect`, `file.access`). |
| `whisper.corroboration.timeout` | `Duration` | `"5s"` | Per-peer query deadline (after the internal `2s` `SETTLE` commit guard). |
| `whisper.corroboration.queue_capacity` | `usize` | `256` | Buffered claims between pipeline and round runner (sheds on overflow). |
| `whisper.corroboration.max_concurrent_rounds` | `usize` | `4` | Concurrent corroboration round ceiling. |
| `whisper.corroboration.dedup_window` | `Duration` | `"5m"` | Window suppressing duplicate `(kind, dedup_key)` rounds (collapses port scans to 1 query). |
| `whisper.corroboration.dedup_entries` | `usize` | `4096` | Max tracked deduplication keys. |
| `whisper.corroboration.half_window` | `Duration` | `"5m"` | Search window `ts ± half_window` sent to peers (clamped to `10m` total for `net.inbound_connect`). |
| `whisper.corroboration.suspicion` | `f32` | `0.85` | Alert score emitted when a peer denies an inbound connection attributed to its IP. |
| `whisper.corroboration.explained_suspicion` | `f32` | `0.15` | Downgraded score applied when peers corroborate a `file.access` finding inside the window. |
| `role.publish_interval` | `Duration` | `"60s"` | Cadence for recomputing and gossiping the 32-D Achlioptas `RoleVector`. |
| `bloom.publish_interval` | `Duration` | `"60s"` | Cadence for gossiping `BloomAdvert` of Tier-1 8-byte fingerprints. |
| `bloom.bit_count` | `usize` | `65536` | Bloom filter bit length (8 KiB; multiple of 8, max `2,097,152`). |
| `bloom.k` | `u8` | `6` | Double-hashing probe count per item (`1..=32`). |

### 1.4 `[baseline]`, `[eventlog]`, `[inbox]` & `[alerts]`

| Section & Key | Type | Default | Description |
|---|---|---|---|
| `baseline.path` | `PathBuf` | `"/var/lib/bowery/baseline.db"` | SQLite observation database (`":memory:"` supported for ephemeral tests). |
| `eventlog.enabled` | `bool` | `true` | Records all observed host events to `events.db` (if `false`, SQL views stay registered and return 0 rows). |
| `eventlog.path` | `PathBuf` | `"/var/lib/bowery/events.db"` | WAL SQLite event history (`0600`). |
| `eventlog.retention` | `Duration` | `"7d"` | Maximum event age (`"0s"` disables age pruning). |
| `eventlog.max_rows` | `u64` | `500000` | Hard row cap (~100 MB), pruned oldest-first by monotonic `seq`. |
| `eventlog.maintenance_interval` | `Duration` | `"5m"` | Retention prune and `PRAGMA wal_checkpoint(PASSIVE)` cadence. |
| `eventlog.queue_capacity` | `usize` | `4096` | Non-blocking writer channel depth (drops tracked in `bowery_eventlog_status.dropped`). |
| `inbox.capacity` | `usize` | `1024` | Max alerts retained in the in-memory operator ring buffer (FIFO eviction). |
| `inbox.retention` | `Duration` | `"72h"` | Per-alert TTL in the agent's in-memory delivery ring. |
| `alerts.threshold` | `f32` | `0.7` | Minimum suspicion (`0.0..=1.0`) required to emit an `Alert` into `AlertInbox`. |
| `alerts.silences_path` | `PathBuf` | `"/var/lib/bowery/silences.b64"` | Operator-signed `AlertSilence` store (re-verified on load). |

### 1.5 `[detection]` & `[monitor]`

| Section & Key | Type | Default | Description |
|---|---|---|---|
| `detection.uid_transitions` | `bool` | `true` | Detect real-UID `!= 0 → 0` transitions outside `PackagedIntact` `sudo`/`su`/`pkexec` helpers. |
| `detection.discovery_bursts` | `bool` | `true` | Detect rapid invocation of distinct recon commands under a single parent PID. |
| `detection.discovery_window` | `Duration` | `"1m"` | Sliding window per parent PID for recon burst tracking. |
| `detection.discovery_threshold` | `usize` | `5` | Distinct recon command count triggering `discovery.recon_burst`. |
| `detection.defense_tampering` | `bool` | `true` | Detect wholesale firewall flushes, security service stops, and SELinux/AppArmor disablement. |
| `detection.mass_writes` | `bool` | `true` | Detect ransomware extension sweeps and ransom-note directory fan-out. |
| `detection.mass_write_window` | `Duration` | `"1m"` | Tumbling window for mass-write evaluation. |
| `detection.mass_write_min_files` | `usize` | `50` | Distinct files required to evaluate novel-extension ratio (`>= 70%`). |
| `detection.mass_write_min_dirs` | `usize` | `5` | Distinct directories required to trigger `impact.mass_write_new_extension`. |
| `detection.beacons` | `bool` | `true` | Detect low-jitter periodic outbound callbacks (`CoV <= 0.15`, `>= 6` hits) to novel endpoints. |
| `detection.beacon_min_novelty_hours` | `u64` | `72` | Destination age ceiling (hours) beyond which periodic traffic is considered established infrastructure. |
| `detection.peer_liveness` | `bool` | `true` | Alert (`peer.silent`) when a pinned neighbor disappears while others remain up. |
| `detection.peer_grace` | `Duration` | `"5m"` | Grace period before a silent peer raises `peer.silent` (absorbs reboots/upgrades). |
| `detection.repeat_window` | `Duration` | `"1h"` | Window folding identical `(rule_id, path, exe)` file findings with occurrence counts (`"0s"` disables). |
| `monitor.file_rules` | `Vec<FileRule>` | `[]` | Custom `inotify` file watches: `{ id?, path, ops = ["modify","attrib","delete","move"], severity = "high" }`. |
| `monitor.process_rules` | `Vec<ProcessRule>` | `[]` | Custom exec rules (AND-matched): `{ id?, exe_prefix?, comm?, arg_substr?, severity = "high" }`. |

### 1.6 `[llm]`, `[yara]`, `[sql]` & `[response]`

| Section & Key | Type | Default | Description |
|---|---|---|---|
| `llm.invocation_threshold` | `f32` | `0.7` | Suspicion threshold above which episodes/file findings queue for LLM triage. |
| `llm.queue_capacity` | `usize` | `32` | Max pending LLM jobs before shedding. |
| `llm.request_deadline` | `Duration` | `"10s"` | Per-inference timeout. |
| `llm.llama_cpp.model_path` | `PathBuf` | *(required if block set)* | Path to local GGUF model (requires `--features llm-llama-cpp`). |
| `llm.llama_cpp.n_ctx` | `u32` | `4096` | Context window tokens. |
| `llm.llama_cpp.n_threads` | `i32` | `0` | CPU threads (`0` = `llama.cpp` auto-detect). |
| `llm.llama_cpp.n_gpu_layers` | `u32` | `0` | GPU offload layers (`0` = pure CPU). |
| `llm.llama_cpp.max_tokens` | `usize` | `256` | Max generated completion tokens. |
| `llm.llama_cpp.temperature` | `f32` | `0.2` | Sampling temperature. |
| `yara.path` | `PathBuf` | `"/var/lib/bowery/yara"` | Content-addressed `0600` store for operator-pushed `.yar` rules. |
| `yara.max_rules` | `usize` | `256` | Max stored rules (refuses pushes past cap rather than silently evicting). |
| `yara.max_rule_bytes` | `usize` | `49152` (48 KiB) | Max `.yar` payload size (fits inside 64 KiB QUIC envelope). |
| `yara.max_ttl` | `u32` | `8` | Hard ceiling on `--fanout` hop budget. |
| `yara.max_concurrent_scans` | `usize` | `2` | Max concurrent blocking-pool YARA scans. |
| `yara.max_file_bytes` | `u64` | `67108864` (64 MiB) | Per-file scan ceiling (oversized files skipped and listed in `errors`). |
| `yara.max_files_per_scan` | `usize` | `20000` | Max visited files per target path. |
| `yara.max_depth` | `usize` | `16` | Max directory traversal depth. |
| `sql.expose_cmdline` | `bool` | `false` | Populate `processes.cmdline` (off by default so fan-out does not leak CLI tokens/secrets). |
| `sql.max_concurrent_queries` | `usize` | `4` | Max simultaneous in-memory SQLite query evaluations per agent. |
| `sql.max_timeout` | `Duration` | `"30s"` | Hard wall-clock ceiling clamping operator `--timeout`. |
| `response.mode` | `"off" \| "dry-run" \| "enforce"` | `"off"` | Master arming switch (`dry-run` logs `would_execute` without touching processes). |
| `response.engine` | `"noop" \| "process-kill" \| "bpf-lsm"` | `"noop"` | Enforcement mechanism (`process-kill` = race-free `pidfd` `SIGKILL`; `bpf-lsm` = `bprm_check_security`). |
| `response.policy_path` | `Option<PathBuf>` | `None` (deny-all) | Path to `/etc/bowery/response-policy.toml`. |
| `response.audit_log_path` | `Option<PathBuf>` | `None` | Path to Ed25519 hash-chained `AuditEnvelope` v2 JSONL log (`/var/log/bowery/audit.jsonl`). |

### 1.7 `[honeytokens]`

| Section & Key | Type | Default | Description |
|---|---|---|---|
| `honeytokens.enabled` | `bool` | `false` | Deploy decoy lures and activate 5-encoding DFA + kernel/inotify tripwires. |
| `honeytokens.seed_path` | `PathBuf` | `"/var/lib/bowery/honeytoken.seed"` | `0600` 256-bit `HostSeed` (derived offline from `OrgMasterSeed`, or auto-generated). |
| `honeytokens.lures_dir` | `PathBuf` | `"/var/opt/runtime"` | Inconspicuous FHS base directory for preset decoys (avoid `"bowery"` / `"honeytoken"` in path!). |
| `honeytokens.preset` | `Option<String>` | `None` (`"breadcrumb"`) | Built-in lure bundle: `"breadcrumb"`, `"workstation"`, or `"server"`. |
| `honeytokens.response` | `String` | `"poison-and-alert"` | Containment mode: `"poison-and-alert"`, `"poison-and-kill"`, or `"deny-and-kill"`. |
| `honeytokens.rotation_interval` | `Duration` | `"24h"` | Scheduled epoch rotation cadence (±10% deterministic per-host jitter). |
| `honeytokens.rotation_grace` | `Duration` | `"2h"` | Retains `epoch - 1` tokens in the 5-encoding DFA after scheduled rotation. |
| `honeytokens.burned_retention` | `Duration` | `"24h"` | Retains tripped tokens in the DFA after hit-triggered rotation. |
| `honeytokens.rotate_on_hit` | `bool` | `true` | Immediately advance tripped lure to `epoch + 1`. |
| `honeytokens.canary_listen_addr` | `Option<SocketAddr>` | `None` | Loopback-only (`127.0.0.1:<port>` or `[::1]:<port>`) HTTP `401` transcript-poisoning canary listener. |
| `honeytokens.env_hint` | `Option<String>` | `None` (`"prod-core"`) | Realistic environment label embedded inside rendered decoys. |
| `honeytokens.lures` | `Vec<LureConfig>` | `[]` | Custom placements: `{ id, path, template, mode = 0o644, env_hint? }`. |
| `honeytokens.peers` | `Vec<PeerConfig>` | `[]` | Peer replay watchlists (`honeytoken.fleet_replay`): `{ fingerprint_hex, seed_path, preset?, lure_ids?, max_epoch = 8 }`. |

### 1.8 `[edge]` & `[bridge]` (Mutually Exclusive)

| Section & Key | Type | Default | Description |
|---|---|---|---|
| `edge.enabled` | `bool` | `false` | Enables client-only QUIC diode mode (disables UDP/9901 gossip and UDP/9902 listener). |
| `edge.dropbox_addr` | `Option<SocketAddr>` | `None` *(req)* | `bowery-dropbox` `host:port` (typically `<ip>:443`). |
| `edge.dropbox_fp` | `Option<String>` | `None` *(req)* | 64-hex Ed25519 fingerprint of `bowery-dropbox`. |
| `edge.dropbox_pubkey_b64` | `Option<String>` | `None` *(req)* | Base64 Ed25519 public key of `bowery-dropbox`. |
| `edge.grant_path` | `Option<PathBuf>` | `None` *(req)* | Path to operator-signed `GrantRole::EdgeIngress` grant (`--role edge`). |
| `edge.bridge_fp` | `Option<String>` | `None` *(req)* | 64-hex Ed25519 fingerprint of target internal `[bridge]` agent. |
| `edge.bridge_seal_pubkey_b64` | `Option<String>` | `None` *(req)* | Base64 static X25519 `SealPublicKey` of the internal bridge. |
| `edge.sni` | `String` | `"bowery.local"` | TLS SNI sent on outbound `UDP/443` `h3` QUIC connections. |
| `edge.flush_interval` | `Duration` | `"250ms"` | Micro-batch linger ceiling for routine events (alerts & urgent events flush in `0ms`). |
| `edge.max_batch_events` | `usize` | `64` | Max events per `EdgeBatch` (`1..=256`). |
| `edge.queue_capacity` | `usize` | `4096` | Local streamer event buffer before drop accounting. |
| `edge.stream_kinds` | `Vec<String>` | `["exec","connect","file_access","file_change","module_load","ptrace"]` | Event kinds mirrored off-host to the bridge's `bowery_edge_events` SQLite store. |
| `edge.allow_reverse_sql` | `bool` | `false` | Opt-in to single-target operator reverse SQL (`--via`, grants `2` inbound uni stream credits). |
| `bridge.enabled` | `bool` | `false` | Enables outbound DMZ puller, SQLite mirroring, and zero-byte-back proxy whisper Q&A. |
| `bridge.dropbox_addr` | `Option<SocketAddr>` | `None` *(req)* | `bowery-dropbox` `host:port`. |
| `bridge.dropbox_fp` | `Option<String>` | `None` *(req)* | 64-hex fingerprint of `bowery-dropbox`. |
| `bridge.dropbox_pubkey_b64` | `Option<String>` | `None` *(req)* | Base64 Ed25519 public key of `bowery-dropbox`. |
| `bridge.seal_key_path` | `PathBuf` | `"/var/lib/bowery/bridge-seal.key"` | `0600` X25519 `SealKey` file generated by `bowery key generate-seal`. |
| `bridge.edge_logs_dir` | `PathBuf` | `"/var/lib/bowery/edge-logs"` | Directory storing per-edge `<edge_fp>.db` SQLite mirrors (`bowery_edge_events`). |
| `bridge.poll_interval` | `Duration` | `"500ms"` | Outbound cursor drain polling cadence (min `25ms`). |
| `bridge.drain_batch_size` | `u32` | `128` | Max items requested per drain RPC. |
| `bridge.per_edge_inbox_capacity` | `usize` | `1024` | Dedicated alert ring capacity per edge sender. |
| `bridge.edge_pubkeys_b64` | `Vec<String>` | `[]` | Optional explicit edge Ed25519 pubkey allowlist supplementing `EdgeIngress` grants. |

---

## 2. DMZ Broker Configuration (`/etc/bowery/dropbox.toml`)

| Key | Type | Default | Description |
|---|---|---|---|
| `identity_path` | `PathBuf` | `"/var/lib/bowery-dropbox/identity.key"` | Broker Ed25519 identity key (`0600`). |
| `bind_addr` | `SocketAddr` | `"0.0.0.0:443"` | QUIC UDP listener socket (`h3` + `bowery/1` ALPN, zero bidi stream credit). |
| `cluster_id` | `String` | `"bowery"` | Cluster tag required on incoming `EdgeIngress` certificate grants and revocations. |
| `revocations_path` | `PathBuf` | `"/var/lib/bowery-dropbox/revocations.b64"` | Persistent `0600` revocation store (`BRVK` instant QUIC disconnect on match). |
| `operators_pubkeys_b64` | `Vec<String>` | `[]` | Operator Ed25519 pubkeys authorizing `EdgeIngress` grants, `RevokePush`, rescue drains, and `--via` SQL. |
| `bridges_pubkeys_b64` | `Vec<String>` | `[]` | Internal bridge Ed25519 pubkeys permitted to drain items addressed to their fingerprint. |
| `per_sender_max_items` | `usize` | `2048` | Isolated ring item cap per edge sender. |
| `per_sender_max_bytes` | `usize` | `16777216` (16 MiB) | Isolated ring byte cap per edge sender. |
| `max_tracked_senders` | `usize` | `1024` | Max distinct edge sender rings held in RAM. |
| `edge_rate_per_sec` | `f64` | `8.0` | Per-sender ingress token-bucket refill rate (pushes/sec). |
| `edge_burst` | `f64` | `32.0` | Per-sender ingress token-bucket burst capacity. |
| `reverse_sql_max_timeout` | `Duration` | `"30s"` | Ceiling applied to single-target `--via` reverse SQL queries. |
| `reverse_sql_max_chunks` | `usize` | `512` | Max `OperatorResult` chunks relayed per reverse SQL query. |

---

## 3. Operator Workstation Files (`~/.bowery/`)

### 3.1 Email Digest & VirusTotal Config (`~/.bowery/notify.toml`)

```toml
[email]
to            = ["secops@example.com"]
from          = "bowery-alerts@example.com"
smtp_host     = "smtp.gmail.com"
smtp_port     = 587
starttls      = true
username      = "bowery-alerts@example.com"
password_file = "/home/operator/.bowery/smtp.pass"   # mode 0600, contains password only

[filter]
min_suspicion  = 0.9
confirmed_only = false

[virustotal]
enabled              = false
api_key_file         = "/home/operator/.bowery/virustotal.key"   # mode 0600
suppress_known_clean = true
max_lookups          = 20
cache_file           = "/home/operator/.bowery/vt-cache.json"
```

### 3.2 Peer Manifest (`~/.bowery/peers.toml`)

Managed via `bowery peers add / remove / list / check`:

```toml
[[peers]]
name       = "otter1"
fp         = "25781c94907396bd..."
pubkey_b64 = "base64-ed25519-verifying-key..."
addr       = "100.64.0.10:9902"
```
