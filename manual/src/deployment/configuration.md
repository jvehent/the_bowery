# Chapter 12: Configuration Reference & Production Profiles

Every TOML file in The Bowery enforces strict schema validation (`#[serde(deny_unknown_fields)]`): **if you misspell a key name, the daemon refuses to start and names the typo immediately** rather than silently ignoring your setting. In addition, `bowery-agent` opens `/etc/bowery/agent.toml` with `O_NOFOLLOW` (refusing symlinks) and automatically tightens loose file permissions to `0600` (`root:root`) so local unprivileged users cannot read your watch rules or honeytoken paths.

This chapter begins with **four complete, copy-pasteable production profiles** for the most common deployment roles, followed by a complete key-by-key lookup dictionary for every configuration file in the ecosystem.

---

## 1. Ready-to-Use Configuration Profiles

### Profile A: Standard Production Mesh Server (`/etc/bowery/agent.toml`)

Use this clean, low-footprint configuration (~25 MiB RAM, zero C++ dependencies) for Linux servers connected over a private VPC, WireGuard mesh, or Tailscale tailnet:

```toml
# /etc/bowery/agent.toml (mode 0600, root:root)

[identity]
path = "/var/lib/bowery/identity.key"

[mesh]
listen_addr    = "0.0.0.0:9901"          # Bind wildcard so boot order never fails
advertise_addr = "100.64.0.12:9901"      # THIS server's routable Tailscale/LAN IP
cluster_id     = "prod-eu"
seeds          = ["100.64.0.10:9901", "100.64.0.11:9901"]

[whisper]
bind_addr      = "0.0.0.0:9902"
advertise_addr = "100.64.0.12:9902"

[known_neighbors]
path       = "/var/lib/bowery/known_neighbors.json"
enrollment = "grant"
grant_path = "/var/lib/bowery/grant.b64"

[operators]
pubkeys_b64 = [
    "<ALICE_ML_DSA_65_PUBKEY_B64>",   # alice@secops laptop
]

[eventlog]
enabled   = true
path      = "/var/lib/bowery/events.db"
retention = "7d"
max_rows  = 500000                       # Lower to 100000 on microSD Raspberry Pis
```

### Profile B: High-Security Server With Honeytokens, Qwen3 LLM & Dry-Run Response

Layer deceptive credential tripwires, on-host `Qwen3-0.6B` verdict explanations, custom file monitoring, and `"dry-run"` response auditing onto a critical production or developer workstation host:

```toml
# Append onto Profile A in /etc/bowery/agent.toml:

[honeytokens]
enabled            = true
seed_path          = "/var/lib/bowery/honeytoken.seed"
lures_dir          = "/var/opt/runtime"
preset             = "server"
response           = "poison-and-alert"  # Or "deny-and-kill" on BPF-LSM kernels
rotation_interval  = "24h"
rotation_grace     = "2h"
burned_retention   = "24h"
rotate_on_hit      = true
env_hint           = "prod-eu-core"
canary_listen_addr = "127.0.0.1:15432"

[[honeytokens.lures]]
id       = "api-repo-dotenv"
path     = "/opt/billing-service/.00-deploy.env"
template = "dot-env"
mode     = 0o644

[llm]
invocation_threshold = 0.7
queue_capacity       = 32
request_deadline     = "10s"

[llm.llama_cpp]
model_path  = "/var/lib/bowery/models/Qwen3-0.6B-Q4_K_M.gguf"
n_ctx       = 4096
max_tokens  = 256
temperature = 0.2

[[monitor.file_rules]]
id       = "billing-tls-key"
path     = "/etc/billing/tls.pem"
ops      = ["modify", "attrib", "delete", "move"]
severity = "high"

[response]
mode           = "dry-run"               # Logs `would_execute` without killing anything yet
engine         = "process-kill"
policy_path    = "/etc/bowery/response-policy.toml"
audit_log_path = "/var/log/bowery/audit.jsonl"
```

### Profile C: Untrusted Public Edge + DMZ Dropbox + Internal Bridge Trio

Use these three paired files to monitor an internet-exposed bastion or honeypot across a one-way `UDP/443` QUIC diode:

```toml
# 1. ON ISOLATED DMZ VM (/etc/bowery/dropbox.toml) — NO Tailscale, NO outbound firewall rules!
identity_path           = "/var/lib/bowery-dropbox/identity.key"
bind_addr               = "0.0.0.0:443"
cluster_id              = "prod-eu"
revocations_path        = "/var/lib/bowery-dropbox/revocations.b64"
operators_pubkeys_b64   = ["<OPERATOR_ML_DSA_65_PUBKEY_B64>"]
bridges_pubkeys_b64     = ["<INTERNAL_BRIDGE_ML_DSA_65_PUBKEY_B64>"]
per_sender_max_items    = 2048
per_sender_max_bytes    = 16777216
edge_rate_per_sec       = 8.0
edge_burst              = 32.0
reverse_sql_max_timeout = "30s"
```

```toml
# 2. ON UNTRUSTED PUBLIC EDGE HOST (/etc/bowery/agent.toml)
[operators]
pubkeys_b64 = ["<OPERATOR_ML_DSA_65_PUBKEY_B64>"]

[honeytokens]
enabled   = true
lures_dir = "/var/opt/runtime"
preset    = "server"
response  = "poison-and-alert"

[edge]
enabled                = true
dropbox_addr           = "203.0.113.10:443"
dropbox_fp             = "<DROPBOX_64_HEX_FP>"
dropbox_pubkey_b64     = "<DROPBOX_ML_DSA_65_PUBKEY_B64>"
grant_path             = "/etc/bowery/edge-grant.b64"     # Minted with `bowery trust grant --role edge`
bridge_fp              = "<BRIDGE_64_HEX_FP>"
bridge_seal_pubkey_b64 = "<BRIDGE_ML_KEM_768_SEAL_PUBKEY_B64>" # Printed by `bowery key seal-info`
sni                    = "telemetry.example.com"
flush_interval         = "250ms"
allow_reverse_sql      = true                              # Set false for strict 0-inbound-stream mode
```

```toml
# 3. ON INTERNAL BRIDGE SERVER (append onto Profile A in /etc/bowery/agent.toml)
[bridge]
enabled            = true
dropbox_addr       = "203.0.113.10:443"
dropbox_fp         = "<DROPBOX_64_HEX_FP>"
dropbox_pubkey_b64 = "<DROPBOX_ML_DSA_65_PUBKEY_B64>"
seal_key_path      = "/var/lib/bowery/bridge-seal.key"
edge_logs_dir      = "/var/lib/bowery/edge-logs"
poll_interval      = "500ms"
```

### Profile D: Operator Always-On Digest & VirusTotal Config (`~/.bowery/notify.toml`)

Pair with `deploy/notify/bowery-notify.timer` on a jumpbox or home server you control (never on monitored targets):

```toml
# ~/.bowery/notify.toml (mode 0600)
[email]
to            = ["oncall@example.com"]
from          = "bowery-watch@example.com"
smtp_host     = "smtp.gmail.com"
smtp_port     = 587
starttls      = true
username      = "bowery-watch@example.com"
password_file = "/home/julien/.bowery/gmail-app.pass"   # mode 0600, raw app password only

[filter]
min_suspicion  = 0.85
confirmed_only = false

[virustotal]
enabled              = true
api_key_file         = "/home/julien/.bowery/virustotal.key"   # mode 0600
suppress_known_clean = true   # Fails OPEN on API outage, quota limit, or unknown hash!
max_lookups          = 15
cache_file           = "/home/julien/.bowery/vt-cache.json"
```

---

## 2. Complete Key-by-Key Dictionary (`/etc/bowery/agent.toml`)

Duration strings accept `ms`, `s`, `m`, `h`, and `d` suffixes (for example, `"250ms"`, `"30s"`, `"72h"`, `"7d"`).

### Identity, Mesh Discovery & Operators

| Key | Type | Default | What It Controls |
|---|---|---|---|
| `identity.path` | `Path` | `"/var/lib/bowery/identity.key"` | Mode-`0600` ML-DSA-65 identity key (auto-created on first boot). |
| `operators.pubkeys_b64` | `Vec<String>` | `[]` | Base64 ML-DSA-65 public keys trusted to query, silence, grant, and revoke. |
| `known_neighbors.path` | `Path` | `"/var/lib/bowery/known_neighbors.json"` | Persistent `0600` pinned-neighbor store. |
| `known_neighbors.enrollment` | `"tofu" \| "grant"` | `"tofu"` | Peer admission rule (`"grant"` requires operator-signed `MembershipGrant`). |
| `known_neighbors.grant_path` | `Path?` | `None` | This node's base64 `--role mesh` grant file, gossiped to neighbors. |
| `known_neighbors.bootstrap_window` | `Duration` | `"2h"` | Initial window during which `"tofu"` auto-pins discovered peers. |
| `known_neighbors.max_pinned_peers` | `usize` | `1024` | Hard cap on pinned peers (defends against UDP gossip floods). |
| `known_neighbors.revocations_path` | `Path` | `"/var/lib/bowery/revocations.b64"` | Signed peer revocations (re-verified against `[operators]` on boot). |
| `mesh.listen_addr` | `SocketAddr` | `"0.0.0.0:9901"` | UDP bind address for `chitchat` gossip. |
| `mesh.advertise_addr` | `SocketAddr?` | `listen_addr` | Routable UDP address peers should dial for gossip. |
| `mesh.seeds` | `Vec<String>` | `[]` | `host:9901` bootstrap seed peers. |
| `mesh.cluster_id` | `String?` | `"bowery"` | Cluster tag isolating gossip, grants, silences, and revocations. |
| `whisper.bind_addr` | `SocketAddr` | `"0.0.0.0:9902"` | QUIC TLS 1.3 UDP server bind address. |
| `whisper.advertise_addr` | `SocketAddr?` | `bind_addr` | Routable QUIC address advertised in gossip (`whisper_addr`). |
| `heartbeat.interval` | `Duration` | `"30s"` | Interval between QUIC liveness sweeps to pinned peers. |
| `role.publish_interval` | `Duration` | `"60s"` | Interval for recomputing & gossiping the 32-D Achlioptas `RoleVector`. |
| `bloom.publish_interval` | `Duration` | `"60s"` | Interval for gossiping 8-byte Tier-1 `BloomAdvert` summaries. |
| `bloom.bit_count` / `bloom.k` | `usize` / `u8` | `65536` / `6` | Bloom filter bit size (8 KiB) and double-hash probe count (`1..=32`). |

### Whisper Q&A & Cross-Host Corroboration

| Key | Type | Default | What It Controls |
|---|---|---|---|
| `whisper.qa.threshold` | `f32` | `0.6` | Local exec suspicion score that triggers a Whisper Q&A round. |
| `whisper.qa.fanout` | `usize` | `5` | Max cosine-similar peers queried per round. |
| `whisper.qa.timeout` | `Duration` | `"5s"` | Per-peer bidirectional QUIC RPC deadline. |
| `whisper.qa.min_similarity` | `f32` | `0.0` | Minimum role-vector cosine similarity (`-1.0..=1.0`). |
| `whisper.qa.quorum` | `usize` | `2` | Comparable `peers_unseen` votes required to confirm (`0` disables). |
| `whisper.qa.max_concurrent_rounds` | `usize` | `4` | Max simultaneous outbound Q&A rounds (excess shed). |
| `whisper.qa.min_baseline_binaries` | `u64` | `64` | Distinct binaries required before answering `"never seen"` (else `Refused`). |
| `whisper.qa.min_baseline_age` | `Duration` | `"72h"` | Baseline age required before answering `"never seen"` (else `Refused`). |
| `whisper.corroboration.enabled` | `bool` | `true` | Enables `net.inbound_connect` and `file.access` cross-host rounds. |
| `whisper.corroboration.timeout` | `Duration` | `"5s"` | Per-peer deadline (runs after the `2s` `SETTLE` SQLite commit guard). |
| `whisper.corroboration.half_window` | `Duration` | `"5m"` | Time window `ts ± half_window` searched on the responder (`<= 10m` total). |
| `whisper.corroboration.dedup_window` | `Duration` | `"5m"` | Dedup cache TTL (`dedup_entries = 4096`) collapsing repeated scans. |
| `whisper.corroboration.queue_capacity` | `usize` | `256` | Buffered claims before shedding (`max_concurrent_rounds = 4`). |
| `whisper.corroboration.suspicion` | `f32` | `0.85` | Alert suspicion raised when a peer denies an inbound TCP connection. |
| `whisper.corroboration.explained_suspicion` | `f32` | `0.15` | Downgraded suspicion when neighbors corroborate a `file.access` touch. |

### Storage, Alerts, Detections & Custom Monitors

| Key | Type | Default | What It Controls |
|---|---|---|---|
| `baseline.path` | `Path` | `"/var/lib/bowery/baseline.db"` | SQLite binary/destination baseline (`":memory:"` allowed for tests). |
| `eventlog.enabled` / `path` | `bool` / `Path` | `true` / `".../events.db"` | Bounded append-only WAL SQLite history backing `bowery_events`. |
| `eventlog.retention` / `max_rows` | `Duration` / `u64` | `"7d"` / `500000` | Dual age + row pruning bounds (`maintenance_interval = "5m"`, `queue_capacity = 4096`). |
| `inbox.capacity` / `retention` | `usize` / `Duration` | `1024` / `"72h"` | In-memory alert delivery ring capacity and TTL. |
| `alerts.threshold` | `f32` | `0.7` | Suspicion cutoff (`0.0..=1.0`) for emitting alerts into `AlertInbox`. |
| `alerts.silences_path` | `Path` | `"/var/lib/bowery/silences.b64"` | Persistent operator-signed `AlertSilence` file. |
| `detection.uid_transitions` | `bool` | `true` | Alert on real-UID `!= 0 → 0` transitions outside `PackagedIntact` `sudo`/`su`/`pkexec`. |
| `detection.discovery_bursts` | `bool` | `true` | Alert on `>= discovery_threshold` (`5`) distinct recon commands in `discovery_window` (`"1m"`). |
| `detection.defense_tampering` | `bool` | `true` | Alert on firewall flushes, security service stops, and MAC disablement. |
| `detection.mass_writes` | `bool` | `true` | Ransomware sweep detector (`mass_write_window = "1m"`, `min_files = 50`, `min_dirs = 5`). |
| `detection.beacons` | `bool` | `true` | Low-jitter C2 callback detector (`beacon_min_novelty_hours = 72`). |
| `detection.peer_liveness` | `bool` | `true` | Alert (`peer.silent`) when a neighbor stops gossiping past `peer_grace` (`"5m"`). |
| `detection.repeat_window` | `Duration` | `"1h"` | Fold identical `(rule, path, exe)` file hits with repeat counts (`"0s"` disables). |
| `monitor.file_rules` | `Vec<Table>` | `[]` | `[[monitor.file_rules]]`: `id?`, `path`, `ops` (`modify/attrib/delete/move`), `severity` (`high`). |
| `monitor.process_rules` | `Vec<Table>` | `[]` | `[[monitor.process_rules]]`: `id?`, `exe_prefix?`, `comm?`, `arg_substr?`, `severity` (`high`). |

### Honeytokens, Edge Diode, Bridge, SQL, LLM, YARA & Response

| Key | Type | Default | What It Controls |
|---|---|---|---|
| `honeytokens.enabled` | `bool` | `false` | Activate decoy credential deployment + 5-encoding DFA + tripwires. |
| `honeytokens.seed_path` / `lures_dir` | `Path` | `".../honeytoken.seed"` / `"/var/opt/runtime"` | `0600` `HostSeed` and neutral FHS directory for preset lures. |
| `honeytokens.preset` | `String?` | `"breadcrumb"` | `"breadcrumb"`, `"workstation"`, or `"server"`. |
| `honeytokens.response` | `String` | `"poison-and-alert"` | `"poison-and-alert"`, `"poison-and-kill"`, or `"deny-and-kill"`. |
| `honeytokens.rotation_interval` | `Duration` | `"24h"` | Scheduled rotation cadence (`rotation_grace = "2h"`, `burned_retention = "24h"`, `rotate_on_hit = true`). |
| `honeytokens.canary_listen_addr` | `SocketAddr?` | `None` | Loopback-only (`127.0.0.1:<port>`) HTTP `401` transcript-poisoning canary. |
| `honeytokens.lures` / `peers` | `Vec<Table>` | `[]` | Custom `[[honeytokens.lures]]` and cross-host replay `[[honeytokens.peers]]` (`max_epoch = 8`). |
| `edge.enabled` | `bool` | `false` | Client-only QUIC `UDP/443` diode mode (`dropbox_addr`, `dropbox_fp`, `dropbox_pubkey_b64`, `grant_path`, `bridge_fp`, `bridge_seal_pubkey_b64`). |
| `edge.sni` / `flush_interval` | `String` / `Duration` | `"bowery.local"` / `"250ms"` | Outbound TLS SNI and micro-batch ceiling (`max_batch_events = 64`, `queue_capacity = 4096`). |
| `edge.stream_kinds` | `Vec<String>` | `["exec","connect","file_access","file_change","module_load","ptrace"]` | High-signal event kinds mirrored off-host to the bridge. |
| `edge.allow_reverse_sql` | `bool` | `false` | Permit single-target `--via` reverse SQL (`0` stream credit when `false`). |
| `bridge.enabled` | `bool` | `false` | Internal DMZ puller (`dropbox_addr`, `dropbox_fp`, `dropbox_pubkey_b64`, `seal_key_path`, `edge_logs_dir`, `poll_interval = "500ms"`, `drain_batch_size = 128`, `per_edge_inbox_capacity = 1024`). |
| `sql.expose_cmdline` | `bool` | `false` | Populate `processes.cmdline` (`false` prevents fan-out credential leaks; `max_concurrent_queries = 4`, `max_timeout = "30s"`). |
| `llm.invocation_threshold` | `f32` | `0.7` | Local LLM cutoff (`queue_capacity = 32`, `request_deadline = "10s"`, plus `[llm.llama_cpp]` block). |
| `yara.path` / `max_rules` | `Path` / `usize` | `".../yara"` / `256` | YARA rule store (`max_rule_bytes = 49152`, `max_ttl = 8`, `max_concurrent_scans = 2`, `max_file_bytes = 64MiB`, `max_files_per_scan = 20000`, `max_depth = 16`). |
| `response.mode` / `engine` | `String` | `"off"` / `"noop"` | `"off" \| "dry-run" \| "enforce"` and `"noop" \| "process-kill" \| "bpf-lsm"` (`policy_path`, `audit_log_path`). |
