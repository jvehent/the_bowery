# Native SQL Surface & Curated Hunts

Every `bowery-agent` embeds a pure-Rust, zero-daemon SQL query engine (`crates/bowery-sql` + `crates/bowery-tables`, powered by `rusqlite`) exposing **30 tables and views** (17 Bowery-internal tables + 13 live Linux `/proc`/`/sys`/`/etc` tables) plus **7 scalar file-inspection functions**, queryable per host or across the entire mesh in one signed `--fanout` command.

---

## 1. Security Authorizer, Resource Caps & Fan-Out Delegation

Because the SQL engine is network-reachable by anyone holding an authorized operator key, `bowery-sql` enforces strict sandboxing on every query:

- **`SELECT`-Only SQLite Authorizer (`set_authorizer`)**: Permits only `SELECT`, `READ`, and whitelisted pure functions. Any `INSERT`, `UPDATE`, `DELETE`, `ATTACH`, `DETACH`, `PRAGMA` (including `pragma_table_info`), or DDL statement is rejected inside SQLite compile phase with `"sqlite error: not authorized"`.
- **Wall-Clock Cancellation & Concurrency Cap**: Bounded by `[sql] max_concurrent_queries = 4` and clamped to `min(request_timeout, max_timeout = 30s)`, enforced via SQLite's VM instruction progress handler so a cartesian self-join aborts mid-step on deadline.
- **Per-Cell & Chunk Framing Caps**: Individual cells larger than `MAX_CELL_BYTES = 16 KiB` are truncated safely, and rows stream back in `256`-row `SqlChunk` envelopes.
- **End-to-End Signed `--fanout` Delegation**:
  - When `--fanout` is set, the CLI signs an `OperatorAuthorization` (`bowery/operator-authorization/v1`) binding `operator_fp`, `ts_unix_ms` (5m skew cap), `request_id`, and `SHA-256(SqlQuery)`.
  - The dialed **relay** agent verifies the authorization, checks its per-operator fan-out rate limit (`0.2/s`, burst `6.0`), and forwards the request to its pinned `KnownNeighbors`.
  - Every **peer** independently verifies the operator's signature against its own `[operators] pubkeys_b64` and **seals its `SqlChunk` envelopes directly for `operator_fp`**. A compromised relay can drop chunks, **never** forge rows or query peers that do not trust that operator.
  - Output automatically prepends `_agent_name` (resolved from `~/.bowery/peers.toml`, or `?` if unnamed) and `_agent_fp`.

---

## 2. Complete Schema Reference (30 Tables & Views)

*(Cross-checked continuously in CI between `bowery_cli::catalog::TABLES` and a live `bowery-agent` registry in both directions.)*

### 2.1 Bowery Internal Telemetry, Mesh & Deception Views (17 Tables)

| Table Name | Columns | Description |
|---|---|---|
| **`bowery_events`** | `seq, ts_unix_ms, kind, pid, ppid, uid, comm, exe_path, args, exit_code, net_family, dst_addr, dst_port, local_port, local_addr, direction, path, file_op, open_flags` | Append-only local event log (`events.db`, `ATTACH`ed read-only). `kind` ∈ `{exec, exit, connect, file_open, file_change, file_access, module_load, ptrace}`. |
| **`bowery_edge_events`** | `edge_fp, seq, ts_unix_ms, kind, pid, ppid, uid, comm, exe_path, args, exit_code, net_family, dst_addr, dst_port, local_port, local_addr, direction, path, file_op, open_flags` | Off-host mirrored events pulled from untrusted `[edge]` nodes by a `[bridge]` agent (up to 10,000 newest rows per `<edge_fp>.db`; survives edge destruction/revocation). |
| **`bowery_alerts`** | `originator_fp_hex, episode_id, rule_id, exe_sha256_hex, exe_path, suspicion, rationale, ts_unix_ms, backend, confirmed, peers_asked, peers_unseen, peers_seen, peers_refused, peers_incomparable, peers_familiar, model_explanation` | Live 72h agent alert inbox (including partitioned `edge_rings` on `[bridge]` hosts). |
| **`bowery_honeytokens`** | `lure_id, template, path, epoch, token_blind_hash, response_mode, kernel_lsm, canary_addr, rotated_unix_ms, next_rotation_unix_ms, hits, last_hit_unix_ms, status` | Deployed decoy lures, rotation epoch, blinded token hash (**never** raw secrets), containment mode, and hit counters. |
| **`bowery_baseline_binaries`** | `sha256_hex, first_seen_unix, last_seen_unix, seen_count, exe_path, size_bytes, pkg, platform` | Every binary hash executed on this host with sighting counts and package/platform descriptors. |
| **`bowery_net_destinations`** | `dst_key, addr, port, first_seen_unix, last_seen_unix, seen_count` | Aggregated outbound destination baseline (enables fleet-wide C2 rarity queries). |
| **`bowery_detections`** | `rule_id, fired, fired_since_install, last_fired_unix_ms, since_unix_ms` | Every compiled rule ID (including zero-fire rows), current-process `fired` count, and durable `fired_since_install` total. |
| **`bowery_probe_status`** | `probe, watching, attached, emitted, parse_failed, kernel_drops, last_event_unix_ms, stopped_reason, object_path, object_sha256` | Per-probe eBPF self-attestation (`exec, exit, connect, file, module, ptrace, fork`) + loaded BPF ELF SHA-256. |
| **`bowery_eventlog_status`** | `recording, queryable, path, rows, oldest_ts_unix_ms, newest_ts_unix_ms, highest_seq, dropped, write_failed, last_error` | Event log coverage window, monotonic `highest_seq`, channel drops, and SQLite I/O health. |
| **`bowery_corroboration_status`** | `kind, raised, no_audience, deduped, shed, rounds, corroborated, denied, refused, no_reply, habitual` | Per-kind (`net.inbound_connect`, `file.access`) corroboration funnel and outcome counters. |
| **`bowery_mesh_peers`** | `fingerprint_hex, whisper_addr, agent_version, platform, comparable, pinned, has_role_vector, has_bloom_advert, grant_state` | Live `chitchat` gossip discovery view paired with pin state, architecture comparability, and `grant_state`. |
| **`bowery_peers`** | `fingerprint_hex` | Persistent `KnownNeighbors` pinned peer set. |
| **`bowery_revocations`** | `fingerprint_hex, issued_unix_ms, reason, operator_fp_hex` | Permanent operator-signed peer revocations active on this host. |
| **`bowery_silences`** | `id, rule_id, exe_sha256_hex, exe_path, host_fp_hex, weight, reason, operator_fp_hex, issued_unix_ms, expires_unix_ms, matched, last_matched_unix_ms` | Active operator-signed alert silences and how many alerts each has suppressed/damped (`matched`). |
| **`bowery_audit`** | `seq, ts_unix_ms, episode_id, action_id, outcome_kind` | Snapshot of `bowery-response` enforcement and `dry-run` (`would_execute`) records. |
| **`bowery_monitor_rules`** | `kind, rule_id, pattern, ops, severity` | Operator-configured `[monitor]` file watches and process rules. |
| **`bowery_yara_rules`** | `rule_id, bytes, received_unix, source_operator_fp, request_id` | Content-addressed YARA rule bundles stored on this agent. |

### 2.2 Live Host-State Tables (13 Tables, Materialized at Query Time)

| Table Name | Columns | Backing Source |
|---|---|---|
| **`processes`** | `pid, ppid, uid, gid, name, cmdline, exe_path, start_time_unix, state, threads, rss_bytes, vsize_bytes` | `/proc/<pid>/*` (`cmdline` populated only if `[sql] expose_cmdline = true`) |
| **`listening_ports`** | `protocol, family, address, port, uid, inode` | `/proc/net/{tcp,tcp6,udp,udp6}` |
| **`process_open_sockets`** | `pid, fd, family, protocol, local_address, local_port, remote_address, remote_port, state, inode` | `/proc/<pid>/fd` joined against `/proc/net/*` |
| **`crontab`** | `minute, hour, day_of_month, month, day_of_week, user, command, path` | `/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/crontabs/*` |
| **`systemd_units`** | `name, type, description, exec_start, path` | `/etc/systemd/system`, `/lib/systemd/system`, `/usr/lib/systemd/system` |
| **`users`** | `username, uid, gid, gecos, directory, shell` | `/etc/passwd` |
| **`logged_in_users`** | `user, tty, host, pid, login_time` | `/var/run/utmp` (active sessions) |
| **`last`** | `user, tty, host, pid, type, time_unix` | `/var/log/wtmp` (historical logins) |
| **`kernel_modules`** | `name, size, used_by_count, used_by, status, address` | `/proc/modules` |
| **`interfaces`** | `name, mac, mtu, operstate, flags` | `/sys/class/net/*` |
| **`mounts`** | `mount_id, parent_id, device, fs_type, mount_point, mount_options` | `/proc/self/mountinfo` |
| **`os_version`** | `id, name, version, version_id, codename, build_id, pretty_name` | `/etc/os-release` |
| **`system_info`** | `hostname, uuid, cpu_brand, cpu_count, cpu_logical_cores, hardware_model, hardware_vendor, board_model, physical_memory_bytes, kernel_version` | `/proc/cpuinfo`, `/proc/meminfo`, `/sys/class/dmi/id/*`, `uname` |

---

## 3. Scalar File-Inspection Functions (`file_funcs.rs`)

Instead of a filesystem-walking virtual table that could trigger unbounded recursive disk I/O, Bowery registers 7 point-lookup scalar SQL functions requiring an explicit path string:

| SQL Function | Return Type | Behavior |
|---|---|---|
| `bowery_file_exists(path)` | `INTEGER` (`0` / `1`) | `1` if `path` exists, `0` otherwise. |
| `bowery_file_size(path)` | `INTEGER \| NULL` | Size in bytes (`NULL` on `stat` failure). |
| `bowery_file_mode(path)` | `INTEGER \| NULL` | Raw Unix `st_mode` bitmask. |
| `bowery_file_mtime_unix(path)` | `INTEGER \| NULL` | Modification timestamp in Unix seconds. |
| `bowery_file_owner_uid(path)` | `INTEGER \| NULL` | File owner UID. |
| `bowery_file_owner_gid(path)` | `INTEGER \| NULL` | File owner GID. |
| `bowery_file_sha256_hex(path)` | `TEXT \| NULL` | 64-char lowercase hex SHA-256 for regular files `<= 16 MiB` (`MAX_HASH_BYTES`); returns `NULL` on devices/pipes/oversized files. |

Example across the entire fleet:
```sql
SELECT bowery_file_exists('/etc/ld.so.preload') AS has_preload,
       bowery_file_sha256_hex('/usr/bin/sshd')  AS sshd_sha256
```

---

## 4. All 20 Curated Incident-Response Hunts (`bowery hunts`)

Every hunt in `crates/bowery-cli/src/hunts.rs` is executed against a live agent in CI (`scripts/integration-sql-test.sh`) on every commit so templates never drift from schema columns. Run any hunt across the fleet via:
```bash
bowery exec sql --fanout ... --sql "$(bowery hunts --sql <HUNT_ID> --set key=val)"
```

| Hunt ID | Group | Primary Table | Parameters (Defaults) | Question Answered |
|---|---|---|---|---|
| **`agent-blind`** | `the agent's view` | `bowery_probe_status` | *(none — run this first!)* | Is every probe on every host attached and dropping zero events? |
| **`agent-alerts`** | `the agent's view` | `bowery_alerts` | `min_suspicion=0, limit=100` | What has each host alerted on (with peer tally & LLM explanation)? |
| **`ioc-hash`** | `indicator sweeps` | `bowery_baseline_binaries` | `sha="", limit=100` | Has any host ever executed a binary matching this SHA-256 (or 12-char prefix)? |
| **`ioc-path`** | `indicator sweeps` | `bowery_events` | `needle="", hours=24, limit=100` | Which hosts executed, read, or wrote a path containing `needle`? |
| **`ioc-address`** | `indicator sweeps` | `bowery_net_destinations` | `addr="", limit=100` | Which hosts have ever connected to this IP or `/24` prefix? |
| **`exec-writable`** | `execution` | `bowery_events` | `prefix="/tmp/", hours=24, limit=100` | What executed out of `/tmp/`, `/dev/shm/`, or `/var/tmp/`? |
| **`exec-rare`** | `execution` | `bowery_baseline_binaries` | `max_seen=2, limit=100` | Which binaries have only ever executed 1–2 times on a host? |
| **`exec-no-exe`** | `execution` | `bowery_events` | `hours=24, limit=100` | Which processes ran with an unlinked/unresolvable `exe_path`? |
| **`exec-by-parent`** | `execution` | `bowery_events` | `parent="bash", hours=24, limit=100` | What child commands were spawned by a specific process name? |
| **`cred-reads`** | `credentials` | `bowery_events` | `needle="shadow", hours=24, limit=100` | Which binaries read watched credential files (`shadow`, `id_rsa`, `credentials`, `.netrc`)? |
| **`persistence-writes`** | `persistence` | `bowery_events` | `prefix="/etc/systemd/", hours=24, limit=100` | What modified persistence directories (`/etc/systemd/`, `/etc/cron`, `.ssh/`)? |
| **`persist-cron`** | `persistence` | `crontab` | `limit=100` | What scheduled cron jobs exist on disk right now (including pre-agent jobs)? |
| **`persist-units`** | `persistence` | `systemd_units` | `needle="", limit=100` | What `ExecStart` binaries do installed systemd unit files launch? |
| **`net-listening`** | `network` | `listening_ports` | `limit=100` | Which TCP/UDP sockets are listening and which UID owns each? |
| **`net-beacon`** | `network` | `bowery_net_destinations` | `min_count=20, limit=100` | Which high-count outbound destinations only appeared recently (`first_seen`)? |
| **`net-inbound`** | `network` | `bowery_events` | `hours=24, limit=100` | Which remote IPs connected in (`direction = 'in'`), and to which `local_addr:local_port`? |
| **`host-logins`** | `host state` | `logged_in_users` | `limit=100` | Who holds an active login session right now? |
| **`host-login-history`** | `host state` | `last` | `user="", limit=100` | Historical `wtmp` logins matching `user` (pair with `evade.wtmp`). |
| **`host-accounts`** | `host state` | `users` | `limit=100` | Which `/etc/passwd` accounts have an interactive login shell? |
| **`host-modules`** | `host state` | `kernel_modules` | `needle="", limit=100` | Which kernel modules are resident right now? |
