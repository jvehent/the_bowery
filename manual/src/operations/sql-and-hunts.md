# Chapter 14: Native SQL Surface & Curated Hunts

If you have ever used `osquery`, you already know the joy of asking a Linux server `"SELECT pid, name FROM processes"` instead of stringing together `ps`, `awk`, `ss`, and `crontab -l` over SSH.

The Bowery takes that idea two steps further:
1. **Live state joins directly against historical eBPF telemetry.** Tools that only read `/proc` at query time miss every short-lived process that already exited. Because Bowery's in-process SQLite engine (`bowery-sql` + `bowery-tables`) exposes **13 live Linux host tables** right alongside **17 Bowery telemetry, mesh, and deception tables** (`bowery_events`, `bowery_baseline_binaries`, `bowery_net_destinations`, `bowery_edge_events`, `bowery_honeytokens`), you can join *what is running right now* against *everything the kernel observed over the last seven days*.
2. **End-to-end signed fleet fan-out.** Add `--fanout`, and the relay forwards your `OperatorAuthorization` across the mesh while every peer seals its result chunks **directly for your public key**.

---

## 1. Five Real-World SQL Investigations

Before reading the schema dictionary, look at five practical queries that show how the tables fit together during an investigation. *(Assume `bsql` is the `--fanout --format table` alias from Chapter 13.)*

### Investigation 1: Who Owns Every Listening Port Right Now?

Join `listening_ports` to `process_open_sockets` and `processes` to map every open network socket across your fleet to a concrete binary on disk:

```sql
SELECT l.protocol, l.address, l.port, l.uid, p.pid, p.name, p.exe_path
FROM listening_ports l
LEFT JOIN process_open_sockets s ON s.inode = l.inode
LEFT JOIN processes p ON p.pid = s.pid
ORDER BY l.port;
```

```text
_agent_name  protocol  address    port   uid  pid   name          exe_path
-----------  --------  ---------  -----  ---  ----  ------------  --------------------
otter1       tcp       0.0.0.0    22     0    842   sshd          /usr/sbin/sshd
otter1       tcp       127.0.0.1  15432  0    910   bowery-agent  /usr/bin/bowery-agent
web-1        tcp       0.0.0.0    443    33   2104  nginx         /usr/sbin/nginx
web-1        tcp       0.0.0.0    4444   33   9981  nc.openbsd    /usr/bin/nc.openbsd
```

Look at row 4: `uid 33` (`www-data`) holding port `4444` open with `/usr/bin/nc.openbsd` stands out immediately!

### Investigation 2: Pivot From a Suspicious PID to Its Complete Kernel Timeline

Once you spot PID `9981` on `web-1`, ask `bowery_events` for everything that PID (and its parent) executed, opened, or connected to:

```sql
SELECT datetime(ts_unix_ms/1000, 'unixepoch') AS utc,
       kind, pid, ppid, comm, exe_path, args, path, dst_addr, dst_port
FROM bowery_events
WHERE pid = 9981 OR ppid = 9981
ORDER BY seq;
```

### Investigation 3: Which Currently Running Process Is Rare on Its Host?

Join live `processes` against `bowery_events` history to spot long-running backdoors that only ever launched once:

```sql
SELECT p.pid, p.uid, p.name, p.exe_path, COUNT(e.seq) AS historical_execs
FROM processes p
LEFT JOIN bowery_events e ON e.kind = 'exec' AND e.exe_path = p.exe_path
GROUP BY p.pid, p.exe_path
HAVING historical_execs <= 1
ORDER BY p.start_time_unix DESC
LIMIT 20;
```

### Investigation 4: Inspect Specific Files Across Every Host Without Shell Access

Bowery deliberately provides **no** wildcard `file` table that could walk `/` and burn disk I/O across fifty servers. Instead, it gives you **seven point-lookup scalar SQL functions** (`bowery_file_exists`, `bowery_file_size`, `bowery_file_mode`, `bowery_file_mtime_unix`, `bowery_file_owner_uid`, `bowery_file_owner_gid`, and `bowery_file_sha256_hex` up to `16 MiB`):

```sql
SELECT bowery_file_exists('/etc/ld.so.preload')      AS has_ld_preload,
       bowery_file_sha256_hex('/usr/sbin/sshd')      AS sshd_sha256,
       bowery_file_mtime_unix('/etc/sudoers')        AS sudoers_mtime;
```

### Investigation 5: Reconstruct Pre-Death Events From an Untrusted Edge Host

Querying an internal `[bridge]` server's `bowery_edge_events` table returns the off-host SQLite mirror of every `[edge]` node that streams through `bowery-dropbox`—even if the edge VM was powered off ten minutes ago:

```sql
SELECT substr(edge_fp, 1, 12) AS edge_host,
       datetime(ts_unix_ms/1000, 'unixepoch') AS utc,
       kind, comm, exe_path, args, path
FROM bowery_edge_events
WHERE kind IN ('exec', 'file_access', 'module_load')
ORDER BY ts_unix_ms DESC
LIMIT 30;
```

> **Note — Why `PRAGMA` and `processes.cmdline` Behave Carefully:**
> 1. `bowery-sql` runs a strict `SELECT`-only SQLite `set_authorizer` callback. Read-only schema introspection pragmas (`PRAGMA table_info(...)`, `index_list`, `compile_options`) are whitelisted, while any write or escape primitive (`INSERT`, `DROP`, `ATTACH`, `DETACH`, or `PRAGMA writable_schema = ON`) returns `sqlite error: not authorized`. You can also inspect schemas anytime with `bowery tables`, `:schema <table>` in `bowery-console`, or the `bowery-web` table browser.
> 2. `processes.cmdline` returns `NULL` unless `[sql] expose_cmdline = true` is set in `agent.toml`, preventing `--fanout` queries from accidentally scraping `--db-password=...` secrets out of live daemon `argv` across hosts. (`bowery_events.args` *is* recorded for exec history, after passing through the 5-encoding honeytoken DLP scrubber.)

### Concept Explainer: Inside SQLite's VDBE Sandbox — Two-Phase Authorizers, Zero-Copy `ATTACH` & Cooperative VM Preemption

Allowing remote operators to send arbitrary SQL strings to a `root`-privileged daemon across fifty production servers sounds terrifying if you only think of SQL through the lens of web-app SQL injection. What stops a mistyped query—or a stolen operator laptop—from running `ATTACH DATABASE '/etc/shadow' AS s`, corrupting `events.db`, or launching an infinite recursive CTE (`WITH RECURSIVE x(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM x) SELECT * FROM x`) that permanently pins a CPU core on every server in your fleet?

Regex-filtering SQL text (`if sql.starts_with("SELECT")`) is famously brittle; SQLite supports comments, CTEs, subqueries, and tricky `PRAGMA` side effects that laugh at string prefixes. Instead, `bowery-sql` (`crates/bowery-sql/src/lib.rs`) sandboxes queries inside **SQLite's compiler and Virtual Database Engine (VDBE)** using a four-stage lifecycle on every single query:

```text
Per-Query Ephemeral Sandbox Lifecycle (tokio::task::spawn_blocking):
────────────────────────────────────────────────────────────────────
  Stage 1: Open isolated `Connection::open_in_memory()` (zero shared mutable state)
           ├─ Materialize fast `/proc` & in-RAM agent snapshots (`processes`, `bowery_alerts`...)
           └─ Zero-copy read-only link to 500k-row disk history (`BoweryEventsTable`):
                ATTACH DATABASE 'file:/var/lib/bowery/events.db?mode=ro' AS bowery_eventlog_db;
                CREATE TEMP VIEW bowery_events AS SELECT ... FROM bowery_eventlog_db.events;

  Stage 2: Raise the Compile-Time Gate (`sqlite3_set_authorizer`)
           └─ Installed AFTER Stage 1 registration finishes! From this microsecond on,
              SQLite's bytecode compiler asks Bowery's Rust closure before emitting ANY
              opcode: allows `Select`, `Read`, `Recursive`, `Function`, and 7 read-only
              `SAFE_PRAGMAS`; vetoes `Insert`, `Update`, `Delete`, `Create*`, `Drop*`,
              `Attach`, `Detach`, `Transaction`, and `PRAGMA writable_schema`!

  Stage 3: Arm Cooperative VDBE Instruction Preemption (`sqlite3_progress_handler`)
           └─ Every 1,024 VDBE bytecode instructions, SQLite's inner VM loop polls an
              `AtomicBool` (`cancel_flag`). When Tokio's wall-clock query timeout fires,
              it flips `cancel_flag = true`, causing the VDBE to abort cleanly with
              `SQLITE_INTERRUPT` within ~1–2 ms—without unsafe POSIX thread-killing!

  Stage 4: Stream Capped Rows (`row_cap = 1,000,000`) & Drop Connection
           └─ Refuses pathological cross-joins (`SELECT * FROM a, b, c`) before OOM,
              seals result chunks to the operator's public key, and frees `:memory:` RAM.
```

Look at two subtle systems engineering details in that diagram:
- **Why `bowery_events` uses `ATTACH ?mode=ro` + `CREATE TEMP VIEW`**: Copying 500,000 rows out of `/var/lib/bowery/events.db` into `:memory:` on every query would burn 100 MiB of RAM and hundreds of milliseconds of CPU. Attaching the on-disk WAL database with URI `?mode=ro` before raising the authorizer lets SQLite's query planner use the **real on-disk B-tree indexes** (`idx_events_ts`, `idx_events_kind_ts`) with zero data copying! And because SQLite forbids a `main` schema view from referencing an `ATTACH`ed database, placing `bowery_events` in the per-connection `TEMP` schema makes `SELECT * FROM bowery_events JOIN processes ...` resolve seamlessly while remaining strictly read-only at both the VFS file descriptor level (`mode=ro`) and the compiler level (`set_authorizer`).
- **Why `sqlite3_progress_handler(1024)` matters in Rust**: In async Rust (`tokio`), dropping a `spawn_blocking` future on timeout **does not stop the underlying OS thread**—a runaway C library call would keep burning 100% of a core in the background blocking pool forever! Hooking SQLite's own VDBE instruction counter every `1,024` opcodes turns an unkillable C loop into a well-behaved, cooperatively preemptible state machine.

---

## 2. Running the 20 Curated Incident-Response Hunts (`bowery hunts`)

In the middle of an incident, nobody wants to remember whether timestamps in `bowery_events` are seconds or milliseconds (`ts_unix_ms` is milliseconds; `first_seen_unix` in `bowery_baseline_binaries` is seconds!).

`bowery hunts` ships **twenty battle-tested SQL templates** (all executed against a live agent in CI on every commit so columns can never drift). List them with `bowery hunts`, render any template with `--sql <id>` (overriding typed parameters with `--set key=value`), and pipe straight into `bowery exec sql --fanout`:

```bash
# Always run Hunt #1 first — confirms no host in the fleet has a dead sensor!
$ bsql "$(bowery hunts --sql agent-blind)"

# Sweep every server's 72-hour history for anything touching authorized_keys:
$ bsql "$(bowery hunts --sql ioc-path --set needle=authorized_keys --set hours=72)"

# Sweep every server's outbound network baseline for a suspected C2 /24 subnet:
$ bsql "$(bowery hunts --sql ioc-address --set addr=198.51.100.)"
```

### All 20 Built-In Hunts at a Glance

| Hunt ID | Group | Parameters (Defaults) | What It Hunts Across the Fleet |
|---|---|---|---|
| **`agent-blind`** | Agent View | *(none — run first!)* | Per-probe eBPF attachment and `kernel_drops` self-attestation (`bowery_probe_status`). |
| **`agent-alerts`** | Agent View | `min_suspicion=0, limit=100` | Live alert inboxes sorted by suspicion, including peer counts and `model_explanation`. |
| **`ioc-hash`** | Indicator Sweeps | `sha="", limit=100` | Any host that has *ever* executed a binary matching a SHA-256 (or 12-hex prefix). |
| **`ioc-path`** | Indicator Sweeps | `needle="", hours=24, limit=100` | Any execution, read, or write touching a path or binary matching `needle`. |
| **`ioc-address`** | Indicator Sweeps | `addr="", limit=100` | Every host that has ever contacted an IP or subnet prefix (`bowery_net_destinations`). |
| **`exec-writable`** | Execution | `prefix="/tmp/", hours=24, limit=100` | Binaries executed out of `/tmp/`, `/var/tmp/`, or `/dev/shm/`. |
| **`exec-rare`** | Execution | `max_seen=2, limit=100` | One-shot or barely-seen executables (`seen_count <= 2`), newest first. |
| **`exec-no-exe`** | Execution | `hours=24, limit=100` | Processes running from unlinked/deleted binaries (`exe_path` missing). |
| **`exec-by-parent`** | Execution | `parent="bash", hours=24, limit=100` | Every child command spawned by a named parent process (`nginx`, `bash`, `python3`). |
| **`cred-reads`** | Credentials | `needle="shadow", hours=24, limit=100` | Attributed binary reads of `shadow`, `id_rsa`, `credentials`, `.pgpass`, `.netrc`. |
| **`persistence-writes`** | Persistence | `prefix="/etc/systemd/", hours=24` | Recent writes under `/etc/systemd/`, `/etc/cron`, `/root/.ssh/`, `/etc/ld.so`. |
| **`persist-cron`** | Persistence | `limit=100` | Current crontab jobs on disk right now (catches persistence planted *before* Bowery was installed!). |
| **`persist-units`** | Persistence | `needle="", limit=100` | Installed `systemd_units` and their `ExecStart` targets. |
| **`net-listening`** | Network | `limit=100` | Every listening TCP/UDP port and the UID behind it. |
| **`net-beacon`** | Network | `min_count=20, limit=100` | High-frequency outbound destinations paired with `first_seen` to spot new C2 channels. |
| **`net-inbound`** | Network | `hours=24, limit=100` | Remote source IPs connecting *in* (`direction = 'in'`) and which `local_addr:local_port` they hit. |
| **`host-logins`** | Host State | `limit=100` | Currently active interactive sessions (`logged_in_users`). |
| **`host-login-history`** | Host State | `user="", limit=100` | Historical `wtmp` logins (`last` — check alongside `evade.wtmp`). |
| **`host-accounts`** | Host State | `limit=100` | `/etc/passwd` accounts with an actual login shell (`!= nologin / false`). |
| **`host-modules`** | Host State | `needle="", limit=100` | Resident kernel modules in `/proc/modules` right now. |

---

## 3. Complete 30-Table Schema Dictionary

### 17 Bowery-Internal Tables & Views

| Table | Key Columns | What It Holds |
|---|---|---|
| `bowery_events` | `seq, ts_unix_ms, kind, pid, ppid, uid, comm, exe_path, args, exit_code, net_family, dst_addr, dst_port, local_port, local_addr, direction, path, file_op, open_flags` | Bounded WAL SQLite history (`exec`, `exit`, `connect`, `file_open`, `file_change`, `file_access`, `module_load`, `ptrace`). |
| `bowery_edge_events` | `edge_fp` + all `bowery_events` columns | Off-host mirrored events drained from untrusted `[edge]` nodes by a `[bridge]` (newest 10,000 rows/host). |
| `bowery_alerts` | `originator_fp_hex, episode_id, rule_id, exe_sha256_hex, exe_path, suspicion, rationale, ts_unix_ms, backend, confirmed, peers_asked, peers_unseen, peers_seen, peers_refused, peers_incomparable, peers_familiar, model_explanation` | Live 72h agent alert inbox (plus partitioned `edge_rings` on bridges; includes `incident.bundle` alerts and `disposition` context attribute when triaged by the local LLM). |
| `bowery_honeytokens` | `lure_id, template, path, epoch, token_blind_hash, response_mode, kernel_lsm, canary_addr, rotated_unix_ms, next_rotation_unix_ms, hits, last_hit_unix_ms, status` | Deployed decoy tripwires, rotation epochs, blinded token hashes, and cumulative hits. |
| `bowery_baseline_binaries` | `sha256_hex, first_seen_unix, last_seen_unix, seen_count, exe_path, size_bytes, pkg, platform` | Every binary hash ever executed on this host + package/platform descriptors. |
| `bowery_net_destinations` | `dst_key, addr, port, first_seen_unix, last_seen_unix, seen_count` | Aggregated outbound TCP destinations seen by this host. |
| `bowery_detections` | `rule_id, fired, fired_since_install, last_fired_unix_ms, since_unix_ms` | Every compiled rule ID (including `0`-fire rows) with session and lifetime fire counts. |
| `bowery_probe_status` | `probe, watching, attached, emitted, parse_failed, kernel_drops, last_event_unix_ms, stopped_reason, object_path, object_sha256` | Health of all 7 eBPF probe slots + SHA-256 of the loaded BPF ELF. |
| `bowery_eventlog_status` | `recording, queryable, path, rows, oldest_ts_unix_ms, newest_ts_unix_ms, highest_seq, dropped, write_failed, last_error` | Event log time coverage, `AUTOINCREMENT` sequence head, and drop/I/O counters. |
| `bowery_corroboration_status` | `kind, raised, no_audience, deduped, shed, rounds, corroborated, denied, refused, no_reply, habitual` | Funnel counters for `net.inbound_connect` and `file.access` rounds. |
| `bowery_mesh_peers` | `fingerprint_hex, whisper_addr, agent_version, platform, comparable, pinned, has_role_vector, has_bloom_advert, grant_state` | Live `chitchat` gossip discovery view paired with pin and grant verification status. |
| `bowery_peers` | `fingerprint_hex` | Persistent `KnownNeighbors` pinned peer fingerprints. |
| `bowery_revocations` | `fingerprint_hex, issued_unix_ms, reason, operator_fp_hex` | Permanently revoked agent identities stored on this node. |
| `bowery_silences` | `id, rule_id, exe_sha256_hex, exe_path, host_fp_hex, weight, reason, operator_fp_hex, issued_unix_ms, expires_unix_ms, matched, last_matched_unix_ms` | Active operator-signed alert silences and their `matched` suppression counts. |
| `bowery_audit` | `seq, ts_unix_ms, episode_id, action_id, outcome_kind` | Recent active-response and `dry-run` (`would_execute`) audit entries. |
| `bowery_monitor_rules` | `kind, rule_id, pattern, ops, severity` | Custom `[monitor]` file watches and process rules configured on this host. |
| `bowery_yara_rules` | `rule_id, bytes, received_unix, source_operator_fp, request_id` | Distributed `.yar` rule bundles stored on this agent. |

### 13 Live Linux Host-State Tables

| Table | Columns |
|---|---|
| `processes` | `pid, ppid, uid, gid, name, cmdline, exe_path, start_time_unix, state, threads, rss_bytes, vsize_bytes` |
| `listening_ports` | `protocol, family, address, port, uid, inode` |
| `process_open_sockets` | `pid, fd, family, protocol, local_address, local_port, remote_address, remote_port, state, inode` |
| `crontab` | `minute, hour, day_of_month, month, day_of_week, user, command, path` |
| `systemd_units` | `name, type, description, exec_start, path` |
| `users` | `username, uid, gid, gecos, directory, shell` |
| `logged_in_users` | `user, tty, host, pid, login_time` |
| `last` | `user, tty, host, pid, type, time_unix` |
| `kernel_modules` | `name, size, used_by_count, used_by, status, address` |
| `interfaces` | `name, mac, mtu, operstate, flags` |
| `mounts` | `mount_id, parent_id, device, fs_type, mount_point, mount_options` |
| `os_version` | `id, name, version, version_id, codename, build_id, pretty_name` |
| `system_info` | `hostname, uuid, cpu_brand, cpu_count, cpu_logical_cores, hardware_model, hardware_vendor, board_model, physical_memory_bytes, kernel_version` |
