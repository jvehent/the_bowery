# `bowery-console` — operator handbook

The Bowery console is an ncurses workspace (ratatui under the hood)
that gives an operator a live view of the agent fleet. Every action
the `bowery` CLI exposes is reachable through the console, plus a
schema-grounded chatbot that drafts SQL for you.

This document is the canonical reference. The chatbot in the **Chat**
pane is also primed with a condensed copy of it, so it knows the
exact schema and palette commands described here. You can read the
same content inside the console at any time by switching to the
**Help** pane (hotkey **8**).

---

## 1. Launching

```bash
bowery-console \
    --operator-key  ~/.bowery/operator.key \
    --agent-addr    10.0.0.5:9902 \
    --agent-fp      <hex>           \
    --agent-pubkey-b64 <base64>     \
    --chat-model    ~/.bowery/models/gemma-4-e2b-it-q4_k_m.gguf
```

`--chat-model` is optional. If the file is missing on launch the
console prompts on stdin:

```
The Chat pane needs Gemma 4 (GGUF, ~3 GB).
  expected at:  /home/you/.bowery/models/gemma-4-e2b-it-q4_k_m.gguf
  registry id:  gemma-4-e2b-it-q4_k_m
Download now? [y/N]
```

`y` triggers the same fetch path as `bowery model fetch
gemma-4-e2b-it-q4_k_m` and drops the GGUF into
`~/.bowery/models/`. The downloader verifies the file before
declaring success:

1. **GGUF magic** — first four bytes must be `GGUF` (catches HTTP
   error pages saved as the file).
2. **Size band** — actual size must be within ±25 % of the
   registry's expected count.
3. **SHA-256** — registry pins the hash from the upstream repo's
   LFS pointer; the downloader re-streams the file and bails on
   mismatch. A hex line is printed so you can compare against
   the source repo if you want to audit by hand.

Anything else (or `Enter`) falls back to the deterministic mock
chat backend — the pane is still reachable for keybind testing
but doesn't actually generate SQL.

You can also fetch ahead of time:

```bash
bowery model fetch gemma-4-e2b-it-q4_k_m
```

Build with the LLM feature on if you want real Gemma 4 inference.
It compiles llama.cpp, so install the C/C++/clang toolchain first
(the base agent/CLI build doesn't need this):

```bash
sudo apt install -y cmake clang libclang-dev build-essential   # Debian/Ubuntu
./scripts/build-console          # → target/release/bowery-console
```

Without `clang`'s builtin headers you'll hit `'stdbool.h' file not
found` from bindgen; `build-console` pre-checks for the toolchain and
prints this same hint. If you don't need the on-host chatbot, skip all
of it — `cargo build --release -p bowery-console` gives a fully working
console (every pane but Chat, which falls back to a mock).

> **Why the wrapper?** The `llm-llama-cpp` feature links llama.cpp,
> whose CPU dispatch can select an AVX/AVX-512 path the running core
> doesn't support, aborting the process with `Illegal instruction
> (core dumped)` and no Rust error. The wrapper sets
> `RUSTFLAGS='-C target-cpu=native'`, matching the binary to the CPU
> it's built on. Because of that, the binary is **not portable** —
> build it on the workstation you'll run it on, and don't copy it to
> a host with a different processor. A plain
> `cargo build --features llm-llama-cpp -p bowery-console` omits the
> flag and is the usual cause of that crash.

Without the feature the binary stays small (~few MB) and the chat
pane is mock-only — at startup the console prints a banner telling
you so.

On the test VM the same flag is passed for you by:

```bash
./scripts/xtest run-console -- \
    --operator-key /tmp/operator.key \
    --agent-addr 127.0.0.1:9902 \
    --agent-fp <hex> --agent-pubkey-b64 <base64>
```

`xtest run-console` syncs the workspace, builds the console with
`--features llm-llama-cpp`, and launches it. The console will then
prompt you for the Gemma download on first run.

---

## 2. Layout

```
┌── bowery │ relay=…  (10.0.0.5:9902)  │ status … ─────────────────┐  status bar
│  [1] Query  [2] Alerts  [3] Map  [4] Audit  [5] Peers …          │  tabs
│ ┌────────────────────────────────────────────────────────────┐   │
│ │   active pane content                                      │   │
│ └────────────────────────────────────────────────────────────┘   │
│ ┌── input ───────────────────────────────────────────────────┐   │
│ │ query > _                                                  │   │
│ └────────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────────┘
```

- **Status bar** shows the current relay (its short fingerprint +
  socket address) and the most recent action message.
- **Tabs row** lists every pane with its hotkey. The active one is
  highlighted.
- **Input bar** is the per-pane prompt. `:`-prefixed lines invoke
  the global command palette (see §6).

---

## 3. Hotkeys (when the input is empty)

| Key   | Action                                                 |
|-------|--------------------------------------------------------|
| 1–8   | Switch to that pane                                    |
| ↑ ↓   | Move the row cursor (browsable panes — see §4.0)       |
| PgUp/PgDn | Page the row cursor                                |
| Home/End | Jump to the first / last row                        |
| Enter | Open the detail overlay for the selected row            |
| Esc / `q` | Close the detail overlay                            |
| `r`   | Refresh the current pane (re-poll / re-query)          |
| `x`   | Run the chat pane's draft SQL against the current relay |
| `:`   | Open the command palette (see §6)                       |
| Esc   | Cancel the palette / clear the input                    |
| Ctrl-C | Quit                                                   |

History (Up/Down) is remembered per-session and persisted to
`~/.bowery/console-history` between runs. On a browsable pane the arrow
keys drive the row cursor while the input is empty, and revert to
history as soon as you start typing.

---

## 4. Panes

### 4.0 Browsing and drill-down

Query, Alerts, Map, Audit and Peers are **browsable**: with the input
prompt empty, `↑`/`↓` move the cursor, `PgUp`/`PgDn` page, `Home`/`End`
jump to the ends, and `Enter` opens a full-screen **detail overlay** for
the selected record. `Esc` (or `q`) closes it.

The overlay exists because a table cell clips exactly the values that
matter most — a sha256, a full argv, an alert rationale, a peer's
public key. It shows every field of the record untruncated.

Chat, Help and Doctor are prose panes and keep those keys for their own
use (message editing, scrolling).

**Pivots.** A detail overlay is not a dead end: single keys turn the
record under the cursor into the query you'd otherwise type by hand,
switch to the Query pane, and run it there. Each overlay lists the
pivots it actually offers on its last line — a pivot is only advertised
when the record carries the field it needs, so a key shown is a key that
works.

| pane | key | pivots to |
| --- | --- | --- |
| Alerts | `a` | audit entries for the alert's episode |
| Alerts | `b` | the baseline row for its sha256 |
| Alerts | `p` | running processes with that `exe_path` |
| Alerts | `f` | the file on disk now (exists/size/mode/uid/mtime/sha256) |
| Peers, Map | `n` | alerts raised by that peer |
| Peers, Map | `m` | that peer's `bowery_mesh_peers` row |

### 4.1 `[1] Query` — SQL REPL

Type a `SELECT` statement at the prompt and press Enter. Result
renders as an aligned, browsable table. Latency + row count appear
above it. `Enter` on a row opens the detail overlay with every column
on its own line — the way to read a `cmdline` or a hash that the table
clips. The cursor resets to the top when a new result arrives.

The agent's SQL surface is read-only (`set_authorizer` rejects
everything but `SELECT`). The **schema** is in §5.

Examples:

```sql
SELECT pretty_name, version_id FROM os_version;

SELECT pid, name, rss_bytes
  FROM processes
  ORDER BY rss_bytes DESC
  LIMIT 10;

SELECT protocol, address, port FROM listening_ports WHERE port = 22;

SELECT p.pid, p.name, s.local_port
  FROM processes p
  JOIN process_open_sockets s ON s.pid = p.pid
  WHERE LOWER(s.state) = 'listen';
```

### 4.2 `[2] Alerts` — live tail

On first activation the pane spawns a background poller that calls
`Subscribe` against the current relay every 5 seconds. New alerts
appear at the top. The pane keeps the most recent 500 entries.

Columns: `time (UTC)` (RFC3339, millisecond precision), `agent`,
`conf`, `susp`, `episode`, `exe`.

`conf` is the neighbourhood verdict: `✓4/5` means four of the five
peers asked have **no record** of the thing — the signal that confirms
an alert — and a confirmed row is drawn red + bold so it is found by
scanning rather than by reading. A blank cell means no whisper round
ran; a check-less `1/5` means the round ran and did not reach quorum.

One badge serves both rounds, because they ask the same question in
different words. For a binary it is "have you seen this executable";
for a connection it is "did you make this connection". In both, a peer
answering **no** is what confirms.

The detail overlay breaks out every bucket, and the distinctions
matter: peers that *do* have a record (which argues the observation is
ordinary), peers that **declined** to answer, and peers that never
replied. Neither of the last two counts toward a quorum — a peer that
won't say and a peer that can't be reached both told you nothing, and
treating either as agreement would let an offline neighbourhood
manufacture alerts.

A **declined** count that is high, or equal to `asked`, is itself worth
reading: it means those hosts have observed too little to have an
opinion, which usually means their event source isn't running. An agent
that answers honestly about its own blindness is far more useful than
one that votes anyway — before this existed, two agents with dead
sensors were unanimously confirming every alert their neighbour raised,
`/usr/bin/ssh` included.

An episode that produces several alerts — the original, an LLM-refined
one, a quorum-confirmed one — collapses to a single row showing the
newest, since the later ones supersede rather than accompany the
first.

The `agent` column resolves the alert's originating fingerprint to the
name in `~/.bowery/peers.toml`; an agent that isn't in the manifest
falls back to a short fingerprint, so every row stays attributable.
Press `r` to re-read the manifest after a `:peers add` without
restarting the console.

Title bar shows the buffered count and any poll error.

### 4.3 `[3] Map` — world map & topology

Renders a borderless Braille world map (`ratatui` `Canvas` with
`MapResolution::High`) above the relay's 1-hop peer list, backed by
`bowery_mesh_peers` and the relay's own `bowery_location` (falling back
gracefully to the legacy query on older agents that predate location
gossip).

- `◆` (cyan) — the connected relay
- `●` (green) — pinned peer
- `○` (yellow) — unpinned peer
- `★` (yellow bold) — currently selected peer in the list below

Mesh edges connect the relay to each located peer. Press `z` to toggle
between the full world view and auto-zoomed fleet bounds, `↑`/`↓` to
move the selection, `Enter` to open the peer's full row (including
coordinates and discovery source), and `r` to refresh.

`◇ (unpinned)` in the list is the one worth watching: a peer can gossip
all day and still answer nothing, because only pinned peers are dialed.
The inverse — pinned but no longer gossiping — shows up as a peer missing
from this list that `SELECT * FROM bowery_peers` still returns.

### 4.4 `[4] Audit` — Phase-7 enforcement log snapshot

Runs `SELECT seq, ts_unix_ms, episode_id, action_id, outcome_kind
FROM bowery_audit ORDER BY seq DESC LIMIT 200`. Browsable; `Enter`
opens the full entry. Press `r` to refresh.

### 4.5 `[5] Peers` — operator-side manifest

Reads `~/.bowery/peers.toml` and renders it as a browsable table. The
same file `bowery peers add/list/remove` writes. `Enter` shows the
peer's full fingerprint and public key — the table truncates both, and
both are needed in full to enroll the peer elsewhere. Press `r` to
reload after manual edits, or use the palette
(`:peers add/remove/reload`).

### 4.6 `[6] Doctor` — local + remote readiness

Two sections:

- **LOCAL**: `bowery_cli::doctor::run()` (kernel version, BPF-LSM,
  BTF, bpffs, `lsm=` cmdline, kernel config, Phase-9 SQL smoke).
  Each check renders with `[OK]` / `[WARN]` / `[FAIL]` / `[N/A]`.
- **REMOTE**: dispatches `SELECT 1 AS one` to the current relay and
  reports the round-trip latency.

Press `r` to re-run both.

### 4.7 `[7] Chat` — natural-language SQL helper

Type in plain English. The model proposes a SQL query in a fenced
```sql … ``` block; the proposed query appears in a **DRAFT SQL**
panel at the bottom of the pane. Press `x` to send the draft to
the Query pane and run it against the current relay.

The model is grounded in the schema below (§5). It will refuse to
invent tables or columns. Multi-turn — you can refine the same
query across turns.

Example dialogue:

```
> list every sshd process and its parent pid
```

Bot:
```sql
SELECT pid, ppid, name FROM processes WHERE name = 'sshd' LIMIT 50;
```

Press `x` → Query pane shows the rows.

```
> filter that to ones whose parent isn't init
```

Bot:
```sql
SELECT pid, ppid, name FROM processes
  WHERE name = 'sshd' AND ppid != 1
  LIMIT 50;
```

Press `x` again.

The chat keeps history within the session. Restart the console to
reset.

#### Privacy

The chatbot runs entirely on your workstation — nothing leaves the
host. No alerts / audit rows are auto-fed into the prompt; if you
want to ground a question in a specific row, paste it yourself.

### 4.8 `[8] Help` — this document, in-pane

Renders a built-in copy of `docs/CONSOLE.md` so you don't have to
leave the console to look something up. Up/Down to scroll, Esc to
return to the previous pane.

---

## 5. Schema reference

### 5.1 Host-state tables (16)

| Table | Columns |
|---|---|
| `processes` | pid, ppid, uid, gid, name, cmdline, exe_path, start_time_unix, state, threads, rss_bytes, vsize_bytes |
| `process_open_sockets` | pid, fd, family, protocol, local_address, local_port, remote_address, remote_port, state, inode |
| `listening_ports` | protocol, family, address, port, uid, inode |
| `users` | username, uid, gid, gecos, directory, shell |
| `logged_in_users` | user, tty, host, pid, login_time |
| `last` | user, tty, host, pid, type, time_unix |
| `kernel_modules` | name, size, used_by_count, used_by, status, address |
| `mounts` | mount_id, parent_id, device, fs_type, mount_point, mount_options |
| `interfaces` | name, mac, mtu, operstate, flags |
| `systemd_units` | name, type, description, exec_start, path |
| `crontab` | minute, hour, day_of_month, month, day_of_week, user, command, path |
| `os_version` | id, name, version, version_id, codename, build_id, pretty_name |
| `system_info` | hostname, uuid, cpu_brand, cpu_count, cpu_logical_cores, hardware_model, hardware_vendor, board_model, physical_memory_bytes, kernel_version |
| `windows_services` | name, display_name, state, start_type, service_type, pid, binary_path, account |
| `registry_autoruns` | hive, key_path, name, command |
| `scheduled_tasks` | path, name, author, run_as, command, arguments |

`processes.cmdline` is empty unless `[sql] expose_cmdline = true` is
set in the agent config.

### 5.2 Bowery-internal views (7)

| Table | Columns |
|---|---|
| `bowery_peers` | fingerprint_hex |
| `bowery_location` | lat, lon, label, source |
| `bowery_mesh_peers` | fingerprint_hex, whisper_addr, agent_version, platform, comparable, pinned, has_role_vector, has_bloom_advert, grant_state, location_lat, location_lon, location_label, location_source |
| `bowery_monitor_rules` | kind, rule_id, pattern, ops, severity |
| `bowery_yara_rules` | rule_id, bytes, received_unix, source_operator_fp, request_id |
| `bowery_baseline_binaries` | sha256_hex, first_seen_unix, last_seen_unix, seen_count |
| `bowery_alerts` | episode_id, suspicion, exe_path, ts_unix_ms |
| `bowery_audit` | seq, ts_unix_ms, episode_id, action_id, outcome_kind |

`bowery_peers` is the *pinned* (trusted) set; `bowery_mesh_peers` is
the *discovered* set — every peer this agent currently sees over the
gossip mesh, with `pinned = 1` when it's also in the trusted set. Query
`bowery_mesh_peers` on agent A to confirm it's discovering agent B
(B's fingerprint appears once gossip flows A↔B); an empty result means
A has found no peers at all.

`bowery_monitor_rules` lists the operator-configured monitoring rules
(`[monitor]` in the agent config) so you can ask an agent — or the whole
fleet with `--fanout` — *what are you actually watching?* without reading
config files. `kind` is `file` or `process`; `pattern` is the watched
path (file) or the `key=value` matchers joined by ` AND ` (process).

```sql
-- which nodes are missing the sudoers watch?
SELECT rule_id, pattern, severity FROM bowery_monitor_rules WHERE kind = 'file';
```

### 5.3 Scalar file/hash functions (7)

Each takes a path. The operator must supply paths explicitly — no
filesystem enumeration via these functions.

```
bowery_file_exists(path)         -> 0/1
bowery_file_size(path)           -> bytes
bowery_file_mode(path)           -> mode bits
bowery_file_mtime_unix(path)     -> modified time
bowery_file_owner_uid(path)      -> owner uid
bowery_file_owner_gid(path)      -> owner gid
bowery_file_sha256_hex(path)     -> hex sha256
```

`bowery_file_sha256_hex` reads up to 16 MiB; non-regular files
(sockets/pipes/devices) return NULL. Hashes returned without the
`0x` prefix.

---

## 6. Command palette

Type `:` (input must be empty) to enter palette mode. Recognised
verbs:

| Command | What it does |
|---|---|
| `:connect <name|fp> [<host:port>]` | Switch the current relay (resolves name or unique fp prefix from `peers.toml`) |
| `:fanout [on|off]` | Toggle or set fleet fan-out mode in Query/Chat (prepends `_agent_name`) |
| `:peers add <name> <fp> <pubkey_b64>` | Append to `~/.bowery/peers.toml` |
| `:peers remove <fp>` | Drop a peer from the manifest |
| `:peers reload` | Re-read the manifest from disk |
| `:export query <path>` | Dump the Query pane's last result as JSON |
| `:quit` / `:q` | Exit cleanly |

In the Query and Chat panes, press `f` (with an empty prompt) to toggle fan-out mode (or pass `--fanout` at startup). In the Chat pane, `x` runs the draft SQL with the current scope and `X` always runs it with fleet fan-out across all peers.

### Copy / paste

- **Borderless selection:** Panes use a single top horizontal rule with no left, right, or bottom borders so terminal drag-selection never captures `│` characters or trailing padding spaces.
- **Bracketed multi-line paste:** Pasting multi-line SQL flattens newlines/tabs into single spaces and drops control characters without auto-submitting.
- **Prompt editing:** `Ctrl-A` start, `Ctrl-E` end, `Ctrl-U` clear line. Long lines scroll horizontally with the cursor.
- **One-key copy (OSC 52):** Press `y` (empty prompt) in Chat to copy the draft SQL, in Query to copy the last SQL, or inside Query/Peers/Alerts detail overlays to copy the selected record.

Each command updates the status bar with a confirmation or an
error message.

---

## 7. Recipes

### Find binaries seen on this host but nowhere else

Step 1 — pull the baseline-binary view:

```sql
SELECT sha256_hex, seen_count, last_seen_unix
  FROM bowery_baseline_binaries
  WHERE seen_count = 1
  ORDER BY last_seen_unix DESC
  LIMIT 50;
```

Step 2 — `--fanout` the same query to ask every pinned mesh peer
"have you seen this hash?" and correlate (one hop, works today;
multi-*hop* relay chains for deeper fan-out are still future).

### Listening port audit

```sql
SELECT DISTINCT s.local_port, s.protocol, p.pid, p.name, p.exe_path
  FROM process_open_sockets s
  JOIN processes p ON p.pid = s.pid
  WHERE LOWER(s.state) = 'listen'
  ORDER BY s.local_port;
```

### Hash all SUID binaries on `$PATH`

The console can't enumerate the filesystem (by design — see §5.3).
Pipe paths in via `VALUES`:

```sql
SELECT path,
       bowery_file_mode(path)       AS mode,
       bowery_file_owner_uid(path)  AS uid,
       bowery_file_sha256_hex(path) AS sha
  FROM (VALUES
        ('/usr/bin/sudo'),
        ('/usr/bin/su'),
        ('/usr/bin/passwd')
       ) AS t(path);
```

### Recent enforcement-engine activity

```sql
SELECT seq, ts_unix_ms, action_id, outcome_kind
  FROM bowery_audit
  ORDER BY seq DESC
  LIMIT 20;
```

The Audit pane runs essentially this query on activation; refresh
with `r`.

### Fresh logins in the last 5 minutes

```sql
SELECT user, tty, host, login_time_unix
  FROM logged_in_users
  WHERE login_time_unix > unixepoch() - 300;
```

### Process tree depth heuristic

```sql
SELECT name, COUNT(*) AS instances
  FROM processes
  GROUP BY name
  HAVING instances > 1
  ORDER BY instances DESC;
```

### Chatbot prompts that work well

- "list every process owned by uid 0 with rss above 100MB"
- "which kernel modules are loaded but unused"
- "fingerprints of every peer this relay has pinned"
- "hash sshd and openssh-server's main binary"
- "show audit entries where outcome was denied"

The model produces tighter SQL when you name the table you want, but
it can usually pick the right one from the schema if the question is
specific enough.

---

## 8. Limits to keep in mind

- **One in-flight Query at a time.** A second Enter while the
  first is running shows a "still running" error.
- **`processes.cmdline` is empty by default** — agent operators must
  opt in per host because argv routinely contains DB strings and
  API tokens.
- **Audit log size cap**: `bowery_audit` reads at most 16 MiB of
  the agent's audit log. Older lines may not appear.
- **Map shows 1-hop only** until Phase-10 multi-hop ships.
- **Chatbot can be wrong.** Always read the draft SQL before
  pressing `x`. The agent will refuse anything but `SELECT`, but a
  badly-shaped query can still pull noisy data.

---

## 9. Troubleshooting

### "agent refused query: ..."

The relay returned an `OperatorError` with a structured `kind`:

| `kind`                  | Meaning |
|-------------------------|---------|
| `policy_denied`         | The operator's pubkey isn't in the agent's `[operators]` list, or the SQL violated the SELECT-only authorizer |
| `unsupported_command`   | Old agent / new client mismatch |
| `timeout`               | Query exceeded the agent's `[sql] max_timeout` |
| `output_too_large`      | Result exceeded the row/byte cap |
| `rate_limited`          | You're hitting the per-operator fanout rate cap (1/5s, burst 6) |

### "BadSignature" from a peer in fan-out

Peer's pubkey isn't in your `~/.bowery/peers.toml`. Add it via
`:peers add` or `bowery peers add`.

### Chat says "(mock chat — no model loaded)"

Either the binary wasn't built with `--features llm-llama-cpp`, or
the GGUF at `--chat-model` doesn't exist. Check `bowery model list`
and `bowery model fetch gemma-4-e2b-it-q4_k_m`.

### Where did my stderr go?

While the TUI owns the screen the console points `stderr` at
`~/.bowery/console.log`. Anything a dependency writes directly to the
terminal (llama.cpp/ggml log from C, panic backtraces) would otherwise
punch straight through the ratatui frame and shred the layout. The path
is printed on exit if anything was actually written, and the redirect is
skipped when stderr isn't a terminal, so `bowery-console 2>err.txt` and
CI runs behave as you'd expect.

### Doctor pane crashes

Should be fixed in current main. If it ever recurs, `RUST_LOG=debug`
on launch will surface the panic origin.

## Silences — what you have chosen not to be told

`[9]` lists every operator-signed silence this fleet honours, ordered by
how many alerts each has swallowed. That ordering is the point: a large
`matched` count is either the feature working or a pattern far wider than
its author meant, and only a person can tell which — but only if the
number is in front of them.

From the Alerts pane, `s` on a selected alert derives the pattern that
alert stands for — its rule, the binary's SHA-256, and the path — and
shows what that pattern *would have covered* before asking to confirm.
`y` signs and pushes it to the mesh; any other key cancels. Nothing is
signed until then.

Needs `--cluster-id` at startup, matching the agents' `[mesh] cluster_id`.
Without it the pane still lists what is in force, but cannot mint
anything: a silence issued for the wrong mesh would be refused by every
agent, and guessing is worse than declining.

The console mints a 90-day, weight-zero silence with a stock reason. A
different lifetime, a partial weight, or a hand-written justification is
a job for `bowery alerts silence`, which takes all three.
