# Chapter 10: Active Response, Silencing & Tamper-Evident Audit

Giving a daemon the power to kill processes (`SIGKILL`), block kernel `execve` calls (`-EPERM`), or silence security alerts across fifty servers is where good intentions cause production outages.

Think about the ways automated response and alert muting go wrong in real life:
- A noisy rule fires on `sshd`, an automated responder adds `"sshd"` to a kernel blocklist, and suddenly nobody can SSH into any server in the data center.
- A malicious process exits a microsecond before `kill(pid, SIGKILL)` runs, the Linux kernel wraps PID numbers around to a freshly spawned PostgreSQL worker, and your security agent kills your database.
- An engineer silences a noisy alert on `/usr/local/bin/sync-job` by file path alone—and six months later, an attacker overwrites `/usr/local/bin/sync-job` with a reverse shell that inherits the permanent silence!

`crates/bowery-response` and `AlertSilence` (`crates/bowery-analysis/src/silence.rs`) are engineered specifically so **none of those three disasters can happen**.

---

## 1. Active Response: Looking Before You Leap (`off` → `dry-run` → `enforce`)

Most security agents have a single switch for enforcement: either it is off (and you have zero idea what it *would* have killed on your workload), or it is on (and you find out in production). Understandably, most sane operators leave it off forever.

Bowery splits active response into **three distinct knobs** so an upgrade can never accidentally arm a server, and so you can soak your policy safely on real traffic first:

1. **`[response] mode`** — *Whether* the agent may touch the host: `"off"` (default), `"dry-run"`, or `"enforce"`.
2. **`[response] engine`** — *How* it acts when armed: `"noop"` (default), `"process-kill"`, or `"bpf-lsm"`.
3. **`[response] policy_path`** — *Which* specific action IDs are permitted (`/etc/bowery/response-policy.toml`; missing file = **deny-all**).

> **Tip — Always Soak in `"dry-run"` First:**
> Setting `mode = "dry-run"` with `engine = "process-kill"` runs every single policy check, critical-process deny-list check, and Whisper quorum wait against your live production workload, stopping just shy of delivering the kernel signal. In the audit log and `bowery_audit` SQL table, approved dry-run actions record as **`would_execute`**—never `suppressed`, so you can clearly tell *"this policy would have killed PID 18422"* apart from *"policy denied the action."*

### Configuring Policy & Non-Overridable Self-Lockout Protection

Create `/etc/bowery/response-policy.toml`:

```toml
# /etc/bowery/response-policy.toml
allowed_actions = ["kill_process", "block_exec"]

# Emergency panic switch: flip to `true` during an incident to halt all autonomous actions
disabled = false

# Add your own mission-critical service names to the built-in protected list:
block_exec_deny_list = ["postgres", "haproxy", "keepalived", "vault"]
```

Wire it into `/etc/bowery/agent.toml`:

```toml
[response]
mode           = "dry-run"                          # Flip to "enforce" only after auditing would_execute!
engine         = "process-kill"                     # Or "bpf-lsm" on kernels with CONFIG_BPF_LSM=y
policy_path    = "/etc/bowery/response-policy.toml"
audit_log_path = "/var/log/bowery/audit.jsonl"
```

What if an attacker calls `prctl(PR_SET_NAME, "sshd")` inside their malware, hoping your LLM suggests `block_exec("sshd")` and locks you out of the box? `ResponsePolicy` enforces a **hardcoded, non-overridable deny-list** (`DEFAULT_BLOCK_EXEC_DENY_LIST`) covering `sshd` (including OpenSSH 9.8's `sshd-session`/`sshd-auth`), `login`, `sudo`, `su`, `polkitd`, `sh`/`bash`/`dash`/`zsh`, `init`, `systemd` (and `systemd-executor`), `dbus`, `cron`, kernel threads, and `bowery-agent` itself. Even if you put `"block_exec"` in `allowed_actions`, Bowery refuses to block critical recovery binaries.

*(Note too: when `[whisper.qa] quorum > 0`, candidate response actions wait in `PendingActions` until a neighborhood quorum confirms the episode before firing!)*

### How `process-kill` Beats PID-Reuse Races With `pidfd`

Never trust a raw integer PID when sending `SIGKILL`. Between the instant an event fires and the instant userspace acts, `ProcessKillEngine` (`process_kill.rs`) executes a strict five-step verification sequence:
1. Refuses PIDs `0`, `1` (`init`), and `2` (`kthreadd`) unconditionally.
2. Calls Linux **`pidfd_open(pid, 0)`**, acquiring a kernel file descriptor pinned to that *exact* `struct pid` task instance in kernel memory.
3. While holding that `pidfd`, parses `/proc/<pid>/stat` (anchored safely after the last `')'`): rejects genuine kernel threads via the unforgeable `PF_KTHREAD` flag bit and verifies `starttime` clock ticks match the offending process's birth timestamp.
4. Checks `/proc/<pid>/exe`'s `(kernel_dev, inode)` pair to ensure the executable hasn't morphed into a protected system daemon.
5. Sends `SIGKILL` exclusively via **`pidfd_send_signal(pidfd, SIGKILL)`**—guaranteeing the kernel can never deliver the signal to a recycled PID!

> **From the Field — Why `Failed` and `Suppressed` Are Separate Words:**
> Early on, `bowery-agent.service` lacked `CAP_KILL` in its systemd capability bounding set. Whenever the agent tried to kill a malicious process owned by `www-data`, `kill` returned `EPERM`—and an early audit mapper recorded it as `Suppressed`, making a broken capability look like a deliberate policy decision! Today, `bowery-agent.service` includes `CAP_KILL`, and any kernel error records explicitly as `Failed` so broken containment never masquerades as policy.

#### Concept Explainer: The Unix PID-Wraparound TOCTOU Race & Kernel `pidfd` Pinning

Why has `kill(pid, SIGKILL)` been quietly dangerous in Unix daemons since the 1970s?

Because a Unix Process ID (`pid_t`) is **not an object capability**—it is an ephemeral row number in a small circular integer table (`/proc/sys/kernel/pid_max` defaults to `32,768` on many Linux distributions, and `4,194,304` on others). When an adversary wants to weaponize a naive EDR responder into knocking over your own production database, or when a short-lived exploit binary simply exits right before your quorum round completes, a classic **Time-of-Check-to-Time-of-Use (TOCTOU)** race opens up:

```text
Naive kill(pid, SIGKILL) Under a Fork-Storm PID Wraparound:
───────────────────────────────────────────────────────────
  t = 0.0 ms   PID 18422 (/tmp/.dropper) trips rule + triggers Whisper round
  t = 4.1 ms   /tmp/.dropper finishes staging & calls exit(0)
  t = 4.2 ms   Attacker fork-loop burns 32,767 PIDs in ~120 ms, wrapping counter
  t = 128 ms   PostgreSQL forks a fresh backend worker ──► assigned PID 18422!
  t = 135 ms   Naive responder checks /proc or fires kill(18422, SIGKILL)
               ──► PostgreSQL crashes; corrupted shared-memory recovery ensues!


Bowery's pidfd-Pinned Kill Sequence (Linux 5.3+ pidfd_open + pidfd_send_signal):
────────────────────────────────────────────────────────────────────────────────
  Step 1: fd = syscall(SYS_pidfd_open, 18422, 0)
          └─ Acquires a file descriptor pointing directly to the kernel's
             reference-counted `struct pid` allocation in slab memory—NOT the number!
  Step 2: Inspect /proc/18422/stat & /proc/18422/exe WHILE holding `fd`:
          ├─ Reject if `flags & PF_KTHREAD != 0` (unforgeable kernel thread bit)
          ├─ Reject if `starttime` != episode's recorded task birth tick!
          └─ Reject if `(dev, ino)` morphed into a protected system binary
  Step 3: syscall(SYS_pidfd_send_signal, fd, SIGKILL, NULL, 0)
          └─ Kernel delivers SIGKILL to the EXACT `struct pid` referenced by `fd`.
             If the original task exited at t = 134.999 ms (even one nanosecond
             after Step 2!), `fd` points to a dead `struct pid` and returns `ESRCH`
             (`AlreadyGone`)—the newly spawned PostgreSQL PID 18422 is untouched!
```

Think about why **both** `pidfd_open(2)` **and** the `starttime` check after acquiring `fd` are essential:
- Checking `starttime` *after* `pidfd_open` proves that PID reuse did not happen *before* `pidfd_open` grabbed its kernel reference.
- Calling `pidfd_send_signal` on `fd` guarantees that PID reuse *after* the `/proc` checks cannot redirect the signal, because `fd` is bound to the kernel's underlying `struct pid` pointer rather than the integer `18422`. Together, the check-to-use window shrinks to **mathematical zero**.

---

## 2. Tamper-Evident Hash-Chained Audit Logs (`bowery audit verify`)

Every action attempt—whether `Executed`, `would_execute` (`dry-run`), `AlreadyGone`, `Suppressed`, or `Failed` (including honeytoken `poison-and-kill` / `deny-and-kill` kills)—writes an `fsync`ed JSON line to `/var/log/bowery/audit.jsonl`.

Signing each line individually with the host's ML-DSA-65 key prevents an attacker from *forging* lines, **unless** they simply delete inconvenient lines with `sed -i '/dropper/d' audit.jsonl`! To make line deletion and reordering immediately obvious, `AuditRecord` v3 links every record into a **per-host cryptographic hash chain** via monotonic `seq` (`0, 1, 2...`) and `prev_sig_hex` (the previous entry's 3,309-byte ML-DSA-65 signature).

Verify an audit log anytime from your workstation:

```bash
$ bowery audit verify /tmp/pulled-web1-audit.jsonl \
    --pubkey-b64 <AGENT_ML_DSA_65_PUBKEY_B64>
```

```text
audit log /tmp/pulled-web1-audit.jsonl: 18 entries, 18 ok, 0 failed
```

If a single line was deleted, edited, or reordered, `bowery audit verify` pinpoints the broken `seq` / `prev_sig_hex` link and exits non-zero.

---

## 3. Silencing False Positives Without Creating Permanent Blind Spots

Sooner or later, a legitimate internal tool—say, a custom backup binary reading `/root/.pgpass` every night—will trigger an alert you don't want waking you up.

Most tools let operators write broad regex allowlists (`path =~ /.*backup.*/`) with no expiration date. Six months later, nobody remembers why the rule exists, and any malware named `backup-helper` runs completely invisible.

Bowery's **`bowery alerts silence`** command enforces **seven structural safety rails** before muting a single alert:

```bash
$ bowery alerts silence ep-7b29c41f \
    --operator-key ~/.bowery/operator.key \
    --agent-addr 100.64.0.10:9902 \
    --agent-fp 25781c94907396bd... \
    --agent-pubkey-b64 <AGENT_ML_DSA_65_PUBKEY_B64> \
    --cluster-id prod-eu \
    --reason "nightly pg_dump wrapper reads /var/backups/.pgpass" \
    --expires 90d \
    --fanout
```

```text
Silence pattern derived from episode ep-7b29c41f:
  cluster:    prod-eu
  rule_id:    cred.read_pgpass
  exe_sha256: 4f8a19c0e3b7...   (hash-pinned!)
  exe_path:   /usr/local/bin/pg-nightly-backup
  host:       * (all hosts in prod-eu)
  weight:     0.00 (suppress)
  expires:    2027-03-18T23:14:00Z (90d)

Blast-radius preview: matches 14 of 1,208 current inbox alerts.
Sign and push this silence? [y/N] y
```

Look at what just protected you:
1. **Live Blast-Radius Preview**: You pass an `episode_id` (even pre-filled for you at the bottom of every `bowery notify` email!); the CLI derives the exact pattern and shows **how many alerts it would cover** before asking you to sign.
2. **Hash-Pinned Binaries by Default**: Notice `exe_sha256` is pinned automatically! If an attacker overwrites `/usr/local/bin/pg-nightly-backup` tomorrow, the SHA-256 changes and **the attacker's binary does not inherit your silence**. (Omitting the hash requires passing `--any-binary` explicitly.)
3. **No Regexes, Mandatory Expiry, Mandatory Reason**: Patterns use exact field equality only (zero regex footguns), require a non-empty `--reason`, bind to `--cluster-id` (staging silences never quiet production), and expire within at most `365d` (`90d` default).
4. **Damping Weights (`--weight`)**: Don't want total silence? Pass `--weight 0.3` to damp the score by 70% so it stays quiet alone while still surfacing if combined with other suspicious signals—or `--weight 1.0` to change no score at all and simply count matches!
5. **Re-Verified on Disk & Auditable via SQL**: Stored in `/var/lib/bowery/silences.b64`, every silence's operator signature is re-verified on every agent startup (editing the file as `root` cannot forge a silence), and every muted hit increments `matched` in `bowery_silences`:
   ```sql
   SELECT id, rule_id, exe_path, weight, matched, reason FROM bowery_silences ORDER BY matched DESC;
   ```
6. **CRDT `unsilence` Across Offline Nodes**: Need to undo a silence across a multi-hop mesh? `bowery alerts unsilence sil-9a04c1... --fanout` **re-issues the identical pattern with a newer timestamp at `weight = 1.0`** instead of deleting a row—guaranteeing every peer converges cleanly even across temporary network partitions!

### Concept Explainer: State-Based CRDTs, Specificity Lattices & Why Leaderless Meshes Hate `DELETE`

If you have ever built a peer-to-peer system without a central Postgres server, you quickly discover one of distributed computing's nastiest traps: **deleting things across partitioned nodes causes zombie resurrections**.

Imagine `db-2` is rebooting for a kernel update at `14:00` when you decide a silence (`sil-9a04c1...`, `weight = 0.0`) was too broad and run `DELETE` across the mesh. `web-1` and `db-1` delete the row from disk. Five minutes later, `db-2` boots back up still holding `sil-9a04c1...`! Worse, if peers ever reconcile state via anti-entropy gossip, `db-2` looks like it possesses a valid operator-signed rule that `web-1` is "missing"—and your deleted blind spot quietly resurrects itself across the entire cluster.

Distributed databases usually solve this with **tombstones** ("grave-marker" records announcing *"ID X was deleted at timestamp T"*), which creates a second headache: when is it ever safe to garbage-collect a tombstone if a node might have been offline for weeks?

`SilenceSet` (`crates/bowery-analysis/src/silence.rs`) sidesteps both zombie resurrections and immortal tombstones by combining **three algebraic properties**:

1. **Length-Prefixed Content Addressing (`sil-<32hex>`)**: You never pick a silence's ID. Instead, `SilenceSpec::id` hashes `[len || cluster_id, len || rule_id, len || exe_sha256_hex, len || exe_path, len || host_fp_hex]` with `SHA-256` (length-prefixing prevents `rule="a", path="bc"` from ever colliding with `rule="ab", path="c"`). Any two operators anywhere on Earth expressing the exact same four-tuple pattern derive the **exact same `sil-<32hex>` register key**.
2. **Last-Writer-Wins (LWW) CRDT Registers + Neutral Identity Element (`weight = 1.0`)**: For each `sil-<32hex>` key, `SilenceSet::insert` keeps whichever signed record carries the strictly higher `issued_unix_ms`. Because alert damping is multiplicative (`score' = score × weight`), **`weight = 1.0` is the multiplicative identity** (`score × 1.0 = score`)! Thus `bowery alerts unsilence` doesn't send an imperative `DELETE` command—it signs a newer state `{ id: sil-9a04c1..., weight: 1.0, issued_unix_ms: T_new }`.
   - Whether a peer receives `(silence @ T1, unsilence @ T2)`, `(unsilence @ T2, duplicate silence @ T1)`, or three redelivered copies over multi-hop fan-out, **join is commutative, associative, and idempotent**: every node converges to `weight = 1.0`.
   - Better yet, because `expires_unix_ms` (`≤ 365d`) is mandatory on *every* `Silence` struct, the `weight = 1.0` tombstone naturally sweeps itself out of RAM and disk once `now ≥ expires_unix_ms`—zero permanent tombstone bloat!
3. **Deterministic Specificity Ordering (`SilenceSet::governing`)**: What if two *different* silences both match the same alert—say, a fleet-wide silence (`host = *`, `constrains() == 3`, `weight = 0.0`) and a bastion-specific override (`host = bastion-1`, `constrains() == 4`, `weight = 1.0`)? Instead of taking `min(weight)` (which would let a broad `0.0` swallow every narrower exception) or depending on HashMap iteration order, Bowery ranks matching live specs by **specificity count (`1..=4` pinned fields), breaking ties by newest `issued_unix_ms`**. The narrower operator judgment always governs.

---

## 4. Network Isolation, Remote Response Control & Mesh Herd Immunity

On Linux kernels with BPF-LSM enabled, `bowery-ebpf` attaches `lsm/socket_connect` (`block_connect`) alongside `lsm/bprm_check_security`:

- **`block_connect`**: blocks outbound TCP/UDP connections to a specific `(ip, port)` (or all ports when `port = 0`). Loopback, unspecified, multicast, link-local, live pinned peer IPs, and operator `network_allowlist` CIDRs are always protected.
- **`quarantine_host`**: enables TTL-bounded host-wide outbound isolation (`1..=3600s`, default `900s`) while exempting loopback, the agent's own TGID, configured mesh/whisper ports, pinned peer IPs, and exact `network_allowlist` IPs so the operator can always inspect and lift quarantine.
- **`engine = "full"`**: combines `ProcessKillEngine` + `BpfLsmEngine` on Linux (process kill, comm/inode exec blocking, and network isolation together).
- **Observability & remote lift**: query active rules via `bowery_response_state` and manage them with signed `ResponseControl` commands:
  ```bash
  bowery exec response --operator-key ~/.bowery/operator.key --agent-addr <addr> --agent-fp <fp> --agent-pubkey-b64 <pk> --op list
  bowery exec response ... --op lift_quarantine
  bowery exec response ... --op unblock_connect --target 203.0.113.5:443
  ```

### Mesh Herd Immunity (`[response.herd_immunity]`)

When a whisper Q&A round reaches quorum, unseen comparable peers attach an ML-DSA-65 `HerdWitness` signature bound to the privacy-preserving 8-byte `tier1_fp` and `episode_id`. With `enabled = true`, the originator broadcasts a signed `HerdBlock` (`Body::HerdBlock`) with bounded `ttl_hops`. Every receiving agent independently verifies:
1. Freshness (`±5m`), originator signature, and at least `min_quorum` **distinct**, pinned, non-revoked witnesses.
2. Local safety veto: refuses if the binary is `PackagedIntact`, matches a protected path, or already appears at least `local_veto_seen_count` times in the local baseline.

Active herd blocks are visible in `bowery_herd_blocks` and can be cleared via `--op clear_herd`.
