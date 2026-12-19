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

---

## 2. Tamper-Evident Hash-Chained Audit Logs (`bowery audit verify`)

Every action attempt—whether `Executed`, `would_execute` (`dry-run`), `AlreadyGone`, `Suppressed`, or `Failed` (including honeytoken `poison-and-kill` / `deny-and-kill` kills)—writes an `fsync`ed JSON line to `/var/log/bowery/audit.jsonl`.

Signing each line individually with the host's Ed25519 key prevents an attacker from *forging* lines, **unless** they simply delete inconvenient lines with `sed -i '/dropper/d' audit.jsonl`! To make line deletion and reordering immediately obvious, `AuditRecord` v2 links every record into a **per-host cryptographic hash chain** via monotonic `seq` (`0, 1, 2...`) and `prev_sig_hex` (the previous entry's 64-byte Ed25519 signature).

Verify an audit log anytime from your workstation:

```bash
$ bowery audit verify /tmp/pulled-web1-audit.jsonl \
    --pubkey-b64 MCowBQYDK2VwAyEA...
```

```text
verified 18 audit envelope(s) for host 25781c94907396bd... (seq 0..=17, hash-chain intact)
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
    --agent-pubkey-b64 MCowBQYDK2VwAyEA... \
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
