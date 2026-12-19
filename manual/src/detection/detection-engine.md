# Chapter 7: Detection Engine, Provenance & MITRE ATT&CK Coverage

Turn on a naive anomaly detector on a real Ubuntu server, and within half an hour you will want to turn it off again.

First, `cron` wakes up, forks a worker, and PAM reads `/etc/shadow`—firing a credential-theft alert. Five minutes later, `unattended-upgrades` runs `apt upgrade sudo`, rewriting `/etc/sudoers` and upgrading twenty core utilities in `/usr/bin`—firing dozens of "system binary modified" and "sudoers tampered" alerts. Then an engineer logs in over SSH and runs `pkexec` or `sudo systemctl status`, tripping a privilege-escalation rule. By Friday, you have 8,000 alerts, 99.9% of them are Linux doing its job, and a real webshell hiding at line 4,312 goes completely unread.

Every one of those floods actually happened during The Bowery's live fleet trials—and fixing them without opening giant allowlist holes that an attacker could walk right through produced the layered detection architecture in `crates/bowery-analysis`.

---

## 1. Rarity + Live Package Provenance: Why `apt upgrade` Doesn't Cry Wolf

On a server with a stable workload, **binary rarity** is the cheapest, highest-leverage signal available. In `/var/lib/bowery/baseline.db`, Bowery counts how many times each SHA-256 hash has executed and computes a smooth hyperbolic novelty score (`half_life = 8` runs):
- Never seen before (`seen_count = 0`) scores **`1.00`** (`baseline.rarity`).
- Seen once scores **`0.89`**; seen 8 times scores **`0.50`**; seen 72 times drops to **`0.10`**.

Of course, on a fresh server, `/usr/bin/nice` and `/usr/bin/tar` have `seen_count = 0` too. Why alert on a binary that the Debian or Ubuntu package manager put on disk before anyone ever logged in?

At startup, `PackageIndex` indexes `/var/lib/dpkg/info/*.md5sums` (handling modern merged-`/usr` symlinks like `/bin/sh → /usr/bin/dash` and root-owned `/etc/alternatives` links) alongside `/var/lib/dpkg/info/*.conffiles`:

- **`PackagedIntact` (Damped to 15%)**: If `/usr/bin/nice` is owned by `coreutils` and its on-disk hash still matches `coreutils.md5sums`, its `1.00` rarity score is multiplied by **`0.15`** (`→ 0.15`, well below the `0.70` alert threshold). Notice it is *damped*, never zeroed: if `/usr/bin/curl` or `/bin/bash` triggers a behavioral rule (like reverse-shell arguments or being spawned by Nginx), that rule still fires at full `0.95` strength!
- **`PackagedModified` (Immediate `1.00` Tamper Alert)**: That same index gives us one of the strongest detections in the system for free. If `/usr/bin/ssh` is owned by `openssh-client` and its contents **disagree** with `.md5sums`, someone overwrote a system binary—firing **`integrity.packaged_modified` (`1.00`, ATT&CK T1554)** (or **`privesc.setid_packaged_modified`** if setuid-root), which is strictly immune to peer-familiarity damping.

> **From the Field — The 8,432-Alert `apt upgrade` Trap:**
> On `otter1`, `bowery-agent` ran continuously for thirty days while `unattended-upgrades` upgraded 129 packages in the background. Because the agent had loaded `.md5sums` *once at startup*, every upgraded utility (`cp`, `tr`, `date`, `rm`) suddenly disagreed with the agent's in-memory snapshot—generating **8,432 false `1.00` trojanized-binary alerts**!
>
> Today, Bowery snapshots the `(mtime_info_dir, mtime_status)` timestamp pair of `/var/lib/dpkg` *before* loading `.md5sums`, polls those two `stat` calls once a minute to hot-reload the package index automatically, and—in the brief seconds *during* an active `apt` run before the reload finishes—downgrades mismatches on a moved database to `Unknown` rather than falsely accusing `cp` of being trojanized.

### Conffile Housekeeping During Legitimate Upgrades

What about `dpkg` rewriting `/etc/sudoers` when upgrading the `sudo` package itself? Bowery damps a file-write alert by `0.15x` (`0.95 → 0.14`) **only when all three facts hold at the same instant**:
1. The file is registered in `/var/lib/dpkg/info/*.conffiles` (some package is *entitled* to manage it).
2. A `dpkg` transaction is actively running right now (`/var/lib/dpkg/status` moved within the last **2 minutes**—not at 3:00 a.m. outside an upgrade).
3. The writing process binary is itself `PackagedIntact`.

---

## 2. Process Lineage & Dual-Shape Privilege Escalation

### Judging Who Asked: Service Lineage (`lineage.rs`)

`/bin/bash` is `PackagedIntact`. Launched by `sshd`, it is an administrator logging in. Launched by `nginx`, `postgres`, `redis-server`, `php-fpm`, or `gunicorn`, **it is a webshell or RCE exploit**.

Evaluated *after* provenance damping (and resolving multi-call symlinks like BusyBox or `nc.openbsd` across both `argv[0]` and `/proc/<pid>/exe`), four lineage rules catch post-exploitation breakouts immediately:
- **`lineage.service_spawned_shell` (`0.95`)** — A network or database daemon (`nginx`, `apache2`, `caddy`, `haproxy`, `envoy`, `traefik`, `postgres`, `mysqld`, `redis-server`, `mongod`, `postfix`, `named`, etc.) spawns a shell (`sh`, `bash`, `dash`, `zsh`, `ash`, `ksh`, `fish`).
- **`lineage.service_spawned_downloader` (`0.90`)** — A service daemon spawns `curl`, `wget`, `socat`, `nc`, `ncat`, `ftp`, or `tftp`.
- **`lineage.service_spawned_interpreter` (`0.75`)** — A service daemon runs inline script eval (`python -c`, `perl -e`, `ruby -e`, `php -r`, `node -e`, `lua -e`).
- **`lineage.scheduled_downloader` (`0.80`)** — `cron` or `atd` directly spawns a network fetcher or netcat tool.

### Privilege Escalation: Why `sudo` and `pkexec` Look Completely Different

Detecting privilege escalation sounds easy: alert whenever a child process runs with real `uid == 0` while its parent had real `uid != 0`, exempting `sudo` and `su`. Two real Linux behaviors make naive parent checks fail badly:

1. **`sudo` forks an intermediate worker and exits fast**: Often `sudo` exits between the kernel `exec` event and your `/proc/<ppid>/exe` read, and it forks a helper child without `execve`. Bowery's `ProcTable` records `sched_process_fork` edges in memory so it remembers `sudo`'s verified binary without racing `/proc`.
2. **`pkexec` does NOT fork at all**: When a desktop service or admin runs `pkexec`, `pkexec` (setuid-root) runs on PID `5000` with your unprivileged real UID, validates Polkit, and then calls `execve("/usr/bin/dash")` **in place on PID `5000`** with real `uid = 0`! At the moment of transition, PID `5000`'s parent is your unprivileged caller (not setuid), and PID `5000`'s current binary is `dash` (not setuid). On one workstation, missing that shape fired `privesc.uid_transition_no_helper` 206 times in two weeks.
   `ProcTable` therefore keeps **one step of `previous_exe` history per PID**: if PID `5000`'s immediately preceding `exec` was a `PackagedIntact`, setuid-root binary (`/usr/bin/pkexec`), the transition is recognized as sanctioned. An unpackaged binary *named* `pkexec` in `/tmp` fails provenance and fires **`privesc.uid_transition_untrusted_setuid` (`0.95`)**!

#### Concept Explainer: Three Unix Process Shapes That Blind Naive Lineage Trackers (Plus Real vs. Effective UID)

Most textbooks teach Unix process creation as a clean `fork()` immediately followed by `execve()`, with one UID per process. On a real Linux host, security-critical programs violate that textbook picture in three ways—and getting any of them wrong produces hundreds of false alarms or giant detection blind spots:

```text
Shape 1 — Forking Setuid Helper (sudo):
  bash (pid 4100, ruid=1000)
   └─► fork+exec /usr/bin/sudo (pid 4101, ruid=1000, euid=0)   [setuid-root, PackagedIntact]
        └─► fork (pid 4102, intermediate worker — NO execve!)
             └─► fork+exec /usr/bin/apt (pid 4103, ruid=0, euid=0) ◄── ProcTable walks fork edges back to 4101!

Shape 2 — In-Place Re-Exec Helper (pkexec):
  shell (pid 4900, ruid=1000)
   └─► fork+exec /usr/bin/pkexec (pid 5000, ruid=1000, euid=0) [setuid-root, PackagedIntact]
        │  (validates Polkit, calls setresuid(0,0,0), then calls execve() ON THE SAME PID 5000!)
        ▼
       /usr/bin/dash (STILL pid 5000! ruid=0, ppid=4900)       ◄── ProcTable checks previous_exe(5000) == pkexec!

Shape 3 — Ephemeral Fork-Without-Exec Worker (cron + PAM):
  /usr/sbin/cron (pid 800, PackagedIntact)
   └─► fork (pid 19402 — ZERO execve calls! Runs cron's exact memory image for 3ms, reads /etc/shadow, exits)
                                                               ◄── Sanctioning walks forked_from(19402) -> cron!
```

Notice one more crucial detail in Shapes 1 and 2: **Real UID (`ruid`) vs. Effective UID (`euid`)**. When an unprivileged user (`uid 1000`) invokes a `setuid-root` binary like `/usr/bin/passwd` or `/usr/bin/sudo`, the Linux kernel changes the process's *effective* UID (`euid`) to `0` so it can read root files, while keeping its **real UID (`ruid`) at `1000`** to record who actually launched it! Only after `sudo` or `pkexec` authenticates the user and explicitly calls `setuid(0)` / `setresuid(0,0,0)` does `ruid` become `0`.

`bpf_get_current_uid_gid()` inside eBPF returns `current_uid()`—the **real UID**. If a detector accidentally mixed `euid` from one source with `ruid` from `/proc`, *every* normal `passwd` run would look like a root transition while real kernel-exploit `commit_creds(prepare_kernel_cred(0))` escalations could slip between the cracks. Comparing real UID against real UID across `ProcTable`'s fork + `previous_exe` graph catches genuine kernel/daemon escalations cleanly while letting `sudo`, `pkexec`, and 3-millisecond `cron` workers run in silence.

---

## 3. File Writes, Credential Reads & Behavioral Watchdogs

Out of the box—even with an empty `/etc/bowery/agent.toml`—Bowery enforces **38 file and credential rules** plus **6 behavioral detectors**:

### Persistence, Defense Evasion & Credential Files

- **19 File-Write Rules**: Guard `/etc/ld.so.preload` (`0.97`), `authorized_keys` (`0.95`), `/etc/sudoers*` (`0.95`), `/etc/bowery/agent.toml` (`0.95`), `/etc/pam.d/*` (`0.93`), `/proc/<pid>/mem` (`0.92`), crontabs (`0.90`), `/etc/shadow` & `/etc/passwd` (`0.90`/`0.88`), systemd unit directories (`0.85`), SSH private keys (`0.85`), `/var/log/{auth.log,wtmp}` (`0.85`), udev rules (`0.80`), `/dev/watchdog*` (`0.80`), and shell profiles/rc files (`0.70`–`0.80`).
- **19 Credential-Read Rules**: Catch non-sanctioned reads of Bowery keys/seeds (`1.00`), `agent.toml` (`0.95`), `/etc/shadow` (`0.90`), SSH private keys (`0.90`), AWS `credentials` (`0.90`), Kubernetes `kubeconfig` (`0.88`), GnuPG rings (`0.88`), `.pgpass` / `.my.cnf` / `.netrc` / `.git-credentials` / `.dockercfg` / Rails `master.key` (`0.85`), and `.htpasswd` (`0.80`).

> **Why `cron` Doesn't Flood `/etc/shadow` Alerts (Fork-Inherited Exe Resolution):**
> When `cron` starts a job, it forks a worker child; PAM inside that worker reads `/etc/shadow` and exits **3 milliseconds later without ever calling `execve`**. By the time userspace looks, `/proc/<pid>/exe` is gone and there is no `exec` record for that child PID! Because a forked child between `fork()` and `execve()` is guaranteed by the Linux kernel to run its parent's exact ELF image, `reader_is_sanctioned` walks `ProcTable::forked_from(pid)` back to `/usr/sbin/cron`, verifies `/usr/sbin/cron` is `PackagedIntact`, and exempts it cleanly—while still failing closed on any unknown or modified binary.

### Built-In Behavioral Detectors & Custom Operator Watches

You can tune all built-in behavioral thresholds under `[detection]` and layer your own application-specific `inotify` file watches or process matchers under `[monitor]`:

```toml
# /etc/bowery/agent.toml

[detection]
uid_transitions          = true   # Unsanctioned real-UID != 0 -> 0 transitions (0.90-0.95)
discovery_bursts         = true   # >= 5 DISTINCT recon tools (id, ip, ss, uname...) under 1 parent in 1m (0.75)
discovery_window         = "1m"
discovery_threshold      = 5      # Running `id` 500x in a loop is 1 distinct tool -> never false-positives!
defense_tampering        = true   # iptables -F, nft flush ruleset, ufw disable, stopping auditd/bowery (0.90)
mass_writes              = true   # Ransomware: >=50 files across >=5 dirs with novel extension in 1m (0.95)
beacons                  = true   # Low-jitter (CoV <= 0.15) periodic callbacks to <72h destinations (0.85)
beacon_min_novelty_hours = 72     # Naturally ignores long-known NTP & package mirrors
peer_liveness            = true   # Alert (peer.silent, 0.85) when a neighbor goes dark > 5m
peer_grace               = "5m"
repeat_window            = "1h"   # Fold identical file hits into 1 counted report ("and 412 repeats...")

# Add custom application watches (queryable fleet-wide via `SELECT * FROM bowery_monitor_rules`):
[[monitor.file_rules]]
id       = "prod-stripe-webhook-secret"
path     = "/etc/myapp/stripe-webhook.secret"
ops      = ["modify", "attrib", "delete", "move"]
severity = "high"

[[monitor.process_rules]]
id         = "unexpected-socat-tunnel"
exe_prefix = "/usr/bin/socat"
arg_substr = "OPENSSL:"
severity   = "high"
```

---

## 4. Auditing Detection Health & Our Honest MITRE ATT&CK Map

How do you verify whether a rule has ever fired on your fleet—or spot a noisy rule right away? Every compiled rule ID appears in `bowery_detections`, **including rules with zero fires** (because a missing row could hide a broken rule):

```bash
$ bowery exec sql ... --format table \
    --sql "SELECT rule_id, fired, fired_since_install FROM bowery_detections ORDER BY fired_since_install DESC LIMIT 6"
```

```text
rule_id                           fired  fired_since_install
--------------------------------  -----  -------------------
baseline.rarity                   4      118
cred.read_aws                     1      9
lineage.service_spawned_shell     1      1
persist.ld_preload                0      0
persist.kernel_module_untrusted   0      0
defense_evasion.ptrace_inject     0      0
```

Across all 7 kernel probes and 73+ compiled detections, Bowery maps its coverage onto **32 MITRE ATT&CK techniques** (`docs/ATTACK-COVERAGE.md`), generated directly from `crates/bowery-analysis/src/attack.rs` and enforced by CI tests so the documentation can never claim a rule that does not exist in code:
- **12 `Good` techniques** (including Unix Shell lineage, Systemd/Cron/Kernel-Module/`ld.so.preload` persistence, Setuid & Sudo escalation, Log clearing, Tool disabling, `/etc/shadow`, and SSH Private Keys).
- **19 `Partial` techniques** (where specific user-space or memory-only variants exist, explicitly documented per technique).
- **1 `Uncovered` technique** (`T1572` Protocol Tunneling—because `connect` watches TCP state handshakes rather than inspecting encrypted L7 payload bytes).

There is deliberately **no grade above `Good`**. No host sensor covers an ATT&CK technique 100%, and any security product whose matrix glows solid dark-green is inviting you to stop looking.
