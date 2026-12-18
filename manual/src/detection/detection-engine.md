# Detection Engine, Provenance & MITRE ATT&CK Coverage

`crates/bowery-analysis` and `crates/bowery-baseline` turn raw enriched kernel events into self-explaining security verdicts. Every detection in Bowery adheres to three engineering rules:
1. **Never anchor an exemption on `comm`**: Linux `task->comm` is 16 bytes any process can set via `prctl(PR_SET_NAME, "dpkg")`. Every exemption in Bowery requires a resolved executable path (`/proc/<pid>/exe` or `ProcTable` history) **plus** cryptographic/package provenance (`Provenance::PackagedIntact`), failing **closed** whenever identity cannot be established.
2. **Count repeats; never discard them**: Identical file findings within `repeat_window` (`1h`) fold into one report carrying the exact count, because *"read an SSH key once"* and *"read an SSH key 4,000 times"* are fundamentally different events.
3. **Keep the ATT&CK coverage map provably honest**: `docs/ATTACK-COVERAGE.md` is generated directly from `bowery_analysis::attack::TECHNIQUES`, enforced by CI unit tests checking every compiled rule ID in both directions, with **no grade above `Good`** and an explicit evasion-gap statement on every row.

---

## 1. Baseline Rarity & Pre-Filter Execution Rules

### 1.1 Hyperbolic Rarity Decay (`BinaryScorer`)

Before upserting an observed SHA-256 into `/var/lib/bowery/baseline.db` (`binaries` table), `BinaryScorer` computes a continuous novelty score with `DEFAULT_HALF_LIFE = 8.0`:

```text
rarity(seen_count) = 1.0                                (when seen_count == 0)
                   = 1.0 / (1.0 + seen_count / 8.0)     (when seen_count > 0)
```

- First execution (`seen_count = 0`) scores `1.00`; 1 prior execution scores `0.889`; 8 executions score `0.50`; 72 executions score `0.10` (`baseline.rarity`).
- Short-lived or unlinked processes whose binary exited before hashing fall back to `analyze_without_hash` (`score = 0.50`) and still evaluate all behavioral rules.

### 1.2 Built-In & Operator Execution Rules

Verdict suspicion combines baseline rarity with the maximum triggered rule severity (`Info = 0.1`, `Low = 0.3`, `Medium = 0.6`, `High = 0.9+`):
- **`exec_from_writable_path` (`0.60`)**: Execution from `/tmp/`, `/var/tmp/`, or `/dev/shm/`.
- **`exec_missing_exe_path` (`0.30` / `0.90`)**: Unresolvable `exe_path` (`0.30`), unlinked binary ending in `" (deleted)"` (`0.90`), or anonymous memory execution `memfd:...` (`0.90`).
- **`exec_suspicious_args` (`0.90`)**: Reverse-shell and dropper command-line patterns (`-i >& /dev/tcp/`, `bash -i`, `sh -i`, `nc -e`, `ncat -e`, `-e /bin/sh`, `mkfifo `, `base64 -d|`, `curl | sh`, `curl | bash`, `wget -qO-|`).
- **Operator `[[monitor.process_rules]]`**: Custom AND-conjunctions over `exe_prefix`, `comm`, and `arg_substr`.

---

## 2. Live-Reloading Package Provenance & Housekeeping Damping (`provenance.rs`)

Without package awareness, every first execution of `/usr/bin/nice` or `/usr/bin/cp` scores `1.00`, drowning real intrusions in distro utility noise.

### 2.1 `PackageIndex` & `DbStamp` Upgrade Safety

`PackageIndex::load_system` indexes `/var/lib/dpkg/info/*.md5sums` (handling Debian/Ubuntu merged-`/usr` aliases `/bin → /usr/bin`, `/sbin → /usr/sbin`, `/lib → /usr/lib` and trusted root-owned `/etc/alternatives` symlinks) alongside `/var/lib/dpkg/info/*.conffiles`.

To survive `apt upgrade` without accusing newly upgraded utilities of being trojanized:
1. **Pre-Read Stamp (`DbStamp`)**: Captures the `(mtime_info_dir, mtime_status_file)` pair **before** reading `.md5sums` (kept as an exact pair rather than `max()` so backup restores that step timestamps backward are also detected).
2. **Stale-Snapshot Guard**: If `database_moved()` detects either `mtime` changed since snapshot capture, any hash mismatch is downgraded from `PackagedModified` to **`Provenance::Unknown`** (*"cannot establish mid-upgrade"*, never a false tamper accusation).
3. **1-Minute Hot Reload**: A background task polls `database_moved()` every `60s`, reloads `PackageIndex` on the blocking pool, and atomically swaps `ProvenanceCache` (`8,192` memoized entries).

### 2.2 Provenance Adjustments, Integrity Alerts & Conffile Housekeeping

| Provenance Classification | Effect on Rarity / Verdict | Emitted Rule(s) |
|---|---|---|
| **`PackagedIntact`** | Multiplies rarity score by **`0.15`** (`1.00 → 0.15`, quiet on first run; lineage/arg rules still fire at full weight!) | *(Damps rarity; exempts sanctioned set-id binaries)* |
| **`PackagedModified`** | Forces suspicion to **`1.00`**; immune to mesh `Familiar` damping (`TAMPER_RULES`) | **`integrity.packaged_modified`** (`1.00`, T1554) or **`privesc.setid_packaged_modified`** (`1.00`, T1548.001) |
| **`Unpackaged`** (with `setuid`/`setgid` root) | Flags unauthorized root backdoor binary | **`privesc.setid_unpackaged`** (`0.95`, T1548.001) |
| **`Unknown`** (with `setuid`/`setgid` root) | Medium-confidence set-id warning | **`privesc.setid_unknown_provenance`** (`0.60`) |

**Conffile Housekeeping Damping (`0.15x`)**: Rewriting `/etc/sudoers` during `apt upgrade sudo` damps by `0.15x` (e.g., `0.95 → 0.14`) **if and only if all three hold simultaneously**: (1) the path is registered in `<pkg>.conffiles`, (2) the dpkg database moved within the last **2 minutes** (`transaction_active()`), and (3) the writer executable (when known) is `PackagedIntact`.

---

## 3. Process Lineage & Dual-Shape Privilege Escalation

### 3.1 Service Lineage (`lineage.rs` & `invocation.rs`)

Evaluated *after* provenance damping (so `/bin/sh` spawned by `nginx` scores `0.95`, while `/bin/sh` spawned by `sshd` stays silent as a normal login). Multi-call symlinks (BusyBox, `xtables-nft-multi`, `nc.openbsd`, `python3.12`) are resolved across **both** `argv[0]` and `/proc/<pid>/exe`:
- **`lineage.service_spawned_shell` (`0.95`)**: Network/DB daemon (`nginx`, `apache2`, `httpd`, `caddy`, `haproxy`, `envoy`, `traefik`, `postgres`, `mariadbd`, `mysqld`, `redis-server`, `memcached`, `mongod`, `php-fpm*`, `gunicorn`, `uvicorn`, `puma`, `named`, `postfix`, `exim4`, `dovecot`, etc.) spawns an interactive/POSIX shell.
- **`lineage.service_spawned_downloader` (`0.90`)**: Service daemon spawns `curl`, `wget`, `fetch`, `ftp`, `tftp`, `socat`, `nc`, `ncat`, or `netcat`.
- **`lineage.service_spawned_interpreter` (`0.75`)**: Service daemon spawns one-liner eval (`python -c`, `perl -e`, `ruby -e`, `php -r`, `node -e`, `lua -e`, `awk`).
- **`lineage.scheduled_downloader` (`0.80`)**: `cron` / `crond` / `atd` directly invokes a network transfer/socket utility.

### 3.2 Privilege Transitions: Handling Both `sudo` and `pkexec` (`escalation.rs`, `proc_table.rs`)

Comparing **real** UIDs (`child_uid == 0 && parent_uid != 0`), Bowery distinguishes sanctioned administrative elevation from kernel/userspace privilege escalation exploits across both Linux helper architectures via `ProcTable` (`8,192` entries, `5m` TTL):
1. **`sudo` / `su` Fork Tree**: `sudo` forks a worker PID (which may exit before userspace reads `/proc/<ppid>/exe`) that execs the root target. `ProcTable` records `sched_process_fork` edges so `remembered_parent_exe` walks `ppid → forked_from` back to `/usr/bin/sudo` without racing `/proc`.
2. **`pkexec` In-Place Re-Exec**: `pkexec` does **not** fork; it validates Polkit policy and calls `execve` *in place on the same PID*, leaving `ppid` as the unprivileged desktop caller and `exe` as `/usr/bin/dash`. `ProcTable` retains a 1-step `previous_exe(pid)` slot so `self_exec_privilege_helper` verifies that the PID's immediately preceding image was a setuid-root, `PackagedIntact` helper!

Unsanctioned transitions fire **`privesc.uid_transition_untrusted_setuid` (`0.95`)** or **`privesc.uid_transition_no_helper` (`0.90`)** with an explicit diagnostic (`ParentGone`, `NotSetuid`, or `NotPackaged`).

---

## 4. File-Write, Credential-Read & Behavioral Detectors

### 4.1 19 Built-In File-Write Rules (`file_watch::classify`)

| Rule ID | Score | Monitored Path(s) |
|---|---|---|
| `persist.ld_preload` | `0.97` | `/etc/ld.so.preload` |
| `persist.authorized_keys` | `0.95` | `*/.ssh/authorized_keys*` |
| `privesc.sudoers` | `0.95` | `/etc/sudoers`, `/etc/sudoers.d/*` |
| `evade.bowery_config` | `0.95` | `/etc/bowery/agent.toml` |
| `persist.pam` | `0.93` | `/etc/pam.conf`, `/etc/pam.d/*` |
| `defense_evasion.proc_mem_write` | `0.92` | `/proc/<pid>/mem` |
| `persist.cron` | `0.90` | `/etc/crontab`, `/etc/cron.*/*`, `/var/spool/cron/*` |
| `cred.shadow` / `cred.passwd` | `0.90` / `0.88` | `/etc/shadow`, `/etc/gshadow`, `/etc/passwd` |
| `persist.systemd_unit` / `_lib` | `0.85` | `/etc/systemd/system/*`, `/lib/systemd/system/*`, `/usr/lib/systemd/system/*` |
| `cred.ssh_private_key` | `0.85` | SSH private keys (`id_rsa`, `id_ed25519`, `/etc/ssh/ssh_host_*_key`) |
| `evade.auth_log` / `evade.wtmp` | `0.85` | `/var/log/auth.log`, `/var/log/secure`, `/var/log/{wtmp,btmp,lastlog}` |
| `persist.udev` / `persist.shell_profile` | `0.80` | `/etc/udev/rules.d/*`, `/etc/profile*`, `/etc/bash.bashrc`, `/etc/zsh/*` |
| `evade.watchdog_disarm` | `0.80` | `/dev/watchdog*` |
| `persist.user_rc` / `persist.user_profile` | `0.70` | User `~/.bashrc`, `~/.zshrc`, `~/.profile`, `~/.bash_profile` |

### 4.2 19 Built-In Credential-Read Rules (`file_watch::classify_read`)

Covers `cred.read_bowery_secret` (`1.00`, `identity.key` / `.seed`), `recon.read_bowery_config` (`0.95`, `agent.toml`), `cred.read_shadow` (`0.90`), `cred.read_opasswd` (`0.90`), `cred.read_ssh_private_key` (`0.90`), `cred.read_aws` (`0.90`), `cred.read_gshadow` (`0.88`), `cred.read_kube` (`0.88`), `cred.read_gnupg` (`0.88`), `cred.read_ssh_host_key` (`0.85`), `cred.read_netrc` (`0.85`), `cred.read_pgpass` (`0.85`), `cred.read_mysql` (`0.85`), `cred.read_git` (`0.85`), `cred.read_docker` (`0.85`), `cred.read_rails_master_key` (`0.85`), `cred.read_htpasswd` (`0.80`), `recon.read_sudoers` (`0.70`), and `cred.read_authorized_keys` (`0.60`).

**Three-Step Fork-Safe Reader Resolution**: When a short-lived worker (such as `cron` forking a 3ms PAM worker that reads `/etc/shadow` without calling `execve` and exits) triggers a read, `reader_is_sanctioned` resolves the binary via (1) `/proc/<pid>/exe`, (2) `ProcTable::exe_at(pid)`, and (3) `ProcTable::forked_from(pid)` (because between `fork` and `exec`, a child runs its parent's exact ELF image), granting an exemption **only** if that path is on the rule's sanctioned list **and** `PackagedIntact`.

### 4.3 Behavioral & Fleet Watchdogs (`[detection]`)

- **Reconnaissance Bursts (`discovery.recon_burst`, `0.75`)**: Fires once per window when a single `ppid` invokes `>= 5` **distinct** discovery utilities (out of 44 tracked commands: `id`, `whoami`, `uname`, `ip`, `ss`, `ps`, `lsblk`, `find`, `iptables`, etc.) within `1m`. Running `id` 1,000 times in a shell loop counts as `1` distinct tool and never false-positives.
- **C2 Beaconing (`c2.beacon_new_destination`, `0.85`)**: Fires when `>= 6` outbound connections to `(dst_addr, dst_port)` exhibit mean interval in `10s..=6h`, coefficient of variation `σ / μ <= 0.15`, and destination baseline age `< 72h` (naturally excluding long-known NTP and apt mirrors without hardcoded allowlists).
- **Ransomware Mass-Writes (`0.95`)**:
  - `impact.mass_write_new_extension`: Single PID writes `>= 50` distinct files across `>= 5` directories in `1m` where `>= 70%` share an unfamiliar extension outside the 55-entry `COMMON_EXTENSIONS` set.
  - `impact.ransom_note_fanout`: Single PID writes the exact same filename across `>= 6` directories spanning shallow common-ancestor depth `<= 3` (exempting `PackagedIntact` `dpkg`/`mandb`/`unsquashfs`).
- **Process Injection (`defense_evasion.ptrace_inject`, `0.90`)**: Control-taking `ptrace` or `process_vm_writev` outside `PackagedIntact` debuggers (`gdb`, `lldb`, `strace`, `ltrace`, `systemd-coredump`).
- **Untrusted Kernel Modules (`persist.kernel_module_untrusted`, `0.95`)**: Kernel `module_load` carrying `TAINT_OOT` (`1 << 12`) or `TAINT_UNSIGNED` (`1 << 13`).
- **Wholesale Defense Tampering (`0.85`–`0.90`)**: `defense_evasion.firewall_flushed` (`iptables -F`, `nft flush ruleset`, `ufw disable`), `defense_evasion.security_service_stopped` (`systemctl stop/disable/mask` on `auditd`, `apparmor`, `ufw`, `nftables`, `fail2ban`, `crowdsec`, `falco`, `bowery-agent`, etc.), and `defense_evasion.mac_disabled` (`setenforce 0`, `aa-teardown`).
- **Peer Silence (`peer.silent`, `0.85`)**: Neighbor stops gossiping for `> 5m` (`peer_grace`) while other peers remain reachable. If *all* peers vanish simultaneously, the watchdog attributes the event to local network isolation rather than raising `N` false alerts.

---

## 5. Code-Verified MITRE ATT&CK Coverage Summary

Across 7 kernel probes and 73+ compiled rules, Bowery maps onto **32 MITRE ATT&CK techniques** (**12 `Good`**, **19 `Partial`**, **1 `Uncovered`**) plus 7 substrate/corroboration meta-rules (`baseline.rarity`, `yara.match`, `probe.sensor_blind`, `peer.silent`, `evade.edge_chain_anomaly`, `corroborate.net_inbound_connect`, `corroborate.file_access`):

| Tactic | `Good` | `Partial` | `Uncovered` | Covered Techniques |
|---|---|---|---|---|
| **Initial Access** | 0 | 1 | 0 | Valid Accounts (`T1078`) |
| **Execution** | 1 | 1 | 0 | Unix Shell (`T1059.004`), Python/Scripting (`T1059.006`) |
| **Persistence** | 4 | 4 | 0 | Cron (`T1053.003`), Systemd (`T1543.002`), Kernel Modules (`T1547.006`), SSH Keys (`T1098.004`), Shell Config (`T1546.004`), PAM (`T1556.003`), udev, Binary Tamper (`T1554`) |
| **Privilege Escalation** | 2 | 0 | 0 | Setuid & Setgid (`T1548.001`), Sudo & Sudo Caching (`T1548.003`) |
| **Defense Evasion** | 3 | 4 | 0 | `ld.so.preload` (`T1574.006`), Masquerading (`T1036.005`), Log Clearing (`T1070.002`), Disable Tools (`T1562.001`), Ptrace (`T1055.008`), File Deletion (`T1070.004`), Disable Firewall (`T1562.004`) |
| **Credential Access** | 2 | 1 | 0 | `/etc/passwd` & `/etc/shadow` (`T1003.008`), Private Keys (`T1552.004`), Credentials in Files (`T1552.001`) |
| **Discovery** | 0 | 5 | 0 | System Info (`T1082`), Local Accounts (`T1087.001`), Net Connections (`T1049`), Processes (`T1057`), Net Config (`T1016`) |
| **Lateral Movement** | 0 | 2 | 0 | Remote Services (`T1021`), Alternate Auth Material (`T1550`) |
| **Command and Control** | 0 | 1 | 1 | Application Layer Protocol (`T1071`); **Uncovered**: Protocol Tunneling (`T1572`, no L7 packet inspection) |
| **Impact** | 0 | 2 | 0 | Data Encrypted for Impact (`T1486`), System Shutdown/Reboot (`T1529`) |

See [`docs/ATTACK-COVERAGE.md`](https://github.com/jvehent/the_bowery/blob/main/docs/ATTACK-COVERAGE.md) in the repository for per-technique evasion boundaries, and run `BOWERY_UPDATE_DOCS=1 cargo test -p bowery-analysis` whenever adding or modifying rules.
