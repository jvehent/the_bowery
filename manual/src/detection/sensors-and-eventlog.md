# Chapter 6: Kernel Sensors (eBPF) & Local Event Log

Ask an experienced responder what worries them most about an endpoint security agent, and they rarely say *"missing an exotic zero-day."* They say: *"Finding out after a breach that the agent on that server stopped recording three weeks ago, while every health dashboard stayed green."*

That exact failure happened once on The Bowery's own test fleet. Two Raspberry Pis ran for days without their compiled eBPF kernel object installed: `bowery-agent` logged a single `WARN` line at startup, fell back to an empty event source, kept gossiping over port `9901`, kept answering SQL queries with zero rows, and looked completely healthy from the outside—while observing nothing at all.

Everything in Bowery's kernel telemetry layer (`bowery-ebpf`, `bowery-ebpf-loader`, `bowery-events`, and `bowery-eventlog`) is built around making **quiet** hosts and **blind** hosts unmistakably different, while running cleanly across everything from cloud `x86_64` VMs to `aarch64` Raspberry Pis.

---

## 1. Why Tracepoints First, BPF-LSM Second

Modern Linux offers two ways to hook security-relevant kernel operations with eBPF: **BPF-LSM** (Kernel Runtime Security Instrumentation, or KRSI) and **kernel tracepoints**.

BPF-LSM hooks are wonderful—they sit right on kernel `struct file *` and `struct inode *` objects and can block operations synchronously with `-EPERM`—and they have one fatal flaw if you rely on them exclusively: **Raspberry Pi OS and many embedded ARM kernels ship with `CONFIG_BPF_LSM=n`**. An EDR that only watches files through BPF-LSM is completely blind to persistence, credential theft, and ransomware on half of a mixed homelab or edge fleet.

Bowery therefore builds its **entire observation surface on seven stable kernel tracepoint slots** (which work on every modern Linux `>= 5.13` kernel, `x86_64` and `aarch64` alike, without `CAP_SYS_ADMIN`), and layers optional BTF-armed **BPF-LSM hooks** on top for inode-level honeytoken blocking and execution prevention when the kernel supports them.

### What the Seven Kernel Probe Slots Watch

```text
  Slot 0: exec     (sched/sched_process_exec)      ──► Every execve / execveat (24 B)
  Slot 1: exit     (sched/sched_process_exit)      ──► Thread-group leader exits (20 B)
  Slot 2: connect  (sock/inet_sock_set_state)      ──► Outbound SYN_SENT & Inbound ESTABLISHED TCP (68 B)
  Slot 3: file     (syscalls/sys_enter_openat      ──► Write-intent opens, 24 secret suffixes,
                    + optional lsm/file_open)          & honeytoken basenames/inodes (284 B)
  Slot 4: module   (module/module_load)            ──► Kernel module loads + taint bitmask (88 B)
  Slot 5: ptrace   (sys_enter_ptrace +             ──► Control-taking ptrace (ATTACH/POKETEXT/SETREGS/SEIZE)
                    sys_enter_process_vm_writev)       & cross-process memory writes (32 B)
  Slot 6: fork     (sched/sched_process_fork)      ──► Parent -> child fork edges for ProcTable lineage (8 B)
```

One compiled eBPF ELF (`crates/bowery-ebpf/target/bpfel-unknown-none/release/bowery-ebpf`) targets architecture-neutral BPF bytecode—meaning **you compile the kernel sensor once on one Linux machine and ship that exact file to both Intel/AMD servers and ARM64 Pis**.

### Refusing to Read Garbage: Runtime Tracepoint Verification

Using syscall and scheduler tracepoints instead of CO-RE BTF raises a subtle hazard: occasionally, a new Linux kernel version changes a tracepoint's struct layout. For example, between Linux 6.12 and Linux 6.18, `sched_process_fork` changed `parent_comm` from a fixed `char[16]` array to a dynamic `__data_loc` field, shifting `child_pid` from byte offset `44` to byte offset `20`! If an eBPF probe blindly reads offset `44` on Linux 6.18, it reads garbage bytes without crashing—silently corrupting process ancestry or returning empty file paths that look just like an idle server.

Before attaching a single tracepoint, `bowery-ebpf-loader` reads the running kernel's own `/sys/kernel/tracing/events/<category>/<event>/format` file:
- For `sched_process_fork`, it automatically picks the matching BPF entrypoint (`offset 44` vs. `offset 20`), both bundled inside the same ELF.
- For `sys_enter_openat`, `module_load`, `ptrace`, and `process_vm_writev`, if any field offset ever disagrees with what the BPF program expects, the loader **refuses to attach that probe** (`attached = 0`) so the watchdog raises a loud `probe.sensor_blind` alert instead of serving silent lies.

#### Concept Explainer: Tracepoints vs. BTF (`BPF Type Format`) vs. BPF-LSM (`KRSI`)

Linux kernel observability documentation often tosses around `tracepoints`, `BTF`, `CO-RE`, and `BPF-LSM (KRSI)` as if every systems engineer lives inside kernel mailing lists. Here is how the three mechanisms actually differ—and why Bowery layers them deliberately:

- **Kernel Tracepoints (Stable Event Hooks)**: Tracepoints (`sched_process_exec`, `sys_enter_openat`, `inet_sock_set_state`) are static instrumentation markers placed inside the kernel C source by Linux subsystem maintainers. They work on almost every kernel without special boot flags, and expose a plain-text schema file under `/sys/kernel/tracing/events/.../format` listing the exact byte offset of every argument. Their limitation is that they **only observe** (a tracepoint can never block a syscall) and syscall tracepoints see raw user-supplied path strings rather than resolved kernel VFS inodes.
- **BTF (`BPF Type Format` — Self-Describing Kernel Structs)**: Historically, if an eBPF program wanted to chase a kernel pointer—like walking `struct linux_binprm *bprm → bprm->file → f_inode → i_ino`—you had to install hundreds of megabytes of `linux-headers-$(uname -r)` and compile C/BPF code *on each target machine*, because kernel struct layouts shift across kernel versions and `CONFIG_*` flags. **BTF** (`/sys/kernel/btf/vmlinux`) solves this by embedding a compact (~5 MiB) binary dictionary of every struct, union, and field byte offset directly inside the running kernel image. Bowery includes its own zero-dependency pure-Rust BTF parser (`crates/bowery-ebpf-loader/src/btf.rs`) that reads `/sys/kernel/btf/vmlinux` at startup, extracts the five exact struct offsets needed to reach `(s_dev, i_ino)`, writes them into an eBPF `EXEC_OFFSETS` array, and sets an atomic `0xB09E_0001` "armed" magic word last so kernel hooks never read half-initialized offsets.
- **BPF-LSM / KRSI (Synchronous VFS Security Hooks)**: Introduced in Linux 5.7 (*Kernel Runtime Security Instrumentation*), **BPF-LSM** lets eBPF programs attach directly to the same Linux Security Module hooks (`lsm/file_open`, `lsm/bprm_check_security`) used by SELinux and AppArmor. Because LSM hooks fire *after* the kernel VFS has resolved symlinks, hardlinks, and `openat2` relative directory descriptors into a concrete `(device, inode)` pair—and *before* the operation is permitted—a BPF-LSM program returning `-EACCES` or `-EPERM` stops an attacker dead in kernel space. Because some ARM distributions (like Raspberry Pi OS) compile kernels with `CONFIG_BPF_LSM=n`, Bowery treats tracepoints as the universal baseline and activates BPF-LSM automatically whenever `bowery doctor` sees `bpf` in `/sys/kernel/security/lsm`.

#### Concept Explainer: Why Inbound TCP Connections Have `pid = 0` in the Kernel (`softirq` Context)

If you inspect `bowery_events` for `kind = 'connect'`, you will notice a striking asymmetry: **outbound** rows (`direction = 'out'`) carry the exact `pid`, `uid`, and `comm` (`curl`, `ssh`), whereas **inbound** rows (`direction = 'in'`) always record `pid = 0`. Why doesn't the kernel probe just call `bpf_get_current_pid_tgid()` on inbound connections too?

Trace what the CPU is actually doing at both moments:
- **Outbound (`TCP_CLOSE → TCP_SYN_SENT`)**: A user process calls `connect(fd, ...)`. That CPU core is executing a synchronous system call *on behalf of that thread*, so the kernel's `current` task pointer (`bpf_get_current_pid_tgid()`) reliably names the process opening the socket.
- **Inbound (`TCP_SYN_RECV → TCP_ESTABLISHED`)**: A remote client sends the final `ACK` packet of the three-way handshake to your server's network card. The NIC fires a hardware interrupt, and the Linux network stack processes that packet inside an asynchronous **software interrupt (`NET_RX_SOFTIRQ`)**—borrowing the stack of *whatever completely unrelated user thread happened to be scheduled on that CPU core at that microsecond*! Calling `bpf_get_current_pid_tgid()` inside `softirq` would randomly frame `postgres`, `systemd-journald`, or `pid 0 (swapper)` for accepting an incoming SSH packet, while the actual `sshd` daemon hasn't even woken from `accept4()` yet.

Leaving inbound `pid = 0` is the only honest answer a single kernel can give—and it is the exact reason Bowery's **`net.inbound_connect` Whisper round** (Chapter 4) asks the *connecting peer* to look up its outbound `connect` row, recovering the true initiating `pid` and `exe_path` from the one machine whose kernel ran in syscall context!

---

## 2. Filtering in the Kernel: Catching Credential Reads Without Drowning

Every busy Linux server executes tens of thousands of read-only `openat(O_RDONLY)` syscalls per second—shared libraries, locale files, `/proc` stats, timezone data. Shipping every file read across a kernel ring buffer would saturate CPU and drop real events. Yet if you filter *only* to write-intent opens (`O_WRONLY | O_RDWR | O_CREAT`), an attacker running `cat /etc/shadow` or `scp ~/.aws/credentials` is completely invisible!

How do you filter for sensitive reads inside eBPF when the Linux BPF verifier rejects backward 256-byte string loops as too complex?

Bowery solves this in `is_secret_path` by anchoring **constant-offset suffix checks** at the end of the path string right inside the kernel tracepoint. Only read-only opens whose final path component matches one of **24 high-value credential and self-defense suffixes** cross the ring buffer to userspace:

- **System & auth secrets**: `/shadow`, `/gshadow`, `/opasswd`, `/sudoers`
- **SSH & GPG material**: `/id_rsa`, `/id_dsa`, `/id_ecdsa`, `/id_ed25519`, `_key`, `/authorized_keys`, `/secring.gpg`
- **Cloud, DB & app tokens**: `/credentials` (AWS), `/kubeconfig`, `/.kube/config`, `/.pgpass`, `/.my.cnf`, `/.netrc`, `/.git-credentials`, `/.dockercfg`, `/.htpasswd`, `/master.key` (Rails)
- **Bowery's own secrets**: `/agent.toml`, `/identity.key`, `.seed`

> **Tip — Why Syscall-Entry Filtering Catches Unprivileged Snooping Too:**
> Because `sys_enter_openat` fires when the syscall *enters* the kernel—**before** Linux checks Unix file permissions and returns `-EACCES (Permission denied)`—an unprivileged web user or rogue coding agent running `cat /etc/shadow` or `cat /etc/bowery/agent.toml` triggers an immediate alert *even though the kernel blocked their read*!

#### Concept Explainer: Outsmarting the Linux eBPF Verifier (The 512-Byte Stack Cap & Suffix Anchoring)

Why couldn't Bowery just allocate a `char path[256]` buffer on the stack inside `sys_enter_openat` and write a normal `for` loop scanning for `'/'` to extract the filename? Because eBPF code does not run like normal C or Rust—before a single instruction is allowed into Ring 0, it must pass the **Linux Kernel eBPF Verifier**.

The verifier is an in-kernel static analyzer that performs symbolic execution across **every possible branch path** of your program to prove mathematically that it can never dereference an out-of-bounds pointer, leak uninitialized kernel memory, or loop forever (up to a strict 1-million verified-instruction complexity ceiling). Two hard verifier constraints shaped Bowery's `file` probe:

1. **The 512-Byte Stack Ceiling → Lock-Free `PerCpuArray` Scratchpads**:
   Every eBPF program in Linux gets a total call stack of **512 bytes**. A single `FileEvent` struct containing a 256-byte path plus PID, flags, and timestamps (`284 bytes`) eats more than half the stack before calling a single helper! To keep stack usage near zero without introducing lock contention across 64 CPU cores, Bowery allocates `PATH_SCRATCH: PerCpuArray<PathBuf256>`. Because eBPF programs run with kernel preemption/migration disabled on their current core, each physical CPU core owns its own private slot in `PerCpuArray`—giving lock-free, zero-stack-cost scratch memory at full hardware speed.
2. **Verifier Path Explosion → Constant-Offset Suffix Anchoring**:
   When we first wrote a 256-iteration loop scanning a user path buffer to locate the final `'/'` basename and compare it against 24 credential patterns, **the eBPF verifier chewed on the program for eight seconds and rejected it**! Each conditional branch inside a variable-length string loop multiplies the number of symbolic register states the verifier has to prove safe.
   Look at what happens when you flip the problem around: `bpf_probe_read_user_str_bytes` already returns the exact NUL-terminated string length `len` (`1..=256`)! To test whether `path` ends with `"/shadow"` (`7` bytes), there is **no loop at all**—you simply check `len >= 7`, index straight to `buf[(len - 7) & 0xFF]`, and compare 7 fixed bytes! Twenty-four constant-offset tail checks compile down to straight-line bounds-masked loads that the verifier proves safe in milliseconds and the CPU executes in nanoseconds.

---

## 3. Sensor Self-Attestation: Telling Quiet From Blind

How do you know—right now, across twenty servers—that every kernel sensor is actually watching?

First, inside the kernel, every `RingBuf::reserve` failure increments a per-CPU `DROPS` counter map, which userspace sums every `10 seconds`. Second, `probe_watchdog` checks all seven probe slots every minute and raises **`probe.sensor_blind` (`suspicion = 0.95`)** if the eBPF ELF is missing, if any probe failed to attach, if the ring reader stopped, or if `kernel_drops` climbed.

You can audit your entire fleet's sensor health and verify that every node is running the exact same eBPF object hash with one query:

```bash
$ bowery exec sql --fanout \
    --operator-key ~/.bowery/operator.key \
    --agent-addr 100.64.0.10:9902 --agent-fp ... --agent-pubkey-b64 ... \
    --format table \
    --sql "SELECT _agent_name, probe, attached, emitted, kernel_drops, substr(object_sha256,1,12) AS bpf_sha
           FROM bowery_probe_status WHERE probe IN ('exec', 'file', 'connect')"
```

```text
_agent_name  probe    attached  emitted  kernel_drops  bpf_sha
-----------  -------  --------  -------  ------------  ------------
otter1       connect  1         14820    0             7c91e04b2a18
otter1       exec     1         39104    0             7c91e04b2a18
otter1       file     1         82411    0             7c91e04b2a18
legolas      connect  1         2109     0             7c91e04b2a18
legolas      exec     1         6412     0             7c91e04b2a18
legolas      file     1         11308    0             7c91e04b2a18
```

If one host shows a different `bpf_sha`, you immediately know an upgrade replaced `bowery-agent` on that machine while leaving a stale `bowery-ebpf` object behind!

---

## 4. Hardened `/proc` Enrichment: Catching Ephemeral & Spoofed Processes

When an `exec` or `file` event pops off the ring buffer, `bowery-events` enriches it immediately while the process is still alive—capturing its command line, working directory, real UID, cgroup (to identify Docker/Kubernetes containers), eight levels of parent ancestry (`systemd → sshd → bash → python3`), and open TCP sockets (`/proc/net/tcp` decoded into human `IP:port` peers).

Two subtle attacker tricks are handled right in the enrichment path:
1. **Deleted & Fileless Binaries (`memfd:`)**: Dropper scripts routinely unlink their payload right after launch (`/proc/<pid>/exe -> /tmp/pwn (deleted)`) or execute straight from RAM via `memfd_create`, then write a benign file at `/tmp/pwn` hoping the EDR hashes the decoy path. When Bowery sees `" (deleted)"` or `"memfd:"`, `sha256_for_exec` hashes the open kernel inode directly through `/proc/<pid>/exe` rather than the path string on disk.
2. **Parenthesis Injection in Process Names**: Linux `/proc/<pid>/stat` formats a process name inside parentheses: `1234 (my_prog) S 1233 ...`. Because an attacker can call `prctl(PR_SET_NAME, "evil) 0 0 (")` to shift space-separated column indices and spoof their `starttime` or kernel-thread flags, Bowery's parser always anchors after the **last** closing parenthesis (`raw.rfind(')')`) before reading `PF_KTHREAD` or `starttime`.

---

## 5. The Local Event Log (`events.db`) & Peer Tamper Witnessing

Alerts tell you *that* something bad happened at `14:32:09`; they cannot tell you every benign command, exit code, and network connection that happened on that machine between `14:31:00` and `14:35:00`.

That timeline lives in `/var/lib/bowery/events.db`—an append-only WAL SQLite database configured under `[eventlog]`:

```toml
# /etc/bowery/agent.toml
[eventlog]
enabled              = true
path                 = "/var/lib/bowery/events.db"
retention            = "7d"        # Prune rows older than 7 days
max_rows             = 500000      # Hard disk cap (~100 MB); lower to 100000 on Pi SD cards
maintenance_interval = "5m"        # Background prune + passive WAL checkpoint
queue_capacity       = 4096        # Sheds & counts drops rather than stalling detection
```

When you run `SELECT * FROM bowery_events`, `bowery-sql` `ATTACH`es `events.db` read-only in place—copying zero rows into memory and using real B-tree indexes on `(kind, ts_ms)`, `(pid, ts_ms)`, and `(dst_addr, dst_port)`.

### How Neighbors Notice If `root` Wipes `events.db`

Wait: if `events.db` sits locally on each host, couldn't an intruder who escalates to `root` delete `/var/lib/bowery/events.db` (or `DELETE FROM events WHERE ts_ms > ...` and recreate it) to erase their tracks?

Look at `events.seq`: it uses SQLite `INTEGER PRIMARY KEY AUTOINCREMENT`, which tracks its high-water mark in `sqlite_sequence` and **never reuses sequence numbers** across normal retention pruning. Periodically, each agent signs its current `(highest_seq, row_count)` with its ML-DSA-65 key (`bowery/mesh/log-report/v1`) and publishes that `LogReport` to its gossip neighbors.

Every neighbor remembers the highest sequence number you ever attested to (`LogWitness`). If a root attacker deletes `events.db` or restores an old backup so `highest_seq` drops from `412,890` back to `15`, every neighbor immediately notices the regression and raises **`evade.event_log_rollback`**! You cannot quietly retract a history your neighbors have already witnessed.

### File Lifecycle Mutations, Entropy Sampling & Boot-Time Sweep

Beyond `sys_enter_openat`, Linux agents attach tracefs-verified mutation tracepoints (`PROBE_FILE_MUT`, 8 kernel probes total):
- `sys_enter_renameat2` / `renameat` / `rename` → rename destination paths (`impact.mass_rename_encrypt` + watched-path write checks)
- `sys_enter_unlinkat` / `unlink` → deletion paths (`evade.sensitive_unlink` for logs, shell histories, and `/var/lib/bowery/`, plus `impact.mass_unlink_wipe`)
- `sys_enter_fchmodat` / `chmod` → filtered in-kernel to `mode & 0o6000 != 0` (`privesc.chmod_setid`, suppressed only during active package upgrades)

When a process writes many non-compressed files across multiple directories without renaming extensions, the pipeline samples up to 8 regular files (max 4 KiB each, opened with `O_NOFOLLOW`) and computes Shannon entropy; if ≥ 6 samples measure ≥ 7.5 bits/byte, **`impact.high_entropy_sweep`** fires. Journald binary log directories (`/var/log/journal/`, `/run/log/journal/`) are also watched (`evade.journal_log`, `evade.journal_log_volatile`). Finally, on Linux startup (`[detection] startup_sweep = true`), a bounded sweep scans `/etc/systemd/system`, `/etc/cron.d`, and standard exec/temp directories for suspicious units (`persist.startup_suspicious_unit`) and unowned/modified set-id binaries (`privesc.startup_unowned_setid`) planted before the agent launched.
