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

Look at `events.seq`: it uses SQLite `INTEGER PRIMARY KEY AUTOINCREMENT`, which tracks its high-water mark in `sqlite_sequence` and **never reuses sequence numbers** across normal retention pruning. Periodically, each agent signs its current `(highest_seq, row_count)` with its Ed25519 key (`bowery/mesh/log-report/v1`) and publishes that `LogReport` to its gossip neighbors.

Every neighbor remembers the highest sequence number you ever attested to (`LogWitness`). If a root attacker deletes `events.db` or restores an old backup so `highest_seq` drops from `412,890` back to `15`, every neighbor immediately notices the regression and raises **`evade.event_log_rollback`**! You cannot quietly retract a history your neighbors have already witnessed.
