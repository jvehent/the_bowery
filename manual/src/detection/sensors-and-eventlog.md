# Kernel Sensors (eBPF) & Local Event Log

The Bowery's kernel telemetry layer (`crates/bowery-ebpf` and `crates/bowery-ebpf-loader`) is designed around two hard production realities:
1. **Cross-Distro & ARM Portability Without CO-RE Fragility**: Raspberry Pi and embedded ARM kernels routinely ship with `CONFIG_BPF_LSM=n` and stripped BTF. Relying solely on BPF-LSM hooks would leave half a mixed fleet blind. Bowery therefore builds its primary observation surface on **stable Linux tracepoints**, layering optional BTF-armed **BPF-LSM (`KRSI`)** hooks on top when the running kernel supports them.
2. **Fail-Closed Layout Verification & Explicit Blindness Alerts**: A tracepoint reading the wrong struct offset produces silent empty paths indistinguishable from an idle machine, and a missing eBPF object makes an agent look healthy while observing nothing. Bowery verifies tracepoint field offsets against `/sys/kernel/tracing/events/.../format` before attaching, counts kernel ring-buffer drops per CPU, and alerts at `0.95` (`probe.sensor_blind`) whenever any sensor degrades.

---

## 1. BPF Object Integrity & All 7 Sensor Probe Slots

### 1.1 Architecture-Neutral BPF ELF Validation (`validate_bpf_object`)

`crates/bowery-ebpf` compiles to little-endian eBPF bytecode (`bpfel-unknown-none`), producing a single architecture-neutral ELF binary that runs identically on `x86_64` and `aarch64` Linux kernels.

At startup, `bowery-ebpf-loader` searches `/usr/local/lib/bowery/bowery-ebpf` and `/usr/lib/bowery/bowery-ebpf` (honoring `BOWERY_BPF_OBJ_PATH` only when `BOWERY_BPF_DEV_MODE` is explicitly set). Before loading a single instruction into the kernel, `validate_bpf_object` calls `symlink_metadata` (refusing symlinks, non-regular files, `uid != 0` ownership, or group/world-writable permissions `mode & 0o022 != 0`) and records the file's SHA-256 into `bowery_probe_status.object_sha256` so fleet-wide sensor skew is caught with one SQL query.

### 1.2 The 7 Kernel Sensor Probe Slots

| Slot | Probe Name | Kernel Hook(s) | RingBuf Size | Wire Struct Size | Kernel-Side Filtering & Semantics |
|---|---|---|---|---|---|
| `0` | **`exec`** | `tracepoint/sched/sched_process_exec` | `256 KiB` | `24 B` (`ExecEvent`) | Emits `pid, ppid, real_uid, ts_ns` on every `execve` / `execveat`. |
| `1` | **`exit`** | `tracepoint/sched/sched_process_exit` | `64 KiB` | `20 B` (`ExitEvent`) | Filtered in-kernel to thread-group leaders (`pid == tid`) so thread churn does not flood the ring. |
| `2` | **`connect`** | `tracepoint/sock/inet_sock_set_state` | `256 KiB` | `68 B` (`ConnectEvent`) | `IPPROTO_TCP` transitions: `DIRECTION_OUT` (`TCP_CLOSE → TCP_SYN_SENT`, capturing `pid, uid, comm`) and `DIRECTION_IN` (`TCP_SYN_RECV → TCP_ESTABLISHED`, recording `pid = 0` because inbound SYN-ACK runs in softirq context). |
| `3` | **`file`** | `tracepoint/syscalls/sys_enter_openat` (+ optional `lsm/file_open`) | `256 KiB` | `284 B` (`FileEvent`) | Uses `PerCpuArray<PathBuf256>` scratch to stay under the 512-byte BPF stack limit. Filters in-kernel to: (a) write-intent opens (`O_WRONLY \| O_RDWR \| O_CREAT \| O_TRUNC \| O_APPEND`), (b) `HONEYTOKEN_BASENAMES` opens, and (c) 24 credential-read path suffixes (`is_secret_path`). When BPF-LSM is active, `lsm/file_open` adds `(kernel_dev, ino)` honeytoken matching + synchronous `-EACCES` blocking. |
| `4` | **`module`** | `tracepoint/module/module_load` | `16 KiB` | `88 B` (`ModuleLoadEvent`) | Captures `pid, uid, taints` bitmask (flagging `TAINT_OOT` / `TAINT_UNSIGNED`), `comm[16]`, and `__data_loc` module `name[56]`. |
| `5` | **`ptrace`** | `syscalls/sys_enter_ptrace` **+** `syscalls/sys_enter_process_vm_writev` | `32 KiB` | `32 B` (`PtraceEvent`) | Filters `ptrace` in-kernel to control-taking requests (`PTRACE_POKETEXT`, `PTRACE_POKEDATA`, `PTRACE_SETREGS`, `PTRACE_ATTACH`, `PTRACE_SEIZE`), ignoring benign `PEEK*`/`GET*`. `process_vm_writev` emits sentinel `0xFFFF_FFFF`. Slot reports `attached = true` iff both tracepoints attach. |
| `6` | **`fork`** | `tracepoint/sched/sched_process_fork` (dual entrypoints) | `64 KiB` | `8 B` (`ForkEvent`) | Bounds-checks `0 < child_pid <= 4,194,304 && child_pid != parent_pid` to feed `ProcTable` parent/child lineage (crucial for fork-without-exec workers like `cron`/PAM and `sudo`). Not written to `events.db`. |

*(A separate `Ebpf` loader instance, `BpfBlocker`, attaches `lsm/bprm_check_security` when `[response] engine = "bpf-lsm"` is configured.)*

---

## 2. Runtime Format Verification, Custom BTF Parser & Secret-Suffix Filtering

### 2.1 Runtime Tracepoint Format Verification

Linux kernel tracepoint ABI layouts occasionally shift across major releases — notably in Linux 6.18, where `sched_process_fork` changed `char parent_comm[16]` to `__data_loc char[]`, shifting `child_pid` from byte offset `44` to `20`.

Before attaching tracepoints, `bowery-ebpf-loader` parses `/sys/kernel/tracing/events/<category>/<event>/format` (falling back to `/sys/kernel/debug/tracing/...`):
- For `sched_process_fork`, it automatically selects either `sched_process_fork` (`offset 44`) or `sched_process_fork_dataloc` (`offset 20`), both compiled into the same BPF ELF.
- For `sys_enter_openat`, `module_load`, `sys_enter_ptrace`, and `sys_enter_process_vm_writev`, any unexpected offset mismatch causes the loader to **refuse attachment** for that slot (`attached = false`), surfacing an explicit `probe.sensor_blind` alert instead of silently reading corrupt pointers.

### 2.2 Zero-Dependency `/sys/kernel/btf/vmlinux` Parser (`btf.rs`)

For BPF-LSM hooks (`lsm/file_open` and `lsm/bprm_check_security`) that traverse `struct linux_binprm *` or `struct file *` to extract `(kernel_dev, ino)`, `crates/bowery-ebpf-loader/src/btf.rs` parses `/sys/kernel/btf/vmlinux` (`BTF_MAGIC = 0xEB9F`) directly in pure Rust to resolve five kernel struct offsets at load time:
`linux_binprm.file`, `file.f_inode`, `inode.i_ino`, `inode.i_sb`, and `super_block.s_dev`.

The loader writes slots `1..=5` into `EXEC_OFFSETS: Array<u32>` **before** writing `EXEC_OFFSETS[0] = 0xB09E_0001` (`OFF_ARMED_MAGIC`), guaranteeing kernel hooks never read half-initialized offsets.

### 2.3 In-Kernel 24-Suffix Credential Filter (`is_secret_path`)

Read-only `openat(O_RDONLY)` syscalls outnumber writes by orders of magnitude, and a 256-iteration backward slash scan inside BPF exceeds verifier complexity budgets on older kernels. `is_secret_path` therefore performs constant-offset component-anchored suffix checks at the tail of the path buffer against **24 high-value credential and self-defense suffixes**:

```text
/shadow          /gshadow           /opasswd          /sudoers
/id_rsa          /id_dsa            /id_ecdsa         /id_ed25519
_key             /authorized_keys   /credentials      /kubeconfig
/.kube/config    /master.key        /.netrc           /.pgpass
/.my.cnf         /.git-credentials  /.htpasswd        /.dockercfg
/secring.gpg     /agent.toml        /identity.key     .seed
```

Because `sys_enter_openat` fires at syscall entry **before** kernel DAC permission checks return `-EACCES`, even a failed `Permission denied` attempt by an unprivileged user or rogue AI coding agent to read `/etc/shadow`, `/etc/bowery/agent.toml`, or `/var/lib/bowery/honeytoken.seed` is captured and alerted!

---

## 3. Per-CPU Drop Accounting & Sensor Self-Attestation (`probe_watchdog`)

- **Kernel Drop Counters**: Whenever `RingBuf::reserve` fails under extreme syscall pressure, the BPF program increments `DROPS: PerCpuArray<u64>` (`DROP_EXEC`, `DROP_EXIT`, `DROP_CONNECT`, `DROP_FILE`, `DROP_FORK`). Userspace sums across all CPUs every `10s` into `bowery_probe_status.kernel_drops` (reporting `NULL` rather than `0` on legacy BPF objects lacking the counter, never conflating *"cannot tell"* with *"zero drops"*).
- **`probe.sensor_blind` Watchdog (`suspicion = 0.95`)**: Polls sensor health every `60s` (after a `30s` startup grace window, repeating hourly while degraded). Fires **`probe.sensor_blind`** if:
  1. No eBPF object was loaded (`NoopEventSource` fallback),
  2. The ring-buffer reader task stopped unexpectedly,
  3. Any of the 7 probes failed to attach (`attached == 0`), or
  4. `kernel_drops` increased since the last check.
  An idle host with `emitted = 0` and `attached = 1` **never** alerts: silence is normal; blindness is an emergency.

---

## 4. Hardened `/proc` Enrichment (`bowery-events/src/enrich.rs`)

On receiving a kernel event, userspace enriches it immediately while the process is still alive:
- **Unlinked & Memfd Hashing (`sha256_for_exec`)**: Reads bytes directly through the `/proc/<pid>/exe` magic link when a binary is unlinked (`" (deleted)"`) or fileless (`"memfd:..."`), preventing TOCTOU substitution where an attacker replaces the path on disk right after `execve`.
- **Spoof-Proof `/proc/<pid>/stat` Parsing**: Because `task->comm` is controllable via `prctl(PR_SET_NAME)` and may contain spaces, parentheses, or newlines (e.g., `"evil) 0 0 ("`), `pid_start_ticks_and_inode` anchors strictly on **`raw.rfind(')')`** before indexing field 9 (`PF_KTHREAD` flags) and field 22 (`starttime` ticks), pairing them with `(kernel_dev, ino)` where glibc `dev_t` is converted to kernel `s_dev` encoding `(major << 20) | minor`.
- **Triage Snapshot**: Captures real `uid` (`/proc/<pid>/status`), `cwd`, `cgroup` (for container attribution), NUL-separated `cmdline` (`64 KiB` cap), 8-level process ancestry (`systemd → sshd → bash → curl`), and open TCP socket peers resolved from `/proc/net/tcp` and `/proc/net/tcp6`.

---

## 5. Bounded WAL SQLite Event Log & Gossiped Tamper Witnessing (`bowery-eventlog`)

Every enriched event (except high-frequency `Fork`) is persisted locally to `/var/lib/bowery/events.db` (`[eventlog]`, separate from `baseline.db`, `WAL` mode, `0600` permissions enforced on `.db`, `-wal`, and `-shm`, `O_NOFOLLOW`):

- **Dual Retention Bounds**: Pruned every `maintenance_interval` (`5m`) by **both** age (`retention = 7d`) and hard row ceiling (`max_rows = 500_000`, ~100 MB on disk), deleting oldest rows by **`ORDER BY seq ASC`** (immune to backward wall-clock/NTP jumps) followed by `PRAGMA wal_checkpoint(PASSIVE)`.
- **Zero-Copy SQL Queries**: `bowery-sql` `ATTACH`es `events.db` read-only at query time (`bowery_events`), so querying a 500,000-row history copies zero tables into memory.
- **Cross-Host Rollback Witnessing (`evade.event_log_rollback`)**:
  - `events.seq` uses SQLite `INTEGER PRIMARY KEY AUTOINCREMENT` (`sqlite_sequence`), which strictly increases across deletions.
  - Each agent periodically signs its `(highest_seq, row_count)` under `bowery/mesh/log-report/v1` and publishes it over gossip (`"log_report"`).
  - Neighbors record each peer's monotonic high-water mark (`LogWitness`). If a root attacker on Host A deletes, truncates, or restores an older backup of `/var/lib/bowery/events.db` so `highest_seq` steps backward, its neighbors detect the regression and raise **`evade.event_log_rollback`**.
