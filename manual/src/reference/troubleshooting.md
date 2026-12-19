# Chapter 18: Troubleshooting & Diagnostic Runbooks

When something in a distributed system behaves unexpectedly, guessing wastes hours. Every symptom below comes from real operational experience running The Bowery across Ubuntu servers, cloud VMs, and Raspberry Pis—paired with the exact query or command that proves the root cause in seconds.

---

## 1. Sensor & Kernel Probe Symptoms

### Symptom: You Receive a `probe.sensor_blind` Alert (`suspicion = 0.95`)

**What it means:** The agent is running and reachable, and one or more of its seven kernel eBPF probes is **not observing the host** (missing BPF object, failed tracepoint attachment, stopped ring reader, or kernel ring-buffer drops).

**Diagnose in 10 seconds:**

```bash
$ bowery exec sql ... --format table \
    --sql "SELECT probe, watching, attached, emitted, kernel_drops, stopped_reason, object_path
           FROM bowery_probe_status"
```

- **`object_path` is empty / NULL**: `bowery-agent` couldn't find `bowery-ebpf` at `/usr/lib/bowery/bowery-ebpf` or `/usr/local/lib/bowery/bowery-ebpf` (or rejected it because it was a symlink or group/world-writable). Build `./scripts/build-ebpf` and install it `0644` owned by `root:root`.
- **Every probe shows `attached = 0`**: Run `sudo bowery doctor` and `sudo journalctl -u bowery-agent -n 80`. Usually either `/sys/kernel/tracing` isn't mounted, or a custom systemd unit stripped `CAP_BPF` / `CAP_PERFMON`.
- **`kernel_drops > 0`**: An intense fork/open storm temporarily outran userspace ring draining. Check whether `bowery.slice` CPU weight was throttled.

---

### Symptom: All 7 Probes Say `attached = 1`, Yet a Newer Rule Never Fires

**What happened:** `bowery-agent` (userspace) and `bowery-ebpf` (kernel bytecode) live in two separate files on disk. If you upgraded `/usr/bin/bowery-agent` by hand and forgot to copy the newer `bowery-ebpf` ELF, all seven old tracepoints attach happily—without the new kernel filter logic!

**Prove it across the whole fleet:**

```bash
$ bsql "SELECT _agent_name, DISTINCT object_sha256 FROM bowery_probe_status"
```

If five servers built from the same git commit return two different `object_sha256` hashes, you found the stale node. Redeploy the full `.deb` package.

---

### Symptom: `bpf-linker` Exits 0, Yet `build-ebpf` Refuses the Output (Missing `.BTF`)

**What happened:** Unpinned `cargo install bpf-linker` pulled a version linked against a newer LLVM major than `crates/bowery-ebpf/rust-toolchain.toml`, causing `bpf-linker` to silently strip `.BTF`.

**Fix:**

```bash
cargo install bpf-linker --version 0.10.4 --locked --force
./scripts/build-ebpf
```

---

## 2. Startup Crashes & `systemd` Sandbox Symptoms

### Symptom: `bowery-agent` or `bowery-console` Crashes Immediately With `SIGILL` (`Illegal instruction`)

**What happened:** The binary was compiled with `--features llm-llama-cpp` and `-C target-cpu=native` on a machine with AVX2 / AVX-512 instructions, then copied onto an older VM or different CPU generation that lacks them.

**Fix:** Either build directly on the target CPU family with `RUSTFLAGS='-C target-cpu=native'`, or omit `-C target-cpu=native` when building portable multi-host packages.

---

### Symptom: `systemd` Reports `code=killed, status=31/SYS` (`SIGSYS`) on Startup

**What happened:** Linux seccomp (`SystemCallFilter` in `bowery-agent.service`) killed the process for calling a blocked syscall—almost always `fchown` (called by SQLite when creating `-wal`/`-shm` files as root) or `bpf` / `perf_event_open` / `pidfd_open` on an outdated unit file.

**Fix:** Sync `/lib/systemd/system/bowery-agent.service` with `deploy/systemd/bowery-agent.service`, making sure the re-allow lines appear **after** `~@privileged @resources`:

```ini
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallFilter=@chown
SystemCallFilter=bpf perf_event_open pidfd_open pidfd_send_signal
```

Then run `sudo systemctl daemon-reload && sudo systemctl restart bowery-agent`.

---

### Symptom: Agent Refuses to Start on a Raspberry Pi When `engine = "bpf-lsm"` Is Configured

**What happened:** Raspberry Pi kernels ship `CONFIG_BPF_LSM=n`. When you explicitly ask `[response]` for `engine = "bpf-lsm"`, Bowery fails closed at boot rather than letting you believe exec-blocking is armed when it isn't.

**Fix:** Switch `[response] engine = "process-kill"` on non-LSM ARM nodes (`pidfd` `SIGKILL` works everywhere without BPF-LSM).

---

### Symptom: Custom `[[honeytokens.lures]]` Fail With `Read-only file system (os error 30)`

**What happened:** `bowery-agent.service` runs under `ProtectSystem=strict` and `ProtectHome=yes`, permitting writes only to `/var/lib/bowery`, `/var/log/bowery`, and `-/var/opt`.

**Fix:** Add a systemd drop-in `/etc/systemd/system/bowery-agent.service.d/honeytoken-paths.conf`:

```ini
[Service]
ReadWritePaths=-/opt/my-service -/srv/ci-runner
```

Reload systemd and restart `bowery-agent`.

---

## 3. Alert Noise & Mesh Voting Symptoms

### Symptom: Every Ordinary Binary (`/usr/bin/nice`, `/usr/bin/bowery`) Alerts at `1.00`

Check two things in order:
1. **Was `/usr/bin/bowery` copied with `scp` instead of installed via `.deb`?** Run `dpkg -S /usr/bin/bowery`. If `dpkg` says `no path found matching pattern`, the binary genuinely has no package owner—reinstall via `./scripts/build-install-operator` or `install-agent.sh` so `dpkg` tracks its `.md5sums`.
2. **Did the provenance index load at startup?** Check `sudo journalctl -u bowery-agent | grep "package provenance"`. On Debian/Ubuntu you should see `package provenance index loaded executables=...`. (On non-dpkg distributions without `/var/lib/dpkg/info/*.md5sums`, first executions score pure baseline rarity until `baseline.db` warms up.)

---

### Symptom: Neighbors Keep Returning `Refused` (`peers_refused`) Instead of Confirming Alerts

**What happened:** Nothing is broken—those peers are under 3 days old! Remember `CoverageBar`: an agent refuses to vote *"never seen it"* until its baseline holds `>= 64` binaries (`min_baseline_binaries`) **and** is at least `72h` old (`min_baseline_age`). Leave them running; once their baseline crosses 72 hours, they join quorum voting automatically.

---

### Symptom: Alerts Display `?0/2` (`"could not check"`) in `bowery alerts history`

**What happened:** You ran an unpackaged binary on an `x86_64` host and the only peers asked were `aarch64` Pis (or vice versa). Because unpackaged binaries have no `dpkg` package name for `Familiar` matching and raw ELF hashes never match across CPU architectures, peers land in `peers_incomparable`. Check your cluster's architecture balance with:

```sql
SELECT platform, COUNT(*) AS peers, SUM(comparable) AS can_compare
FROM bowery_mesh_peers GROUP BY platform;
```

---

## 4. Quick Lookup: `--via` Dropbox Reverse-SQL Error Codes

When running `bowery exec sql --via <dropbox:443> ...` against an untrusted `[edge]` node:

| Error Returned | Meaning & Fix |
|---|---|
| `peer_unreachable` | Target edge agent isn't connected to `bowery-dropbox:443` right now. Check UDP/443 firewall rules and `journalctl -u bowery-agent` on the edge box. |
| `policy_denied` | Either `[edge] allow_reverse_sql` is still `false` (the default!) on the edge host, you passed `--fanout` (forbidden over dropbox), or your operator key isn't in `operators_pubkeys_b64` on **both** `dropbox.toml` and the edge host's `agent.toml`. |
| `rate_limited` | Two reverse-SQL queries (`MAX_INFLIGHT_SQL_PER_EDGE = 2`) are already running on that edge host. Wait a few seconds and retry. |
| `resource_exhausted` | Result exceeded `reverse_sql_max_chunks` (`512` chunks, ~131,000 rows). Add a `WHERE` clause or `LIMIT`. |
