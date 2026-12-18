# Troubleshooting & Diagnostic Runbooks

When an observation, mesh vote, or daemon behavior looks unexpected, follow these targeted diagnostic procedures.

---

## 1. Sensor & eBPF Diagnostics

### 1.1 Alert: `probe.sensor_blind` (`suspicion = 0.95`)

**Meaning**: One or more of the 7 kernel sensor slots is unattached, no eBPF object was found (`NoopEventSource`), the ring-buffer reader stopped, or `kernel_drops` incremented.

**Runbook**:
1. Query live probe self-attestation:
   ```sql
   SELECT probe, watching, attached, emitted, parse_failed, kernel_drops,
          stopped_reason, object_path, object_sha256
   FROM bowery_probe_status
   ```
2. **`object_path` is NULL / missing**: Install the architecture-neutral BPF ELF (`./scripts/build-ebpf`) to `/usr/lib/bowery/bowery-ebpf` or `/usr/local/lib/bowery/bowery-ebpf` owned by `root:root` (`0644`, never a symlink or group/world-writable).
3. **`attached = 0` on specific tracepoints**: Run `sudo bowery doctor` to check `tracefs` (`/sys/kernel/tracing`), `CAP_BPF` + `CAP_PERFMON` in `bowery-agent.service`, and journal logs (`sudo journalctl -u bowery-agent -n 100`) for tracepoint format verification mismatches.
4. **`kernel_drops > 0`**: The host experienced an extreme syscall burst exceeding ring-buffer drain rate; check CPU contention inside `bowery.slice`.

### 1.2 All 7 Probes Report `attached = 1`, Yet Newer Detections Never Fire

**Cause**: `bowery-agent` and `bowery-ebpf` deploy as separate files. Upgrading the userspace binary while leaving an older `bowery-ebpf` ELF on disk yields 7 attached probes missing newer kernel filters (e.g., secret-read suffixes or honeytoken basename maps).

**Diagnosis**: Check sensor hash parity across the fleet:
```sql
SELECT _agent_name, DISTINCT object_sha256 FROM bowery_probe_status
```
More than one `object_sha256` across hosts built from the same commit indicates deploy skew. Rebuild with `./scripts/build-ebpf` and redeploy the `.deb` / tarball.

### 1.3 `bpf-linker` Succeeds, But `bowery-agent` Rejects the BPF Object (Missing `.BTF`)

**Cause**: Running unpinned `cargo install bpf-linker` installed a version linked against a newer LLVM major than `crates/bowery-ebpf/rust-toolchain.toml`, silently dropping the `.BTF` ELF section.

**Fix**:
```bash
cargo install bpf-linker --version 0.10.4 --locked --force
./scripts/build-ebpf
```

---

## 2. Systemd, `llama.cpp` & Crashloop Diagnostics

### 2.1 `bowery-agent` or `bowery-console` Exits With `SIGILL` (`status=4/ILL`, `Illegal instruction`)

**Cause**: Built with `--features llm-llama-cpp` on a workstation with AVX-512 / AVX2 (or newer ARM extensions) without matching the deployment target's CPU instruction set.

**Fix**: Either compile directly on the target microarchitecture with `RUSTFLAGS='-C target-cpu=native'` (as `./scripts/build-console` does), or omit `-C target-cpu=native` when building portable multi-host packages.

### 2.2 `bowery-agent.service` Exits With `SIGSYS` (`status=31/SYS`) at Startup

**Cause**: Systemd `SystemCallFilter` blocked a required syscall (historically `@chown` during SQLite WAL creation as root, or `bpf` / `perf_event_open` / `pidfd_open` on older unit files).

**Fix**: Ensure `/etc/systemd/system/bowery-agent.service` (or `/lib/systemd/system/bowery-agent.service`) matches `deploy/systemd/bowery-agent.service`, specifically keeping `SystemCallFilter=@chown` and `SystemCallFilter=bpf perf_event_open pidfd_open pidfd_send_signal` **after** `SystemCallFilter=~@privileged @resources`, then run `sudo systemctl daemon-reload && sudo systemctl restart bowery-agent`.

### 2.3 Agent Refuses to Boot When `[response] engine = "bpf-lsm"` Is Set on a Raspberry Pi

**Cause**: Raspberry Pi OS kernels ship `CONFIG_BPF_LSM=n`. When an operator explicitly configures `engine = "bpf-lsm"`, Bowery fails closed at startup rather than pretending execution blocking is active.

**Fix**: Use `engine = "process-kill"` on non-LSM ARM hosts (`pidfd` `SIGKILL` works on all modern Linux kernels without BPF-LSM). For `[honeytokens]`, `"deny-and-kill"` automatically degrades gracefully to userspace `pidfd` `SIGKILL` + `1.0` alert when `CONFIG_BPF_LSM=n`.

### 2.4 Custom `[[honeytokens.lures]]` Fail to Materialize With `EROFS` (`Read-only file system`)

**Cause**: `bowery-agent.service` enforces `ProtectSystem=strict` and `ProtectHome=yes`, allowing writes only to `/var/lib/bowery`, `/var/log/bowery`, and `-/var/opt`.

**Fix**: Add a systemd drop-in `/etc/systemd/system/bowery-agent.service.d/honeytoken-paths.conf` granting write access to the custom parent directory:
```ini
[Service]
ReadWritePaths=-/opt/my-app -/srv/runner/.aws
```

### 2.5 Local LLM Inference Logs `model spent max_tokens inside <think>` or Truncated JSON

**Cause**: Running a custom reasoning GGUF model whose filename does not contain `"qwen3"` or `"qwq"` (so automatic `<think></think>` pre-closure did not engage) with a small `max_tokens`.

**Fix**: Raise `[llm.llama_cpp] max_tokens = 512` (or `1024`) in `/etc/bowery/agent.toml`, or rename/use the curated `qwen3-0.6b-q4_k_m` artifact.

---

## 3. Noise, Mesh Voting & Enrollment Diagnostics

### 3.1 Agent Alerts at `1.00` on Ordinary Distro Utilities (`/usr/bin/nice`, `/usr/bin/bowery`)

**Two Distinct Causes**:
1. **Unpackaged Manual `scp` Install**: If `/usr/bin/bowery` alerts at `1.00`, check `dpkg -S /usr/bin/bowery`. Installing binaries into `/usr/bin` via `cp`/`scp` leaves them unowned by `dpkg`, which genuinely matches Bowery's unpackaged-system-binary heuristic. Reinstall via `.deb` (`./scripts/build-install-operator` or `./deploy/remote/install-agent.sh`).
2. **Provenance Index Failed to Load**: Check startup logs (`journalctl -u bowery-agent`) for `package provenance index loaded executables=N`. On non-dpkg distros where `/var/lib/dpkg/info/*.md5sums` is absent, rarity is undamped until local `baseline.db` warms up.

### 3.2 Peers Return `Refused` (`peers_refused`) Instead of Confirming Whisper Rounds

**Cause**: Working as designed (`CoverageBar`). A peer refuses to vote *"never seen it"* until its baseline holds at least `min_baseline_binaries = 64` distinct executables **and** spans `min_baseline_age = 72h`. Newly installed hosts watch and alert locally immediately, abstaining from peer quorum votes for 72 hours until their `"no"` carries statistical weight.

### 3.3 Alerts Read `?0/2` (`"could not check"`, `peers_incomparable`)

**Cause**: Every queried peer runs a different CPU architecture (`x86_64/linux` vs. `aarch64/linux`), and the binary was unpackaged (so `Familiar` package recognition did not match). Verify fleet architecture mix:
```sql
SELECT platform, COUNT(*) AS peers, SUM(comparable) AS can_compare
FROM bowery_mesh_peers GROUP BY platform
```

### 3.4 `bowery_corroboration_status` Shows High `raised` and `no_audience`, Zero `rounds`

**Cause**: Normal on edge-facing or workstation-accessed servers. `net.inbound_connect` raises a claim on every inbound TCP connection and checks whether the connecting source IP matches a pinned peer in `bowery_mesh_peers`. Connections from developer laptops or the public internet have no Bowery agent at the source IP, incrementing `no_audience` and dropping cleanly in `O(peers)`.

### 3.5 Mesh Partitioned After Flipping `enrollment = "grant"`

**Cause**: One or more nodes switched to `enrollment = "grant"` before `grant_path` was distributed and gossiped on every peer, or `cluster_id` in `bowery trust grant --cluster-id ...` did not match `[mesh] cluster_id`.

**Fix**: Temporarily set `enrollment = "tofu"` if needed, distribute valid grants to all nodes, confirm every row in `SELECT _agent_name, fingerprint_hex, grant_state FROM bowery_mesh_peers` reads `valid`, and then re-enable `enrollment = "grant"`.

---

## 4. Edge Diode & `bowery-dropbox` Reverse-SQL Errors

| Error Code Returned by `--via` | Root Cause & Resolution |
|---|---|
| `peer_unreachable` | Target `[edge]` host is not currently connected to `bowery-dropbox`, or has not yet sent its initial registration frame. Check `journalctl -u bowery-agent` on the edge node and UDP/443 reachability. |
| `policy_denied` | Either `[edge] allow_reverse_sql` is `false` on the target edge host (default), you passed `--fanout` / multiple peers (forbidden over dropbox), or the operator pubkey is missing from `operators_pubkeys_b64` in `dropbox.toml` / `agent.toml`. |
| `rate_limited` | More than `MAX_INFLIGHT_SQL_PER_EDGE = 2` concurrent reverse-SQL queries are already running against that edge host. Wait for completion. |
| `resource_exhausted` | Query output exceeded `reverse_sql_max_chunks = 512` (~131k rows). Narrow your SQL query with a `WHERE` filter or `LIMIT`. |
