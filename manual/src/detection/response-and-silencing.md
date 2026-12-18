# Active Response, Silencing & Tamper-Evident Audit

Disabling a process or silencing a detection rule on production servers carries asymmetric risk: a bug or attacker-induced false trigger can lock operators out of SSH or blind the fleet during an active intrusion. `crates/bowery-response` and `crates/bowery-agent/src/silence_store.rs` enforce strict separation of powers, race-free kernel primitives, and cryptographic auditability.

---

## 1. Active Response Engine (`bowery-response`)

### 1.1 Orthogonal `mode` and `engine` Controls

Bowery deliberately separates **whether** the agent may alter host state (`[response] mode`) from **how** it acts (`[response] engine`):

| `[response] mode` | Behavior | Audit Log `outcome` |
|---|---|---|
| **`"off"`** *(default)* | Never evaluates or executes actions. Upgrades never arm a host implicitly. | *(None)* |
| **`"dry-run"`** | Runs every policy gate, deny-list check, and quorum requirement against live production traffic, skipping only the final kernel side-effect. | **`would_execute`** (distinct from `suppressed`!) |
| **`"enforce"`** | Armed: executes permitted actions after policy and quorum gates pass. | `executed` / `already_gone` / `suppressed` |

*(When `[whisper.qa] quorum > 0`, candidate actions wait in `PendingActions` until a neighborhood quorum confirms the episode before firing.)*

### 1.2 Default-Deny `ResponsePolicy` & Critical `comm` Protection

Even with `mode = "enforce"` and `engine = "process-kill"`, an agent without `[response] policy_path` defaults to **`ResponsePolicy::default()` (deny-all)**. Operators opt into specific action IDs in `/etc/bowery/response-policy.toml`:

```toml
# /etc/bowery/response-policy.toml
allowed_actions = ["kill_process", "block_exec"]
disabled = false   # Emergency per-host panic switch: halts all autonomy when true
block_exec_deny_list = ["haproxy", "postgres", "keepalived"]
```

**Anti-Self-DoS `DEFAULT_BLOCK_EXEC_DENY_LIST`**: Because any unprivileged local process can call `prctl(PR_SET_NAME, "sshd")` to try tricking an automated responder into blocking `"sshd"` fleet-wide, `ResponsePolicy` maintains a **non-overridable** built-in deny-list (normalized to 15-byte trailing-whitespace-stripped kernel `comm` semantics) protecting:
- Remote access & auth: `sshd`, `sshd-session`, `sshd-auth`, `login`, `agetty`, `su`, `sudo`, `polkitd`
- Recovery shells: `sh`, `bash`, `dash`, `zsh`
- Init & core supervisors: `init`, `systemd`, `systemd-executor`, `(sd-executor)`, `systemd-journald`, `systemd-logind`, `systemd-udevd`, `systemd-networkd`, `systemd-resolved`, `openrc-init`, `dbus-daemon`, `dbus-broker`, `cron`, `crond`
- Kernel & self: `kthreadd`, `kworker`, `bowery-agent`, `bowery`

### 1.3 Response Executors (`engine`)

1. **`"noop"` *(default)***: Observe-only stub.
2. **`"process-kill"` (Race-Free `pidfd` `SIGKILL`)**:
   - Classic `kill(pid, SIGKILL)` suffers from PID-wraparound races where a short-lived malicious process exits and the kernel reassigns `pid` to an innocent daemon microseconds before the signal arrives.
   - `ProcessKillEngine` (`crates/bowery-response/src/process_kill.rs`):
     1. Rejects `FORBIDDEN_PIDS` (`0`, `1`, `2`).
     2. Pins the exact kernel `struct pid` via **`pidfd_open(pid, 0)`** (`OwnedFd`).
     3. Reads `/proc/<pid>/stat` (anchored after `rfind(')')`) while holding `pidfd`: rejects kernel threads via the unforgeable `PF_KTHREAD` (`0x0020_0000`) flag bit and verifies `starttime` ticks match the enriched event's birth timestamp.
     4. Verifies `/proc/<pid>/exe` `(kernel_dev, ino)` matches the offending executable and is not a protected system daemon inode.
     5. Delivers `SIGKILL` exclusively through **`pidfd_send_signal(pidfd, SIGKILL)`** (`CAP_KILL`).
3. **`"bpf-lsm"` (Kernel `bprm_check_security` Execution Blocking)**:
   - Requires a kernel with `CONFIG_BPF_LSM=y`, `lsm=...,bpf` in `/proc/cmdline`, and `CAP_BPF` + `CAP_MAC_ADMIN` + `CAP_SYS_ADMIN` (verify with `sudo bowery doctor`; **do not enable on Raspberry Pi kernels lacking BPF-LSM**, as the agent fails closed at startup if a requested blocker cannot attach).
   - Populates `BLOCKED_INODES` (`4,096`-entry LRU keyed by BTF-resolved `(s_dev, i_ino)`) and `BLOCKED_COMMS` (`4,096`-entry LRU), returning `-EPERM` (`-1`) synchronously inside `lsm/bprm_check_security` before `execve` maps the binary.

---

## 2. Hash-Chained Tamper-Evident Audit Log (`audit.rs`)

When `[response] audit_log_path = "/var/log/bowery/audit.jsonl"` is configured, every action evaluation (including `dry-run` and `suppressed` attempts, plus honeytoken `poison-and-kill` / `deny-and-kill` terminations) writes an fsynced newline-delimited JSON **`AuditEnvelope`** (`AuditRecord::VERSION = 2`):

```json
{
  "record": {
    "version": 2,
    "host_fp_hex": "25781c94907396bd...",
    "seq": 14,
    "prev_sig_hex": "9a04c1e8...",
    "engine": "process-kill",
    "episode_id": "ep-8f31a2...",
    "action_id": "kill_process",
    "action": { "KillProcess": { "pid": 41892, "start_ticks": 9182731 } },
    "outcome": { "Executed": { "at_unix_ms": 1766078412109 } },
    "recorded_at_unix_ms": 1766078412110
  },
  "sig_hex": "4d18b7e2..."
}
```

- **Deletion & Reorder Resistance**: Each entry signs `b"bowery/audit/envelope/v1" || serde_json(record)` using the agent's Ed25519 `Identity` (`verify_strict`), embedding monotonic `seq` (`0, 1, 2, ...`) and `prev_sig_hex` (the previous line's 64-byte Ed25519 signature). Deleting a line (`sed -i '/evil/d'`) breaks both `seq` contiguity and `prev_sig_hex` linkage.
- **Offline Verification**: Operators audit logs offline via `bowery audit verify /var/log/bowery/audit.jsonl --pubkey-b64 <agent-pubkey>` (or live via `SELECT * FROM bowery_audit`).

---

## 3. Operator-Signed Alert Silencing (`AlertSilence`)

Disabling a noisy alert across a distributed fleet is a security-critical operation: an overly broad regex or a permanent path-only rule creates a permanent blind spot an attacker can hide inside.

`bowery alerts silence <episode-id>` (`crates/bowery-analysis/src/silence.rs`, `silence_store.rs`) implements **seven structural safety invariants**:

1. **Episode-Derived Blast-Radius Preview**: The operator passes an `episode_id` handle; the CLI extracts `(cluster_id, rule_id, exe_sha256_hex, exe_path)`, queries the relay to show **how many historical alerts that exact pattern would have matched**, and asks for confirmation before signing.
2. **Hash-Pinned Binaries by Default**: Silences bind `exe_sha256_hex` by default and **refuse** to omit it unless `--any-binary` is passed explicitly — so if an attacker later overwrites `/usr/local/bin/backup.sh`, the new hash does **not** inherit the silence.
3. **Zero Regexes or Globs**: Fields match by exact equality or empty-field wildcard only, and at least one of `(rule_id, exe_sha256_hex, exe_path, host_fp_hex)` must be non-empty (`SilenceRejected::Unconstrained`).
4. **Mandatory Expiry & Reason**: Every silence requires a human `reason` and a hard `expires_unix_ms` (default `90d`, CLI hard cap `365d`).
5. **Cluster Binding & Disk Re-Verification**: Bound to `cluster_id` (staging silences never quiet production) and persisted in `/var/lib/bowery/silences.b64` (`0600`), where **every line is re-verified against `[operators] pubkeys_b64` on load** so local root tampering cannot forge silences.
6. **CRDT Multi-Hop Convergence & `unsilence`**: Content-addressed ID `sil-<32hex>` converges on newest `issued_unix_ms`; when multiple silences match an alert, the **most specific** pattern (`SilenceSpec::constrains`) wins. `bowery alerts unsilence <sil-id>` **re-issues the identical spec with `weight = 1.0`** rather than deleting a row, guaranteeing revocation propagates cleanly across multi-hop mesh relays!
7. **Transparent Choke-Point Accounting**: Applied solely in `AlertInbox::append` *after* `bowery_detections` increments, recording every suppressed or damped hit in `bowery_silences.matched` (`SELECT id, rule_id, weight, matched, reason FROM bowery_silences`).
