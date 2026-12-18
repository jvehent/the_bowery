# Honeytokens Setup & Operations Guide

Bowery's honeytoken subsystem deploys deterministic, high-flatness decoy credentials across protected hosts, rotates them automatically on a jittered schedule (and immediately upon compromise), and enforces zero-false-positive tripwires across kernel file opens, multi-encoding `argv` execution, `inotify` tampering, and loopback canary ports.

## 1. How It Works

1. **High-flatness syntactic templates**: Generated decoys match real credential formats (`AKIA...` + 40-char AWS secrets, `sk-ant-api03-...`, `ghp_...`, `glpat-...`, Kubernetes `Secret` manifests with tracked key names *and* JWT signatures, `kubeconfig`, `.pgpass`, SSH `HostName` includes, and OpenSSH private keys). Primary tokens always appear in the **first 256 bytes** and strictly use JSON-safe graphic ASCII (`0x21..=0x7E`, excluding whitespace and `" \ / < > &`) so CLI truncation and JSON serialization never corrupt a needle.
2. **Split-key Honeychecker isolation**: No monitored host ever needs the fleet-wide master seed. You keep `honeytoken-master.seed` offline on your operator workstation and derive a host-scoped `0600` seed (`HMAC-SHA256(master, "bowery/ht-host/v1\0" || agent_fp)`) per agent. Root compromise of one node reveals **zero** decoys belonging to any other host.
3. **Dual-tier kernel file sensing**:
   - **BPF-LSM hosts (`lsm/file_open`)**: Matches `(kernel_dev, ino)` in `HONEYTOKEN_INODES` regardless of symlinks, hardlinks, relative `openat`, or `openat2`, and can optionally deny reads synchronously with `-EACCES` in `deny-and-kill` mode.
   - **Non-BTF / Raspberry Pi 5 hosts (`sys_enter_openat`)**: Populates `HONEYTOKEN_BASENAMES` in `sys_enter_openat`, catching both absolute and relative decoy reads with zero `CAP_SYS_ADMIN` or `CAP_MAC_ADMIN` requirement.
4. **5-encoding Aho-Corasick DFA & mandatory DLP scrubbing**: Active, grace-window (`epoch - 1`), burned, and configured peer-host tokens are compiled into a single linear-time DFA covering raw ASCII, **all three Base64 byte-offset phase alignments** (`offset % 3 ∈ {0, 1, 2}`), and lowercase/uppercase hex. Any match in `ProcessExec.args` is scrubbed to `<REDACTED:honeytoken:{host}:{lure}:gen-{epoch}>` *before* writing to `events.db`, `bowery_alerts`, logs, or LLM prompts.
5. **Anti-enumeration & config self-defense**:
   - `/etc/bowery` (`0700`) and `/etc/bowery/agent.toml` (`0600`, `root:root`) block non-root processes from reading `[honeytokens]` lure paths; `Config::load` refuses symlinks (`O_NOFOLLOW`) and automatically tightens loose config permissions to `0600` on startup.
   - Kernel `sys_enter_openat` and `file_watch` monitor `/etc/bowery/` and `/var/lib/bowery/` directly (`recon.read_bowery_config` at `0.95`, `evade.bowery_config` at `0.95`, and `cred.read_bowery_secret` at `1.0`). Because `sys_enter_openat` fires at syscall entry *before* DAC checks return `-EACCES`, even a failed `Permission denied` attempt by an unprivileged rogue agent to inspect `/etc/bowery/agent.toml` or `/var/lib/bowery/*.seed` immediately alerts.
   - Preset decoys default to `/var/opt/runtime` (an inconspicuous FHS path outside `0700` `/var/lib/bowery` with zero `"bowery"` or `"honeytoken"` substrings that could tip off reasoning LLM adversaries).

---

## 2. Quickstart (Single Host or Independent Seeds)

If you do not need cross-host `honeytoken.fleet_replay` correlation yet, `bowery-agent` will automatically generate a `0600` `O_NOFOLLOW` host seed on first start.

Add `[honeytokens]` to `/etc/bowery/agent.toml`:

```toml
[honeytokens]
enabled            = true
seed_path          = "/var/lib/bowery/honeytoken.seed"
lures_dir          = "/var/opt/runtime"
# Presets:
#   "breadcrumb"  — .00-deploy.env, credentials, z_k8s_bootstrap_secret.yaml
#   "workstation" — .00-deploy.env, credentials, .git-credentials, 99-corp-bastion.conf
#   "server"      — .00-deploy.env, kubeconfig, z_k8s_bootstrap_secret.yaml, .pgpass, id_ed25519_deploy
preset             = "workstation"

# Default containment mode: allow decoy read to poison the rogue agent's
# buffer/transcript, rotate the tripped lure, and alert at 1.0 (never kills).
response           = "poison-and-alert"

rotation_interval  = "24h"   # +-10% random jitter applied automatically
rotation_grace     = "2h"    # keeps epoch - 1 active in the 5-encoding DFA
burned_retention   = "24h"   # retains tripped tokens to flag post-theft replay
rotate_on_hit      = true
env_hint           = "prod-core"

# Optional loopback decoy listener embedded into .00-deploy.env / kubeconfig / .pgpass.
# Must be a loopback IP (127.0.0.1 or ::1).
canary_listen_addr = "127.0.0.1:15432"
```

### Placing Custom Decoys in High-Value Boundary Directories

Layer explicit `[[honeytokens.lures]]` entries alongside (or instead of) `preset` to plant decoys where roaming coding agents or attackers search:

```toml
[[honeytokens.lures]]
id       = "opt-app-dotenv"
path     = "/opt/internal-api/.00-deploy.env"
template = "dot-env"
mode     = 0o644   # readable by local non-root processes/agents so reads trip

[[honeytokens.lures]]
id       = "ci-aws-creds"
path     = "/srv/ci-runner/.aws/credentials"
template = "aws-credentials"

[[honeytokens.lures]]
id       = "ssh-bastion-canary"
path     = "/etc/ssh/ssh_config.d/99-corp-bastion.conf"
template = "ssh-config-host"
```

Supported `template` values:
- `"aws-credentials"`
- `"dot-env"`
- `"anthropic-api-key"`
- `"github-pat"`
- `"gitlab-pat"`
- `"k8s-secret-manifest"`
- `"k8s-kubeconfig"`
- `"pg-pass"`
- `"ssh-config-host"`
- `"ssh-private-key"`

Restart the agent and verify deployment:

```bash
sudo systemctl restart bowery-agent
```

> **Note on systemd sandboxing (`ProtectSystem=strict` / `ProtectHome=yes`)**: `bowery-agent.service` permits `/var/lib/bowery`, `/var/log/bowery`, and `-/var/opt` out of the box. If you place custom `[[honeytokens.lures]]` under other system or home paths (such as `/opt/internal-api` or `/srv/ci-runner`), grant write access to their parent directories via a drop-in (`/etc/systemd/system/bowery-agent.service.d/honeytoken-paths.conf`) with `ReadWritePaths=-/opt/internal-api -/srv/ci-runner`. Avoid path names containing `"bowery"` or `"honeytoken"` (`bowery-agent` emits a startup warning if detected).

---

## 3. Fleet Split-Key Setup (Recommended for Multi-Node Meshes)

To keep secret truth off monitored hosts while enabling cross-host lateral-movement detection (`honeytoken.fleet_replay`):

### Step 1 — Initialize the offline master seed on your operator workstation

```bash
bowery honeytokens init-master --out ~/.bowery/honeytoken-master.seed
```

Keep `~/.bowery/honeytoken-master.seed` (`0600`) **only** on your operator workstation — never copy it to monitored nodes.

### Step 2 — Derive a scoped `honeytoken.seed` for each host

Look up each agent's 64-character hex fingerprint via `bowery peers list` (or `sudo bowery key fingerprint /var/lib/bowery/identity.key` on the host), then derive its scoped seed:

```bash
bowery honeytokens derive-host-seed \
  --master ~/.bowery/honeytoken-master.seed \
  --agent-fp <HOST_A_64_HEX_FP> \
  --out /tmp/host-a.honeytoken.seed

scp /tmp/host-a.honeytoken.seed root@host-a:/var/lib/bowery/honeytoken.seed
ssh root@host-a 'chmod 0600 /var/lib/bowery/honeytoken.seed && chown root:root /var/lib/bowery/honeytoken.seed'
shred -u /tmp/host-a.honeytoken.seed
```

### Step 3 — (Optional) Configure peer replay watchlists on high-value pivot hosts

To detect a token stolen from `host-a` being used on `host-b`, copy `host-a`'s scoped seed (never the master seed) to `/var/lib/bowery/peers/host-a.seed` (`0600`) on `host-b` and add:

```toml
[[honeytokens.peers]]
fingerprint_hex = "<HOST_A_64_HEX_FP>"
seed_path       = "/var/lib/bowery/peers/host-a.seed"
preset          = "workstation"
max_epoch       = 8
```

---

## 4. Containment & Response Modes

Configure `[honeytokens] response` to match your operational posture:

| Mode | Default? | Behavior on Hit | Requirements |
|---|---|---|---|
| `"poison-and-alert"` | **Yes** | Allows decoy read/banner to succeed (poisoning the agent's transcript), rotates tripped lure, emits `1.0` alert. **Never kills processes.** | Standard `bowery-agent.service` (`CAP_BPF` + `CAP_PERFMON`). |
| `"poison-and-kill"` | No | Allows decoy read/banner to succeed, emits `1.0` alert, **and** immediately terminates the offending PID via verified `pidfd` `SIGKILL` + signed `AuditEnvelope`. | `CAP_KILL` (included in `bowery-agent.service`); set `[response] audit_log_path = "/var/log/bowery/audit.jsonl"` to persist signed kill records. |
| `"deny-and-kill"` | No | Synchronously blocks `openat` in kernel `lsm/file_open` with `-EACCES` (zero decoy bytes read), emits `1.0` alert, **and** `pidfd` `SIGKILL`s the offending PID + signed `AuditEnvelope`. | Kernel `CONFIG_BPF_LSM=y` with `lsm=...,bpf` in boot cmdline, plus `CAP_MAC_ADMIN` + `CAP_SYS_ADMIN` in systemd unit override. Degrades gracefully to alert + `pidfd` `SIGKILL` on non-LSM kernels. |

To enable kernel `-EACCES` read-denial on a BPF-LSM host (check readiness with `sudo bowery doctor`):

```ini
# /etc/systemd/system/bowery-agent.service.d/bpf-lsm.conf
[Service]
AmbientCapabilities=CAP_MAC_ADMIN CAP_SYS_ADMIN
CapabilityBoundingSet=CAP_MAC_ADMIN CAP_SYS_ADMIN
```

*(Note: systemd merges additive drop-in capability lines or you can list the full capability set `CAP_BPF CAP_PERFMON CAP_NET_RAW CAP_DAC_READ_SEARCH CAP_KILL CAP_MAC_ADMIN CAP_SYS_ADMIN` in the override.)*

---

## 5. Verification & Fleet SQL Queries

### Inspect deployed decoys across the fleet (zero raw secrets exposed)

```bash
bowery exec sql --fanout \
  --operator-key ~/.bowery/operator.key \
  --agent-addr <RELAY_ADDR>:9902 \
  --agent-fp <RELAY_FP> \
  --agent-pubkey-b64 <RELAY_PUBKEY_B64> \
  --format table \
  --sql "SELECT _agent_name, lure_id, template, path, epoch, response_mode, kernel_lsm, canary_addr, hits, status FROM bowery_honeytokens ORDER BY _agent_name, lure_id"
```

### Safe end-to-end tripwire verification (in `"poison-and-alert"` mode)

1. **Test file-read detection (`honeytoken.file_read`)**:
   ```bash
   head -n 1 /var/opt/runtime/.00-deploy.env >/dev/null
   ```
   - `bowery_alerts` immediately records `rule_id = 'honeytoken.file_read'` at `suspicion = 1.0` with `actor_class`, `ancestry`, and `token_blind_hash`.
   - `bowery_honeytokens` increments `hits` to `1` and advances `epoch` to `2` (`rotate_on_hit = true`).

2. **Test local canary service detection (`honeytoken.canary_connect`)**:
   ```bash
   curl -s http://127.0.0.1:15432/health
   ```
   - Returns an HTTP `401` decoy banner embedding an active refusal token and emits `rule_id = 'honeytoken.canary_connect'` at `suspicion = 1.0`.

3. **Test tamper self-healing (`honeytoken.tampered`)**:
   ```bash
   sudo rm /var/opt/runtime/z_k8s_bootstrap_secret.yaml
   ls -la /var/opt/runtime/z_k8s_bootstrap_secret.yaml
   ```
   - `inotify` immediately emits `honeytoken.tampered` (`1.0`) and atomically re-materializes a fresh `epoch + 1` decoy file on disk.

4. **Check honeytoken rule fire counts across the fleet**:
   ```bash
   bowery exec sql --fanout ... \
     --sql "SELECT _agent_name, rule_id, fired, fired_since_install FROM bowery_detections WHERE rule_id LIKE 'honeytoken.%' ORDER BY _agent_name, rule_id"
   ```
