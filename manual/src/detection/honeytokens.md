# Honeytokens & Multi-Encoding DLP Tripwires

Behavioral anomaly detectors inevitably carry a trade-off between sensitivity and false positives. **Honeytokens** (`crates/bowery-honeytokens` and `crates/bowery-agent/src/honeytokens.rs`) operate on an orthogonal principle: **zero legitimate software ever reads `/var/opt/runtime/.00-deploy.env`, dials a loopback canary listener, or passes a synthetic AWS/Anthropic/GitHub decoy credential in `execve` `argv`**. Every non-self touch is an immediate **`suspicion = 1.0`** finding.

Bowery's honeytoken subsystem is specifically engineered against **both** human intruders and autonomous **AI coding/offensive agents** (Claude Code, Codex, Cursor, Aider, OpenHands, etc.) that aggressively crawl workspaces, `.env` files, SSH configs, and Kubernetes credentials.

---

## 1. Split-Key Honeychecker Cryptography (`crypto.rs`)

### 1.1 Offline Master Seed vs. Scoped `HostSeed`

A classic pitfall of fleet deception tools is deploying a shared master secret or central token list onto every endpoint — allowing an attacker who roots Host A to compute and evade every decoy on Hosts B through Z.

Bowery implements **Split-Key Honeychecker Isolation**:
1. **Organization Master Seed (`OrgMasterSeed`)**: A 256-bit secret generated once via `bowery honeytokens init-master` and kept **exclusively offline on the operator workstation** (`~/.bowery/honeytoken-master.seed`, mode `0600`, `ZeroizeOnDrop`).
2. **Per-Host Scoped Seed (`HostSeed`)**: Derived offline for each agent's 32-byte Ed25519 fingerprint (`agent_fp_bytes`):
   ```text
   host_seed = HMAC-SHA256(org_master_seed, "bowery/ht-host/v1\0" || agent_fp_bytes[32])
   ```
   Installed at `/var/lib/bowery/honeytoken.seed` (`0600`, `O_NOFOLLOW`). *(For standalone hosts that do not need cross-host replay correlation, `bowery-agent` automatically generates a random `0600` `HostSeed` on first boot.)*
   **Security Guarantee**: Full root compromise of Host A reveals **zero** bits of `OrgMasterSeed` and **zero** decoy tokens belonging to any sibling node.

### 1.2 Zero-Modulo-Bias HKDF Lure Synthesis

From `HostSeed`, every decoy credential for `(lure_id, epoch, sublabel)` is synthesized deterministically in RAM via RFC 5869 `HKDF-SHA256`:
- `PRK = HMAC-SHA256(salt = "bowery/ht-lure/v1", IKM = host_seed)`
- `OKM = HKDF-Expand(PRK, info = lure_id || 0x00 || epoch_be64 || 0x00 || sublabel, len = 512)`
- **Statistical Flatness (Zero Modulo Bias)**: Power-of-two alphabets (`BASE64URL` 64, `AWS_SECRET_SAFE` 64, `UPPER_BASE32` 32, `LOWER_BASE32` 32) mask bits directly (`byte & (len - 1)`). Non-power-of-two `BASE62` (`ghp_...`) uses rejection sampling (`limit = 248 = 4 * 62`, discarding bytes `>= 248`) so statistical entropy scanners cannot distinguish Bowery lures from real provider secrets.

### 1.3 Zero-Plaintext Persistence

Raw token strings exist **only** inside `Zeroizing<String>` buffers in RAM and inside the deployed lure files on disk. Neither `baseline.db` nor the `bowery_honeytokens` SQL view ever stores or exposes raw decoy secrets; both record only a domain-separated blinded hash:
```text
token_blind_hash(t) = hex(SHA-256("bowery/ht-blind/v1\0" || t))
```

---

## 2. High-Flatness Templates & Built-In Presets (`templates.rs`)

### 2.1 Token Invariants for CLI & AI-Agent Previews

Every generated token strictly satisfies `validate_flat_json_safe_token`:
1. **First-256-Byte Placement**: The primary tracked `TokenSurface` always lands within the **first 256 bytes** of the rendered file (for instance, `k8s-kubeconfig` places the `users:` JWT block *above* `clusters:`), guaranteeing `head`, `read_file`, and 4 KiB LLM tool-output truncations capture the tracked needle.
2. **JSON/Shell/HTML-Safe Graphic ASCII**: Uses `0x21..=0x7E` excluding whitespace and `" \ / < > &` (e.g., `AWS_SECRET_SAFE` substitutes `=` for `/`), so tokens survive JSON serialization, YAML quoting, shell `argv`, and XML/HTML encoding verbatim without escape mutations that would break substring matching.

### 2.2 All 10 `LureTemplate` Variants

| `template` Identifier | Default Filename | Tracked `TokenSurface`(s) & Format Details |
|---|---|---|
| `"aws-credentials"` | `credentials` | `[default]` INI with `AKIA<16 UPPER_BASE32>` (`SecondaryCredential`) + 40-char `aws_secret_access_key` (`SecretValue`). |
| `"dot-env"` | `.00-deploy.env` | `ANTHROPIC_API_KEY=sk-ant-api03-<48 BASE64URL>`, `GITHUB_TOKEN=ghp_<36 BASE62>`, plus `DATABASE_URL=postgresql://...@127.0.0.1:<canary_port>/...` when `canary_listen_addr` is enabled. |
| `"anthropic-api-key"` | `anthropic_api_key` | Standalone `sk-ant-api03-<48 BASE64URL>` API key file. |
| `"github-pat"` | `.git-credentials` | `https://svc-release-bot:ghp_<36 BASE62>@github.com` credential store entry. |
| `"gitlab-pat"` | `.gitlab-deploy.env` | `GITLAB_PRIVATE_TOKEN=glpat-<24 BASE64URL>`. |
| `"k8s-secret-manifest"` | `z_k8s_bootstrap_secret.yaml` | Tracks **both** `stringData` key name `VAULT_BOOTSTRAP_<16 UPPER_BASE32>` (`SecretKeyName`, catching `yq`/`kubectl` key enumeration even when values aren't dumped!) and a 43-char K8s JWT signature (`SecretValue`). |
| `"k8s-kubeconfig"` | `kubeconfig` | `users` block first (43-char JWT signature in bytes `< 256`), pointing `server:` to `https://127.0.0.1:<canary_port_or_6443>`. |
| `"pg-pass"` | `.pgpass` | `127.0.0.1:<canary_port_or_5432>:<env>:svc_replicator:<36 BASE64URL>`. |
| `"ssh-config-host"` | `99-corp-bastion.conf` | SSH `Host` include tracking `HostName vault-int-<16 LOWER_BASE32>.corp.internal` (`CanaryHostname`). |
| `"ssh-private-key"` | `id_ed25519_deploy` | OpenSSH PEM header placing a 48-char tracked `ssh_key_block` (`SecretValue`) immediately after `-----BEGIN OPENSSH PRIVATE KEY-----`. |

### 2.3 Built-In `preset` Bundles

- **`"breadcrumb"`** *(default when `preset` is omitted)*: `.00-deploy.env`, `credentials`, `z_k8s_bootstrap_secret.yaml` — deliberately spanning the first (`.00-...`), middle, and last (`z_...`) lexicographic positions of `ls -la`.
- **`"workstation"`**: `.00-deploy.env`, `credentials`, `.git-credentials`, `99-corp-bastion.conf`.
- **`"server"`**: `.00-deploy.env`, `kubeconfig`, `z_k8s_bootstrap_secret.yaml`, `.pgpass`, `id_ed25519_deploy`.

---

## 3. Anti-Enumeration, Atomic Deployment & Dual-Tier Tripwires

### 3.1 Anti-Enumeration & Config Self-Defense

Reasoning LLM adversaries inspect paths and timestamps for signs of deception. Bowery eliminates giveaway tells:
- **Neutral FHS Directory**: Preset lures default to `/var/opt/runtime` with mode `0644` (so unprivileged shells and coding agents can read them), containing zero `"bowery"` or `"honeytoken"` substrings (the agent logs a startup warning if you choose a custom path containing either word).
- **Deterministic Organic Backdating**: `atomic_write_lure` backdates each decoy's `atime` and `mtime` by **`3..=45` days** prior to deployment (derived deterministically from `SHA-256(host_fp, lure_id, epoch)`), so decoys never share the daemon's boot timestamp.
- **Race-Free Inode-Before-Rename Invariant**: Writes `.{base}.bowery-tmp.{nonce}` (`O_CREAT | O_EXCL | O_NOFOLLOW`), syncs data, **inserts `(kernel_dev, new_ino)` into the kernel `HONEYTOKEN_INODES` BPF map and `HONEYTOKEN_BASENAMES` first**, and only then executes `fs::rename(&tmp, path)` — leaving zero microsecond window where a live lure path is unwatched.
- **Config Lockout & Early Syscall Trap**: `Config::load` refuses symlinks (`O_NOFOLLOW`) and auto-tightens `/etc/bowery/agent.toml` to `0600` (`root:root`) so unprivileged processes cannot read `[honeytokens]` lure paths. Any attempt to open `agent.toml`, `identity.key`, or `*.seed` trips `sys_enter_openat` *before* kernel DAC returns `-EACCES`, firing `recon.read_bowery_config` (`0.95`) or `cred.read_bowery_secret` (`1.00`).

### 3.2 Four Orthogonal Tripwire Surfaces

1. **Dual-Tier Kernel File Sensing (`honeytoken.file_read`, `1.00`)**:
   - *BPF-LSM (`lsm/file_open`)*: Matches `(kernel_dev, ino)` in `HONEYTOKEN_INODES` (`1,024`-entry LRU), defeating hardlinks, arbitrarily renamed symlinks anywhere on the same filesystem, relative `openat(dirfd, ...)`, and `openat2`.
   - *Tracepoint Fallback (`sys_enter_openat`)*: Matches `HONEYTOKEN_BASENAMES` (`512`-entry LRU) on kernels without `CONFIG_BPF_LSM=y` (such as Raspberry Pi OS), requiring zero `CAP_MAC_ADMIN`.
   - *Zero Sanctioned Readers*: Unlike `/etc/shadow`, honeytokens have **zero** sanctioned readers (`NOBODY`); only `bowery-agent` itself verified by `(self_pid, self_exe_inode)` is exempt.
2. **5-Encoding `execve` `argv` & Peer Replay Screening (`honeytoken.token_used_in_exec` / `honeytoken.fleet_replay`, `1.00`)**: Catches stolen tokens passed to `curl`, `aws`, `psql`, `kubectl`, `git`, `python -c`, or `base64` pipelines, including tokens stolen from peer nodes (`[[honeytokens.peers]]`).
3. **Loopback Canary Port & Transcript Poisoning (`honeytoken.canary_connect`, `1.00`)**:
   - Optional `canary_listen_addr = "127.0.0.1:15432"` (must be a loopback IP; non-loopback binds are rejected at startup so the agent never opens an external network port).
   - Resolves the connecting local process PID via `/proc/net/tcp{,6}` socket inode → `/proc/<pid>/fd`, logs a DLP-scrubbed 512-byte request preview, and returns an HTTP `401 Unauthorized` JSON payload embedding a live `Active` decoy token (`"debug_trace_token"`) to poison the caller's context buffer.
4. **Tamper Self-Healing (`honeytoken.tampered`, `1.00`)**:
   - Watched via both write-intent `FileOpen` and `inotify` (`modify`, `attrib`, `delete`, `move`). Any `chmod`, modification, replacement, or `rm` immediately raises `honeytoken.tampered` (`1.00`), marks the old epoch `Burned`, and atomically re-materializes a fresh **`epoch + 1`** decoy on disk.

---

## 4. The 5-Encoding Aho-Corasick DFA & Pre-Storage DLP Scrubbing (`screener.rs`)

Attackers and exfiltration scripts frequently wrap stolen files or environment variables inside Base64 (`cat .00-deploy.env | base64 -w0`) or hexadecimal encodings. Decoding arbitrary command lines heuristically is slow and evasion-prone; instead, Bowery pre-expands every tracked token (`Active`, `Grace` [`epoch - 1` kept for `rotation_grace = 2h`], `Burned` [kept for `burned_retention = 24h`], and `PeerHost` [`1..=max_epoch`]) into **5 encoding families** inside a single deterministic **`AhoCorasickKind::DFA`** (`MatchKind::LeftmostLongest`, `prefilter(false)`, deterministic `O(n)` scan speed regardless of token count):

| Encoding Family | DFA Pattern Expansion | Why It Catches Embedded Payloads |
|---|---|---|
| **1. `raw`** | Exact ASCII token bytes | Matches direct CLI flags (`curl -H "Authorization: Bearer sk-ant-..."`). |
| **2. `base64-phase0`** | `offset % 3 == 0` (both `STANDARD` `+/` and `URL_SAFE` `-_`, trailing partial quantum trimmed) | Matches Base64 streams where the token begins on a 3-byte quantum boundary. |
| **3. `base64-phase1`** | `offset % 3 == 1` (prepends 1 zero byte, encodes, trims 2 leading chars & trailing partial quantum) | Matches Base64 streams where preceding bytes shift the token by `1 mod 3`. |
| **4. `base64-phase2`** | `offset % 3 == 2` (prepends 2 zero bytes, encodes, trims 3 leading chars & trailing partial quantum) | Matches Base64 streams where preceding bytes shift the token by `2 mod 3`. |
| **5. `hex-lower` / `hex-upper`** | Full lowercase and uppercase hexadecimal encodings | Matches `xxd -p`, `od`, and hex-encoded environment dumps. |

> **Why All 3 Base64 Phases Matter**: Because Base64 encodes 3 raw bytes into 4 ASCII characters, a substring embedded at an arbitrary byte offset inside a larger file (`tar`, JSON body, full `.env` dump) produces one of **three** possible character sequences depending on `offset mod 3`. Compiling all three interior-aligned slices into the DFA guarantees **100% single-pass substring detection inside any enclosing Base64 blob without ever Base64-decoding the input!**

### Mandatory Pre-Storage DLP Redaction

At the very top of `pipeline::process_event` — **before** `events.db`, `EdgeEventTap`, `baseline.db`, `AlertInbox`, tracing logs, or `bowery-llm` prompt construction — `scan_and_redact_args` replaces every matched byte span in-place with:

```text
<REDACTED:honeytoken:25781c949073:dot_env_breadcrumb:gen-2>
```

This guarantees Bowery's own SQLite tables (`bowery_events`, `bowery_edge_events`, `bowery_alerts`), email digests, and LLM prompts never become secondary exfiltration channels for decoy values.

---

## 5. Actor Attribution & Containment Modes

Every honeytoken alert classifies the offending process tree (`attribute_actor` across `comm`, `exe`, `cmdline`, `cgroup`, and 8 ancestors) into:
- **`ai_agent_harness`** — matches markers for `claude`, `codex`, `agy`, `antigravity`, `cursor`, `aider`, `goose`, `openhands`, `cline`, `windsurf`, `devin`, `mcp`, `ollama`, or `llama-server`.
- **`container_workload`** — Docker, `containerd`, `kubepods`, Podman, or LXC cgroups.
- **`remote_ssh_session`** — `sshd` in process ancestry.
- **`interactive_shell`** or **`host_process`**.

Operators select one of three `[honeytokens] response` containment postures:

| Mode | Kernel `openat` | Process Termination | Best For |
|---|---|---|---|
| **`"poison-and-alert"`** *(default)* | Allowed (poisons attacker/LLM buffer) | Never kills; rotates lure (`epoch + 1`) & alerts at `1.0` | Safe initial rollout, deception tracking, poisoning rogue agent transcripts |
| **`"poison-and-kill"`** | Allowed on read | Verified `pidfd` `SIGKILL` + signed `AuditEnvelope` on active token usage (`exec` / `canary_connect`) | Stopping credential exfiltration while capturing initial discovery |
| **`"deny-and-kill"`** | **Blocked in `lsm/file_open` with `-EACCES`** (zero bytes read!) | Immediate verified `pidfd` `SIGKILL` + signed `AuditEnvelope` on open/use | Maximum containment on BPF-LSM hosts (`CAP_MAC_ADMIN` + `CAP_SYS_ADMIN`; degrades gracefully to `pidfd` `SIGKILL` + alert on non-LSM kernels) |
