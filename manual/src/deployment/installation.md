# Installation, Building & Fleet Rollout

This chapter walks from checking Linux kernel prerequisites on a bare machine to compiling userspace and architecture-neutral eBPF artifacts, packaging `.deb`/`.rpm` releases, hardening systemd units, and rolling out both internal peer-to-peer meshes and untrusted Edge Diode relays.

---

## 1. Host & Kernel Prerequisites (`bowery doctor`)

Before installing `bowery-agent`, run `bowery doctor` (or `bowery doctor --json`) on any candidate Linux host to audit kernel readiness:

| Requirement | Required For | Notes |
|---|---|---|
| **Linux Kernel >= 5.13** (`x86_64` or `aarch64`) | Core tracepoint sensors & BPF `RingBuf` | `CAP_BPF` + `CAP_PERFMON` model (no `CAP_SYS_ADMIN` needed for tracepoints). |
| **Debugfs / Tracefs (`/sys/kernel/tracing`)** | Runtime tracepoint layout verification | Verifies exact field offsets before attaching `openat`, `fork`, `ptrace`, `module_load`. |
| **Kernel BTF (`/sys/kernel/btf/vmlinux`)** | BPF-LSM inode resolution (`btf.rs`) | Standard on Debian 12+, Ubuntu 22.04+, Fedora/RHEL 9+. Optional on ARM/Raspberry Pi. |
| **BPF-LSM (`CONFIG_BPF_LSM=y` + `lsm=...,bpf`)** | Synchronous enforcement (`engine = "bpf-lsm"`, honeytoken `deny-and-kill`) | **Optional for observation.** Raspberry Pi kernels ship `CONFIG_BPF_LSM=n`; all 7 tracepoint sensors and `pidfd` `process-kill` work without it. |

---

## 2. Building From Source

### 2.1 Toolchain & Build Dependencies

Install Rust `>= 1.95` (`edition = "2024"`) and C/C++ build headers (needed only when enabling `llama.cpp` inference):

```bash
# Debian / Ubuntu
sudo apt-get update
sudo apt-get install -y build-essential pkg-config clang libclang-dev cmake curl git

curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
git clone https://github.com/jvehent/the_bowery.git
cd the_bowery
```

### 2.2 Userspace Binaries & Feature Flags

```bash
# 1. Default workspace build (pure Rust + bundled SQLite; mock LLM, stub YARA):
#    Produces target/release/{bowery, bowery-agent, bowery-dropbox, bowery-console, bowery-web}
cargo build --release --workspace

# 2. Agent with real local Qwen3-0.6B GGUF inference + libyara bytecode engine:
#    IMPORTANT: -C target-cpu=native prevents llama.cpp SIMD dispatch SIGILL crashes;
#    build on the same CPU microarchitecture you deploy to (or omit native for portable CI builds).
RUSTFLAGS='-C target-cpu=native' \
  cargo build --release -p bowery-agent --features "llm-llama-cpp,yara"

# 3. Operator TUI console with real Gemma-4-E2B-it SQL copilot:
./scripts/build-console
```

| Crate | Feature Flag | Effect |
|---|---|---|
| `bowery-agent` | `llm-llama-cpp` | Compiles `llama-cpp-2` C++ backend for on-host GGUF verdict refinement. |
| `bowery-agent` | `yara` | Compiles vendored `libyara` 4.5.5 bytecode interpreter (safe under `MemoryDenyWriteExecute=yes`). |
| `bowery-console` | `llm-llama-cpp` | Enables local `Gemma-4-E2B-it` multi-turn SQL drafting in the `[7] Chat` pane. |

### 2.3 Building the Architecture-Neutral eBPF Sensor (`build-ebpf`)

`crates/bowery-ebpf` is a standalone workspace targeting `bpfel-unknown-none`. One compiled BPF ELF runs on **both `x86_64` and `aarch64`** hosts — build it once on any Linux workstation and distribute it everywhere:

```bash
# Pin bpf-linker to 0.10.4 so its LLVM major matches crates/bowery-ebpf/rust-toolchain.toml!
cargo install bpf-linker --version 0.10.4 --locked
./scripts/build-ebpf
# Output: crates/bowery-ebpf/target/bpfel-unknown-none/release/bowery-ebpf
```

> **Why `bpf-linker 0.10.4` Is Pinned**: An unpinned `cargo install bpf-linker` pulls a newer `llvm-sys` than the pinned nightly Rust toolchain emits. When LLVM versions mismatch, `bpf-linker` succeeds with exit code 0 while **silently stripping the `.BTF` ELF section**, producing an unloadable object. `./scripts/build-ebpf` explicitly verifies `.BTF` presence and fails hard if stripped.

### 2.4 Packaging `.deb` / `.rpm` & Cross-Compiling for ARM64 / Raspberry Pi

> **Critical Rule — Install via Package Manager (`dpkg` / `rpm`), Never Bare `cp` / `scp`**:
> Bowery's package provenance engine reads `/var/lib/dpkg/info/*.md5sums`. If you `scp` `bowery` or `bowery-agent` directly into `/usr/bin/`, no package owns it — so the agent accurately flags `/usr/bin/bowery` at `suspicion = 1.00` as an unpackaged binary in a system directory! Installing via `.deb` registers its checksum so normal execution is damped (`0.15x`) while a *tampered* copy fires `integrity.packaged_modified` (`1.00`).

- **Local Operator + Monitored Workstation**:
  ```bash
  sudo ./scripts/build-install-operator
  ```
  Builds `bowery`, `bowery-console`, `bowery-agent` (all features), and `bowery-ebpf`, packages `.deb` archives, installs them via `dpkg -i`, and restarts `bowery-agent.service`.

- **ARM64 / Raspberry Pi Turnkey Tarball & `.deb` (`cross`)**:
  ```bash
  cargo install cross --git https://github.com/cross-rs/cross   # requires Docker
  ./deploy/remote/package-agent.sh
  # Produces deploy/remote/dist/bowery-agent-aarch64-unknown-linux-musl.tar.gz (+ .deb)
  ```
  `package-agent.sh` refuses to package if `bowery-ebpf` has not been built first, ensuring you never accidentally roll out a blind sensor package. Deploy to the remote host:
  ```bash
  scp deploy/remote/dist/bowery-agent-aarch64-unknown-linux-musl.tar.gz pi@node:
  ssh pi@node 'tar xzf bowery-agent-*.tar.gz && cd bowery-agent-* && sudo ./install-agent.sh'
  ```

---

## 3. Systemd Hardening & Drop-In Overrides

`deploy/systemd/bowery-agent.service` runs inside `bowery.slice` (`MemoryHigh=2G`, `MemoryMax=3G`, `TasksMax=256`) with aggressive defense-in-depth sandboxing:

- **Minimal Capabilities**: `CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_KILL CAP_SYS_PTRACE` (with `NoNewPrivileges=yes` and **no** `AmbientCapabilities` or `CAP_SYS_ADMIN`).
  - `CAP_BPF` + `CAP_PERFMON`: load tracepoint programs and ring buffers.
  - `CAP_SYS_PTRACE`: read `/proc/<pid>/exe` and `/proc/<pid>/fd` for processes owned by non-root UIDs.
  - `CAP_KILL`: deliver verified `pidfd_send_signal` `SIGKILL` to non-root processes.
- **Filesystem & Memory Lockdown**: `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelModules=yes`, `MemoryDenyWriteExecute=yes`, `UMask=0077`, `ConfigurationDirectoryMode=0700`, and `ReadWritePaths=/var/lib/bowery /var/log/bowery -/var/opt`.
- **Seccomp Syscall Allowlist**: Starts from `@system-service`, blocks `~@privileged @resources`, and selectively re-allows `@chown` (required by SQLite WAL/SHM creation as root) plus `bpf perf_event_open pidfd_open pidfd_send_signal`.

### Common Systemd Drop-In Overrides (`/etc/systemd/system/bowery-agent.service.d/`)

1. **Enabling BPF-LSM Enforcement (`engine = "bpf-lsm"` or Honeytoken `deny-and-kill`)**:
   ```ini
   # /etc/systemd/system/bowery-agent.service.d/bpf-lsm.conf
   [Service]
   CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_KILL CAP_SYS_PTRACE CAP_MAC_ADMIN CAP_SYS_ADMIN
   ```
2. **Custom Honeytoken Lure Directories Outside `/var/opt`**:
   ```ini
   # /etc/systemd/system/bowery-agent.service.d/honeytoken-paths.conf
   [Service]
   ReadWritePaths=-/opt/internal-api -/srv/ci-runner/.aws
   ```
3. **Larger On-Host GGUF Models (>= 2B Parameters)**:
   ```ini
   # /etc/systemd/system/bowery-agent.service.d/llm-memory.conf
   [Service]
   MemoryHigh=4G
   MemoryMax=5G
   ```

Reload and restart after adding any drop-in: `sudo systemctl daemon-reload && sudo systemctl restart bowery-agent`.

---

## 4. Fleet Rollout Topologies

### 4.1 Operator Workstation Bootstrap (Once)

```bash
mkdir -p ~/.bowery && chmod 0700 ~/.bowery
bowery key generate --out ~/.bowery/operator.key
bowery key info ~/.bowery/operator.key
# Record your operator base64 public key — this goes into [operators] pubkeys_b64 on every node.
```

*(Optional, if enabling local Qwen3 inference on agents: fetch the verified GGUF once via `bowery model fetch qwen3-0.6b-q4_k_m` and distribute `/var/lib/bowery/models/Qwen3-0.6B-Q4_K_M.gguf`.)*

### 4.2 Topology A — Internal Peer-to-Peer Mesh (LAN / Tailscale / WireGuard)

1. **Configure `/etc/bowery/agent.toml` (`0600`) on each node**:
   - Bind wildcards (`0.0.0.0:9901` and `0.0.0.0:9902`), set `advertise_addr` to each node's routable overlay IP (`100.64.0.X:9901` / `:9902`), set identical `cluster_id`, list 1–2 existing nodes in `seeds`, and paste your operator pubkey into `[operators] pubkeys_b64`.
2. **Mint Offline `MeshPeer` Grants & Enable `enrollment = "grant"`**:
   ```bash
   # Get each node's 64-hex fingerprint & pubkey:
   ssh root@node-a 'bowery key info /var/lib/bowery/identity.key'

   # Mint signed MeshPeer grant on operator workstation:
   bowery trust grant \
     --operator-key ~/.bowery/operator.key \
     --agent-fp <NODE_A_FP> \
     --cluster-id prod-eu \
     --role mesh \
     --valid-for 365d \
     --out /tmp/node-a.grant.b64

   scp /tmp/node-a.grant.b64 root@node-a:/var/lib/bowery/grant.b64
   ```
   Set `[known_neighbors] enrollment = "grant"` and `grant_path = "/var/lib/bowery/grant.b64"` on every node, then restart `bowery-agent`.
3. **Register Nodes in Operator Manifest & Verify Health**:
   ```bash
   bowery peers add --name node-a --fp <NODE_A_FP> --pubkey-b64 <NODE_A_PUBKEY> --addr 100.64.0.10:9902
   bowery peers check --operator-key ~/.bowery/operator.key
   ```

### 4.3 Topology B — Untrusted Edge Nodes via `bowery-dropbox` DMZ Relay

1. **Generate Bridge X25519 Seal Key on Internal Bridge Host**:
   ```bash
   sudo bowery key generate-seal --out /var/lib/bowery/bridge-seal.key
   sudo bowery key seal-info /var/lib/bowery/bridge-seal.key
   # Record BRIDGE_SEAL_PUBKEY_B64, plus BRIDGE_FP & BRIDGE_ED25519_PUBKEY_B64 from identity.key
   ```
2. **Deploy `bowery-dropbox` on Isolated DMZ Host (`UDP/443`, Zero Internal Routes)**:
   ```bash
   sudo mkdir -p /var/lib/bowery-dropbox /etc/bowery && sudo chmod 0700 /var/lib/bowery-dropbox /etc/bowery
   sudo bowery key generate --out /var/lib/bowery-dropbox/identity.key
   sudo bowery key info /var/lib/bowery-dropbox/identity.key
   # Record DROPBOX_FP and DROPBOX_PUBKEY_B64
   ```
   Populate `/etc/bowery/dropbox.toml` with `operators_pubkeys_b64 = ["<OPERATOR_PUBKEY>"]` and `bridges_pubkeys_b64 = ["<BRIDGE_ED25519_PUBKEY>"]`, then launch `bowery-dropbox --config /etc/bowery/dropbox.toml`.
3. **Enable `[bridge]` on the Internal Bridge Agent**:
   Point `dropbox_addr`, `dropbox_fp`, `dropbox_pubkey_b64`, `seal_key_path = "/var/lib/bowery/bridge-seal.key"`, and `edge_logs_dir = "/var/lib/bowery/edge-logs"` in `/etc/bowery/agent.toml` and restart.
4. **Mint an `EdgeIngress` Grant & Configure `[edge]` on the Public/Honeypot Host**:
   ```bash
   bowery trust grant \
     --operator-key ~/.bowery/operator.key \
     --agent-fp <EDGE_FP> \
     --cluster-id prod-eu \
     --role edge \
     --valid-for 90d \
     --out /tmp/edge-grant.b64
   ```
   Copy `edge-grant.b64` to `/etc/bowery/edge-grant.b64` on the edge node, enable `[edge]` in `/etc/bowery/agent.toml` pointing at `dropbox_addr` and `bridge_seal_pubkey_b64`, and start `bowery-agent`. Verify mirrored events from inside the protected network with `SELECT edge_fp, count(*) FROM bowery_edge_events GROUP BY edge_fp`.
