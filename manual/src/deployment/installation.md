# Chapter 11: Installation, Building & Fleet Rollout

Let's take you from a bare Linux workstation and a handful of target servers (or Raspberry Pis) to a fully enrolled, cryptographically pinned Bowery fleet in an afternoon.

Along the way, we will highlight three build and deployment traps that catch almost everyone the first time—an LLVM version quirk in `bpf-linker`, a SIMD instruction crash in `llama.cpp`, and why copying binaries into `/usr/bin` with `scp` instead of installing a `.deb` package makes the agent alert on *itself*.

---

## 1. Checking Kernel Readiness With `bowery doctor`

Before rolling an agent onto a new Linux distribution, check what the running kernel supports. Once you have the `bowery` binary built (or copied onto a candidate host), run `sudo bowery doctor`:

```bash
$ sudo bowery doctor
[OK]   kernel version       6.8.0-45-generic (>= 5.13 required)
[OK]   tracefs              /sys/kernel/tracing mounted and readable
[OK]   bpffs                /sys/fs/bpf mounted
[OK]   kernel BTF           /sys/kernel/btf/vmlinux present (6.1 MiB)
[OK]   BPF-LSM              CONFIG_BPF_LSM=y and 'bpf' active in /proc/cmdline
[OK]   native SQL smoke     13 host tables registered and queryable
Result: READY
```

What if you run `bowery doctor` on a **Raspberry Pi 5** running Raspberry Pi OS? You will see `[WARN] BPF-LSM: CONFIG_BPF_LSM is not enabled`—and `Result: READY`! Remember from Chapter 6: all seven core eBPF observation probes (`exec`, `exit`, `connect`, `file`, `module`, `ptrace`, `fork`), `sys_enter_openat` honeytoken tripwires, and `pidfd` process-killing work on Linux `>= 5.13` **without** BPF-LSM. Only synchronous kernel `-EPERM` / `-EACCES` blocking (`[response] engine = "bpf-lsm"` and the kernel open-denial half of honeytoken `deny-and-kill`) requires `CONFIG_BPF_LSM=y`.

---

## 2. Compiling From Source

### Step 1: Install the Rust `1.95+` Toolchain & Build Headers

On an Ubuntu or Debian build host:

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config clang libclang-dev cmake curl git

curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
git clone https://github.com/jvehent/the_bowery.git
cd the_bowery
```

*(Note: `cmake`, `clang`, and `libclang-dev` are only needed when compiling the embedded `llama.cpp` C++ engine. The default pure-Rust workspace needs no C++ compiler at all.)*

### Step 2: Build the Userspace Binaries

Choose the build profile that matches your deployment:

```bash
# Option A — Fast, portable, zero-C++ default build (mock LLM, stub YARA):
# Builds: bowery, bowery-agent, bowery-dropbox, bowery-console, bowery-web
cargo build --release --workspace

# Option B — Full-featured agent with real Qwen3-0.6B inference + libyara scanning:
RUSTFLAGS='-C target-cpu=native' \
  cargo build --release -p bowery-agent --features "llm-llama-cpp,yara"

# Option C — Operator terminal console with real Gemma-4-E2B-it SQL copilot:
./scripts/build-console
```

> **Warning — Trap #1: Why `-C target-cpu=native` Matters for `llama.cpp`:**
> When you enable `llm-llama-cpp`, Cargo compiles `llama.cpp`'s SIMD matrix kernels. Without `-C target-cpu=native`, CPU feature dispatch can pick an AVX2 or AVX-512 instruction your runtime core doesn't allow, crashing at startup with `Illegal instruction (core dumped)` (`SIGILL`) and zero Rust backtrace. Conversely, a binary compiled *with* `target-cpu=native` on a newer workstation is **not portable** to an older Xeon VM—either build on the target CPU family, or omit `target-cpu=native` (as CI release builds do) when packaging across mixed x86 hardware.

### Step 3: Build the Architecture-Neutral eBPF Sensor (`build-ebpf`)

The kernel sensor lives in its own isolated workspace (`crates/bowery-ebpf`) targeting little-endian BPF bytecode (`bpfel-unknown-none`). Because BPF bytecode has no host-CPU instructions, **you build this file once on your laptop and deploy the exact same file to both `x86_64` servers and `aarch64` Raspberry Pis**:

```bash
cargo install bpf-linker --version 0.10.4 --locked
./scripts/build-ebpf
```

> **Warning — Trap #2: Never Omit `--version 0.10.4` on `bpf-linker`!**
> `bpf-linker` links directly against LLVM internals, which must match the LLVM major version inside `crates/bowery-ebpf/rust-toolchain.toml`. If you run bare `cargo install bpf-linker`, Cargo installs a newer release expecting a newer LLVM—and instead of failing with an error, **`bpf-linker` exits 0 while silently dropping the `.BTF` ELF section**, producing a broken object the kernel refuses to load! `./scripts/build-ebpf` checks for `.BTF` explicitly and fails loud if it was stripped.

---

## 3. Packaging & Installing: Why `dpkg` Beats `scp`

> **From the Field — Trap #3: Why Our Own `scp` Deploy Alerted at `1.00`:**
> When we first rolled `/usr/bin/bowery` out to our fleet using `scp` and `install -m 0755`, every single server raised a **`1.00` high-suspicion alert** the first time `/usr/bin/bowery` ran!
>
> That was not a bug—it was package provenance working as designed. A binary sitting inside `/usr/bin` that **no `.deb` package owns** genuinely looks like an attacker-planted system utility! Once we switched our installer to build and install a real `.deb` via `dpkg -i`, `dpkg` registered `/var/lib/dpkg/info/bowery-agent.md5sums`. Immediately, normal runs damped cleanly to `0.15`, while a *tampered* copy of `/usr/bin/bowery-agent` now triggers `integrity.packaged_modified` (`1.00`).

### Installing Locally on an Operator / Monitored Ubuntu Host

Use the bundled wrapper script, which builds all binaries + the eBPF object, wraps them into `.deb` packages, installs them via `dpkg`, and restarts `bowery-agent`:

```bash
sudo ./scripts/build-install-operator
```

### Cross-Compiling & Packaging for ARM64 / Raspberry Pi (`cross`)

To build a self-contained static `aarch64-unknown-linux-musl` tarball + `.deb` package (bundling `bowery-agent`, `bowery`, systemd units, `agent.toml.example`, and the eBPF object):

```bash
cargo install cross --git https://github.com/cross-rs/cross   # requires Docker
./deploy/remote/package-agent.sh
```

`package-agent.sh` refuses to run if you haven't built `bowery-ebpf` yet—preventing you from ever shipping a blind package. Copy and install on the target Pi:

```bash
scp deploy/remote/dist/bowery-agent-aarch64-unknown-linux-musl.tar.gz pi@legolas:
ssh pi@legolas 'tar xzf bowery-agent-*.tar.gz && cd bowery-agent-* && sudo ./install-agent.sh'
```

`install-agent.sh` prefers `dpkg -i` whenever `dpkg` is present, starts `bowery-agent.service`, and prints live verification confirming that all seven kernel probes attached.

---

## 4. Understanding the Hardened `systemd` Sandbox

Security agents run as `root`, making them a prime privilege-escalation target if a parser bug is ever found. Take a look inside `deploy/systemd/bowery-agent.service` to see how tightly systemd cages the daemon—and how to write clean drop-in overrides when you enable optional features:

- **Resource Cgroup (`bowery.slice`)**: Caps memory at `MemoryHigh=2G` / `MemoryMax=3G` and `TasksMax=256` so the agent can never starve production apps.
- **Minimal Capability Bounding Set**: Grants only `CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_KILL CAP_SYS_PTRACE` with `NoNewPrivileges=yes` and **zero `AmbientCapabilities` or `CAP_SYS_ADMIN`**. (`CAP_SYS_PTRACE` is required so the agent can resolve `/proc/<pid>/exe` and open sockets for non-root users; `CAP_KILL` allows `pidfd` `SIGKILL` containment.)
- **Strict Filesystem & `W^X` Memory**: Sets `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `UMask=0077`, `MemoryDenyWriteExecute=yes`, and restricts writable directories strictly to `/var/lib/bowery`, `/var/log/bowery`, and `-/var/opt` (where default honeytokens live).
- **Seccomp Syscall Filter**: Starts from `@system-service`, denies `~@privileged @resources`, then selectively re-allows `@chown` (SQLite WAL files created as root `fchown()` themselves to match the DB owner—without `@chown`, systemd kills the agent with `SIGSYS` at boot!) plus `bpf perf_event_open pidfd_open pidfd_send_signal`.

### Three Drop-In Overrides You Might Need

Never edit `/lib/systemd/system/bowery-agent.service` directly (package upgrades will overwrite it). Create drop-in files under `/etc/systemd/system/bowery-agent.service.d/` instead:

```ini
# 1. bpf-lsm.conf — Required ONLY if you enable [response] engine = "bpf-lsm"
#    or [honeytokens] response = "deny-and-kill" on a BPF-LSM kernel:
[Service]
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_KILL CAP_SYS_PTRACE CAP_MAC_ADMIN CAP_SYS_ADMIN
```

```ini
# 2. honeytoken-paths.conf — Required if you place custom [[honeytokens.lures]]
#    outside /var/opt (for example, inside /opt/myapp or /srv/ci):
[Service]
ReadWritePaths=-/opt/myapp -/srv/ci
```

```ini
# 3. large-llm.conf — Recommended if loading a >= 2B parameter GGUF model on-host:
[Service]
MemoryHigh=4G
MemoryMax=5G
```

After adding any drop-in, run `sudo systemctl daemon-reload && sudo systemctl restart bowery-agent`.

---

## 5. First-Day Fleet Checklist: Standing Up Your Cluster

Once your packages are installed on two or more hosts, bringing the fleet online takes five minutes:

1. **Generate your operator key once on your laptop**:
   ```bash
   mkdir -p ~/.bowery && chmod 0700 ~/.bowery
   bowery key generate --out ~/.bowery/operator.key
   bowery key info ~/.bowery/operator.key
   ```
2. **Collect each server's identity**:
   ```bash
   ssh root@otter1  'bowery key info /var/lib/bowery/identity.key'
   ssh root@legolas 'bowery key info /var/lib/bowery/identity.key'
   ```
3. **Mint signed `MeshPeer` grants offline & copy them out**:
   ```bash
   bowery trust grant --operator-key ~/.bowery/operator.key \
     --agent-fp <OTTER1_FP> --cluster-id prod --role mesh --valid-for 365d --out /tmp/otter1.grant.b64
   scp /tmp/otter1.grant.b64 root@otter1:/var/lib/bowery/grant.b64
   # Repeat for legolas...
   ```
4. **Drop `/etc/bowery/agent.toml` (`0600`) onto each node** (see Chapter 12 Profile 1) with `enrollment = "grant"`, `grant_path = "/var/lib/bowery/grant.b64"`, your operator public key in `[operators] pubkeys_b64`, and restart `bowery-agent`.
5. **Register peers in your local manifest & verify end-to-end reachability**:
   ```bash
   bowery peers add --name otter1  --fp <OTTER1_FP>  --pubkey-b64 <OTTER1_PK>  --addr 100.64.0.10:9902
   bowery peers add --name legolas --fp <LEGOLAS_FP> --pubkey-b64 <LEGOLAS_PK> --addr 100.64.0.11:9902

   bowery peers check --operator-key ~/.bowery/operator.key
   ```
   ```text
   otter1   100.64.0.10:9902   OK   (14ms, SELECT 1 -> 1)
   legolas  100.64.0.11:9902   OK   (22ms, SELECT 1 -> 1)
   ```

Your fleet is live, mutually pinned, and watching. Remember: newly installed nodes alert locally immediately, and will politely abstain (`Refused`) from confirming *other* hosts' Whisper Q&A rounds until their own baseline hits 72 hours of maturity.
