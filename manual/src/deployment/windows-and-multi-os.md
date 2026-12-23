# Chapter 20: Windows Agents & Multi-OS Fleets

While Linux servers and edge appliances with eBPF / KRSI remain The Bowery's primary design center, real enterprise and home-lab networks rarely run a single operating system. Developer workstations, administrative jump boxes, and domain endpoints run **Windows 10/11 / Windows Server** and **macOS** alongside Linux servers—and lateral movement frequently crosses that OS boundary (for example, an attacker compromising a Windows workstation and pivoting over SSH to a Linux server).

This chapter covers how The Bowery operates across mixed Linux, Windows, and macOS fleets:

1. **Cross-platform operator suite (`bowery`, `bowery-console`, `bowery-web`, `bowery-dropbox`)** on Linux, Windows (`x86_64-pc-windows-msvc`), and macOS (`aarch64` / `x86_64`).
2. **The native Windows userspace agent (`bowery-agent.exe`)**: real-time kernel ETW providers, PEB `CommandLine`/`cwd` enrichment, Overlapped `ReadDirectoryChangesW` file monitoring, offline Authenticode & System Catalog provenance, NTFS protected DACLs, and native Windows Service Control Manager (`SCM`) lifecycle.
3. **Windows host SQL tables, persistence sweeps, and ATT&CK detections**.
4. **Mixed-OS mesh corroboration**: how OS-aware peer selection prevents cross-OS false positives on binary hashes while enabling cross-OS `net.inbound_connect` lateral-movement detection.

---

## 1. Platform Capability Matrix

| Subsystem | Linux (`x86_64` / `aarch64`) | Windows (`x86_64-pc-windows-msvc`) | macOS (`aarch64` / `x86_64`) |
|---|---|---|---|
| **Operator Suite (`bowery`, `bowery-console`, `bowery-web`, `bowery-dropbox`)** | Full | Full (Win32 VT console + TUI) | Full (Metal GPU `llama.cpp` ready) |
| **Kernel Telemetry Sensor** | eBPF (`exec`, `exit`, `connect`, `file`, `module`, `ptrace`, `fork`) | Real-time ETW (`Kernel-Process`, `Kernel-Network`, `Kernel-File`, `ImageLoad`) | Operator & SQL/mesh mode (`NoopEventSource`) |
| **Process `argv` & `cwd` Enrichment** | `/proc/<pid>/cmdline` & `/proc/<pid>/cwd` | `NtQueryInformationProcess(60)` + Win32 `CommandLineToArgvW` & 64-bit PEB `DosPath` | `libproc` (`proc_pidpath`) |
| **Binary Provenance** | `dpkg` (`md5sums`) & `rpm` (`SHA-256` manifest) | Offline PE Authenticode + Windows System Catalog (`CatRoot` via `CryptCATAdmin`) | N/A |
| **File Integrity Monitoring (`[monitor]`)** | `inotify` | Overlapped `ReadDirectoryChangesW` | Polling fallback |
| **Active Response** | `pidfd` `SIGKILL` + `bpf-lsm` inode/hash `-EPERM` | Race-free `(CreationTime, VolumeSerial, FileId)`-verified `TerminateProcess` | `SIGKILL` |
| **Secret File Hardening** | `0600` + `O_NOFOLLOW` | Protected `D:P` NTFS DACL (`SYSTEM`, `Administrators`, owner SID) + `FILE_FLAG_OPEN_REPARSE_POINT` | `0600` + `O_NOFOLLOW` |
| **On-Device LLM & YARA** | `llama.cpp` + vendored `libyara` | `llama.cpp` + vendored `libyara` (`oldnames.lib`) | `llama.cpp` + vendored `libyara` |

---

## 2. Architecture of the Windows Agent (`bowery-agent.exe`)

The Windows agent runs entirely in userspace as `NT AUTHORITY\SYSTEM` (or an elevated Administrator during interactive testing) with **zero custom kernel drivers** and **zero third-party runtime DLL dependencies**.

### Real-Time Kernel ETW Sensor (`bowery-etw-loader`)

At startup, `bowery-agent.exe` opens a dedicated real-time `EVENT_TRACE_REAL_TIME_MODE` session (`BoweryAgentEtw`) subscribing to three low-overhead Microsoft kernel providers:

- **`Microsoft-Windows-Kernel-Process`** (`{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`):
  - `ProcessStart` (`ID 1`, versions `0..=4`) → `ProcessExec` (translating `\Device\HarddiskVolumeN\...` NT device paths to `C:\...` DOS paths via `QueryDosDeviceW`, querying live `TOKEN_USER` SIDs so `0` maps exclusively to `NT AUTHORITY\SYSTEM` `S-1-5-18`, and reading full command-line `argv` via `NtQueryInformationProcess(ProcessCommandLineInformation = 60)`).
  - `ProcessStop` (`ID 2`) → `ProcessExit`.
  - `ImageLoad` (`ID 5`, filtered strictly to kernel `.sys` drivers) → `ModuleLoad`.
- **`Microsoft-Windows-Kernel-Network`** (`{7DD42A49-5329-4832-8DFD-43D979153A88}`):
  - IPv4 and IPv6 TCP `Connect` (`ID 12`, `ID 28`) and `AcceptComplete` (`ID 15`, `ID 31`) → `NetworkConnect`, powering both outbound beacon detection and cross-OS `net.inbound_connect` lateral-movement corroboration.
- **`Microsoft-Windows-Kernel-File`** (`{EDD08927-9CC4-4E65-B970-C2560FB5C289}`):
  - `NameCreate` (`ID 10`), `Create` (`ID 12`), `DeletePath` (`ID 26`), and `CreateNewFile` (`ID 30`) → `FileOpen`, filtering out benign read opens at the decoder boundary while forwarding write-intent opens, sensitive credential reads (SSH keys, Bowery secrets), and `[honeytokens]` decoy lure reads.

Lost buffers reported by `EVENT_TRACE_PROPERTIES` (`EventsLost` + `RealTimeBuffersLost`) map directly onto `bowery_probe_status.kernel_drops`, preserving The Bowery's sensor self-attestation guarantee.

### Offline Authenticode & Windows System Catalog Provenance

Most Windows operating-system binaries under `C:\Windows\System32\` (`cmd.exe`, `svchost.exe`, `powershell.exe`) carry **no embedded PE Authenticode signature**—their SHA-256 hashes are signed inside detached `.cat` files under `C:\Windows\System32\CatRoot\`.

`bowery-analysis`'s `win_trust` verifier queries **both**:
1. Embedded PE `WINTRUST_ACTION_GENERIC_VERIFY_V2` signatures, and
2. Detached Windows System Catalogs (`CryptCATAdminAcquireContext2` + `CryptCATAdminCalcHashFromFileHandle2` + `CryptCATAdminEnumCatalogFromHash`),

with **`WTD_CACHE_ONLY_URL_RETRIEVAL` (`0x00001000`)** strictly enforced on every `WinVerifyTrust` call so the agent **never** initiates outbound CRL or OCSP network connections when classifying a binary. Intact signed binaries classify as `PackagedIntact` (damping first-run baseline rarity noise on stock Windows binaries), while modified signed binaries trigger `integrity.packaged_modified` (`1.00`).

### NTFS `D:P` DACL & Reparse-Point Hardening (`bowery-platform`)

Because NTFS does not use POSIX `0600` mode bits, `bowery-platform` protects `C:\ProgramData\Bowery\agent.toml`, `identity.key`, `honeytoken.seed`, `logs\`, and `%USERPROFILE%\.bowery\operator.key` by applying a **protected (`D:P`, inheritance-disabled) SDDL DACL** granting `FullControl` exclusively to:
- `NT AUTHORITY\SYSTEM` (`S-1-5-18`),
- `BUILTIN\Administrators` (`S-1-5-32-544`), and
- The owning user SID.

Every secret file open uses `FILE_FLAG_OPEN_REPARSE_POINT` and verifies `FILE_ATTRIBUTE_REPARSE_POINT` is clear, blocking NTFS junction and symlink substitution attacks.

---

## 3. Building, Configuring & Installing the Windows Service

### Building Standalone Windows Binaries

From a Linux or WSL2 checkout with the Windows SDK / Visual Studio BuildTools mounted (or natively on Windows with `rustup` targeting `x86_64-pc-windows-msvc`):

```bash
# Default build from WSL2 (includes ETW sensor, Win32 SQL tables, SCM service):
./scripts/xwin-cargo build --release -p bowery-agent -p bowery-cli -p bowery-console

# Full-featured Windows build with vendored libyara + embedded llama.cpp (AVX2 SIMD by default):
./scripts/xwin-cargo build --release -p bowery-agent --features "yara,llm-llama-cpp"
./scripts/xwin-cargo build --release -p bowery-console --features "llm-llama-cpp"

# GPU-accelerated Windows build via Vulkan (after `winget install KhronosGroup.VulkanSDK`):
./scripts/build-windows
# Or build individual targets:
./scripts/xwin-cargo build --release -p bowery-agent --features "yara,llm-vulkan"
./scripts/xwin-cargo build --release -p bowery-console --features "llm-vulkan"
./scripts/xwin-cargo build --release -p bowery-web --features "llm-vulkan"
```

### GPU Offload & CPU Tuning (`llama.cpp`)

- **GPU backends:** Enable `--features llm-vulkan` (NVIDIA/AMD/Intel on Windows & Linux), `--features llm-cuda` (native NVIDIA CUDA Toolkit builds), or `--features llm-metal` (Apple Silicon macOS, also enabled automatically with `llm-llama-cpp`). On Windows, `llm-vulkan` links directly against `C:\Windows\System32\vulkan-1.dll` installed by the GPU driver — no extra runtime DLLs are needed — and `./scripts/build-windows` builds the full Vulkan-enabled Windows suite once `winget install KhronosGroup.VulkanSDK` is installed.
- **Discrete GPU selection:** When `n_gpu_layers > 0`, `bowery-llm` enumerates ggml devices and binds explicitly to the discrete GPU with the most VRAM (falling back to the largest integrated GPU if no discrete GPU is present), avoiding accidental iGPU offload or cross-adapter splits on Windows laptops/workstations.
- **Verifying GPU offload on Windows:** Check `C:\ProgramData\Bowery\logs\agent.log` for `GGUF model loaded` and confirm `gpu_offload=yes` plus `device=Vulkan0: ...`. If the agent logs a warning that GPU offload did not activate when running under Windows SCM `LocalSystem` (Session 0), verify the GPU driver/ICD allows headless Session 0 Vulkan compute (or run under a logged-on user account / scheduled task).
- **CPU SIMD profile in `scripts/xwin-cargo`:** Defaults to `BOWERY_XWIN_SIMD=avx2` (`SSE4.2`, `AVX`, `AVX2`, `FMA`, `F16C`, `BMI2`). Set `BOWERY_XWIN_SIMD=generic` for portable SSE2 binaries. Clear `target/x86_64-pc-windows-msvc/*/build/llama-cpp-sys-2-*` when changing SIMD or GPU flags so CMake reconfigures.
- **Runtime flags (`bowery-console` / `bowery-web`):** `--chat-gpu-layers` (alias `--n-gpu-layers`, default `999` on GPU builds and `0` on CPU-only builds) and `--chat-threads` (default `0`, auto-scales decode threads to `4..=8` and prompt batch threads up to `16`). In `agent.toml`, `[llm.llama_cpp] n_gpu_layers` uses the same compile-time default and `n_gpu_layers = 0` forces CPU execution.

### Installing & Managing the `BoweryAgent` Windows Service

Stage `bowery-agent.exe`, `bowery.exe`, and `bowery-console.exe` into `C:\Program Files\Bowery\`, copy `deploy/windows/agent.toml.example` to `C:\ProgramData\Bowery\agent.toml`, add your operator `pubkeys_b64`, and register the native Windows Service from an **Administrator PowerShell**:

```powershell
# 1. Allow inbound gossip (9901/udp) & whisper (9902/udp) on your private/Tailscale subnet:
New-NetFirewallRule -DisplayName "Bowery Tailscale Mesh (UDP 9901-9902)" `
  -Direction Inbound -Protocol UDP -LocalPort 9901,9902 `
  -RemoteAddress 100.64.0.0/10 `
  -Program 'C:\Program Files\Bowery\bowery-agent.exe' `
  -Action Allow -Profile Any

# 2. Register and start `BoweryAgent` (auto-start as LocalSystem, crash-restart enabled,
#    private rotating log at C:\ProgramData\Bowery\logs\agent.log):
& 'C:\Program Files\Bowery\bowery-agent.exe' service install

# 3. Day-2 service lifecycle commands:
& 'C:\Program Files\Bowery\bowery-agent.exe' service status
& 'C:\Program Files\Bowery\bowery-agent.exe' service stop
& 'C:\Program Files\Bowery\bowery-agent.exe' service start
& 'C:\Program Files\Bowery\bowery-agent.exe' service uninstall
```

---

## 4. Windows SQL Tables, Persistence Hunts & Detections

In addition to the cross-platform host tables (`os_version`, `system_info`, `processes`, `listening_ports`, `process_open_sockets`, `interfaces`, `mounts`, `kernel_modules`, `users`, `logged_in_users`), Windows agents populate three dedicated persistence tables (which register empty 0-row schemas on Linux/macOS so mixed-OS `--fanout` queries never fail):

| SQL Table | Curated Hunt ID | What It Enumerates |
|---|---|---|
| `windows_services` | `persist-win-services` | Installed Win32 SCM services (`EnumServicesStatusExW` + `QueryServiceConfigW`): `name`, `state`, `start_type`, `service_type`, `pid`, `binary_path`, `account` |
| `registry_autoruns` | `persist-win-autoruns` | `HKLM` & `HKCU` logon/startup keys (`Run`, `RunOnce`, `WOW6432Node\...\Run`, `Policies\Explorer\Run`, and `Winlogon` `Shell`/`Userinit`) |
| `scheduled_tasks` | `persist-win-tasks` | Windows Task Scheduler XML definitions under `%SystemRoot%\System32\Tasks` (UTF-16LE & UTF-8): `path`, `name`, `author`, `run_as`, `command`, `arguments` |

Windows behavioral exec detections cover:
- **Recovery inhibition (`impact.shadow_copy_deleted`, `T1490`):** `vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete catalog|backup`, `bcdedit ... recoveryenabled no`.
- **Credential dumping (`cred.windows_credential_dump`, `T1003.001`):** `rundll32 comsvcs.dll MiniDump`, `reg save HKLM\SAM|SECURITY|SYSTEM`, `ntdsutil ... ifm`, `procdump` targeting `lsass`, `sekurlsa::` / `lsadump::`.
- **Signed binary proxy execution (`defense_evasion.windows_lolbin_proxy`, `T1218`):** `mshta` remote URLs/scriptlets, `rundll32 javascript:`/`mshtml`, `regsvr32 scrobj.dll` / `/i:http`, quiet remote `msiexec`.
- **Defense impairment (`defense_evasion.firewall_flushed`, `defense_evasion.security_service_stopped`):** `netsh advfirewall set ... state off`, `Set-NetFirewallProfile -Enabled False`, `Set-MpPreference -DisableRealtimeMonitoring $true`, and `sc`/`net stop|delete|config start= disabled` against `WinDefend`, `EventLog`, `Sysmon`, or `BoweryAgent`.
- **CLI persistence (`persist.windows_registry_run`, `persist.windows_scheduled_task`, `persist.windows_service_cli`):** `reg add ...\Run`, `schtasks /create`, `sc create`, and PowerShell `New-Service`.

---

## 5. Mixed Linux + Windows Mesh Behavior

Joining Windows workstations and Linux servers into one chitchat + QUIC mesh is safe out of the box:

1. **No Cross-OS False Confirmations (`comparable` gating):** Every node advertises its `arch/os` platform key (`x86_64/linux`, `aarch64/linux`, `x86_64/windows`, `aarch64/macos`) in gossip KV (`bowery_mesh_peers.platform`). Peer selection prefers same-OS peers for binary-rarity and file-access Whisper Q&A, and cross-OS peers return `Incomparable` rather than voting "never seen it" on another operating system's binaries.
2. **Cross-OS `net.inbound_connect` Lateral-Movement Corroboration:** TCP connections share a universal wire tuple `(src_ip, dst_ip, dst_port, ts)`. When a Windows peer initiates an SSH or TCP connection to a Linux peer over your tailnet or LAN, the Linux agent whispers `net.inbound_connect` to the Windows agent, which checks its own ETW outbound connection log—corroborating legitimate administrative sessions and raising a high-confidence lateral-movement alert if the Windows agent has no record of making that connection (indicating a blinded/stopped Windows agent or spoofed address).
