# ATT&CK coverage

<!-- GENERATED FILE — do not edit by hand.
     Source: crates/bowery-analysis/src/attack.rs
     Regenerate: BOWERY_UPDATE_DOCS=1 cargo test -p bowery-analysis -->

What The Bowery's agents actually detect, mapped to MITRE ATT&CK, and — more
usefully — what they do not.

There is no "full" grade. No host sensor covers a technique completely: there
is always a variant, a bypass, or a code path nobody thought of, and a map that
claims completeness invites an operator to stop looking. The grades answer a
narrower question: *if this technique were used on this host, how likely is it
that something fires?*

- **good** — the mainstream variants fire.
- **partial** — one narrow variant fires; the common forms do not.
- **none** — nothing fires. Listed anyway; the gaps are the useful half.

Today: **12 good, 25 partial, 1 uncovered** across 38 techniques.

## Initial Access

### T1078 — Valid Accounts

**Coverage: partial**

Rules: `honeytoken.token_used_in_exec`, `honeytoken.canary_connect`

Gap: fires only when the credential used is a planted honeytoken decoy — appearing
in `argv` (raw, base64-aligned, or hex) or connecting to the local canary listener.
An attacker using stolen *real* credentials that work still looks exactly like their
legitimate owner, and an in-process client dialling an external API over TLS without
placing the decoy on the command line or touching the local canary port is caught at
decoy-read time rather than at use time.

## Execution

### T1059.004 — Command and Scripting Interpreter: Unix Shell

**Coverage: partial**

Rules: `lineage.service_spawned_shell`, `lineage.service_spawned_interpreter`, `exec_suspicious_args`

Gap: only fires when a network service or scheduler is the parent. A shell started
from an interactive login looks exactly like a person working.

### T1204.002 — User Execution: Malicious File

**Coverage: partial**

Rules: `baseline.rarity`, `yara.match`, `exec_from_writable_path`, `herd.block_received`, `herd.blocked_artifact`

Gap: rests on the binary being rare for this host, matching a YARA rule, or carrying
a quorum-signed mesh herd-immunity block from peers. A novel malicious file that is
neither is executed silently.

## Persistence

### T1543.002 — Create or Modify System Process: systemd Service

**Coverage: good**

Rules: `persist.systemd_unit`, `persist.systemd_unit_lib`, `persist.startup_suspicious_unit`

Gap: a bounded boot-time sweep now checks `/etc/systemd/system` and `/etc/cron.d`
for suspicious markers or modified packaged binaries; user units under
`~/.config/systemd` remain unwatched.

### T1053.003 — Scheduled Task/Job: Cron

**Coverage: good**

Rules: `persist.cron`, `lineage.scheduled_downloader`

Gap: `at` jobs and systemd timers are not watched.

### T1098.004 — Account Manipulation: SSH Authorized Keys

**Coverage: good**

Rules: `persist.authorized_keys`, `cred.read_authorized_keys`

Gap: a key added through a non-default `AuthorizedKeysFile` path is missed.

### T1546.004 — Event Triggered Execution: Unix Shell Configuration Modification

**Coverage: good**

Rules: `persist.shell_profile`, `persist.user_rc`, `persist.user_profile`

Gap: covers the standard rc and profile files; an exotic shell's own configuration
is not enumerated.

### T1547.006 — Boot or Logon Autostart Execution: Kernel Modules

**Coverage: partial**

Rules: `persist.kernel_module_untrusted`

Gap: reports a module the kernel itself declines to vouch for — out-of-tree or
unsigned — at the moment it loads, which is the only moment anything here can be
trusted about it. A module signed with a key the host accepts, or any module at all
where signature enforcement is off, produces no taint and no finding. Nothing
already resident when the agent started is visible, and a module that hides itself
stays hidden — which is why this fires at load rather than by polling.

### T1546 — Event Triggered Execution (udev rules)

**Coverage: partial**

Rules: `persist.udev`

Gap: watches udev rule directories only. The wider technique — inotify hooks,
message-bus triggers, anything else that runs code on an event — is not covered.

### T1556.003 — Modify Authentication Process: Pluggable Authentication Modules

**Coverage: good**

Rules: `persist.pam`

Gap: watches the configuration; a replaced PAM `.so` is caught only if it lands
under a watched path.

### T1554 — Compromise Host Software Binary

**Coverage: partial**

Rules: `integrity.packaged_modified`

Gap: compares a binary against dpkg's own `md5sums`, which an attacker able to
rewrite the binary can rewrite too; it catches the ordinary case, where the package
metadata is left alone. Only binaries that execute are checked — there is no
filesystem sweep — and only packaged ones, so a rewritten `/usr/local` binary is
`Unpackaged`, not a mismatch.

### T1543.003 — Create or Modify System Process: Windows Service

**Coverage: partial**

Rules: `persist.windows_service_cli`

Gap: catches CLI service registration via `sc.exe create` and PowerShell
`New-Service`. An implant calling `CreateServiceW` or writing
`HKLM\SYSTEM\CurrentControlSet\Services` directly in-process execs no helper, though
the resulting service remains queryable in the `windows_services` SQL table.

### T1053.005 — Scheduled Task/Job: Scheduled Task

**Coverage: partial**

Rules: `persist.windows_scheduled_task`

Gap: catches CLI registration via `schtasks.exe /create`. Tasks registered through
the `ITaskService` COM RPC interface directly in-process emit no `schtasks.exe`
exec, though their XML definitions under `System32\Tasks` remain visible in the
`scheduled_tasks` SQL table.

### T1547.001 — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder

**Coverage: partial**

Rules: `persist.windows_registry_run`

Gap: catches `reg.exe add` targeting `Run`, `RunOnce`, `Policies\Explorer\Run`, and
`Winlogon`. Direct Win32 `RegSetValueExW` API writes from inside an implant produce
no `reg.exe` exec because the Windows ETW sensor does not subscribe to high-volume
kernel registry traces; live keys remain queryable via `registry_autoruns`.

## Privilege Escalation

### T1548.003 — Abuse Elevation Control Mechanism: Sudo and Sudo Caching

**Coverage: good**

Rules: `privesc.sudoers`, `recon.read_sudoers`

Gap: a rule added by a package's own postinst is indistinguishable from one an
attacker added — and is now actively damped, because dpkg rewriting /etc/sudoers
while upgrading the sudo package is what Ubuntu's unattended-upgrades does on every
host. The damping needs all three of a registered conffile, a transaction in
progress, and a packaged unmodified actor, so an edit at any other time still fires;
but a maintainer script from a malicious .deb meets all three by construction.
Damped rather than silenced for exactly that reason: the access stays in the event
log.

### T1548.001 — Abuse Elevation Control Mechanism: Setuid and Setgid

**Coverage: good**

Rules: `privesc.setid_unpackaged`, `privesc.setid_packaged_modified`, `privesc.setid_unknown_provenance`, `privesc.uid_transition_untrusted_setuid`, `privesc.chmod_setid`, `privesc.startup_unowned_setid`

Gap: `chmod`/`fchmodat` adding set-id bits are caught in-kernel, and a non-recursive
boot-time sweep scans standard exec and temp directories; set-id binaries placed in
arbitrary deep directories outside those paths are caught only when executed.

### T1068 — Exploitation for Privilege Escalation

**Coverage: partial**

Rules: `privesc.uid_transition_no_helper`

Gap: catches the *result* — a process running as root whose parent was not — not the
exploit. An exploit that stays inside one process, never execs, and does its work
in-memory produces no transition to see.

## Defense Evasion

### T1070.002 — Indicator Removal: Clear Linux or Mac System Logs

**Coverage: good**

Rules: `evade.auth_log`, `evade.wtmp`, `evade.journal_log`, `evade.journal_log_volatile`

Gap: watches auth logs, wtmp, and systemd journal binary log directories
(`/var/log/journal/`, `/run/log/journal/`) for non-journald writes; tampering inside
journald itself remains outside this rule.

### T1574.006 — Hijack Execution Flow: Dynamic Linker Hijacking

**Coverage: good**

Rules: `persist.ld_preload`

Gap: `/etc/ld.so.preload` is watched; the `LD_PRELOAD` *environment variable* is
not, because the exec sensor does not capture the environment.

### T1562.001 — Impair Defenses: Disable or Modify Tools

**Coverage: partial**

Rules: `probe.sensor_blind`, `peer.silent`, `defense_evasion.security_service_stopped`, `defense_evasion.mac_disabled`, `evade.event_log_rollback`, `evade.agent_binary_changed`, `evade.agent_bpf_changed`, `evade.audit_log_rollback`, `evade.attestation_failed`, `evade.edge_chain_anomaly`, `evade.watchdog_disarm`, `evade.bowery_config`, `recon.read_bowery_config`

Gap: the agent reports its own blindness, peers witness silence, event-log
rollbacks, audit-log chain rollbacks/forks, binary/BPF digest changes, and active
nonce-bound attestation challenges. Kernel-level rootkits that compromise the agent
process in memory while continuing to forge valid attestations using the resident
identity key remain out of reach without hardware TPM attestation.

### T1562.004 — Impair Defenses: Disable or Modify System Firewall

**Coverage: partial**

Rules: `defense_evasion.firewall_flushed`

Gap: only the wholesale acts — flushing every chain, tearing down an nftables
ruleset, disabling ufw, defaulting a chain to ACCEPT. Adding or removing individual
rules is deliberately not a finding: Docker, libvirt, fail2ban and ufw itself do it
continuously, and firing on it would train an operator to ignore the rule. So an
attacker who inserts one permissive rule rather than clearing the table passes
unnoticed, and one who programs netlink directly execs nothing to read.

### T1055 — Process Injection

**Coverage: partial**

Rules: `defense_evasion.ptrace_inject`, `defense_evasion.proc_mem_write`

Gap: all three doors into another process's memory are watched — `ptrace`,
`process_vm_writev`, and writing `/proc/<pid>/mem` — with packaged debuggers exempt.
What remains is that exemption itself: an attacker who runs the distribution's own
`gdb` is not a finding, the same boundary the privilege-transition rule has with
`sudo`. Injection that never touches another process — a malicious `LD_PRELOAD` on a
process it starts itself — is a different technique and not covered here.

### T1070.004 — Indicator Removal: File Deletion

**Coverage: partial**

Rules: `exec_missing_exe_path`, `honeytoken.tampered`, `evade.sensitive_unlink`, `impact.mass_unlink_wipe`

Gap: now observes `unlink`/`unlinkat` for sensitive logs, shell histories,
`/var/lib/bowery/`, and mass-deletion wiper bursts alongside unlinked running
executables and honeytoken lures. Targeted deletion of arbitrary non-sensitive user
files remains unalerted to avoid noise.

### T1218 — System Binary Proxy Execution

**Coverage: partial**

Rules: `defense_evasion.windows_lolbin_proxy`

Gap: covers high-signal remote/scriptlet proxy invocations of `mshta`, `rundll32`
(`javascript:` / `mshtml`), `regsvr32` (`scrobj.dll` / `/i:http`), and quiet
remote-URL `msiexec`. Local DLL loads via `rundll32 my.dll,Entry` without scriptlet
monikers are deliberately excluded from this rule because Windows shell extensions
invoke `rundll32` constantly.

## Credential Access

### T1003.008 — OS Credential Dumping: /etc/passwd and /etc/shadow

**Coverage: good**

Rules: `cred.read_shadow`, `cred.read_gshadow`, `cred.read_opasswd`, `cred.shadow`, `cred.passwd`

Gap: the sanctioned readers (a packaged, unmodified `sshd`, `su`, `login`, PAM) are
exempt, so a compromise *of one of those binaries* that leaves the package hash
intact — an injected library, a hijacked child process — reads shadow without a
finding.

### T1552.001 — Unsecured Credentials: Credentials In Files

**Coverage: good**

Rules: `cred.read_aws`, `cred.read_kube`, `cred.read_netrc`, `cred.read_pgpass`, `cred.read_mysql`, `cred.read_git`, `cred.read_docker`, `cred.read_rails_master_key`, `cred.read_htpasswd`, `honeytoken.file_read`

Gap: covers well-known credential paths plus any opt-in `[honeytokens]` decoy files
(`.env`, cloud keys, Kubernetes secrets, `.pgpass`, SSH configs) with zero
sanctioned readers. Real application-specific secret files stored at unenumerated
paths outside watched lure directories remain unwatched.

### T1552.004 — Unsecured Credentials: Private Keys

**Coverage: good**

Rules: `cred.read_ssh_private_key`, `cred.read_ssh_host_key`, `cred.read_gnupg`, `cred.ssh_private_key`, `cred.read_bowery_secret`

Gap: watches `~/.ssh`, `/etc/ssh`, GnuPG keyrings, and `/var/lib/bowery/`
(`identity.key` and `*.seed`); private keys stored at custom application paths
outside those directories are missed.

### T1003.001 — OS Credential Dumping: LSASS Memory and Registry Hives

**Coverage: partial**

Rules: `cred.windows_credential_dump`

Gap: catches command-line credential dumpers (`rundll32 comsvcs.dll MiniDump`, `reg
save HKLM\SAM|SECURITY|SYSTEM`, `ntdsutil ... ifm`, `procdump` / `sqldumper`
targeting `lsass`, and `sekurlsa::` / `lsadump::` arguments). An in-memory BOF or
custom binary calling `OpenProcess(PROCESS_VM_READ)` on `lsass.exe` directly without
diagnostic CLI tools is not visible without a kernel `ObRegisterCallbacks` driver.

## Discovery

### T1087 — Account Discovery

**Coverage: partial**

Rules: `discovery.recon_burst`

Gap: needs a *burst* — several different recon commands from one parent. A patient
attacker running one command a minute never trips it, and reading `/etc/passwd`
directly instead of running `getent` is a credential-access hit rather than a
discovery one.

### T1082 — System Information Discovery

**Coverage: partial**

Rules: `discovery.recon_burst`

Gap: same burst requirement. Reading `/proc` and `/sys` directly, which is what a
compiled implant does, executes nothing and so is not seen.

### T1049 — System Network Connections Discovery

**Coverage: partial**

Rules: `discovery.recon_burst`

Gap: same burst requirement.

## Lateral Movement

### T1021.004 — Remote Services: SSH

**Coverage: partial**

Rules: `corroborate.net_inbound_connect`

Gap: the whisper network can ask the other end 'did you connect to me?', which is
the strongest signal here — but it only covers hosts that are *in* the mesh. A
connection from anywhere else cannot be corroborated.

### T1550.001 — Use Alternate Authentication Material: Application Access Token

**Coverage: partial**

Rules: `honeytoken.fleet_replay`

Gap: fires when a honeytoken harvested from one fleet host is replayed in `argv`
(raw, base64, or hex) or against a canary port on another host configured with peer
host seeds. Lateral movement using stolen real tokens or purely in-memory external
HTTPS requests does not appear on the command line.

## Command and Control

### T1105 — Ingress Tool Transfer

**Coverage: partial**

Rules: `lineage.service_spawned_downloader`, `lineage.scheduled_downloader`

Gap: fires on a downloader started by a service or scheduler. A downloader run from
a shell, or a transfer done in-process by an implant, is not seen.

### T1071.001 — Application Layer Protocol: Web Protocols

**Coverage: partial**

Rules: `c2.beacon_new_destination`

Gap: catches a timer to a destination this host has not known long — periodicity
alone would fire on NTP, package mirrors and every monitoring agent, so novelty is
what makes it readable. A jittered beacon, which is what any serious implant uses,
is indistinguishable from ordinary traffic by this measure; so is one multiplexed
onto an existing TLS session, since the sensor sees connection setup and not
messages; and a beacon slower than a few hours outruns the measurement window.

### T1572 — Protocol Tunneling

**Coverage: none**

No rule fires.

Gap: connections are recorded with addresses and ports and nothing inspects what
travels over them. SSH port-forwarding, DNS tunnelling and traffic wrapped in TLS on
a normal-looking port are all indistinguishable from the legitimate use of the same
protocols.

## Impact

### T1486 — Data Encrypted for Impact

**Coverage: partial**

Rules: `impact.mass_write_new_extension`, `impact.ransom_note_fanout`, `impact.mass_rename_encrypt`, `impact.high_entropy_sweep`

Gap: four independent signals: write-intent sweeps to one uncommon extension,
ransom-note fan-out, `rename` sweeps into an uncommon extension, and bounded
Shannon-entropy sampling for in-place encryption of non-compressed files. A slow,
low-and-steady encryptor below the per-window threshold or one targeting
already-compressed formats can still stay under the bar.

### T1490 — Inhibit System Recovery

**Coverage: partial**

Rules: `impact.shadow_copy_deleted`

Gap: catches CLI Volume Shadow Copy and backup destruction (`vssadmin delete
shadows`, `vssadmin resize shadowstorage`, `wmic shadowcopy delete`, `wbadmin delete
catalog|backup`, and `bcdedit` disabling `recoveryenabled`). Ransomware invoking COM
`IVssBackupComponents::DeleteSnapshots` directly in process memory without spawning
`vssadmin.exe` or `wmic.exe` is not caught by this exec rule.

## Rules that are not table entries

These fire from subsystems rather than from a rule table, so they have no
entry in the analyzer's rule lists:

- `baseline.rarity`
- `yara.match`
- `probe.sensor_blind`
- `peer.silent`
- `evade.edge_chain_anomaly`
- `corroborate.net_inbound_connect`
- `corroborate.file_access`
- `herd.block_received`
- `herd.blocked_artifact`
