//! The ATT&CK coverage map, as data rather than as a document.
//!
//! A coverage map that lives only in Markdown drifts the first time
//! someone adds a rule and forgets to write it down, and the failure
//! mode is the worst one available: a document that claims coverage the
//! code does not have. So the map is a table here, every entry names the
//! rule ids that back it, and a test asserts that **every rule the agent
//! can fire appears in exactly one entry**. Adding a detection without
//! placing it on the map fails the build.
//!
//! # On honesty
//!
//! [`Coverage`] deliberately has no "full" variant above
//! [`Coverage::Good`]. No host sensor covers a technique completely —
//! there is always a variant, a bypass, or a code path nobody thought
//! of — and a map that says "complete" invites an operator to stop
//! looking. The grades here answer a narrower and more useful question:
//! *if this technique were used on this host, how likely is it that
//! something fires?*

/// How well a technique is covered, deliberately pessimistic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Coverage {
    /// Nothing fires. Listed anyway — the gaps are the useful half of a
    /// coverage map, and omitting them would make this a feature list.
    None,
    /// One narrow variant fires; the technique's common forms do not.
    Partial,
    /// The mainstream variants fire, with known blind spots named in
    /// `gap`.
    Good,
}

impl Coverage {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Partial => "partial",
            Self::Good => "good",
        }
    }
}

/// One ATT&CK technique and what the agent does about it.
#[derive(Debug, Clone, Copy)]
pub struct Technique {
    /// ATT&CK technique id, e.g. `T1543.002`.
    pub id: &'static str,
    pub name: &'static str,
    /// ATT&CK tactic, in ATT&CK's own words.
    pub tactic: &'static str,
    pub coverage: Coverage,
    /// The rule ids that fire. Empty exactly when `coverage` is
    /// [`Coverage::None`].
    pub rules: &'static [&'static str],
    /// What is *not* covered. Required even at [`Coverage::Good`] —
    /// there is always something, and naming it is the point.
    pub gap: &'static str,
}

/// The map.
///
/// Ordered by tactic as ATT&CK orders them, so it reads as a kill chain
/// rather than as an alphabetised inventory.
pub const TECHNIQUES: &[Technique] = &[
    // -- Initial Access ----------------------------------------------------
    Technique {
        id: "T1078",
        name: "Valid Accounts",
        tactic: "Initial Access",
        coverage: Coverage::Partial,
        rules: &["honeytoken.token_used_in_exec", "honeytoken.canary_connect"],
        gap: "fires only when the credential used is a planted honeytoken decoy — appearing \
              in `argv` (raw, base64-aligned, or hex) or connecting to the local canary \
              listener. An attacker using stolen *real* credentials that work still looks \
              exactly like their legitimate owner, and an in-process client dialling an \
              external API over TLS without placing the decoy on the command line or \
              touching the local canary port is caught at decoy-read time rather than at \
              use time",
    },
    // -- Execution ---------------------------------------------------------
    Technique {
        id: "T1059.004",
        name: "Command and Scripting Interpreter: Unix Shell",
        tactic: "Execution",
        coverage: Coverage::Partial,
        rules: &[
            "lineage.service_spawned_shell",
            "lineage.service_spawned_interpreter",
            "exec_suspicious_args",
        ],
        gap: "only fires when a network service or scheduler is the parent. A shell \
              started from an interactive login looks exactly like a person working",
    },
    Technique {
        id: "T1204.002",
        name: "User Execution: Malicious File",
        tactic: "Execution",
        coverage: Coverage::Partial,
        rules: &[
            "baseline.rarity",
            "yara.match",
            "exec_from_writable_path",
            "herd.block_received",
            "herd.blocked_artifact",
        ],
        gap: "rests on the binary being rare for this host, matching a YARA rule, or \
              carrying a quorum-signed mesh herd-immunity block from peers. A novel \
              malicious file that is neither is executed silently",
    },
    // -- Persistence -------------------------------------------------------
    Technique {
        id: "T1543.002",
        name: "Create or Modify System Process: systemd Service",
        tactic: "Persistence",
        coverage: Coverage::Good,
        rules: &[
            "persist.systemd_unit",
            "persist.systemd_unit_lib",
            "persist.startup_suspicious_unit",
        ],
        gap: "a bounded boot-time sweep now checks `/etc/systemd/system` and \
              `/etc/cron.d` for suspicious markers or modified packaged binaries; user \
              units under `~/.config/systemd` remain unwatched",
    },
    Technique {
        id: "T1053.003",
        name: "Scheduled Task/Job: Cron",
        tactic: "Persistence",
        coverage: Coverage::Good,
        rules: &["persist.cron", "lineage.scheduled_downloader"],
        gap: "`at` jobs and systemd timers are not watched",
    },
    Technique {
        id: "T1098.004",
        name: "Account Manipulation: SSH Authorized Keys",
        tactic: "Persistence",
        coverage: Coverage::Good,
        rules: &["persist.authorized_keys", "cred.read_authorized_keys"],
        gap: "a key added through a non-default `AuthorizedKeysFile` path is missed",
    },
    Technique {
        id: "T1546.004",
        name: "Event Triggered Execution: Unix Shell Configuration Modification",
        tactic: "Persistence",
        coverage: Coverage::Good,
        rules: &[
            "persist.shell_profile",
            "persist.user_rc",
            "persist.user_profile",
        ],
        gap: "covers the standard rc and profile files; an exotic shell's own \
              configuration is not enumerated",
    },
    Technique {
        id: "T1547.006",
        name: "Boot or Logon Autostart Execution: Kernel Modules",
        tactic: "Persistence",
        coverage: Coverage::Partial,
        rules: &["persist.kernel_module_untrusted"],
        gap: "reports a module the kernel itself declines to vouch for — out-of-tree or \
              unsigned — at the moment it loads, which is the only moment anything here \
              can be trusted about it. A module signed with a key the host accepts, or \
              any module at all where signature enforcement is off, produces no taint \
              and no finding. Nothing already resident when the agent started is visible, \
              and a module that hides itself stays hidden — which is why this fires at \
              load rather than by polling",
    },
    Technique {
        // ATT&CK has no udev sub-technique; this is the parent, which is
        // the honest place to put it rather than inventing a closer id.
        id: "T1546",
        name: "Event Triggered Execution (udev rules)",
        tactic: "Persistence",
        coverage: Coverage::Partial,
        rules: &["persist.udev"],
        gap: "watches udev rule directories only. The wider technique — inotify hooks, \
              message-bus triggers, anything else that runs code on an event — is not \
              covered",
    },
    Technique {
        id: "T1556.003",
        name: "Modify Authentication Process: Pluggable Authentication Modules",
        tactic: "Persistence",
        coverage: Coverage::Good,
        rules: &["persist.pam"],
        gap: "watches the configuration; a replaced PAM `.so` is caught only if it \
              lands under a watched path",
    },
    Technique {
        id: "T1554",
        name: "Compromise Host Software Binary",
        tactic: "Persistence",
        coverage: Coverage::Partial,
        rules: &["integrity.packaged_modified"],
        gap: "compares a binary against dpkg's own `md5sums`, which an attacker able to \
              rewrite the binary can rewrite too; it catches the ordinary case, where \
              the package metadata is left alone. Only binaries that execute are \
              checked — there is no filesystem sweep — and only packaged ones, so a \
              rewritten `/usr/local` binary is `Unpackaged`, not a mismatch",
    },
    Technique {
        id: "T1543.003",
        name: "Create or Modify System Process: Windows Service",
        tactic: "Persistence",
        coverage: Coverage::Partial,
        rules: &["persist.windows_service_cli"],
        gap: "catches CLI service registration via `sc.exe create` and PowerShell \
              `New-Service`. An implant calling `CreateServiceW` or writing \
              `HKLM\\SYSTEM\\CurrentControlSet\\Services` directly in-process execs no \
              helper, though the resulting service remains queryable in the \
              `windows_services` SQL table",
    },
    Technique {
        id: "T1053.005",
        name: "Scheduled Task/Job: Scheduled Task",
        tactic: "Persistence",
        coverage: Coverage::Partial,
        rules: &["persist.windows_scheduled_task"],
        gap: "catches CLI registration via `schtasks.exe /create`. Tasks registered \
              through the `ITaskService` COM RPC interface directly in-process emit no \
              `schtasks.exe` exec, though their XML definitions under \
              `System32\\Tasks` remain visible in the `scheduled_tasks` SQL table",
    },
    Technique {
        id: "T1547.001",
        name: "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        tactic: "Persistence",
        coverage: Coverage::Partial,
        rules: &["persist.windows_registry_run"],
        gap: "catches `reg.exe add` targeting `Run`, `RunOnce`, `Policies\\Explorer\\Run`, \
              and `Winlogon`. Direct Win32 `RegSetValueExW` API writes from inside an \
              implant produce no `reg.exe` exec because the Windows ETW sensor does not \
              subscribe to high-volume kernel registry traces; live keys remain \
              queryable via `registry_autoruns`",
    },
    // -- Privilege Escalation ----------------------------------------------
    Technique {
        id: "T1548.003",
        name: "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        tactic: "Privilege Escalation",
        coverage: Coverage::Good,
        rules: &["privesc.sudoers", "recon.read_sudoers"],
        gap: "a rule added by a package's own postinst is indistinguishable from one an \
              attacker added — and is now actively damped, because dpkg rewriting \
              /etc/sudoers while upgrading the sudo package is what Ubuntu's \
              unattended-upgrades does on every host. The damping needs all three of a \
              registered conffile, a transaction in progress, and a packaged unmodified \
              actor, so an edit at any other time still fires; but a maintainer script \
              from a malicious .deb meets all three by construction. Damped rather than \
              silenced for exactly that reason: the access stays in the event log",
    },
    Technique {
        id: "T1548.001",
        name: "Abuse Elevation Control Mechanism: Setuid and Setgid",
        tactic: "Privilege Escalation",
        coverage: Coverage::Good,
        rules: &[
            "privesc.setid_unpackaged",
            "privesc.setid_packaged_modified",
            "privesc.setid_unknown_provenance",
            "privesc.uid_transition_untrusted_setuid",
            "privesc.chmod_setid",
            "privesc.startup_unowned_setid",
        ],
        gap: "`chmod`/`fchmodat` adding set-id bits are caught in-kernel, and a \
              non-recursive boot-time sweep scans standard exec and temp directories; \
              set-id binaries placed in arbitrary deep directories outside those paths \
              are caught only when executed",
    },
    Technique {
        id: "T1068",
        name: "Exploitation for Privilege Escalation",
        tactic: "Privilege Escalation",
        coverage: Coverage::Partial,
        rules: &["privesc.uid_transition_no_helper"],
        gap: "catches the *result* — a process running as root whose parent was not — \
              not the exploit. An exploit that stays inside one process, never execs, \
              and does its work in-memory produces no transition to see",
    },
    // -- Defense Evasion ---------------------------------------------------
    Technique {
        id: "T1070.002",
        name: "Indicator Removal: Clear Linux or Mac System Logs",
        tactic: "Defense Evasion",
        coverage: Coverage::Good,
        rules: &[
            "evade.auth_log",
            "evade.wtmp",
            "evade.journal_log",
            "evade.journal_log_volatile",
        ],
        gap: "watches auth logs, wtmp, and systemd journal binary log directories \
              (`/var/log/journal/`, `/run/log/journal/`) for non-journald writes; \
              tampering inside journald itself remains outside this rule",
    },
    Technique {
        id: "T1574.006",
        name: "Hijack Execution Flow: Dynamic Linker Hijacking",
        tactic: "Defense Evasion",
        coverage: Coverage::Good,
        rules: &["persist.ld_preload"],
        gap: "`/etc/ld.so.preload` is watched; the `LD_PRELOAD` *environment variable* \
              is not, because the exec sensor does not capture the environment",
    },
    Technique {
        id: "T1562.001",
        name: "Impair Defenses: Disable or Modify Tools",
        tactic: "Defense Evasion",
        coverage: Coverage::Partial,
        rules: &[
            "probe.sensor_blind",
            "peer.silent",
            "defense_evasion.security_service_stopped",
            "defense_evasion.mac_disabled",
            "evade.event_log_rollback",
            "evade.agent_binary_changed",
            "evade.agent_bpf_changed",
            "evade.audit_log_rollback",
            "evade.attestation_failed",
            "evade.edge_chain_anomaly",
            "evade.watchdog_disarm",
            "evade.bowery_config",
            "recon.read_bowery_config",
        ],
        gap: "the agent reports its own blindness, peers witness silence, event-log \
              rollbacks, audit-log chain rollbacks/forks, binary/BPF digest changes, and \
              active nonce-bound attestation challenges. Kernel-level rootkits that \
              compromise the agent process in memory while continuing to forge valid \
              attestations using the resident identity key remain out of reach without \
              hardware TPM attestation",
    },
    Technique {
        id: "T1562.004",
        name: "Impair Defenses: Disable or Modify System Firewall",
        tactic: "Defense Evasion",
        coverage: Coverage::Partial,
        rules: &["defense_evasion.firewall_flushed"],
        gap: "only the wholesale acts — flushing every chain, tearing down an nftables \
              ruleset, disabling ufw, defaulting a chain to ACCEPT. Adding or removing \
              individual rules is deliberately not a finding: Docker, libvirt, fail2ban \
              and ufw itself do it continuously, and firing on it would train an \
              operator to ignore the rule. So an attacker who inserts one permissive \
              rule rather than clearing the table passes unnoticed, and one who \
              programs netlink directly execs nothing to read",
    },
    Technique {
        id: "T1055",
        name: "Process Injection",
        tactic: "Defense Evasion",
        coverage: Coverage::Partial,
        rules: &[
            "defense_evasion.ptrace_inject",
            "defense_evasion.proc_mem_write",
        ],
        gap: "all three doors into another process's memory are watched — `ptrace`, \
              `process_vm_writev`, and writing `/proc/<pid>/mem` — with packaged \
              debuggers exempt. What remains is that exemption itself: an attacker who \
              runs the distribution's own `gdb` is not a finding, the same boundary the \
              privilege-transition rule has with `sudo`. Injection that never touches \
              another process — a malicious `LD_PRELOAD` on a process it starts itself — \
              is a different technique and not covered here",
    },
    Technique {
        id: "T1070.004",
        name: "Indicator Removal: File Deletion",
        tactic: "Defense Evasion",
        coverage: Coverage::Partial,
        rules: &[
            "exec_missing_exe_path",
            "honeytoken.tampered",
            "evade.sensitive_unlink",
            "impact.mass_unlink_wipe",
        ],
        gap: "now observes `unlink`/`unlinkat` for sensitive logs, shell histories, \
              `/var/lib/bowery/`, and mass-deletion wiper bursts alongside unlinked \
              running executables and honeytoken lures. Targeted deletion of arbitrary \
              non-sensitive user files remains unalerted to avoid noise",
    },
    Technique {
        id: "T1218",
        name: "System Binary Proxy Execution",
        tactic: "Defense Evasion",
        coverage: Coverage::Partial,
        rules: &["defense_evasion.windows_lolbin_proxy"],
        gap: "covers high-signal remote/scriptlet proxy invocations of `mshta`, \
              `rundll32` (`javascript:` / `mshtml`), `regsvr32` (`scrobj.dll` / `/i:http`), \
              and quiet remote-URL `msiexec`. Local DLL loads via `rundll32 my.dll,Entry` \
              without scriptlet monikers are deliberately excluded from this rule because \
              Windows shell extensions invoke `rundll32` constantly",
    },
    // -- Credential Access -------------------------------------------------
    Technique {
        id: "T1003.008",
        name: "OS Credential Dumping: /etc/passwd and /etc/shadow",
        tactic: "Credential Access",
        coverage: Coverage::Good,
        rules: &[
            "cred.read_shadow",
            "cred.read_gshadow",
            "cred.read_opasswd",
            "cred.shadow",
            "cred.passwd",
        ],
        gap: "the sanctioned readers (a packaged, unmodified `sshd`, `su`, `login`, PAM) \
              are exempt, so a compromise *of one of those binaries* that leaves the \
              package hash intact — an injected library, a hijacked child process — reads \
              shadow without a finding",
    },
    Technique {
        id: "T1552.001",
        name: "Unsecured Credentials: Credentials In Files",
        tactic: "Credential Access",
        coverage: Coverage::Good,
        rules: &[
            "cred.read_aws",
            "cred.read_kube",
            "cred.read_netrc",
            "cred.read_pgpass",
            "cred.read_mysql",
            "cred.read_git",
            "cred.read_docker",
            "cred.read_rails_master_key",
            "cred.read_htpasswd",
            "honeytoken.file_read",
        ],
        gap: "covers well-known credential paths plus any opt-in `[honeytokens]` decoy \
              files (`.env`, cloud keys, Kubernetes secrets, `.pgpass`, SSH configs) with \
              zero sanctioned readers. Real application-specific secret files stored at \
              unenumerated paths outside watched lure directories remain unwatched",
    },
    Technique {
        id: "T1552.004",
        name: "Unsecured Credentials: Private Keys",
        tactic: "Credential Access",
        coverage: Coverage::Good,
        rules: &[
            "cred.read_ssh_private_key",
            "cred.read_ssh_host_key",
            "cred.read_gnupg",
            "cred.ssh_private_key",
            "cred.read_bowery_secret",
        ],
        gap: "watches `~/.ssh`, `/etc/ssh`, GnuPG keyrings, and `/var/lib/bowery/` \
              (`identity.key` and `*.seed`); private keys stored at custom application \
              paths outside those directories are missed",
    },
    Technique {
        id: "T1003.001",
        name: "OS Credential Dumping: LSASS Memory and Registry Hives",
        tactic: "Credential Access",
        coverage: Coverage::Partial,
        rules: &["cred.windows_credential_dump"],
        gap: "catches command-line credential dumpers (`rundll32 comsvcs.dll MiniDump`, \
              `reg save HKLM\\SAM|SECURITY|SYSTEM`, `ntdsutil ... ifm`, `procdump` / \
              `sqldumper` targeting `lsass`, and `sekurlsa::` / `lsadump::` arguments). \
              An in-memory BOF or custom binary calling `OpenProcess(PROCESS_VM_READ)` on \
              `lsass.exe` directly without diagnostic CLI tools is not visible without a \
              kernel `ObRegisterCallbacks` driver",
    },
    // -- Discovery ---------------------------------------------------------
    Technique {
        id: "T1087",
        name: "Account Discovery",
        tactic: "Discovery",
        coverage: Coverage::Partial,
        rules: &["discovery.recon_burst"],
        gap: "needs a *burst* — several different recon commands from one parent. A \
              patient attacker running one command a minute never trips it, and \
              reading `/etc/passwd` directly instead of running `getent` is a \
              credential-access hit rather than a discovery one",
    },
    Technique {
        id: "T1082",
        name: "System Information Discovery",
        tactic: "Discovery",
        coverage: Coverage::Partial,
        rules: &["discovery.recon_burst"],
        gap: "same burst requirement. Reading `/proc` and `/sys` directly, which is \
              what a compiled implant does, executes nothing and so is not seen",
    },
    Technique {
        id: "T1049",
        name: "System Network Connections Discovery",
        tactic: "Discovery",
        coverage: Coverage::Partial,
        rules: &["discovery.recon_burst"],
        gap: "same burst requirement",
    },
    // -- Lateral Movement --------------------------------------------------
    Technique {
        id: "T1021.004",
        name: "Remote Services: SSH",
        tactic: "Lateral Movement",
        coverage: Coverage::Partial,
        rules: &["corroborate.net_inbound_connect"],
        gap: "the whisper network can ask the other end 'did you connect to me?', which \
              is the strongest signal here — but it only covers hosts that are *in* the \
              mesh. A connection from anywhere else cannot be corroborated",
    },
    Technique {
        id: "T1550.001",
        name: "Use Alternate Authentication Material: Application Access Token",
        tactic: "Lateral Movement",
        coverage: Coverage::Partial,
        rules: &["honeytoken.fleet_replay"],
        gap: "fires when a honeytoken harvested from one fleet host is replayed in `argv` \
              (raw, base64, or hex) or against a canary port on another host configured \
              with peer host seeds. Lateral movement using stolen real tokens or purely \
              in-memory external HTTPS requests does not appear on the command line",
    },
    // -- Command and Control -----------------------------------------------
    Technique {
        id: "T1105",
        name: "Ingress Tool Transfer",
        tactic: "Command and Control",
        coverage: Coverage::Partial,
        rules: &[
            "lineage.service_spawned_downloader",
            "lineage.scheduled_downloader",
        ],
        gap: "fires on a downloader started by a service or scheduler. A downloader run \
              from a shell, or a transfer done in-process by an implant, is not seen",
    },
    Technique {
        id: "T1071.001",
        name: "Application Layer Protocol: Web Protocols",
        tactic: "Command and Control",
        coverage: Coverage::Partial,
        rules: &["c2.beacon_new_destination"],
        gap: "catches a timer to a destination this host has not known long — periodicity \
              alone would fire on NTP, package mirrors and every monitoring agent, so \
              novelty is what makes it readable. A jittered beacon, which is what any \
              serious implant uses, is indistinguishable from ordinary traffic by this \
              measure; so is one multiplexed onto an existing TLS session, since the \
              sensor sees connection setup and not messages; and a beacon slower than a \
              few hours outruns the measurement window",
    },
    Technique {
        id: "T1572",
        name: "Protocol Tunneling",
        tactic: "Command and Control",
        coverage: Coverage::None,
        rules: &[],
        gap: "connections are recorded with addresses and ports and nothing inspects what \
              travels over them. SSH port-forwarding, DNS tunnelling and traffic wrapped \
              in TLS on a normal-looking port are all indistinguishable from the \
              legitimate use of the same protocols",
    },
    // -- Impact ------------------------------------------------------------
    Technique {
        id: "T1486",
        name: "Data Encrypted for Impact",
        tactic: "Impact",
        coverage: Coverage::Partial,
        rules: &[
            "impact.mass_write_new_extension",
            "impact.ransom_note_fanout",
            "impact.mass_rename_encrypt",
            "impact.high_entropy_sweep",
        ],
        gap: "four independent signals: write-intent sweeps to one uncommon extension, \
              ransom-note fan-out, `rename` sweeps into an uncommon extension, and \
              bounded Shannon-entropy sampling for in-place encryption of non-compressed \
              files. A slow, low-and-steady encryptor below the per-window threshold or \
              one targeting already-compressed formats can still stay under the bar",
    },
    Technique {
        id: "T1490",
        name: "Inhibit System Recovery",
        tactic: "Impact",
        coverage: Coverage::Partial,
        rules: &["impact.shadow_copy_deleted"],
        gap: "catches CLI Volume Shadow Copy and backup destruction (`vssadmin delete \
              shadows`, `vssadmin resize shadowstorage`, `wmic shadowcopy delete`, \
              `wbadmin delete catalog|backup`, and `bcdedit` disabling `recoveryenabled`). \
              Ransomware invoking COM `IVssBackupComponents::DeleteSnapshots` directly in \
              process memory without spawning `vssadmin.exe` or `wmic.exe` is not caught \
              by this exec rule",
    },
];

/// The capability summary embedded in `README.md`.
///
/// Generated for the same reason the coverage document is: a
/// hand-maintained list of what a security tool detects drifts toward
/// claiming more than the code does, and a reader has no way to tell.
/// The README's previous figures said *12 good, 10 partial, 3 uncovered
/// across 25 techniques* while the map held 29 — stale in the flattering
/// direction, which is the one that matters.
///
/// Emitted between markers so the surrounding prose stays hand-written.
pub fn readme_capabilities() -> String {
    use std::fmt::Write as _;
    let (good, partial, none) = tally();
    let mut out = String::new();

    out.push_str(
        "<!-- BEGIN GENERATED: capabilities — \
         edit crates/bowery-analysis/src/attack.rs, then \
         BOWERY_UPDATE_DOCS=1 cargo test -p bowery-analysis -->\n\n",
    );

    let _ = writeln!(
        out,
        "The agent watches {} kernel probes and scores what they produce against \
         {} detections, mapped onto {} ATT&CK techniques — **{good} covered well, \
         {partial} partially, {none} not at all**.\n",
        bowery_events_probe_count(),
        all_rule_ids().len(),
        TECHNIQUES.len(),
    );

    let mut tactic = "";
    for t in TECHNIQUES {
        if t.tactic != tactic {
            if !tactic.is_empty() {
                out.push('\n');
            }
            tactic = t.tactic;
            let (g, p, n) = tally_for(tactic);
            let mut parts = Vec::new();
            if g > 0 {
                parts.push(format!("{g} good"));
            }
            if p > 0 {
                parts.push(format!("{p} partial"));
            }
            if n > 0 {
                parts.push(format!("{n} uncovered"));
            }
            let _ = writeln!(out, "**{tactic}** — {}  ", parts.join(", "));
            let names: Vec<&str> = TECHNIQUES
                .iter()
                .filter(|x| x.tactic == tactic)
                .map(|x| short_name(x.name))
                .collect();
            let _ = writeln!(out, "{}", names.join(" · "));
        }
    }

    out.push_str(
        "\nEvery entry names what it *misses* as well as what it catches, and there is \
         deliberately no grade above \"good\": no host sensor covers a technique \
         completely, and a map claiming otherwise invites an operator to stop looking. \
         Per-technique detail is in [`docs/ATTACK-COVERAGE.md`](docs/ATTACK-COVERAGE.md), \
         generated from the same table.\n",
    );
    out.push_str("\n<!-- END GENERATED: capabilities -->\n");
    out
}

/// The distinguishing half of a technique name.
///
/// ATT&CK spells sub-techniques as `Parent: Child`, and the child is the
/// part that tells a reader what the agent actually looks at.
fn short_name(name: &str) -> &str {
    match name.split_once(": ") {
        Some((_, child)) => child,
        None => name,
    }
}

fn tally_for(tactic: &str) -> (usize, usize, usize) {
    TECHNIQUES
        .iter()
        .filter(|t| t.tactic == tactic)
        .fold((0, 0, 0), |(g, p, n), t| match t.coverage {
            Coverage::Good => (g + 1, p, n),
            Coverage::Partial => (g, p + 1, n),
            Coverage::None => (g, p, n + 1),
        })
}

/// Kernel probe count, named here rather than imported: `bowery-analysis`
/// does not depend on the sensor crate, and one number is not worth a
/// dependency edge. Pinned by a test in `bowery-agent`, which sees both.
const fn bowery_events_probe_count() -> usize {
    bowery_events::source::PROBE_COUNT
}

/// Every rule id the map claims, in declaration order.
#[must_use]
pub fn mapped_rule_ids() -> Vec<&'static str> {
    TECHNIQUES.iter().flat_map(|t| t.rules).copied().collect()
}

/// How many techniques sit at each grade.
#[must_use]
pub fn tally() -> (usize, usize, usize) {
    let count = |c: Coverage| TECHNIQUES.iter().filter(|t| t.coverage == c).count();
    (
        count(Coverage::Good),
        count(Coverage::Partial),
        count(Coverage::None),
    )
}

use std::fmt::Write as _;

/// Greedy wrap, so the generated document is readable in a terminal
/// rather than one long line per gap.
fn wrap(text: &str, width: usize) -> String {
    let mut out = String::new();
    let mut line = 0;
    for word in text.split_whitespace() {
        if line > 0 && line + 1 + word.chars().count() > width {
            out.push('\n');
            line = 0;
        } else if line > 0 {
            out.push(' ');
            line += 1;
        }
        out.push_str(word);
        line += word.chars().count();
    }
    out
}

/// Render the map as the Markdown that ships in
/// `docs/ATTACK-COVERAGE.md`.
///
/// The document is generated rather than written so it cannot disagree
/// with the code; a test compares the checked-in file against this
/// output and fails when they drift.
#[must_use]
pub fn markdown() -> String {
    let (good, partial, none) = tally();
    let mut out = String::new();
    out.push_str(
        "# ATT&CK coverage\n\
         \n\
         <!-- GENERATED FILE — do not edit by hand.\n\
         \x20    Source: crates/bowery-analysis/src/attack.rs\n\
         \x20    Regenerate: BOWERY_UPDATE_DOCS=1 cargo test -p bowery-analysis -->\n\
         \n\
         What The Bowery's agents actually detect, mapped to MITRE ATT&CK, and — more\n\
         usefully — what they do not.\n\
         \n\
         There is no \"full\" grade. No host sensor covers a technique completely: there\n\
         is always a variant, a bypass, or a code path nobody thought of, and a map that\n\
         claims completeness invites an operator to stop looking. The grades answer a\n\
         narrower question: *if this technique were used on this host, how likely is it\n\
         that something fires?*\n\
         \n\
         - **good** — the mainstream variants fire.\n\
         - **partial** — one narrow variant fires; the common forms do not.\n\
         - **none** — nothing fires. Listed anyway; the gaps are the useful half.\n\
         \n",
    );
    let _ = writeln!(
        out,
        "Today: **{good} good, {partial} partial, {none} uncovered** across {} techniques.\n",
        TECHNIQUES.len()
    );

    let mut tactic = "";
    for t in TECHNIQUES {
        if t.tactic != tactic {
            tactic = t.tactic;
            let _ = writeln!(out, "## {tactic}\n");
        }
        let _ = writeln!(
            out,
            "### {} — {}\n\n**Coverage: {}**\n",
            t.id,
            t.name,
            t.coverage.label()
        );
        if t.rules.is_empty() {
            out.push_str("No rule fires.\n\n");
        } else {
            out.push_str("Rules: ");
            let rendered: Vec<String> = t.rules.iter().map(|r| format!("`{r}`")).collect();
            out.push_str(&rendered.join(", "));
            out.push_str("\n\n");
        }
        out.push_str(&wrap(&format!("Gap: {}.", t.gap), 84));
        out.push_str("\n\n");
    }

    out.push_str(
        "## Rules that are not table entries\n\
         \n\
         These fire from subsystems rather than from a rule table, so they have no\n\
         entry in the analyzer's rule lists:\n\
         \n",
    );
    for r in NON_TABLE_RULES {
        let _ = writeln!(out, "- `{r}`");
    }
    out
}

/// Every rule id the agent can fire, table-backed and otherwise.
///
/// The map's test asserts this is exactly what the map covers; it is
/// also what seeds the per-rule fire counters, so a detection that has
/// never fired shows as a zero rather than as a missing row.
#[must_use]
pub fn all_rule_ids() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = crate::file_watch::rule_ids();
    out.extend(crate::rule::rule_ids());
    out.extend(crate::lineage::rule_ids());
    out.extend(crate::provenance::rule_ids());
    out.extend(crate::escalation::rule_ids());
    out.extend(crate::mass_write::rule_ids());
    out.extend(crate::beacon::rule_ids());
    out.extend(crate::kmod::rule_ids());
    out.extend(crate::injection::rule_ids());
    out.extend(crate::defense::rule_ids());
    out.extend(crate::honeytokens::rule_ids());
    out.extend(crate::log_witness::rule_ids());
    out.extend(crate::attestation::rule_ids());
    out.extend(crate::startup_sweep::rule_ids());
    out.extend(NON_TABLE_RULES);
    out.sort_unstable();
    out.dedup();
    out
}

/// Rule ids that are real but produced outside the rule tables — scores
/// and subsystems rather than table entries.
///
/// Kept here rather than in the map's test so the exemption is
/// enumerated and reviewable instead of implicit.
pub const NON_TABLE_RULES: &[&str] = &[
    // The baseline scorer's rarity signal; it has no id of its own
    // because it is a score, not a rule.
    "baseline.rarity",
    // The YARA subsystem.
    "yara.match",
    // The probe watchdog.
    "probe.sensor_blind",
    // The peer-liveness watchdog: a neighbour that stops gossiping.
    "peer.silent",
    // The bridge-side edge stream hash-chain / ratchet verifier.
    "evade.edge_chain_anomaly",
    // The corroboration engine's claim kinds.
    "corroborate.net_inbound_connect",
    // "does this binary touch this file on your host too?" — a
    // downgrade-only round, so it never appears as a finding of its own.
    "corroborate.file_access",
    // Mesh-wide herd immunity blocks received and enforced.
    "herd.block_received",
    "herd.blocked_artifact",
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Every rule the agent can fire must be on the map.
    ///
    /// This is the test that makes the map worth reading. Without it,
    /// adding a detection and forgetting to document it produces a map
    /// that under-reports; renaming a rule produces one that points at
    /// nothing. Both fail here instead.
    #[test]
    fn every_rule_appears_on_the_map() {
        let exempt_ids: HashSet<&str> = NON_TABLE_RULES.iter().copied().collect();
        let real: HashSet<&str> = all_rule_ids()
            .into_iter()
            .filter(|id| !exempt_ids.contains(id))
            .collect();

        let mapped: HashSet<&str> = mapped_rule_ids().into_iter().collect();

        let missing: Vec<_> = real.difference(&mapped).copied().collect();
        assert!(
            missing.is_empty(),
            "these rules fire but are on no ATT&CK technique: {missing:?}. \
             Add them to TECHNIQUES — a coverage map that omits a detection \
             under-reports what the agent does."
        );

        let exempt: HashSet<&str> = NON_TABLE_RULES.iter().copied().collect();
        let phantom: Vec<_> = mapped
            .difference(&real)
            .filter(|r| !exempt.contains(*r))
            .copied()
            .collect();
        assert!(
            phantom.is_empty(),
            "the map claims these rules, but nothing produces them: {phantom:?}. \
             A map that points at a renamed or deleted rule claims coverage that \
             does not exist."
        );
    }

    #[test]
    fn no_coverage_means_no_rules_and_vice_versa() {
        for t in TECHNIQUES {
            match t.coverage {
                Coverage::None => assert!(
                    t.rules.is_empty(),
                    "{} claims no coverage but names rules",
                    t.id
                ),
                _ => assert!(
                    !t.rules.is_empty(),
                    "{} claims coverage but names no rule that would fire",
                    t.id
                ),
            }
        }
    }

    /// Even a well-covered technique has a blind spot, and the map is
    /// only useful if it says what it is.
    #[test]
    fn every_technique_names_its_gap() {
        for t in TECHNIQUES {
            assert!(
                t.gap.len() > 20,
                "{} has no meaningful gap statement; every technique has a blind spot \
                 and an honest map names it",
                t.id
            );
        }
    }

    #[test]
    fn technique_ids_are_unique() {
        let mut seen = HashSet::new();
        for t in TECHNIQUES {
            assert!(seen.insert(t.id), "duplicate technique {}", t.id);
        }
    }

    /// `docs/ATTACK-COVERAGE.md` is generated from [`TECHNIQUES`]; this
    /// is what stops it from drifting.
    ///
    /// Set `BOWERY_UPDATE_DOCS=1` to rewrite the file instead of
    /// failing.
    #[test]
    fn the_checked_in_document_matches_the_map() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/ATTACK-COVERAGE.md");
        let generated = markdown();
        if std::env::var_os("BOWERY_UPDATE_DOCS").is_some() {
            std::fs::write(&path, &generated).expect("write the coverage doc");
            return;
        }
        let on_disk = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(
            on_disk, generated,
            "docs/ATTACK-COVERAGE.md is out of date. \
             Regenerate: BOWERY_UPDATE_DOCS=1 cargo test -p bowery-analysis"
        );
    }

    /// `README.md` carries a generated capability summary; this is what
    /// stops it from drifting.
    ///
    /// The section it replaces claimed *12 good, 10 partial, 3 uncovered
    /// across 25 techniques* when the map held 29 — stale in the
    /// flattering direction. A security tool's own description of what
    /// it detects is exactly the text that must not be maintained by
    /// hand.
    ///
    /// Set `BOWERY_UPDATE_DOCS=1` to rewrite the file instead of failing.
    #[test]
    fn the_readme_capability_summary_matches_the_map() {
        const BEGIN: &str = "<!-- BEGIN GENERATED: capabilities";
        const END: &str = "<!-- END GENERATED: capabilities -->";
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
        let readme = std::fs::read_to_string(&path).expect("read README.md");
        let generated = readme_capabilities();

        let start = readme
            .find(BEGIN)
            .expect("README.md has no generated capability block; add the BEGIN/END markers");
        let end = readme.find(END).expect("README.md has no END marker") + END.len();
        let current = &readme[start..end];
        // The generator emits a trailing newline the block does not own.
        let want = generated.trim_end();

        if std::env::var_os("BOWERY_UPDATE_DOCS").is_some() {
            let updated = format!("{}{}{}", &readme[..start], want, &readme[end..]);
            std::fs::write(&path, updated).expect("write README.md");
            return;
        }
        assert_eq!(
            current, want,
            "README.md's capability summary is out of date. \
             Regenerate: BOWERY_UPDATE_DOCS=1 cargo test -p bowery-analysis"
        );
    }

    /// Each tactic's techniques must sit together.
    ///
    /// Both generators walk the table once and start a new heading when
    /// the tactic changes, so a technique filed out of order produces a
    /// *second* heading for a tactic already emitted. `docs/ATTACK-COVERAGE.md`
    /// carried two "Defense Evasion" sections and two "Command and
    /// Control" sections for exactly that reason, and the table's own
    /// doc comment claimed it "reads as a kill chain" throughout.
    #[test]
    fn techniques_are_grouped_by_tactic() {
        let mut seen: Vec<&str> = Vec::new();
        let mut current = "";
        for t in TECHNIQUES {
            if t.tactic != current {
                assert!(
                    !seen.contains(&t.tactic),
                    "{} appears in two places in the table, which gives it two headings \
                     in every generated document",
                    t.tactic
                );
                seen.push(t.tactic);
                current = t.tactic;
            }
        }
    }

    /// The gaps are not a footnote — they are most of the map.
    #[test]
    fn the_map_admits_to_uncovered_techniques() {
        assert!(
            TECHNIQUES.iter().any(|t| t.coverage == Coverage::None),
            "a coverage map with no gaps is a feature list"
        );
    }
}
