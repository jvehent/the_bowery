//! Typed action surface.
//!
//! Action ids on the wire (in `LlmVerdict.suggested_actions`) are
//! strings the LLM was prompted to choose from. This module turns
//! those strings into typed [`Action`]s that the engine can pattern-
//! match on.
//!
//! When a new action id is introduced, the workflow is:
//! 1. Add a variant to [`Action`].
//! 2. Update [`Action::id`] and [`from_id`] to round-trip.
//! 3. Update the LLM prompt (`bowery-llm/src/prompt.rs`) so the model
//!    knows the id is allowed.
//! 4. Update [`ResponsePolicy`](crate::policy::ResponsePolicy)'s
//!    default-deny stance: operators have to add the new id to
//!    `allowed_actions` to opt in.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Component;
use std::sync::OnceLock;
use std::time::SystemTime;

/// Default TTL for [`Action::QuarantineHost`] when not specified (15 minutes).
pub const DEFAULT_QUARANTINE_TTL_SECS: u64 = 900;
/// Hard ceiling for [`Action::QuarantineHost`] TTL (1 hour).
pub const MAX_QUARANTINE_TTL_SECS: u64 = 3600;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A concrete action the engine has been asked to execute.
///
/// Phase 7 v1 only carries `KillProcess`; later commits add the
/// blocking variants once the BPF-LSM hooks land. Splitting them out
/// at the type level (rather than carrying a generic `args: Vec<String>`)
/// means new actions go through code review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// Send `SIGKILL` to a specific pid. Idempotent: killing a
    /// non-existent pid yields [`ActionOutcome::AlreadyGone`].
    KillProcess {
        pid: u32,
        /// The episode id this action was decided for. Carried so
        /// audit trails can correlate the action with the verdict
        /// that motivated it.
        episode_id: String,
        /// `/proc/<pid>/stat` field 22 (`starttime` in clock ticks)
        /// captured when the episode was observed. Prevents PID-reuse
        /// races between event capture / LLM inference and `SIGKILL`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_start_ticks: Option<u64>,
        /// `(kernel_dev, ino)` of the process executable captured when
        /// the episode was observed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_inode: Option<(u64, u64)>,
    },
    /// Add `comm` to the kernel-side LSM blocklist so any subsequent
    /// `execve` from a task whose `comm` matches gets `EPERM`.
    /// Implemented by the `BpfLsmEngine` via `BLOCKED_COMMS` (see
    /// `bowery-ebpf/src/main.rs`). Idempotent: re-adding an entry is
    /// a no-op.
    BlockExec {
        /// The 1–15 character process name to block. Truncated /
        /// nul-padded to 16 bytes by the kernel-facing layer.
        comm: String,
        episode_id: String,
    },
    /// Forbid execution of a specific **file**, identified by the
    /// `(dev, ino)` pair the kernel knows it by.
    ///
    /// What `BlockExec` should always have been. `comm` is 16 bytes any
    /// process sets with `prctl`, so a comm blocklist is bypassable by
    /// renaming yourself and *weaponisable* by naming yourself `sshd` —
    /// the agent then locks out the real one. An inode names the file:
    /// a rename keeps it, a copy gets a new one, and neither is under
    /// the attacker's control after the fact.
    ///
    /// `path` is carried for the audit trail only. It is what the
    /// inode was resolved *from*, never what the kernel matches on.
    BlockExecByInode {
        /// The device as the **kernel** encodes it in
        /// `super_block.s_dev`, which is not what `stat` reports to
        /// userspace. Build it with [`kernel_dev_from_stat_dev`].
        dev: u64,
        ino: u64,
        path: String,
        episode_id: String,
    },
    /// Block outbound TCP/UDP connections to `addr` (and `port`, or all
    /// ports when `port == 0`) via the `lsm/socket_connect` kernel hook.
    BlockConnect {
        addr: IpAddr,
        port: u16,
        episode_id: String,
    },
    /// Quarantine the host's outbound network connections for `ttl_secs`
    /// while preserving loopback, the agent's own TGID, configured mesh/whisper
    /// ports, and operator allowlisted IPs.
    QuarantineHost { ttl_secs: u64, episode_id: String },
}

impl Action {
    /// Stable string identifier. Matches the `suggested_actions`
    /// values the LLM emits and the entries operators put in
    /// `[response] allowed_actions`.
    pub fn id(&self) -> &'static str {
        match self {
            Action::KillProcess { .. } => "kill_process",
            Action::BlockExec { .. } => "block_exec",
            Action::BlockExecByInode { .. } => "block_exec_by_inode",
            Action::BlockConnect { .. } => "block_connect",
            Action::QuarantineHost { .. } => "quarantine_host",
        }
    }

    /// All action ids the engine knows how to execute today. Used by
    /// policy parsing to reject typos in `allowed_actions` early.
    #[must_use]
    pub const fn known_ids() -> &'static [&'static str] {
        &[
            "kill_process",
            "block_exec",
            "block_exec_by_inode",
            "block_connect",
            "quarantine_host",
        ]
    }

    /// Construct a [`Action::BlockConnect`] action for a remote IP and optional port.
    /// `port == 0` blocks all ports on `addr`.
    #[must_use]
    pub fn block_connect(addr: IpAddr, port: u16, episode_id: impl Into<String>) -> Self {
        Self::BlockConnect {
            addr,
            port,
            episode_id: episode_id.into(),
        }
    }

    /// Construct a [`Action::QuarantineHost`] action with `ttl_secs` clamped
    /// to `1..=MAX_QUARANTINE_TTL_SECS`.
    #[must_use]
    pub fn quarantine_host(ttl_secs: u64, episode_id: impl Into<String>) -> Self {
        Self::QuarantineHost {
            ttl_secs: ttl_secs.clamp(1, MAX_QUARANTINE_TTL_SECS),
            episode_id: episode_id.into(),
        }
    }

    /// Construct an unpinned `KillProcess` action (used in tests and
    /// callers without `/proc` capture metadata).
    #[must_use]
    pub fn kill_process(pid: u32, episode_id: impl Into<String>) -> Self {
        Self::KillProcess {
            pid,
            episode_id: episode_id.into(),
            expected_start_ticks: None,
            expected_inode: None,
        }
    }

    /// Construct a `KillProcess` action pinned to the process's observed
    /// `starttime` ticks and executable `(kernel_dev, ino)`.
    #[must_use]
    pub fn kill_process_verified(
        pid: u32,
        episode_id: impl Into<String>,
        expected_start_ticks: Option<u64>,
        expected_inode: Option<(u64, u64)>,
    ) -> Self {
        Self::KillProcess {
            pid,
            episode_id: episode_id.into(),
            expected_start_ticks,
            expected_inode,
        }
    }
}

/// Outcome of a single action execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ActionOutcome {
    /// The engine actually performed the action (signal sent, BPF map
    /// updated, etc.). Carries `at_unix_ms` so audit logs are easy to
    /// correlate.
    Executed { at_unix_ms: u64 },
    /// The engine accepted the request but did nothing because the
    /// target was already in the desired state — e.g. the pid we
    /// were asked to kill had already exited.
    AlreadyGone,
    /// The engine accepted the request but suppressed it (policy
    /// denial, not-yet-implemented executor, dry-run mode, etc.).
    /// `reason` is short, human-readable, and stable enough for ops
    /// dashboards to group on.
    Suppressed { reason: String },
    /// The engine *attempted* the action and it FAILED (e.g. `kill(2)`
    /// returned EPERM because the agent lacks `CAP_KILL`). Distinct from
    /// `Suppressed`: the action was not deliberately withheld — the host
    /// state was NOT changed and containment did NOT happen. Operators must
    /// be able to tell a genuine enforcement failure apart from a policy
    /// suppression (in `bowery_audit` this is `outcome_kind = "failed"`),
    /// or a silently-failing kill reads as successful containment.
    Failed { reason: String },
    /// Dry run: the action passed every gate and **would** have been
    /// executed, but enforcement is not armed.
    ///
    /// Deliberately not `Suppressed`. Those are opposite facts: a
    /// suppression means a gate said no, and reading a dry run as one
    /// would tell an operator evaluating enforcement that their policy
    /// rejected the action when in fact it approved it. `would` names
    /// the engine that was standing by, so the audit trail says what
    /// arming the host would actually have done.
    WouldExecute { would: String, at_unix_ms: u64 },
}

impl ActionOutcome {
    pub fn executed_now() -> Self {
        let at_unix_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        Self::Executed { at_unix_ms }
    }

    pub fn suppressed(reason: impl Into<String>) -> Self {
        Self::Suppressed {
            reason: reason.into(),
        }
    }

    pub fn failed(reason: impl Into<String>) -> Self {
        Self::Failed {
            reason: reason.into(),
        }
    }

    pub fn would_execute(would: impl Into<String>) -> Self {
        let at_unix_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        Self::WouldExecute {
            would: would.into(),
            at_unix_ms,
        }
    }

    /// Did the host actually change?
    ///
    /// The question an operator reading an audit trail is really
    /// asking, and one that four of five variants answer "no" to.
    #[must_use]
    pub fn changed_the_host(&self) -> bool {
        matches!(self, Self::Executed { .. })
    }
}

#[derive(Debug, Error)]
pub enum ActionError {
    #[error("kill_process: signal delivery failed for pid {pid}: {reason}")]
    KillFailed { pid: u32, reason: String },

    #[error("action `{0}` is not implemented in this engine")]
    Unimplemented(&'static str),

    #[error("action input rejected: {0}")]
    Invalid(String),
}

/// Convert an LLM-emitted action id (with the verdict's episode id
/// for traceability) into a typed action. Returns `None` for ids
/// that don't currently round-trip — older models are easy to
/// surprise with imagined ids, and we want to drop those silently
/// rather than crash.
///
/// `pid` is taken from the originating event; callers that don't
/// have one (e.g. per-host policy actions like `quarantine_host`)
/// can pass 0 once those variants exist.
///
/// `comm` is the 1–15 character process name from the originating
/// event, used by `block_exec`. When absent, `block_exec` is
/// dropped (we don't have a sensible default to block).
pub fn from_id(id: &str, episode_id: &str, pid: Option<u32>, comm: Option<&str>) -> Option<Action> {
    match id {
        "kill_process" => Some(Action::KillProcess {
            pid: pid?,
            episode_id: episode_id.to_string(),
            expected_start_ticks: None,
            expected_inode: None,
        }),
        "block_exec" => Some(Action::BlockExec {
            comm: comm?.to_string(),
            episode_id: episode_id.to_string(),
        }),
        "quarantine_host" => Some(Action::quarantine_host(
            DEFAULT_QUARANTINE_TTL_SECS,
            episode_id,
        )),
        // `block_exec_by_inode` and `block_connect` are deliberately absent:
        // they need a verified path or remote IpAddr from observed telemetry.
        // Callers build them directly (e.g., `block_exec_by_inode_for`,
        // `Action::block_connect`) so untrusted strings are never guessed.
        _ => None,
    }
}

/// Returns `true` for addresses that must never be added to `BLOCKED_ADDRS_*`:
/// loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`, `::`), multicast,
/// and link-local addresses (`169.254.0.0/16`, `fe80::/10`).
#[must_use]
pub fn is_protected_network_addr(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_unspecified() || v4.is_multicast() || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some_and(|v4| {
                    v4.is_loopback()
                        || v4.is_unspecified()
                        || v4.is_multicast()
                        || v4.is_link_local()
                })
        }
    }
}

/// Core host daemons and supervisors whose *running instances* must not
/// be `SIGKILL`ed and whose binaries must never be blocked.
#[cfg(unix)]
const PROTECTED_DAEMON_PREFIXES: &[&str] = &[
    "/usr/sbin/sshd",
    "/usr/lib/openssh/",
    "/usr/libexec/openssh/",
    "/usr/bin/login",
    "/bin/login",
    "/sbin/agetty",
    "/usr/sbin/agetty",
    "/usr/lib/polkit-1/",
    "/usr/libexec/polkit-1/",
    "/usr/lib/systemd/",
    "/lib/systemd/",
    "/sbin/init",
    "/usr/sbin/init",
    "/usr/bin/dbus-daemon",
    "/bin/dbus-daemon",
    "/usr/bin/dbus-broker",
    "/usr/bin/dbus-broker-launch",
    "/usr/sbin/cron",
    "/usr/sbin/crond",
    // The agent itself. Blocking or killing our own binary means no
    // restart and no way to undo blocks without single-user mode.
    "/usr/bin/bowery-agent",
    "/usr/local/bin/bowery-agent",
    "/usr/bin/bowery",
    "/usr/local/bin/bowery",
];

/// Paths whose execution must never be blocked system-wide, whatever a
/// verdict says (superset of [`PROTECTED_DAEMON_PREFIXES`]: includes
/// interactive shells, `sudo`/`su`, `systemctl`, and dynamic linkers).
const PROTECTED_EXEC_PREFIXES: &[&str] = &[
    "/usr/sbin/sshd",
    "/usr/lib/openssh/",
    "/usr/libexec/openssh/",
    "/usr/bin/sudo",
    "/usr/bin/sudo.ws",
    "/usr/lib/cargo/bin/sudo",
    "/usr/bin/su",
    "/bin/su",
    "/usr/bin/pkexec",
    "/usr/bin/login",
    "/bin/login",
    "/sbin/agetty",
    "/usr/sbin/agetty",
    "/usr/lib/polkit-1/",
    "/usr/libexec/polkit-1/",
    "/usr/lib/systemd/",
    "/lib/systemd/",
    "/usr/bin/systemctl",
    "/sbin/init",
    "/usr/sbin/init",
    "/usr/bin/dbus-daemon",
    "/bin/dbus-daemon",
    "/usr/bin/dbus-broker",
    "/usr/bin/dbus-broker-launch",
    "/usr/sbin/cron",
    "/usr/sbin/crond",
    "/bin/sh",
    "/usr/bin/sh",
    "/bin/bash",
    "/usr/bin/bash",
    "/bin/dash",
    "/usr/bin/dash",
    "/bin/zsh",
    "/usr/bin/zsh",
    "/lib/ld-linux",
    "/lib64/ld-linux",
    "/usr/lib/ld-linux",
    "/usr/lib64/ld-linux",
    "/lib/ld-musl",
    "/usr/lib/ld-musl",
    "/usr/bin/bowery-agent",
    "/usr/local/bin/bowery-agent",
    "/usr/bin/bowery",
    "/usr/local/bin/bowery",
];

/// Normalize redundant slashes and `.` segments without touching the
/// filesystem. Returns `None` if relative or containing `..` so callers
/// treat traversal attempts as disallowed.
fn normalise_lexical_abs_path(path: &str) -> Option<String> {
    let p = std::path::Path::new(path);
    let mut prefix_str: Option<String> = None;
    let mut saw_root = false;
    let mut parts: Vec<String> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Prefix(pref) => {
                use std::path::Prefix;
                match pref.kind() {
                    Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                        prefix_str = Some(format!("{}:", char::from(d).to_ascii_lowercase()));
                    }
                    _ => return None,
                }
            }
            Component::RootDir => saw_root = true,
            Component::CurDir => {}
            Component::Normal(s) => {
                let seg = s.to_str()?;
                // Reject NTFS Alternate Data Streams (`file.exe:stream`) on Windows.
                if prefix_str.is_some() && seg.contains(':') {
                    return None;
                }
                parts.push(if prefix_str.is_some() {
                    seg.to_ascii_lowercase()
                } else {
                    seg.to_string()
                });
            }
            Component::ParentDir => return None,
        }
    }
    if !saw_root {
        return None;
    }
    let mut out = match prefix_str {
        Some(pref) => format!("/{pref}/"),
        None => String::from("/"),
    };
    out.push_str(&parts.join("/"));
    if (path.ends_with('/') || path.ends_with('\\')) && out.len() > 1 && !out.ends_with('/') {
        out.push('/');
    }
    Some(out)
}

fn matches_prefix_rule(normalised: &str, rule: &str) -> bool {
    if rule.ends_with('/') || rule.contains("/ld-linux") || rule.contains("/ld-musl") {
        normalised.starts_with(rule)
    } else {
        normalised == rule
    }
}

fn is_dynamic_linker_path(normalised: &str) -> bool {
    let under_lib = normalised.starts_with("/lib/")
        || normalised.starts_with("/lib64/")
        || normalised.starts_with("/usr/lib/")
        || normalised.starts_with("/usr/lib64/");
    if !under_lib {
        return false;
    }
    std::path::Path::new(normalised)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.starts_with("ld-linux") || name.starts_with("ld-musl"))
}

#[cfg(windows)]
const PROTECTED_WINDOWS_DAEMON_NAMES: &[&str] = &[
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsm.exe",
    "svchost.exe",
    "ntoskrnl.exe",
];

#[cfg(windows)]
fn collect_windows_protected_inodes() -> HashSet<(u64, u64)> {
    let mut set = HashSet::new();
    if let Ok(self_exe) = std::env::current_exe()
        && let Some(id) = bowery_platform::file_identity_for_path(&self_exe)
    {
        set.insert(id);
    }
    let sys_root = std::env::var_os("SystemRoot").map_or_else(
        || std::path::PathBuf::from(r"C:\Windows"),
        std::path::PathBuf::from,
    );
    let sys32 = sys_root.join("System32");
    for &name in PROTECTED_WINDOWS_DAEMON_NAMES {
        if let Some(id) = bowery_platform::file_identity_for_path(&sys32.join(name)) {
            set.insert(id);
        }
    }
    set
}

#[cfg(unix)]
fn collect_inodes_for_prefixes(prefixes: &[&str], include_ld: bool) -> HashSet<(u64, u64)> {
    let mut set = HashSet::new();
    let mut record_path = |p: &std::path::Path| {
        if let Ok(md) = std::fs::metadata(p)
            && md.is_file()
            && let Some(id) = bowery_platform::file_identity_for_path(p)
        {
            set.insert(id);
        }
    };

    if let Ok(self_exe) = std::env::current_exe() {
        record_path(&self_exe);
    }

    for &entry in prefixes {
        if entry.ends_with('/') {
            if let Ok(rd) = std::fs::read_dir(entry) {
                for item in rd.flatten() {
                    record_path(&item.path());
                }
            }
        } else {
            record_path(std::path::Path::new(entry));
        }
    }

    if include_ld {
        for dir in ["/lib", "/lib64", "/usr/lib", "/usr/lib64"] {
            if let Ok(rd) = std::fs::read_dir(dir) {
                for item in rd.flatten() {
                    let p = item.path();
                    if p.is_dir() {
                        if let Ok(sub) = std::fs::read_dir(&p) {
                            for sub_item in sub.flatten() {
                                let sp = sub_item.path();
                                if sp.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                                    n.starts_with("ld-linux") || n.starts_with("ld-musl")
                                }) {
                                    record_path(&sp);
                                }
                            }
                        }
                    } else if p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("ld-linux") || n.starts_with("ld-musl"))
                    {
                        record_path(&p);
                    }
                }
            }
        }
    }

    set
}

#[cfg(unix)]
fn protected_exec_inodes() -> &'static HashSet<(u64, u64)> {
    static INODES: OnceLock<HashSet<(u64, u64)>> = OnceLock::new();
    INODES.get_or_init(|| collect_inodes_for_prefixes(PROTECTED_EXEC_PREFIXES, true))
}

#[cfg(unix)]
fn protected_daemon_inodes() -> &'static HashSet<(u64, u64)> {
    static INODES: OnceLock<HashSet<(u64, u64)>> = OnceLock::new();
    INODES.get_or_init(|| collect_inodes_for_prefixes(PROTECTED_DAEMON_PREFIXES, false))
}

#[cfg(windows)]
fn protected_exec_inodes() -> &'static HashSet<(u64, u64)> {
    static INODES: OnceLock<HashSet<(u64, u64)>> = OnceLock::new();
    INODES.get_or_init(|| {
        let mut set = collect_windows_protected_inodes();
        let sys_root = std::env::var_os("SystemRoot").map_or_else(
            || std::path::PathBuf::from(r"C:\Windows"),
            std::path::PathBuf::from,
        );
        for shell in ["cmd.exe", "explorer.exe"] {
            if let Some(id) =
                bowery_platform::file_identity_for_path(&sys_root.join("System32").join(shell))
            {
                set.insert(id);
            }
        }
        set
    })
}

#[cfg(windows)]
fn protected_daemon_inodes() -> &'static HashSet<(u64, u64)> {
    static INODES: OnceLock<HashSet<(u64, u64)>> = OnceLock::new();
    INODES.get_or_init(collect_windows_protected_inodes)
}

/// True iff `(kernel_dev, ino)` belongs to a protected critical binary,
/// shell, dynamic linker, or the agent itself (must never be added to
/// `BLOCKED_INODES`).
#[must_use]
pub fn is_protected_exec_inode(kernel_dev: u64, ino: u64) -> bool {
    #[cfg(any(unix, windows))]
    {
        protected_exec_inodes().contains(&(kernel_dev, ino))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (kernel_dev, ino);
        false
    }
}

/// True iff `(kernel_dev, ino)` belongs to a critical host daemon or
/// supervisor (must never be `SIGKILL`ed by `ProcessKillEngine`, even if
/// an attacker spoofs or recycles PIDs). Interactive shells are
/// deliberately excluded here so `KillProcess` can still terminate an
/// active reverse shell while `BlockExecByInode` refuses to brick `/bin/sh`
/// host-wide.
#[must_use]
pub fn is_protected_daemon_inode(kernel_dev: u64, ino: u64) -> bool {
    #[cfg(any(unix, windows))]
    {
        protected_daemon_inodes().contains(&(kernel_dev, ino))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (kernel_dev, ino);
        false
    }
}

/// Re-encode a userspace `st_dev` into the `dev_t` the kernel holds in
/// `super_block.s_dev`.
///
/// These are two different packings of the same major/minor pair, and
/// conflating them is silent: the map write succeeds, the hook runs,
/// the comparison simply never matches and the block does nothing.
/// That is precisely what happened the first time this was tested on
/// real hardware — a file on `/dev/nvme0n1p5` has `st_dev` 66309 while
/// the kernel calls the same filesystem 271581189.
///
/// - glibc packs `st_dev` as
///   `((major & ~0xfff) << 32) | ((major & 0xfff) << 8) | ((minor & ~0xff) << 12) | (minor & 0xff)`.
/// - The kernel's own `dev_t` is `MKDEV(major, minor) = (major << 20) | minor`.
///
/// Done with bit arithmetic rather than `libc::major`/`minor` to keep
/// this crate free of a libc dependency; the encoding is a stable part
/// of the glibc ABI.
#[must_use]
pub const fn kernel_dev_from_stat_dev(st_dev: u64) -> u64 {
    let major = ((st_dev >> 8) & 0x0fff) | ((st_dev >> 32) & !0x0fff);
    let minor = (st_dev & 0xff) | ((st_dev >> 12) & !0xff);
    (major << 20) | minor
}

/// Is this a path the agent must refuse to make unexecutable?
#[must_use]
pub fn is_protected_exec_path(path: &str) -> bool {
    let Some(normalised) = normalise_lexical_abs_path(path) else {
        // Relative or `..`-containing paths cannot safely name a target
        // executable; treat them as disallowed.
        return true;
    };
    is_dynamic_linker_path(&normalised)
        || is_windows_protected_exec_path(&normalised)
        || PROTECTED_EXEC_PREFIXES
            .iter()
            .any(|rule| matches_prefix_rule(&normalised, rule))
}

fn is_windows_protected_exec_path(normalised: &str) -> bool {
    const WIN_PROTECTED_BASENAMES: &[&str] = &[
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "lsm.exe",
        "svchost.exe",
        "ntoskrnl.exe",
        "cmd.exe",
        "explorer.exe",
        "bowery-agent.exe",
        "bowery.exe",
    ];
    if let Some(rest) = normalised
        .strip_prefix("/")
        .and_then(|s| s.get(2..))
        .and_then(|s| s.strip_prefix("/windows/system32/"))
    {
        return WIN_PROTECTED_BASENAMES.contains(&rest);
    }
    false
}

/// Build a [`Action::BlockExecByInode`] from an already-captured
/// `(kernel_dev, ino)` pair (e.g. from `/proc/<pid>/exe` at exec time),
/// enforcing both path and protected-inode checks without re-opening a
/// mutable filesystem path.
#[must_use]
pub fn block_exec_by_resolved_inode(
    kernel_dev: u64,
    ino: u64,
    path: &str,
    episode_id: &str,
) -> Option<Action> {
    if kernel_dev == 0 || ino == 0 {
        return None;
    }
    if !path.is_empty() && !path.starts_with("/memfd:") && !path.starts_with("memfd:") {
        let stripped = path.strip_suffix(" (deleted)").unwrap_or(path);
        if is_protected_exec_path(stripped) {
            return None;
        }
    }
    if is_protected_exec_inode(kernel_dev, ino) {
        return None;
    }
    Some(Action::BlockExecByInode {
        dev: kernel_dev,
        ino,
        path: path.to_string(),
        episode_id: episode_id.to_string(),
    })
}

/// Build a [`Action::BlockExecByInode`] for `path`, resolving the inode
/// the kernel knows it by without following leaf symlinks.
///
/// Deliberately not reachable from [`from_id`]: it needs a real path to
/// `lstat`, and this is where the refusal to unexecutable a critical
/// binary lives. Returns `None` when `path` is protected, is a symlink
/// or non-regular file, canonicalizes to a protected path, resolves to a
/// protected `(dev, ino)` (hardlink defense), or cannot be stat'd.
#[must_use]
pub fn block_exec_by_inode_for(path: &str, episode_id: &str) -> Option<Action> {
    if is_protected_exec_path(path) {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let lstat = std::fs::symlink_metadata(path).ok()?;
        if !lstat.file_type().is_file() {
            return None;
        }
        let canon = std::fs::canonicalize(path).ok()?;
        if is_protected_exec_path(&canon.to_string_lossy()) {
            return None;
        }
        // Verify canonicalize landed on the exact same regular file we lstat'd.
        let canon_md = std::fs::symlink_metadata(&canon).ok()?;
        if canon_md.dev() != lstat.dev() || canon_md.ino() != lstat.ino() {
            return None;
        }
        let (dev, ino) = bowery_platform::file_identity_for_path(&canon)?;
        if is_protected_exec_inode(dev, ino) {
            return None;
        }
        Some(Action::BlockExecByInode {
            dev,
            ino,
            path: path.to_string(),
            episode_id: episode_id.to_string(),
        })
    }
    #[cfg(windows)]
    {
        let p = std::path::Path::new(path);
        let lstat = std::fs::symlink_metadata(p).ok()?;
        if bowery_platform::is_symlink_or_reparse(&lstat) || !lstat.is_file() {
            return None;
        }
        let canon = std::fs::canonicalize(p).ok()?;
        if is_protected_exec_path(&canon.to_string_lossy()) {
            return None;
        }
        let (dev, ino) = bowery_platform::file_identity_for_path(p)?;
        let (cdev, cino) = bowery_platform::file_identity_for_path(&canon)?;
        if (dev, ino) != (cdev, cino) || is_protected_exec_inode(dev, ino) {
            return None;
        }
        Some(Action::BlockExecByInode {
            dev,
            ino,
            path: path.to_string(),
            episode_id: episode_id.to_string(),
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, episode_id);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_outcome_is_distinct_from_suppressed_in_audit_kind() {
        // `bowery_audit` derives `outcome_kind` from the serde `outcome`
        // tag. A genuine enforcement failure must NOT read as "suppressed"
        // (a deliberate withholding) or the operator can't tell that
        // containment silently failed.
        let failed = serde_json::to_value(ActionOutcome::failed("EPERM")).unwrap();
        assert_eq!(failed.get("outcome").unwrap(), "failed");
        assert_eq!(failed.get("reason").unwrap(), "EPERM");

        let suppressed = serde_json::to_value(ActionOutcome::suppressed("policy denied")).unwrap();
        assert_eq!(suppressed.get("outcome").unwrap(), "suppressed");
        assert_ne!(
            failed.get("outcome").unwrap(),
            suppressed.get("outcome").unwrap()
        );
    }

    #[test]
    fn id_roundtrips_through_from_id() {
        let action = from_id("kill_process", "ep-x", Some(42), None).unwrap();
        assert_eq!(action.id(), "kill_process");
        match action {
            Action::KillProcess {
                pid, episode_id, ..
            } => {
                assert_eq!(pid, 42);
                assert_eq!(episode_id, "ep-x");
            }
            other => panic!("expected KillProcess, got {other:?}"),
        }
    }

    #[test]
    fn from_id_drops_unknown_actions() {
        assert!(from_id("isolate_host", "ep", Some(1), None).is_none());
        assert!(from_id("page_oncall", "ep", Some(1), None).is_none());
    }

    #[test]
    fn kill_process_requires_pid() {
        assert!(from_id("kill_process", "ep", None, None).is_none());
    }

    #[test]
    fn block_exec_requires_comm() {
        assert!(from_id("block_exec", "ep", Some(1), None).is_none());
    }

    #[test]
    fn block_exec_roundtrips() {
        let action = from_id("block_exec", "ep-y", None, Some("nc")).unwrap();
        assert_eq!(action.id(), "block_exec");
        match action {
            Action::BlockExec { comm, episode_id } => {
                assert_eq!(comm, "nc");
                assert_eq!(episode_id, "ep-y");
            }
            other => panic!("expected BlockExec, got {other:?}"),
        }
    }

    /// The bug the first hardware run found.
    ///
    /// Real numbers from otter1: a file on `/dev/nvme0n1p5` (major 259,
    /// minor 5) has `st_dev` 66309, while the kernel calls that
    /// filesystem 271581189. Passing the first where the second was
    /// expected fails *silently* — the map write succeeds, the hook
    /// runs, the comparison never matches, and the block does nothing.
    #[test]
    fn the_userspace_and_kernel_device_encodings_are_reconciled() {
        assert_eq!(kernel_dev_from_stat_dev(66309), 271_581_189);
        // major 259, minor 5 the long way round.
        assert_eq!(kernel_dev_from_stat_dev(66309), (259 << 20) | 5);
    }

    /// Small-minor devices happen to agree in both encodings, which is
    /// exactly why this can hide: a test on tmpfs would have passed.
    #[test]
    fn the_encodings_agree_for_major_zero_and_so_hide_the_bug() {
        // major 0, minor 42 — e.g. a tmpfs mount.
        assert_eq!(kernel_dev_from_stat_dev(42), 42);
    }

    #[test]
    fn a_large_minor_is_not_truncated() {
        // major 8, minor 300 — glibc splits the minor across two fields.
        let (major, minor) = (0x8u64, 0x12cu64); // 8 / 300
        let st_dev: u64 = ((major & 0xfff) << 8) | ((minor & !0xff) << 12) | (minor & 0xff);
        assert_eq!(kernel_dev_from_stat_dev(st_dev), (major << 20) | minor);
    }

    /// The inode key removes spoofing, not targeting. An attacker who
    /// can influence a verdict could name sshd and now block it
    /// *unspoofably*, which is strictly worse than the comm path it
    /// replaces.
    #[test]
    fn critical_binaries_can_never_be_made_unexecutable() {
        for p in [
            "/usr/sbin/sshd",
            "/usr//sbin/./sshd",
            "/usr/sbin/../sbin/sshd",
            "/usr/lib/openssh/sshd-session",
            "/usr/libexec/openssh/sshd-session",
            "/usr/bin/sudo",
            "/bin/su",
            "/bin/sh",
            "/bin/bash",
            "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
            "/usr/lib/systemd/systemd",
            "/usr/bin/bowery-agent",
        ] {
            assert!(is_protected_exec_path(p), "{p} must be protected");
            assert!(
                block_exec_by_inode_for(p, "ep-1").is_none(),
                "{p} must never yield a block action"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_and_self_inode_are_rejected_by_block_exec_by_inode() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.bin");
        std::fs::write(&target, b"#!/bin/sh\n").unwrap();
        let link = dir.path().join("evil-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(
            block_exec_by_inode_for(&link.display().to_string(), "ep-sym").is_none(),
            "symlink must never be resolved into a BLOCKED_INODES entry"
        );

        // Hardlink / direct inode to current_exe must also be rejected via
        // protected_exec_inodes().
        let self_exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .unwrap();
        assert!(
            block_exec_by_inode_for(&self_exe.display().to_string(), "ep-self").is_none(),
            "the running binary's own inode must never be blockable"
        );
    }

    #[test]
    fn an_ordinary_binary_resolves_to_its_inode() {
        // Resolve something that certainly exists and is not protected.
        let tmp = std::env::temp_dir().join("bowery-block-inode-test");
        std::fs::write(&tmp, b"x").unwrap();
        let path = tmp.display().to_string();
        let action = block_exec_by_inode_for(&path, "ep-1").expect("resolves");
        match action {
            Action::BlockExecByInode {
                dev, ino, path: p, ..
            } => {
                assert!(ino > 0, "a real file has a real inode");
                assert!(dev > 0);
                assert_eq!(p, path, "the path is carried for the audit trail");
                assert_eq!(
                    action_id_of(&Action::BlockExecByInode {
                        dev,
                        ino,
                        path: p,
                        episode_id: "e".into()
                    }),
                    "block_exec_by_inode"
                );
            }
            other => panic!("wrong variant: {other:?}"),
        }
        let _ = std::fs::remove_file(&tmp);
    }

    fn action_id_of(a: &Action) -> &'static str {
        a.id()
    }

    /// A path that does not exist must yield nothing. Resolving it to
    /// some fallback inode would block an unrelated file.
    #[test]
    fn an_unresolvable_path_yields_no_action() {
        assert!(block_exec_by_inode_for("/definitely/not/here", "ep-1").is_none());
    }

    /// It cannot be built from an id alone — there is no path to stat,
    /// and inventing one would skip the protection above.
    #[test]
    fn it_is_not_constructible_from_an_id() {
        assert!(from_id("block_exec_by_inode", "ep", Some(1), Some("x")).is_none());
    }

    #[test]
    fn known_ids_lists_all_known() {
        let ids = Action::known_ids();
        assert!(ids.contains(&"kill_process"));
        assert!(ids.contains(&"block_exec"));
    }

    #[test]
    fn outcome_executed_now_carries_a_timestamp() {
        let o = ActionOutcome::executed_now();
        match o {
            ActionOutcome::Executed { at_unix_ms } => assert!(at_unix_ms > 0),
            other => panic!("expected Executed, got {other:?}"),
        }
    }
}
