//! Typed event schema for The Bowery.
//!
//! Phase 2 (userspace) defines the event types our pipeline will eventually
//! consume from eBPF. The [`source::EventSource`] trait abstracts over the
//! producer so the pipeline (enrich → baseline → scoring → response) can
//! be exercised with [`source::MockEventSource`] today and a kernel-driven
//! source later.

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::SystemTime;

pub mod enrich;
pub mod source;

/// Top-level event observed on the host. Phase 2 only emits
/// [`Event::ProcessExec`] end-to-end through the agent pipeline; the other
/// variants are scaffolded for parity with what the BPF programs will
/// produce in a later phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    ProcessExec(ProcessExec),
    ProcessExit(ProcessExit),
    FileOpen(FileOpen),
    NetworkConnect(NetworkConnect),
    /// A watched file changed (userspace inotify — see the agent's file
    /// monitor). Distinct from `FileOpen` (a would-be eBPF hook): this is
    /// the operator-configured file-integrity signal, and carries no pid
    /// (inotify doesn't attribute the change to a process).
    FileChange(FileChange),
    /// A kernel module was loaded.
    ///
    /// The one event that can invalidate every other one: a module runs
    /// in kernel context and can hide processes, files and sockets from
    /// the probes above — including the probe that would have reported
    /// it. Only the load itself is observable, so it is the only chance.
    ModuleLoad(ModuleLoad),
    /// One process took control of another via `ptrace`.
    Ptrace(Ptrace),
    /// A process forked. Carried so a pid that never execs can still be
    /// attributed to the process it came from — `sudo` forks before its
    /// child execs, and the fork inherits an image without ever
    /// exec-ing, so it appears in no other event.
    Fork(Fork),
    /// A file-lifecycle mutation (`rename`, `unlink`, or setuid/setgid `chmod`).
    FileMut(FileMut),
}

/// Operation kind for [`FileMut`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileMutOp {
    Rename,
    Unlink,
    ChmodSetid,
}

impl FileMutOp {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Rename => "rename",
            Self::Unlink => "unlink",
            Self::ChmodSetid => "chmod_setid",
        }
    }
}

/// A kernel-observed file mutation (rename destination, unlink path, or
/// chmod adding `S_ISUID` / `S_ISGID`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMut {
    pub pid: u32,
    pub comm: String,
    pub op: FileMutOp,
    pub path: PathBuf,
    /// Permission mode (for `ChmodSetid`) or raw syscall flags (`Unlink`).
    pub mode: u32,
    pub truncated: bool,
    pub ts: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessExec {
    pub pid: u32,
    pub ppid: u32,
    /// Parent's `comm`, read from `/proc` right after the exec.
    ///
    /// The `sched_process_exec` tracepoint carries no parent, and
    /// resolving one in the probe needs `task->real_parent` via CO-RE —
    /// which needs kernel BTF, which Pi kernels do not ship. Empty when
    /// the parent had already exited, which is a lost race rather than
    /// a finding.
    pub parent_comm: String,
    pub uid: u32,
    /// Linux `task->comm` (16 bytes max).
    pub comm: String,
    /// Resolved exe path. `None` when the kernel-side enrichment couldn't
    /// follow `/proc/<pid>/exe` (e.g. very short-lived process).
    pub exe_path: Option<PathBuf>,
    pub args: Vec<String>,
    pub ts: SystemTime,
}

/// One process forking another.
///
/// The only record of a pid that never execs. Used to attribute a
/// privilege transition to the helper that granted it: `sudo` forks,
/// the fork execs the target as root, and the intermediate pid is in no
/// exec event at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fork {
    pub parent_pid: u32,
    pub child_pid: u32,
    pub ts: SystemTime,
}

/// One process taking control of another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ptrace {
    pub pid: u32,
    pub comm: String,
    pub target_pid: u32,
    /// The `ptrace` request, already filtered in-kernel to the ones that
    /// write to or seize a process.
    pub request: u32,
    pub ts: SystemTime,
}

/// A kernel module entering the running kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleLoad {
    pub pid: u32,
    /// The loading process (`insmod`, `modprobe`, `systemd-udevd`).
    pub comm: String,
    pub name: String,
    /// Kernel taint bitmask at load time.
    pub taints: u32,
    pub ts: SystemTime,
}

impl ModuleLoad {
    /// Bit 12: built outside the kernel tree.
    pub const TAINT_OOT: u32 = 1 << 12;
    /// Bit 13: loaded without a valid signature.
    pub const TAINT_UNSIGNED: u32 = 1 << 13;

    /// Was this module vouched for by the kernel's own signing?
    ///
    /// The distinction that makes this rule usable: a stock host loads
    /// modules constantly — at boot, on hotplug, when a filesystem is
    /// first mounted — and every one of them is in-tree and signed. One
    /// that is neither is a different kind of event.
    #[must_use]
    pub fn is_untrusted(&self) -> bool {
        self.taints & (Self::TAINT_OOT | Self::TAINT_UNSIGNED) != 0
    }

    /// Human-readable reason, or `None` when the module is trusted.
    #[must_use]
    pub fn taint_reason(&self) -> Option<&'static str> {
        match (
            self.taints & Self::TAINT_OOT != 0,
            self.taints & Self::TAINT_UNSIGNED != 0,
        ) {
            (true, true) => Some("built out of tree AND unsigned"),
            (true, false) => Some("built out of tree"),
            (false, true) => Some("unsigned"),
            (false, false) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessExit {
    pub pid: u32,
    pub exit_code: i32,
    pub ts: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOpen {
    pub pid: u32,
    /// Opening task's `comm`. A path without the process that touched it
    /// is half a finding.
    pub comm: String,
    /// May be **relative**: `openat` resolves against a dirfd, which a
    /// kernel probe cannot follow. Rules match absolute paths only, and
    /// the relative ones are counted so the blind spot is measured.
    ///
    /// When emitted by the `lsm/file_open` honeytoken sensor, carries a
    /// structured `@honeytoken-inode-(read|denied):<dev>:<ino>` sentinel
    /// decoded via [`FileOpen::honeytoken_inode`].
    pub path: PathBuf,
    /// Raw `openat` flags.
    pub flags: u32,
    /// The path was longer than the probe's buffer and was cut short.
    /// Carried rather than hidden: a silently shortened path is one that
    /// quietly stops matching a rule.
    pub truncated: bool,
    /// This was a **read** of a file whose name suggests it holds a
    /// secret (or a watched honeytoken decoy), not a write. The kernel
    /// filter that selected it is deliberately permissive; the rules
    /// decide what matters.
    pub sensitive_read: bool,
    pub ts: SystemTime,
}

impl FileOpen {
    pub const HONEYTOKEN_INODE_READ_PREFIX: &str = "@honeytoken-inode-read:";
    pub const HONEYTOKEN_INODE_DENIED_PREFIX: &str = "@honeytoken-inode-denied:";

    /// Construct a [`FileOpen`] representing an `lsm/file_open` hit on a
    /// watched honeytoken `(kernel_dev, ino)`.
    #[must_use]
    pub fn from_honeytoken_inode(
        pid: u32,
        comm: String,
        kernel_dev: u64,
        ino: u64,
        kernel_denied: bool,
        ts: SystemTime,
    ) -> Self {
        let prefix = if kernel_denied {
            Self::HONEYTOKEN_INODE_DENIED_PREFIX
        } else {
            Self::HONEYTOKEN_INODE_READ_PREFIX
        };
        Self {
            pid,
            comm,
            path: PathBuf::from(format!("{prefix}{kernel_dev}:{ino}")),
            flags: 0,
            truncated: false,
            sensitive_read: true,
            ts,
        }
    }

    /// If this event originated from `lsm/file_open` on a watched honeytoken
    /// inode, returns `Some(((kernel_dev, ino), kernel_denied))`.
    #[must_use]
    pub fn honeytoken_inode(&self) -> Option<((u64, u64), bool)> {
        let s = self.path.to_str()?;
        let (rest, denied) = if let Some(r) = s.strip_prefix(Self::HONEYTOKEN_INODE_DENIED_PREFIX) {
            (r, true)
        } else if let Some(r) = s.strip_prefix(Self::HONEYTOKEN_INODE_READ_PREFIX) {
            (r, false)
        } else {
            return None;
        };
        let (dev_s, ino_s) = rest.split_once(':')?;
        let dev = dev_s.parse::<u64>().ok()?;
        let ino = ino_s.parse::<u64>().ok()?;
        Some(((dev, ino), denied))
    }
}

/// A TCP connection setup observed on this host.
///
/// `daddr`/`dport` always describe the **remote** end: the destination
/// we dialled for [`NetDirection::Outbound`], and the client that dialled
/// *us* for [`NetDirection::Inbound`]. `local_port` is our side — the
/// ephemeral source port outbound, and the listening port inbound, which
/// is the one that says which service was reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConnect {
    /// Connecting process. **Always 0 for inbound**: the kernel's
    /// accept-side state transition runs in softirq context, where the
    /// current task is whatever was interrupted. The process that owns
    /// an inbound connection is knowable only on the host that made it —
    /// which is precisely why the two hosts have to compare notes.
    pub pid: u32,
    /// Connecting task's `comm`. Empty for inbound, same reason as
    /// `pid`.
    ///
    /// Carried because the *source* host is the only place a
    /// connection's process is knowable, and a pid alone is a poor
    /// answer minutes later: pids are reused, and the process is
    /// usually gone by the time anyone asks.
    pub comm: String,
    pub family: NetFamily,
    /// Remote peer address.
    pub daddr: IpAddr,
    /// **Our own** address on this socket. Measured, not assumed:
    /// asking a peer "did you connect to me?" has to name the address
    /// they actually reached, or a multi-homed host gets back "no
    /// record" for a legitimate connection and alerts that a healthy
    /// agent is lying.
    pub local_addr: IpAddr,
    /// Remote peer port.
    pub dport: u16,
    /// Our own port. **Zero for outbound**: at the
    /// `TCP_CLOSE -> TCP_SYN_SENT` transition the kernel has not yet
    /// assigned a source port. Correlation therefore matches on
    /// (remote address, remote port, time), not on a full 4-tuple.
    pub local_port: u16,
    pub direction: NetDirection,
    pub ts: SystemTime,
}

/// Which side initiated a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetDirection {
    /// This host dialled out.
    Outbound,
    /// This host accepted. The other half of this connection was
    /// recorded as `Outbound` on some other machine — with the process
    /// attribution this side can never see.
    Inbound,
}

impl NetDirection {
    /// Stable operator-facing label, used in the `bowery_events`
    /// `direction` column.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Outbound => "out",
            Self::Inbound => "in",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetFamily {
    V4,
    V6,
}

/// A change observed on a watched file (userspace inotify).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    pub path: PathBuf,
    pub op: FileOp,
    pub ts: SystemTime,
}

/// Class of change to a watched file. Serde-(de)serializable so operator
/// config (`[monitor] file_rules.ops`) can select which classes alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileOp {
    /// Content written and the writer closed the fd (`IN_CLOSE_WRITE`).
    Modify,
    /// Metadata changed — mode, owner, timestamps (`IN_ATTRIB`).
    Attrib,
    /// The file was removed (`IN_DELETE` / `IN_DELETE_SELF`).
    Delete,
    /// The file was replaced/renamed over or moved (`IN_MOVED_TO` / `IN_MOVE_SELF`).
    Move,
    /// The file was created (`IN_CREATE`).
    Create,
}

impl Event {
    /// PID of the process the event is attributed to. `0` for `FileChange`,
    /// which inotify does not attribute to a process.
    pub fn pid(&self) -> u32 {
        match self {
            Event::ProcessExec(e) => e.pid,
            Event::ProcessExit(e) => e.pid,
            Event::FileOpen(e) => e.pid,
            Event::NetworkConnect(e) => e.pid,
            Event::ModuleLoad(e) => e.pid,
            Event::Ptrace(e) => e.pid,
            Event::Fork(e) => e.child_pid,
            Event::FileMut(e) => e.pid,
            Event::FileChange(_) => 0,
        }
    }

    pub fn timestamp(&self) -> SystemTime {
        match self {
            Event::ProcessExec(e) => e.ts,
            Event::ProcessExit(e) => e.ts,
            Event::FileOpen(e) => e.ts,
            Event::NetworkConnect(e) => e.ts,
            Event::ModuleLoad(e) => e.ts,
            Event::Ptrace(e) => e.ts,
            Event::Fork(e) => e.ts,
            Event::FileMut(e) => e.ts,
            Event::FileChange(e) => e.ts,
        }
    }
}
