//! Race-free [`ResponseEngine`] for process termination across Linux, Windows,
//! and macOS.
//!
//! - **Linux**: Pins `struct pid` via `pidfd_open(2)`, verifies
//!   `/proc/<pid>/stat` (`PF_KTHREAD` + `starttime`) and `/proc/<pid>/exe`
//!   (`(kernel_dev, ino)`), and delivers `SIGKILL` via `pidfd_send_signal(2)`.
//! - **Windows**: Pins kernel `EPROCESS` via `OpenProcess`, verifies
//!   `GetProcessTimes` (`CreationTime` 100ns ticks) and executable
//!   `(VolumeSerialNumber, FileIndex)` via `QueryFullProcessImageNameW`, checks
//!   protected Windows system binaries (`csrss.exe`, `lsass.exe`, etc.), and
//!   calls `TerminateProcess`.
//! - **macOS / other Unix**: Verifies forbidden PIDs and delivers `SIGKILL` via
//!   `kill(2)`.

#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::path::Path;

use async_trait::async_trait;
#[cfg(unix)]
use tracing::info;
use tracing::warn;

use crate::action::{Action, ActionError, ActionOutcome};
#[cfg(target_os = "linux")]
use crate::action::{is_protected_daemon_inode, kernel_dev_from_stat_dev};
use crate::engine::ResponseEngine;
use crate::policy::ResponsePolicy;

/// Pids we will never signal on Unix regardless of LLM verdict / operator policy.
/// `0` is "process group / current session" sentinel for `kill(2)`,
/// `1` is `init` (`systemd` / `launchd`), `2` is `kthreadd` on Linux.
#[cfg(unix)]
const FORBIDDEN_PIDS: &[u32] = &[0, 1, 2];

/// Pids we will never terminate on Windows:
/// `0` is System Idle Process, `4` is the Windows `System` kernel process.
#[cfg(windows)]
const FORBIDDEN_PIDS: &[u32] = &[0, 4];

/// Kernel `task_struct->flags` bit (`include/linux/sched.h`) set on
/// genuine Linux kernel threads.
#[cfg(target_os = "linux")]
const PF_KTHREAD: u64 = 0x0020_0000;

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod pidfd {
    use std::io;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    /// Open a race-free file descriptor pinning `pid`'s `struct pid`.
    pub(super) fn open(pid: i32) -> io::Result<OwnedFd> {
        // SAFETY: `SYS_pidfd_open` takes `(pid_t, unsigned int flags)` by value
        // and returns either a new close-on-exec fd (`>= 0`) or `-1` with `errno`.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0 as libc::c_uint) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = i32::try_from(raw).map_err(|_| io::Error::other("pidfd out of i32 range"))?;
        // SAFETY: `raw` is a freshly-allocated fd owned exclusively by us.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Deliver `sig` to the exact task pinned by `pidfd`.
    pub(super) fn send_signal(pidfd: &OwnedFd, sig: i32) -> io::Result<()> {
        // SAFETY: `pidfd` is a valid open fd; passing null `siginfo_t*` requests
        // default kernel `SI_USER` siginfo generation; `flags = 0`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                sig,
                std::ptr::null::<libc::siginfo_t>(),
                0 as libc::c_uint,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_kill {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStringExt as _;
    use std::path::PathBuf;

    use crate::action::{ActionError, ActionOutcome, is_protected_daemon_inode};
    use tracing::{info, warn};

    type Handle = *mut c_void;

    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_INVALID_PARAMETER: i32 = 87;
    const STILL_ACTIVE: u32 = 259;

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    impl FileTime {
        const fn to_u64(self) -> u64 {
            ((self.high_date_time as u64) << 32) | (self.low_date_time as u64)
        }
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> Handle;
        fn CloseHandle(h_object: Handle) -> i32;
        fn GetProcessTimes(
            h_process: Handle,
            lp_creation_time: *mut FileTime,
            lp_exit_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
        fn QueryFullProcessImageNameW(
            h_process: Handle,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut u32) -> i32;
        fn TerminateProcess(h_process: Handle, u_exit_code: u32) -> i32;
    }

    struct HandleGuard(Handle);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid non-null `HANDLE` returned by `OpenProcess`.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn process_creation_ticks(pid: u32) -> Option<u64> {
        // SAFETY: Opening read-only limited process handle by PID.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let _guard = HandleGuard(h);
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        // SAFETY: `h` is a valid process handle and all `FileTime` pointers are stack-valid.
        if unsafe {
            GetProcessTimes(
                h,
                &raw mut creation,
                &raw mut exit,
                &raw mut kernel,
                &raw mut user,
            )
        } == 0
        {
            return None;
        }
        Some(creation.to_u64())
    }

    fn query_image_path(h: Handle) -> Option<PathBuf> {
        let mut buf = vec![0u16; 1024];
        let mut len = u32::try_from(buf.len()).unwrap_or(1024);
        // SAFETY: `h` is a valid handle with `PROCESS_QUERY_LIMITED_INFORMATION` and `buf` has `len` u16 slots.
        if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &raw mut len) } == 0 {
            return None;
        }
        let os = std::ffi::OsString::from_wide(&buf[..len as usize]);
        Some(PathBuf::from(os))
    }

    fn is_handle_still_active(h: Handle) -> bool {
        let mut code: u32 = 0;
        // SAFETY: `h` has `PROCESS_QUERY_LIMITED_INFORMATION`.
        if unsafe { GetExitCodeProcess(h, &raw mut code) } == 0 {
            return true;
        }
        code == STILL_ACTIVE
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn kill_verified_windows(
        pid: u32,
        episode_id: &str,
        expected_start_ticks: Option<u64>,
        expected_inode: Option<(u64, u64)>,
    ) -> Result<ActionOutcome, ActionError> {
        // 1. Pin `EPROCESS` via `OpenProcess` FIRST so `TerminateProcess` can
        //    never hit a recycled PID.
        // SAFETY: Standard Win32 `OpenProcess` call.
        let h = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                0,
                pid,
            )
        };
        if h.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER) {
                info!(episode = %episode_id, pid = pid, "process_kill: target already gone at OpenProcess");
                return Ok(ActionOutcome::AlreadyGone);
            }
            if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
                // PPL / protected system processes reject PROCESS_TERMINATE with ACCESS_DENIED.
                // Probe limited info to report protected-daemon suppression cleanly when applicable.
                // SAFETY: Probing `PROCESS_QUERY_LIMITED_INFORMATION` only.
                let probe = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                if !probe.is_null() {
                    let _probe_guard = HandleGuard(probe);
                    if let Some(img) = query_image_path(probe)
                        && let Some((vol, idx)) = bowery_platform::file_identity_for_path(&img)
                        && is_protected_daemon_inode(vol, idx)
                    {
                        return Ok(ActionOutcome::suppressed(
                            "pid executable is on the protected critical-daemon set",
                        ));
                    }
                }
            }
            warn!(episode = %episode_id, pid = pid, error = %err, "process_kill: OpenProcess failed; failing closed");
            return Err(ActionError::KillFailed {
                pid,
                reason: format!("OpenProcess: {err}"),
            });
        }
        let _guard = HandleGuard(h);

        if !is_handle_still_active(h) {
            return Ok(ActionOutcome::AlreadyGone);
        }

        // 2. Verify `CreationTime` against `expected_start_ticks` while holding `h`.
        if let Some(want_ticks) = expected_start_ticks {
            let mut creation = FileTime::default();
            let mut exit = FileTime::default();
            let mut kernel = FileTime::default();
            let mut user = FileTime::default();
            // SAFETY: `h` is valid and stack pointers are valid.
            if unsafe {
                GetProcessTimes(
                    h,
                    &raw mut creation,
                    &raw mut exit,
                    &raw mut kernel,
                    &raw mut user,
                )
            } == 0
            {
                let err = io::Error::last_os_error();
                return Err(ActionError::KillFailed {
                    pid,
                    reason: format!("GetProcessTimes: {err}"),
                });
            }
            let actual_ticks = creation.to_u64();
            if actual_ticks != want_ticks {
                warn!(
                    episode = %episode_id,
                    pid = pid,
                    expected_start_ticks = want_ticks,
                    actual_start_ticks = actual_ticks,
                    "process_kill: pid recycled before TerminateProcess; suppressing"
                );
                return Ok(ActionOutcome::suppressed(
                    "pid recycled before signal delivery (starttime mismatch)",
                ));
            }
        }

        // 3. Verify executable `(VolumeSerialNumber, FileIndex)` against protected set & `expected_inode`.
        if let Some(img) = query_image_path(h)
            && let Some(actual_inode) = bowery_platform::file_identity_for_path(&img)
        {
            if is_protected_daemon_inode(actual_inode.0, actual_inode.1) {
                warn!(
                    episode = %episode_id,
                    pid = pid,
                    vol = actual_inode.0,
                    file_id = actual_inode.1,
                    "process_kill: refusing TerminateProcess on protected Windows system binary"
                );
                return Ok(ActionOutcome::suppressed(
                    "pid executable is on the protected critical-daemon set",
                ));
            }
            if let Some(want_inode) = expected_inode
                && actual_inode != want_inode
            {
                warn!(
                    episode = %episode_id,
                    pid = pid,
                    "process_kill: executable FileId changed before TerminateProcess; suppressing"
                );
                return Ok(ActionOutcome::suppressed(
                    "pid executable changed before signal delivery (inode mismatch)",
                ));
            }
        } else if expected_inode.is_some() {
            return Err(ActionError::KillFailed {
                pid,
                reason: "unable to verify process executable FileId".into(),
            });
        }

        // 4. Terminate the pinned process handle.
        // SAFETY: `h` has `PROCESS_TERMINATE` and all identity gates passed.
        if unsafe { TerminateProcess(h, 1) } == 0 {
            let err = io::Error::last_os_error();
            if !is_handle_still_active(h) {
                return Ok(ActionOutcome::AlreadyGone);
            }
            warn!(episode = %episode_id, pid = pid, error = %err, "process_kill: TerminateProcess failed");
            return Err(ActionError::KillFailed {
                pid,
                reason: format!("TerminateProcess: {err}"),
            });
        }
        info!(episode = %episode_id, pid = pid, "process_kill: TerminateProcess delivered via pinned HANDLE");
        Ok(ActionOutcome::executed_now())
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy)]
struct ProcStatIdentity {
    flags: u64,
    start_ticks: u64,
}

/// Parse `/proc/<pid>/stat` safely after the *last* `')'` so an attacker
/// setting `comm` to contain spaces, `')'`, or `'\n'` cannot shift field
/// indices.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat(raw: &str) -> Option<ProcStatIdentity> {
    let close = raw.rfind(')')?;
    let rest = raw.get(close + 1..)?.trim_start();
    let mut fields = rest.split_ascii_whitespace();
    // Index 0 is field 3 (`state`); field 9 (`flags`) is index 6;
    // field 22 (`starttime`) is index 19 (12 further steps after 6).
    let flags_str = fields.nth(6)?;
    let start_str = fields.nth(12)?;
    let flags = flags_str.parse::<u64>().ok()?;
    let start_ticks = start_str.parse::<u64>().ok()?;
    Some(ProcStatIdentity { flags, start_ticks })
}

#[cfg(target_os = "linux")]
fn read_proc_stat(pid: u32) -> io::Result<ProcStatIdentity> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    parse_proc_stat(&raw)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed /proc/<pid>/stat"))
}

#[cfg(target_os = "linux")]
fn is_gone_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ESRCH)
}

/// `SIGKILL` / `TerminateProcess`-on-permitted-action engine.
#[derive(Debug)]
pub struct ProcessKillEngine {
    policy: ResponsePolicy,
    /// pid of the agent process. We refuse to kill ourselves regardless of
    /// LLM verdict. Captured at construction time (`std::process::id()`).
    self_pid: u32,
}

impl ProcessKillEngine {
    pub fn new(policy: ResponsePolicy) -> Self {
        Self {
            policy,
            self_pid: std::process::id(),
        }
    }

    #[cfg(target_os = "linux")]
    fn verify_proc_exe(
        pid: u32,
        episode_id: &str,
        expected_inode: Option<(u64, u64)>,
    ) -> Result<Option<ActionOutcome>, ActionError> {
        use std::os::unix::fs::MetadataExt as _;
        match std::fs::metadata(format!("/proc/{pid}/exe")) {
            Ok(md) => {
                let actual_inode = (kernel_dev_from_stat_dev(md.dev()), md.ino());
                if is_protected_daemon_inode(actual_inode.0, actual_inode.1) {
                    warn!(
                        episode = %episode_id,
                        pid = pid,
                        dev = actual_inode.0,
                        ino = actual_inode.1,
                        "process_kill: refusing SIGKILL on protected critical daemon binary"
                    );
                    return Ok(Some(ActionOutcome::suppressed(
                        "pid executable is on the protected critical-daemon set",
                    )));
                }
                if let Some(want_inode) = expected_inode
                    && actual_inode != want_inode
                {
                    warn!(
                        episode = %episode_id,
                        pid = pid,
                        expected_dev = want_inode.0,
                        expected_ino = want_inode.1,
                        actual_dev = actual_inode.0,
                        actual_ino = actual_inode.1,
                        "process_kill: executable inode changed before signal delivery; suppressing"
                    );
                    return Ok(Some(ActionOutcome::suppressed(
                        "pid executable changed before signal delivery (inode mismatch)",
                    )));
                }
                Ok(None)
            }
            Err(e) if is_gone_error(&e) => {
                if !Path::new(&format!("/proc/{pid}")).exists() {
                    return Ok(Some(ActionOutcome::AlreadyGone));
                }
                // Process is a zombie (`/proc/<pid>` exists, `exe` is ENOENT); already dead.
                Ok(Some(ActionOutcome::AlreadyGone))
            }
            Err(e) => {
                warn!(
                    episode = %episode_id,
                    pid = pid,
                    error = %e,
                    "process_kill: /proc/<pid>/exe verification failed; failing closed"
                );
                Err(ActionError::KillFailed {
                    pid,
                    reason: format!("verify /proc/{pid}/exe: {e}"),
                })
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn kill_verified(
        &self,
        pid: u32,
        episode_id: &str,
        expected_start_ticks: Option<u64>,
        expected_inode: Option<(u64, u64)>,
    ) -> Result<ActionOutcome, ActionError> {
        if FORBIDDEN_PIDS.contains(&pid) || pid == self.self_pid {
            warn!(
                episode = %episode_id,
                pid = pid,
                "process_kill: refusing to terminate forbidden pid"
            );
            return Ok(ActionOutcome::suppressed(
                "pid is on the kill_process forbidden list (init / system / agent self)",
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let pid_i32 = i32::try_from(pid)
                .map_err(|_| ActionError::Invalid(format!("pid {pid} doesn't fit in i32")))?;
            if pid_i32 <= 0 {
                return Err(ActionError::Invalid(format!(
                    "pid {pid} must be strictly positive"
                )));
            }

            // 1. Pin `struct pid` via `pidfd_open` FIRST so `pidfd_send_signal`
            //    can never hit a recycled PID.
            let pfd = match pidfd::open(pid_i32) {
                Ok(fd) => fd,
                Err(e) if is_gone_error(&e) => {
                    info!(episode = %episode_id, pid = pid, "process_kill: target already gone at pidfd_open");
                    return Ok(ActionOutcome::AlreadyGone);
                }
                Err(e) => {
                    warn!(episode = %episode_id, pid = pid, error = %e, "process_kill: pidfd_open failed; failing closed");
                    return Err(ActionError::KillFailed {
                        pid,
                        reason: format!("pidfd_open: {e}"),
                    });
                }
            };

            // 2. Re-verify `/proc/<pid>/stat` while holding `pfd`.
            let stat = match read_proc_stat(pid) {
                Ok(s) => s,
                Err(e) if is_gone_error(&e) => {
                    info!(episode = %episode_id, pid = pid, "process_kill: target exited before /proc stat check");
                    return Ok(ActionOutcome::AlreadyGone);
                }
                Err(e) => {
                    warn!(episode = %episode_id, pid = pid, error = %e, "process_kill: /proc/<pid>/stat verification failed; failing closed");
                    return Err(ActionError::KillFailed {
                        pid,
                        reason: format!("verify /proc/{pid}/stat: {e}"),
                    });
                }
            };

            if stat.flags & PF_KTHREAD != 0 {
                warn!(episode = %episode_id, pid = pid, "process_kill: refusing to SIGKILL kernel thread");
                return Ok(ActionOutcome::suppressed(
                    "pid is a kernel thread (PF_KTHREAD)",
                ));
            }
            if let Some(want_ticks) = expected_start_ticks
                && stat.start_ticks != want_ticks
            {
                warn!(
                    episode = %episode_id,
                    pid = pid,
                    expected_start_ticks = want_ticks,
                    actual_start_ticks = stat.start_ticks,
                    "process_kill: pid recycled before signal delivery; suppressing"
                );
                return Ok(ActionOutcome::suppressed(
                    "pid recycled before signal delivery (starttime mismatch)",
                ));
            }

            // 3. Verify executable `(kernel_dev, ino)` via `/proc/<pid>/exe`.
            if let Some(early) = Self::verify_proc_exe(pid, episode_id, expected_inode)? {
                return Ok(early);
            }

            // 4. Deliver `SIGKILL` to the pinned `pidfd`.
            match pidfd::send_signal(&pfd, libc::SIGKILL) {
                Ok(()) => {
                    info!(episode = %episode_id, pid = pid, "process_kill: SIGKILL delivered via pidfd");
                    Ok(ActionOutcome::executed_now())
                }
                Err(e) if is_gone_error(&e) => {
                    info!(episode = %episode_id, pid = pid, "process_kill: target already gone (ESRCH)");
                    Ok(ActionOutcome::AlreadyGone)
                }
                Err(e) => {
                    warn!(episode = %episode_id, pid = pid, error = %e, "process_kill: pidfd_send_signal failed");
                    Err(ActionError::KillFailed {
                        pid,
                        reason: e.to_string(),
                    })
                }
            }
        }

        #[cfg(windows)]
        {
            win_kill::kill_verified_windows(pid, episode_id, expected_start_ticks, expected_inode)
        }

        #[cfg(all(unix, not(target_os = "linux")))]
        #[allow(unsafe_code)]
        {
            let _ = (expected_start_ticks, expected_inode);
            let pid_i32 = i32::try_from(pid)
                .map_err(|_| ActionError::Invalid(format!("pid {pid} doesn't fit in i32")))?;
            if pid_i32 <= 0 {
                return Err(ActionError::Invalid(format!(
                    "pid {pid} must be strictly positive"
                )));
            }
            // SAFETY: `pid_i32 > 0` targets a single process (never a process group).
            let rc = unsafe { libc::kill(pid_i32, libc::SIGKILL) };
            if rc == 0 {
                info!(episode = %episode_id, pid = pid, "process_kill: SIGKILL delivered via kill(2)");
                Ok(ActionOutcome::executed_now())
            } else {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ESRCH) {
                    Ok(ActionOutcome::AlreadyGone)
                } else {
                    Err(ActionError::KillFailed {
                        pid,
                        reason: err.to_string(),
                    })
                }
            }
        }
    }
}

#[async_trait]
impl ResponseEngine for ProcessKillEngine {
    async fn execute(&self, action: &Action) -> Result<ActionOutcome, ActionError> {
        if !self.policy.permits(action.id()) {
            return Ok(ActionOutcome::suppressed("policy denied"));
        }
        match action {
            Action::KillProcess {
                pid,
                episode_id,
                expected_start_ticks,
                expected_inode,
            } => self.kill_verified(*pid, episode_id, *expected_start_ticks, *expected_inode),
            Action::BlockExec { .. } | Action::BlockExecByInode { .. } => {
                Ok(ActionOutcome::suppressed(
                    "process-kill engine doesn't implement exec blocking; switch to bpf-lsm or full",
                ))
            }
            Action::BlockConnect { .. } | Action::QuarantineHost { .. } => {
                Ok(ActionOutcome::suppressed(
                    "process-kill engine does not implement network isolation; use engine = \"bpf-lsm\" or \"full\" on Linux",
                ))
            }
        }
    }

    fn policy(&self) -> &ResponsePolicy {
        &self.policy
    }

    fn name(&self) -> &'static str {
        "process-kill"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn permissive_policy() -> ResponsePolicy {
        ResponsePolicy {
            allowed_actions: vec!["kill_process".into()],
            disabled: false,
            block_exec_deny_list: vec![],
            require_corroboration: Vec::new(),
            network_allowlist: Vec::new(),
        }
    }

    fn kill_action(pid: u32) -> Action {
        Action::kill_process(pid, "test-episode")
    }

    fn spawn_sleeper() -> std::process::Child {
        #[cfg(unix)]
        {
            Command::new("sleep")
                .arg("60")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn sleep")
        }
        #[cfg(windows)]
        {
            Command::new("ping")
                .args(["-n", "60", "127.0.0.1"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn ping sleeper")
        }
    }

    fn spawn_short_lived() -> std::process::Child {
        #[cfg(unix)]
        {
            Command::new("true")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn true")
        }
        #[cfg(windows)]
        {
            Command::new("cmd")
                .args(["/C", "exit", "0"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn cmd exit 0")
        }
    }

    #[tokio::test]
    async fn kills_a_real_child() {
        let mut child = spawn_sleeper();
        let pid = child.id();

        let engine = ProcessKillEngine::new(permissive_policy());
        let outcome = engine.execute(&kill_action(pid)).await.unwrap();
        assert!(
            matches!(outcome, ActionOutcome::Executed { .. }),
            "expected Executed, got {outcome:?}"
        );

        let status = child.wait().expect("wait child");
        assert!(!status.success(), "child {pid} should have been killed");
    }

    #[tokio::test]
    async fn already_gone_when_target_already_exited() {
        let mut child = spawn_short_lived();
        let pid = child.id();
        child.wait().expect("wait short-lived");

        let engine = ProcessKillEngine::new(permissive_policy());
        let outcome = engine.execute(&kill_action(pid)).await.unwrap();
        assert!(
            matches!(outcome, ActionOutcome::AlreadyGone),
            "expected AlreadyGone, got {outcome:?}"
        );
    }

    #[tokio::test]
    async fn policy_denies_kill_on_default_config() {
        let engine = ProcessKillEngine::new(ResponsePolicy::default());
        let outcome = engine.execute(&kill_action(1)).await.unwrap();
        assert!(
            matches!(
                outcome,
                ActionOutcome::Suppressed { ref reason } if reason == "policy denied"
            ),
            "expected Suppressed/policy-denied, got {outcome:?}"
        );
    }

    #[test]
    fn name_is_process_kill() {
        let engine = ProcessKillEngine::new(ResponsePolicy::default());
        assert_eq!(engine.name(), "process-kill");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refuses_to_kill_pid_one() {
        let engine = ProcessKillEngine::new(permissive_policy());
        let outcome = engine.execute(&kill_action(1)).await.unwrap();
        assert!(
            matches!(
                outcome,
                ActionOutcome::Suppressed { ref reason } if reason.contains("forbidden")
            ),
            "expected forbidden-pid suppression, got {outcome:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refuses_to_kill_kthreadd() {
        let engine = ProcessKillEngine::new(permissive_policy());
        let outcome = engine.execute(&kill_action(2)).await.unwrap();
        assert!(matches!(
            outcome,
            ActionOutcome::Suppressed { ref reason } if reason.contains("forbidden")
        ));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn refuses_to_kill_windows_system_pid_four() {
        let engine = ProcessKillEngine::new(permissive_policy());
        let outcome = engine.execute(&kill_action(4)).await.unwrap();
        assert!(matches!(
            outcome,
            ActionOutcome::Suppressed { ref reason } if reason.contains("forbidden")
        ));
    }

    #[tokio::test]
    async fn refuses_to_kill_zero_pid_sentinel() {
        let engine = ProcessKillEngine::new(permissive_policy());
        let outcome = engine.execute(&kill_action(0)).await.unwrap();
        assert!(matches!(
            outcome,
            ActionOutcome::Suppressed { ref reason } if reason.contains("forbidden")
        ));
    }

    #[tokio::test]
    async fn refuses_to_kill_agent_self() {
        let engine = ProcessKillEngine::new(permissive_policy());
        let self_pid = std::process::id();
        let outcome = engine.execute(&kill_action(self_pid)).await.unwrap();
        assert!(matches!(
            outcome,
            ActionOutcome::Suppressed { ref reason } if reason.contains("forbidden")
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn spoofed_comm_kworker_or_sshd_does_not_grant_kill_immunity() {
        use std::io::{BufRead as _, BufReader};

        for spoof in ["kworker", "sshd"] {
            let mut child = Command::new("sh")
                .args([
                    "-c",
                    &format!("printf '%s' '{spoof}' > /proc/$$/comm; echo ready; read _"),
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn sh");
            let pid = child.id();
            let mut line = String::new();
            BufReader::new(child.stdout.as_mut().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line.trim(), "ready");
            assert_eq!(
                std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .unwrap()
                    .trim(),
                spoof
            );

            let engine = ProcessKillEngine::new(permissive_policy());
            let outcome = engine.execute(&kill_action(pid)).await.unwrap();
            assert!(
                matches!(outcome, ActionOutcome::Executed { .. }),
                "spoofed comm `{spoof}` must NOT grant SIGKILL immunity; got {outcome:?}"
            );
            let status = child.wait().unwrap();
            assert!(!status.success());
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn mismatched_start_ticks_or_inode_suppresses_kill_on_recycled_pid() {
        let mut child = spawn_sleeper();
        let pid = child.id();
        #[cfg(target_os = "linux")]
        let start_ticks = read_proc_stat(pid).expect("read sleeper stat").start_ticks;
        #[cfg(windows)]
        let start_ticks = win_kill::process_creation_ticks(pid).expect("read sleeper CreationTime");

        let engine = ProcessKillEngine::new(permissive_policy());
        let wrong_ticks = Action::kill_process_verified(
            pid,
            "ep-recycled",
            Some(start_ticks.wrapping_add(1)),
            None,
        );
        let outcome = engine.execute(&wrong_ticks).await.unwrap();
        assert!(
            matches!(
                outcome,
                ActionOutcome::Suppressed { ref reason } if reason.contains("starttime mismatch")
            ),
            "expected starttime mismatch suppression, got {outcome:?}"
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "recycled pid must still be alive"
        );

        let wrong_ino =
            Action::kill_process_verified(pid, "ep-ino", Some(start_ticks), Some((999, 999)));
        let outcome = engine.execute(&wrong_ino).await.unwrap();
        assert!(
            matches!(
                outcome,
                ActionOutcome::Suppressed { ref reason } if reason.contains("inode mismatch")
            ),
            "expected inode mismatch suppression, got {outcome:?}"
        );
        assert!(child.try_wait().unwrap().is_none());

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn parse_proc_stat_handles_parens_spaces_and_newlines_in_comm() {
        let tricky = "4242 (evil ) \n kworker) S 1 4242 4242 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 1 0 987654321 12345 100\n";
        let parsed = parse_proc_stat(tricky).expect("parse tricky comm");
        assert_eq!(parsed.flags, 4_194_304);
        assert_eq!(parsed.start_ticks, 987_654_321);
    }
}
