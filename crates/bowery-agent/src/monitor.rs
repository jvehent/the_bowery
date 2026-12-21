//! Operator-configurable monitoring rules — file-integrity watches and
//! process detections — validated once at startup from [`MonitorConfig`].
//!
//! The validated [`MonitorRules`] snapshot is shared (via `Arc`) with three
//! consumers: the file-monitor task (`inotify` on Linux,
//! `ReadDirectoryChangesW` on Windows, metadata poller on macOS), the analyzer
//! (process rules, layered onto the built-in detections), and the
//! `bowery_monitor_rules` SQL table (lists both so the operator can query
//! the effective config with `bowery exec sql`).

use std::path::PathBuf;

use bowery_analysis::RuleSeverity;
use bowery_events::{Event, FileOp};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::config::{FileRule, MonitorConfig, ProcessRule};

/// A validated file-watch rule (id resolved).
#[derive(Debug, Clone)]
pub struct FileRuleSpec {
    pub id: String,
    pub path: PathBuf,
    pub ops: Vec<FileOp>,
    pub severity: RuleSeverity,
}

/// A validated process-detection rule (id resolved; at least one matcher set).
#[derive(Debug, Clone)]
pub struct ProcessRuleSpec {
    pub id: String,
    pub exe_prefix: Option<String>,
    pub comm: Option<String>,
    pub arg_substr: Option<String>,
    pub severity: RuleSeverity,
}

/// Validated snapshot of the operator's monitoring config.
#[derive(Debug, Clone, Default)]
pub struct MonitorRules {
    file_rules: Vec<FileRuleSpec>,
    process_rules: Vec<ProcessRuleSpec>,
}

impl MonitorRules {
    /// Validate + resolve config rules. Rejects (returns a human-readable
    /// error) a process rule with NO matcher — it would fire on every exec —
    /// and a file rule whose path has no parent directory to watch.
    pub fn from_config(cfg: &MonitorConfig) -> Result<Self, String> {
        let mut file_rules = Vec::with_capacity(cfg.file_rules.len());
        for (i, r) in cfg.file_rules.iter().enumerate() {
            if r.path.parent().is_none() {
                return Err(format!(
                    "monitor.file_rules[{i}]: path {} has no parent directory to watch",
                    r.path.display()
                ));
            }
            if r.ops.is_empty() {
                return Err(format!(
                    "monitor.file_rules[{i}] ({}): `ops` is empty — nothing would alert",
                    resolve_file_id(r, i)
                ));
            }
            file_rules.push(FileRuleSpec {
                id: resolve_file_id(r, i),
                path: r.path.clone(),
                ops: r.ops.clone(),
                severity: r.severity,
            });
        }

        let mut process_rules = Vec::with_capacity(cfg.process_rules.len());
        for (i, r) in cfg.process_rules.iter().enumerate() {
            if r.exe_prefix.is_none() && r.comm.is_none() && r.arg_substr.is_none() {
                return Err(format!(
                    "monitor.process_rules[{i}]: no matcher set (exe_prefix/comm/arg_substr); \
                     an all-empty rule would match every process"
                ));
            }
            process_rules.push(ProcessRuleSpec {
                id: resolve_process_id(r, i),
                exe_prefix: r.exe_prefix.clone(),
                comm: r.comm.clone(),
                arg_substr: r.arg_substr.clone(),
                severity: r.severity,
            });
        }

        Ok(Self {
            file_rules,
            process_rules,
        })
    }

    pub fn file_rules(&self) -> &[FileRuleSpec] {
        &self.file_rules
    }

    pub fn process_rules(&self) -> &[ProcessRuleSpec] {
        &self.process_rules
    }

    pub fn is_empty(&self) -> bool {
        self.file_rules.is_empty() && self.process_rules.is_empty()
    }

    /// Construct internal file-integrity watch rules (`Modify`, `Attrib`,
    /// `Delete`, `Move`) for deployed honeytoken lure paths so the directory
    /// watcher detects `unlink`, `rename`, `chmod`, and out-of-band edits.
    #[must_use]
    pub fn for_honeytokens(lures: &[(String, PathBuf)]) -> Self {
        let ops = vec![FileOp::Modify, FileOp::Attrib, FileOp::Delete, FileOp::Move];
        let file_rules = lures
            .iter()
            .filter(|(_, path)| path.parent().is_some())
            .map(|(id, path)| FileRuleSpec {
                id: format!("honeytoken:{id}"),
                path: path.clone(),
                ops: ops.clone(),
                severity: RuleSeverity::High,
            })
            .collect();
        Self {
            file_rules,
            process_rules: Vec::new(),
        }
    }
}

fn resolve_file_id(r: &FileRule, i: usize) -> String {
    r.id.clone().unwrap_or_else(|| {
        r.path.file_name().map_or_else(
            || format!("file-rule-{}", i + 1),
            |n| n.to_string_lossy().into_owned(),
        )
    })
}

fn resolve_process_id(r: &ProcessRule, i: usize) -> String {
    if let Some(id) = &r.id {
        return id.clone();
    }
    if let Some(c) = &r.comm {
        return format!("comm={c}");
    }
    if let Some(p) = &r.exe_prefix {
        return format!("exe={p}");
    }
    if let Some(a) = &r.arg_substr {
        return format!("arg={a}");
    }
    format!("process-rule-{}", i + 1)
}

/// Stable lowercase label for a [`FileOp`] (matches the serde encoding), for
/// the `bowery_monitor_rules` SQL table and alert rationales.
pub fn file_op_label(op: FileOp) -> &'static str {
    match op {
        FileOp::Modify => "modify",
        FileOp::Attrib => "attrib",
        FileOp::Delete => "delete",
        FileOp::Move => "move",
        FileOp::Create => "create",
    }
}

/// Suspicion weight for a severity — mirrors `rule_hits_weight` in
/// `bowery_analysis::analyzer` so a file alert ranks the same as an exec
/// rule hit of equal severity.
pub fn severity_weight(sev: RuleSeverity) -> f32 {
    match sev {
        RuleSeverity::Info => 0.1,
        RuleSeverity::Low => 0.3,
        RuleSeverity::Medium => 0.6,
        RuleSeverity::High => 0.9,
    }
}

/// Stable lowercase label for a [`RuleSeverity`] (matches the serde encoding).
pub fn severity_label(sev: RuleSeverity) -> &'static str {
    match sev {
        RuleSeverity::Info => "info",
        RuleSeverity::Low => "low",
        RuleSeverity::Medium => "medium",
        RuleSeverity::High => "high",
    }
}

#[cfg(any(target_os = "linux", windows))]
fn file_name_of(path: &std::path::Path) -> Option<&std::ffi::OsStr> {
    path.file_name()
}

/// Spawn the OS-native file-integrity watcher. Returns `None` when there are
/// no file rules (nothing to watch) or when no target directory can be watched.
///
/// Each emitted [`Event::FileChange`] goes to `tx`, which the agent's
/// pipeline task consumes alongside the kernel event source.
pub fn spawn_file_monitor_task(
    rules: &MonitorRules,
    tx: mpsc::Sender<Event>,
    shutdown_rx: watch::Receiver<bool>,
) -> Option<JoinHandle<()>> {
    #[cfg(target_os = "linux")]
    {
        linux_inotify::spawn(rules, tx, shutdown_rx)
    }
    #[cfg(windows)]
    {
        windows_watcher::spawn(rules, tx, shutdown_rx)
    }
    #[cfg(all(not(target_os = "linux"), not(windows)))]
    {
        poll_watcher::spawn(rules, tx, shutdown_rx)
    }
}

// ---------------------------------------------------------------------------
// Linux backend: inotify + AsyncFd
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_inotify {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::time::SystemTime;

    use bowery_events::{Event, FileChange, FileOp};
    use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify, WatchDescriptor};
    use tokio::io::unix::AsyncFd;
    use tokio::sync::{mpsc, watch};
    use tokio::task::JoinHandle;
    use tracing::{debug, info, warn};

    use super::{FileRuleSpec, MonitorRules, file_name_of};

    fn watch_mask() -> AddWatchFlags {
        AddWatchFlags::IN_CLOSE_WRITE
            | AddWatchFlags::IN_ATTRIB
            | AddWatchFlags::IN_MOVED_TO
            | AddWatchFlags::IN_MOVED_FROM
            | AddWatchFlags::IN_CREATE
            | AddWatchFlags::IN_DELETE
    }

    fn classify(mask: AddWatchFlags) -> Option<FileOp> {
        if mask.contains(AddWatchFlags::IN_CLOSE_WRITE) {
            Some(FileOp::Modify)
        } else if mask.contains(AddWatchFlags::IN_ATTRIB) {
            Some(FileOp::Attrib)
        } else if mask.contains(AddWatchFlags::IN_DELETE) {
            Some(FileOp::Delete)
        } else if mask.contains(AddWatchFlags::IN_MOVED_TO)
            || mask.contains(AddWatchFlags::IN_MOVED_FROM)
        {
            Some(FileOp::Move)
        } else if mask.contains(AddWatchFlags::IN_CREATE) {
            Some(FileOp::Create)
        } else {
            None
        }
    }

    fn matches_rule(rule: &FileRuleSpec, name: &OsString, op: FileOp) -> bool {
        rule.ops.contains(&op) && file_name_of(&rule.path).is_some_and(|n| n == name.as_os_str())
    }

    #[derive(Debug)]
    struct InotifyFd(Inotify);

    impl std::os::fd::AsRawFd for InotifyFd {
        fn as_raw_fd(&self) -> std::os::fd::RawFd {
            use std::os::fd::AsFd;
            self.0.as_fd().as_raw_fd()
        }
    }

    #[allow(unsafe_code)]
    fn register_inotify_fd(inotify: Inotify) -> std::io::Result<AsyncFd<InotifyFd>> {
        // SAFETY: `InotifyFd` owns `Inotify`'s `OwnedFd` for the lifetime of
        // `AsyncFd` and `as_raw_fd()` stably returns that descriptor.
        unsafe { AsyncFd::register(InotifyFd(inotify)) }.map_err(std::io::Error::from)
    }

    pub(super) fn spawn(
        rules: &MonitorRules,
        tx: mpsc::Sender<Event>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Option<JoinHandle<()>> {
        if rules.file_rules().is_empty() {
            return None;
        }

        let inotify = match Inotify::init(InitFlags::IN_NONBLOCK | InitFlags::IN_CLOEXEC) {
            Ok(i) => i,
            Err(e) => {
                warn!(error = %e, "inotify init failed; file monitoring disabled");
                return None;
            }
        };

        let mut by_wd: HashMap<WatchDescriptor, Vec<FileRuleSpec>> = HashMap::new();
        let mut dir_wds: HashMap<PathBuf, WatchDescriptor> = HashMap::new();

        for rule in rules.file_rules() {
            let Some(dir) = rule.path.parent() else {
                warn!(rule = %rule.id, path = %rule.path.display(), "file rule has no parent dir; skipping");
                continue;
            };
            let wd = if let Some(wd) = dir_wds.get(dir) {
                *wd
            } else {
                match inotify.add_watch(dir, watch_mask()) {
                    Ok(wd) => {
                        dir_wds.insert(dir.to_path_buf(), wd);
                        wd
                    }
                    Err(e) => {
                        warn!(
                            rule = %rule.id, dir = %dir.display(), error = %e,
                            "cannot watch directory; this file rule is inactive"
                        );
                        continue;
                    }
                }
            };
            by_wd.entry(wd).or_default().push(rule.clone());
        }

        if by_wd.is_empty() {
            warn!("no watchable file rules; file monitoring disabled");
            return None;
        }

        info!(
            rules = rules.file_rules().len(),
            dirs = dir_wds.len(),
            "file monitor watching (inotify)"
        );

        Some(tokio::spawn(async move {
            let async_fd = match register_inotify_fd(inotify) {
                Ok(fd) => fd,
                Err(e) => {
                    warn!(error = %e, "inotify AsyncFd registration failed; file monitoring disabled");
                    return;
                }
            };
            loop {
                tokio::select! {
                    readable = async_fd.readable() => {
                        let mut guard = match readable {
                            Ok(g) => g,
                            Err(e) => {
                                warn!(error = %e, "inotify readability wait failed; stopping file monitor");
                                return;
                            }
                        };
                        let events = match guard.get_inner().0.read_events() {
                            Ok(evs) => { guard.clear_ready(); evs }
                            Err(nix::errno::Errno::EAGAIN) => { guard.clear_ready(); continue }
                            Err(e) => {
                                warn!(error = %e, "inotify read failed; stopping file monitor");
                                return;
                            }
                        };
                        for ev in events {
                            let Some(rules_for_wd) = by_wd.get(&ev.wd) else { continue };
                            let Some(op) = classify(ev.mask) else { continue };
                            let Some(name) = ev.name.as_ref() else { continue };
                            for rule in rules_for_wd {
                                if !matches_rule(rule, name, op) {
                                    continue;
                                }
                                debug!(rule = %rule.id, path = %rule.path.display(), ?op, "file change matched");
                                let change = Event::FileChange(FileChange {
                                    path: rule.path.clone(),
                                    op,
                                    ts: SystemTime::now(),
                                });
                                if tx.send(change).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    _ = shutdown_rx.changed() => return,
                }
            }
        }))
    }
}

// ---------------------------------------------------------------------------
// Windows backend: ReadDirectoryChangesW + CancelIoEx
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_watcher {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::SystemTime;

    use bowery_events::{Event, FileChange, FileOp};
    use tokio::sync::{mpsc, oneshot, watch};
    use tokio::task::JoinHandle;
    use tracing::{debug, info, warn};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_IO_PENDING, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
        FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_ATTRIBUTES,
        FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SECURITY,
        FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_INFORMATION, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING, ReadDirectoryChangesW,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent};

    use super::{FileRuleSpec, MonitorRules, file_name_of};

    const NOTIFY_FILTER: u32 = FILE_NOTIFY_CHANGE_FILE_NAME
        | FILE_NOTIFY_CHANGE_LAST_WRITE
        | FILE_NOTIFY_CHANGE_ATTRIBUTES
        | FILE_NOTIFY_CHANGE_SIZE
        | FILE_NOTIFY_CHANGE_SECURITY;

    struct ArmedWatch {
        dir_handle: usize,
        event_handle: usize,
        buf_addr: usize,
        ov_addr: usize,
        rules: Vec<FileRuleSpec>,
    }

    fn open_and_arm_watch_dir(dir: &Path, rules: Vec<FileRuleSpec>) -> std::io::Result<ArmedWatch> {
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED`
        // opens an asynchronous directory watch handle.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: Creates an unnamed manual-reset event object.
        let ev = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if ev.is_null() {
            let err = std::io::Error::last_os_error();
            // SAFETY: Closing `h` on setup failure.
            unsafe {
                CloseHandle(h);
            }
            return Err(err);
        }

        let buf_ptr = Box::into_raw(Box::new([0u64; 1024]));
        let ov_ptr = Box::into_raw(Box::new(OVERLAPPED {
            hEvent: ev,
            ..OVERLAPPED::default()
        }));
        // Issue the first `ReadDirectoryChangesW` IRP synchronously BEFORE returning so NTFS
        // attaches its kernel change notification buffer before `Agent::start` returns.
        // SAFETY: `buf_ptr` and `ov_ptr` are heap-pinned (`Box::into_raw`) and live until after
        // `CancelIoEx` + `GetOverlappedResult` completes on the dedicated watcher thread.
        let ok = unsafe {
            ReadDirectoryChangesW(
                h,
                buf_ptr.cast::<c_void>(),
                8192,
                0,
                NOTIFY_FILTER,
                ptr::null_mut(),
                ov_ptr,
                None,
            )
        };
        // SAFETY: Reading thread-local Win32 error immediately after `ReadDirectoryChangesW`.
        if ok == 0 && unsafe { GetLastError() } != ERROR_IO_PENDING {
            let err = std::io::Error::last_os_error();
            // SAFETY: No pending IRP exists when `ReadDirectoryChangesW` failed synchronously.
            unsafe {
                drop(Box::from_raw(ov_ptr));
                drop(Box::from_raw(buf_ptr));
                CloseHandle(ev);
                CloseHandle(h);
            }
            return Err(err);
        }

        Ok(ArmedWatch {
            dir_handle: h as usize,
            event_handle: ev as usize,
            buf_addr: buf_ptr as usize,
            ov_addr: ov_ptr as usize,
            rules,
        })
    }

    fn classify_action(action: u32) -> Option<FileOp> {
        match action {
            FILE_ACTION_ADDED => Some(FileOp::Create),
            FILE_ACTION_REMOVED => Some(FileOp::Delete),
            FILE_ACTION_MODIFIED => Some(FileOp::Modify),
            FILE_ACTION_RENAMED_OLD_NAME | FILE_ACTION_RENAMED_NEW_NAME => Some(FileOp::Move),
            _ => None,
        }
    }

    fn matches_win_rule(rule: &FileRuleSpec, changed_name: &str, op: FileOp) -> Option<FileOp> {
        let target = file_name_of(&rule.path)?.to_str()?;
        if !target.eq_ignore_ascii_case(changed_name) {
            return None;
        }
        if rule.ops.contains(&op) {
            return Some(op);
        }
        // Win32 delivers attribute/ACL changes under `FILE_ACTION_MODIFIED`.
        if op == FileOp::Modify && rule.ops.contains(&FileOp::Attrib) {
            return Some(FileOp::Attrib);
        }
        None
    }

    fn parse_notify_records(buf: &[u64], bytes_returned: usize) -> Vec<(u32, String)> {
        let mut out = Vec::new();
        let total_bytes = bytes_returned.min(buf.len() * 8);
        let base_u32 = buf.as_ptr().cast::<u32>();
        let base_u16 = buf.as_ptr().cast::<u16>();
        let hdr_size = std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
        let mut offset = 0usize;

        while offset + hdr_size <= total_bytes {
            // SAFETY: `offset` is 4-byte aligned (guaranteed by `NextEntryOffset` contract on `Vec<u64>`)
            // and `offset + hdr_size <= total_bytes`.
            let info = unsafe { &*(base_u32.add(offset / 4).cast::<FILE_NOTIFY_INFORMATION>()) };
            let name_bytes = info.FileNameLength as usize;
            let name_start = offset + hdr_size;
            if name_start + name_bytes <= total_bytes && name_bytes >= 2 {
                let u16_len = name_bytes / 2;
                // SAFETY: `FileName` lies at 2-byte aligned offset `offset + 12` within `buf`.
                let slice =
                    unsafe { std::slice::from_raw_parts(base_u16.add(name_start / 2), u16_len) };
                out.push((info.Action, String::from_utf16_lossy(slice)));
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            let next = info.NextEntryOffset as usize;
            if !next.is_multiple_of(4) || offset.saturating_add(next) <= offset {
                break;
            }
            offset += next;
        }
        out
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn spawn(
        rules: &MonitorRules,
        tx: mpsc::Sender<Event>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Option<JoinHandle<()>> {
        if rules.file_rules().is_empty() {
            return None;
        }

        let mut by_dir: HashMap<PathBuf, Vec<FileRuleSpec>> = HashMap::new();
        for rule in rules.file_rules() {
            let Some(dir) = rule.path.parent() else {
                warn!(rule = %rule.id, path = %rule.path.display(), "file rule has no parent dir; skipping");
                continue;
            };
            by_dir
                .entry(dir.to_path_buf())
                .or_default()
                .push(rule.clone());
        }

        let mut opened: Vec<ArmedWatch> = Vec::new();
        for (dir, dir_rules) in by_dir {
            match open_and_arm_watch_dir(&dir, dir_rules) {
                Ok(armed) => opened.push(armed),
                Err(e) => {
                    warn!(
                        dir = %dir.display(),
                        error = %e,
                        "cannot arm directory for ReadDirectoryChangesW; rules in this directory are inactive"
                    );
                }
            }
        }

        if opened.is_empty() {
            warn!("no watchable file rules; file monitoring disabled");
            return None;
        }

        info!(
            rules = rules.file_rules().len(),
            dirs = opened.len(),
            "file monitor watching (ReadDirectoryChangesW)"
        );

        let stopping = Arc::new(AtomicBool::new(false));
        let mut handle_addrs = Vec::with_capacity(opened.len());
        let mut done_rxs = Vec::with_capacity(opened.len());

        for armed in opened {
            let h_addr = armed.dir_handle;
            let ev_addr = armed.event_handle;
            let buf_addr = armed.buf_addr;
            let ov_addr = armed.ov_addr;
            let dir_rules = armed.rules;

            handle_addrs.push(h_addr);
            let (done_tx, done_rx) = oneshot::channel::<()>();
            done_rxs.push(done_rx);
            let tx_dir = tx.clone();
            let stop_flag = stopping.clone();

            let spawn_res = std::thread::Builder::new()
                .name("bowery-win-filemon".into())
                .spawn(move || {
                    let h = h_addr as HANDLE;
                    let ev = ev_addr as HANDLE;
                    let buf_ptr = buf_addr as *mut [u64; 1024];
                    let ov_ptr = ov_addr as *mut OVERLAPPED;
                    'watch_loop: loop {
                        let mut returned: u32 = 0;
                        // Wait for the already-armed overlapped `ReadDirectoryChangesW` IRP.
                        // SAFETY: `h` and `ov_ptr` are valid and live until loop exit.
                        let ok = unsafe { GetOverlappedResult(h, ov_ptr, &raw mut returned, 1) };
                        if ok == 0 || stop_flag.load(Ordering::Relaxed) {
                            break;
                        }
                        if returned > 0 {
                            // SAFETY: The IRP just completed, so the kernel is not writing `buf_ptr`.
                            let records =
                                parse_notify_records(unsafe { &*buf_ptr }, returned as usize);
                            for (action, name) in records {
                                let Some(raw_op) = classify_action(action) else {
                                    continue;
                                };
                                for rule in &dir_rules {
                                    let Some(matched_op) = matches_win_rule(rule, &name, raw_op)
                                    else {
                                        continue;
                                    };
                                    debug!(
                                        rule = %rule.id,
                                        path = %rule.path.display(),
                                        op = ?matched_op,
                                        "file change matched"
                                    );
                                    let change = Event::FileChange(FileChange {
                                        path: rule.path.clone(),
                                        op: matched_op,
                                        ts: SystemTime::now(),
                                    });
                                    if tx_dir.blocking_send(change).is_err() {
                                        break 'watch_loop;
                                    }
                                }
                            }
                        }
                        if stop_flag.load(Ordering::Relaxed) {
                            break;
                        }
                        // Reset manual event and re-arm the next overlapped IRP immediately.
                        // SAFETY: `ev`, `buf_ptr`, and `ov_ptr` are valid and exclusively owned here.
                        unsafe {
                            ResetEvent(ev);
                            *ov_ptr = OVERLAPPED {
                                hEvent: ev,
                                ..OVERLAPPED::default()
                            };
                            let rearmed = ReadDirectoryChangesW(
                                h,
                                buf_ptr.cast::<c_void>(),
                                8192,
                                0,
                                NOTIFY_FILTER,
                                ptr::null_mut(),
                                ov_ptr,
                                None,
                            );
                            if rearmed == 0 && GetLastError() != ERROR_IO_PENDING {
                                break;
                            }
                        }
                    }
                    // Ensure no in-flight IRP still references `buf_ptr` / `ov_ptr` before freeing!
                    let mut dummy: u32 = 0;
                    // SAFETY: Cancels any pending IRP on `h`, drains completion, then frees heap buffers and closes handles.
                    unsafe {
                        CancelIoEx(h, ptr::null());
                        let _ = GetOverlappedResult(h, ov_ptr, &raw mut dummy, 1);
                        drop(Box::from_raw(ov_ptr));
                        drop(Box::from_raw(buf_ptr));
                        CloseHandle(ev);
                        CloseHandle(h);
                    }
                    let _ = done_tx.send(());
                });

            if spawn_res.is_err() {
                let mut dummy: u32 = 0;
                // SAFETY: Thread failed to start; cancel armed IRP, drain completion, and free resources.
                unsafe {
                    let h = h_addr as HANDLE;
                    let ov_ptr = ov_addr as *mut OVERLAPPED;
                    CancelIoEx(h, ptr::null());
                    let _ = GetOverlappedResult(h, ov_ptr, &raw mut dummy, 1);
                    drop(Box::from_raw(ov_ptr));
                    drop(Box::from_raw(buf_addr as *mut [u64; 1024]));
                    CloseHandle(ev_addr as HANDLE);
                    CloseHandle(h);
                }
            }
        }

        drop(tx);
        Some(tokio::spawn(async move {
            let _ = shutdown_rx.changed().await;
            stopping.store(true, Ordering::Relaxed);
            for &h_addr in &handle_addrs {
                // SAFETY: Cancels any in-flight `ReadDirectoryChangesW` on `h_addr`.
                unsafe {
                    CancelIoEx(h_addr as HANDLE, ptr::null());
                }
            }
            for rx in done_rxs {
                let _ = rx.await;
            }
        }))
    }
}

// ---------------------------------------------------------------------------
// macOS / non-Linux Unix fallback: lightweight metadata poller
// ---------------------------------------------------------------------------

#[cfg(all(not(target_os = "linux"), not(windows)))]
mod poll_watcher {
    use std::collections::HashMap;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime};

    use bowery_events::{Event, FileChange, FileOp};
    use tokio::sync::{mpsc, watch};
    use tokio::task::JoinHandle;
    use tracing::info;

    use super::{FileRuleSpec, MonitorRules};

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct FileSnap {
        dev_ino: Option<(u64, u64)>,
        len: u64,
        mtime: Option<SystemTime>,
        mode: u32,
    }

    fn snapshot_path(path: &std::path::Path) -> Option<FileSnap> {
        let md = fs::symlink_metadata(path).ok()?;
        let mode = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                md.permissions().mode()
            }
            #[cfg(not(unix))]
            {
                u32::from(md.permissions().readonly())
            }
        };
        Some(FileSnap {
            dev_ino: bowery_platform::file_identity_for_path(path),
            len: md.len(),
            mtime: md.modified().ok(),
            mode,
        })
    }

    pub(super) fn spawn(
        rules: &MonitorRules,
        tx: mpsc::Sender<Event>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Option<JoinHandle<()>> {
        if rules.file_rules().is_empty() {
            return None;
        }
        let tracked: Vec<FileRuleSpec> = rules
            .file_rules()
            .iter()
            .filter(|r| r.path.parent().is_some_and(std::path::Path::is_dir))
            .cloned()
            .collect();
        if tracked.is_empty() {
            return None;
        }

        info!(
            rules = tracked.len(),
            "file monitor watching (metadata poll)"
        );

        let mut prev: HashMap<PathBuf, Option<FileSnap>> = tracked
            .iter()
            .map(|r| (r.path.clone(), snapshot_path(&r.path)))
            .collect();

        Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(200));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        for rule in &tracked {
                            let cur = snapshot_path(&rule.path);
                            let old = prev.get(&rule.path).copied().flatten();
                            let detected_op = match (old, cur) {
                                (None, Some(_)) => Some(FileOp::Create),
                                (Some(_), None) => Some(FileOp::Delete),
                                (Some(a), Some(b)) if a != b => {
                                    if a.dev_ino != b.dev_ino && rule.ops.contains(&FileOp::Move) {
                                        Some(FileOp::Move)
                                    } else if a.mode != b.mode && a.mtime == b.mtime && a.len == b.len {
                                        Some(FileOp::Attrib)
                                    } else {
                                        Some(FileOp::Modify)
                                    }
                                }
                                _ => None,
                            };
                            prev.insert(rule.path.clone(), cur);
                            if let Some(op) = detected_op
                                && rule.ops.contains(&op)
                            {
                                let change = Event::FileChange(FileChange {
                                    path: rule.path.clone(),
                                    op,
                                    ts: SystemTime::now(),
                                });
                                if tx.send(change).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    _ = shutdown_rx.changed() => return,
                }
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MonitorConfig;

    #[test]
    fn rejects_process_rule_with_no_matcher() {
        let cfg: MonitorConfig = toml::from_str(
            r#"
            [[process_rules]]
            severity = "high"
            "#,
        )
        .unwrap();
        let err = MonitorRules::from_config(&cfg).unwrap_err();
        assert!(err.contains("no matcher"), "{err}");
    }

    #[test]
    fn resolves_ids_and_defaults() {
        let cfg: MonitorConfig = toml::from_str(
            r#"
            [[file_rules]]
            path = "/etc/sudoers"

            [[process_rules]]
            comm = "nc"
            "#,
        )
        .unwrap();
        let rules = MonitorRules::from_config(&cfg).unwrap();
        assert_eq!(rules.file_rules()[0].id, "sudoers");
        // default ops = modify/attrib/delete/move; default severity high
        assert_eq!(rules.file_rules()[0].ops.len(), 4);
        assert_eq!(rules.file_rules()[0].severity, RuleSeverity::High);
        assert_eq!(rules.process_rules()[0].id, "comm=nc");
    }
}
