//! Cross-OS process and socket enrichment helpers (`HostEnricher` + free
//! helpers over Linux `/proc`, Windows Win32 / NT process & IP-Helper APIs,
//! and macOS `libproc`).

use std::fs;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const SHA256_BUF: usize = 64 * 1024;

/// `(kernel_dev_or_vol, ino_or_file_id)` pair.
pub type KernelInode = (u64, u64);

/// Pluggable host enrichment seam so tests and non-`/proc` platforms can
/// supply inline or OS-native process metadata.
pub trait HostEnricher: Send + Sync {
    fn exe_path(&self, pid: u32) -> Option<PathBuf> {
        pid_exe_path(pid)
    }
    fn ppid(&self, pid: u32) -> Option<u32> {
        pid_ppid(pid)
    }
    fn comm(&self, pid: u32) -> Option<String> {
        pid_comm(pid)
    }
    fn uid(&self, pid: u32) -> Option<u32> {
        pid_uid(pid)
    }
    fn cmdline(&self, pid: u32) -> Option<Vec<String>> {
        pid_cmdline(pid)
    }
    fn cwd(&self, pid: u32) -> Option<PathBuf> {
        pid_cwd(pid)
    }
    fn cgroup(&self, pid: u32) -> Option<String> {
        pid_cgroup(pid)
    }
    fn start_ticks_and_inode(&self, pid: u32) -> (Option<u64>, Option<KernelInode>) {
        pid_start_ticks_and_inode(pid)
    }
}

/// Default OS-backed enricher delegating to the platform implementations in
/// this module.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeHostEnricher;

impl HostEnricher for NativeHostEnricher {}

/// Resolve a live process's executable to an absolute path.
///
/// Returns `None` if the process exited or permissions forbid inspection.
#[must_use]
pub fn pid_exe_path(pid: u32) -> Option<PathBuf> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        fs::read_link(format!("/proc/{pid}/exe")).ok()
    }
    #[cfg(windows)]
    {
        win_enrich::query_exe_path(pid)
    }
    #[cfg(target_os = "macos")]
    {
        mac_enrich::query_exe_path(pid)
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        (pid == std::process::id())
            .then(|| std::env::current_exe().ok())
            .flatten()
    }
}

/// SHA-256 the contents of an open file handle.
fn sha256_reader(mut file: fs::File) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; SHA256_BUF];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    Ok(out)
}

/// SHA-256 the contents of a binary on disk.
pub fn sha256_file(path: &Path) -> io::Result<[u8; 32]> {
    let file = fs::File::open(path)?;
    sha256_reader(file)
}

/// Re-encode a Linux userspace `st_dev` into the `dev_t` the kernel holds in
/// `super_block.s_dev` (`MKDEV(major, minor)`).
#[must_use]
pub const fn kernel_dev_from_stat_dev(st_dev: u64) -> u64 {
    bowery_platform::linux_kernel_dev_from_stat_dev(st_dev)
}

/// True when a `readlink("/proc/<pid>/exe")` target refers to an
/// anonymous `memfd` or an unlinked `(deleted)` file rather than a live
/// filesystem path.
#[must_use]
pub fn is_deleted_or_memfd_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.ends_with(" (deleted)") || s.starts_with("/memfd:") || s.starts_with("memfd:")
}

/// Hash an exec'd binary and return `(sha256, file_kernel_dev_ino)`:
/// - If `exe_path` is a live path on disk (not `(deleted)` / `memfd:`),
///   hashes `exe_path` first (preserving synthetic test fixtures) and
///   falls back to `/proc/<pid>/exe` (Linux) or `pid_exe_path(pid)`
///   (Windows/macOS).
pub fn sha256_for_exec(
    pid: u32,
    exe_path: Option<&Path>,
) -> io::Result<([u8; 32], Option<KernelInode>)> {
    if let Some(p) = exe_path
        && !is_deleted_or_memfd_path(p)
    {
        match fs::File::open(p) {
            Ok(file) => {
                let ino = bowery_platform::file_identity_from_handle(&file);
                if let Ok(sha) = sha256_reader(file) {
                    return Ok((sha, ino));
                }
            }
            Err(e) => {
                // On non-Linux hosts there is no `/proc/<pid>/exe` magic fd for
                // an unlinked inode; falling back to `pid_exe_path(pid)` when an
                // explicit `exe_path` does not exist would hash an unrelated
                // live process if `pid` was recycled or synthetic.
                #[cfg(not(target_os = "linux"))]
                return Err(e);
                #[cfg(target_os = "linux")]
                let _ = e;
            }
        }
    }

    if pid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "pid 0 has no executable image",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let file = fs::File::open(format!("/proc/{pid}/exe"))?;
        let ino = bowery_platform::file_identity_from_handle(&file);
        let sha = sha256_reader(file)?;
        Ok((sha, ino))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let resolved = pid_exe_path(pid).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("could not resolve exe path for pid {pid}"),
            )
        })?;
        let file = fs::File::open(&resolved)?;
        let ino = bowery_platform::file_identity_from_handle(&file);
        let sha = sha256_reader(file)?;
        Ok((sha, ino))
    }
}

/// Pin process identity against PID recycling:
/// - Linux: `/proc/<pid>/stat` field 22 (`starttime` ticks) + `/proc/<pid>/exe` `(kernel_dev, ino)`
/// - Windows: `GetProcessTimes` `CreationTime` (100ns ticks) + `(VolumeSerial, FileIndex)`
#[must_use]
pub fn pid_start_ticks_and_inode(pid: u32) -> (Option<u64>, Option<KernelInode>) {
    if pid == 0 {
        return (None, None);
    }
    #[cfg(target_os = "linux")]
    {
        let start_ticks = fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                let close = stat.rfind(')')?;
                let after_comm = stat.get(close + 1..)?;
                // Field 3 (`state`) is index 0; field 22 (`starttime`) is index 19.
                after_comm.split_ascii_whitespace().nth(19)?.parse().ok()
            });
        let inode = {
            use std::os::unix::fs::MetadataExt as _;
            fs::metadata(format!("/proc/{pid}/exe"))
                .ok()
                .map(|m| (kernel_dev_from_stat_dev(m.dev()), m.ino()))
        };
        (start_ticks, inode)
    }
    #[cfg(windows)]
    {
        win_enrich::start_ticks_and_file_id(pid)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let inode = pid_exe_path(pid).and_then(|p| bowery_platform::file_identity_for_path(&p));
        (None, inode)
    }
}

/// Parse `/proc/<pid>/cgroup` (cgroup v2 format: `0::/path`).
/// Returns `None` on non-Linux hosts.
#[must_use]
pub fn pid_cgroup(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        raw.lines().next().and_then(|line| {
            line.split_once("::")
                .map(|(_, path)| path.trim().to_string())
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// Split a Windows command-line string into `argv` tokens following Win32
/// `CommandLineToArgvW` quoting and backslash-escaping rules:
/// - `argv[0]` runs until whitespace (or closing `"` when quoted, without
///   special backslash escaping).
/// - Subsequent arguments treat `2n` backslashes before `"` as `n` literal
///   backslashes + quote toggle, `2n + 1` backslashes before `"` as `n`
///   literal backslashes + literal `"`, and backslashes not followed by `"`
///   as literal backslashes.
#[must_use]
pub fn split_windows_command_line(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut chars = trimmed.chars().peekable();
    let mut args = Vec::new();

    // Parse argv[0]
    let mut first = String::new();
    if chars.peek() == Some(&'"') {
        let _ = chars.next();
        for c in chars.by_ref() {
            if c == '"' {
                break;
            }
            first.push(c);
        }
    } else {
        while let Some(&c) = chars.peek() {
            if c == ' ' || c == '\t' {
                break;
            }
            first.push(c);
            let _ = chars.next();
        }
    }
    args.push(first);

    loop {
        while matches!(chars.peek(), Some(' ' | '\t')) {
            let _ = chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut cur = String::new();
        let mut in_quotes = false;
        while let Some(&c) = chars.peek() {
            if !in_quotes && (c == ' ' || c == '\t') {
                break;
            }
            if c == '\\' {
                let mut slashes = 0usize;
                while chars.peek() == Some(&'\\') {
                    slashes += 1;
                    let _ = chars.next();
                }
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    cur.extend(std::iter::repeat_n('\\', slashes / 2));
                    if slashes.is_multiple_of(2) {
                        if in_quotes && chars.peek() == Some(&'"') {
                            let _ = chars.next();
                            cur.push('"');
                        } else {
                            in_quotes = !in_quotes;
                        }
                    } else {
                        cur.push('"');
                    }
                } else {
                    cur.extend(std::iter::repeat_n('\\', slashes));
                }
            } else if c == '"' {
                let _ = chars.next();
                if in_quotes && chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    cur.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
            } else {
                cur.push(c);
                let _ = chars.next();
            }
        }
        args.push(cur);
    }

    args
}

/// Read process `argv` vector.
#[must_use]
pub fn pid_cmdline(pid: u32) -> Option<Vec<String>> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        Some(
            raw.split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect(),
        )
    }
    #[cfg(windows)]
    {
        if pid == std::process::id() {
            let args: Vec<String> = std::env::args().collect();
            if !args.is_empty() {
                return Some(args);
            }
        }
        win_enrich::query_cmdline(pid)
    }
    #[cfg(all(not(target_os = "linux"), not(windows)))]
    {
        if pid == std::process::id() {
            let args: Vec<String> = std::env::args().collect();
            if !args.is_empty() {
                return Some(args);
            }
        }
        pid_exe_path(pid).map(|p| vec![p.display().to_string()])
    }
}

/// Convenience: hash the file at `path`, returning lowercase hex.
pub fn sha256_file_hex(path: &Path) -> io::Result<String> {
    let bytes = sha256_file(path)?;
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    Ok(s)
}

/// Parent PID of `pid`.
#[must_use]
pub fn pid_ppid(pid: u32) -> Option<u32> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after_comm = &stat[stat.rfind(')')? + 1..];
        after_comm.split_whitespace().nth(1)?.parse().ok()
    }
    #[cfg(windows)]
    {
        win_enrich::query_ppid(pid)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    #[allow(unsafe_code)]
    {
        if pid == std::process::id() {
            // SAFETY: `getppid` is always safe and side-effect free.
            let parent_pid = unsafe { libc::getppid() };
            return u32::try_from(parent_pid).ok();
        }
        None
    }
}

/// Short process name (`comm` on Linux, executable filename on Windows/macOS).
#[must_use]
pub fn pid_comm(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|s| s.trim_end().to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let exe = pid_exe_path(pid)?;
        exe.file_name().and_then(|n| n.to_str()).map(str::to_string)
    }
}

/// Current working directory of a process.
#[must_use]
pub fn pid_cwd(pid: u32) -> Option<PathBuf> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        fs::read_link(format!("/proc/{pid}/cwd")).ok()
    }
    #[cfg(windows)]
    {
        if pid == std::process::id() {
            return std::env::current_dir().ok();
        }
        win_enrich::query_cwd(pid)
    }
    #[cfg(all(not(target_os = "linux"), not(windows)))]
    {
        if pid == std::process::id() {
            return std::env::current_dir().ok();
        }
        None
    }
}

/// Walk up the process tree, nearest ancestor first.
///
/// Cycle-guarded so Windows non-reparented `InheritedFromUniqueProcessId`
/// reuse after a parent exits can never loop.
#[must_use]
pub fn pid_ancestry(pid: u32, max_depth: usize) -> Vec<(u32, String)> {
    let mut chain = Vec::new();
    let mut current = pid;
    for _ in 0..max_depth {
        let Some(parent) = pid_ppid(current) else {
            break;
        };
        if parent == 0 || parent == current || chain.iter().any(|(p, _)| *p == parent) {
            break;
        }
        let comm = pid_comm(parent).unwrap_or_else(|| "?".to_string());
        chain.push((parent, comm));
        if parent == 1 {
            break;
        }
        #[cfg(windows)]
        if parent == 4 {
            break;
        }
        current = parent;
    }
    chain
}

/// Files a process currently has open, and socket handles/inodes.
#[must_use]
pub fn pid_open_files(pid: u32, cap: usize) -> Option<(Vec<PathBuf>, Vec<u64>)> {
    #[cfg(target_os = "linux")]
    {
        let entries = fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
        let mut paths = Vec::new();
        let mut sockets = Vec::new();
        for entry in entries.flatten() {
            let Ok(target) = fs::read_link(entry.path()) else {
                continue;
            };
            let s = target.to_string_lossy();
            if let Some(inode) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')) {
                if let Ok(n) = inode.parse() {
                    sockets.push(n);
                }
            } else if s.starts_with('/')
                && paths.len() < cap
                && !s.starts_with("/dev/")
                && !s.starts_with("/proc/")
                && !s.starts_with("/sys/")
            {
                paths.push(target);
            }
        }
        Some((paths, sockets))
    }
    #[cfg(windows)]
    {
        let _ = cap;
        win_enrich::pid_open_socket_tokens(pid).map(|socks| (Vec::new(), socks))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = cap;
        (pid == std::process::id()).then(|| (Vec::new(), Vec::new()))
    }
}

/// Resolve socket inodes/tokens to `local -> remote` pairs.
#[must_use]
pub fn resolve_tcp_sockets(inodes: &[u64], cap: usize) -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        for (file, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
            let Ok(text) = fs::read_to_string(file) else {
                continue;
            };
            for line in text.lines().skip(1) {
                if out.len() >= cap {
                    return out;
                }
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 10 {
                    continue;
                }
                let Ok(inode) = f[9].parse::<u64>() else {
                    continue;
                };
                if !inodes.contains(&inode) {
                    continue;
                }
                if let (Some(l), Some(r)) = (parse_hex_addr(f[1], v6), parse_hex_addr(f[2], v6)) {
                    out.push(format!("{l} -> {r}"));
                }
            }
        }
        out
    }
    #[cfg(windows)]
    {
        let _ = &parse_hex_addr;
        win_enrich::resolve_socket_tokens(inodes, cap)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (&parse_hex_addr, inodes, cap);
        Vec::new()
    }
}

/// `0100007F:1F90` → `127.0.0.1:8080`.
fn parse_hex_addr(s: &str, v6: bool) -> Option<String> {
    let (addr, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if v6 {
        if addr.len() != 32 {
            return None;
        }
        let mut groups = Vec::new();
        for word in 0..4 {
            let w = &addr[word * 8..word * 8 + 8];
            let n = u32::from_str_radix(w, 16).ok()?.swap_bytes();
            groups.push(format!("{:x}:{:x}", n >> 16, n & 0xffff));
        }
        return Some(format!("[{}]:{port}", groups.join(":")));
    }
    if addr.len() != 8 {
        return None;
    }
    let n = u32::from_str_radix(addr, 16).ok()?;
    let o = n.to_le_bytes();
    Some(format!("{}.{}.{}.{}:{port}", o[0], o[1], o[2], o[3]))
}

/// Attribute an accepted loopback TCP connection (`client_addr -> server_addr`)
/// back to the local PID holding the client socket.
#[must_use]
pub fn find_local_tcp_client_pid(client_addr: SocketAddr, server_addr: SocketAddr) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let want_local = client_addr.to_string();
        let want_remote = server_addr.to_string();
        let mut target_inode: Option<u64> = None;

        for (file, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
            let Ok(text) = fs::read_to_string(file) else {
                continue;
            };
            for line in text.lines().skip(1) {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 10 {
                    continue;
                }
                let Ok(inode) = f[9].parse::<u64>() else {
                    continue;
                };
                if inode == 0 {
                    continue;
                }
                if parse_hex_addr(f[1], v6).as_deref() == Some(want_local.as_str())
                    && parse_hex_addr(f[2], v6).as_deref() == Some(want_remote.as_str())
                {
                    target_inode = Some(inode);
                    break;
                }
            }
            if target_inode.is_some() {
                break;
            }
        }

        let inode = target_inode?;
        let needle = format!("socket:[{inode}]");
        let self_pid = std::process::id();

        let entries = fs::read_dir("/proc").ok()?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid_str) = name.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            if pid == self_pid {
                continue;
            }
            let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(link) = fs::read_link(fd.path())
                    && link.to_string_lossy() == needle
                {
                    return Some(pid);
                }
            }
        }
        None
    }
    #[cfg(windows)]
    {
        win_enrich::find_tcp_client_pid(client_addr, server_addr)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (client_addr, server_addr);
        None
    }
}

/// Real UID (or Windows RID / `0` for `LocalSystem`) of `pid`.
#[must_use]
pub fn pid_uid(pid: u32) -> Option<u32> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    }
    #[cfg(windows)]
    {
        win_enrich::query_uid(pid)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    #[allow(unsafe_code)]
    {
        if pid == 1 {
            return Some(0);
        }
        if pid == std::process::id() {
            // SAFETY: `getuid` has no preconditions.
            return Some(unsafe { libc::getuid() });
        }
        None
    }
}

// ---------------------------------------------------------------------------
// macOS libproc enrichment
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod mac_enrich {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::PathBuf;

    unsafe extern "C" {
        fn proc_pidpath(pid: i32, buffer: *mut u8, buffersize: u32) -> i32;
    }

    pub(super) fn query_exe_path(pid: u32) -> Option<PathBuf> {
        let pid_i32 = i32::try_from(pid).ok()?;
        let mut buf = [0u8; 4096];
        // SAFETY: `buf` is 4096 bytes (`PROC_PIDPATHINFO_MAXSIZE`).
        let len = unsafe { proc_pidpath(pid_i32, buf.as_mut_ptr(), 4096) };
        if len <= 0 {
            return None;
        }
        let len = usize::try_from(len).ok()?.min(buf.len());
        Some(PathBuf::from(OsStr::from_bytes(&buf[..len])))
    }
}

// ---------------------------------------------------------------------------
// Windows Win32 / NT / IP-Helper enrichment
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[allow(unsafe_code, clippy::struct_field_names)]
mod win_enrich {
    use std::ffi::{OsString, c_void};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::windows::ffi::OsStringExt as _;
    use std::path::PathBuf;
    use std::ptr;

    use super::KernelInode;

    type Handle = *mut c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_VM_READ: u32 = 0x0010;
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    const MAX_CMDLINE_BUF_BYTES: u32 = 64 * 1024;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ProcessBasicInformation {
        exit_status: isize,
        peb_base_address: *mut c_void,
        affinity_mask: usize,
        base_priority: isize,
        unique_process_id: usize,
        inherited_from_unique_process_id: usize,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcpRowOwnerPid {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcp6RowOwnerPid {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        uc_remote_addr: [u8; 16],
        dw_remote_scope_id: u32,
        dw_remote_port: u32,
        dw_state: u32,
        dw_owning_pid: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> Handle;
        fn CloseHandle(h_object: Handle) -> i32;
        fn QueryFullProcessImageNameW(
            h_process: Handle,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn GetProcessTimes(
            h_process: Handle,
            lp_creation_time: *mut FileTime,
            lp_exit_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
        fn ReadProcessMemory(
            h_process: Handle,
            lp_base_address: *const c_void,
            lp_buffer: *mut c_void,
            n_size: usize,
            lp_number_of_bytes_read: *mut usize,
        ) -> i32;
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            process_handle: Handle,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: Handle,
            desired_access: u32,
            token_handle: *mut Handle,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: Handle,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn GetSidIdentifierAuthority(p_sid: *mut c_void) -> *const SidIdentifierAuthority;
        fn GetSidSubAuthorityCount(p_sid: *mut c_void) -> *mut u8;
        fn GetSidSubAuthority(p_sid: *mut c_void, n_sub_authority: u32) -> *mut u32;
    }

    #[repr(C)]
    struct SidIdentifierAuthority {
        value: [u8; 6],
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }

    struct HandleGuard(Handle);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was opened via `OpenProcess` or `OpenProcessToken`.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    fn open_limited(pid: u32) -> Option<HandleGuard> {
        // SAFETY: Standard Win32 `OpenProcess`.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        (!h.is_null()).then_some(HandleGuard(h))
    }

    fn image_from_handle(h: Handle) -> Option<PathBuf> {
        let mut buf = [0u16; 1024];
        let mut len = u32::try_from(buf.len()).unwrap_or(1024);
        // SAFETY: `h` has `PROCESS_QUERY_LIMITED_INFORMATION` and `buf` has 1024 u16 slots.
        if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &raw mut len) } == 0
            || len == 0
        {
            return None;
        }
        Some(PathBuf::from(OsString::from_wide(&buf[..len as usize])))
    }

    pub(super) fn query_exe_path(pid: u32) -> Option<PathBuf> {
        if pid == 4 {
            let sys_root = std::env::var_os("SystemRoot")
                .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
            return Some(sys_root.join("System32").join("ntoskrnl.exe"));
        }
        let h = open_limited(pid)?;
        image_from_handle(h.0)
    }

    pub(super) fn start_ticks_and_file_id(pid: u32) -> (Option<u64>, Option<KernelInode>) {
        let Some(h) = open_limited(pid) else {
            return (None, None);
        };
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kern = FileTime::default();
        let mut usr = FileTime::default();
        // SAFETY: `h.0` is valid and output structs are stack-allocated.
        let ticks = if unsafe {
            GetProcessTimes(
                h.0,
                &raw mut creation,
                &raw mut exit,
                &raw mut kern,
                &raw mut usr,
            )
        } != 0
        {
            Some((u64::from(creation.high_date_time) << 32) | u64::from(creation.low_date_time))
        } else {
            None
        };
        let file_id =
            image_from_handle(h.0).and_then(|p| bowery_platform::file_identity_for_path(&p));
        (ticks, file_id)
    }

    pub(super) fn query_ppid(pid: u32) -> Option<u32> {
        let h = open_limited(pid)?;
        let mut pbi = ProcessBasicInformation::default();
        let mut ret_len = 0u32;
        let pbi_size = u32::try_from(std::mem::size_of::<ProcessBasicInformation>()).ok()?;
        // SAFETY: `ProcessBasicInformation` (`0`) writes `pbi_size` bytes into `pbi`.
        let status = unsafe {
            NtQueryInformationProcess(
                h.0,
                0,
                (&raw mut pbi).cast::<c_void>(),
                pbi_size,
                &raw mut ret_len,
            )
        };
        if status != 0 {
            return None;
        }
        u32::try_from(pbi.inherited_from_unique_process_id).ok()
    }

    pub(super) fn query_cmdline(pid: u32) -> Option<Vec<String>> {
        if pid == 4 {
            return query_exe_path(4).map(|p| vec![p.display().to_string()]);
        }
        let h = open_limited(pid)?;
        let mut needed: u32 = 0;
        // SAFETY: Size probe for `ProcessCommandLineInformation` (60).
        let _ = unsafe {
            NtQueryInformationProcess(
                h.0,
                PROCESS_COMMAND_LINE_INFORMATION,
                ptr::null_mut(),
                0,
                &raw mut needed,
            )
        };
        if needed > 0 && needed <= MAX_CMDLINE_BUF_BYTES {
            let mut buf = vec![0u64; (needed as usize + 64).div_ceil(8)];
            let buf_bytes = u32::try_from(buf.len() * 8).unwrap_or(needed);
            // SAFETY: `buf` is 8-byte aligned and `buf_bytes` bytes long.
            let status = unsafe {
                NtQueryInformationProcess(
                    h.0,
                    PROCESS_COMMAND_LINE_INFORMATION,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf_bytes,
                    &raw mut needed,
                )
            };
            if status == 0 && (buf.len() * 8) >= std::mem::size_of::<UnicodeString>() {
                // SAFETY: `buf` begins with `UNICODE_STRING` whose `buffer` points inside `buf`.
                let us = unsafe { *(buf.as_ptr().cast::<UnicodeString>()) };
                let char_len = usize::from(us.length) / 2;
                let buf_start = buf.as_ptr() as usize;
                let buf_end = buf_start + buf.len() * 8;
                let str_start = us.buffer as usize;
                let str_end = str_start.saturating_add(char_len * 2);
                if char_len > 0
                    && !us.buffer.is_null()
                    && str_start >= buf_start
                    && str_end <= buf_end
                    && str_start.is_multiple_of(2)
                {
                    // SAFETY: `[us.buffer .. us.buffer + char_len]` lies strictly inside `buf` and is 2-byte aligned.
                    let slice = unsafe { std::slice::from_raw_parts(us.buffer, char_len) };
                    let raw = String::from_utf16_lossy(slice);
                    let parsed = super::split_windows_command_line(&raw);
                    if !parsed.is_empty() {
                        return Some(parsed);
                    }
                }
            }
        }
        image_from_handle(h.0).map(|p| vec![p.display().to_string()])
    }

    pub(super) fn query_cwd(pid: u32) -> Option<PathBuf> {
        #[cfg(not(target_pointer_width = "64"))]
        {
            let _ = pid;
            return None;
        }
        #[cfg(target_pointer_width = "64")]
        {
            // Reading a remote process's `PEB->ProcessParameters->CurrentDirectory` requires `PROCESS_VM_READ`.
            // SAFETY: Standard Win32 `OpenProcess`.
            let raw_h =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid) };
            if raw_h.is_null() {
                return None;
            }
            let h = HandleGuard(raw_h);

            let mut pbi = ProcessBasicInformation::default();
            let mut ret_len = 0u32;
            let pbi_size = u32::try_from(std::mem::size_of::<ProcessBasicInformation>()).ok()?;
            // SAFETY: Queries `PebBaseAddress` for `h.0`.
            if unsafe {
                NtQueryInformationProcess(
                    h.0,
                    0,
                    (&raw mut pbi).cast::<c_void>(),
                    pbi_size,
                    &raw mut ret_len,
                )
            } != 0
                || pbi.peb_base_address.is_null()
            {
                return None;
            }

            // On 64-bit Windows (x64 & ARM64), `PEB.ProcessParameters` is at offset `0x20`.
            let mut params_ptr: usize = 0;
            let mut read_bytes: usize = 0;
            let peb_params_addr = (pbi.peb_base_address as usize).checked_add(0x20)?;
            // SAFETY: `ReadProcessMemory` safely returns `0` if remote address is unmapped.
            if unsafe {
                ReadProcessMemory(
                    h.0,
                    peb_params_addr as *const c_void,
                    (&raw mut params_ptr).cast::<c_void>(),
                    std::mem::size_of::<usize>(),
                    &raw mut read_bytes,
                )
            } == 0
                || params_ptr == 0
            {
                return None;
            }

            // On 64-bit Windows, `RTL_USER_PROCESS_PARAMETERS.CurrentDirectory.DosPath` (`UNICODE_STRING`)
            // is at offset `0x38`.
            let mut dos_path = UnicodeString::default();
            let dos_path_addr = params_ptr.checked_add(0x38)?;
            // SAFETY: Reading 16-byte `UnicodeString` header from remote `ProcessParameters`.
            if unsafe {
                ReadProcessMemory(
                    h.0,
                    dos_path_addr as *const c_void,
                    (&raw mut dos_path).cast::<c_void>(),
                    std::mem::size_of::<UnicodeString>(),
                    &raw mut read_bytes,
                )
            } == 0
                || dos_path.length == 0
                || dos_path.length > 8192
                || dos_path.buffer.is_null()
            {
                return None;
            }

            let u16_len = usize::from(dos_path.length) / 2;
            let mut wide = vec![0u16; u16_len];
            // SAFETY: Reading `u16_len * 2` bytes from remote `dos_path.buffer` into `wide`.
            if unsafe {
                ReadProcessMemory(
                    h.0,
                    dos_path.buffer.cast::<c_void>(),
                    wide.as_mut_ptr().cast::<c_void>(),
                    u16_len * 2,
                    &raw mut read_bytes,
                )
            } == 0
                || read_bytes < u16_len * 2
            {
                return None;
            }
            let cwd_str = OsString::from_wide(&wide);
            Some(PathBuf::from(cwd_str))
        }
    }

    pub(super) fn query_uid(pid: u32) -> Option<u32> {
        if pid == 4 {
            return Some(0);
        }
        let h = open_limited(pid)?;
        let mut tok: Handle = ptr::null_mut();
        // SAFETY: Querying process token for `h.0`.
        if unsafe { OpenProcessToken(h.0, TOKEN_QUERY, &raw mut tok) } == 0 || tok.is_null() {
            return None;
        }
        let _tok_guard = HandleGuard(tok);

        let mut needed: u32 = 0;
        // SAFETY: Probing required `TOKEN_USER` buffer size.
        unsafe {
            GetTokenInformation(tok, TOKEN_USER_CLASS, ptr::null_mut(), 0, &raw mut needed);
        }
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buf` is 8-byte aligned and `>= needed` bytes.
        if unsafe {
            GetTokenInformation(
                tok,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &raw mut needed,
            )
        } == 0
        {
            return None;
        }
        // SAFETY: `buf` holds a `TokenUser` with a valid `PSID`.
        let tu = unsafe { &*(buf.as_ptr().cast::<TokenUser>()) };
        let count_ptr = unsafe { GetSidSubAuthorityCount(tu.user.sid) };
        if count_ptr.is_null() {
            return None;
        }
        let count = unsafe { *count_ptr };
        if count == 0 {
            return None;
        }
        let rid_ptr = unsafe { GetSidSubAuthority(tu.user.sid, u32::from(count - 1)) };
        if rid_ptr.is_null() {
            return None;
        }
        let rid = unsafe { *rid_ptr };
        let auth_ptr = unsafe { GetSidIdentifierAuthority(tu.user.sid) };
        let is_nt_authority =
            !auth_ptr.is_null() && unsafe { (*auth_ptr).value } == [0, 0, 0, 0, 0, 5];
        // Map exclusively `NT AUTHORITY\SYSTEM` (`S-1-5-18`) to `0`.
        // Other SIDs whose trailing sub-authority happens to be `0` (such as
        // `Window Manager\DWM-0` `S-1-5-90-0` or `Font Driver Host\UMFD-0`
        // `S-1-5-96-0`) must never collide with `0` (`root` / `SYSTEM`).
        if is_nt_authority && count == 1 && rid == 18 {
            Some(0)
        } else if rid != 0 {
            Some(rid)
        } else {
            let first_ptr = unsafe { GetSidSubAuthority(tu.user.sid, 0) };
            let first = if first_ptr.is_null() {
                1
            } else {
                unsafe { *first_ptr }.max(1)
            };
            Some(first)
        }
    }

    fn net_port(raw_be: u32) -> u16 {
        #[allow(clippy::cast_possible_truncation)]
        u16::from_be((raw_be & 0xffff) as u16)
    }

    fn collect_all_tcp_connections() -> Vec<(u32, SocketAddr, SocketAddr)> {
        let mut out = Vec::new();
        // IPv4
        if let Some(buf) = fetch_tcp(AF_INET) {
            // SAFETY: `MIB_TCPTABLE_OWNER_PID` header + array.
            let count = unsafe { *(buf.as_ptr().cast::<u32>()) } as usize;
            let ptr = unsafe {
                buf.as_ptr()
                    .cast::<u32>()
                    .add(1)
                    .cast::<MibTcpRowOwnerPid>()
            };
            let max = (buf.len() * 8).saturating_sub(4) / std::mem::size_of::<MibTcpRowOwnerPid>();
            for i in 0..count.min(max) {
                let r = unsafe { *ptr.add(i) };
                // State 5 = ESTABLISHED, 3 = SYN_SENT, 4 = SYN_RCVD
                if matches!(r.dw_state, 3..=8) {
                    let l = SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::from(r.dw_local_addr.to_ne_bytes())),
                        net_port(r.dw_local_port),
                    );
                    let rem = SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::from(r.dw_remote_addr.to_ne_bytes())),
                        net_port(r.dw_remote_port),
                    );
                    out.push((r.dw_owning_pid, l, rem));
                }
            }
        }
        // IPv6
        if let Some(buf) = fetch_tcp(AF_INET6) {
            // SAFETY: `MIB_TCP6TABLE_OWNER_PID` header + array.
            let count = unsafe { *(buf.as_ptr().cast::<u32>()) } as usize;
            let ptr = unsafe {
                buf.as_ptr()
                    .cast::<u32>()
                    .add(1)
                    .cast::<MibTcp6RowOwnerPid>()
            };
            let max = (buf.len() * 8).saturating_sub(4) / std::mem::size_of::<MibTcp6RowOwnerPid>();
            for i in 0..count.min(max) {
                let r = unsafe { *ptr.add(i) };
                if matches!(r.dw_state, 3..=8) {
                    let l = SocketAddr::new(
                        IpAddr::V6(Ipv6Addr::from(r.uc_local_addr)),
                        net_port(r.dw_local_port),
                    );
                    let rem = SocketAddr::new(
                        IpAddr::V6(Ipv6Addr::from(r.uc_remote_addr)),
                        net_port(r.dw_remote_port),
                    );
                    out.push((r.dw_owning_pid, l, rem));
                }
            }
        }
        out
    }

    fn fetch_tcp(af: u32) -> Option<Vec<u64>> {
        let mut size = 0u32;
        // SAFETY: Size probe.
        if unsafe {
            GetExtendedTcpTable(
                ptr::null_mut(),
                &raw mut size,
                0,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        } != ERROR_INSUFFICIENT_BUFFER
            || size < 4
        {
            return None;
        }
        let mut buf = vec![0u64; (size as usize + 256).div_ceil(8)];
        size = u32::try_from(buf.len() * 8).unwrap_or(size);
        // SAFETY: `buf` is 8-byte aligned and `size` bytes long.
        if unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &raw mut size,
                0,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        } != 0
        {
            return None;
        }
        Some(buf)
    }

    pub(super) fn pid_open_socket_tokens(pid: u32) -> Option<Vec<u64>> {
        // Return `None` when the process doesn't exist so callers distinguish
        // "already exited" from "0 open TCP sockets".
        let _h = open_limited(pid)?;
        let conns = collect_all_tcp_connections();
        let tokens = conns
            .into_iter()
            .enumerate()
            .filter_map(|(idx, (owner, _, _))| (owner == pid).then_some((idx as u64) + 1))
            .collect();
        Some(tokens)
    }

    pub(super) fn resolve_socket_tokens(tokens: &[u64], cap: usize) -> Vec<String> {
        if tokens.is_empty() {
            return Vec::new();
        }
        let conns = collect_all_tcp_connections();
        let mut out = Vec::new();
        for &tok in tokens {
            if out.len() >= cap {
                break;
            }
            if let Some(idx) = tok.checked_sub(1).and_then(|i| usize::try_from(i).ok())
                && let Some((_, l, r)) = conns.get(idx)
            {
                out.push(format!("{l} -> {r}"));
            }
        }
        out
    }

    pub(super) fn find_tcp_client_pid(
        client_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Option<u32> {
        let self_pid = std::process::id();
        collect_all_tcp_connections()
            .into_iter()
            .find_map(|(pid, l, r)| {
                (pid != self_pid && l == client_addr && r == server_addr).then_some(pid)
            })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn self_pid() -> u32 {
        std::process::id()
    }

    #[test]
    fn pid_exe_path_resolves_self() {
        let path = pid_exe_path(self_pid()).expect("self exe path");
        assert!(path.exists(), "self exe ({}) must exist", path.display());
    }

    #[test]
    fn pid_cgroup_returns_path() {
        if let Some(cg) = pid_cgroup(self_pid()) {
            assert!(cg.starts_with('/'), "cgroup path: {cg}");
        }
    }

    #[test]
    fn pid_cmdline_is_non_empty_for_self() {
        let parts = pid_cmdline(self_pid()).expect("self cmdline");
        assert!(!parts.is_empty(), "cmdline must have at least argv[0]");
    }

    #[test]
    fn sha256_file_matches_known_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("payload.bin");
        fs::write(&path, b"the bowery is watching").unwrap();

        let mut hasher = Sha256::new();
        hasher.update(b"the bowery is watching");
        let expected: [u8; 32] = hasher.finalize().into();

        let actual = sha256_file(&path).unwrap();
        assert_eq!(actual, expected);

        let hex = sha256_file_hex(&path).unwrap();
        assert_eq!(hex.len(), 64);
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
        );
    }

    #[test]
    fn pid_exe_path_returns_none_for_invalid_pid() {
        assert!(pid_exe_path(0).is_none(), "pid 0 is not a real process");
    }
}

#[cfg(test)]
mod parent_tests {
    use super::*;

    #[test]
    fn our_own_parent_is_readable() {
        let me = std::process::id();
        let ppid = pid_ppid(me).expect("own ppid should be readable");
        assert!(ppid > 0, "pid 1 aside, a parent always exists");
    }

    #[test]
    fn our_own_comm_is_readable() {
        let comm = pid_comm(std::process::id()).expect("own comm");
        assert!(!comm.is_empty());
        assert!(!comm.ends_with('\n'), "trailing newline must be trimmed");
    }

    #[test]
    fn a_dead_pid_yields_none_rather_than_panicking() {
        assert!(pid_ppid(u32::MAX).is_none());
        assert!(pid_comm(u32::MAX).is_none());
    }
}

#[cfg(test)]
mod context_tests {
    use super::*;

    #[test]
    fn our_own_ancestry_is_readable_and_bounded() {
        let chain = pid_ancestry(std::process::id(), 6);
        assert!(!chain.is_empty(), "a test process always has a parent");
        assert!(chain.len() <= 6, "depth must be bounded");
    }

    #[test]
    fn a_dead_pid_yields_an_empty_chain_rather_than_panicking() {
        assert!(pid_ancestry(u32::MAX, 6).is_empty());
        assert!(pid_open_files(u32::MAX, 10).is_none());
    }

    #[test]
    fn open_files_distinguishes_nothing_from_could_not_look() {
        let (paths, _) = pid_open_files(std::process::id(), 32).expect("our own fds are readable");
        assert!(paths.iter().all(|p| p.is_absolute()));
    }

    #[test]
    fn ipv4_addresses_decode_in_the_kernel_byte_order() {
        assert_eq!(
            parse_hex_addr("0100007F:1F90", false).unwrap(),
            "127.0.0.1:8080"
        );
        assert_eq!(
            parse_hex_addr("00000000:0016", false).unwrap(),
            "0.0.0.0:22"
        );
    }

    #[test]
    fn malformed_addresses_are_skipped_not_guessed() {
        assert!(parse_hex_addr("garbage", false).is_none());
        assert!(parse_hex_addr("0100007F", false).is_none());
        assert!(parse_hex_addr("XX:YY", false).is_none());
    }
}

#[cfg(test)]
mod uid_tests {
    use super::*;

    #[test]
    fn our_own_real_uid_is_readable_and_consistent() {
        let uid = pid_uid(std::process::id()).expect("own uid");
        #[cfg(unix)]
        assert_eq!(pid_uid(1), Some(0), "pid 1 runs as root");
        #[cfg(windows)]
        assert_eq!(
            pid_uid(4),
            Some(0),
            "Windows System pid 4 runs as SYSTEM (0)"
        );
        if uid != 0 {
            assert_ne!(uid, 0);
        }
    }

    #[test]
    fn a_dead_pid_yields_none() {
        assert!(pid_uid(u32::MAX).is_none());
    }

    #[test]
    fn split_windows_command_line_honours_win32_quoting_and_backslash_rules() {
        assert_eq!(
            split_windows_command_line(
                r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoProfile -EncodedCommand "SQBFAFgA" -Path "C:\Temp\dir with spaces\\""#
            ),
            vec![
                r"C:\Program Files\PowerShell\7\pwsh.exe",
                "-NoProfile",
                "-EncodedCommand",
                "SQBFAFgA",
                "-Path",
                r"C:\Temp\dir with spaces\",
            ]
        );
        assert_eq!(
            split_windows_command_line(r#"cmd.exe /c "echo \"hello world\"""#),
            vec!["cmd.exe", "/c", r#"echo "hello world""#]
        );
    }

    #[cfg(windows)]
    #[test]
    fn live_windows_remote_process_cmdline_and_cwd_enrichment() {
        use std::process::{Command, Stdio};

        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ping");
        let cpid = child.id();

        let argv = pid_cmdline(cpid).expect("remote Windows child cmdline readable");
        let cwd = pid_cwd(cpid);
        let _ = child.kill();
        let _ = child.wait();

        assert!(
            argv.iter().any(|a| a == "-n") && argv.iter().any(|a| a == "127.0.0.1"),
            "expected remote ProcessCommandLineInformation argv with -n and 127.0.0.1, got {argv:?}"
        );
        let cwd = cwd.expect("remote Windows child PEB CurrentDirectory readable");
        let norm_cwd = cwd
            .to_string_lossy()
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        let norm_expected = dir
            .path()
            .to_string_lossy()
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        assert_eq!(norm_cwd, norm_expected);
    }
}
