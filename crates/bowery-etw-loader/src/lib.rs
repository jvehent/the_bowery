//! Real-time Windows Event Tracing (`ETW`) sensor for The Bowery.
//!
//! Subscribes to three manifest kernel providers over an independent real-time
//! trace session (`BoweryAgentEtw`):
//! - `Microsoft-Windows-Kernel-Process` (`{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`):
//!   - `ProcessStart` (ID 1, v0..=4) → [`bowery_events::Event::ProcessExec`]
//!   - `ProcessStop` (ID 2, v0..=2) → [`bowery_events::Event::ProcessExit`]
//!   - `ImageLoad` (ID 5, `.sys` kernel drivers) → [`bowery_events::Event::ModuleLoad`]
//! - `Microsoft-Windows-Kernel-Network` (`{7DD42A49-5329-4832-8DFD-43D979153A88}`):
//!   - `TCPv4` / `TCPv6` outbound connect (IDs 12, 28) & inbound accept (IDs 15, 31)
//!     → [`bowery_events::Event::NetworkConnect`]
//! - `Microsoft-Windows-Kernel-File` (`{EDD08927-9CC4-4E65-B970-C2560FB5C289}`):
//!   - `Create` (ID 12), `DeletePath` (ID 26), `CreateNewFile` (ID 30),
//!     filtered immediately in-callback to write/create/delete intent OR sensitive
//!     credential / honeytoken reads → [`bowery_events::Event::FileOpen`]
//!
//! Drop accounting polls `ControlTraceW(..., EVENT_TRACE_CONTROL_QUERY)` every
//! 10 seconds and publishes `EventsLost + RealTimeBuffersLost` into
//! [`ProbeHealth::set_kernel_drops`].

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bowery_analysis::file_watch;
use bowery_events::source::{
    HoneytokenWatchSink, PROBE_CONNECT, PROBE_EXEC, PROBE_EXIT, PROBE_FILE, PROBE_MODULE,
};
use bowery_events::{
    Event, FileOpen, ModuleLoad, NetDirection, NetFamily, NetworkConnect, ProcessExec, ProcessExit,
    enrich,
};
use thiserror::Error;

/// Default real-time ETW session name.
pub const DEFAULT_SESSION_NAME: &str = "BoweryAgentEtw";

/// `Microsoft-Windows-Kernel-Process` provider GUID bytes (little-endian Win32 `GUID` layout).
pub const GUID_KERNEL_PROCESS: [u8; 16] = [
    0xd6, 0x2c, 0xfb, 0x22, 0x7b, 0x0e, 0x2b, 0x42, 0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16,
];

/// `Microsoft-Windows-Kernel-Network` provider GUID bytes (little-endian Win32 `GUID` layout).
pub const GUID_KERNEL_NETWORK: [u8; 16] = [
    0x49, 0x2a, 0xd4, 0x7d, 0x29, 0x53, 0x32, 0x48, 0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88,
];

/// `Microsoft-Windows-Kernel-File` provider GUID bytes (little-endian Win32 `GUID` layout).
pub const GUID_KERNEL_FILE: [u8; 16] = [
    0x27, 0x89, 0xd0, 0xed, 0xc4, 0x9c, 0x65, 0x4e, 0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89,
];

/// Keywords enabled on `Microsoft-Windows-Kernel-Process`:
/// `WINEVENT_KEYWORD_PROCESS (0x10) | WINEVENT_KEYWORD_IMAGE (0x40)`.
pub const KEYWORDS_KERNEL_PROCESS: u64 = 0x10 | 0x40;

/// Keywords enabled on `Microsoft-Windows-Kernel-Network`:
/// `KERNEL_NETWORK_KEYWORD_IPV4 (0x10) | KERNEL_NETWORK_KEYWORD_IPV6 (0x20)`.
pub const KEYWORDS_KERNEL_NETWORK: u64 = 0x10 | 0x20;

/// Keywords enabled on `Microsoft-Windows-Kernel-File`:
/// `CREATE (0x80) | DELETE_PATH (0x400) | CREATE_NEW_FILE (0x1000)`.
/// (`FILENAME` `0x10` / `NameCreate` ID 10 fires on read opens and name-cache
/// population, not writes, and is deliberately omitted.)
pub const KEYWORDS_KERNEL_FILE: u64 = 0x80 | 0x400 | 0x1000;

/// Errors returned when starting or controlling a Windows ETW session.
#[derive(Debug, Error)]
pub enum EtwError {
    #[error("Windows ETW requires a Windows host")]
    UnsupportedPlatform,
    #[error(
        "access denied starting real-time ETW session `{session}` (Win32 error 5): \
         run bowery-agent as LocalSystem, Administrator, or a member of Performance Log Users"
    )]
    AccessDenied { session: String },
    #[error("ETW Win32 call `{call}` failed with error code {code}")]
    Win32 { call: &'static str, code: u32 },
}

/// Identified ETW provider for fast callback dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    KernelProcess,
    KernelNetwork,
    KernelFile,
}

impl ProviderKind {
    #[must_use]
    pub fn from_guid_bytes(guid: &[u8; 16]) -> Option<Self> {
        if *guid == GUID_KERNEL_PROCESS {
            Some(Self::KernelProcess)
        } else if *guid == GUID_KERNEL_NETWORK {
            Some(Self::KernelNetwork)
        } else if *guid == GUID_KERNEL_FILE {
            Some(Self::KernelFile)
        } else {
            None
        }
    }
}

/// Translates NT kernel device prefixes (`\Device\HarddiskVolume3\...` and
/// `\??\C:\...`) into canonical Win32 drive paths (`C:\...`).
#[derive(Debug, Clone, Default)]
pub struct NtPathMapper {
    /// Sorted longest-prefix-first pairs of `(lowercase_nt_prefix, nt_prefix_byte_len, drive_colon)`.
    prefixes: Vec<(String, usize, String)>,
}

impl NtPathMapper {
    /// Build a mapper from explicit `(nt_device_prefix, drive_colon)` pairs
    /// (e.g. `("\\Device\\HarddiskVolume3", "C:")`).
    #[must_use]
    pub fn from_pairs<I, S1, S2>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (S1, S2)>,
        S1: AsRef<str>,
        S2: AsRef<str>,
    {
        let mut prefixes: Vec<(String, usize, String)> = pairs
            .into_iter()
            .filter_map(|(dev, drive)| {
                let dev_trimmed = dev.as_ref().trim_end_matches('\\');
                if dev_trimmed.is_empty() {
                    return None;
                }
                Some((
                    dev_trimmed.to_ascii_lowercase(),
                    dev_trimmed.len(),
                    drive.as_ref().trim_end_matches('\\').to_string(),
                ))
            })
            .collect();
        prefixes.sort_by_key(|b| std::cmp::Reverse(b.1));
        Self { prefixes }
    }

    /// Query the live Windows volume manager (`QueryDosDeviceW`) for `A:`..=`Z:`.
    #[must_use]
    pub fn from_system() -> Self {
        #[cfg(windows)]
        {
            win_etw::query_system_dos_devices()
        }
        #[cfg(not(windows))]
        {
            Self::default()
        }
    }

    /// Translate an NT kernel path into a Win32 path when a drive mapping matches.
    #[must_use]
    pub fn translate(&self, raw: &str) -> String {
        if let Some(stripped) = raw
            .strip_prefix(r"\??\")
            .or_else(|| raw.strip_prefix(r"\\?\"))
        {
            return stripped.to_string();
        }
        if raw.starts_with(r"\SystemRoot\") || raw.eq_ignore_ascii_case(r"\SystemRoot") {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let suffix = &raw["\\SystemRoot".len()..];
            return format!("{}{suffix}", root.trim_end_matches('\\'));
        }
        let lower = raw.to_ascii_lowercase();
        for (nt_lower, byte_len, drive) in &self.prefixes {
            if lower.starts_with(nt_lower.as_str()) {
                let rest = &raw[*byte_len..];
                if rest.is_empty() {
                    return format!("{drive}\\");
                }
                if rest.starts_with('\\') || rest.starts_with('/') {
                    return format!("{drive}{rest}");
                }
            }
        }
        raw.to_string()
    }
}

/// Userspace watch table mirroring `HoneytokenWatchSink` for Windows ETW file events.
#[derive(Debug, Default)]
pub struct EtwHoneytokenWatch {
    state: RwLock<WatchState>,
}

#[derive(Debug, Default)]
struct WatchState {
    /// `(volume_serial, file_index)` → `deny_requested`.
    inodes: HashSet<(u64, u64)>,
    /// Lowercase basename → refcount.
    basenames: HashMap<String, usize>,
}

impl EtwHoneytokenWatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn matches_basename(&self, path_str: &str) -> bool {
        let name = basename_comm(path_str);
        if name.is_empty() {
            return false;
        }
        let key = name.to_ascii_lowercase();
        self.state
            .read()
            .expect("etw honeytoken watch lock poisoned")
            .basenames
            .get(&key)
            .copied()
            .unwrap_or(0)
            > 0
    }

    #[must_use]
    pub fn matches_inode(&self, dev: u64, ino: u64) -> bool {
        if dev == 0 && ino == 0 {
            return false;
        }
        self.state
            .read()
            .expect("etw honeytoken watch lock poisoned")
            .inodes
            .contains(&(dev, ino))
    }
}

impl HoneytokenWatchSink for EtwHoneytokenWatch {
    fn watch_inode(&self, kernel_dev: u64, ino: u64, _deny_open: bool) {
        if kernel_dev == 0 && ino == 0 {
            return;
        }
        self.state
            .write()
            .expect("etw honeytoken watch lock poisoned")
            .inodes
            .insert((kernel_dev, ino));
    }

    fn unwatch_inode(&self, kernel_dev: u64, ino: u64) {
        self.state
            .write()
            .expect("etw honeytoken watch lock poisoned")
            .inodes
            .remove(&(kernel_dev, ino));
    }

    fn watch_basename(&self, basename: &str) {
        if basename.is_empty() {
            return;
        }
        let mut guard = self
            .state
            .write()
            .expect("etw honeytoken watch lock poisoned");
        *guard
            .basenames
            .entry(basename.to_ascii_lowercase())
            .or_insert(0) += 1;
    }

    fn unwatch_basename(&self, basename: &str) {
        let key = basename.to_ascii_lowercase();
        let mut guard = self
            .state
            .write()
            .expect("etw honeytoken watch lock poisoned");
        if let Some(count) = guard.basenames.get_mut(&key) {
            if *count <= 1 {
                guard.basenames.remove(&key);
            } else {
                *count -= 1;
            }
        }
    }

    fn supports_kernel_read_denial(&self) -> bool {
        // ETW is an asynchronous audit stream; synchronous pre-open denial on
        // Windows requires a Minifilter driver (Phase M4).
        false
    }
}

/// Convert a Windows `FILETIME` (100ns intervals since 1601-01-01 UTC) to
/// [`SystemTime`]. Falls back to `SystemTime::now()` if before the Unix epoch.
#[must_use]
pub fn system_time_from_filetime_100ns(filetime_100ns: i64) -> SystemTime {
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    let Ok(ticks) = u64::try_from(filetime_100ns) else {
        return SystemTime::now();
    };
    let Some(unix_100ns) = ticks.checked_sub(EPOCH_DIFF_100NS) else {
        return SystemTime::now();
    };
    let secs = unix_100ns / 10_000_000;
    let nanos = u32::try_from((unix_100ns % 10_000_000) * 100).unwrap_or(0);
    UNIX_EPOCH
        .checked_add(Duration::new(secs, nanos))
        .unwrap_or_else(SystemTime::now)
}

/// Minimal header metadata extracted from an ETW `EVENT_RECORD` so the binary
/// payload decoders can be unit-tested deterministically on every OS.
#[derive(Debug, Clone, Copy)]
pub struct RecordMeta {
    pub provider: ProviderKind,
    pub event_id: u16,
    pub version: u8,
    pub header_pid: u32,
    pub pointer_size: usize,
    pub ts: SystemTime,
}

/// Outcome of decoding one ETW `EVENT_RECORD`.
#[derive(Debug)]
pub enum DecodedRecord {
    /// Translated into a pipeline event for the given `PROBE_*` slot.
    Emit { probe: usize, event: Event },
    /// Valid record deliberately ignored (e.g. non-driver user DLL `ImageLoad`,
    /// benign existing-file read open, or unsubscribed event ID).
    Filtered,
    /// Malformed/truncated payload for a subscribed event ID.
    ParseFailure { probe: usize },
}

/// Decode one ETW record payload into a [`DecodedRecord`].
pub fn decode_etw_record(
    meta: RecordMeta,
    user_data: &[u8],
    mapper: &NtPathMapper,
    ht_watch: &EtwHoneytokenWatch,
) -> DecodedRecord {
    match meta.provider {
        ProviderKind::KernelProcess => decode_kernel_process(meta, user_data, mapper),
        ProviderKind::KernelNetwork => decode_kernel_network(meta, user_data),
        ProviderKind::KernelFile => decode_kernel_file(meta, user_data, mapper, ht_watch),
    }
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32_le(buf: &[u8], offset: usize) -> Option<i32> {
    let slice = buf.get(offset..offset.checked_add(4)?)?;
    Some(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u16_be(buf: &[u8], offset: usize) -> Option<u16> {
    let slice = buf.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

/// Read a NUL-terminated UTF-16LE string from `buf[offset..]` (tolerating
/// unaligned byte offsets inside packed ETW payloads).
fn read_utf16z(buf: &[u8], offset: usize) -> Option<(String, usize)> {
    if offset > buf.len() {
        return None;
    }
    let tail = &buf[offset..];
    let mut units = Vec::with_capacity(tail.len() / 2);
    let mut pos = 0usize;
    while pos + 1 < tail.len() {
        let u = u16::from_le_bytes([tail[pos], tail[pos + 1]]);
        pos += 2;
        if u == 0 {
            return Some((String::from_utf16_lossy(&units), offset + pos));
        }
        units.push(u);
    }
    if !units.is_empty() {
        return Some((String::from_utf16_lossy(&units), buf.len()));
    }
    None
}

fn basename_comm(path_str: &str) -> String {
    path_str
        .rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(path_str)
        .to_string()
}

fn resolve_exec_args(proc_id: u32, exe_path: Option<&Path>) -> Vec<String> {
    let live_matches_image = match (exe_path, enrich::pid_exe_path(proc_id)) {
        (Some(expected), Some(live)) => expected
            .to_string_lossy()
            .eq_ignore_ascii_case(&live.to_string_lossy()),
        _ => false,
    };
    if live_matches_image && let Some(argv) = enrich::pid_cmdline(proc_id) {
        return argv;
    }
    exe_path.map_or_else(Vec::new, |p| vec![p.to_string_lossy().into_owned()])
}

fn decode_kernel_process(
    meta: RecordMeta,
    data: &[u8],
    path_mapper: &NtPathMapper,
) -> DecodedRecord {
    match meta.event_id {
        // ProcessStart (ID 1, versions 0..=4)
        1 => {
            let Some(proc_id) = read_u32_le(data, 0) else {
                return DecodedRecord::ParseFailure { probe: PROBE_EXEC };
            };
            let (parent_id, image_offset) = match meta.version {
                0 => {
                    // ProcessID(4), CreateTime(8), ParentProcessID(4), SessionID(4), ImageName
                    let Some(parent) = read_u32_le(data, 12) else {
                        return DecodedRecord::ParseFailure { probe: PROBE_EXEC };
                    };
                    (parent, 20)
                }
                1 | 2 => {
                    // ProcessID(4), CreateTime(8), ParentProcessID(4), SessionID(4), Flags(4), ImageName
                    let Some(parent) = read_u32_le(data, 12) else {
                        return DecodedRecord::ParseFailure { probe: PROBE_EXEC };
                    };
                    (parent, 24)
                }
                _ => {
                    // v3/v4+:
                    // ProcessID(4), ProcessSeq(8), CreateTime(8), ParentProcessID(4 @ 20),
                    // ParentSeq(8 @ 24), SessionID(4 @ 32), Flags(4 @ 36),
                    // ElevationType(4 @ 40), IsElevated(4 @ 44), MandatoryLabel SID (@ 48), ImageName
                    let Some(parent) = read_u32_le(data, 20) else {
                        return DecodedRecord::ParseFailure { probe: PROBE_EXEC };
                    };
                    let Some(&sub_auth_count) = data.get(49) else {
                        return DecodedRecord::ParseFailure { probe: PROBE_EXEC };
                    };
                    let sid_len = 8usize + 4usize * usize::from(sub_auth_count);
                    let Some(off) = 48usize.checked_add(sid_len) else {
                        return DecodedRecord::ParseFailure { probe: PROBE_EXEC };
                    };
                    (parent, off)
                }
            };
            let Some((raw_image, _)) = read_utf16z(data, image_offset) else {
                return DecodedRecord::ParseFailure { probe: PROBE_EXEC };
            };
            let mapped_image = path_mapper.translate(&raw_image);
            let comm = basename_comm(&mapped_image);
            let exe_path = if !mapped_image.is_empty() && !mapped_image.starts_with(r"\Device\") {
                Some(PathBuf::from(&mapped_image))
            } else {
                enrich::pid_exe_path(proc_id)
                    .or_else(|| (!mapped_image.is_empty()).then(|| PathBuf::from(&mapped_image)))
            };
            let parent_comm = enrich::pid_comm(parent_id).unwrap_or_default();
            // Never default an unreadable or already-exited PID to `0` (`SYSTEM` / `root`):
            // short-lived CLI commands (`bowery.exe`, `wsl.exe`) and token-restricted
            // sandbox children (`chrome.exe --type=renderer`) yield `pid_uid == None`,
            // and fabricating `0` turns every one of them into a false-positive
            // `privesc.uid_transition_no_helper` alert against their non-SYSTEM parent.
            let uid = enrich::pid_uid(proc_id)
                .or_else(|| enrich::pid_uid(parent_id))
                .unwrap_or(u32::MAX);
            let args = resolve_exec_args(proc_id, exe_path.as_deref());
            DecodedRecord::Emit {
                probe: PROBE_EXEC,
                event: Event::ProcessExec(ProcessExec {
                    pid: proc_id,
                    ppid: parent_id,
                    parent_comm,
                    uid,
                    comm,
                    exe_path,
                    args,
                    ts: meta.ts,
                }),
            }
        }
        // ProcessStop (ID 2, versions 0..=2)
        2 => {
            let Some(proc_id) = read_u32_le(data, 0) else {
                return DecodedRecord::ParseFailure { probe: PROBE_EXIT };
            };
            let exit_offset = match meta.version {
                0 => 24, // ProcessID(4), ParentID/Pad(4), CreateTime(8), ExitTime(8), ExitCode(4)
                1 => 20, // ProcessID(4), CreateTime(8), ExitTime(8), ExitCode(4)
                _ => 28, // ProcessID(4), ProcessSeq(8), CreateTime(8), ExitTime(8), ExitCode(4)
            };
            let Some(exit_code) = read_i32_le(data, exit_offset) else {
                return DecodedRecord::ParseFailure { probe: PROBE_EXIT };
            };
            DecodedRecord::Emit {
                probe: PROBE_EXIT,
                event: Event::ProcessExit(ProcessExit {
                    pid: proc_id,
                    exit_code,
                    ts: meta.ts,
                }),
            }
        }
        // ImageLoad (ID 5) — filtered to kernel drivers (`.sys` or System PID 0/4)
        5 => decode_kernel_image_load(meta, data, path_mapper),
        _ => DecodedRecord::Filtered,
    }
}

fn decode_kernel_image_load(
    meta: RecordMeta,
    data: &[u8],
    path_mapper: &NtPathMapper,
) -> DecodedRecord {
    let ptr_sz = meta.pointer_size.clamp(4, 8);
    // ImageBase(ptr), ImageSize(ptr), ProcessID(4), ImageCheckSum(4), TimeDateStamp(4), DefaultBase(ptr), ImageName
    let pid_off = ptr_sz * 2;
    let name_off = ptr_sz * 3 + 12;
    let Some(target_pid) = read_u32_le(data, pid_off) else {
        return DecodedRecord::ParseFailure {
            probe: PROBE_MODULE,
        };
    };
    let Some((raw_image, _)) = read_utf16z(data, name_off) else {
        return DecodedRecord::ParseFailure {
            probe: PROBE_MODULE,
        };
    };
    let image_win_path = path_mapper.translate(&raw_image);
    let is_driver = target_pid == 0
        || target_pid == 4
        || Path::new(&image_win_path)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("sys"));
    if !is_driver {
        return DecodedRecord::Filtered;
    }
    let taints = classify_driver_taints(Path::new(&image_win_path));
    let loader_comm = enrich::pid_comm(meta.header_pid).unwrap_or_else(|| "System".to_string());
    DecodedRecord::Emit {
        probe: PROBE_MODULE,
        event: Event::ModuleLoad(ModuleLoad {
            pid: meta.header_pid,
            comm: loader_comm,
            name: image_win_path,
            taints,
            ts: meta.ts,
        }),
    }
}

fn classify_driver_taints(driver_path: &Path) -> u32 {
    #[cfg(windows)]
    {
        use bowery_analysis::provenance::Provenance;
        match bowery_analysis::win_trust::classify_windows_binary(driver_path) {
            Provenance::PackagedIntact | Provenance::Unknown => 0,
            Provenance::Unpackaged | Provenance::PackagedModified => ModuleLoad::TAINT_UNSIGNED,
        }
    }
    #[cfg(not(windows))]
    {
        let _ = driver_path;
        0
    }
}

fn decode_kernel_network(meta: RecordMeta, data: &[u8]) -> DecodedRecord {
    match meta.event_id {
        // TCPv4 Connect (12 = Outbound) & AcceptComplete (15 = Inbound)
        12 | 15 => {
            // PID(4), size(4), daddr(4), saddr(4), dport(2 BE), sport(2 BE) = 20 bytes
            if data.len() < 20 {
                return DecodedRecord::ParseFailure {
                    probe: PROBE_CONNECT,
                };
            }
            let pid_raw = read_u32_le(data, 0).unwrap_or(0);
            let daddr = IpAddr::V4(Ipv4Addr::new(data[8], data[9], data[10], data[11]));
            let local_addr = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
            let dport = read_u16_be(data, 16).unwrap_or(0);
            let local_port = read_u16_be(data, 18).unwrap_or(0);
            let direction = if meta.event_id == 12 {
                NetDirection::Outbound
            } else {
                NetDirection::Inbound
            };
            let (pid, comm) = match direction {
                NetDirection::Outbound => (pid_raw, enrich::pid_comm(pid_raw).unwrap_or_default()),
                NetDirection::Inbound => (0, String::new()),
            };
            DecodedRecord::Emit {
                probe: PROBE_CONNECT,
                event: Event::NetworkConnect(NetworkConnect {
                    pid,
                    comm,
                    family: NetFamily::V4,
                    daddr,
                    local_addr,
                    dport,
                    local_port,
                    direction,
                    ts: meta.ts,
                }),
            }
        }
        // TCPv6 Connect (28 = Outbound) & AcceptComplete (31 = Inbound)
        28 | 31 => {
            // PID(4), size(4), daddr(16), saddr(16), dport(2 BE), sport(2 BE) = 44 bytes
            if data.len() < 44 {
                return DecodedRecord::ParseFailure {
                    probe: PROBE_CONNECT,
                };
            }
            let pid_raw = read_u32_le(data, 0).unwrap_or(0);
            let mut d6 = [0u8; 16];
            d6.copy_from_slice(&data[8..24]);
            let mut s6 = [0u8; 16];
            s6.copy_from_slice(&data[24..40]);
            let daddr = IpAddr::V6(Ipv6Addr::from(d6));
            let local_addr = IpAddr::V6(Ipv6Addr::from(s6));
            let dport = read_u16_be(data, 40).unwrap_or(0);
            let local_port = read_u16_be(data, 42).unwrap_or(0);
            let direction = if meta.event_id == 28 {
                NetDirection::Outbound
            } else {
                NetDirection::Inbound
            };
            let (pid, comm) = match direction {
                NetDirection::Outbound => (pid_raw, enrich::pid_comm(pid_raw).unwrap_or_default()),
                NetDirection::Inbound => (0, String::new()),
            };
            DecodedRecord::Emit {
                probe: PROBE_CONNECT,
                event: Event::NetworkConnect(NetworkConnect {
                    pid,
                    comm,
                    family: NetFamily::V6,
                    daddr,
                    local_addr,
                    dport,
                    local_port,
                    direction,
                    ts: meta.ts,
                }),
            }
        }
        _ => DecodedRecord::Filtered,
    }
}

/// POSIX `O_WRONLY` flag passed in [`FileOpen::flags`] when an ETW `Create`
/// expresses write/create/overwrite/delete intent, matching `bowery-agent`'s
/// `open_flags_have_write_intent` check.
const SYNTHETIC_O_WRONLY: u32 = 1;
const SYNTHETIC_O_RDONLY: u32 = 0;

/// NT `FILE_OPEN` disposition (open existing without creating/overwriting).
const NT_FILE_OPEN: u32 = 1;
/// NT `FILE_DELETE_ON_CLOSE` option bit.
const NT_FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
/// NT `FILE_DIRECTORY_FILE` option bit.
const NT_FILE_DIRECTORY_FILE: u32 = 0x0000_0001;

fn decode_kernel_file(
    meta: RecordMeta,
    data: &[u8],
    mapper: &NtPathMapper,
    ht_watch: &EtwHoneytokenWatch,
) -> DecodedRecord {
    let ptr_sz = meta.pointer_size.clamp(4, 8);
    let (raw_path, write_intent) = match meta.event_id {
        // Create (ID 12) & CreateNewFile (ID 30):
        // v0: Irp(ptr), ThreadId(ptr), FileObject(ptr), CreateOptions(4), CreateAttributes(4), ShareAccess(4), FileName
        // v1: Irp(ptr), FileObject(ptr), IssuingThreadId(4), CreateOptions(4), CreateAttributes(4), ShareAccess(4), FileName
        12 | 30 => {
            let opts_off = if meta.version == 0 {
                ptr_sz * 3
            } else {
                ptr_sz * 2 + 4
            };
            let name_off = opts_off + 12;
            let Some(create_options) = read_u32_le(data, opts_off) else {
                return DecodedRecord::ParseFailure { probe: PROBE_FILE };
            };
            if create_options & NT_FILE_DIRECTORY_FILE != 0 {
                return DecodedRecord::Filtered;
            }
            let Some((name, _)) = read_utf16z(data, name_off) else {
                return DecodedRecord::ParseFailure { probe: PROBE_FILE };
            };
            // `Microsoft-Windows-Kernel-File` Event 12 frequently emits raw 24-bit
            // `CreateOptions` with the upper disposition byte set to 0, and Win32
            // `CreateFileW` never passes `FILE_SUPERSEDE` (0), so `disposition == 0`
            // must be treated as a non-write open rather than a write.
            let disposition = (create_options >> 24) & 0xff;
            let is_write = meta.event_id == 30
                || (disposition != 0 && disposition != NT_FILE_OPEN)
                || (create_options & NT_FILE_DELETE_ON_CLOSE != 0);
            (name, is_write)
        }
        // DeletePath (ID 26):
        // v0: Irp(ptr), ThreadId(ptr), FileObject(ptr), FileKey(ptr), ExtraInfo(ptr), InfoClass(4), FileName
        // v1: Irp(ptr), FileObject(ptr), FileKey(ptr), ExtraInfo(ptr), IssuingThreadId(4), InfoClass(4), FileName
        26 => {
            let name_off = if meta.version == 0 {
                ptr_sz * 5 + 4
            } else {
                ptr_sz * 4 + 8
            };
            let Some((name, _)) = read_utf16z(data, name_off) else {
                return DecodedRecord::ParseFailure { probe: PROBE_FILE };
            };
            (name, true)
        }
        // NameCreate (ID 10) populates the kernel file-name cache on reads and
        // metadata lookups, not writes; ignore along with unsubscribed event IDs.
        _ => return DecodedRecord::Filtered,
    };

    if raw_path.is_empty() {
        return DecodedRecord::Filtered;
    }
    let translated = mapper.translate(&raw_path);
    let path_buf = PathBuf::from(&translated);

    // Check honeytoken basename or file-identity watch first.
    let is_ht_basename = ht_watch.matches_basename(&translated);
    let matched_ht_inode = if is_ht_basename {
        bowery_platform::file_identity_for_path(&path_buf)
            .filter(|&(dev, ino)| ht_watch.matches_inode(dev, ino))
    } else {
        None
    };

    if let Some((dev, ino)) = matched_ht_inode
        && !write_intent
    {
        let comm = enrich::pid_comm(meta.header_pid).unwrap_or_default();
        return DecodedRecord::Emit {
            probe: PROBE_FILE,
            event: Event::FileOpen(FileOpen::from_honeytoken_inode(
                meta.header_pid,
                comm,
                dev,
                ino,
                false,
                meta.ts,
            )),
        };
    }

    let slash_norm = translated.replace('\\', "/");
    let sensitive_read =
        !write_intent && (is_ht_basename || file_watch::kernel_ships_read(&slash_norm));

    if !write_intent && !sensitive_read {
        return DecodedRecord::Filtered;
    }

    let comm = enrich::pid_comm(meta.header_pid).unwrap_or_default();
    DecodedRecord::Emit {
        probe: PROBE_FILE,
        event: Event::FileOpen(FileOpen {
            pid: meta.header_pid,
            comm,
            path: path_buf,
            flags: if write_intent {
                SYNTHETIC_O_WRONLY
            } else {
                SYNTHETIC_O_RDONLY
            },
            truncated: false,
            sensitive_read,
            ts: meta.ts,
        }),
    }
}

// ---------------------------------------------------------------------------
// Live Windows ETW Trace Session (`#[cfg(windows)]`)
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_etw {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt as _;
    use std::ptr;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use bowery_events::Event;
    use bowery_events::source::{
        DEFAULT_CHANNEL_CAPACITY, EventSource, HoneytokenWatchSink, PROBE_CONNECT, PROBE_EXEC,
        PROBE_EXIT, PROBE_FILE, PROBE_MODULE, ProbeHealth,
    };
    use tokio::sync::mpsc;
    use tokio::sync::mpsc::error::TrySendError;
    use tracing::{info, warn};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_SUCCESS,
    };
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    use windows_sys::Win32::System::Diagnostics::Etw::{
        CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_RECORD, EVENT_TRACE_CONTROL_QUERY,
        EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_INDEPENDENT_SESSION_MODE, EVENT_TRACE_LOGFILEW,
        EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW,
        PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE,
        ProcessTrace, StartTraceW, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
    };
    use windows_sys::core::GUID;

    use super::{
        DEFAULT_SESSION_NAME, DecodedRecord, EtwError, EtwHoneytokenWatch, GUID_KERNEL_FILE,
        GUID_KERNEL_NETWORK, GUID_KERNEL_PROCESS, KEYWORDS_KERNEL_FILE, KEYWORDS_KERNEL_NETWORK,
        KEYWORDS_KERNEL_PROCESS, NtPathMapper, ProviderKind, RecordMeta, decode_etw_record,
        system_time_from_filetime_100ns,
    };

    const INVALID_PROCESSTRACE_VALUE: u64 = u64::MAX;

    pub(super) fn query_system_dos_devices() -> NtPathMapper {
        let mut pairs = Vec::new();
        let mut buf = vec![0u16; 1024];
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", char::from(letter));
            let drive_w: Vec<u16> = std::ffi::OsStr::new(&drive)
                .encode_wide()
                .chain(Some(0))
                .collect();
            // SAFETY: `drive_w` is NUL-terminated and `buf` is a valid writable UTF-16 buffer.
            let chars = unsafe {
                QueryDosDeviceW(
                    drive_w.as_ptr(),
                    buf.as_mut_ptr(),
                    u32::try_from(buf.len()).unwrap_or(1024),
                )
            };
            if chars > 0 {
                let slice = &buf[..chars as usize];
                let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                let target = String::from_utf16_lossy(&slice[..end]);
                if !target.is_empty() {
                    pairs.push((target, drive));
                }
            }
        }
        NtPathMapper::from_pairs(pairs)
    }

    fn guid_from_le_bytes(b: [u8; 16]) -> GUID {
        GUID {
            data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            data2: u16::from_le_bytes([b[4], b[5]]),
            data3: u16::from_le_bytes([b[6], b[7]]),
            data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
        }
    }

    fn guid_to_le_bytes(g: GUID) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&g.data1.to_le_bytes());
        out[4..6].copy_from_slice(&g.data2.to_le_bytes());
        out[6..8].copy_from_slice(&g.data3.to_le_bytes());
        out[8..16].copy_from_slice(&g.data4);
        out
    }

    fn encode_wide_z(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(Some(0))
            .collect()
    }

    fn alloc_trace_properties(session_name_w: &[u16]) -> Vec<u64> {
        let base_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
        let name_bytes = session_name_w.len() * 2;
        let total = base_size + name_bytes;
        let mut buf = vec![0u64; total.div_ceil(8)];
        // SAFETY: `buf` is 8-byte aligned, zero-initialized, and at least `total` bytes.
        let props = unsafe { &mut *buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>() };
        props.Wnode.BufferSize = u32::try_from(buf.len() * 8).unwrap_or(0);
        // ClientContext = 2 selects SystemTime (FILETIME 100ns UTC) in EventHeader.TimeStamp.
        props.Wnode.ClientContext = 2;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.BufferSize = 64; // 64 KiB per ETW buffer
        props.MinimumBuffers = 16;
        props.MaximumBuffers = 64;
        props.FlushTimer = 1;
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_INDEPENDENT_SESSION_MODE;
        props.LoggerNameOffset = u32::try_from(base_size).unwrap_or(0);
        buf
    }

    fn stop_existing_session(session_w: &[u16]) {
        let mut buf = alloc_trace_properties(session_w);
        let props_ptr = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        // SAFETY: Stopping a named session if one exists; errors ignored when absent.
        let _ = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                session_w.as_ptr(),
                props_ptr,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
    }

    fn query_session_drops(session_w: &[u16]) -> Option<u64> {
        let mut buf = alloc_trace_properties(session_w);
        let props_ptr = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        // SAFETY: Queries live session counters into `props_ptr`.
        let status = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                session_w.as_ptr(),
                props_ptr,
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        // SAFETY: `props_ptr` points into `buf`.
        let props = unsafe { &*props_ptr };
        Some(u64::from(props.EventsLost) + u64::from(props.RealTimeBuffersLost))
    }

    struct CallbackContext {
        tx: mpsc::Sender<Event>,
        health: Arc<ProbeHealth>,
        mapper: NtPathMapper,
        ht_watch: Arc<EtwHoneytokenWatch>,
        self_pid: u32,
    }

    unsafe extern "system" fn on_event_record(record: *mut EVENT_RECORD) {
        if record.is_null() {
            return;
        }
        // SAFETY: ETW passes a valid `EVENT_RECORD` for the duration of the callback.
        let rec = unsafe { &*record };
        if rec.UserContext.is_null() {
            return;
        }
        // SAFETY: `UserContext` was set to `&mut CallbackContext` before `ProcessTrace` and
        // outlives `ProcessTrace` on the dedicated trace thread stack.
        let ctx = unsafe { &*(rec.UserContext.cast::<CallbackContext>()) };

        // Ignore our own file/network noise to avoid self-feedback loops.
        if rec.EventHeader.ProcessId == ctx.self_pid && rec.EventHeader.EventDescriptor.Id != 1 {
            return;
        }

        let guid_bytes = guid_to_le_bytes(rec.EventHeader.ProviderId);
        let Some(provider) = ProviderKind::from_guid_bytes(&guid_bytes) else {
            return;
        };

        let pointer_size =
            if u32::from(rec.EventHeader.Flags) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 {
                4
            } else {
                8
            };
        let user_data: &[u8] = if rec.UserData.is_null() || rec.UserDataLength == 0 {
            &[]
        } else {
            // SAFETY: `UserData` points to `UserDataLength` bytes owned by ETW during callback.
            unsafe {
                std::slice::from_raw_parts(
                    rec.UserData.cast::<u8>(),
                    usize::from(rec.UserDataLength),
                )
            }
        };

        let meta = RecordMeta {
            provider,
            event_id: rec.EventHeader.EventDescriptor.Id,
            version: rec.EventHeader.EventDescriptor.Version,
            header_pid: rec.EventHeader.ProcessId,
            pointer_size,
            ts: system_time_from_filetime_100ns(rec.EventHeader.TimeStamp),
        };

        match decode_etw_record(meta, user_data, &ctx.mapper, &ctx.ht_watch) {
            DecodedRecord::Emit { probe, event } => {
                let now_ms = u64::try_from(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis(),
                )
                .unwrap_or(0);
                ctx.health.record_event(probe, now_ms);
                if let Err(TrySendError::Closed(_)) = ctx.tx.try_send(event) {
                    // Pipeline closed; the async shutdown watcher will close the trace handle.
                }
            }
            DecodedRecord::Filtered => {}
            DecodedRecord::ParseFailure { probe } => {
                ctx.health.record_parse_failure(probe);
            }
        }
    }

    /// Real-time Windows ETW [`EventSource`].
    pub struct EtwEventSource {
        session_name: String,
        session_w: Vec<u16>,
        session_handle: CONTROLTRACE_HANDLE,
        health: Arc<ProbeHealth>,
        ht_watch: Arc<EtwHoneytokenWatch>,
        mapper: NtPathMapper,
    }

    impl std::fmt::Debug for EtwEventSource {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("EtwEventSource")
                .field("session_name", &self.session_name)
                .field("watching", &self.health.is_watching())
                .finish_non_exhaustive()
        }
    }

    impl EtwEventSource {
        /// Start the default `BoweryAgentEtw` real-time trace session and enable
        /// `Kernel-Process`, `Kernel-Network`, and `Kernel-File`.
        pub fn attach_default() -> Result<Self, EtwError> {
            Self::attach_named(DEFAULT_SESSION_NAME)
        }

        /// Start a named real-time ETW trace session.
        #[allow(clippy::too_many_lines)]
        pub fn attach_named(session_name: &str) -> Result<Self, EtwError> {
            let session_w = encode_wide_z(session_name);
            stop_existing_session(&session_w);

            let mut prop_buf = alloc_trace_properties(&session_w);
            let props_ptr = prop_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
            let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };

            // SAFETY: `session_w` is NUL-terminated and `props_ptr` has `Wnode.BufferSize` bytes.
            let mut status =
                unsafe { StartTraceW(&raw mut session_handle, session_w.as_ptr(), props_ptr) };
            if status == ERROR_ALREADY_EXISTS {
                stop_existing_session(&session_w);
                prop_buf = alloc_trace_properties(&session_w);
                let retry_ptr = prop_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
                // SAFETY: Retrying after stopping stale session.
                status =
                    unsafe { StartTraceW(&raw mut session_handle, session_w.as_ptr(), retry_ptr) };
            }
            if status == ERROR_ACCESS_DENIED {
                return Err(EtwError::AccessDenied {
                    session: session_name.to_string(),
                });
            }
            if status != ERROR_SUCCESS {
                return Err(EtwError::Win32 {
                    call: "StartTraceW",
                    code: status,
                });
            }

            let health = Arc::new(ProbeHealth::new());
            let level = u8::try_from(TRACE_LEVEL_INFORMATION).unwrap_or(4);

            // Enable Microsoft-Windows-Kernel-Process
            let proc_guid = guid_from_le_bytes(GUID_KERNEL_PROCESS);
            // SAFETY: `session_handle` is live and `proc_guid` is valid on stack.
            let rc_proc = unsafe {
                EnableTraceEx2(
                    session_handle,
                    &raw const proc_guid,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    level,
                    KEYWORDS_KERNEL_PROCESS,
                    0,
                    0,
                    ptr::null(),
                )
            };
            if rc_proc == ERROR_SUCCESS {
                health.mark_attached(PROBE_EXEC);
                health.mark_attached(PROBE_EXIT);
                health.mark_attached(PROBE_MODULE);
            } else {
                warn!(code = rc_proc, "EnableTraceEx2(Kernel-Process) failed");
            }

            // Enable Microsoft-Windows-Kernel-Network
            let net_guid = guid_from_le_bytes(GUID_KERNEL_NETWORK);
            // SAFETY: `session_handle` is live and `net_guid` is valid on stack.
            let rc_net = unsafe {
                EnableTraceEx2(
                    session_handle,
                    &raw const net_guid,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    level,
                    KEYWORDS_KERNEL_NETWORK,
                    0,
                    0,
                    ptr::null(),
                )
            };
            if rc_net == ERROR_SUCCESS {
                health.mark_attached(PROBE_CONNECT);
            } else {
                warn!(code = rc_net, "EnableTraceEx2(Kernel-Network) failed");
            }

            // Enable Microsoft-Windows-Kernel-File
            let file_guid = guid_from_le_bytes(GUID_KERNEL_FILE);
            // SAFETY: `session_handle` is live and `file_guid` is valid on stack.
            let rc_file = unsafe {
                EnableTraceEx2(
                    session_handle,
                    &raw const file_guid,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    level,
                    KEYWORDS_KERNEL_FILE,
                    0,
                    0,
                    ptr::null(),
                )
            };
            if rc_file == ERROR_SUCCESS {
                health.mark_attached(PROBE_FILE);
            } else {
                warn!(code = rc_file, "EnableTraceEx2(Kernel-File) failed");
            }

            if !health.is_watching() {
                stop_existing_session(&session_w);
                return Err(EtwError::Win32 {
                    call: "EnableTraceEx2",
                    code: rc_proc,
                });
            }

            health.set_kernel_drops(PROBE_EXEC, 0);
            info!(
                session = session_name,
                "attached Windows real-time ETW kernel providers"
            );

            Ok(Self {
                session_name: session_name.to_string(),
                session_w,
                session_handle,
                health,
                ht_watch: Arc::new(EtwHoneytokenWatch::new()),
                mapper: NtPathMapper::from_system(),
            })
        }

        #[must_use]
        pub fn session_name(&self) -> &str {
            &self.session_name
        }
    }

    impl Drop for EtwEventSource {
        fn drop(&mut self) {
            if self.session_handle.Value != 0 {
                stop_existing_session(&self.session_w);
            }
        }
    }

    impl EventSource for EtwEventSource {
        fn health(&self) -> Option<Arc<ProbeHealth>> {
            Some(self.health.clone())
        }

        fn honeytoken_watch(&self) -> Option<Arc<dyn HoneytokenWatchSink>> {
            Some(self.ht_watch.clone())
        }

        fn start(mut self: Box<Self>) -> mpsc::Receiver<Event> {
            let (tx, rx) = mpsc::channel(DEFAULT_CHANNEL_CAPACITY);
            let session_w = std::mem::take(&mut self.session_w);
            self.session_handle = CONTROLTRACE_HANDLE { Value: 0 };
            let health = self.health.clone();
            let ht_watch = self.ht_watch.clone();
            let mapper = self.mapper.clone();

            let mut logger_name = session_w.clone();
            let cb_ctx = Box::new(CallbackContext {
                tx: tx.clone(),
                health: health.clone(),
                mapper,
                ht_watch,
                self_pid: std::process::id(),
            });
            let cb_ctx_raw = Box::into_raw(cb_ctx);

            let mut logfile = EVENT_TRACE_LOGFILEW {
                LoggerName: logger_name.as_mut_ptr(),
                Context: cb_ctx_raw.cast::<c_void>(),
                ..EVENT_TRACE_LOGFILEW::default()
            };
            logfile.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(on_event_record);

            // SAFETY: `logfile` is initialized for a real-time `EVENT_RECORD` trace consumer.
            let trace_handle = unsafe { OpenTraceW(&raw mut logfile) };
            if trace_handle.Value == INVALID_PROCESSTRACE_VALUE || trace_handle.Value == 0 {
                // SAFETY: Reclaim `cb_ctx_raw` since `ProcessTrace` will never run.
                let _ = unsafe { Box::from_raw(cb_ctx_raw) };
                stop_existing_session(&session_w);
                health.mark_stopped("OpenTraceW failed for real-time ETW session");
                return rx;
            }

            let trace_val = trace_handle.Value;
            let session_for_poller = session_w.clone();
            let health_for_poller = health.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(10));
                loop {
                    tokio::select! {
                        () = tx.closed() => {
                            stop_existing_session(&session_for_poller);
                            // SAFETY: Closing `PROCESSTRACE_HANDLE` unblocks `ProcessTrace`.
                            let _ = unsafe { CloseTrace(PROCESSTRACE_HANDLE { Value: trace_val }) };
                            break;
                        }
                        _ = interval.tick() => {
                            if let Some(drops) = query_session_drops(&session_for_poller) {
                                health_for_poller.set_kernel_drops(PROBE_EXEC, drops);
                            }
                        }
                    }
                }
            });

            let cb_addr = cb_ctx_raw as usize;
            let spawn_res = std::thread::Builder::new()
                .name("bowery-etw-trace".into())
                .spawn(move || {
                    let handles = [PROCESSTRACE_HANDLE { Value: trace_val }];
                    // SAFETY: Blocks until the trace session stops or `CloseTrace` is called.
                    let rc = unsafe { ProcessTrace(handles.as_ptr(), 1, ptr::null(), ptr::null()) };
                    // SAFETY: `ProcessTrace` has returned, so no further callbacks can fire.
                    let _ = unsafe { Box::from_raw(cb_addr as *mut CallbackContext) };
                    let _ = unsafe { CloseTrace(PROCESSTRACE_HANDLE { Value: trace_val }) };
                    stop_existing_session(&session_w);
                    if rc == ERROR_SUCCESS {
                        health.mark_stopped("ETW trace session closed");
                    } else {
                        health.mark_stopped(format!("ProcessTrace exited with Win32 code {rc}"));
                    }
                });

            if let Err(e) = spawn_res {
                // SAFETY: Thread failed to spawn, so `ProcessTrace` never ran.
                let _ = unsafe { Box::from_raw(cb_ctx_raw) };
                let _ = unsafe { CloseTrace(PROCESSTRACE_HANDLE { Value: trace_val }) };
                stop_existing_session(&self.session_w);
                self.health
                    .mark_stopped(format!("spawning ETW consumer thread failed: {e}"));
            }

            rx
        }
    }
}

#[cfg(windows)]
pub use win_etw::EtwEventSource;

/// Stub `EtwEventSource` on non-Windows hosts so cross-platform code/tests can
/// reference the type uniformly when desired.
#[cfg(not(windows))]
#[derive(Debug)]
pub struct EtwEventSource {
    _priv: (),
}

#[cfg(not(windows))]
impl EtwEventSource {
    pub fn attach_default() -> Result<Self, EtwError> {
        Err(EtwError::UnsupportedPlatform)
    }
}

#[cfg(not(windows))]
impl bowery_events::source::EventSource for EtwEventSource {
    fn start(self: Box<Self>) -> tokio::sync::mpsc::Receiver<Event> {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        rx
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append_utf16z(buf: &mut Vec<u8>, s: &str) {
        for u in s.encode_utf16() {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
    }

    #[test]
    fn nt_path_mapper_translates_harddisk_volumes_and_dos_prefixes() {
        let mapper = NtPathMapper::from_pairs([
            (r"\Device\HarddiskVolume3", "C:"),
            (r"\Device\HarddiskVolume10", "D:"),
        ]);
        assert_eq!(
            mapper.translate(r"\Device\HarddiskVolume3\Windows\System32\cmd.exe"),
            r"C:\Windows\System32\cmd.exe"
        );
        // Longest-prefix-first prevents Volume10 from matching Volume1!
        assert_eq!(
            mapper.translate(r"\Device\HarddiskVolume10\data\secret.pem"),
            r"D:\data\secret.pem"
        );
        assert_eq!(
            mapper.translate(r"\??\C:\Users\alice\.ssh\id_rsa"),
            r"C:\Users\alice\.ssh\id_rsa"
        );
    }

    #[test]
    fn decodes_process_start_v4_with_inline_sid_and_process_stop_v2() {
        let mapper = NtPathMapper::from_pairs([(r"\Device\HarddiskVolume3", "C:")]);
        let ht = EtwHoneytokenWatch::new();

        // Build v4 ProcessStart payload:
        // ProcessID(4), ProcessSeq(8), CreateTime(8), ParentProcessID(4 @ 20),
        // ParentSeq(8), SessionID(4), Flags(4), ElevType(4), IsElev(4),
        // SID (Revision=1, SubAuthCount=2 -> 8 + 8 = 16 bytes @ 48..64), ImageName UTF-16z @ 64
        let mut payload = Vec::new();
        payload.extend_from_slice(&4242u32.to_le_bytes()); // pid
        payload.extend_from_slice(&100u64.to_le_bytes()); // seq
        payload.extend_from_slice(&133_500_000_000_000_000u64.to_le_bytes()); // create_time
        payload.extend_from_slice(&900u32.to_le_bytes()); // ppid
        payload.extend_from_slice(&99u64.to_le_bytes()); // parent_seq
        payload.extend_from_slice(&1u32.to_le_bytes()); // session
        payload.extend_from_slice(&0u32.to_le_bytes()); // flags
        payload.extend_from_slice(&1u32.to_le_bytes()); // elev_type
        payload.extend_from_slice(&0u32.to_le_bytes()); // is_elev
        // 16-byte SID (2 sub-authorities)
        payload.push(1); // Revision
        payload.push(2); // SubAuthorityCount = 2
        payload.extend_from_slice(&[0, 0, 0, 0, 0, 16]); // Mandatory Label Authority
        payload.extend_from_slice(&0x2000u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        append_utf16z(
            &mut payload,
            r"\Device\HarddiskVolume3\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        );

        let meta = RecordMeta {
            provider: ProviderKind::KernelProcess,
            event_id: 1,
            version: 4,
            header_pid: 900,
            pointer_size: 8,
            ts: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        };
        let DecodedRecord::Emit {
            probe,
            event: Event::ProcessExec(exec),
        } = decode_etw_record(meta, &payload, &mapper, &ht)
        else {
            panic!("expected ProcessExec");
        };
        assert_eq!(probe, PROBE_EXEC);
        assert_eq!(exec.pid, 4242);
        assert_eq!(exec.ppid, 900);
        assert_ne!(
            exec.uid, 0,
            "vanished or unreadable child PID must never fabricate uid 0 (SYSTEM/root)"
        );
        assert_eq!(exec.comm, "powershell.exe");
        assert_eq!(
            exec.exe_path.as_deref(),
            Some(Path::new(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
            ))
        );

        // ProcessStop v2: ProcessID(4), Seq(8), Create(8), Exit(8), ExitCode(4 @ 28)
        let mut stop = Vec::new();
        stop.extend_from_slice(&4242u32.to_le_bytes());
        stop.extend_from_slice(&100u64.to_le_bytes());
        stop.extend_from_slice(&1u64.to_le_bytes());
        stop.extend_from_slice(&2u64.to_le_bytes());
        stop.extend_from_slice(&(-1_073_741_510_i32).to_le_bytes());
        let stop_meta = RecordMeta {
            event_id: 2,
            version: 2,
            ..meta
        };
        let DecodedRecord::Emit {
            probe: exit_probe,
            event: Event::ProcessExit(exit),
        } = decode_etw_record(stop_meta, &stop, &mapper, &ht)
        else {
            panic!("expected ProcessExit");
        };
        assert_eq!(exit_probe, PROBE_EXIT);
        assert_eq!(exit.pid, 4242);
        assert_eq!(exit.exit_code, -1_073_741_510);
    }

    #[test]
    fn image_load_emits_kernel_sys_drivers_and_filters_user_dlls() {
        let mapper = NtPathMapper::from_pairs([(r"\Device\HarddiskVolume3", "C:")]);
        let ht = EtwHoneytokenWatch::new();

        let make_img = |target_pid: u32, img: &str| {
            let mut b = Vec::new();
            b.extend_from_slice(&0xffff_f800_1000_0000u64.to_le_bytes()); // ImageBase
            b.extend_from_slice(&0x14000u64.to_le_bytes()); // ImageSize
            b.extend_from_slice(&target_pid.to_le_bytes()); // ProcessID
            b.extend_from_slice(&0u32.to_le_bytes()); // Checksum
            b.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
            b.extend_from_slice(&0u64.to_le_bytes()); // DefaultBase
            append_utf16z(&mut b, img);
            b
        };

        let meta = RecordMeta {
            provider: ProviderKind::KernelProcess,
            event_id: 5,
            version: 0,
            header_pid: 4,
            pointer_size: 8,
            ts: UNIX_EPOCH,
        };

        // User-mode DLL load in normal PID -> Filtered
        let dll = make_img(1234, r"\Device\HarddiskVolume3\Windows\System32\ntdll.dll");
        assert!(matches!(
            decode_etw_record(meta, &dll, &mapper, &ht),
            DecodedRecord::Filtered
        ));

        // Kernel `.sys` driver load -> ModuleLoad
        let sys = make_img(0, r"\Device\HarddiskVolume3\Temp\byovd.sys");
        let DecodedRecord::Emit {
            probe,
            event: Event::ModuleLoad(m),
        } = decode_etw_record(meta, &sys, &mapper, &ht)
        else {
            panic!("expected ModuleLoad for .sys driver");
        };
        assert_eq!(probe, PROBE_MODULE);
        assert_eq!(m.name, r"C:\Temp\byovd.sys");
    }

    #[test]
    fn decodes_tcpv4_outbound_connect_and_tcpv6_inbound_accept() {
        let mapper = NtPathMapper::default();
        let ht = EtwHoneytokenWatch::new();

        // TCPv4 Outbound (ID 12): PID(4), size(4), daddr(4), saddr(4), dport(2 BE), sport(2 BE)
        let mut v4 = Vec::new();
        v4.extend_from_slice(&888u32.to_le_bytes());
        v4.extend_from_slice(&0u32.to_le_bytes());
        v4.extend_from_slice(&[10, 0, 0, 2]); // daddr
        v4.extend_from_slice(&[10, 0, 0, 1]); // saddr (local)
        v4.extend_from_slice(&445u16.to_be_bytes()); // dport
        v4.extend_from_slice(&51234u16.to_be_bytes()); // sport

        let meta_v4 = RecordMeta {
            provider: ProviderKind::KernelNetwork,
            event_id: 12,
            version: 0,
            header_pid: 888,
            pointer_size: 8,
            ts: UNIX_EPOCH,
        };
        let DecodedRecord::Emit {
            probe,
            event: Event::NetworkConnect(nc),
        } = decode_etw_record(meta_v4, &v4, &mapper, &ht)
        else {
            panic!("expected TCPv4 NetworkConnect");
        };
        assert_eq!(probe, PROBE_CONNECT);
        assert_eq!(nc.pid, 888);
        assert_eq!(nc.direction, NetDirection::Outbound);
        assert_eq!(nc.daddr, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(nc.local_addr, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(nc.dport, 445);
        assert_eq!(nc.local_port, 51234);

        // TCPv6 Inbound Accept (ID 31): PID must be cleared to 0 to match inbound invariant
        let mut v6 = Vec::new();
        v6.extend_from_slice(&4u32.to_le_bytes());
        v6.extend_from_slice(&0u32.to_le_bytes());
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&54000u16.to_be_bytes());
        v6.extend_from_slice(&22u16.to_be_bytes());
        let meta_v6 = RecordMeta {
            event_id: 31,
            ..meta_v4
        };
        let DecodedRecord::Emit {
            event: Event::NetworkConnect(nc6),
            ..
        } = decode_etw_record(meta_v6, &v6, &mapper, &ht)
        else {
            panic!("expected TCPv6 NetworkConnect");
        };
        assert_eq!(nc6.pid, 0, "inbound connections must carry pid=0");
        assert_eq!(nc6.direction, NetDirection::Inbound);
        assert_eq!(nc6.local_port, 22);
        assert_eq!(nc6.dport, 54000);
    }

    #[test]
    fn kernel_file_filters_benign_reads_and_emits_writes_sensitive_reads_and_honeytokens() {
        let mapper = NtPathMapper::from_pairs([(r"\Device\HarddiskVolume3", "C:")]);
        let ht = EtwHoneytokenWatch::new();
        ht.watch_basename("aws_canary_creds");

        let make_create_v1 = |disposition: u32, path: &str| {
            let mut b = Vec::new();
            b.extend_from_slice(&0u64.to_le_bytes()); // Irp
            b.extend_from_slice(&0u64.to_le_bytes()); // FileObject
            b.extend_from_slice(&100u32.to_le_bytes()); // IssuingThreadId
            let create_opts = (disposition << 24) | 0x0000_0020;
            b.extend_from_slice(&create_opts.to_le_bytes()); // CreateOptions
            b.extend_from_slice(&0u32.to_le_bytes()); // CreateAttributes
            b.extend_from_slice(&0u32.to_le_bytes()); // ShareAccess
            append_utf16z(&mut b, path);
            b
        };

        let meta = RecordMeta {
            provider: ProviderKind::KernelFile,
            event_id: 12,
            version: 1,
            header_pid: 777,
            pointer_size: 8,
            ts: UNIX_EPOCH,
        };

        // 1. Ordinary read open (FILE_OPEN = 1) on a normal README -> Filtered
        let benign = make_create_v1(
            NT_FILE_OPEN,
            r"\Device\HarddiskVolume3\Users\alice\Documents\notes.txt",
        );
        assert!(matches!(
            decode_etw_record(meta, &benign, &mapper, &ht),
            DecodedRecord::Filtered
        ));

        // 2. Read open (FILE_OPEN = 1) on an SSH private key -> Emits sensitive_read = true
        let ssh_read = make_create_v1(
            NT_FILE_OPEN,
            r"\Device\HarddiskVolume3\Users\alice\.ssh\id_ed25519",
        );
        let DecodedRecord::Emit {
            event: Event::FileOpen(fo_ssh),
            ..
        } = decode_etw_record(meta, &ssh_read, &mapper, &ht)
        else {
            panic!("expected sensitive read FileOpen on id_ed25519");
        };
        assert!(fo_ssh.sensitive_read);
        assert_eq!(fo_ssh.flags, 0);
        assert_eq!(fo_ssh.path, Path::new(r"C:\Users\alice\.ssh\id_ed25519"));

        // 3. Read open (FILE_OPEN = 1) on a watched honeytoken basename -> Emits sensitive_read = true
        let ht_read = make_create_v1(
            NT_FILE_OPEN,
            r"\Device\HarddiskVolume3\Users\alice\aws_canary_creds",
        );
        let DecodedRecord::Emit {
            event: Event::FileOpen(fo_ht),
            ..
        } = decode_etw_record(meta, &ht_read, &mapper, &ht)
        else {
            panic!("expected honeytoken read FileOpen");
        };
        assert!(fo_ht.sensitive_read);

        // 4. Write/overwrite open (FILE_OVERWRITE_IF = 5) -> Emits write flags
        let write_hosts = make_create_v1(
            5,
            r"\Device\HarddiskVolume3\Windows\System32\drivers\etc\hosts",
        );
        let DecodedRecord::Emit {
            event: Event::FileOpen(fo_w),
            ..
        } = decode_etw_record(meta, &write_hosts, &mapper, &ht)
        else {
            panic!("expected write FileOpen");
        };
        assert!(!fo_w.sensitive_read);
        assert_eq!(fo_w.flags, SYNTHETIC_O_WRONLY);
    }

    #[test]
    fn kernel_file_keyword_mask_disposition_zero_and_name_create() {
        let mapper = NtPathMapper::from_pairs([(r"\Device\HarddiskVolume3", "C:")]);
        let ht = EtwHoneytokenWatch::new();

        // Verify Kernel-File keyword mask matches Windows manifest:
        // CREATE (0x80) | DELETE_PATH (0x400) | CREATE_NEW_FILE (0x1000)
        assert_eq!(KEYWORDS_KERNEL_FILE, 0x80 | 0x400 | 0x1000);

        let make_create_v1 = |disposition: u32, path: &str| {
            let mut b = Vec::new();
            b.extend_from_slice(&0u64.to_le_bytes()); // Irp
            b.extend_from_slice(&0u64.to_le_bytes()); // FileObject
            b.extend_from_slice(&100u32.to_le_bytes()); // IssuingThreadId
            let create_opts = (disposition << 24) | 0x0000_0060;
            b.extend_from_slice(&create_opts.to_le_bytes()); // CreateOptions
            b.extend_from_slice(&0u32.to_le_bytes()); // CreateAttributes
            b.extend_from_slice(&0u32.to_le_bytes()); // ShareAccess
            append_utf16z(&mut b, path);
            b
        };

        let meta = RecordMeta {
            provider: ProviderKind::KernelFile,
            event_id: 12,
            version: 1,
            header_pid: 777,
            pointer_size: 8,
            ts: UNIX_EPOCH,
        };

        // Create (ID 12) with disposition=0 (raw 24-bit CreateOptions=0x60)
        // must be treated as a non-write open: benign path filtered,
        // sensitive path emitted as sensitive_read=true with flags=0.
        let benign_disp0 = make_create_v1(
            0,
            r"\Device\HarddiskVolume3\Users\julie\OneDrive\Desktop\100_FUJI\DSCF2841.JPG",
        );
        assert!(matches!(
            decode_etw_record(meta, &benign_disp0, &mapper, &ht),
            DecodedRecord::Filtered
        ));

        let aws_disp0 = make_create_v1(
            0,
            r"\Device\HarddiskVolume3\Temp\bowery-test\.aws\credentials",
        );
        let DecodedRecord::Emit {
            event: Event::FileOpen(fo_aws),
            ..
        } = decode_etw_record(meta, &aws_disp0, &mapper, &ht)
        else {
            panic!("expected sensitive read FileOpen on .aws\\credentials with disposition=0");
        };
        assert!(fo_aws.sensitive_read);
        assert_eq!(fo_aws.flags, 0);

        // NameCreate (ID 10) is kernel name-cache population, not a write.
        let mut name_create = Vec::new();
        name_create.extend_from_slice(&0u64.to_le_bytes()); // FileKey
        append_utf16z(
            &mut name_create,
            r"\Device\HarddiskVolume3\Users\julie\OneDrive\Desktop\100_FUJI\DSCF2841.JPG",
        );
        let name_meta = RecordMeta {
            event_id: 10,
            version: 0,
            ..meta
        };
        assert!(matches!(
            decode_etw_record(name_meta, &name_create, &mapper, &ht),
            DecodedRecord::Filtered
        ));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn live_windows_dos_device_mapper_and_etw_privilege_behavior() {
        let mapper = NtPathMapper::from_system();
        // C: must map to a real \Device\HarddiskVolumeN on the live Windows host!
        let probe = mapper.translate(r"\??\C:\Windows\System32\cmd.exe");
        assert_eq!(probe, r"C:\Windows\System32\cmd.exe");

        // Attempting to start a unique test session either succeeds cleanly (when
        // running elevated) or returns a clean AccessDenied without panicking.
        let session_name = format!("BoweryEtwTest_{}", std::process::id());
        match EtwEventSource::attach_named(&session_name) {
            Ok(src) => {
                use bowery_events::source::EventSource as _;
                let health = src.health().expect("health present");
                assert!(health.is_watching());
                let rx = Box::new(src).start();
                drop(rx);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(EtwError::AccessDenied { .. }) => {
                // Expected when running unprivileged in user context.
            }
            Err(other) => panic!("unexpected ETW error: {other}"),
        }
    }
}
