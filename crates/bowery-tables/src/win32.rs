//! Native Win32 host-state collectors for `bowery-tables` on Windows.
//!
//! Uses direct `ntdll`, `kernel32`, `advapi32`, `iphlpapi`, and `netapi32`
//! calls (zero subprocesses, sub-millisecond query latency) to populate the
//! shared Phase-9 SQL schemas on Windows endpoints and operator workstations.

#![allow(unsafe_code, clippy::struct_field_names)]

use std::ffi::{OsString, c_void};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStringExt as _;
use std::ptr;

type Handle = *mut c_void;

const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const UDP_TABLE_OWNER_PID: u32 = 1;
const MIB_TCP_STATE_LISTEN: u32 = 2;
const MIB_IF_TYPE_LOOPBACK: u32 = 24;
const FILTER_NORMAL_ACCOUNT: u32 = 0x0002;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME: u32 = 5;
/// Seconds between Windows FILETIME epoch (`1601-01-01`) and Unix epoch (`1970-01-01`).
const WINDOWS_TO_UNIX_EPOCH_SECS: u64 = 11_644_473_600;

#[repr(C)]
struct OsVersionInfoW {
    os_version_info_size: u32,
    major_version: u32,
    minor_version: u32,
    build_number: u32,
    platform_id: u32,
    csd_version: [u16; 128],
}

#[repr(C)]
struct MemoryStatusEx {
    length: u32,
    memory_load: u32,
    total_phys: u64,
    avail_phys: u64,
    total_page_file: u64,
    avail_page_file: u64,
    total_virtual: u64,
    avail_virtual: u64,
    avail_extended_virtual: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct FileTime {
    low_date_time: u32,
    high_date_time: u32,
}

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[repr(C)]
#[derive(Default)]
struct ProcessMemoryCounters {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
}

#[repr(C)]
struct MibIfRow {
    wsz_name: [u16; 256],
    dw_index: u32,
    dw_type: u32,
    dw_mtu: u32,
    dw_speed: u32,
    dw_phys_addr_len: u32,
    b_phys_addr: [u8; 8],
    dw_admin_status: u32,
    dw_oper_status: u32,
    dw_last_change: u32,
    dw_in_octets: u32,
    dw_in_ucast_pkts: u32,
    dw_in_nucast_pkts: u32,
    dw_in_discards: u32,
    dw_in_errors: u32,
    dw_in_unknown_protos: u32,
    dw_out_octets: u32,
    dw_out_ucast_pkts: u32,
    dw_out_nucast_pkts: u32,
    dw_out_discards: u32,
    dw_out_errors: u32,
    dw_out_qlen: u32,
    dw_descr_len: u32,
    b_descr: [u8; 256],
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

#[repr(C)]
#[derive(Clone, Copy)]
struct MibUdpRowOwnerPid {
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibUdp6RowOwnerPid {
    uc_local_addr: [u8; 16],
    dw_local_scope_id: u32,
    dw_local_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
struct UserInfo23 {
    usri23_name: *mut u16,
    usri23_full_name: *mut u16,
    usri23_comment: *mut u16,
    usri23_flags: u32,
    usri23_user_sid: *mut c_void,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const MAX_CMDLINE_BUF_BYTES: u32 = 64 * 1024;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetVersion(lp_version_information: *mut OsVersionInfoW) -> i32;
    fn NtQueryInformationProcess(
        process_handle: Handle,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetComputerNameExW(name_type: u32, lp_buffer: *mut u16, n_size: *mut u32) -> i32;
    fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> Handle;
    fn Process32FirstW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> Handle;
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
    fn K32GetProcessMemoryInfo(
        process: Handle,
        ppsmem_counters: *mut ProcessMemoryCounters,
        cb: u32,
    ) -> i32;
    fn GetLogicalDriveStringsW(n_buffer_length: u32, lp_buffer: *mut u16) -> u32;
    fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    fn GetVolumeInformationW(
        lp_root_path_name: *const u16,
        lp_volume_name_buffer: *mut u16,
        n_volume_name_size: u32,
        lp_volume_serial_number: *mut u32,
        lp_maximum_component_length: *mut u32,
        lp_file_system_flags: *mut u32,
        lp_file_system_name_buffer: *mut u16,
        n_file_system_name_size: u32,
    ) -> i32;
    fn K32EnumDeviceDrivers(lp_image_base: *mut *mut c_void, cb: u32, lpcb_needed: *mut u32)
    -> i32;
    fn K32GetDeviceDriverBaseNameW(
        image_base: *mut c_void,
        lp_base_name: *mut u16,
        n_size: u32,
    ) -> u32;
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetIfTable(p_if_table: *mut c_void, pdw_size: *mut u32, b_order: i32) -> u32;
    fn GetExtendedTcpTable(
        p_tcp_table: *mut c_void,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
    fn GetExtendedUdpTable(
        p_udp_table: *mut c_void,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

#[link(name = "netapi32")]
unsafe extern "system" {
    fn NetUserEnum(
        servername: *const u16,
        level: u32,
        filter: u32,
        bufptr: *mut *mut u8,
        prefmaxlen: u32,
        entriesread: *mut u32,
        totalentries: *mut u32,
        resume_handle: *mut u32,
    ) -> u32;
    fn NetApiBufferFree(buffer: *mut c_void) -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn GetSidSubAuthorityCount(p_sid: *mut c_void) -> *mut u8;
    fn GetSidSubAuthority(p_sid: *mut c_void, n_sub_authority: u32) -> *mut u32;
}

fn wide_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end])
        .to_string_lossy()
        .into_owned()
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: Caller passes NUL-terminated UTF-16 pointer.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `[ptr .. ptr + len]` is valid UTF-16.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

// ---------------------------------------------------------------------------
// os_version & system_info
// ---------------------------------------------------------------------------

pub(crate) struct WinOsVersion {
    pub id: String,
    pub name: String,
    pub version: String,
    pub version_id: String,
    pub build_id: String,
    pub pretty_name: String,
}

pub(crate) fn collect_os_version() -> WinOsVersion {
    let mut info = OsVersionInfoW {
        os_version_info_size: u32::try_from(std::mem::size_of::<OsVersionInfoW>()).unwrap_or(276),
        major_version: 10,
        minor_version: 0,
        build_number: 0,
        platform_id: 2,
        csd_version: [0u16; 128],
    };
    // SAFETY: `RtlGetVersion` populates `OsVersionInfoW` without version-lie shims.
    let _ = unsafe { RtlGetVersion(&raw mut info) };
    let win_gen = if info.major_version == 10 && info.build_number >= 22000 {
        "11"
    } else {
        "10"
    };
    let ver = format!(
        "{}.{}.{}",
        info.major_version, info.minor_version, info.build_number
    );
    let build = info.build_number.to_string();
    WinOsVersion {
        id: "windows".into(),
        name: "Microsoft Windows".into(),
        version: ver,
        version_id: win_gen.into(),
        build_id: build.clone(),
        pretty_name: format!("Microsoft Windows {win_gen} (Build {build})"),
    }
}

pub(crate) struct WinSysInfo {
    pub hostname: Option<String>,
    pub cpu_brand: Option<String>,
    pub cpu_logical_cores: Option<i64>,
    pub physical_memory_bytes: Option<i64>,
    pub kernel_version: Option<String>,
}

pub(crate) fn collect_system_info() -> WinSysInfo {
    let mut buf = [0u16; 256];
    let mut len = u32::try_from(buf.len()).unwrap_or(256);
    // SAFETY: `buf` has `len` `u16` elements.
    let hostname = if unsafe {
        GetComputerNameExW(
            COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME,
            buf.as_mut_ptr(),
            &raw mut len,
        )
    } != 0
        && len > 0
    {
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    } else {
        std::env::var("COMPUTERNAME").ok()
    };

    let mut mem = MemoryStatusEx {
        length: u32::try_from(std::mem::size_of::<MemoryStatusEx>()).unwrap_or(64),
        memory_load: 0,
        total_phys: 0,
        avail_phys: 0,
        total_page_file: 0,
        avail_page_file: 0,
        total_virtual: 0,
        avail_virtual: 0,
        avail_extended_virtual: 0,
    };
    // SAFETY: `mem.length` is initialized to `sizeof(MemoryStatusEx)`.
    let physical_memory_bytes = if unsafe { GlobalMemoryStatusEx(&raw mut mem) } != 0 {
        i64::try_from(mem.total_phys).ok()
    } else {
        None
    };

    let cpu_logical_cores = std::thread::available_parallelism()
        .ok()
        .and_then(|n| i64::try_from(n.get()).ok());
    let cpu_brand = std::env::var("PROCESSOR_IDENTIFIER").ok();
    let osv = collect_os_version();

    WinSysInfo {
        hostname,
        cpu_brand,
        cpu_logical_cores,
        physical_memory_bytes,
        kernel_version: Some(format!("NT {}", osv.version)),
    }
}

// ---------------------------------------------------------------------------
// processes
// ---------------------------------------------------------------------------

pub(crate) struct WinProcRow {
    pub pid: i64,
    pub ppid: Option<i64>,
    pub name: Option<String>,
    pub cmdline: Option<String>,
    pub exe_path: Option<String>,
    pub start_time_unix: Option<i64>,
    pub state: Option<String>,
    pub threads: Option<i64>,
    pub rss_bytes: Option<i64>,
    pub vsize_bytes: Option<i64>,
}

struct SnapGuard(Handle);
impl Drop for SnapGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid snapshot handle.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn query_handle_cmdline(h: Handle) -> Option<String> {
    let mut needed: u32 = 0;
    // SAFETY: Size probe for `ProcessCommandLineInformation` (60).
    let _ = unsafe {
        NtQueryInformationProcess(
            h,
            PROCESS_COMMAND_LINE_INFORMATION,
            ptr::null_mut(),
            0,
            &raw mut needed,
        )
    };
    if needed == 0 || needed > MAX_CMDLINE_BUF_BYTES {
        return None;
    }
    let mut buf = vec![0u64; (needed as usize + 64).div_ceil(8)];
    let buf_bytes = u32::try_from(buf.len() * 8).unwrap_or(needed);
    // SAFETY: `buf` is 8-byte aligned and `buf_bytes` bytes long.
    if unsafe {
        NtQueryInformationProcess(
            h,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr().cast::<c_void>(),
            buf_bytes,
            &raw mut needed,
        )
    } != 0
        || (buf.len() * 8) < std::mem::size_of::<UnicodeString>()
    {
        return None;
    }
    // SAFETY: `buf` starts with `UNICODE_STRING` whose `buffer` points inside `buf`.
    let us = unsafe { *(buf.as_ptr().cast::<UnicodeString>()) };
    let char_len = usize::from(us.length) / 2;
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start + buf.len() * 8;
    let str_start = us.buffer as usize;
    let str_end = str_start.saturating_add(char_len * 2);
    if char_len == 0
        || us.buffer.is_null()
        || str_start < buf_start
        || str_end > buf_end
        || !str_start.is_multiple_of(2)
    {
        return None;
    }
    // SAFETY: `[us.buffer .. us.buffer + char_len]` lies strictly inside `buf` and is 2-byte aligned.
    let slice = unsafe { std::slice::from_raw_parts(us.buffer, char_len) };
    let s = String::from_utf16_lossy(slice).trim().to_string();
    (!s.is_empty()).then_some(s)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn collect_processes(expose_cmdline: bool) -> Vec<WinProcRow> {
    // SAFETY: `CreateToolhelp32Snapshot` returns a snapshot handle or `INVALID_HANDLE_VALUE`.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Vec::new();
    }
    let _guard = SnapGuard(snap);

    let mut entry = ProcessEntry32W {
        dw_size: u32::try_from(std::mem::size_of::<ProcessEntry32W>()).unwrap_or(568),
        cnt_usage: 0,
        th32_process_id: 0,
        th32_default_heap_id: 0,
        th32_module_id: 0,
        cnt_threads: 0,
        th32_parent_process_id: 0,
        pc_pri_class_base: 0,
        dw_flags: 0,
        sz_exe_file: [0u16; 260],
    };

    let mut out = Vec::new();
    // SAFETY: `entry.dw_size` is initialized.
    if unsafe { Process32FirstW(snap, &raw mut entry) } == 0 {
        return out;
    }

    let self_pid = std::process::id();
    loop {
        let pid = entry.th32_process_id;
        let name = wide_slice_to_string(&entry.sz_exe_file);
        let mut exe_path = None;
        let mut start_time_unix = None;
        let mut rss_bytes = None;
        let mut vsize_bytes = None;

        // SAFETY: Best-effort limited query handle; may return null for protected processes.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        let handle_cmdline = if h.is_null() {
            None
        } else {
            let mut img = [0u16; 1024];
            let mut img_len = u32::try_from(img.len()).unwrap_or(1024);
            // SAFETY: `h` has `PROCESS_QUERY_LIMITED_INFORMATION`.
            if unsafe { QueryFullProcessImageNameW(h, 0, img.as_mut_ptr(), &raw mut img_len) } != 0
                && img_len > 0
            {
                exe_path = Some(String::from_utf16_lossy(&img[..img_len as usize]));
            }
            let mut creation = FileTime::default();
            let mut exit = FileTime::default();
            let mut kern = FileTime::default();
            let mut usr = FileTime::default();
            // SAFETY: `h` is valid and output pointers are stack-allocated.
            if unsafe {
                GetProcessTimes(
                    h,
                    &raw mut creation,
                    &raw mut exit,
                    &raw mut kern,
                    &raw mut usr,
                )
            } != 0
            {
                let ticks =
                    (u64::from(creation.high_date_time) << 32) | u64::from(creation.low_date_time);
                let win_secs = ticks / 10_000_000;
                if let Some(unix_secs) = win_secs.checked_sub(WINDOWS_TO_UNIX_EPOCH_SECS) {
                    start_time_unix = i64::try_from(unix_secs).ok();
                }
            }
            let mut mem = ProcessMemoryCounters {
                cb: u32::try_from(std::mem::size_of::<ProcessMemoryCounters>()).unwrap_or(72),
                ..Default::default()
            };
            // SAFETY: `mem.cb` is initialized.
            if unsafe { K32GetProcessMemoryInfo(h, &raw mut mem, mem.cb) } != 0 {
                rss_bytes = i64::try_from(mem.working_set_size).ok();
                vsize_bytes = i64::try_from(mem.pagefile_usage).ok();
            }
            let live_cmdline = if expose_cmdline {
                query_handle_cmdline(h)
            } else {
                None
            };
            // SAFETY: Closing `h` opened above.
            unsafe {
                CloseHandle(h);
            }
            live_cmdline
        };

        let cmdline = if !expose_cmdline {
            None
        } else if let Some(c) = handle_cmdline {
            Some(c)
        } else if pid == self_pid {
            let args: Vec<String> = std::env::args().collect();
            (!args.is_empty()).then(|| args.join(" "))
        } else {
            exe_path.clone()
        };

        out.push(WinProcRow {
            pid: i64::from(pid),
            ppid: Some(i64::from(entry.th32_parent_process_id)),
            name: (!name.is_empty()).then_some(name),
            cmdline,
            exe_path,
            start_time_unix,
            state: Some("R".into()),
            threads: Some(i64::from(entry.cnt_threads)),
            rss_bytes,
            vsize_bytes,
        });

        // SAFETY: Advancing snapshot cursor with same `entry`.
        if unsafe { Process32NextW(snap, &raw mut entry) } == 0 {
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// mounts (logical volumes)
// ---------------------------------------------------------------------------

pub(crate) struct WinMountRow {
    pub mount_id: i64,
    pub device: String,
    pub fs_type: Option<String>,
    pub mount_point: String,
}

pub(crate) fn collect_mounts() -> Vec<WinMountRow> {
    let mut buf = [0u16; 512];
    // SAFETY: `buf` has 512 UTF-16 code units.
    let len = unsafe { GetLogicalDriveStringsW(511, buf.as_mut_ptr()) } as usize;
    if len == 0 || len >= buf.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut idx = 0i64;
    for slice in buf[..len].split(|&c| c == 0) {
        if slice.is_empty() {
            continue;
        }
        idx += 1;
        let root_str = OsString::from_wide(slice).to_string_lossy().into_owned();
        let root_nul: Vec<u16> = slice.iter().copied().chain(Some(0)).collect();
        // Only query volume metadata on local fixed/RAM disks (`3` = DRIVE_FIXED,
        // `6` = DRIVE_RAMDISK) so disconnected SMB shares never stall SQL queries.
        // SAFETY: `root_nul` is NUL-terminated UTF-16.
        let drive_type = unsafe { GetDriveTypeW(root_nul.as_ptr()) };
        let (device, fs_type) = if drive_type == 3 || drive_type == 6 {
            let mut vol_name = [0u16; 128];
            let mut fs_name = [0u16; 64];
            // SAFETY: `root_nul` is NUL-terminated and output buffers match their lengths.
            let ok = unsafe {
                GetVolumeInformationW(
                    root_nul.as_ptr(),
                    vol_name.as_mut_ptr(),
                    128,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    fs_name.as_mut_ptr(),
                    64,
                )
            };
            if ok != 0 {
                let v = wide_slice_to_string(&vol_name);
                let f = wide_slice_to_string(&fs_name);
                (
                    if v.is_empty() { root_str.clone() } else { v },
                    (!f.is_empty()).then_some(f),
                )
            } else {
                (root_str.clone(), None)
            }
        } else {
            (root_str.clone(), None)
        };
        out.push(WinMountRow {
            mount_id: idx,
            device,
            fs_type,
            mount_point: root_str,
        });
    }
    out
}

// ---------------------------------------------------------------------------
// interfaces
// ---------------------------------------------------------------------------

pub(crate) struct WinInterfaceRow {
    pub name: String,
    pub mac: Option<String>,
    pub mtu: Option<i64>,
    pub operstate: Option<String>,
    pub flags: Option<String>,
}

pub(crate) fn collect_interfaces() -> Vec<WinInterfaceRow> {
    let mut size: u32 = 0;
    // SAFETY: Probing `MIB_IFTABLE` byte size.
    let status = unsafe { GetIfTable(ptr::null_mut(), &raw mut size, 0) };
    if status != ERROR_INSUFFICIENT_BUFFER || size < 4 {
        return vec![WinInterfaceRow {
            name: "lo".into(),
            mac: Some("00:00:00:00:00:00".into()),
            mtu: Some(1500),
            operstate: Some("up".into()),
            flags: Some("0x18".into()),
        }];
    }
    let mut buf = vec![0u64; (size as usize).div_ceil(8)];
    // SAFETY: `buf` is 8-byte aligned and `>= size` bytes.
    if unsafe { GetIfTable(buf.as_mut_ptr().cast::<c_void>(), &raw mut size, 0) } != 0 {
        return Vec::new();
    }
    // SAFETY: `MIB_IFTABLE` begins with `dwNumEntries: u32` followed by `MibIfRow` array.
    let count = unsafe { *(buf.as_ptr().cast::<u32>()) } as usize;
    let rows_ptr = unsafe { buf.as_ptr().cast::<u32>().add(1).cast::<MibIfRow>() };
    let max_fit = (buf.len() * 8).saturating_sub(4) / std::mem::size_of::<MibIfRow>();
    let count = count.min(max_fit);

    let mut out = Vec::with_capacity(count);
    let mut saw_lo = false;
    for i in 0..count {
        // SAFETY: `i < count <= max_fit` within `buf`.
        let row = unsafe { &*rows_ptr.add(i) };
        let name = if row.dw_type == MIB_IF_TYPE_LOOPBACK && !saw_lo {
            saw_lo = true;
            "lo".to_string()
        } else {
            let desc_len = (row.dw_descr_len as usize).min(row.b_descr.len());
            let desc = String::from_utf8_lossy(&row.b_descr[..desc_len])
                .trim_end_matches('\0')
                .trim()
                .to_string();
            if desc.is_empty() {
                format!("eth{}", row.dw_index)
            } else {
                desc
            }
        };
        let mac_len = (row.dw_phys_addr_len as usize).min(row.b_phys_addr.len());
        let mac = if mac_len == 0 {
            Some("00:00:00:00:00:00".into())
        } else {
            Some(
                row.b_phys_addr[..mac_len]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(":"),
            )
        };
        let oper = if row.dw_oper_status >= 4 {
            "up"
        } else {
            "down"
        };
        out.push(WinInterfaceRow {
            name,
            mac,
            mtu: Some(i64::from(row.dw_mtu)),
            operstate: Some(oper.into()),
            flags: Some(format!("0x{:x}", row.dw_type)),
        });
    }
    if !saw_lo {
        out.push(WinInterfaceRow {
            name: "lo".into(),
            mac: Some("00:00:00:00:00:00".into()),
            mtu: Some(1500),
            operstate: Some("up".into()),
            flags: Some("0x18".into()),
        });
    }
    out
}

// ---------------------------------------------------------------------------
// listening_ports & process_open_sockets
// ---------------------------------------------------------------------------

pub(crate) struct WinSocketSnapshot {
    pub pid: i64,
    pub family: i64,
    pub protocol: &'static str,
    pub local_address: String,
    pub local_port: i64,
    pub remote_address: String,
    pub remote_port: i64,
    pub state: String,
    pub is_listening: bool,
    pub inode: i64,
}

fn net_port_u32(raw_be: u32) -> i64 {
    #[allow(clippy::cast_possible_truncation)]
    let p = u16::from_be((raw_be & 0xffff) as u16);
    i64::from(p)
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "Closed",
        2 => "Listen",
        3 => "SynSent",
        4 => "SynRecv",
        5 => "Established",
        6 => "FinWait1",
        7 => "FinWait2",
        8 => "CloseWait",
        9 => "Closing",
        10 => "LastAck",
        11 => "TimeWait",
        12 => "Close",
        _ => "Unknown",
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn collect_sockets() -> Vec<WinSocketSnapshot> {
    let mut out = Vec::new();
    let mut next_inode: i64 = 1;

    // TCPv4
    if let Some(buf) = fetch_tcp_table(AF_INET) {
        // SAFETY: `MIB_TCPTABLE_OWNER_PID` starts with `dwNumEntries: u32` then rows.
        let count = unsafe { *(buf.as_ptr().cast::<u32>()) } as usize;
        let ptr = unsafe {
            buf.as_ptr()
                .cast::<u32>()
                .add(1)
                .cast::<MibTcpRowOwnerPid>()
        };
        let max_fit = (buf.len() * 8).saturating_sub(4) / std::mem::size_of::<MibTcpRowOwnerPid>();
        for i in 0..count.min(max_fit) {
            // SAFETY: `i < max_fit`.
            let r = unsafe { *ptr.add(i) };
            let ino = next_inode;
            next_inode += 1;
            out.push(WinSocketSnapshot {
                pid: i64::from(r.dw_owning_pid),
                family: 4,
                protocol: "tcp",
                local_address: Ipv4Addr::from(r.dw_local_addr.to_ne_bytes()).to_string(),
                local_port: net_port_u32(r.dw_local_port),
                remote_address: Ipv4Addr::from(r.dw_remote_addr.to_ne_bytes()).to_string(),
                remote_port: net_port_u32(r.dw_remote_port),
                state: tcp_state_name(r.dw_state).into(),
                is_listening: r.dw_state == MIB_TCP_STATE_LISTEN,
                inode: ino,
            });
        }
    }

    // TCPv6
    if let Some(buf) = fetch_tcp_table(AF_INET6) {
        // SAFETY: `MIB_TCP6TABLE_OWNER_PID` starts with `dwNumEntries: u32` then rows.
        let count = unsafe { *(buf.as_ptr().cast::<u32>()) } as usize;
        let ptr = unsafe {
            buf.as_ptr()
                .cast::<u32>()
                .add(1)
                .cast::<MibTcp6RowOwnerPid>()
        };
        let max_fit = (buf.len() * 8).saturating_sub(4) / std::mem::size_of::<MibTcp6RowOwnerPid>();
        for i in 0..count.min(max_fit) {
            // SAFETY: `i < max_fit`.
            let r = unsafe { *ptr.add(i) };
            let ino = next_inode;
            next_inode += 1;
            out.push(WinSocketSnapshot {
                pid: i64::from(r.dw_owning_pid),
                family: 6,
                protocol: "tcp6",
                local_address: Ipv6Addr::from(r.uc_local_addr).to_string(),
                local_port: net_port_u32(r.dw_local_port),
                remote_address: Ipv6Addr::from(r.uc_remote_addr).to_string(),
                remote_port: net_port_u32(r.dw_remote_port),
                state: tcp_state_name(r.dw_state).into(),
                is_listening: r.dw_state == MIB_TCP_STATE_LISTEN,
                inode: ino,
            });
        }
    }

    // UDPv4
    if let Some(buf) = fetch_udp_table(AF_INET) {
        // SAFETY: `MIB_UDPTABLE_OWNER_PID` starts with `dwNumEntries: u32` then rows.
        let count = unsafe { *(buf.as_ptr().cast::<u32>()) } as usize;
        let ptr = unsafe {
            buf.as_ptr()
                .cast::<u32>()
                .add(1)
                .cast::<MibUdpRowOwnerPid>()
        };
        let max_fit = (buf.len() * 8).saturating_sub(4) / std::mem::size_of::<MibUdpRowOwnerPid>();
        for i in 0..count.min(max_fit) {
            // SAFETY: `i < max_fit`.
            let r = unsafe { *ptr.add(i) };
            let ino = next_inode;
            next_inode += 1;
            out.push(WinSocketSnapshot {
                pid: i64::from(r.dw_owning_pid),
                family: 4,
                protocol: "udp",
                local_address: Ipv4Addr::from(r.dw_local_addr.to_ne_bytes()).to_string(),
                local_port: net_port_u32(r.dw_local_port),
                remote_address: "0.0.0.0".into(),
                remote_port: 0,
                state: "Close".into(),
                is_listening: true,
                inode: ino,
            });
        }
    }

    // UDPv6
    if let Some(buf) = fetch_udp_table(AF_INET6) {
        // SAFETY: `MIB_UDP6TABLE_OWNER_PID` starts with `dwNumEntries: u32` then rows.
        let count = unsafe { *(buf.as_ptr().cast::<u32>()) } as usize;
        let ptr = unsafe {
            buf.as_ptr()
                .cast::<u32>()
                .add(1)
                .cast::<MibUdp6RowOwnerPid>()
        };
        let max_fit = (buf.len() * 8).saturating_sub(4) / std::mem::size_of::<MibUdp6RowOwnerPid>();
        for i in 0..count.min(max_fit) {
            // SAFETY: `i < max_fit`.
            let r = unsafe { *ptr.add(i) };
            let ino = next_inode;
            next_inode += 1;
            out.push(WinSocketSnapshot {
                pid: i64::from(r.dw_owning_pid),
                family: 6,
                protocol: "udp6",
                local_address: Ipv6Addr::from(r.uc_local_addr).to_string(),
                local_port: net_port_u32(r.dw_local_port),
                remote_address: "::".into(),
                remote_port: 0,
                state: "Close".into(),
                is_listening: true,
                inode: ino,
            });
        }
    }

    out
}

fn fetch_tcp_table(af: u32) -> Option<Vec<u64>> {
    let mut size: u32 = 0;
    // SAFETY: Probing required buffer size.
    let status = unsafe {
        GetExtendedTcpTable(
            ptr::null_mut(),
            &raw mut size,
            0,
            af,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != ERROR_INSUFFICIENT_BUFFER || size < 4 {
        return None;
    }
    let mut buf = vec![0u64; (size as usize + 256).div_ceil(8)];
    size = u32::try_from(buf.len() * 8).unwrap_or(size);
    // SAFETY: `buf` is 8-byte aligned with `size` bytes.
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

fn fetch_udp_table(af: u32) -> Option<Vec<u64>> {
    let mut size: u32 = 0;
    // SAFETY: Probing required buffer size.
    let status = unsafe {
        GetExtendedUdpTable(
            ptr::null_mut(),
            &raw mut size,
            0,
            af,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if status != ERROR_INSUFFICIENT_BUFFER || size < 4 {
        return None;
    }
    let mut buf = vec![0u64; (size as usize + 256).div_ceil(8)];
    size = u32::try_from(buf.len() * 8).unwrap_or(size);
    // SAFETY: `buf` is 8-byte aligned with `size` bytes.
    if unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr().cast::<c_void>(),
            &raw mut size,
            0,
            af,
            UDP_TABLE_OWNER_PID,
            0,
        )
    } != 0
    {
        return None;
    }
    Some(buf)
}

// ---------------------------------------------------------------------------
// users & kernel_modules
// ---------------------------------------------------------------------------

pub(crate) struct WinUserRow {
    pub username: String,
    pub uid: i64,
    pub gid: i64,
    pub gecos: String,
    pub directory: String,
    pub shell: String,
}

unsafe fn rid_from_sid(sid_ptr: *mut c_void) -> Option<i64> {
    if sid_ptr.is_null() {
        return None;
    }
    // SAFETY: Caller passes a valid `PSID` from `NetUserEnum` level 23.
    let count_ptr = unsafe { GetSidSubAuthorityCount(sid_ptr) };
    if count_ptr.is_null() {
        return None;
    }
    // SAFETY: `count_ptr` points into the SID header.
    let count = unsafe { *count_ptr };
    if count == 0 {
        return None;
    }
    // SAFETY: Reading the trailing RID sub-authority (`count - 1`).
    let rid_ptr = unsafe { GetSidSubAuthority(sid_ptr, u32::from(count - 1)) };
    if rid_ptr.is_null() {
        return None;
    }
    // SAFETY: `rid_ptr` points inside the SID buffer.
    Some(i64::from(unsafe { *rid_ptr }))
}

pub(crate) fn collect_users() -> Vec<WinUserRow> {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let cmd_shell = format!(r"{sys_root}\System32\cmd.exe");
    let mut out = vec![WinUserRow {
        username: "SYSTEM".into(),
        uid: 0,
        gid: 18,
        gecos: "NT AUTHORITY\\SYSTEM".into(),
        directory: format!(r"{sys_root}\System32\config\systemprofile"),
        shell: cmd_shell.clone(),
    }];

    let mut buf_ptr: *mut u8 = ptr::null_mut();
    let mut entries_read: u32 = 0;
    let mut total_entries: u32 = 0;
    // SAFETY: `NetUserEnum` level 23 returns local SAM `UserInfo23` with inline `PSID` (no LSA RPC), freed via `NetApiBufferFree`.
    let status = unsafe {
        NetUserEnum(
            ptr::null(),
            23,
            FILTER_NORMAL_ACCOUNT,
            &raw mut buf_ptr,
            u32::MAX,
            &raw mut entries_read,
            &raw mut total_entries,
            ptr::null_mut(),
        )
    };
    if status == 0 && !buf_ptr.is_null() {
        let arr = buf_ptr.cast::<c_void>().cast::<UserInfo23>();
        for i in 0..(entries_read as usize) {
            // SAFETY: `i < entries_read` returned by `NetUserEnum`.
            let item = unsafe { &*arr.add(i) };
            let name = unsafe { wide_ptr_to_string(item.usri23_name) };
            if name.is_empty() {
                continue;
            }
            let full = unsafe { wide_ptr_to_string(item.usri23_full_name) };
            let rid = unsafe { rid_from_sid(item.usri23_user_sid) }
                .unwrap_or(1000 + i64::try_from(i).unwrap_or(0));
            out.push(WinUserRow {
                gecos: if full.is_empty() { name.clone() } else { full },
                directory: format!(r"C:\Users\{name}"),
                username: name,
                uid: rid,
                gid: 513,
                shell: cmd_shell.clone(),
            });
        }
        // SAFETY: Freeing buffer allocated by `NetUserEnum`.
        unsafe {
            NetApiBufferFree(buf_ptr.cast::<c_void>());
        }
    }
    out
}

pub(crate) struct WinDriverRow {
    pub name: String,
    pub address: String,
}

pub(crate) fn collect_kernel_modules() -> Vec<WinDriverRow> {
    let mut needed: u32 = 0;
    // SAFETY: Probing needed array byte size for loaded kernel drivers.
    if unsafe { K32EnumDeviceDrivers(ptr::null_mut(), 0, &raw mut needed) } == 0 || needed == 0 {
        return Vec::new();
    }
    let ptr_size = std::mem::size_of::<*mut c_void>();
    let cap = (needed as usize) / ptr_size + 16;
    let mut bases: Vec<*mut c_void> = vec![ptr::null_mut(); cap];
    let cb = u32::try_from(bases.len() * ptr_size).unwrap_or(needed);
    // SAFETY: `bases` holds `cb` bytes.
    if unsafe { K32EnumDeviceDrivers(bases.as_mut_ptr(), cb, &raw mut needed) } == 0 {
        return Vec::new();
    }
    let count = ((needed as usize) / ptr_size).min(bases.len());
    let mut out = Vec::with_capacity(count);
    let mut name_buf = [0u16; 260];
    for &base in &bases[..count] {
        if base.is_null() {
            continue;
        }
        // SAFETY: Querying driver base name into 260-element UTF-16 buffer.
        let n = unsafe { K32GetDeviceDriverBaseNameW(base, name_buf.as_mut_ptr(), 260) } as usize;
        if n > 0 && n < name_buf.len() {
            let name = String::from_utf16_lossy(&name_buf[..n]);
            out.push(WinDriverRow {
                name,
                address: format!("0x{:016x}", base as usize),
            });
        }
    }
    out
}
