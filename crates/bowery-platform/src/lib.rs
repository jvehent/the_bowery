//! Cross-platform security, path, file-identity, and terminal primitives for
//! The Bowery.
//!
//! Centralises the low-level OS boundaries that previously lived in scattered
//! `#[cfg(unix)]` blocks:
//! - **Private file & directory persistence** (`0600` / `0700` + `O_NOFOLLOW`
//!   on Unix; protected owner/`SYSTEM`/`Administrators` NTFS DACLs +
//!   `FILE_FLAG_OPEN_REPARSE_POINT` symlink/junction rejection on Windows).
//! - **Unspoofable on-disk file identity** (`(kernel_dev, ino)` on Linux,
//!   `(st_dev, st_ino)` on macOS/BSD, `(VolumeSerialNumber, FileIndex)` on
//!   Windows NTFS).
//! - **User home & system state directories** (`HOME` with Windows
//!   `USERPROFILE` fallback, tilde expansion, OS-appropriate config/state
//!   defaults).
//! - **TUI `stderr` redirection** (`isatty` + `dup2` on Unix; `IsTerminal` +
//!   `SetStdHandle` on Windows).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Paths & Home Resolution
// ---------------------------------------------------------------------------

/// Resolve the current user's home directory across Linux, macOS, and Windows.
///
/// Checks `HOME` first (honouring test overrides on all platforms), then falls
/// back to `USERPROFILE` and `HOMEDRIVE` + `HOMEPATH` on Windows.
#[must_use]
pub fn user_home_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home));
    }
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE")
            && !profile.is_empty()
        {
            return Some(PathBuf::from(profile));
        }
        if let (Some(drive), Some(path)) =
            (std::env::var_os("HOMEDRIVE"), std::env::var_os("HOMEPATH"))
            && !drive.is_empty()
            && !path.is_empty()
        {
            let mut p = PathBuf::from(drive);
            p.push(path);
            return Some(p);
        }
    }
    None
}

/// Default operator state directory (`~/.bowery` or `%USERPROFILE%\.bowery`).
#[must_use]
pub fn bowery_user_dir() -> Option<PathBuf> {
    user_home_dir().map(|h| h.join(".bowery"))
}

/// Expand a leading `~`, `~/...`, or `~\...` against [`user_home_dir`].
///
/// Leaves paths that do not begin with `~` (or when no home directory is
/// available) untouched.
#[must_use]
pub fn expand_tilde(path: &Path) -> PathBuf {
    let Some(s) = path.to_str() else {
        return path.to_path_buf();
    };
    if s == "~" {
        return user_home_dir().unwrap_or_else(|| path.to_path_buf());
    }
    if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\"))
        && let Some(home) = user_home_dir()
    {
        return home.join(rest);
    }
    path.to_path_buf()
}

/// Default `bowery-agent` config path on the target OS.
#[must_use]
pub const fn default_agent_config_path() -> &'static str {
    #[cfg(windows)]
    {
        r"C:\ProgramData\Bowery\agent.toml"
    }
    #[cfg(not(windows))]
    {
        "/etc/bowery/agent.toml"
    }
}

/// Default `bowery-agent` state directory on the target OS.
#[must_use]
pub const fn default_agent_state_dir() -> &'static str {
    #[cfg(windows)]
    {
        r"C:\ProgramData\Bowery"
    }
    #[cfg(target_os = "macos")]
    {
        "/Library/Application Support/Bowery"
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        "/var/lib/bowery"
    }
}

/// Default `bowery-dropbox` config path on the target OS.
#[must_use]
pub const fn default_dropbox_config_path() -> &'static str {
    #[cfg(windows)]
    {
        r"C:\ProgramData\Bowery\dropbox.toml"
    }
    #[cfg(not(windows))]
    {
        "/etc/bowery/dropbox.toml"
    }
}

/// Default `bowery-dropbox` state directory on the target OS.
#[must_use]
pub const fn default_dropbox_state_dir() -> &'static str {
    #[cfg(windows)]
    {
        r"C:\ProgramData\BoweryDropbox"
    }
    #[cfg(target_os = "macos")]
    {
        "/Library/Application Support/BoweryDropbox"
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        "/var/lib/bowery-dropbox"
    }
}

// ---------------------------------------------------------------------------
// File Identity: (dev, ino) / (VolumeSerialNumber, FileIndex)
// ---------------------------------------------------------------------------

/// Re-encode a Linux userspace `st_dev` (`stat(2)`) into the kernel's internal
/// `super_block.s_dev` (`MKDEV(major, minor)`).
#[must_use]
pub const fn linux_kernel_dev_from_stat_dev(st_dev: u64) -> u64 {
    let major = ((st_dev >> 8) & 0x0fff) | ((st_dev >> 32) & !0x0fff);
    let minor = (st_dev & 0xff) | ((st_dev >> 12) & !0xff);
    (major << 20) | minor
}

/// Extract an unspoofable `(device_or_volume, file_id_or_inode)` pair from an
/// already-open [`File`].
#[must_use]
pub fn file_identity_from_handle(file: &File) -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt as _;
        file.metadata()
            .ok()
            .map(|m| (linux_kernel_dev_from_stat_dev(m.dev()), m.ino()))
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::os::unix::fs::MetadataExt as _;
        file.metadata().ok().map(|m| (m.dev(), m.ino()))
    }
    #[cfg(windows)]
    {
        win32::file_id_from_handle(file).ok()
    }
}

/// Extract an unspoofable `(device_or_volume, file_id_or_inode)` pair for
/// `path` without following a terminal symlink/reparse point when avoidable.
#[must_use]
pub fn file_identity_for_path(path: &Path) -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt as _;
        fs::metadata(path)
            .ok()
            .map(|m| (linux_kernel_dev_from_stat_dev(m.dev()), m.ino()))
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::os::unix::fs::MetadataExt as _;
        fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
    }
    #[cfg(windows)]
    {
        let file = OpenOptions::new().read(true).open(path).ok()?;
        win32::file_id_from_handle(&file).ok()
    }
}

// ---------------------------------------------------------------------------
// Private File & Directory Security
// ---------------------------------------------------------------------------

/// Reason a secret, key, or database file failed private-storage validation.
#[derive(Debug)]
pub enum PrivateFileError {
    Io(io::Error),
    /// Path is a symbolic link or NTFS reparse point / junction.
    SymlinkOrReparse,
    /// Path exists but is not a regular file (e.g. directory, FIFO, device).
    NotRegularFile,
    /// File permits group/world access on Unix (`mode` is `st_mode & 0o777`),
    /// or carries an unprotected/world-readable NTFS DACL on Windows (`mode`
    /// is synthesised as `0o644` so existing `{mode:o}` diagnostics remain
    /// informative).
    InsecurePermissions {
        mode: u32,
        detail: String,
    },
}

impl PrivateFileError {
    #[must_use]
    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::Io(e) => e,
            Self::SymlinkOrReparse => io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to open symlink or reparse point",
            ),
            Self::NotRegularFile => {
                io::Error::new(io::ErrorKind::InvalidInput, "target is not a regular file")
            }
            Self::InsecurePermissions { detail, .. } => {
                io::Error::new(io::ErrorKind::PermissionDenied, detail)
            }
        }
    }
}

/// Create `dir` (and any missing parents), locking the leaf directory down to
/// `0700` on Unix or a protected owner/`SYSTEM`/`Administrators` DACL on
/// Windows, and refusing symlinks/reparse points.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if is_symlink_or_reparse(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("directory {} is a symlink or reparse point", dir.display()),
            ));
        }
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a directory", dir.display()),
            ));
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir)?;
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("directory {} is a symlink", dir.display()),
            ));
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(windows)]
    {
        win32::apply_private_dacl(dir, true)?;
    }
    Ok(())
}

/// Verify that `path` is a regular file (not a symlink or NTFS reparse point)
/// and is protected against access by other local unprivileged users.
///
/// When `strict_0600` is `true` on Unix, requires `mode & 0o777 == 0o600`
/// (matching `bowery-crypto` and `known_neighbors`); when `false`, requires
/// `mode & 0o077 == 0` (permitting `0o400` / `0o600`).
pub fn verify_private_file(path: &Path, strict_0600: bool) -> Result<(), PrivateFileError> {
    let meta = fs::symlink_metadata(path).map_err(PrivateFileError::Io)?;
    if is_symlink_or_reparse(&meta) {
        return Err(PrivateFileError::SymlinkOrReparse);
    }
    if !meta.is_file() {
        return Err(PrivateFileError::NotRegularFile);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        let bad = if strict_0600 {
            mode != 0o600
        } else {
            (mode & 0o077) != 0
        };
        if bad {
            return Err(PrivateFileError::InsecurePermissions {
                mode,
                detail: format!("insecure permissions {mode:04o} on {}", path.display()),
            });
        }
    }
    #[cfg(windows)]
    {
        let _ = strict_0600;
        if let Err(reason) = win32::verify_private_dacl(path) {
            return Err(PrivateFileError::InsecurePermissions {
                mode: 0o644,
                detail: reason,
            });
        }
    }
    Ok(())
}

/// Open a brand-new private file (`create_new(true)`), rejecting symlinks /
/// reparse points and locking permissions to `0600` (Unix) or a protected
/// owner/`SYSTEM`/`Administrators` DACL (Windows), then write `bytes` and
/// `sync_all()`.
pub fn write_private_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(win32::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts.open(path)?;
    #[cfg(windows)]
    {
        if let Err(e) = win32::ensure_handle_not_reparse(&file)
            .and_then(|()| win32::apply_private_dacl(path, false))
        {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(e);
        }
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Atomically write `bytes` to `path` via a sibling `.tmp` file with private
/// permissions (`0600` / protected NTFS DACL).
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && is_symlink_or_reparse(&meta)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing atomic overwrite of symlink/reparse {}",
                path.display()
            ),
        ));
    }
    let tmp = tmp_path_for(path);
    let _ = fs::remove_file(&tmp);
    write_private_new(&tmp, bytes)?;
    fs::rename(&tmp, path)
}

/// Open a private file for append (creating it with `0600` / protected DACL if
/// absent), refusing symlinks and reparse points.
pub fn open_private_append(path: &Path) -> io::Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && is_symlink_or_reparse(&meta)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to append through symlink/reparse {}",
                path.display()
            ),
        ));
    }
    let existed = path.exists();
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(win32::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(windows)]
    {
        win32::ensure_handle_not_reparse(&file)?;
        if !existed {
            win32::apply_private_dacl(path, false)?;
        }
    }
    let _ = existed;
    Ok(file)
}

/// Open a private file for read+write (creating it with `0600` / protected
/// DACL if absent), refusing symlinks and reparse points. Suitable for
/// pre-creating `SQLite` DB files or state stores before handing them to `SQLite`.
pub fn touch_private_file(path: &Path) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if is_symlink_or_reparse(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to open symlink/reparse {}", path.display()),
            ));
        }
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(win32::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(windows)]
    {
        win32::ensure_handle_not_reparse(&file)?;
        drop(file);
        win32::apply_private_dacl(path, false)?;
    }
    Ok(())
}

/// Open an existing file for reading without following a terminal symlink or
/// NTFS reparse point.
pub fn open_nofollow_read(path: &Path) -> io::Result<File> {
    let meta = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to follow symlink/reparse {}", path.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(win32::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    #[cfg(windows)]
    {
        win32::ensure_handle_not_reparse(&file)?;
    }
    Ok(file)
}

/// Tighten an existing file's permissions to `0600` (Unix) or a protected
/// owner/`SYSTEM`/`Administrators` DACL (Windows).
pub fn set_private_file_permissions(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to set permissions on symlink/reparse {}",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    }
    #[cfg(windows)]
    {
        win32::apply_private_dacl(path, false)
    }
}

/// Check whether `Metadata` represents a symbolic link or NTFS reparse point.
#[must_use]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if (meta.file_attributes() & win32::FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Sibling `<filename>.tmp` path used for atomic renames.
#[must_use]
pub fn tmp_path_for(path: &Path) -> PathBuf {
    let mut p = path.to_path_buf();
    let mut name = p
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(".tmp");
    p.set_file_name(name);
    p
}

// ---------------------------------------------------------------------------
// Terminal stderr parking (for bowery-console TUI)
// ---------------------------------------------------------------------------

/// If `stderr` is attached to an interactive terminal, redirect it to
/// `log_path` for the lifetime of the process so background log lines cannot
/// corrupt a full-screen TUI. Returns `Some(log_path)` when redirected.
#[must_use]
pub fn redirect_tty_stderr_to_file(log_path: &Path) -> Option<PathBuf> {
    use std::io::IsTerminal as _;
    if !io::stderr().is_terminal() {
        return None;
    }
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent).ok()?;
    }
    #[cfg(unix)]
    {
        redirect_stderr_unix(log_path)
    }
    #[cfg(windows)]
    {
        win32::redirect_stderr_windows(log_path)
    }
}

/// Determine whether stdout supports ANSI terminal escape codes, enabling
/// Win32 `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on classic Windows consoles
/// (`conhost.exe` / `powershell.exe`) so `tracing_subscriber` renders colors
/// instead of raw `\x1b[...m` sequences, and returning `false` when `NO_COLOR`
/// is set or stdout is redirected to a pipe/file.
#[must_use]
pub fn enable_ansi_support() -> bool {
    use std::io::IsTerminal as _;
    if std::env::var_os("NO_COLOR").is_some() || !io::stdout().is_terminal() {
        return false;
    }
    #[cfg(windows)]
    {
        win32::enable_virtual_terminal_processing()
    }
    #[cfg(not(windows))]
    {
        true
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn redirect_stderr_unix(log_path: &Path) -> Option<PathBuf> {
    use std::os::fd::AsRawFd as _;

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .ok()?;
    // SAFETY: `file` owns a valid open fd and `STDERR_FILENO` is standard fd 2.
    if unsafe { libc::dup2(file.as_raw_fd(), libc::STDERR_FILENO) } == -1 {
        return None;
    }
    Some(log_path.to_path_buf())
}

// ---------------------------------------------------------------------------
// Windows implementation details (NTFS DACL, Reparse Point, FileId, StdHandle)
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod win32 {
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::{AsRawHandle as _, IntoRawHandle as _};
    use std::path::{Path, PathBuf};
    use std::ptr;

    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    pub const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
    const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

    const FORBIDDEN_TRUSTEES: &[(&str, &str)] = &[
        ("WD", "Everyone"),
        ("S-1-1-0", "Everyone"),
        ("BU", "BUILTIN\\Users"),
        ("S-1-5-32-545", "BUILTIN\\Users"),
        ("AU", "Authenticated Users"),
        ("S-1-5-11", "Authenticated Users"),
        ("AN", "Anonymous"),
        ("S-1-5-7", "Anonymous"),
        ("BG", "BUILTIN\\Guests"),
        ("S-1-5-32-546", "BUILTIN\\Guests"),
    ];

    type Handle = *mut c_void;

    struct TokenGuard(Handle);
    impl Drop for TokenGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was opened via `OpenProcessToken`.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    struct SdGuard(*mut c_void);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was allocated by `LocalAlloc` via Win32 Security APIs.
            unsafe {
                LocalFree(self.0);
            }
        }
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
    #[derive(Default)]
    struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(h_object: Handle) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetFileInformationByHandle(
            h_file: Handle,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetStdHandle(n_std_handle: u32) -> Handle;
        fn SetStdHandle(n_std_handle: u32, h_handle: Handle) -> i32;
        fn GetConsoleMode(h_console_handle: Handle, lp_mode: *mut u32) -> i32;
        fn SetConsoleMode(h_console_handle: Handle, dw_mode: u32) -> i32;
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
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            security_descriptor: *mut c_void,
            requested_string_sd_revision: u32,
            security_information: u32,
            string_security_descriptor: *mut *mut u16,
            string_security_descriptor_len: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
    }

    fn to_wide_nul(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        // SAFETY: Win32 SDDL / StringSid APIs return NUL-terminated UTF-16 buffers.
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: `[ptr .. ptr + len]` is valid UTF-16 up to the NUL terminator.
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(slice)
    }

    /// Return the current process token's user SID in SDDL string form
    /// (e.g. `"S-1-5-18"` or `"S-1-5-21-..."`).
    pub fn current_user_sid_string() -> io::Result<String> {
        let mut token: Handle = ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns pseudo-handle `-1`; `token` receives a fresh handle.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _guard = TokenGuard(token);

        let mut needed: u32 = 0;
        // SAFETY: Probing required buffer size with null output buffer.
        unsafe {
            GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &raw mut needed);
        }
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buf` is 8-byte aligned and at least `needed` bytes long.
        if unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &raw mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `GetTokenInformation(TokenUser)` populated a `TokenUser` at `buf.as_ptr()`.
        let tu = unsafe { &*(buf.as_ptr().cast::<TokenUser>()) };
        let mut str_ptr: *mut u16 = ptr::null_mut();
        // SAFETY: `tu.user.sid` is valid for the lifetime of `buf`.
        if unsafe { ConvertSidToStringSidW(tu.user.sid, &raw mut str_ptr) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `str_ptr` is a `LocalAlloc`-allocated NUL-terminated UTF-16 string.
        let s = unsafe { wide_ptr_to_string(str_ptr) };
        // SAFETY: Freeing `ConvertSidToStringSidW` buffer with `LocalFree`.
        unsafe {
            LocalFree(str_ptr.cast::<c_void>());
        }
        Ok(s)
    }

    /// Extract `(VolumeSerialNumber, 64-bit FileId)` from an open file handle.
    pub fn file_id_from_handle(file: &File) -> io::Result<(u64, u64)> {
        let mut info = ByHandleFileInformation::default();
        // SAFETY: `file.as_raw_handle()` is valid and `info` is stack-allocated.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let vol = u64::from(info.volume_serial_number);
        let idx = (u64::from(info.file_index_high) << 32) | u64::from(info.file_index_low);
        Ok((vol, idx))
    }

    /// Verify that an opened `HANDLE` does not refer to an NTFS reparse point
    /// (symlink, directory junction, mount point).
    pub fn ensure_handle_not_reparse(file: &File) -> io::Result<()> {
        let mut info = ByHandleFileInformation::default();
        // SAFETY: `file.as_raw_handle()` is valid and `info` is stack-allocated.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if (info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "opened handle is an NTFS reparse point",
            ));
        }
        Ok(())
    }

    /// Apply a protected NTFS DACL (`SE_DACL_PROTECTED`) granting full control
    /// exclusively to `NT AUTHORITY\SYSTEM` (`SY`), `BUILTIN\Administrators`
    /// (`BA`), and the current user SID.
    pub fn apply_private_dacl(path: &Path, is_dir: bool) -> io::Result<()> {
        let user_sid = current_user_sid_string()?;
        let inherit = if is_dir { "OICI" } else { "" };
        let mut sddl = format!("D:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)");
        if user_sid != "S-1-5-18" && user_sid != "S-1-5-32-544" {
            use std::fmt::Write as _;
            let _ = write!(sddl, "(A;{inherit};FA;;;{user_sid})");
        }
        apply_sddl_dacl(path, &sddl)
    }

    /// Apply an explicit SDDL DACL string (e.g. `"D:P(A;;FA;;;SY)..."`) to `path`.
    pub fn apply_sddl_dacl(path: &Path, sddl: &str) -> io::Result<()> {
        let sddl_w: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut sd: *mut c_void = ptr::null_mut();
        // SAFETY: `sddl_w` is NUL-terminated UTF-16; `sd` receives a `LocalAlloc` buffer.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _guard = SdGuard(sd);

        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut c_void = ptr::null_mut();
        // SAFETY: `sd` is a valid security descriptor.
        if unsafe {
            GetSecurityDescriptorDacl(sd, &raw mut present, &raw mut dacl, &raw mut defaulted)
        } == 0
            || present == 0
        {
            return Err(io::Error::last_os_error());
        }

        let sec_info = if sddl.starts_with("D:P") {
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            DACL_SECURITY_INFORMATION
        };
        let path_w = to_wide_nul(path);
        // SAFETY: `path_w` is NUL-terminated UTF-16 and `dacl` points inside `sd`.
        let status = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                sec_info,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(status).unwrap_or(1),
            ));
        }
        Ok(())
    }

    /// Read `path`'s NTFS DACL as an SDDL string and verify that inheritance is
    /// disabled (`D:P`) and no broad principal (`Everyone`/`WD`,
    /// `BUILTIN\Users`/`BU`, `Authenticated Users`/`AU`, `Anonymous`/`AN`,
    /// `BUILTIN\Guests`/`BG`) holds an Allow (`A;`) ACE.
    pub fn verify_private_dacl(path: &Path) -> Result<(), String> {
        let path_w = to_wide_nul(path);
        let mut sd: *mut c_void = ptr::null_mut();
        // SAFETY: `path_w` is NUL-terminated UTF-16; `sd` receives a `LocalAlloc` buffer.
        let status = unsafe {
            GetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut sd,
            )
        };
        if status != 0 {
            return Err(format!(
                "GetNamedSecurityInfoW failed on {}: Win32 error {status}",
                path.display()
            ));
        }
        let _sd_guard = SdGuard(sd);

        let mut sddl_ptr: *mut u16 = ptr::null_mut();
        // SAFETY: `sd` is valid; `sddl_ptr` receives a `LocalAlloc` UTF-16 string.
        if unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &raw mut sddl_ptr,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(format!(
                "ConvertSecurityDescriptorToStringSecurityDescriptorW failed on {}: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        // SAFETY: `sddl_ptr` is NUL-terminated UTF-16.
        let sddl = unsafe { wide_ptr_to_string(sddl_ptr) };
        // SAFETY: Freeing `sddl_ptr` allocated by Win32.
        unsafe {
            LocalFree(sddl_ptr.cast::<c_void>());
        }

        if !sddl.starts_with("D:P") {
            return Err(format!(
                "NTFS DACL on {} allows inherited ACEs ({sddl}); expected protected D:P DACL",
                path.display()
            ));
        }

        for ace in sddl.split('(').skip(1) {
            let ace = ace.trim_end_matches(')');
            let fields: Vec<&str> = ace.split(';').collect();
            if fields.len() == 6 && fields[0] == "A" {
                let trustee = fields[5];
                for &(code, label) in FORBIDDEN_TRUSTEES {
                    if trustee.eq_ignore_ascii_case(code) {
                        return Err(format!(
                            "NTFS DACL on {} grants access to broad group {label} ({sddl})",
                            path.display()
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn redirect_stderr_windows(log_path: &Path) -> Option<PathBuf> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
            .ok()?;
        let raw = file.into_raw_handle();
        // SAFETY: `raw` is an intentionally leaked open file handle for process-lifetime stderr.
        if unsafe { SetStdHandle(STD_ERROR_HANDLE, raw) } == 0 {
            return None;
        }
        Some(log_path.to_path_buf())
    }

    /// Enable ANSI VT100 escape processing (`ENABLE_VIRTUAL_TERMINAL_PROCESSING`)
    /// on both stdout and stderr handles when attached to a Windows console.
    pub fn enable_virtual_terminal_processing() -> bool {
        let enable_on = |which: u32| -> bool {
            // SAFETY: `GetStdHandle` accepts `STD_OUTPUT_HANDLE` / `STD_ERROR_HANDLE`.
            let h = unsafe { GetStdHandle(which) };
            if h.is_null() || h == (-1_isize as Handle) {
                return false;
            }
            let mut mode: u32 = 0;
            // SAFETY: `h` is a non-null std handle and `mode` is stack-allocated.
            if unsafe { GetConsoleMode(h, &raw mut mode) } == 0 {
                return false;
            }
            if mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
                return true;
            }
            // SAFETY: Enabling `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on console handle `h`.
            unsafe { SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 }
        };
        let out_ok = enable_on(STD_OUTPUT_HANDLE);
        let _ = enable_on(STD_ERROR_HANDLE);
        out_ok
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_tilde_resolves_home_on_every_os() {
        let _ = enable_ansi_support();
        let home = user_home_dir().expect("home or USERPROFILE must exist in test environment");
        assert_eq!(expand_tilde(Path::new("~")), home);
        assert_eq!(
            expand_tilde(Path::new("~/.bowery/peers.toml")),
            home.join(".bowery/peers.toml")
        );
        assert_eq!(
            expand_tilde(Path::new("/etc/bowery/agent.toml")),
            PathBuf::from("/etc/bowery/agent.toml")
        );
    }

    #[test]
    fn private_file_roundtrip_and_permission_enforcement() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("private");
        ensure_private_dir(&sub).unwrap();

        let secret = sub.join("identity.key");
        write_private_new(&secret, b"top-secret-key").unwrap();
        verify_private_file(&secret, true).expect("freshly written private file must verify");

        let atomic = sub.join("neighbors.json");
        write_private_atomic(&atomic, b"{\"v\":2}").unwrap();
        verify_private_file(&atomic, true).expect("atomic private file must verify");
        assert_eq!(fs::read(&atomic).unwrap(), b"{\"v\":2}");

        let id = file_identity_for_path(&secret).expect("file identity must resolve");
        let f = open_nofollow_read(&secret).unwrap();
        assert_eq!(file_identity_from_handle(&f), Some(id));

        // Deliberately weaken permissions and confirm `verify_private_file` refuses.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
            let err = verify_private_file(&secret, true).unwrap_err();
            assert!(
                matches!(
                    err,
                    PrivateFileError::InsecurePermissions { mode: 0o644, .. }
                ),
                "expected InsecurePermissions, got {err:?}"
            );
        }
        #[cfg(windows)]
        {
            // Grant `Everyone` (`WD`) read access and confirm verification fails closed.
            let sid = win32::current_user_sid_string().unwrap();
            let bad_sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})(A;;FR;;;WD)");
            win32::apply_sddl_dacl(&secret, &bad_sddl).unwrap();
            let err = verify_private_file(&secret, true).unwrap_err();
            assert!(
                matches!(err, PrivateFileError::InsecurePermissions { .. }),
                "expected Windows DACL InsecurePermissions when Everyone has read, got {err:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_rejected_across_read_append_and_verify() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.txt");
        write_private_new(&target, b"hello").unwrap();
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(matches!(
            verify_private_file(&link, true),
            Err(PrivateFileError::SymlinkOrReparse)
        ));
        assert!(open_nofollow_read(&link).is_err());
        assert!(open_private_append(&link).is_err());
        assert!(write_private_atomic(&link, b"nope").is_err());
    }
}
