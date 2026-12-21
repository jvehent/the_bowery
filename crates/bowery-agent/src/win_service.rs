//! Native Windows Service Control Manager (`SCM`) integration for `bowery-agent`.
//!
//! Supports both:
//! - Administrative CLI management (`bowery-agent service install|uninstall|start|stop|status`)
//!   with automatic crash-restart failure actions (`SC_ACTION_RESTART`) and no third-party
//!   wrapper (`NSSM` / `winsw`) dependencies.
//! - Headless `LocalSystem` daemon execution (`bowery-agent --service`), reporting
//!   `SERVICE_START_PENDING` → `SERVICE_RUNNING` → `SERVICE_STOP_PENDING` → `SERVICE_STOPPED`
//!   and translating `SERVICE_CONTROL_STOP` / `SERVICE_CONTROL_SHUTDOWN` into a clean async
//!   shutdown so the real-time `BoweryAgentEtw` trace session and `SQLite` WALs close cleanly.

use std::path::{Path, PathBuf};

use anyhow::Result;
use clap::Subcommand;

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const SERVICE_NAME: &str = "BoweryAgent";
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const SERVICE_DISPLAY_NAME: &str = "The Bowery Agent";
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const SERVICE_DESCRIPTION: &str =
    "Post-quantum peer-to-peer intrusion detection and ETW host telemetry agent (The Bowery).";
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const DEFAULT_WINDOWS_LOG_PATH: &str = r"C:\ProgramData\Bowery\logs\agent.log";

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum ServiceCommand {
    /// Register `BoweryAgent` with the Windows Service Control Manager (auto-start as `LocalSystem`).
    Install {
        /// Path to `bowery-agent.exe` (defaults to the currently running executable).
        #[arg(long)]
        exe: Option<PathBuf>,
        /// Path to `agent.toml` passed to the service.
        #[arg(long, default_value = r"C:\ProgramData\Bowery\agent.toml")]
        config: PathBuf,
        /// Log file path written by the background service.
        #[arg(long, default_value = DEFAULT_WINDOWS_LOG_PATH)]
        log_file: PathBuf,
        /// Register the service without starting it immediately.
        #[arg(long)]
        no_start: bool,
    },
    /// Stop (if running) and unregister `BoweryAgent` from the Windows Service Control Manager.
    Uninstall,
    /// Start the installed `BoweryAgent` Windows service.
    Start,
    /// Stop the running `BoweryAgent` Windows service.
    Stop,
    /// Query the current Windows Service Control Manager state of `BoweryAgent`.
    Status,
}

/// Quote a single Windows command-line argument so paths containing spaces
/// (such as `C:\Program Files\Bowery\bowery-agent.exe`) round-trip losslessly
/// through `CommandLineToArgvW` and SCM `lpBinaryPathName` parsing.
#[cfg_attr(not(windows), allow(dead_code))]
#[must_use]
pub(crate) fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
            out.push('"');
            backslashes = 0;
        } else {
            out.extend(std::iter::repeat_n('\\', backslashes));
            out.push(ch);
            backslashes = 0;
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Build the full SCM `lpBinaryPathName` command string for `BoweryAgent`.
#[cfg_attr(not(windows), allow(dead_code))]
#[must_use]
pub(crate) fn build_service_command_line(exe: &Path, config: &Path, log_file: &Path) -> String {
    format!(
        "{} --service --config {} --log-file {}",
        quote_windows_arg(&exe.to_string_lossy()),
        quote_windows_arg(&config.to_string_lossy()),
        quote_windows_arg(&log_file.to_string_lossy()),
    )
}

#[cfg(not(windows))]
pub(crate) fn handle_service_cli(cmd: &ServiceCommand) -> Result<()> {
    let _ = cmd;
    anyhow::bail!(
        "`bowery-agent service` manages the Windows Service Control Manager and is only \
         supported on Windows; on Linux use `systemctl {{status|start|stop|enable}} bowery-agent`"
    )
}

#[cfg(windows)]
pub(crate) fn handle_service_cli(cmd: &ServiceCommand) -> Result<()> {
    imp::handle_cli(cmd)
}

#[cfg(windows)]
pub(crate) fn run_under_scm<F>(runner: F) -> Result<()>
where
    F: FnOnce(tokio::sync::watch::Receiver<bool>, Box<dyn FnOnce() + Send>) -> Result<()>
        + Send
        + 'static,
{
    imp::run_under_scm(runner)
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result, anyhow, bail};
    use tokio::sync::watch;

    use super::{
        SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME, ServiceCommand,
        build_service_command_line,
    };

    type ScHandle = *mut c_void;
    type ServiceStatusHandle = *mut c_void;

    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SC_MANAGER_CREATE_SERVICE: u32 = 0x0002;

    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_START: u32 = 0x0010;
    const SERVICE_STOP: u32 = 0x0020;
    const SERVICE_ALL_ACCESS: u32 = 0xF01FF;
    const DELETE: u32 = 0x0001_0000;

    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    const SERVICE_AUTO_START: u32 = 0x0000_0002;
    const SERVICE_ERROR_NORMAL: u32 = 0x0000_0001;

    const SERVICE_STOPPED: u32 = 0x0000_0001;
    const SERVICE_START_PENDING: u32 = 0x0000_0002;
    const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
    const SERVICE_RUNNING: u32 = 0x0000_0004;
    const SERVICE_CONTINUE_PENDING: u32 = 0x0000_0005;
    const SERVICE_PAUSE_PENDING: u32 = 0x0000_0006;
    const SERVICE_PAUSED: u32 = 0x0000_0007;

    const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;

    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
    const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
    const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;

    const SERVICE_CONFIG_DESCRIPTION: u32 = 1;
    const SERVICE_CONFIG_FAILURE_ACTIONS: u32 = 2;
    const SC_ACTION_RESTART: u32 = 1;
    const SC_STATUS_PROCESS_INFO: u32 = 0;

    const NO_ERROR: u32 = 0;
    const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
    const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
    const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;
    const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
    const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ServiceStatus {
        service_type: u32,
        current_state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        check_point: u32,
        wait_hint: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ServiceStatusProcess {
        service_type: u32,
        current_state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        check_point: u32,
        wait_hint: u32,
        process_id: u32,
        service_flags: u32,
    }

    #[repr(C)]
    struct ServiceTableEntryW {
        service_name: *mut u16,
        service_proc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
    }

    #[repr(C)]
    struct ServiceDescriptionW {
        description: *mut u16,
    }

    #[repr(C)]
    struct ScAction {
        action_type: u32,
        delay_ms: u32,
    }

    #[repr(C)]
    struct ServiceFailureActionsW {
        reset_period_secs: u32,
        reboot_msg: *mut u16,
        command: *mut u16,
        actions_count: u32,
        actions: *mut ScAction,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenSCManagerW(
            machine_name: *const u16,
            database_name: *const u16,
            desired_access: u32,
        ) -> ScHandle;
        fn CloseServiceHandle(sc_object: ScHandle) -> i32;
        fn CreateServiceW(
            sc_manager: ScHandle,
            service_name: *const u16,
            display_name: *const u16,
            desired_access: u32,
            service_type: u32,
            start_type: u32,
            error_control: u32,
            binary_path_name: *const u16,
            load_order_group: *const u16,
            tag_id: *mut u32,
            dependencies: *const u16,
            service_start_name: *const u16,
            password: *const u16,
        ) -> ScHandle;
        fn OpenServiceW(
            sc_manager: ScHandle,
            service_name: *const u16,
            desired_access: u32,
        ) -> ScHandle;
        fn ChangeServiceConfigW(
            service: ScHandle,
            service_type: u32,
            start_type: u32,
            error_control: u32,
            binary_path_name: *const u16,
            load_order_group: *const u16,
            tag_id: *mut u32,
            dependencies: *const u16,
            service_start_name: *const u16,
            password: *const u16,
            display_name: *const u16,
        ) -> i32;
        fn ChangeServiceConfig2W(service: ScHandle, info_level: u32, info: *mut c_void) -> i32;
        fn DeleteService(service: ScHandle) -> i32;
        fn StartServiceW(
            service: ScHandle,
            num_service_args: u32,
            service_arg_vectors: *const *const u16,
        ) -> i32;
        fn ControlService(
            service: ScHandle,
            control: u32,
            service_status: *mut ServiceStatus,
        ) -> i32;
        fn QueryServiceStatusEx(
            service: ScHandle,
            info_level: u32,
            buffer: *mut u8,
            buf_size: u32,
            bytes_needed: *mut u32,
        ) -> i32;
        fn StartServiceCtrlDispatcherW(service_start_table: *const ServiceTableEntryW) -> i32;
        fn RegisterServiceCtrlHandlerExW(
            service_name: *const u16,
            handler_proc: unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32,
            context: *mut c_void,
        ) -> ServiceStatusHandle;
        fn SetServiceStatus(
            service_status_handle: ServiceStatusHandle,
            service_status: *mut ServiceStatus,
        ) -> i32;
    }

    struct ScGuard(ScHandle);
    impl Drop for ScGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was opened via `OpenSCManagerW`, `OpenServiceW`, or `CreateServiceW`.
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    fn wide_nul(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(Some(0))
            .collect()
    }

    fn state_label(state: u32) -> &'static str {
        match state {
            SERVICE_STOPPED => "STOPPED",
            SERVICE_START_PENDING => "START_PENDING",
            SERVICE_STOP_PENDING => "STOP_PENDING",
            SERVICE_RUNNING => "RUNNING",
            SERVICE_CONTINUE_PENDING => "CONTINUE_PENDING",
            SERVICE_PAUSE_PENDING => "PAUSE_PENDING",
            SERVICE_PAUSED => "PAUSED",
            _ => "UNKNOWN",
        }
    }

    fn open_scm(access: u32) -> Result<ScGuard> {
        // SAFETY: Null machine/database opens the local `SERVICES_ACTIVE_DATABASE`.
        let h = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), access) };
        if h.is_null() {
            let err = io::Error::last_os_error();
            return Err(anyhow!(err)
                .context("OpenSCManagerW failed (run from an elevated Administrator PowerShell)"));
        }
        Ok(ScGuard(h))
    }

    fn query_status(svc: ScHandle) -> Result<ServiceStatusProcess> {
        let mut ssp = ServiceStatusProcess::default();
        let mut needed = 0u32;
        let size = u32::try_from(std::mem::size_of::<ServiceStatusProcess>()).unwrap_or(36);
        // SAFETY: `ssp` is `size` bytes on stack.
        if unsafe {
            QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                (&raw mut ssp).cast::<u8>(),
                size,
                &raw mut needed,
            )
        } == 0
        {
            return Err(anyhow!(io::Error::last_os_error()).context("QueryServiceStatusEx failed"));
        }
        Ok(ssp)
    }

    fn stop_and_wait(svc: ScHandle, timeout: Duration) -> Result<()> {
        let cur = query_status(svc)?;
        if cur.current_state == SERVICE_STOPPED {
            return Ok(());
        }
        if cur.current_state != SERVICE_STOP_PENDING {
            let mut st = ServiceStatus::default();
            // SAFETY: `svc` has `SERVICE_STOP` access and `st` is stack-allocated.
            if unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &raw mut st) } == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE) {
                    return Err(anyhow!(err).context("ControlService(STOP) failed"));
                }
                return Ok(());
            }
        }
        let deadline = Instant::now() + timeout;
        loop {
            let st = query_status(svc)?;
            if st.current_state == SERVICE_STOPPED {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!(
                    "timed out waiting for {SERVICE_NAME} to stop (state={})",
                    state_label(st.current_state)
                );
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    fn configure_description_and_recovery(svc: ScHandle) {
        let mut desc_w = wide_nul(SERVICE_DESCRIPTION);
        let mut desc = ServiceDescriptionW {
            description: desc_w.as_mut_ptr(),
        };
        // SAFETY: `desc` points to NUL-terminated UTF-16 `desc_w`.
        unsafe {
            let _ = ChangeServiceConfig2W(
                svc,
                SERVICE_CONFIG_DESCRIPTION,
                (&raw mut desc).cast::<c_void>(),
            );
        }

        let mut actions = [
            ScAction {
                action_type: SC_ACTION_RESTART,
                delay_ms: 5_000,
            },
            ScAction {
                action_type: SC_ACTION_RESTART,
                delay_ms: 15_000,
            },
            ScAction {
                action_type: SC_ACTION_RESTART,
                delay_ms: 30_000,
            },
        ];
        let mut failure = ServiceFailureActionsW {
            reset_period_secs: 86_400,
            reboot_msg: ptr::null_mut(),
            command: ptr::null_mut(),
            actions_count: u32::try_from(actions.len()).unwrap_or(3),
            actions: actions.as_mut_ptr(),
        };
        // SAFETY: `failure.actions` points to stack-allocated 3-element `ScAction` array.
        unsafe {
            let _ = ChangeServiceConfig2W(
                svc,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                (&raw mut failure).cast::<c_void>(),
            );
        }
    }

    #[allow(clippy::too_many_lines)] // one dispatch arm per `bowery-agent service` subcommand
    pub(super) fn handle_cli(cmd: &ServiceCommand) -> Result<()> {
        let svc_name_w = wide_nul(SERVICE_NAME);
        match cmd {
            ServiceCommand::Install {
                exe,
                config,
                log_file,
                no_start,
            } => {
                let exe_path: PathBuf = match exe {
                    Some(p) => p.clone(),
                    None => {
                        std::env::current_exe().context("resolving current bowery-agent.exe")?
                    }
                };
                if !exe_path.is_file() {
                    bail!("agent executable does not exist at {}", exe_path.display());
                }
                if let Some(log_dir) = log_file.parent() {
                    bowery_platform::ensure_private_dir(log_dir)
                        .with_context(|| format!("securing log directory {}", log_dir.display()))?;
                }

                let bin_cmd = build_service_command_line(&exe_path, config, log_file);
                let bin_w = wide_nul(&bin_cmd);
                let disp_w = wide_nul(SERVICE_DISPLAY_NAME);

                let scm = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
                // SAFETY: Check whether `BoweryAgent` already exists so `install` is idempotent.
                let existing =
                    unsafe { OpenServiceW(scm.0, svc_name_w.as_ptr(), SERVICE_ALL_ACCESS) };
                let svc = if existing.is_null() {
                    // SAFETY: All wide strings are NUL-terminated; null start_name = `LocalSystem`.
                    let created = unsafe {
                        CreateServiceW(
                            scm.0,
                            svc_name_w.as_ptr(),
                            disp_w.as_ptr(),
                            SERVICE_ALL_ACCESS,
                            SERVICE_WIN32_OWN_PROCESS,
                            SERVICE_AUTO_START,
                            SERVICE_ERROR_NORMAL,
                            bin_w.as_ptr(),
                            ptr::null(),
                            ptr::null_mut(),
                            ptr::null(),
                            ptr::null(),
                            ptr::null(),
                        )
                    };
                    if created.is_null() {
                        return Err(
                            anyhow!(io::Error::last_os_error()).context("CreateServiceW failed")
                        );
                    }
                    println!("installed Windows service {SERVICE_NAME} -> {bin_cmd}");
                    ScGuard(created)
                } else {
                    let guard = ScGuard(existing);
                    stop_and_wait(guard.0, Duration::from_secs(15))?;
                    // SAFETY: Updating binary path, start type, and display name in place.
                    if unsafe {
                        ChangeServiceConfigW(
                            guard.0,
                            SERVICE_WIN32_OWN_PROCESS,
                            SERVICE_AUTO_START,
                            SERVICE_ERROR_NORMAL,
                            bin_w.as_ptr(),
                            ptr::null(),
                            ptr::null_mut(),
                            ptr::null(),
                            ptr::null(),
                            ptr::null(),
                            disp_w.as_ptr(),
                        )
                    } == 0
                    {
                        return Err(anyhow!(io::Error::last_os_error())
                            .context("ChangeServiceConfigW failed"));
                    }
                    println!("updated existing Windows service {SERVICE_NAME} -> {bin_cmd}");
                    guard
                };

                configure_description_and_recovery(svc.0);

                if !*no_start {
                    // SAFETY: Starting `svc.0` with no extra SCM argument vectors.
                    if unsafe { StartServiceW(svc.0, 0, ptr::null()) } == 0 {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING) {
                            return Err(anyhow!(err).context(format!(
                                "StartServiceW failed (inspect {})",
                                log_file.display()
                            )));
                        }
                    }
                    let st = query_status(svc.0)?;
                    println!(
                        "{SERVICE_NAME}: {} (pid={}, logs={})",
                        state_label(st.current_state),
                        st.process_id,
                        log_file.display()
                    );
                }
                Ok(())
            }
            ServiceCommand::Uninstall => {
                let scm = open_scm(SC_MANAGER_CONNECT)?;
                // SAFETY: Opening `BoweryAgent` for stop + delete.
                let raw = unsafe {
                    OpenServiceW(
                        scm.0,
                        svc_name_w.as_ptr(),
                        SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE,
                    )
                };
                if raw.is_null() {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) {
                        println!("{SERVICE_NAME} is not installed");
                        return Ok(());
                    }
                    return Err(anyhow!(err).context("OpenServiceW failed"));
                }
                let svc = ScGuard(raw);
                stop_and_wait(svc.0, Duration::from_secs(15))?;
                // SAFETY: `svc.0` has `DELETE` access.
                if unsafe { DeleteService(svc.0) } == 0 {
                    return Err(anyhow!(io::Error::last_os_error()).context("DeleteService failed"));
                }
                println!("uninstalled Windows service {SERVICE_NAME}");
                Ok(())
            }
            ServiceCommand::Start => {
                let scm = open_scm(SC_MANAGER_CONNECT)?;
                // SAFETY: Opening `BoweryAgent` to start and query status.
                let raw = unsafe {
                    OpenServiceW(
                        scm.0,
                        svc_name_w.as_ptr(),
                        SERVICE_START | SERVICE_QUERY_STATUS,
                    )
                };
                if raw.is_null() {
                    return Err(anyhow!(io::Error::last_os_error()).context("OpenServiceW failed"));
                }
                let svc = ScGuard(raw);
                // SAFETY: Starting `svc.0` with no extra args.
                if unsafe { StartServiceW(svc.0, 0, ptr::null()) } == 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING) {
                        return Err(anyhow!(err).context("StartServiceW failed"));
                    }
                }
                let st = query_status(svc.0)?;
                println!(
                    "{SERVICE_NAME}: {} (pid={})",
                    state_label(st.current_state),
                    st.process_id
                );
                Ok(())
            }
            ServiceCommand::Stop => {
                let scm = open_scm(SC_MANAGER_CONNECT)?;
                // SAFETY: Opening `BoweryAgent` to stop and query status.
                let raw = unsafe {
                    OpenServiceW(
                        scm.0,
                        svc_name_w.as_ptr(),
                        SERVICE_STOP | SERVICE_QUERY_STATUS,
                    )
                };
                if raw.is_null() {
                    return Err(anyhow!(io::Error::last_os_error()).context("OpenServiceW failed"));
                }
                let svc = ScGuard(raw);
                stop_and_wait(svc.0, Duration::from_secs(15))?;
                println!("{SERVICE_NAME}: STOPPED");
                Ok(())
            }
            ServiceCommand::Status => {
                let scm = open_scm(SC_MANAGER_CONNECT)?;
                // SAFETY: Read-only `SERVICE_QUERY_STATUS` works even unprivileged for standard services.
                let raw = unsafe { OpenServiceW(scm.0, svc_name_w.as_ptr(), SERVICE_QUERY_STATUS) };
                if raw.is_null() {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) {
                        println!("{SERVICE_NAME}: NOT_INSTALLED");
                        return Ok(());
                    }
                    return Err(anyhow!(err).context("OpenServiceW failed"));
                }
                let svc = ScGuard(raw);
                let st = query_status(svc.0)?;
                println!(
                    "{SERVICE_NAME}: {} (pid={})",
                    state_label(st.current_state),
                    st.process_id
                );
                Ok(())
            }
        }
    }

    // -----------------------------------------------------------------------
    // Headless SCM Dispatcher (`bowery-agent.exe --service`)
    // -----------------------------------------------------------------------

    type BoxedRunner =
        Box<dyn FnOnce(watch::Receiver<bool>, Box<dyn FnOnce() + Send>) -> Result<()> + Send>;

    struct ScmRuntimeState {
        status_handle_raw: usize,
        stop_tx: watch::Sender<bool>,
    }

    static SCM_RUNNER: OnceLock<Mutex<Option<BoxedRunner>>> = OnceLock::new();
    static SCM_STATE: OnceLock<ScmRuntimeState> = OnceLock::new();
    static SCM_OUTCOME: OnceLock<Result<()>> = OnceLock::new();

    fn set_scm_status(
        handle_raw: usize,
        state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        check_point: u32,
        wait_hint: u32,
    ) {
        if handle_raw == 0 {
            return;
        }
        let mut st = ServiceStatus {
            service_type: SERVICE_WIN32_OWN_PROCESS,
            current_state: state,
            controls_accepted,
            win32_exit_code,
            service_specific_exit_code,
            check_point,
            wait_hint,
        };
        // SAFETY: `handle_raw` was returned by `RegisterServiceCtrlHandlerExW`.
        unsafe {
            let _ = SetServiceStatus(handle_raw as ServiceStatusHandle, &raw mut st);
        }
    }

    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Some(state) = SCM_STATE.get() {
                    set_scm_status(
                        state.status_handle_raw,
                        SERVICE_STOP_PENDING,
                        0,
                        NO_ERROR,
                        0,
                        1,
                        15_000,
                    );
                    state.stop_tx.send_replace(true);
                }
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name_w = wide_nul(SERVICE_NAME);
        // SAFETY: Registering our control handler for `BoweryAgent`.
        let status_handle = unsafe {
            RegisterServiceCtrlHandlerExW(name_w.as_ptr(), service_ctrl_handler, ptr::null_mut())
        };
        if status_handle.is_null() {
            let _ = SCM_OUTCOME
                .set(Err(anyhow!(io::Error::last_os_error())
                    .context("RegisterServiceCtrlHandlerExW failed")));
            return;
        }
        let handle_raw = status_handle as usize;
        set_scm_status(handle_raw, SERVICE_START_PENDING, 0, NO_ERROR, 0, 1, 30_000);

        let (stop_tx, stop_rx) = watch::channel(false);
        let _ = SCM_STATE.set(ScmRuntimeState {
            status_handle_raw: handle_raw,
            stop_tx,
        });

        let runner_opt = SCM_RUNNER
            .get()
            .and_then(|m| m.lock().ok().and_then(|mut g| g.take()));
        let Some(runner) = runner_opt else {
            set_scm_status(
                handle_raw,
                SERVICE_STOPPED,
                0,
                ERROR_SERVICE_SPECIFIC_ERROR,
                1,
                0,
                0,
            );
            let _ = SCM_OUTCOME.set(Err(anyhow!("SCM runner missing")));
            return;
        };

        let on_ready: Box<dyn FnOnce() + Send> = Box::new(move || {
            set_scm_status(
                handle_raw,
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                NO_ERROR,
                0,
                0,
                0,
            );
        });

        match runner(stop_rx, on_ready) {
            Ok(()) => {
                set_scm_status(handle_raw, SERVICE_STOPPED, 0, NO_ERROR, 0, 0, 0);
                let _ = SCM_OUTCOME.set(Ok(()));
            }
            Err(e) => {
                tracing::error!(error = ?e, "Windows service exited with error");
                set_scm_status(
                    handle_raw,
                    SERVICE_STOPPED,
                    0,
                    ERROR_SERVICE_SPECIFIC_ERROR,
                    2,
                    0,
                    0,
                );
                let _ = SCM_OUTCOME.set(Err(e));
            }
        }
    }

    pub(super) fn run_under_scm<F>(runner: F) -> Result<()>
    where
        F: FnOnce(watch::Receiver<bool>, Box<dyn FnOnce() + Send>) -> Result<()> + Send + 'static,
    {
        let _ = SCM_RUNNER.set(Mutex::new(Some(Box::new(runner))));
        let mut svc_name_w = wide_nul(SERVICE_NAME);
        let table = [
            ServiceTableEntryW {
                service_name: svc_name_w.as_mut_ptr(),
                service_proc: Some(service_main),
            },
            ServiceTableEntryW {
                service_name: ptr::null_mut(),
                service_proc: None,
            },
        ];
        // SAFETY: `table` is terminated by a null `ServiceTableEntryW` entry.
        if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
            let err = io::Error::last_os_error();
            return Err(anyhow!(err).context(
                "StartServiceCtrlDispatcherW failed (`--service` is meant to be launched by Windows SCM; \
                 use `bowery-agent.exe service install` to register and start it)",
            ));
        }
        match SCM_OUTCOME.get() {
            Some(Ok(())) | None => Ok(()),
            Some(Err(e)) => Err(anyhow!("{e:#}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_windows_arg_and_service_command_line_preserve_spaces_and_quotes() {
        assert_eq!(
            quote_windows_arg(r"C:\Bowery\agent.toml"),
            r"C:\Bowery\agent.toml"
        );
        assert_eq!(
            quote_windows_arg(r"C:\Program Files\Bowery\bowery-agent.exe"),
            r#""C:\Program Files\Bowery\bowery-agent.exe""#
        );
        assert_eq!(
            quote_windows_arg(r"C:\Dir With Trailing Slash\"),
            r#""C:\Dir With Trailing Slash\\""#
        );
        let cmd = build_service_command_line(
            Path::new(r"C:\Program Files\Bowery\bowery-agent.exe"),
            Path::new(r"C:\ProgramData\Bowery\agent.toml"),
            Path::new(r"C:\ProgramData\Bowery\logs\agent.log"),
        );
        assert_eq!(
            cmd,
            r#""C:\Program Files\Bowery\bowery-agent.exe" --service --config C:\ProgramData\Bowery\agent.toml --log-file C:\ProgramData\Bowery\logs\agent.log"#
        );
    }

    #[cfg(windows)]
    #[test]
    fn live_windows_scm_status_query_handles_uninstalled_or_installed_cleanly() {
        // Querying `BoweryAgent` status against the live Windows SCM must succeed
        // cleanly whether the service is installed or not.
        handle_service_cli(&ServiceCommand::Status).expect("SCM status query must succeed");
    }
}
