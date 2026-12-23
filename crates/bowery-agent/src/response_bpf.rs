//! Phase-7 BPF-LSM-backed [`ResponseEngine`]s (`bpf-lsm` and `full`).
//!
//! Wraps a [`BpfBlocker`] and translates:
//! - `Action::BlockExec` → `BLOCKED_COMMS` map insertion (`bprm_check_security`)
//! - `Action::BlockExecByInode` → `BLOCKED_INODES` map insertion (`bprm_check_security`)
//! - `Action::BlockConnect` → `BLOCKED_ADDRS_{V4,V6}` map insertion (`socket_connect`)
//! - `Action::QuarantineHost` → `QUARANTINE_CONFIG` + `QUARANTINE_ALLOW_{V4,V6}`
//!   with automatic TTL expiry (`socket_connect`), exempting loopback, the
//!   agent's own TGID, configured mesh/whisper ports, pinned peer IPs, and
//!   operator `network_allowlist` entries.
//!
//! Lives in `bowery-agent` rather than `bowery-response` because the
//! `BpfBlocker` import would drag aya + the BPF loader's whole
//! dep graph into a lightweight crate.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bowery_ebpf_loader::BpfBlocker;
use bowery_mesh::Mesh;
use bowery_response::{
    Action, ActionError, ActionOutcome, ProcessKillEngine, ResponseEngine, ResponsePolicy,
};
use tracing::{info, warn};

use crate::response_state::{
    ActiveBlockEntry, BlockerControl, ResponseStateHandle, format_connect_target, now_unix_ms,
};

/// Dynamic mesh context used to keep pinned peer IPs and mesh/whisper ports
/// reachable during `block_connect` and `quarantine_host`.
#[derive(Clone, Default)]
pub struct NetworkExemptionContext {
    pub mesh: Option<Arc<std::sync::OnceLock<std::sync::Weak<Mesh>>>>,
    pub mesh_port: u16,
    pub whisper_port: u16,
}

impl std::fmt::Debug for NetworkExemptionContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkExemptionContext")
            .field("mesh_port", &self.mesh_port)
            .field("whisper_port", &self.whisper_port)
            .field(
                "has_mesh",
                &self
                    .mesh
                    .as_ref()
                    .and_then(|l| l.get())
                    .and_then(std::sync::Weak::upgrade)
                    .is_some(),
            )
            .finish()
    }
}

/// Sync control bridge so operator `ResponseControl` commands can lift
/// kernel-side blocks directly.
struct BpfBlockerControl {
    blocker: Arc<Mutex<BpfBlocker>>,
    mesh_port: u16,
    whisper_port: u16,
}

impl std::fmt::Debug for BpfBlockerControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BpfBlockerControl")
            .field("mesh_port", &self.mesh_port)
            .field("whisper_port", &self.whisper_port)
            .finish_non_exhaustive()
    }
}

impl BlockerControl for BpfBlockerControl {
    fn lift_quarantine(&self) -> Result<bool, String> {
        let mut b = self
            .blocker
            .lock()
            .map_err(|_| "bpf blocker lock poisoned".to_string())?;
        if !b.network_isolation_armed() {
            return Ok(false);
        }
        b.set_quarantine(
            false,
            std::process::id(),
            self.mesh_port,
            self.whisper_port,
            &[],
        )
        .map(|()| true)
        .map_err(|e| format!("lift_quarantine: {e}"))
    }

    fn unblock_connect(&self, addr: IpAddr, port: u16) -> Result<bool, String> {
        let mut b = self
            .blocker
            .lock()
            .map_err(|_| "bpf blocker lock poisoned".to_string())?;
        b.unblock_connect(addr, port)
            .map_err(|e| format!("unblock_connect: {e}"))
    }

    fn unblock_comm(&self, comm: &str) -> Result<bool, String> {
        let mut b = self
            .blocker
            .lock()
            .map_err(|_| "bpf blocker lock poisoned".to_string())?;
        b.unblock_comm(comm)
            .map_err(|e| format!("unblock_comm: {e}"))
    }

    fn unblock_inode(&self, dev: u64, ino: u64) -> Result<bool, String> {
        let mut b = self
            .blocker
            .lock()
            .map_err(|_| "bpf blocker lock poisoned".to_string())?;
        b.unblock_inode(dev, ino)
            .map_err(|e| format!("unblock_inode: {e}"))
    }
}

/// `BpfBlocker`-backed engine. Implements `block_exec`, `block_exec_by_inode`,
/// `block_connect`, and `quarantine_host`.
pub struct BpfLsmEngine {
    policy: ResponsePolicy,
    blocker: Arc<Mutex<BpfBlocker>>,
    state: ResponseStateHandle,
    net_ctx: NetworkExemptionContext,
}

impl BpfLsmEngine {
    pub fn new(policy: ResponsePolicy, blocker: BpfBlocker) -> Self {
        Self::with_context(
            policy,
            blocker,
            ResponseStateHandle::new(),
            NetworkExemptionContext::default(),
        )
    }

    pub fn with_context(
        policy: ResponsePolicy,
        blocker: BpfBlocker,
        state: ResponseStateHandle,
        net_ctx: NetworkExemptionContext,
    ) -> Self {
        let blocker = Arc::new(Mutex::new(blocker));
        state.set_control(Arc::new(BpfBlockerControl {
            blocker: blocker.clone(),
            mesh_port: net_ctx.mesh_port,
            whisper_port: net_ctx.whisper_port,
        }));
        Self {
            policy,
            blocker,
            state,
            net_ctx,
        }
    }

    /// Collect pinned peer IPs and exact allowlist IPs that must remain
    /// reachable during quarantine (or protected from `block_connect`).
    fn allowed_ips(&self) -> Vec<IpAddr> {
        let mut out: Vec<IpAddr> = self
            .policy
            .parsed_network_allowlist()
            .into_iter()
            .filter_map(|(ip, pfx)| {
                let exact = if ip.is_ipv4() { 32 } else { 128 };
                (pfx == exact).then_some(ip)
            })
            .collect();
        if let Some(mesh_cell) = &self.net_ctx.mesh
            && let Some(mesh) = mesh_cell.get().and_then(std::sync::Weak::upgrade)
        {
            for peer in mesh.peers() {
                out.push(peer.whisper_addr.ip());
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    fn is_live_peer_ip(&self, addr: IpAddr) -> bool {
        self.net_ctx
            .mesh
            .as_ref()
            .and_then(|c| c.get())
            .and_then(std::sync::Weak::upgrade)
            .is_some_and(|m| m.peers().iter().any(|p| p.whisper_addr.ip() == addr))
    }

    fn spawn_quarantine_expiry(&self, expires_unix_ms: u64, ttl_secs: u64) {
        let state = self.state.clone();
        let blocker = self.blocker.clone();
        let mesh_port = self.net_ctx.mesh_port;
        let whisper_port = self.net_ctx.whisper_port;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(ttl_secs)).await;
            // Only lift if this timer still matches the active quarantine expiry
            // (a newer quarantine action extends the deadline).
            if state.quarantine_expires_ms() != Some(expires_unix_ms) {
                return;
            }
            if let Ok(mut b) = blocker.lock()
                && b.network_isolation_armed()
                && let Err(e) =
                    b.set_quarantine(false, std::process::id(), mesh_port, whisper_port, &[])
            {
                warn!(error = %e, "bpf-lsm: failed to auto-lift expired quarantine");
                return;
            }
            state.remove("quarantine", "host");
            info!("bpf-lsm: host quarantine TTL expired; lifted automatically");
        });
    }
}

impl std::fmt::Debug for BpfLsmEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BpfLsmEngine")
            .field("policy.disabled", &self.policy.disabled)
            .field("policy.allowed_actions", &self.policy.allowed_actions.len())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl ResponseEngine for BpfLsmEngine {
    #[allow(clippy::too_many_lines)]
    async fn execute(&self, action: &Action) -> Result<ActionOutcome, ActionError> {
        if !self.policy.permits(action.id()) {
            return Ok(ActionOutcome::suppressed("policy denied"));
        }
        match action {
            Action::BlockExec { comm, episode_id } => {
                if !self.policy.permits_block_exec_comm(comm) {
                    warn!(
                        episode = %episode_id,
                        comm = %comm,
                        "bpf-lsm: refusing to block protected comm"
                    );
                    return Ok(ActionOutcome::suppressed(
                        "comm is on the BlockExec deny-list (critical-service protection)",
                    ));
                }
                let res = self
                    .blocker
                    .lock()
                    .map_err(|_| ActionError::Invalid("bpf blocker lock poisoned".into()))?
                    .block_comm(comm);
                match res {
                    Ok(()) => {
                        self.state.record(ActiveBlockEntry {
                            kind: "comm".into(),
                            target: comm.clone(),
                            episode_id: episode_id.clone(),
                            expires_unix_ms: None,
                            source: "local".into(),
                        });
                        info!(
                            episode = %episode_id,
                            comm = %comm,
                            "bpf-lsm: comm added to BLOCKED_COMMS"
                        );
                        Ok(ActionOutcome::executed_now())
                    }
                    Err(e) => {
                        warn!(
                            episode = %episode_id,
                            comm = %comm,
                            error = %e,
                            "bpf-lsm: BLOCKED_COMMS insert failed"
                        );
                        Err(ActionError::Invalid(format!("block_comm: {e}")))
                    }
                }
            }
            Action::BlockExecByInode {
                dev,
                ino,
                path,
                episode_id,
            } => {
                if (!path.is_empty()
                    && !path.starts_with("/memfd:")
                    && !path.starts_with("memfd:")
                    && bowery_response::action::is_protected_exec_path(
                        path.strip_suffix(" (deleted)").unwrap_or(path),
                    ))
                    || bowery_response::action::is_protected_exec_inode(*dev, *ino)
                {
                    warn!(
                        episode = %episode_id,
                        path = %path,
                        dev,
                        ino,
                        "bpf-lsm: refusing to block protected critical executable inode"
                    );
                    return Ok(ActionOutcome::suppressed(
                        "inode belongs to a protected critical system binary",
                    ));
                }
                let mut blocker = self
                    .blocker
                    .lock()
                    .map_err(|_| ActionError::Invalid("bpf blocker lock poisoned".into()))?;
                if !blocker.inode_matching_armed() {
                    warn!(
                        episode = %episode_id,
                        path = %path,
                        "bpf-lsm: inode matching not armed on this kernel; refusing"
                    );
                    return Ok(ActionOutcome::suppressed(
                        "inode matching is not armed on this kernel (no BTF, or the exec \
                         struct layout could not be resolved); refusing to substitute a \
                         spoofable comm block",
                    ));
                }
                match blocker.block_inode(*dev, *ino) {
                    Ok(()) => {
                        self.state.record(ActiveBlockEntry {
                            kind: "inode".into(),
                            target: format!("{dev}:{ino}"),
                            episode_id: episode_id.clone(),
                            expires_unix_ms: None,
                            source: "local".into(),
                        });
                        info!(
                            episode = %episode_id,
                            path = %path,
                            dev, ino,
                            "bpf-lsm: file added to BLOCKED_INODES"
                        );
                        Ok(ActionOutcome::executed_now())
                    }
                    Err(e) => {
                        warn!(episode = %episode_id, path = %path, error = %e,
                              "bpf-lsm: BLOCKED_INODES insert failed");
                        Err(ActionError::Invalid(format!("block_inode: {e}")))
                    }
                }
            }
            Action::BlockConnect {
                addr,
                port,
                episode_id,
            } => {
                if !self.policy.permits_block_connect(*addr) || self.is_live_peer_ip(*addr) {
                    warn!(
                        episode = %episode_id,
                        %addr,
                        port,
                        "bpf-lsm: refusing to block protected/allowlisted/peer address"
                    );
                    return Ok(ActionOutcome::suppressed(
                        "destination address is protected, allowlisted, or belongs to a mesh peer",
                    ));
                }
                let mut blocker = self
                    .blocker
                    .lock()
                    .map_err(|_| ActionError::Invalid("bpf blocker lock poisoned".into()))?;
                if !blocker.network_isolation_armed() {
                    return Ok(ActionOutcome::suppressed(
                        "network isolation LSM hook (socket_connect) is not armed on this kernel",
                    ));
                }
                match blocker.block_connect(*addr, *port) {
                    Ok(()) => {
                        self.state.record(ActiveBlockEntry {
                            kind: "connect".into(),
                            target: format_connect_target(*addr, *port),
                            episode_id: episode_id.clone(),
                            expires_unix_ms: None,
                            source: "local".into(),
                        });
                        info!(
                            episode = %episode_id,
                            %addr,
                            port,
                            "bpf-lsm: destination added to BLOCKED_ADDRS"
                        );
                        Ok(ActionOutcome::executed_now())
                    }
                    Err(e) => {
                        warn!(episode = %episode_id, %addr, port, error = %e, "bpf-lsm: BLOCKED_ADDRS insert failed");
                        Err(ActionError::Invalid(format!("block_connect: {e}")))
                    }
                }
            }
            Action::QuarantineHost {
                ttl_secs,
                episode_id,
            } => {
                let ttl_secs =
                    (*ttl_secs).clamp(1, bowery_response::action::MAX_QUARANTINE_TTL_SECS);
                let allow_ips = self.allowed_ips();
                let res = {
                    let mut blocker = self
                        .blocker
                        .lock()
                        .map_err(|_| ActionError::Invalid("bpf blocker lock poisoned".into()))?;
                    if !blocker.network_isolation_armed() {
                        return Ok(ActionOutcome::suppressed(
                            "network isolation LSM hook (socket_connect) is not armed on this kernel",
                        ));
                    }
                    blocker.set_quarantine(
                        true,
                        std::process::id(),
                        self.net_ctx.mesh_port,
                        self.net_ctx.whisper_port,
                        &allow_ips,
                    )
                };
                match res {
                    Ok(()) => {
                        let expires_unix_ms = now_unix_ms().saturating_add(ttl_secs * 1000);
                        self.state.record(ActiveBlockEntry {
                            kind: "quarantine".into(),
                            target: "host".into(),
                            episode_id: episode_id.clone(),
                            expires_unix_ms: Some(expires_unix_ms),
                            source: "local".into(),
                        });
                        self.spawn_quarantine_expiry(expires_unix_ms, ttl_secs);
                        warn!(
                            episode = %episode_id,
                            ttl_secs,
                            allowed_ips = allow_ips.len(),
                            "bpf-lsm: host outbound quarantine ACTIVATED"
                        );
                        Ok(ActionOutcome::executed_now())
                    }
                    Err(e) => {
                        warn!(episode = %episode_id, error = %e, "bpf-lsm: quarantine failed");
                        Err(ActionError::Invalid(format!("quarantine_host: {e}")))
                    }
                }
            }
            Action::KillProcess { .. } => Ok(ActionOutcome::suppressed(
                "bpf-lsm engine doesn't implement kill_process; switch to process-kill or full",
            )),
        }
    }

    fn policy(&self) -> &ResponsePolicy {
        &self.policy
    }

    fn name(&self) -> &'static str {
        "bpf-lsm"
    }
}

/// Combined Linux enforcement engine: routes `kill_process` to
/// [`ProcessKillEngine`] and exec/network isolation actions to [`BpfLsmEngine`].
pub struct FullEngine {
    policy: ResponsePolicy,
    kill: ProcessKillEngine,
    lsm: BpfLsmEngine,
}

impl FullEngine {
    #[must_use]
    pub fn new(
        policy: ResponsePolicy,
        blocker: BpfBlocker,
        state: ResponseStateHandle,
        net_ctx: NetworkExemptionContext,
    ) -> Self {
        Self {
            kill: ProcessKillEngine::new(policy.clone()),
            lsm: BpfLsmEngine::with_context(policy.clone(), blocker, state, net_ctx),
            policy,
        }
    }
}

impl std::fmt::Debug for FullEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FullEngine")
            .field("policy.disabled", &self.policy.disabled)
            .field("policy.allowed_actions", &self.policy.allowed_actions.len())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl ResponseEngine for FullEngine {
    #[allow(clippy::too_many_lines)]
    async fn execute(&self, action: &Action) -> Result<ActionOutcome, ActionError> {
        if !self.policy.permits(action.id()) {
            return Ok(ActionOutcome::suppressed("policy denied"));
        }
        match action {
            Action::KillProcess { .. } => self.kill.execute(action).await,
            Action::BlockExec { .. }
            | Action::BlockExecByInode { .. }
            | Action::BlockConnect { .. }
            | Action::QuarantineHost { .. } => self.lsm.execute(action).await,
        }
    }

    fn policy(&self) -> &ResponsePolicy {
        &self.policy
    }

    fn name(&self) -> &'static str {
        "full"
    }
}
