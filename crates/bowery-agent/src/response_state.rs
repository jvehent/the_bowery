//! Cross-platform runtime tracking of active response blocks and quarantine.
//!
//! Shared between the enforcement engine (`BpfLsmEngine` / `FullEngine` on
//! Linux), the `bowery_response_state` SQL table, and signed remote
//! `ResponseControl` operator commands (`bowery exec unblock` /
//! `bowery exec quarantine --lift`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// One active containment entry exposed in `bowery_response_state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveBlockEntry {
    /// Entry kind: `"comm"`, `"inode"`, `"connect"`, or `"quarantine"`.
    pub kind: String,
    /// Target identifier (comm, `"<dev>:<ino>"`, `"<ip>:<port>"`, or `"host"`).
    pub target: String,
    /// Episode ID that triggered the containment.
    pub episode_id: String,
    /// Optional expiry timestamp in Unix milliseconds (`None` = until lifted/restart).
    pub expires_unix_ms: Option<u64>,
    /// Source of the entry (`"local"`, `"operator"`, `"herd"`).
    pub source: String,
}

/// Callback interface implemented by the Linux BPF blocker to lift active
/// kernel-side blocks in response to signed operator `ResponseControl` commands.
pub trait BlockerControl: Send + Sync + std::fmt::Debug {
    fn lift_quarantine(&self) -> Result<bool, String>;
    fn unblock_connect(&self, addr: IpAddr, port: u16) -> Result<bool, String>;
    fn unblock_comm(&self, comm: &str) -> Result<bool, String>;
    fn unblock_inode(&self, dev: u64, ino: u64) -> Result<bool, String>;
}

/// Shared handle to active containment state and optional kernel control hook.
#[derive(Clone, Default)]
pub struct ResponseStateHandle {
    entries: Arc<Mutex<BTreeMap<(String, String), ActiveBlockEntry>>>,
    control: Arc<Mutex<Option<Arc<dyn BlockerControl>>>>,
}

impl std::fmt::Debug for ResponseStateHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let len = self.entries.lock().map_or(0, |g| g.len());
        f.debug_struct("ResponseStateHandle")
            .field("active_entries", &len)
            .finish_non_exhaustive()
    }
}

impl ResponseStateHandle {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_control(&self, ctrl: Arc<dyn BlockerControl>) {
        if let Ok(mut g) = self.control.lock() {
            *g = Some(ctrl);
        }
    }

    pub fn record(&self, entry: ActiveBlockEntry) {
        if let Ok(mut g) = self.entries.lock() {
            g.insert((entry.kind.clone(), entry.target.clone()), entry);
        }
    }

    pub fn remove(&self, kind: &str, target: &str) -> bool {
        self.entries
            .lock()
            .ok()
            .and_then(|mut g| g.remove(&(kind.to_string(), target.to_string())))
            .is_some()
    }

    /// Return all non-expired active containment entries.
    #[must_use]
    pub fn snapshot(&self) -> Vec<ActiveBlockEntry> {
        let now = now_unix_ms();
        let Ok(mut g) = self.entries.lock() else {
            return Vec::new();
        };
        g.retain(|_, entry| entry.expires_unix_ms.is_none_or(|exp| exp > now));
        g.values().cloned().collect()
    }

    /// Human-readable summary lines for `ResponseControlReport.active_entries`.
    #[must_use]
    pub fn summary_lines(&self) -> Vec<String> {
        self.snapshot()
            .into_iter()
            .map(|e| {
                let exp = e
                    .expires_unix_ms
                    .map_or_else(|| "never".to_string(), |ms| ms.to_string());
                format!(
                    "{} {} (episode={}, source={}, expires_ms={exp})",
                    e.kind, e.target, e.episode_id, e.source
                )
            })
            .collect()
    }

    /// Lift host quarantine if active.
    pub fn lift_quarantine(&self) -> Result<bool, String> {
        let ctrl = self.control.lock().ok().and_then(|g| g.clone());
        let lifted = match ctrl {
            Some(c) => c.lift_quarantine()?,
            None => false,
        };
        let removed = self.remove("quarantine", "host");
        Ok(lifted || removed)
    }

    /// Remove a `block_connect` rule for `(addr, port)`.
    pub fn unblock_connect(&self, addr: IpAddr, port: u16) -> Result<bool, String> {
        let ctrl = self.control.lock().ok().and_then(|g| g.clone());
        let lifted = match ctrl {
            Some(c) => c.unblock_connect(addr, port)?,
            None => false,
        };
        let target = format_connect_target(addr, port);
        let removed = self.remove("connect", &target);
        Ok(lifted || removed)
    }

    /// Remove a `block_exec` rule for `comm`.
    pub fn unblock_comm(&self, comm: &str) -> Result<bool, String> {
        let ctrl = self.control.lock().ok().and_then(|g| g.clone());
        let lifted = match ctrl {
            Some(c) => c.unblock_comm(comm)?,
            None => false,
        };
        let removed = self.remove("comm", comm);
        Ok(lifted || removed)
    }

    /// Remove a `block_exec_by_inode` rule for `(dev, ino)`.
    pub fn unblock_inode(&self, dev: u64, ino: u64) -> Result<bool, String> {
        let ctrl = self.control.lock().ok().and_then(|g| g.clone());
        let lifted = match ctrl {
            Some(c) => c.unblock_inode(dev, ino)?,
            None => false,
        };
        let target = format!("{dev}:{ino}");
        let removed = self.remove("inode", &target);
        Ok(lifted || removed)
    }

    /// Returns the quarantine expiry epoch (ms) if a newer quarantine has
    /// replaced an earlier timer.
    #[must_use]
    pub fn quarantine_expires_ms(&self) -> Option<u64> {
        self.entries.lock().ok().and_then(|g| {
            g.get(&("quarantine".to_string(), "host".to_string()))
                .and_then(|e| e.expires_unix_ms)
        })
    }
}

/// Canonical string key for a `(addr, port)` network block entry.
#[must_use]
pub fn format_connect_target(addr: IpAddr, port: u16) -> String {
    match addr {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

/// Parse `"ip"`, `"ip:port"`, or `"[ipv6]:port"` into `(IpAddr, port)`.
/// Missing port defaults to `0` (all ports).
#[must_use]
pub fn parse_connect_target(raw: &str) -> Option<(IpAddr, u16)> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (ip_s, tail) = rest.split_once(']')?;
        let ip = ip_s.parse::<IpAddr>().ok()?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if tail.is_empty() {
            0
        } else {
            return None;
        };
        return Some((ip, port));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some((ip, 0));
    }
    let (ip_s, port_s) = s.rsplit_once(':')?;
    let ip = ip_s.parse::<IpAddr>().ok()?;
    let port = port_s.parse::<u16>().ok()?;
    Some((ip, port))
}

#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_target_round_trips_v4_and_v6() {
        let v4: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(
            parse_connect_target(&format_connect_target(v4, 443)),
            Some((v4, 443))
        );
        assert_eq!(parse_connect_target("203.0.113.5"), Some((v4, 0)));
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            parse_connect_target(&format_connect_target(v6, 80)),
            Some((v6, 80))
        );
        assert_eq!(parse_connect_target("2001:db8::1"), Some((v6, 0)));
    }

    #[test]
    fn state_handle_tracks_and_removes_entries() {
        let h = ResponseStateHandle::new();
        h.record(ActiveBlockEntry {
            kind: "quarantine".into(),
            target: "host".into(),
            episode_id: "ep-1".into(),
            expires_unix_ms: Some(now_unix_ms() + 60_000),
            source: "local".into(),
        });
        assert_eq!(h.snapshot().len(), 1);
        assert!(h.lift_quarantine().unwrap());
        assert!(h.snapshot().is_empty());
    }
}
