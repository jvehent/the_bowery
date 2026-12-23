//! Operator-controlled response policy.
//!
//! The policy answers a single Phase-7 question: *"may the engine
//! execute this action id without operator approval?"* It is loaded
//! from a TOML file at agent startup and held immutable for the
//! agent's lifetime. Live reload, signed-update, and per-host scoping
//! are explicitly out of scope for v1.
//!
//! Default-deny is the entire ergonomic story:
//!
//! - An empty / missing `[response]` block in `agent.toml` produces
//!   [`ResponsePolicy::default()`], which permits *nothing*.
//! - The fastest way to opt in to a specific autonomous action is
//!   `allowed_actions = ["kill_process"]`, which the agent will
//!   parse + accept iff `kill_process` is in [`Action::known_ids`].
//!
//! Future shape (sketched in DESIGN.md §9.2): each entry will be a
//! richer struct with a `condition` (e.g. `score >= 0.9`), a `ttl`,
//! and a per-host signature. We're storing strings today so the
//! migration is a `String → struct` change and not a schema overhaul.

use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::warn;

use crate::action::Action;

/// Default deny-list of `comm` strings that must never be added to a
/// kernel-side block list, regardless of LLM suggestion or operator
/// `allowed_actions`. An attacker who can call `prctl(PR_SET_NAME)`
/// can spoof their `comm` to match any of these — so blocking by comm
/// is otherwise a remote-DoS-by-name-confusion primitive (block
/// "sshd" → every legitimate sshd exec gets EPERM).
///
/// Operators can extend this list via `block_exec_deny_list` in the
/// policy file. The defaults cover the most catastrophic cases.
const DEFAULT_BLOCK_EXEC_DENY_LIST: &[&str] = &[
    // Login / remote access — losing these means no recovery path.
    // OpenSSH ≥ 9.8 splits privileges into sshd-session / sshd-auth.
    "sshd",
    "sshd-session",
    "sshd-auth",
    "login",
    "agetty",
    "su",
    "sudo",
    "polkitd",
    // Shells — blocking /bin/sh or /bin/bash breaks PAM, systemd generators,
    // package scripts, and operator recovery shells.
    "sh",
    "bash",
    "dash",
    "zsh",
    // PID-1 / supervisor / IPC / scheduled recovery.
    // systemd ≥ 255 spawns every service unit via systemd-executor / (sd-executor).
    "init",
    "systemd",
    "systemd-executor",
    "(sd-executor)",
    "systemd-journald",
    "systemd-logind",
    "systemd-udevd",
    "systemd-networkd",
    "systemd-resolved",
    "openrc-init",
    "dbus-daemon",
    "dbus-broker",
    "cron",
    "crond",
    // Kernel threads (defense-in-depth; LSM hook normally won't fire).
    "kthreadd",
    "kworker",
    // The agent itself — never block its own restarts.
    "bowery-agent",
    "bowery",
];

/// Canonicalize a `comm` string using the exact 15-byte + trailing-whitespace
/// stripping semantics of the BPF-LSM `normalise_comm` helper.
fn canonical_comm_bytes(comm: &str) -> &[u8] {
    let bytes = comm.as_bytes();
    let nul_or_cap = bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(bytes.len())
        .min(15);
    let mut len = nul_or_cap;
    while len > 0 && matches!(bytes[len - 1], b' ' | b'\t' | b'\r' | b'\n') {
        len -= 1;
    }
    &bytes[..len]
}

/// Operator-controlled gate for autonomous actions.
///
/// `default()` is the safe choice — empty `allowed_actions`,
/// `disabled = false`. With this default, every action the LLM
/// suggests is rejected by [`ResponsePolicy::permits`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponsePolicy {
    /// Action ids permitted for autonomous execution. Anything not
    /// in this list is rejected. Entries that don't match a known
    /// action id (typos, removed actions) are kept in the policy
    /// but flagged via [`ResponsePolicy::warnings`] so operators
    /// don't silently lose coverage on a typo.
    #[serde(default)]
    pub allowed_actions: Vec<String>,

    /// Per-host kill switch. When set, [`ResponsePolicy::permits`]
    /// returns `false` regardless of `allowed_actions`. Useful as
    /// the "panic, halt all autonomy" lever during incidents.
    #[serde(default)]
    pub disabled: bool,

    /// Additional `comm` strings to add to the `BlockExec` deny-list.
    /// Operator entries are unioned with `DEFAULT_BLOCK_EXEC_DENY_LIST`;
    /// neither list is overridable. Defense against
    /// `prctl(PR_SET_NAME, "sshd")`-style spoofing where an attacker
    /// renames their process to coerce the agent into blocking a
    /// critical service.
    #[serde(default)]
    pub block_exec_deny_list: Vec<String>,

    /// Action ids that may only run once the neighbourhood has
    /// confirmed the episode.
    ///
    /// `DESIGN.md` has specified from the start that a hard action needs
    /// standing operator authorization *or* k-of-n peer agreement. This
    /// is the second half: a listed action is held until the whisper
    /// round for its episode confirms, and dropped — with a recorded
    /// reason — if it does not.
    ///
    /// # Why this defaults to empty
    ///
    /// Defaulting it *on* would be the more cautious-looking choice and
    /// the wrong one. Corroboration can only arrive from peers, so on a
    /// single-node install, a partitioned host, or an episode scoring
    /// below the whisper threshold, no confirmation is ever coming — and
    /// an operator who had deliberately armed enforcement would find it
    /// silently inert. That is the failure this project keeps having to
    /// fix, in a new place.
    ///
    /// Enforcement is already off by default (`[response] mode`), so
    /// arming is a deliberate act; this narrows *what* an armed host
    /// does rather than standing in for the decision to arm it.
    #[serde(default)]
    pub require_corroboration: Vec<String>,

    /// Single IPs or CIDR prefixes (e.g. `"100.64.0.0/10"`, `"10.0.0.5"`)
    /// that must never be blocked by `block_connect` and remain reachable
    /// during `quarantine_host`.
    #[serde(default)]
    pub network_allowlist: Vec<String>,
}

#[derive(Debug, Error)]
pub enum PolicyLoadError {
    #[error("io error reading {path}: {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("toml parse error in {path}: {source}")]
    Parse {
        path: std::path::PathBuf,
        #[source]
        source: toml::de::Error,
    },
}

impl ResponsePolicy {
    /// Load a policy from disk. A missing file produces the safe
    /// default (deny-all); other I/O errors propagate so the operator
    /// notices a permission mistake rather than silently losing
    /// authorisation entries.
    pub fn load(path: &Path) -> Result<Self, PolicyLoadError> {
        match std::fs::read_to_string(path) {
            Ok(contents) => toml::from_str(&contents).map_err(|source| PolicyLoadError::Parse {
                path: path.to_path_buf(),
                source,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                warn!(path = %path.display(), "response policy file missing; defaulting to deny-all");
                Ok(Self::default())
            }
            Err(source) => Err(PolicyLoadError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// True iff the engine is allowed to execute an action carrying
    /// `id` autonomously. Always false when `disabled = true`.
    pub fn permits(&self, id: &str) -> bool {
        if self.disabled {
            return false;
        }
        self.allowed_actions.iter().any(|s| s == id)
    }

    /// Must this action wait for the neighbourhood to confirm?
    ///
    /// Consulted at the decision point rather than inside an engine:
    /// the two facts arrive at different times. An action is decided
    /// when the verdict is produced, while the whisper round has only
    /// just been fired and the alert still carries no confirmation, so
    /// an engine asked this question would always answer "not yet" and
    /// deny everything forever.
    #[must_use]
    pub fn needs_corroboration(&self, id: &str) -> bool {
        self.require_corroboration.iter().any(|s| s == id)
    }

    /// True iff `comm` may be added to a `BlockExec` block-list. Returns
    /// `false` when `comm` is in the built-in critical-comm deny-list
    /// or in the operator's `block_exec_deny_list`.
    ///
    /// Comparison is byte-exact (no normalisation) so an attacker can't
    /// trivially escape via case variation — but the kernel's `comm`
    /// is byte-bounded to 16 chars and the LSM hook normalises trailing
    /// whitespace, so the only realistic spoof is the one this list
    /// defends against. Engines should call this in addition to
    /// `permits("block_exec")`.
    pub fn permits_block_exec_comm(&self, comm: &str) -> bool {
        let target = canonical_comm_bytes(comm);
        if target.is_empty() {
            return false;
        }
        if DEFAULT_BLOCK_EXEC_DENY_LIST
            .iter()
            .any(|c| canonical_comm_bytes(c) == target)
        {
            return false;
        }
        if self
            .block_exec_deny_list
            .iter()
            .any(|c| canonical_comm_bytes(c) == target)
        {
            return false;
        }
        true
    }

    /// The full effective deny-list (defaults plus operator additions).
    /// Used by startup logs so operators can see what's protected.
    pub fn effective_block_exec_deny_list(&self) -> Vec<String> {
        let mut out: Vec<String> = DEFAULT_BLOCK_EXEC_DENY_LIST
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        out.extend(self.block_exec_deny_list.iter().cloned());
        out.sort();
        out.dedup();
        out
    }

    /// Strings in `allowed_actions` that don't match any known
    /// action id. Operators see these in startup logs so a typo
    /// doesn't quietly leave a host with no coverage.
    pub fn warnings(&self) -> Vec<String> {
        let known = Action::known_ids();
        self.allowed_actions
            .iter()
            .filter(|s| !known.contains(&s.as_str()))
            .cloned()
            .collect()
    }

    /// Parse `network_allowlist` entries into `(IpAddr, prefix_len)` tuples.
    /// Malformed entries are ignored with a warning rather than panicking.
    #[must_use]
    pub fn parsed_network_allowlist(&self) -> Vec<(IpAddr, u8)> {
        let mut out = Vec::with_capacity(self.network_allowlist.len());
        for entry in &self.network_allowlist {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((ip_s, pfx_s)) = trimmed.split_once('/') {
                match (ip_s.trim().parse::<IpAddr>(), pfx_s.trim().parse::<u8>()) {
                    (Ok(ip), Ok(pfx)) => {
                        let max_pfx = if ip.is_ipv4() { 32 } else { 128 };
                        if pfx <= max_pfx {
                            out.push((ip, pfx));
                        } else {
                            warn!(entry = %trimmed, "invalid prefix length in network_allowlist; ignored");
                        }
                    }
                    _ => {
                        warn!(entry = %trimmed, "invalid CIDR in network_allowlist; ignored");
                    }
                }
            } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                let pfx = if ip.is_ipv4() { 32 } else { 128 };
                out.push((ip, pfx));
            } else {
                warn!(entry = %trimmed, "invalid IP in network_allowlist; ignored");
            }
        }
        out
    }

    /// True iff `addr` may be blocked by `block_connect`.
    /// Returns `false` for protected addresses (loopback, unspecified,
    /// multicast, link-local) or any address matched by `network_allowlist`.
    #[must_use]
    pub fn permits_block_connect(&self, addr: IpAddr) -> bool {
        if crate::action::is_protected_network_addr(addr) {
            return false;
        }
        !self
            .parsed_network_allowlist()
            .into_iter()
            .any(|(net, pfx)| ip_in_cidr(addr, net, pfx))
    }
}

fn ip_in_cidr(addr: IpAddr, net: IpAddr, prefix_len: u8) -> bool {
    match (addr, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            if prefix_len == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix_len.min(32));
            (u32::from(a) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            if prefix_len == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix_len.min(128));
            (u128::from(a) & mask) == (u128::from(n) & mask)
        }
        (IpAddr::V4(a), IpAddr::V6(n)) => n.to_ipv4_mapped().is_some_and(|nv4| {
            ip_in_cidr(
                IpAddr::V4(a),
                IpAddr::V4(nv4),
                prefix_len.saturating_sub(96),
            )
        }),
        (IpAddr::V6(a), IpAddr::V4(n)) => a
            .to_ipv4_mapped()
            .is_some_and(|av4| ip_in_cidr(IpAddr::V4(av4), IpAddr::V4(n), prefix_len)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn default_is_deny_all() {
        let p = ResponsePolicy::default();
        assert!(!p.permits("kill_process"));
        assert!(!p.permits("anything"));
    }

    #[test]
    fn permits_allows_listed_ids() {
        let p = ResponsePolicy {
            allowed_actions: vec!["kill_process".into()],
            disabled: false,
            block_exec_deny_list: vec![],
            require_corroboration: Vec::new(),
            network_allowlist: Vec::new(),
        };
        assert!(p.permits("kill_process"));
        assert!(!p.permits("block_exec"));
    }

    #[test]
    fn disabled_overrides_allowed_actions() {
        let p = ResponsePolicy {
            allowed_actions: vec!["kill_process".into()],
            disabled: true,
            block_exec_deny_list: vec![],
            require_corroboration: Vec::new(),
            network_allowlist: Vec::new(),
        };
        assert!(!p.permits("kill_process"));
    }

    #[test]
    fn warnings_lists_unknown_action_ids() {
        let p = ResponsePolicy {
            allowed_actions: vec![
                "kill_process".into(),
                "isolate_host".into(), // typo / future action
                "page_oncall".into(),  // never supported
            ],
            disabled: false,
            block_exec_deny_list: vec![],
            require_corroboration: Vec::new(),
            network_allowlist: Vec::new(),
        };
        let mut w = p.warnings();
        w.sort();
        assert_eq!(w, vec!["isolate_host", "page_oncall"]);
    }

    /// Phase-8 hardening (H11): default deny-list protects critical
    /// comms even when policy permits `block_exec` broadly.
    #[test]
    fn default_deny_list_protects_sshd() {
        let p = ResponsePolicy {
            allowed_actions: vec!["block_exec".into()],
            disabled: false,
            block_exec_deny_list: vec![],
            require_corroboration: Vec::new(),
            network_allowlist: Vec::new(),
        };
        assert!(p.permits("block_exec"));
        assert!(!p.permits_block_exec_comm("sshd"));
        assert!(!p.permits_block_exec_comm("systemd"));
        assert!(!p.permits_block_exec_comm("bowery-agent"));
        // A non-critical comm is permitted.
        assert!(p.permits_block_exec_comm("evil"));
    }

    #[test]
    fn operator_can_extend_deny_list_but_not_shrink_defaults() {
        let p = ResponsePolicy {
            allowed_actions: vec!["block_exec".into()],
            disabled: false,
            block_exec_deny_list: vec!["my-critical-app".into()],
            require_corroboration: Vec::new(),
            network_allowlist: Vec::new(),
        };
        assert!(!p.permits_block_exec_comm("my-critical-app"));
        // Defaults still hold.
        assert!(!p.permits_block_exec_comm("sshd"));
        // The effective list contains both.
        let effective = p.effective_block_exec_deny_list();
        assert!(effective.contains(&"my-critical-app".to_string()));
        assert!(effective.contains(&"sshd".to_string()));
    }

    #[test]
    fn load_missing_file_returns_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing-policy.toml");
        let p = ResponsePolicy::load(&path).expect("missing file is deny-all default");
        assert_eq!(p, ResponsePolicy::default());
    }

    #[test]
    fn load_round_trips_a_real_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(
            f,
            r#"
allowed_actions = ["kill_process"]
disabled = false
"#
        )
        .unwrap();
        let p = ResponsePolicy::load(&path).expect("parses");
        assert_eq!(p.allowed_actions, vec!["kill_process".to_string()]);
        assert!(!p.disabled);
        assert!(p.permits("kill_process"));
    }

    #[test]
    fn load_rejects_unknown_top_level_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        std::fs::write(
            &path,
            "allowed_actions = []
nonsense_field = true
",
        )
        .unwrap();
        let err = ResponsePolicy::load(&path).expect_err("strict parsing rejects extras");
        assert!(
            matches!(err, PolicyLoadError::Parse { .. }),
            "expected Parse error, got {err:?}"
        );
    }

    #[test]
    fn deny_list_blocks_openssh_split_systemd_executor_shells_and_whitespace_spoofs() {
        let p = ResponsePolicy {
            allowed_actions: vec!["block_exec".into()],
            disabled: false,
            block_exec_deny_list: vec!["custom-svc".into()],
            require_corroboration: Vec::new(),
            network_allowlist: Vec::new(),
        };
        for critical in [
            "sshd-session",
            "sshd-auth",
            "systemd-executor",
            "(sd-executor)",
            "sh",
            "bash",
            "dash",
            "zsh",
            "dbus-daemon",
            "dbus-broker",
            "polkitd",
            "cron",
            "crond",
            "agetty",
        ] {
            assert!(
                !p.permits_block_exec_comm(critical),
                "{critical} must be denied by default"
            );
        }
        // Trailing-whitespace & 15-byte-truncation spoofs matching BPF normalise_comm:
        assert!(!p.permits_block_exec_comm("sshd "));
        assert!(!p.permits_block_exec_comm("sshd\t\n"));
        assert!(!p.permits_block_exec_comm("sshd           x"));
        assert!(!p.permits_block_exec_comm("custom-svc "));
        assert!(!p.permits_block_exec_comm(""));
        assert!(!p.permits_block_exec_comm("   \t\n"));
    }

    #[test]
    fn network_allowlist_and_protected_addrs_guard_block_connect() {
        let p = ResponsePolicy {
            allowed_actions: vec!["block_connect".into()],
            network_allowlist: vec!["100.64.0.0/10".into(), "198.51.100.9".into()],
            ..ResponsePolicy::default()
        };
        assert!(!p.permits_block_connect("127.0.0.1".parse().unwrap()));
        assert!(!p.permits_block_connect("::1".parse().unwrap()));
        assert!(!p.permits_block_connect("0.0.0.0".parse().unwrap()));
        assert!(!p.permits_block_connect("169.254.1.1".parse().unwrap()));
        assert!(!p.permits_block_connect("fe80::1".parse().unwrap()));
        assert!(!p.permits_block_connect("224.0.0.1".parse().unwrap()));
        assert!(!p.permits_block_connect("100.100.100.100".parse().unwrap()));
        assert!(!p.permits_block_connect("198.51.100.9".parse().unwrap()));
        assert!(p.permits_block_connect("203.0.113.42".parse().unwrap()));
        assert!(p.permits_block_connect("2001:db8::1".parse().unwrap()));
    }
}
