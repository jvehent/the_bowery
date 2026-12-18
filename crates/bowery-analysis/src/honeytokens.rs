//! Deterministic honeytoken deception and containment rule identifiers.
//!
//! Unlike statistical rarity or heuristic path watches, honeytoken lures have
//! zero authorized production readers or callers (`NOBODY`): any non-agent read
//! of a decoy inode/basename, multi-encoding appearance in `ProcessExec.args`,
//! connection to a local canary port, tampering/deletion, or cross-host token
//! replay is a deterministic `1.0` finding.

/// A non-agent process opened a deployed honeytoken decoy file for reading.
pub const FILE_READ_RULE_ID: &str = "honeytoken.file_read";

/// Multi-encoding DFA (`raw`, 3x `base64` phase offsets, `hex`) matched an
/// active, grace-window, or burned local honeytoken in `ProcessExec.args`.
pub const TOKEN_USED_IN_EXEC_RULE_ID: &str = "honeytoken.token_used_in_exec";

/// A local process connected to the decoy loopback canary service
/// (`127.0.0.1:<canary_port>`).
pub const CANARY_CONNECT_RULE_ID: &str = "honeytoken.canary_connect";

/// A deployed honeytoken decoy was modified, `chmod`ded, moved, or deleted
/// (triggering immediate self-healing rotation to `epoch + 1`).
pub const TAMPERED_RULE_ID: &str = "honeytoken.tampered";

/// A honeytoken belonging to *another* fleet host matched on this host.
pub const FLEET_REPLAY_RULE_ID: &str = "honeytoken.fleet_replay";

/// Every rule id the honeytoken subsystem can emit.
#[must_use]
pub const fn rule_ids() -> &'static [&'static str] {
    &[
        FILE_READ_RULE_ID,
        TOKEN_USED_IN_EXEC_RULE_ID,
        CANARY_CONNECT_RULE_ID,
        TAMPERED_RULE_ID,
        FLEET_REPLAY_RULE_ID,
    ]
}
