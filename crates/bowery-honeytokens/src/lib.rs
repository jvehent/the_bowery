//! Split-key cryptographic honeytoken synthesis, high-flatness decoy lures, and
//! multi-encoding Aho-Corasick DFA screening for The Bowery.
//!
//! Designed around four security invariants:
//! 1. **Honeychecker key segregation**: Each host holds only its scoped
//!    [`HostSeed`] (`HMAC-SHA256(org_master_seed, host_fp)`), never the
//!    fleet-wide [`OrgMasterSeed`].
//! 2. **High flatness & anti-truncation**: Synthesized credentials match real
//!    provider formats without giveaway prefixes, obey JSON-safe graphic ASCII
//!    (`16..=256` bytes, no whitespace or `" \ / < > &`), and place primary
//!    tokens in the first 256 bytes across multiple placement surfaces
//!    (unshared directories, Kubernetes secret key names, internal hostnames,
//!    and local canary ports).
//! 3. **5-encoding linear-time DFA**: [`TokenScreener`] compiles active,
//!    rotation-grace, burned, and peer-host tokens into a single
//!    `AhoCorasickKind::DFA` covering raw ASCII, all three Base64 byte-offset
//!    alignments (`offset % 3 ∈ {0, 1, 2}`), and lowercase/uppercase hex.
//! 4. **Blinded persistence & DLP redaction**: `SQLite` stores only
//!    [`blind_token_hash`] digests, and [`TokenScreener::scan_and_redact_args`]
//!    replaces any matched token with `<REDACTED:honeytoken:...>` before logs,
//!    alerts, or LLM prompts are written.

use std::io;
use std::path::PathBuf;

use thiserror::Error;

pub mod crypto;
pub mod screener;
pub mod templates;

pub use crypto::{
    HostSeed, OrgMasterSeed, blind_token_hash, derive_host_seed, hkdf_sha256, hmac_sha256,
    hmac_sha256_parts,
};
pub use screener::{ScreenerEntry, TokenEncoding, TokenHit, TokenLifecycle, TokenScreener};
pub use templates::{
    GeneratedToken, HoneytokenPreset, LureSpec, LureTemplate, MaterializedLure, TokenSurface,
    format_canary_service_banner, synthesize_lure, validate_flat_json_safe_token,
};

/// Errors produced during honeytoken seed management, synthesis, or DFA compilation.
#[derive(Debug, Error)]
pub enum HoneytokenError {
    #[error("honeytoken I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("insecure honeytoken seed file at {path}: {reason}")]
    InsecureSeedFile { path: PathBuf, reason: String },

    #[error("invalid honeytoken seed format: {0}")]
    InvalidSeedFormat(String),

    #[error("requested HKDF output length {0} exceeds maximum (8160 bytes)")]
    InvalidKeyLength(usize),

    #[error("invalid lure id: {0}")]
    InvalidLureId(String),

    #[error("synthesized token violates flat JSON-safe ASCII invariant: {0}")]
    InvalidTokenShape(String),

    #[error("failed to compile honeytoken Aho-Corasick DFA: {0}")]
    ScreenerBuild(String),
}
