//! Configuration for the `bowery-dropbox` DMZ broker.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bowery_whisper::StaticResolver;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

const DEFAULT_IDENTITY_PATH: &str = "/var/lib/bowery-dropbox/identity.key";
const DEFAULT_REVOCATIONS_PATH: &str = "/var/lib/bowery-dropbox/revocations.b64";
const DEFAULT_BIND_ADDR: &str = "0.0.0.0:443";
const DEFAULT_CLUSTER_ID: &str = "bowery";
const DEFAULT_PER_SENDER_MAX_ITEMS: usize = 2048;
const DEFAULT_PER_SENDER_MAX_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_TRACKED_SENDERS: usize = 1024;
const DEFAULT_EDGE_RATE_PER_SEC: f64 = 8.0;
const DEFAULT_EDGE_BURST: f64 = 32.0;
const DEFAULT_REVERSE_SQL_TIMEOUT_SECS: u64 = 30;
const DEFAULT_REVERSE_SQL_MAX_CHUNKS: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DropboxConfig {
    #[serde(default = "default_identity_path")]
    pub identity_path: PathBuf,
    #[serde(default = "default_bind_addr")]
    pub bind_addr: SocketAddr,
    #[serde(default = "default_cluster_id")]
    pub cluster_id: String,
    #[serde(default = "default_revocations_path")]
    pub revocations_path: PathBuf,
    /// Operator Ed25519 public keys (base64). Trusted to sign `EdgeIngress`
    /// grants, revocations, single-target SQL delegations, and drain requests.
    #[serde(default)]
    pub operators_pubkeys_b64: Vec<String>,
    /// Mesh bridge Ed25519 public keys (base64). Trusted to drain buffered
    /// edge ciphertext batches.
    #[serde(default)]
    pub bridges_pubkeys_b64: Vec<String>,
    #[serde(default = "default_per_sender_max_items")]
    pub per_sender_max_items: usize,
    #[serde(default = "default_per_sender_max_bytes")]
    pub per_sender_max_bytes: usize,
    #[serde(default = "default_max_tracked_senders")]
    pub max_tracked_senders: usize,
    #[serde(default = "default_edge_rate_per_sec")]
    pub edge_rate_per_sec: f64,
    #[serde(default = "default_edge_burst")]
    pub edge_burst: f64,
    #[serde(with = "humantime_serde", default = "default_reverse_sql_timeout")]
    pub reverse_sql_max_timeout: Duration,
    #[serde(default = "default_reverse_sql_max_chunks")]
    pub reverse_sql_max_chunks: usize,
}

impl Default for DropboxConfig {
    fn default() -> Self {
        Self {
            identity_path: default_identity_path(),
            bind_addr: default_bind_addr(),
            cluster_id: default_cluster_id(),
            revocations_path: default_revocations_path(),
            operators_pubkeys_b64: Vec::new(),
            bridges_pubkeys_b64: Vec::new(),
            per_sender_max_items: default_per_sender_max_items(),
            per_sender_max_bytes: default_per_sender_max_bytes(),
            max_tracked_senders: default_max_tracked_senders(),
            edge_rate_per_sec: default_edge_rate_per_sec(),
            edge_burst: default_edge_burst(),
            reverse_sql_max_timeout: default_reverse_sql_timeout(),
            reverse_sql_max_chunks: default_reverse_sql_max_chunks(),
        }
    }
}

impl DropboxConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading dropbox config {}", path.display()))?;
        toml::from_str(&raw).with_context(|| format!("parsing dropbox config {}", path.display()))
    }

    pub fn build_operators_resolver(&self) -> Result<StaticResolver> {
        parse_key_list(&self.operators_pubkeys_b64, "operators_pubkeys_b64")
    }

    pub fn build_bridges_resolver(&self) -> Result<StaticResolver> {
        parse_key_list(&self.bridges_pubkeys_b64, "bridges_pubkeys_b64")
    }

    /// Union of operator and bridge keys permitted to establish control
    /// connections without presenting an `EdgeIngress` grant extension.
    pub fn build_control_resolver(&self) -> Result<StaticResolver> {
        let mut out = StaticResolver::new();
        for key in &self.operators_pubkeys_b64 {
            out.insert(decode_vk(key, "operators_pubkeys_b64")?);
        }
        for key in &self.bridges_pubkeys_b64 {
            out.insert(decode_vk(key, "bridges_pubkeys_b64")?);
        }
        Ok(out)
    }
}

fn parse_key_list(keys: &[String], field: &str) -> Result<StaticResolver> {
    let mut resolver = StaticResolver::new();
    for encoded in keys {
        resolver.insert(decode_vk(encoded, field)?);
    }
    Ok(resolver)
}

fn decode_vk(encoded: &str, field: &str) -> Result<VerifyingKey> {
    let bytes = BASE64
        .decode(encoded.trim().as_bytes())
        .map_err(|e| anyhow!("{field}: invalid base64 verifying key: {e}"))?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        anyhow!(
            "{field}: expected 32-byte Ed25519 pubkey, got {}",
            bytes.len()
        )
    })?;
    VerifyingKey::from_bytes(&arr).map_err(|e| anyhow!("{field}: invalid Ed25519 key: {e}"))
}

fn default_identity_path() -> PathBuf {
    PathBuf::from(DEFAULT_IDENTITY_PATH)
}

fn default_revocations_path() -> PathBuf {
    PathBuf::from(DEFAULT_REVOCATIONS_PATH)
}

fn default_bind_addr() -> SocketAddr {
    DEFAULT_BIND_ADDR.parse().expect("static addr parses")
}

fn default_cluster_id() -> String {
    DEFAULT_CLUSTER_ID.to_string()
}

fn default_per_sender_max_items() -> usize {
    DEFAULT_PER_SENDER_MAX_ITEMS
}

fn default_per_sender_max_bytes() -> usize {
    DEFAULT_PER_SENDER_MAX_BYTES
}

fn default_max_tracked_senders() -> usize {
    DEFAULT_MAX_TRACKED_SENDERS
}

fn default_edge_rate_per_sec() -> f64 {
    DEFAULT_EDGE_RATE_PER_SEC
}

fn default_edge_burst() -> f64 {
    DEFAULT_EDGE_BURST
}

fn default_reverse_sql_timeout() -> Duration {
    Duration::from_secs(DEFAULT_REVERSE_SQL_TIMEOUT_SECS)
}

fn default_reverse_sql_max_chunks() -> usize {
    DEFAULT_REVERSE_SQL_MAX_CHUNKS
}
