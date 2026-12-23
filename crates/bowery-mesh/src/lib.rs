//! SWIM-style gossip layer for The Bowery agents.
//!
//! Wraps `chitchat` to provide membership and a small key/value cluster
//! state. Each node publishes:
//! - `version`: agent semver string
//! - `whisper_addr`: the QUIC endpoint to dial for whisper RPC
//! - `verifying_key`: raw 1,952-byte ML-DSA-65 pubkey, base64-encoded
//!
//! Subscribers receive a typed [`PeerInfo`] for every live peer, with
//! cross-checked fingerprint↔pubkey integrity.

mod transport;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bowery_crypto::{Fingerprint, Identity, VerifyingKey};
use chitchat::{
    ChitchatConfig, ChitchatHandle, ChitchatId, FailureDetectorConfig, NodeState, spawn_chitchat,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::watch;
use tracing::warn;

use crate::transport::ChunkedUdpTransport;

const KEY_VERSION: &str = "version";
/// `arch/os` of the publishing agent.
///
/// Gossiped rather than asked for, so an operator can see whether the
/// mesh is *able* to corroborate itself before an incident rather than
/// during one. Two hosts on different architectures never share a
/// binary hash, so a peer on another platform can never answer "have
/// you seen this binary" with anything but a meaningless no — measured
/// on the reference fleet, zero shared hashes out of 366.
const KEY_PLATFORM: &str = "platform";
const KEY_WHISPER_ADDR: &str = "whisper_addr";
const KEY_VERIFYING_KEY: &str = "verifying_key";
/// Key under which each node publishes its base64-encoded role vector.
pub const KEY_ROLE_VECTOR: &str = "role_vec";
/// Signed `bowery_proto::LogReport`, base64. How much event-log history
/// this peer holds, so neighbours can notice it losing some.
pub const KEY_LOG_REPORT: &str = "log_report";
/// Signed `bowery_proto::PeerAttestation`, base64. Runtime binary/BPF digest,
/// probe counts, and audit-log chain tip witnessed by neighbours.
pub const KEY_ATTESTATION: &str = "attestation";
/// Key under which each node publishes its base64-encoded
/// `bowery_proto::BloomAdvert` (Phase 5: tier-1 fingerprint
/// summary). Receivers compare epochs per peer and keep only the
/// highest one they've seen.
pub const KEY_BLOOM_ADVERT: &str = "bloom_advert";
/// Key under which each node publishes its base64-encoded
/// `bowery_proto::MembershipGrant` — the operator-signed statement that
/// it belongs in this cluster (Phase-3 mesh trust).
///
/// Published in the clear on purpose: a grant is bound to one agent
/// fingerprint and one cluster, so it is useless to anyone else, and
/// gossiping it means enrollment needs no extra round trip.
pub const KEY_MEMBERSHIP_GRANT: &str = "membership_grant";
/// Self-discovered or operator-configured geographic location, encoded
/// as bounded JSON ([`PeerLocation`]). Gossip is unauthenticated, so
/// receivers always validate bounds and sanitize text fields before
/// exposing or rendering a peer's claimed location.
pub const KEY_LOCATION: &str = "location";
pub const MAX_LOCATION_LABEL_LEN: usize = 64;
pub const MAX_LOCATION_SOURCE_LEN: usize = 24;
pub const MAX_LOCATION_VALUE_BYTES: usize = 256;
pub const DEFAULT_CLUSTER_ID: &str = "bowery";

#[derive(Debug, Error)]
pub enum Error {
    #[error("mesh start failed: {0}")]
    Start(String),

    #[error("mesh shutdown failed: {0}")]
    Shutdown(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Geographic location advertised by an agent in the gossip mesh.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerLocation {
    pub lat: f64,
    pub lon: f64,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub source: String,
}

impl PeerLocation {
    /// Construct a validated, sanitized location. Returns `None` if
    /// coordinates are non-finite or out of WGS-84 bounds.
    #[must_use]
    pub fn new(
        lat: f64,
        lon: f64,
        label: impl Into<String>,
        source: impl Into<String>,
    ) -> Option<Self> {
        if !lat.is_finite() || !(-90.0..=90.0).contains(&lat) {
            return None;
        }
        if !lon.is_finite() || !(-180.0..=180.0).contains(&lon) {
            return None;
        }
        Some(Self {
            lat: normalize_zero(lat),
            lon: normalize_zero(lon),
            label: sanitize_field(&label.into(), MAX_LOCATION_LABEL_LEN),
            source: sanitize_field(&source.into(), MAX_LOCATION_SOURCE_LEN),
        })
    }

    /// Return a copy rounded to the nearest multiple of `step_deg`
    /// (e.g. `0.1` ≈ 11 km) so exact host coordinates are not leaked
    /// into gossip.
    #[must_use]
    pub fn round_to(&self, step_deg: f64) -> Self {
        if !step_deg.is_finite() || step_deg <= 0.0 {
            return self.clone();
        }
        let round = |v: f64, limit: f64| {
            let r = (v / step_deg).round() * step_deg;
            // Re-round to 6 decimal places to scrub IEEE-754 artefacts
            // like 25.700000000000003.
            let clean = (r * 1_000_000.0).round() / 1_000_000.0;
            normalize_zero(clean.clamp(-limit, limit))
        };
        Self {
            lat: round(self.lat, 90.0),
            lon: round(self.lon, 180.0),
            label: self.label.clone(),
            source: self.source.clone(),
        }
    }

    /// Serialize to compact validated gossip JSON.
    #[must_use]
    pub fn to_gossip(&self) -> Option<String> {
        let valid = Self::new(self.lat, self.lon, self.label.clone(), self.source.clone())?;
        let json = serde_json::to_string(&valid).ok()?;
        (json.len() <= MAX_LOCATION_VALUE_BYTES).then_some(json)
    }

    /// Parse and strictly validate a raw gossip value.
    #[must_use]
    pub fn from_gossip(raw: &str) -> Option<Self> {
        if raw.len() > MAX_LOCATION_VALUE_BYTES {
            return None;
        }
        let parsed: Self = serde_json::from_str(raw).ok()?;
        Self::new(parsed.lat, parsed.lon, parsed.label, parsed.source)
    }
}

fn normalize_zero(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

fn sanitize_field(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// A single live peer as seen by the local mesh.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerInfo {
    pub fingerprint: Fingerprint,
    pub verifying_key: VerifyingKey,
    pub whisper_addr: SocketAddr,
    pub agent_version: String,
    /// `arch/os` the peer published. Empty from peers too old to say,
    /// which is treated as unknown and never as compatible.
    pub platform: String,
    /// Base64-encoded role vector published by the peer, if any. Decode
    /// with `bowery_analysis::RoleVector::from_base64`.
    pub role_vector: Option<String>,
    /// Base64-encoded `bowery_proto::BloomAdvert` published by the peer,
    /// if any. Decode by base64'ing then `prost::Message::decode`'ing
    /// into `bowery_proto::BloomAdvert`. Phase 5.
    pub bloom_advert: Option<String>,
    /// Base64-encoded `bowery_proto::MembershipGrant` published by the
    /// peer, if any. Phase-3 mesh trust: under the `grant` enrollment
    /// policy a peer without a valid one is never pinned.
    pub membership_grant: Option<String>,
    /// Base64-encoded `bowery_proto::LogReport` published by the peer,
    /// if any — how much event-log history it claims to hold. Signed by
    /// the peer, because gossip is unauthenticated: verify before
    /// believing it.
    pub log_report: Option<String>,
    /// Base64-encoded `bowery_proto::PeerAttestation` published by the peer,
    /// if any — runtime integrity, probe health, and audit-log chain tip.
    pub attestation: Option<String>,
    /// Validated geographic location published by the peer, if any.
    /// Absent from peers too old to advertise location or configured
    /// with discovery disabled.
    pub location: Option<PeerLocation>,
}

#[derive(Debug)]
pub struct MeshConfig {
    pub identity: Arc<Identity>,
    /// UDP socket the chitchat server listens on.
    pub listen_addr: SocketAddr,
    /// Address other peers should use to reach us via gossip. Usually equals
    /// `listen_addr` for loopback / single-NIC hosts.
    pub advertise_addr: SocketAddr,
    /// Chitchat seed strings (`host:port`).
    pub seed_nodes: Vec<String>,
    /// Address peers should dial for whisper RPC (QUIC).
    pub whisper_addr: SocketAddr,
    pub agent_version: String,
    /// `arch/os` of this agent. Supplied by the caller rather than
    /// derived here, so it is the *same* value the whisper comparability
    /// check uses — deriving it twice would let the two drift, and a
    /// mesh that advertises one platform while answering as another is
    /// worse than one that says nothing.
    pub platform: String,
    pub cluster_id: String,
    pub gossip_interval: Duration,
}

impl MeshConfig {
    pub fn new(
        identity: Arc<Identity>,
        listen_addr: SocketAddr,
        whisper_addr: SocketAddr,
        agent_version: impl Into<String>,
    ) -> Self {
        Self {
            identity,
            listen_addr,
            advertise_addr: listen_addr,
            seed_nodes: Vec::new(),
            whisper_addr,
            agent_version: agent_version.into(),
            platform: String::new(),
            cluster_id: DEFAULT_CLUSTER_ID.to_string(),
            gossip_interval: Duration::from_millis(500),
        }
    }
}

pub struct Mesh {
    handle: Option<ChitchatHandle>,
    fingerprint: Fingerprint,
    peers_rx: watch::Receiver<Vec<PeerInfo>>,
    refresh_task: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for Mesh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mesh")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl Mesh {
    pub async fn start(config: MeshConfig) -> Result<Self> {
        let fingerprint = config.identity.fingerprint();
        let node_id = fingerprint.to_hex();
        let chitchat_id = ChitchatId::new(node_id, generation_id_now(), config.advertise_addr);

        let initial_kvs = vec![
            (KEY_VERSION.to_string(), config.agent_version.clone()),
            (KEY_PLATFORM.to_string(), config.platform.clone()),
            (
                KEY_WHISPER_ADDR.to_string(),
                config.whisper_addr.to_string(),
            ),
            (
                KEY_VERIFYING_KEY.to_string(),
                config.identity.verifying_key().to_base64(),
            ),
        ];

        let chitchat_config = ChitchatConfig {
            chitchat_id,
            cluster_id: config.cluster_id,
            gossip_interval: config.gossip_interval,
            listen_addr: config.listen_addr,
            seed_nodes: config.seed_nodes,
            failure_detector_config: FailureDetectorConfig::default(),
            marked_for_deletion_grace_period: Duration::from_mins(1),
            catchup_callback: None,
            extra_liveness_predicate: None,
        };

        let handle = spawn_chitchat(chitchat_config, initial_kvs, &ChunkedUdpTransport)
            .await
            .map_err(|e| Error::Start(e.to_string()))?;

        let live_nodes_rx = handle
            .with_chitchat(|chitchat| chitchat.live_nodes_watcher())
            .await;

        let (peers_tx, peers_rx) = watch::channel(Vec::<PeerInfo>::new());
        let self_fp = fingerprint;

        let refresh_task = tokio::spawn(async move {
            let mut rx = live_nodes_rx;
            loop {
                let peers = build_peer_infos(&rx.borrow(), &self_fp);
                if peers_tx.send(peers).is_err() {
                    break;
                }
                if rx.changed().await.is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            handle: Some(handle),
            fingerprint,
            peers_rx,
            refresh_task,
        })
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        self.peers_rx.borrow().clone()
    }

    pub fn peers_watcher(&self) -> watch::Receiver<Vec<PeerInfo>> {
        self.peers_rx.clone()
    }

    /// Update a key in this node's KV state. Other nodes pick up the new
    /// value via gossip on the next round.
    pub async fn set_state(&self, key: impl Into<String>, value: impl Into<String>) -> Result<()> {
        let handle = self
            .handle
            .as_ref()
            .ok_or_else(|| Error::Shutdown("mesh already shut down".into()))?;
        let key = key.into();
        let value = value.into();
        handle
            .with_chitchat(|chitchat| {
                chitchat.self_node_state().set(key.clone(), value.clone());
            })
            .await;
        Ok(())
    }

    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(handle) = self.handle.take() {
            handle
                .shutdown()
                .await
                .map_err(|e| Error::Shutdown(e.to_string()))?;
        }
        self.refresh_task.abort();
        Ok(())
    }
}

fn build_peer_infos(
    nodes: &BTreeMap<ChitchatId, NodeState>,
    self_fp: &Fingerprint,
) -> Vec<PeerInfo> {
    nodes
        .iter()
        .filter_map(|(chitchat_id, state)| {
            let fp = Fingerprint::from_hex(&chitchat_id.node_id).ok()?;
            if &fp == self_fp {
                return None;
            }
            let agent_version = state.get(KEY_VERSION)?.to_string();
            // Absent from older peers. Empty means unknown, and
            // comparability treats unknown as incomparable.
            let platform = state.get(KEY_PLATFORM).unwrap_or_default().to_string();
            let whisper_addr = state.get(KEY_WHISPER_ADDR)?.parse().ok()?;
            let vk_b64 = state.get(KEY_VERIFYING_KEY)?;
            let vk = VerifyingKey::from_base64(vk_b64).ok()?;
            // Cross-check: the published vk must hash to the claimed fingerprint.
            let derived_fp = Fingerprint::from_verifying_key(&vk);
            if derived_fp != fp {
                warn!(claimed = %fp, derived = %derived_fp, "peer fingerprint/key mismatch");
                return None;
            }
            let role_vector = state.get(KEY_ROLE_VECTOR).map(str::to_string);
            let bloom_advert = state.get(KEY_BLOOM_ADVERT).map(str::to_string);
            let membership_grant = state.get(KEY_MEMBERSHIP_GRANT).map(str::to_string);
            let log_report = state.get(KEY_LOG_REPORT).map(str::to_string);
            let attestation = state.get(KEY_ATTESTATION).map(str::to_string);
            let location = state.get(KEY_LOCATION).and_then(PeerLocation::from_gossip);
            Some(PeerInfo {
                fingerprint: fp,
                verifying_key: vk,
                whisper_addr,
                agent_version,
                platform,
                role_vector,
                bloom_advert,
                membership_grant,
                log_report,
                attestation,
                location,
            })
        })
        .collect()
}

fn generation_id_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    fn loopback_ephemeral() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    /// Pick an ephemeral UDP port on loopback for chitchat. We ask the OS
    /// then close the socket — small race window where another process
    /// could grab the port, but acceptable for tests.
    fn ephemeral_udp_port() -> SocketAddr {
        let socket = std::net::UdpSocket::bind(loopback_ephemeral()).unwrap();
        socket.local_addr().unwrap()
    }

    #[tokio::test]
    async fn two_nodes_discover_each_other() {
        let id_a = Arc::new(Identity::generate());
        let id_b = Arc::new(Identity::generate());

        let mesh_addr_a = ephemeral_udp_port();
        let mesh_addr_b = ephemeral_udp_port();
        let whisper_addr_a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let whisper_addr_b: SocketAddr = "127.0.0.1:2".parse().unwrap();

        let mut cfg_a = MeshConfig::new(id_a.clone(), mesh_addr_a, whisper_addr_a, "0.0.1");
        cfg_a.cluster_id = "bowery-test".to_string();
        cfg_a.seed_nodes = vec![mesh_addr_b.to_string()];

        let mut cfg_b = MeshConfig::new(id_b.clone(), mesh_addr_b, whisper_addr_b, "0.0.1");
        cfg_b.cluster_id = "bowery-test".to_string();
        cfg_b.seed_nodes = vec![mesh_addr_a.to_string()];

        let mesh_a = Mesh::start(cfg_a).await.expect("start a");
        let mesh_b = Mesh::start(cfg_b).await.expect("start b");

        // Wait for both sides to see one peer.
        let observed_a = wait_for_peer(&mesh_a, id_b.fingerprint())
            .await
            .expect("a sees b");
        let observed_b = wait_for_peer(&mesh_b, id_a.fingerprint())
            .await
            .expect("b sees a");

        assert_eq!(observed_a.whisper_addr, whisper_addr_b);
        assert_eq!(observed_a.agent_version, "0.0.1");
        assert_eq!(observed_a.verifying_key, id_b.verifying_key());

        assert_eq!(observed_b.whisper_addr, whisper_addr_a);
        assert_eq!(observed_b.verifying_key, id_a.verifying_key());

        // Verify a ~5 KB PQC-signed KV (e.g. ML-DSA-65 MembershipGrant) also
        // propagates cleanly without IP fragmentation drops.
        let grant_b64 = "G".repeat(5_000);
        mesh_b
            .set_state(KEY_MEMBERSHIP_GRANT, grant_b64.clone())
            .await
            .expect("set grant");

        let mut watcher = mesh_a.peers_watcher();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let saw_grant = loop {
            if watcher.borrow().iter().any(|p| {
                p.fingerprint == id_b.fingerprint()
                    && p.membership_grant.as_deref() == Some(grant_b64.as_str())
            }) {
                break true;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero()
                || tokio::time::timeout(remaining, watcher.changed())
                    .await
                    .is_err()
            {
                break false;
            }
        };
        assert!(saw_grant, "5 KB PQC grant KV propagated over chunked UDP");

        // Verify PeerLocation propagates over gossip.
        let loc = PeerLocation::new(25.7617, -80.1918, "Miami, US", "tailscale")
            .unwrap()
            .round_to(0.1);
        mesh_b
            .set_state(KEY_LOCATION, loc.to_gossip().unwrap())
            .await
            .expect("set location");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let saw_loc =
            loop {
                if watcher.borrow().iter().any(|p| {
                    p.fingerprint == id_b.fingerprint() && p.location.as_ref() == Some(&loc)
                }) {
                    break true;
                }
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero()
                    || tokio::time::timeout(remaining, watcher.changed())
                        .await
                        .is_err()
                {
                    break false;
                }
            };
        assert!(saw_loc, "PeerLocation KV propagated over gossip");

        mesh_a.shutdown().await.expect("shutdown a");
        mesh_b.shutdown().await.expect("shutdown b");
    }

    #[test]
    fn peer_location_validates_sanitizes_and_rounds() {
        let loc = PeerLocation::new(25.7617, -80.1918, "  Miami\x1b[31m, US  ", "tail\nscale")
            .expect("valid coords");
        assert_eq!(loc.label, "Miami[31m, US");
        assert_eq!(loc.source, "tailscale");

        let rounded = loc.round_to(0.1);
        assert!((rounded.lat - 25.8).abs() < 1e-9);
        assert!((rounded.lon - (-80.2)).abs() < 1e-9);

        let neg_zero = PeerLocation::new(-0.0, -0.0, "", "").expect("zero");
        assert!(!neg_zero.lat.is_sign_negative());
        assert!(!neg_zero.lon.is_sign_negative());

        let gossip = rounded.to_gossip().expect("serialize");
        assert_eq!(PeerLocation::from_gossip(&gossip), Some(rounded));

        assert!(PeerLocation::new(f64::NAN, 0.0, "", "").is_none());
        assert!(PeerLocation::new(0.0, f64::INFINITY, "", "").is_none());
        assert!(PeerLocation::new(91.0, 0.0, "", "").is_none());
        assert!(PeerLocation::new(0.0, -181.0, "", "").is_none());
        assert!(
            PeerLocation::from_gossip(&format!(
                r#"{{"lat":0,"lon":0,"label":"{}"}}"#,
                "a".repeat(MAX_LOCATION_VALUE_BYTES)
            ))
            .is_none()
        );
        assert!(PeerLocation::from_gossip(r#"{"lat":95.0,"lon":0.0,"label":"bad"}"#).is_none());
    }

    async fn wait_for_peer(mesh: &Mesh, expected: Fingerprint) -> Option<PeerInfo> {
        let mut watcher = mesh.peers_watcher();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            for peer in watcher.borrow().iter() {
                if peer.fingerprint == expected {
                    return Some(peer.clone());
                }
            }
            let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
            if timeout.is_zero() {
                return None;
            }
            if tokio::time::timeout(timeout, watcher.changed())
                .await
                .is_err()
            {
                return None;
            }
        }
    }
}
