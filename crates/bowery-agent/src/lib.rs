//! The Bowery agent runtime, exposed as a library so it can be embedded
//! in tests and tools without going through the binary.
//!
//! Phase 1c surface: build an [`Agent`] from a [`Config`] and a
//! [`bowery_crypto::Identity`], let it gossip into the mesh, accept QUIC connections,
//! TOFU-pin neighbors, and exchange Heartbeats. Drop or call
//! [`Agent::shutdown`] to stop it.

pub mod agent;
pub mod alert_builder;
mod bloom_publisher;
pub mod bridge;
pub mod bundler;
pub mod config;
pub mod corroboration;
pub mod detection_stats;
pub mod edge;
mod eventlog_writer;
pub mod herd;
pub mod honeytokens;
pub mod inbox;
pub mod location;
pub mod monitor;
pub mod operator;
pub mod peer_watchdog;
pub mod pending_actions;
pub mod pipeline;
pub mod probe_watchdog;
pub mod proc_table;
#[cfg(target_os = "linux")]
pub mod response_bpf;
pub mod response_state;
pub mod seen;
pub mod silence_store;
pub mod sql_tables;
pub mod whisper_qa;
pub mod yara_store;

pub use agent::{AGENT_VERSION, Agent, AgentError, AgentEvent};
pub use config::Config;
pub use inbox::AlertInbox;
pub use whisper_qa::{PeerSighting, WhisperContext};
