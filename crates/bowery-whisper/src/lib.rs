//! The Bowery whispering protocol.
//!
//! All envelopes are signed with post-quantum NIST FIPS 204 **ML-DSA-65**
//! identities, guarded by a per-sender sliding-window replay filter, and
//! transported over QUIC / TLS 1.3 authenticated with pinned ML-DSA-65 raw
//! public-key X.509 certificates, NIST FIPS 203 **ML-KEM-768** key exchange,
//! and 256-bit AEAD cipher suites (`AES-256-GCM` / `ChaCha20-Poly1305`).

pub mod corroborate;
mod envelope;
pub mod fingerprint;
pub mod forwarding;
pub mod known_neighbors;
pub mod mesh_trust;
pub mod pool;
pub mod qa;
mod replay;
pub mod tls;
pub mod transport;

pub use envelope::{
    CompositeResolver, Error, FingerprintResolver, Sealer, StaticResolver, VerifiedEnvelope,
    Verifier,
};
pub use fingerprint::{BloomError, BloomFilter, Tier1Fingerprint};
pub use replay::{Replay, ReplayGuard};
