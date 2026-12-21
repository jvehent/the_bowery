//! Forward-secure hash chain and symmetric key ratchet for edge streams.
//!
//! An untrusted edge host generates a fresh 16-byte `boot_id` and 32-byte
//! `K_0` at startup. On `seq = 0`, `K_0` is carried inside the ML-KEM-768
//! [`crate::seal::SealedBox`] addressed exclusively to the bridge, and is
//! immediately overwritten in memory with
//! `K_1 = SHA-256("bowery/edge-ratchet-step/v1" || K_0)` and zeroized.
//!
//! Properties:
//! - **Forward integrity**: once batch `seq = n` has been sealed and `K_n`
//!   stepped to `K_{n+1}`, reading process memory on the edge host cannot
//!   recover `K_0..=K_n` to rewrite earlier batches still buffered in a
//!   relay.
//! - **Continuity & restart visibility**: a restart, duplicate process,
//!   dropped intermediate batch, or sequence rollback surfaces deterministically
//!   on the bridge as a typed [`ChainAnomaly`].

use std::fmt;

use rand::RngCore as _;
use rand::rngs::OsRng;
use ring::hmac;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const BOOT_ID_LEN: usize = 16;
pub const DIGEST_LEN: usize = 32;
pub const RATCHET_KEY_LEN: usize = 32;
pub const RATCHET_TAG_LEN: usize = 32;

/// Maximum forward ratchet steps the verifier will skip across a transport
/// drop before treating the gap as unrecoverable.
pub const DEFAULT_MAX_SKIP: u64 = 4096;

const STEP_DOMAIN: &[u8] = b"bowery/edge-ratchet-step/v1";
const MAC_KEY_DOMAIN: &[u8] = b"bowery/edge-ratchet-mac/v1";
const BATCH_DIGEST_DOMAIN: &[u8] = b"bowery/edge-batch-digest/v1";

/// Cryptographic link produced for a single outbound batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainStamp {
    pub boot_id: [u8; BOOT_ID_LEN],
    pub seq: u64,
    pub prev_digest: [u8; DIGEST_LEN],
    pub batch_digest: [u8; DIGEST_LEN],
    /// Present only on `seq == 0` (must travel inside an encrypted
    /// [`crate::seal::SealedBox`]).
    pub ratchet_seed: Option<[u8; RATCHET_KEY_LEN]>,
    pub ratchet_tag: [u8; RATCHET_TAG_LEN],
}

/// Sender-side forward-stepping chain state held in edge agent RAM.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EdgeChainSigner {
    boot_id: [u8; BOOT_ID_LEN],
    next_seq: u64,
    prev_digest: [u8; DIGEST_LEN],
    current_key: [u8; RATCHET_KEY_LEN],
}

impl EdgeChainSigner {
    #[must_use]
    pub fn new() -> Self {
        let mut boot_id = [0u8; BOOT_ID_LEN];
        let mut current_key = [0u8; RATCHET_KEY_LEN];
        OsRng.fill_bytes(&mut boot_id);
        OsRng.fill_bytes(&mut current_key);
        Self::from_parts(boot_id, current_key)
    }

    #[must_use]
    pub fn from_parts(boot_id: [u8; BOOT_ID_LEN], initial_key: [u8; RATCHET_KEY_LEN]) -> Self {
        Self {
            boot_id,
            next_seq: 0,
            prev_digest: [0u8; DIGEST_LEN],
            current_key: initial_key,
        }
    }

    #[must_use]
    pub fn boot_id(&self) -> &[u8; BOOT_ID_LEN] {
        &self.boot_id
    }

    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Stamp `payload_digest` at the current sequence number and immediately
    /// ratchet and zeroize the step key.
    pub fn advance(&mut self, payload_digest: &[u8; DIGEST_LEN]) -> ChainStamp {
        let seq = self.next_seq;
        let prev_digest = self.prev_digest;
        let batch_digest = compute_batch_digest(&self.boot_id, seq, &prev_digest, payload_digest);
        let ratchet_tag = compute_ratchet_tag(&self.current_key, &batch_digest);
        let ratchet_seed = (seq == 0).then_some(self.current_key);

        let next_key = step_ratchet_key(&self.current_key);
        self.current_key.zeroize();
        self.current_key = next_key;
        self.prev_digest = batch_digest;
        self.next_seq = seq.saturating_add(1);

        ChainStamp {
            boot_id: self.boot_id,
            seq,
            prev_digest,
            batch_digest,
            ratchet_seed,
            ratchet_tag,
        }
    }
}

impl Default for EdgeChainSigner {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for EdgeChainSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeChainSigner")
            .field("boot_id", &hex::encode(self.boot_id))
            .field("next_seq", &self.next_seq)
            .finish_non_exhaustive()
    }
}

/// Continuity findings surfaced while verifying an edge host's stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainAnomaly {
    /// Edge host started a new `boot_id` after an earlier session was already
    /// observed (process restart or second sender sharing the identity key).
    SessionReset {
        previous_boot_id: [u8; BOOT_ID_LEN],
        previous_next_seq: u64,
        new_boot_id: [u8; BOOT_ID_LEN],
    },
    /// First observed batch for a session started at `seq > 0` or omitted its
    /// initial ratchet seed, so forward-ratchet continuity cannot be anchored.
    UnanchoredSession {
        boot_id: [u8; BOOT_ID_LEN],
        first_seq: u64,
    },
    /// Sequence number moved backwards or repeated within the same `boot_id`.
    Rollback { expected_seq: u64, got_seq: u64 },
    /// Forward sequence jump (`got_seq > expected_seq`). The ratchet tag on
    /// `got_seq` verified cleanly after fast-forwarding, proving the sender
    /// evolved from the original boot key while intermediate batches were lost.
    SequenceGap {
        expected_seq: u64,
        got_seq: u64,
        missed_batches: u64,
    },
    /// Gap exceeded `max_skip`, preventing bounded ratchet fast-forward.
    GapTooLarge {
        expected_seq: u64,
        got_seq: u64,
        max_skip: u64,
    },
    /// `prev_digest` did not match the previous verified batch at contiguous
    /// `seq`.
    DigestMismatch { seq: u64 },
    /// HMAC ratchet tag failed verification against the evolved boot key.
    InvalidRatchetTag { seq: u64 },
}

/// Result of verifying one incoming batch on the bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainCheckOutcome {
    /// Whether the batch's cryptographic chain/ratchet tag is authentic and its
    /// contents should be ingested. Even when anomalies are non-empty (for
    /// example `SessionReset` on a legitimate reboot or `SequenceGap` after
    /// ring eviction), `authentic` distinguishes valid forward-evolved frames
    /// from forged or rolled-back frames.
    pub authentic: bool,
    pub anomalies: Vec<ChainAnomaly>,
}

/// Bridge-side per-edge-host chain verifier.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EdgeChainVerifier {
    has_session: bool,
    boot_id: [u8; BOOT_ID_LEN],
    expected_seq: u64,
    expected_prev_digest: [u8; DIGEST_LEN],
    has_ratchet_key: bool,
    next_key: [u8; RATCHET_KEY_LEN],
    max_skip: u64,
}

impl EdgeChainVerifier {
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_skip(DEFAULT_MAX_SKIP)
    }

    #[must_use]
    pub fn with_max_skip(max_skip: u64) -> Self {
        Self {
            has_session: false,
            boot_id: [0u8; BOOT_ID_LEN],
            expected_seq: 0,
            expected_prev_digest: [0u8; DIGEST_LEN],
            has_ratchet_key: false,
            next_key: [0u8; RATCHET_KEY_LEN],
            max_skip,
        }
    }

    #[must_use]
    pub fn expected_seq(&self) -> u64 {
        self.expected_seq
    }

    /// Verify an incoming batch header against stored session state and advance
    /// on authentic frames.
    pub fn verify_and_advance(
        &mut self,
        boot_id: [u8; BOOT_ID_LEN],
        seq: u64,
        prev_digest: [u8; DIGEST_LEN],
        ratchet_seed: Option<[u8; RATCHET_KEY_LEN]>,
        ratchet_tag: &[u8; RATCHET_TAG_LEN],
        payload_digest: &[u8; DIGEST_LEN],
    ) -> ChainCheckOutcome {
        let batch_digest = compute_batch_digest(&boot_id, seq, &prev_digest, payload_digest);

        if !self.has_session || self.boot_id != boot_id {
            return self.verify_new_session(
                boot_id,
                seq,
                prev_digest,
                ratchet_seed,
                ratchet_tag,
                batch_digest,
            );
        }

        let mut anomalies = Vec::new();
        if seq < self.expected_seq {
            anomalies.push(ChainAnomaly::Rollback {
                expected_seq: self.expected_seq,
                got_seq: seq,
            });
            return ChainCheckOutcome {
                authentic: false,
                anomalies,
            };
        }

        let delta = seq - self.expected_seq;
        if delta > self.max_skip {
            anomalies.push(ChainAnomaly::GapTooLarge {
                expected_seq: self.expected_seq,
                got_seq: seq,
                max_skip: self.max_skip,
            });
            return ChainCheckOutcome {
                authentic: false,
                anomalies,
            };
        }

        if delta == 0 && prev_digest != self.expected_prev_digest {
            anomalies.push(ChainAnomaly::DigestMismatch { seq });
            return ChainCheckOutcome {
                authentic: false,
                anomalies,
            };
        }

        if self.has_ratchet_key {
            let mut candidate_key = self.next_key;
            for _ in 0..delta {
                let next = step_ratchet_key(&candidate_key);
                candidate_key.zeroize();
                candidate_key = next;
            }
            if !verify_ratchet_tag(&candidate_key, &batch_digest, ratchet_tag) {
                candidate_key.zeroize();
                anomalies.push(ChainAnomaly::InvalidRatchetTag { seq });
                return ChainCheckOutcome {
                    authentic: false,
                    anomalies,
                };
            }
            let after = step_ratchet_key(&candidate_key);
            candidate_key.zeroize();
            self.next_key.zeroize();
            self.next_key = after;
        }

        if delta > 0 {
            anomalies.push(ChainAnomaly::SequenceGap {
                expected_seq: self.expected_seq,
                got_seq: seq,
                missed_batches: delta,
            });
        }

        self.expected_seq = seq.saturating_add(1);
        self.expected_prev_digest = batch_digest;

        ChainCheckOutcome {
            authentic: true,
            anomalies,
        }
    }

    fn verify_new_session(
        &mut self,
        boot_id: [u8; BOOT_ID_LEN],
        seq: u64,
        prev_digest: [u8; DIGEST_LEN],
        ratchet_seed: Option<[u8; RATCHET_KEY_LEN]>,
        ratchet_tag: &[u8; RATCHET_TAG_LEN],
        batch_digest: [u8; DIGEST_LEN],
    ) -> ChainCheckOutcome {
        let mut anomalies = Vec::new();
        if self.has_session {
            anomalies.push(ChainAnomaly::SessionReset {
                previous_boot_id: self.boot_id,
                previous_next_seq: self.expected_seq,
                new_boot_id: boot_id,
            });
        }

        if seq == 0
            && let Some(mut seed) = ratchet_seed
        {
            if prev_digest != [0u8; DIGEST_LEN] {
                seed.zeroize();
                anomalies.push(ChainAnomaly::DigestMismatch { seq });
                return ChainCheckOutcome {
                    authentic: false,
                    anomalies,
                };
            }
            if !verify_ratchet_tag(&seed, &batch_digest, ratchet_tag) {
                seed.zeroize();
                anomalies.push(ChainAnomaly::InvalidRatchetTag { seq });
                return ChainCheckOutcome {
                    authentic: false,
                    anomalies,
                };
            }
            let stepped = step_ratchet_key(&seed);
            seed.zeroize();
            self.next_key.zeroize();
            self.has_session = true;
            self.boot_id = boot_id;
            self.expected_seq = 1;
            self.expected_prev_digest = batch_digest;
            self.has_ratchet_key = true;
            self.next_key = stepped;
            return ChainCheckOutcome {
                authentic: true,
                anomalies,
            };
        }

        anomalies.push(ChainAnomaly::UnanchoredSession {
            boot_id,
            first_seq: seq,
        });
        self.next_key.zeroize();
        self.has_session = true;
        self.boot_id = boot_id;
        self.expected_seq = seq.saturating_add(1);
        self.expected_prev_digest = batch_digest;
        self.has_ratchet_key = false;
        ChainCheckOutcome {
            authentic: true,
            anomalies,
        }
    }
}

impl Default for EdgeChainVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for EdgeChainVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeChainVerifier")
            .field("has_session", &self.has_session)
            .field("boot_id", &hex::encode(self.boot_id))
            .field("expected_seq", &self.expected_seq)
            .field("has_ratchet_key", &self.has_ratchet_key)
            .finish_non_exhaustive()
    }
}

#[must_use]
pub fn compute_batch_digest(
    boot_id: &[u8; BOOT_ID_LEN],
    seq: u64,
    prev_digest: &[u8; DIGEST_LEN],
    payload_digest: &[u8; DIGEST_LEN],
) -> [u8; DIGEST_LEN] {
    let mut h = Sha256::new();
    h.update(BATCH_DIGEST_DOMAIN);
    h.update(boot_id);
    h.update(seq.to_be_bytes());
    h.update(prev_digest);
    h.update(payload_digest);
    h.finalize().into()
}

fn step_ratchet_key(current: &[u8; RATCHET_KEY_LEN]) -> [u8; RATCHET_KEY_LEN] {
    let mut h = Sha256::new();
    h.update(STEP_DOMAIN);
    h.update(current);
    h.finalize().into()
}

fn derive_mac_key(current: &[u8; RATCHET_KEY_LEN]) -> [u8; RATCHET_KEY_LEN] {
    let mut h = Sha256::new();
    h.update(MAC_KEY_DOMAIN);
    h.update(current);
    h.finalize().into()
}

fn compute_ratchet_tag(
    current_key: &[u8; RATCHET_KEY_LEN],
    batch_digest: &[u8; DIGEST_LEN],
) -> [u8; RATCHET_TAG_LEN] {
    let mut mac_key = derive_mac_key(current_key);
    let key = hmac::Key::new(hmac::HMAC_SHA256, &mac_key);
    mac_key.zeroize();
    let tag = hmac::sign(&key, batch_digest);
    let mut out = [0u8; RATCHET_TAG_LEN];
    out.copy_from_slice(tag.as_ref());
    out
}

fn verify_ratchet_tag(
    current_key: &[u8; RATCHET_KEY_LEN],
    batch_digest: &[u8; DIGEST_LEN],
    tag: &[u8; RATCHET_TAG_LEN],
) -> bool {
    let mut mac_key = derive_mac_key(current_key);
    let key = hmac::Key::new(hmac::HMAC_SHA256, &mac_key);
    mac_key.zeroize();
    hmac::verify(&key, batch_digest, tag).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest_of(label: &[u8]) -> [u8; DIGEST_LEN] {
        Sha256::digest(label).into()
    }

    #[test]
    fn contiguous_batches_verify_without_anomalies() {
        let mut signer = EdgeChainSigner::new();
        let mut verifier = EdgeChainVerifier::new();

        for i in 0u64..10 {
            let pd = digest_of(format!("batch-{i}").as_bytes());
            let stamp = signer.advance(&pd);
            assert_eq!(stamp.seq, i);
            assert_eq!(stamp.ratchet_seed.is_some(), i == 0);

            let out = verifier.verify_and_advance(
                stamp.boot_id,
                stamp.seq,
                stamp.prev_digest,
                stamp.ratchet_seed,
                &stamp.ratchet_tag,
                &pd,
            );
            assert!(out.authentic);
            assert!(out.anomalies.is_empty());
        }
    }

    #[test]
    fn gap_fast_forwards_ratchet_and_reports_missed_count() {
        let mut signer = EdgeChainSigner::new();
        let mut verifier = EdgeChainVerifier::new();

        let p0 = digest_of(b"0");
        let s0 = signer.advance(&p0);
        assert!(
            verifier
                .verify_and_advance(
                    s0.boot_id,
                    s0.seq,
                    s0.prev_digest,
                    s0.ratchet_seed,
                    &s0.ratchet_tag,
                    &p0
                )
                .anomalies
                .is_empty()
        );

        // Drop batches 1 and 2 on the wire.
        let _s1 = signer.advance(&digest_of(b"1"));
        let _s2 = signer.advance(&digest_of(b"2"));

        let p3 = digest_of(b"3");
        let s3 = signer.advance(&p3);
        let out = verifier.verify_and_advance(
            s3.boot_id,
            s3.seq,
            s3.prev_digest,
            s3.ratchet_seed,
            &s3.ratchet_tag,
            &p3,
        );
        assert!(out.authentic);
        assert_eq!(
            out.anomalies,
            vec![ChainAnomaly::SequenceGap {
                expected_seq: 1,
                got_seq: 3,
                missed_batches: 2,
            }]
        );
    }

    #[test]
    fn rollback_and_tampered_tag_are_rejected_without_corrupting_verifier_state() {
        let mut signer = EdgeChainSigner::new();
        let mut verifier = EdgeChainVerifier::new();

        let p0 = digest_of(b"0");
        let s0 = signer.advance(&p0);
        verifier.verify_and_advance(
            s0.boot_id,
            s0.seq,
            s0.prev_digest,
            s0.ratchet_seed,
            &s0.ratchet_tag,
            &p0,
        );

        // Replay seq 0 -> Rollback.
        let replay = verifier.verify_and_advance(
            s0.boot_id,
            s0.seq,
            s0.prev_digest,
            s0.ratchet_seed,
            &s0.ratchet_tag,
            &p0,
        );
        assert!(!replay.authentic);
        assert_eq!(
            replay.anomalies,
            vec![ChainAnomaly::Rollback {
                expected_seq: 1,
                got_seq: 0
            }]
        );

        // Forge seq 1 with a bogus ratchet tag -> InvalidRatchetTag, and real
        // seq 1 still succeeds afterwards.
        let p1 = digest_of(b"1");
        let s1 = signer.advance(&p1);
        let bad_tag = [0xAA; RATCHET_TAG_LEN];
        let forged =
            verifier.verify_and_advance(s1.boot_id, s1.seq, s1.prev_digest, None, &bad_tag, &p1);
        assert!(!forged.authentic);
        assert_eq!(
            forged.anomalies,
            vec![ChainAnomaly::InvalidRatchetTag { seq: 1 }]
        );

        let genuine = verifier.verify_and_advance(
            s1.boot_id,
            s1.seq,
            s1.prev_digest,
            None,
            &s1.ratchet_tag,
            &p1,
        );
        assert!(genuine.authentic);
        assert!(genuine.anomalies.is_empty());
    }

    #[test]
    fn new_boot_id_raises_session_reset_anomaly() {
        let mut signer1 = EdgeChainSigner::new();
        let mut verifier = EdgeChainVerifier::new();

        let p0 = digest_of(b"first-boot");
        let s0 = signer1.advance(&p0);
        assert!(
            verifier
                .verify_and_advance(
                    s0.boot_id,
                    s0.seq,
                    s0.prev_digest,
                    s0.ratchet_seed,
                    &s0.ratchet_tag,
                    &p0
                )
                .anomalies
                .is_empty()
        );

        let mut signer2 = EdgeChainSigner::new();
        let p_new = digest_of(b"second-boot");
        let s_new = signer2.advance(&p_new);
        let out = verifier.verify_and_advance(
            s_new.boot_id,
            s_new.seq,
            s_new.prev_digest,
            s_new.ratchet_seed,
            &s_new.ratchet_tag,
            &p_new,
        );
        assert!(out.authentic);
        assert_eq!(
            out.anomalies,
            vec![ChainAnomaly::SessionReset {
                previous_boot_id: s0.boot_id,
                previous_next_seq: 1,
                new_boot_id: s_new.boot_id,
            }]
        );
    }
}
