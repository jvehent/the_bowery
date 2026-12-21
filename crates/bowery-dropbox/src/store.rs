//! Quota-isolated per-sender ring store and per-sender token-bucket limiter.
//!
//! Every untrusted edge sender gets its own bounded [`VecDeque`] capped by
//! both item count and byte footprint. A sender flooding envelopes at line
//! rate can only hit its own token bucket or rotate its own ring — it can
//! never evict a single item belonging to another sender.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use bowery_crypto::Fingerprint;
use bowery_proto::DropboxItem;

/// Hard ceiling on a single `SealedBox` stored by `bowery-dropbox`, leaving
/// headroom below `MAX_FRAME_BYTES` (128 KiB) for `DropboxDrainChunk` framing.
pub const MAX_SEALED_BOX_BYTES: usize = 52 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreReject {
    OversizedSealedBox(usize),
    BadRecipientLen(usize),
    SenderTableFull,
}

#[derive(Debug)]
struct SenderRing {
    items: VecDeque<DropboxItem>,
    bytes: usize,
    last_push: Instant,
}

#[derive(Debug)]
struct Inner {
    next_seq: u64,
    rings: HashMap<Fingerprint, SenderRing>,
    per_sender_max_items: usize,
    per_sender_max_bytes: usize,
    max_tracked_senders: usize,
}

/// Thread-safe, per-sender isolated buffer of opaque sealed edge batches.
#[derive(Debug)]
pub struct DropboxStore {
    inner: Mutex<Inner>,
}

#[derive(Debug, Clone, Default)]
pub struct SenderCredentials {
    pub pubkey_bytes: Vec<u8>,
    pub grant_bytes: Vec<u8>,
}

impl DropboxStore {
    #[must_use]
    pub fn new(
        per_sender_max_items: usize,
        per_sender_max_bytes: usize,
        max_tracked_senders: usize,
    ) -> Self {
        Self {
            inner: Mutex::new(Inner {
                next_seq: 1,
                rings: HashMap::new(),
                per_sender_max_items: per_sender_max_items.max(1),
                per_sender_max_bytes: per_sender_max_bytes.max(MAX_SEALED_BOX_BYTES),
                max_tracked_senders: max_tracked_senders.max(1),
            }),
        }
    }

    /// Append one TLS-attributed sealed batch into `sender`'s isolated ring.
    pub fn push(
        &self,
        sender: Fingerprint,
        creds: &SenderCredentials,
        recipient_fp: Vec<u8>,
        edge_seq: u64,
        sealed_box: Vec<u8>,
    ) -> Result<u64, StoreReject> {
        if recipient_fp.len() != 32 {
            return Err(StoreReject::BadRecipientLen(recipient_fp.len()));
        }
        if sealed_box.len() > MAX_SEALED_BOX_BYTES {
            return Err(StoreReject::OversizedSealedBox(sealed_box.len()));
        }

        let now_ms = unix_ms();
        let now_inst = Instant::now();
        let mut g = self.inner.lock().expect("dropbox store mutex poisoned");

        if !g.rings.contains_key(&sender) && g.rings.len() >= g.max_tracked_senders {
            // Reclaim the oldest empty ring if any exists; never evict a
            // non-empty ring belonging to another sender.
            let empty_victim = g
                .rings
                .iter()
                .filter(|(_, r)| r.items.is_empty())
                .min_by_key(|(_, r)| r.last_push)
                .map(|(fp, _)| *fp);
            if let Some(victim) = empty_victim {
                g.rings.remove(&victim);
            } else {
                return Err(StoreReject::SenderTableFull);
            }
        }

        let seq = g.next_seq;
        g.next_seq = g.next_seq.saturating_add(1);
        let max_items = g.per_sender_max_items;
        let max_bytes = g.per_sender_max_bytes;
        let item_bytes = sealed_box.len();

        let item = DropboxItem {
            dropbox_seq: seq,
            sender_fp: sender.as_bytes().to_vec(),
            received_unix_ms: now_ms,
            recipient_fp,
            edge_seq,
            sealed_box,
            sender_pubkey: creds.pubkey_bytes.clone(),
            sender_grant: creds.grant_bytes.clone(),
        };

        let ring = g.rings.entry(sender).or_insert_with(|| SenderRing {
            items: VecDeque::new(),
            bytes: 0,
            last_push: now_inst,
        });
        ring.last_push = now_inst;

        while ring.items.len() >= max_items || ring.bytes.saturating_add(item_bytes) > max_bytes {
            let Some(evicted) = ring.items.pop_front() else {
                break;
            };
            ring.bytes = ring.bytes.saturating_sub(evicted.sealed_box.len());
        }
        ring.bytes = ring.bytes.saturating_add(item_bytes);
        ring.items.push_back(item);
        Ok(seq)
    }

    /// Return up to `max_items` buffered items across all sender rings with
    /// `dropbox_seq >= since_seq`, ordered by `dropbox_seq`, along with the
    /// next cursor to pass on a subsequent drain.
    ///
    /// When `recipient_filter` is `Some(bridge_fp)`, only items addressed to
    /// `bridge_fp` are returned. Items remain in their bounded rings until
    /// naturally rotated out so multiple pollers or crashed-and-retried bridge
    /// drains are idempotent.
    pub fn read_since(
        &self,
        since_seq: u64,
        max_items: usize,
        recipient_filter: Option<&Fingerprint>,
    ) -> (Vec<DropboxItem>, u64) {
        let g = self.inner.lock().expect("dropbox store mutex poisoned");
        let mut matches: Vec<DropboxItem> = Vec::new();
        for ring in g.rings.values() {
            for item in &ring.items {
                if item.dropbox_seq < since_seq {
                    continue;
                }
                if let Some(target) = recipient_filter
                    && item.recipient_fp.as_slice() != target.as_bytes()
                {
                    continue;
                }
                matches.push(item.clone());
            }
        }
        matches.sort_unstable_by_key(|i| i.dropbox_seq);
        let cap = if max_items == 0 {
            usize::MAX
        } else {
            max_items
        };
        if matches.len() > cap {
            matches.truncate(cap);
            let next_cursor = matches
                .last()
                .map_or(since_seq, |last| last.dropbox_seq.saturating_add(1));
            (matches, next_cursor)
        } else {
            let next_cursor = g.next_seq.max(since_seq);
            (matches, next_cursor)
        }
    }

    #[must_use]
    pub fn sender_item_count(&self, sender: &Fingerprint) -> usize {
        self.inner
            .lock()
            .expect("dropbox store mutex poisoned")
            .rings
            .get(sender)
            .map_or(0, |r| r.items.len())
    }
}

/// Per-sender token-bucket rate limiter.
#[derive(Debug)]
pub struct EdgeRateLimiter {
    rate_per_sec: f64,
    burst: f64,
    buckets: Mutex<HashMap<Fingerprint, Bucket>>,
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

impl EdgeRateLimiter {
    #[must_use]
    pub fn new(rate_per_sec: f64, burst: f64) -> Self {
        Self {
            rate_per_sec: rate_per_sec.max(0.1),
            burst: burst.max(1.0),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn try_acquire(&self, sender: &Fingerprint) -> bool {
        let now = Instant::now();
        let mut g = self.buckets.lock().expect("rate limiter mutex poisoned");
        let bucket = g.entry(*sender).or_insert(Bucket {
            tokens: self.burst,
            last_refill: now,
        });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate_per_sec).min(self.burst);
        bucket.last_refill = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use bowery_crypto::Identity;

    use super::*;

    #[test]
    fn flooding_one_sender_ring_never_evicts_another_senders_items() {
        let store = DropboxStore::new(4, MAX_SEALED_BOX_BYTES * 4, 16);
        let quiet_edge = Identity::generate().fingerprint();
        let noisy_edge = Identity::generate().fingerprint();
        let bridge = Identity::generate().fingerprint();

        let creds = SenderCredentials::default();
        let quiet_seq = store
            .push(
                quiet_edge,
                &creds,
                bridge.as_bytes().to_vec(),
                0,
                vec![0x11; 128],
            )
            .unwrap();

        for i in 0..50u64 {
            store
                .push(
                    noisy_edge,
                    &creds,
                    bridge.as_bytes().to_vec(),
                    i,
                    vec![0x22; 128],
                )
                .unwrap();
        }

        assert_eq!(store.sender_item_count(&quiet_edge), 1);
        assert_eq!(store.sender_item_count(&noisy_edge), 4);

        let (items, _) = store.read_since(0, 100, Some(&bridge));
        assert_eq!(items.len(), 5);
        assert_eq!(items[0].dropbox_seq, quiet_seq);
        assert_eq!(items[0].sender_fp, quiet_edge.as_bytes());
    }

    #[test]
    fn pagination_advances_cursor_cleanly_without_duplicating_or_skipping() {
        let store = DropboxStore::new(32, MAX_SEALED_BOX_BYTES * 32, 16);
        let edge = Identity::generate().fingerprint();
        let bridge = Identity::generate().fingerprint();

        let creds = SenderCredentials::default();
        for i in 0..7u64 {
            store
                .push(
                    edge,
                    &creds,
                    bridge.as_bytes().to_vec(),
                    i,
                    vec![u8::try_from(i).unwrap(); 64],
                )
                .unwrap();
        }

        let (b1, c1) = store.read_since(0, 3, Some(&bridge));
        assert_eq!(b1.len(), 3);
        let (b2, c2) = store.read_since(c1, 3, Some(&bridge));
        assert_eq!(b2.len(), 3);
        let (b3, c3) = store.read_since(c2, 3, Some(&bridge));
        assert_eq!(b3.len(), 1);
        let (b4, c4) = store.read_since(c3, 3, Some(&bridge));
        assert!(b4.is_empty());
        assert_eq!(c3, c4);
    }
}
