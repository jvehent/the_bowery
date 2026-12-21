//! Sub-MTU chunked UDP transport for `chitchat` gossip.
//!
//! Post-quantum ML-DSA-65 verifying keys (1,952 B raw / 2,604 B base64) and
//! ML-DSA-65-signed gossip values (`MembershipGrant`, `LogReport`, ~4.5 KB
//! base64 each) exceed the 1,472-byte unfragmented Ethernet IPv4 UDP payload
//! limit. `chitchat`'s built-in `UdpTransport` emits single UDP datagrams up to
//! 65,507 bytes and relies on kernel IP fragmentation, which silently blackholes
//! gossip `SynAck`/`Ack` packets on paths, tunnels, firewalls, and namespaces
//! that drop IP fragments.
//!
//! [`ChunkedUdpTransport`] slices serialized `ChitchatMessage`s into UDP frames
//! of at most [`MAX_UDP_PACKET_LEN`] (1,200 bytes — the RFC 9000 QUIC safe path
//! MTU), reassembling multi-chunk messages with bounded memory and a short TTL
//! while decoding single-chunk `Syn` heartbeats in place with zero extra
//! allocation.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::Context;
use async_trait::async_trait;
use chitchat::ChitchatMessage;
use chitchat::transport::{Socket, Transport};
use chitchat::{Deserializable, Serializable};
use tracing::warn;

/// Wire magic identifying Bowery PQC gossip v2 chunked frames.
const FRAME_MAGIC: [u8; 4] = *b"BWG2";

/// Maximum UDP datagram payload emitted on the wire (RFC 9000 QUIC safe MTU).
/// Fits comfortably inside the 1,280-byte IPv6 minimum path MTU (1,232 B UDP
/// payload) and 1,500-byte Ethernet MTU without IP fragmentation.
pub(crate) const MAX_UDP_PACKET_LEN: usize = 1_200;

/// 4-byte magic + 8-byte `msg_id` + 1-byte `chunk_idx` + 1-byte `total_chunks`.
const HEADER_LEN: usize = 14;

/// Maximum `ChitchatMessage` slice carried per UDP packet (1,186 bytes).
const MAX_CHUNK_PAYLOAD_LEN: usize = MAX_UDP_PACKET_LEN - HEADER_LEN;

/// `chitchat`'s maximum serialized message size.
const MAX_CHITCHAT_MESSAGE_LEN: usize = 65_507;

/// `56 * 1,186 = 66,416 >= 65,507`, and `56 < 64` fits in a single `u64` bitmask.
const MAX_CHUNKS: u8 = 56;

/// Upper bound on concurrent incomplete reassemblies (anti-spoofing `DoS` cap).
const MAX_INFLIGHT_ASSEMBLIES: usize = 128;

/// Incomplete multi-chunk messages older than this are discarded.
const ASSEMBLY_TTL: Duration = Duration::from_secs(3);

/// `chitchat` UDP transport that chunks messages above 1,186 bytes into
/// non-fragmenting <=1,200-byte UDP datagrams.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ChunkedUdpTransport;

#[async_trait]
impl Transport for ChunkedUdpTransport {
    async fn open(&self, listen_addr: SocketAddr) -> anyhow::Result<Box<dyn Socket>> {
        let socket = ChunkedUdpSocket::open(listen_addr).await?;
        Ok(Box::new(socket))
    }
}

struct PartialAssembly {
    total_chunks: u8,
    received_mask: u64,
    total_bytes: usize,
    created_at: Instant,
    chunks: Vec<Option<Vec<u8>>>,
}

#[derive(Default)]
struct Reassembler {
    reassembly_buf: Vec<u8>,
    assemblies: HashMap<(SocketAddr, u64), PartialAssembly>,
}

struct ChunkedUdpSocket {
    socket: tokio::net::UdpSocket,
    next_msg_id: u64,
    buf_send: Vec<u8>,
    packet_send: Vec<u8>,
    buf_recv: Box<[u8; MAX_UDP_PACKET_LEN + 64]>,
    reassembler: Reassembler,
}

impl ChunkedUdpSocket {
    async fn open(bind_addr: SocketAddr) -> anyhow::Result<Self> {
        let socket = tokio::net::UdpSocket::bind(bind_addr)
            .await
            .with_context(|| format!("failed to bind to {bind_addr}/UDP for gossip"))?;
        Ok(Self {
            socket,
            next_msg_id: rand::random::<u64>(),
            buf_send: Vec::with_capacity(4_096),
            packet_send: Vec::with_capacity(MAX_UDP_PACKET_LEN),
            buf_recv: Box::new([0u8; MAX_UDP_PACKET_LEN + 64]),
            reassembler: Reassembler {
                reassembly_buf: Vec::with_capacity(4_096),
                assemblies: HashMap::new(),
            },
        })
    }

    async fn receive_one(&mut self) -> anyhow::Result<Option<(SocketAddr, ChitchatMessage)>> {
        let (len, from_addr) = match self.socket.recv_from(&mut self.buf_recv[..]).await {
            Ok(res) => res,
            Err(err) if is_transient_io_error(&err) => {
                warn!(error = %err, "transient UDP recv error");
                return Ok(None);
            }
            Err(err) => return Err(err).context("fatal UDP recv error"),
        };

        let frame = &self.buf_recv[..len];
        Ok(self
            .reassembler
            .ingest_frame(from_addr, frame, Instant::now())
            .map(|msg| (from_addr, msg)))
    }
}

impl Reassembler {
    fn ingest_frame(
        &mut self,
        from_addr: SocketAddr,
        frame: &[u8],
        now: Instant,
    ) -> Option<ChitchatMessage> {
        if frame.len() <= HEADER_LEN || frame.len() > MAX_UDP_PACKET_LEN {
            return None;
        }
        if frame[..4] != FRAME_MAGIC {
            return None;
        }
        let msg_id = u64::from_le_bytes(frame[4..12].try_into().ok()?);
        let chunk_idx = frame[12];
        let total_chunks = frame[13];
        if total_chunks == 0 || total_chunks > MAX_CHUNKS || chunk_idx >= total_chunks {
            return None;
        }

        let payload = &frame[HEADER_LEN..];

        // Fast path for single-packet messages (every Syn heartbeat): decode directly.
        if total_chunks == 1 {
            let mut cursor = payload;
            return match ChitchatMessage::deserialize(&mut cursor) {
                Ok(msg) => Some(msg),
                Err(err) => {
                    warn!(payload_len = payload.len(), from = %from_addr, err = %err, "invalid chitchat single-chunk payload");
                    None
                }
            };
        }

        // Every non-final chunk must be full-sized.
        if chunk_idx + 1 < total_chunks && payload.len() != MAX_CHUNK_PAYLOAD_LEN {
            return None;
        }

        self.evict_expired(now);

        let key = (from_addr, msg_id);
        if !self.assemblies.contains_key(&key) && self.assemblies.len() >= MAX_INFLIGHT_ASSEMBLIES {
            self.evict_oldest();
        }

        let entry = self
            .assemblies
            .entry(key)
            .or_insert_with(|| PartialAssembly {
                total_chunks,
                received_mask: 0,
                total_bytes: 0,
                created_at: now,
                chunks: vec![None; usize::from(total_chunks)],
            });

        if entry.total_chunks != total_chunks {
            self.assemblies.remove(&key);
            return None;
        }

        let bit = 1u64 << chunk_idx;
        if (entry.received_mask & bit) != 0 {
            // Duplicate chunk; ignore cleanly.
            return None;
        }

        let new_total = entry.total_bytes.saturating_add(payload.len());
        if new_total > MAX_CHITCHAT_MESSAGE_LEN {
            self.assemblies.remove(&key);
            return None;
        }

        entry.chunks[usize::from(chunk_idx)] = Some(payload.to_vec());
        entry.received_mask |= bit;
        entry.total_bytes = new_total;

        let expected_mask = (1u64 << total_chunks) - 1;
        if entry.received_mask != expected_mask {
            return None;
        }

        let completed = self.assemblies.remove(&key)?;
        self.reassembly_buf.clear();
        self.reassembly_buf.reserve(completed.total_bytes);
        for part in completed.chunks.into_iter().flatten() {
            self.reassembly_buf.extend_from_slice(&part);
        }

        let mut cursor = &self.reassembly_buf[..];
        match ChitchatMessage::deserialize(&mut cursor) {
            Ok(msg) => Some(msg),
            Err(err) => {
                warn!(
                    payload_len = self.reassembly_buf.len(),
                    from = %from_addr,
                    err = %err,
                    "invalid reassembled chitchat payload"
                );
                None
            }
        }
    }

    fn evict_expired(&mut self, now: Instant) {
        self.assemblies
            .retain(|_, v| now.saturating_duration_since(v.created_at) <= ASSEMBLY_TTL);
    }

    fn evict_oldest(&mut self) {
        if let Some(oldest_key) = self
            .assemblies
            .iter()
            .min_by_key(|(_, v)| v.created_at)
            .map(|(k, _)| *k)
        {
            self.assemblies.remove(&oldest_key);
        }
    }
}

#[async_trait]
impl Socket for ChunkedUdpSocket {
    async fn send(&mut self, to_addr: SocketAddr, message: ChitchatMessage) -> anyhow::Result<()> {
        self.buf_send.clear();
        message.serialize(&mut self.buf_send);
        if self.buf_send.is_empty() || self.buf_send.len() > MAX_CHITCHAT_MESSAGE_LEN {
            anyhow::bail!(
                "chitchat payload length {} out of bounds (1..={MAX_CHITCHAT_MESSAGE_LEN})",
                self.buf_send.len()
            );
        }

        let total_chunks_usize = self.buf_send.len().div_ceil(MAX_CHUNK_PAYLOAD_LEN);
        let total_chunks =
            u8::try_from(total_chunks_usize).context("too many chunks for chitchat message")?;

        let msg_id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.wrapping_add(1);

        for (idx, chunk) in self.buf_send.chunks(MAX_CHUNK_PAYLOAD_LEN).enumerate() {
            let chunk_idx = u8::try_from(idx).expect("chunk index bounded by total_chunks");
            self.packet_send.clear();
            self.packet_send.extend_from_slice(&FRAME_MAGIC);
            self.packet_send.extend_from_slice(&msg_id.to_le_bytes());
            self.packet_send.push(chunk_idx);
            self.packet_send.push(total_chunks);
            self.packet_send.extend_from_slice(chunk);
            debug_assert!(self.packet_send.len() <= MAX_UDP_PACKET_LEN);

            self.socket
                .send_to(&self.packet_send, to_addr)
                .await
                .context("failed to send chunked chitchat datagram to peer")?;
        }

        Ok(())
    }

    async fn recv(&mut self) -> anyhow::Result<(SocketAddr, ChitchatMessage)> {
        loop {
            if let Some(msg) = self.receive_one().await? {
                return Ok(msg);
            }
        }
    }
}

fn is_transient_io_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::OutOfMemory
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_frames(msg_id: u64, payload: &[u8]) -> Vec<Vec<u8>> {
        let total = u8::try_from(payload.len().div_ceil(MAX_CHUNK_PAYLOAD_LEN)).unwrap();
        payload
            .chunks(MAX_CHUNK_PAYLOAD_LEN)
            .enumerate()
            .map(|(i, c)| {
                let mut f = Vec::with_capacity(HEADER_LEN + c.len());
                f.extend_from_slice(&FRAME_MAGIC);
                f.extend_from_slice(&msg_id.to_le_bytes());
                f.push(u8::try_from(i).unwrap());
                f.push(total);
                f.extend_from_slice(c);
                f
            })
            .collect()
    }

    #[tokio::test]
    async fn out_of_order_and_duplicate_chunks_reassemble() {
        let mut reassembler = Reassembler::default();
        let peer: SocketAddr = "127.0.0.1:9999".parse().unwrap();

        let msg = ChitchatMessage::BadCluster;
        // Test single-chunk fast path first.
        let mut raw_small = Vec::new();
        msg.serialize(&mut raw_small);
        let single = build_frames(1, &raw_small);
        assert_eq!(single.len(), 1);
        let got = reassembler.ingest_frame(peer, &single[0], Instant::now());
        assert_eq!(got, Some(ChitchatMessage::BadCluster));

        // Manually build a valid Syn wire buffer (> 3,600 bytes -> 4 chunks):
        // magic(2: 45139 LE) + version(1: 0) + msg_type(1: 0=Syn) + digest(u16=0) + cluster_id(u16 len + bytes)
        let cluster_bytes = vec![b'c'; 4_000];
        let mut syn_bytes = Vec::new();
        syn_bytes.extend_from_slice(&45_139u16.to_le_bytes());
        syn_bytes.push(0u8);
        syn_bytes.push(0u8);
        syn_bytes.extend_from_slice(&0u16.to_le_bytes());
        syn_bytes.extend_from_slice(&u16::try_from(cluster_bytes.len()).unwrap().to_le_bytes());
        syn_bytes.extend_from_slice(&cluster_bytes);

        let frames = build_frames(42, &syn_bytes);
        assert!(frames.len() >= 4);

        let now = Instant::now();
        // Feed out of order with duplicates and a bogus magic packet interleaved.
        assert!(
            reassembler
                .ingest_frame(peer, b"JUNK00000000000000", now)
                .is_none()
        );
        assert!(reassembler.ingest_frame(peer, &frames[2], now).is_none());
        assert!(reassembler.ingest_frame(peer, &frames[0], now).is_none());
        // Duplicate chunk 2 ignored.
        assert!(reassembler.ingest_frame(peer, &frames[2], now).is_none());
        for f in &frames[3..] {
            assert!(reassembler.ingest_frame(peer, f, now).is_none());
        }
        // Final missing chunk (index 1) completes reassembly!
        let completed_msg = reassembler.ingest_frame(peer, &frames[1], now);
        assert!(completed_msg.is_some());
        assert!(reassembler.assemblies.is_empty());
    }
}
