//! Quinn-based QUIC transport with raw-public-key TLS.
//!
//! [`BoweryEndpoint`] wraps a [`quinn::Endpoint`] configured to use the
//! agent's identity for both server-side and client-side TLS (mTLS), with
//! peer authentication delegated to [`crate::tls::PinnedCertVerifier`]. A
//! single endpoint can both accept incoming peers and dial outbound ones.
//!
//! Wire framing on a stream is a 32-bit big-endian length followed by an
//! opaque envelope payload (see [`crate::Sealer`] and [`crate::Verifier`]). The transport itself
//! is unaware of envelope contents; framing keeps it neutral.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bowery_crypto::{Fingerprint, Identity, VerifyingKey};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, EndpointConfig, ServerConfig, TokioRuntime, TransportConfig};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::danger::ClientCertVerifier;
use rustls::sign::SingleCertAndKey;
use thiserror::Error;

use crate::envelope::FingerprintResolver;
use crate::tls::{self, PinnedCertVerifier, TlsMaterial};

/// ALPN identifier — pinned per major protocol version.
pub const ALPN: &[u8] = b"bowery/1";

/// Standard HTTP/3 ALPN offered alongside [`ALPN`] on `bowery-dropbox` so
/// public-cloud edge agents dialing `UDP/443` blend with ordinary QUIC egress.
pub const ALPN_H3: &[u8] = b"h3";
const DEFAULT_SNI: &str = "bowery.local";

/// Hard cap on a single envelope length-prefix. 128 KiB bounds per-stream
/// allocation across `MAX_CONCURRENT_UNI_STREAMS` (<= 1 MiB per peer) while
/// accommodating 3,309-byte ML-DSA-65 signatures and 1,952-byte ML-DSA-65
/// public keys inside multi-grant `DropboxDrainChunk` and fan-out envelopes.
const MAX_FRAME_BYTES: usize = 128 * 1024;

/// QUIC idle timeout — connections sitting silent for this long are
/// dropped. Defends against slow-loris attacks where a peer completes
/// the TLS handshake then never sends an envelope, holding state.
const QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// QUIC keepalive cadence. Below the idle timeout so legitimate-but-
/// quiet connections don't get torn down.
const QUIC_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Maximum concurrent unidirectional streams per connection. The
/// agent's protocol uses one stream per envelope, sequentially, so
/// the legitimate cap is well below 100 (the Quinn default). Lowering
/// this caps the per-connection memory amplification a malicious peer
/// can drive.
const MAX_CONCURRENT_UNI_STREAMS: u32 = 8;

#[derive(Debug, Error)]
pub enum Error {
    #[error("tls setup failed: {0}")]
    Tls(#[from] tls::Error),

    #[error("rustls error: {0}")]
    Rustls(#[from] rustls::Error),

    #[error("no initial crypto provider available: {0}")]
    NoQuicCrypto(quinn::crypto::rustls::NoInitialCipherSuite),

    #[error("quinn endpoint error: {0}")]
    Endpoint(#[from] std::io::Error),

    #[error("quinn connect error: {0}")]
    Connect(#[from] quinn::ConnectError),

    #[error("quinn connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),

    #[error("write stream error: {0}")]
    Write(#[from] quinn::WriteError),

    #[error("read stream error: {0}")]
    Read(#[from] quinn::ReadExactError),

    #[error("stream already closed: {0}")]
    ClosedStream(#[from] quinn::ClosedStream),

    #[error("frame larger than {MAX_FRAME_BYTES} bytes ({0})")]
    FrameTooLarge(u32),
}

// ---------------------------------------------------------------------------
// Endpoint & transport options
// ---------------------------------------------------------------------------

/// Per-endpoint QUIC stream-credit, ALPN/SNI, and client-certificate extension
/// settings.
#[derive(Debug, Clone)]
pub struct TransportOptions {
    /// ALPN identifiers offered during the TLS 1.3 handshake.
    pub alpn_protocols: Vec<Vec<u8>>,
    /// SNI string sent on outbound dials.
    pub sni: String,
    /// Maximum concurrent inbound unidirectional streams permitted from the
    /// remote peer (`0` blocks peer-opened uni streams at the QUIC layer).
    pub max_concurrent_uni_streams: u32,
    /// Maximum concurrent inbound bidirectional streams permitted from the
    /// remote peer (`0` blocks peer-opened bidi streams at the QUIC layer).
    pub max_concurrent_bidi_streams: u32,
    /// Optional prost-encoded [`bowery_proto::MembershipGrant`] embedded into
    /// the local self-signed ML-DSA-65 leaf certificate.
    pub grant_extension: Option<Vec<u8>>,
}

impl Default for TransportOptions {
    fn default() -> Self {
        Self {
            alpn_protocols: vec![ALPN.to_vec()],
            sni: DEFAULT_SNI.to_string(),
            max_concurrent_uni_streams: MAX_CONCURRENT_UNI_STREAMS,
            max_concurrent_bidi_streams: MAX_CONCURRENT_UNI_STREAMS,
            grant_extension: None,
        }
    }
}

impl TransportOptions {
    /// Hardened client profile for untrusted edge hosts dialing `UDP/443`.
    ///
    /// Never permits remote bidirectional streams. Remote unidirectional
    /// streams are zero unless `allow_reverse_uni` is explicitly enabled for
    /// single-target SQL inspection.
    #[must_use]
    pub fn edge_client(allow_reverse_uni: bool, grant_bytes: Vec<u8>) -> Self {
        Self {
            alpn_protocols: vec![ALPN_H3.to_vec(), ALPN.to_vec()],
            sni: DEFAULT_SNI.to_string(),
            max_concurrent_uni_streams: if allow_reverse_uni { 2 } else { 0 },
            max_concurrent_bidi_streams: 0,
            grant_extension: Some(grant_bytes),
        }
    }

    /// Hardened server profile for `bowery-dropbox` on `UDP/443`.
    ///
    /// Sets `max_concurrent_bidi_streams = 0` unconditionally so no connected
    /// peer can open `Question` or `CorroborationQuery` streams, while
    /// accepting both `h3` and `bowery/1` ALPNs.
    #[must_use]
    pub fn dropbox_server() -> Self {
        Self {
            alpn_protocols: vec![ALPN_H3.to_vec(), ALPN.to_vec()],
            sni: DEFAULT_SNI.to_string(),
            max_concurrent_uni_streams: MAX_CONCURRENT_UNI_STREAMS,
            max_concurrent_bidi_streams: 0,
            grant_extension: None,
        }
    }
}

/// A bidirectional QUIC endpoint.
///
/// Owns the agent's identity and TLS material; both sides of every
/// connection are authenticated with the same ML-DSA-65 keypair. Use
/// [`BoweryEndpoint::dial`] for outbound and [`BoweryEndpoint::accept`] for
/// inbound.
#[derive(Debug, Clone)]
pub struct BoweryEndpoint {
    inner: Endpoint,
    identity: Arc<Identity>,
    fingerprint: Fingerprint,
    material: Arc<TlsMaterial>,
    options: TransportOptions,
}

impl BoweryEndpoint {
    /// Bind a new endpoint at `addr` (use `0.0.0.0:0` to let the OS pick a
    /// port). The endpoint will both serve incoming peers (using
    /// `client_verifier` to validate them) and dial outgoing ones.
    pub fn bind<R>(
        identity: Arc<Identity>,
        client_verifier: Arc<PinnedCertVerifier<R>>,
        addr: SocketAddr,
    ) -> Result<Self, Error>
    where
        R: FingerprintResolver + 'static,
    {
        Self::bind_with_options(
            identity,
            client_verifier as Arc<dyn ClientCertVerifier>,
            addr,
            TransportOptions::default(),
        )
    }

    /// Bind a server+client endpoint with an arbitrary [`ClientCertVerifier`]
    /// and custom [`TransportOptions`].
    pub fn bind_with_options(
        identity: Arc<Identity>,
        client_verifier: Arc<dyn ClientCertVerifier>,
        addr: SocketAddr,
        options: TransportOptions,
    ) -> Result<Self, Error> {
        let material = Arc::new(tls::build_tls_material(
            identity.clone(),
            options.grant_extension.as_deref(),
        )?);
        let fingerprint = identity.fingerprint();

        let server_config = build_server_config(&material, client_verifier, &options)?;

        let socket = std::net::UdpSocket::bind(addr)?;
        let inner = Endpoint::new(
            EndpointConfig::default(),
            Some(server_config),
            socket,
            Arc::new(TokioRuntime),
        )?;

        Ok(Self {
            inner,
            identity,
            fingerprint,
            material,
            options,
        })
    }

    /// Bind a client-only QUIC endpoint with no [`ServerConfig`].
    ///
    /// Incoming QUIC Initial packets sent to `addr` are dropped by Quinn at the
    /// UDP socket layer without initiating a TLS handshake.
    pub fn bind_client_only(
        identity: Arc<Identity>,
        addr: SocketAddr,
        options: TransportOptions,
    ) -> Result<Self, Error> {
        let material = Arc::new(tls::build_tls_material(
            identity.clone(),
            options.grant_extension.as_deref(),
        )?);
        let fingerprint = identity.fingerprint();

        let socket = std::net::UdpSocket::bind(addr)?;
        let inner = Endpoint::new(
            EndpointConfig::default(),
            None,
            socket,
            Arc::new(TokioRuntime),
        )?;

        Ok(Self {
            inner,
            identity,
            fingerprint,
            material,
            options,
        })
    }

    /// The local fingerprint advertised by this endpoint.
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// The local socket address actually bound. Useful for tests using
    /// ephemeral ports.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// The identity this endpoint is presenting on every handshake.
    pub fn identity(&self) -> &Arc<Identity> {
        &self.identity
    }

    /// Dial a peer at `addr`. The provided `server_verifier` decides which
    /// peers are acceptable (typically constructed via
    /// [`PinnedCertVerifier::expecting`] when dialing a known fingerprint).
    pub async fn dial<R>(
        &self,
        server_verifier: Arc<PinnedCertVerifier<R>>,
        addr: SocketAddr,
    ) -> Result<BoweryConnection, Error>
    where
        R: FingerprintResolver + 'static,
    {
        self.dial_with_options(server_verifier, addr, &self.options)
            .await
    }

    /// Dial a peer at `addr` overriding endpoint-level [`TransportOptions`].
    pub async fn dial_with_options<R>(
        &self,
        server_verifier: Arc<PinnedCertVerifier<R>>,
        addr: SocketAddr,
        options: &TransportOptions,
    ) -> Result<BoweryConnection, Error>
    where
        R: FingerprintResolver + 'static,
    {
        let client_config = build_client_config(&self.material, server_verifier, options)?;
        let sni = if options.sni.is_empty() {
            DEFAULT_SNI
        } else {
            options.sni.as_str()
        };
        let connecting = self.inner.connect_with(client_config, addr, sni)?;
        let connection = connecting.await?;
        Ok(BoweryConnection { inner: connection })
    }

    /// Accept the next inbound connection. Returns `None` when the endpoint
    /// has been closed.
    pub async fn accept(&self) -> Option<Result<BoweryConnection, Error>> {
        let incoming = self.inner.accept().await?;
        Some(match incoming.await {
            Ok(connection) => Ok(BoweryConnection { inner: connection }),
            Err(e) => Err(Error::Connection(e)),
        })
    }

    /// Close the endpoint and all its connections.
    pub async fn close(&self) {
        self.inner.close(0u32.into(), b"bowery shutdown");
        self.inner.wait_idle().await;
    }
}

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

/// An authenticated bidirectional QUIC connection.
#[derive(Debug, Clone)]
pub struct BoweryConnection {
    inner: quinn::Connection,
}

/// Reply handle returned by [`BoweryConnection::accept_request`]. The
/// responder owns the send-half of the bidi stream and writes exactly
/// one length-prefixed reply on it.
#[derive(Debug)]
pub struct Reply {
    send: quinn::SendStream,
}

impl Reply {
    /// Write `reply_bytes` (length-prefixed) and close the send half.
    pub async fn send(mut self, reply_bytes: &[u8]) -> Result<(), Error> {
        let len = u32::try_from(reply_bytes.len()).map_err(|_| Error::FrameTooLarge(u32::MAX))?;
        if reply_bytes.len() > MAX_FRAME_BYTES {
            return Err(Error::FrameTooLarge(len));
        }
        self.send.write_all(&len.to_be_bytes()).await?;
        self.send.write_all(reply_bytes).await?;
        self.send.finish()?;
        // Wait for the asker to consume our reply before letting the
        // caller drop us. Mirrors the post-finish() stopped() in
        // send_envelope.
        let _ = self.send.stopped().await;
        Ok(())
    }
}

impl BoweryConnection {
    /// Send an opaque (already-sealed) envelope on a freshly opened
    /// unidirectional stream. Blocks until the peer has consumed the stream
    /// (or explicitly stopped it), so the caller knows the data was
    /// delivered before dropping the connection.
    pub async fn send_envelope(&self, bytes: &[u8]) -> Result<(), Error> {
        let len = u32::try_from(bytes.len()).map_err(|_| Error::FrameTooLarge(u32::MAX))?;
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(Error::FrameTooLarge(len));
        }
        let mut send = self.inner.open_uni().await?;
        send.write_all(&len.to_be_bytes()).await?;
        send.write_all(bytes).await?;
        send.finish()?;
        // Wait for the receiver to read to end-of-stream (or stop us).
        // Without this, dropping the Connection right after finish() can
        // race the receiver's read; quinn doesn't guarantee delivery once
        // the underlying Connection is closed.
        let _ = send.stopped().await;
        Ok(())
    }

    /// Read the next envelope from the next inbound unidirectional stream.
    pub async fn recv_envelope(&self) -> Result<Vec<u8>, Error> {
        let mut recv = self.inner.accept_uni().await?;
        let mut len_buf = [0u8; 4];
        recv.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf);
        if len as usize > MAX_FRAME_BYTES {
            return Err(Error::FrameTooLarge(len));
        }
        let mut buf = vec![0u8; len as usize];
        recv.read_exact(&mut buf).await?;
        Ok(buf)
    }

    /// Open a bidirectional stream, write `request_bytes`
    /// (length-prefixed), close the send half, then read exactly one
    /// length-prefixed reply from the same stream. Used for whisper
    /// Q&A — slice 3 of the connection-pool work — so request and
    /// reply share a stream and the responder doesn't need to open a
    /// new outbound uni stream that would race the dialler's
    /// inbound-handler accept loop.
    pub async fn request(&self, request_bytes: &[u8]) -> Result<Vec<u8>, Error> {
        let len = u32::try_from(request_bytes.len()).map_err(|_| Error::FrameTooLarge(u32::MAX))?;
        if request_bytes.len() > MAX_FRAME_BYTES {
            return Err(Error::FrameTooLarge(len));
        }
        let (mut send, mut recv) = self.inner.open_bi().await?;
        send.write_all(&len.to_be_bytes()).await?;
        send.write_all(request_bytes).await?;
        send.finish()?;

        let mut reply_len_buf = [0u8; 4];
        recv.read_exact(&mut reply_len_buf).await?;
        let reply_len = u32::from_be_bytes(reply_len_buf);
        if reply_len as usize > MAX_FRAME_BYTES {
            return Err(Error::FrameTooLarge(reply_len));
        }
        let mut reply = vec![0u8; reply_len as usize];
        recv.read_exact(&mut reply).await?;
        // Quinn doesn't guarantee delivery once the underlying
        // Connection is closed; wait for the responder to ack our
        // send-half close so we know the request landed before the
        // caller drops the connection. Any error here means the
        // peer reset our stream — already a transport error from
        // the read above so we ignore.
        let _ = send.stopped().await;
        Ok(reply)
    }

    /// Accept the next inbound bidirectional request stream. Returns
    /// the request bytes plus a [`Reply`] handle the caller uses to
    /// send exactly one reply on the same stream. Pairs with
    /// [`Self::request`] on the asker side.
    pub async fn accept_request(&self) -> Result<(Vec<u8>, Reply), Error> {
        let (send, mut recv) = self.inner.accept_bi().await?;
        let mut len_buf = [0u8; 4];
        recv.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf);
        if len as usize > MAX_FRAME_BYTES {
            return Err(Error::FrameTooLarge(len));
        }
        let mut buf = vec![0u8; len as usize];
        recv.read_exact(&mut buf).await?;
        Ok((buf, Reply { send }))
    }

    /// Remote socket address.
    pub fn remote_address(&self) -> SocketAddr {
        self.inner.remote_address()
    }

    /// `true` if the underlying QUIC connection has been closed
    /// (either side, any reason). Used by the pool to lazily evict
    /// dead entries before handing them to a caller.
    pub fn is_closed(&self) -> bool {
        self.inner.close_reason().is_some()
    }

    /// Awaits the connection's close. Resolves with the
    /// `ConnectionError` that closed it. Used by the pool's
    /// background watcher tasks.
    pub async fn closed(&self) -> quinn::ConnectionError {
        self.inner.closed().await
    }

    /// Stable per-process connection id. Useful in logs to tell
    /// "same connection reused" from "redialled".
    pub fn stable_id(&self) -> usize {
        self.inner.stable_id()
    }

    /// Leaf certificate presented by the remote peer during the TLS 1.3
    /// handshake, if available.
    #[must_use]
    pub fn peer_cert(&self) -> Option<CertificateDer<'static>> {
        let any = self.inner.peer_identity()?;
        let certs = any.downcast::<Vec<CertificateDer<'static>>>().ok()?;
        certs.into_iter().next()
    }

    /// TLS-authenticated `(Fingerprint, VerifyingKey)` extracted from the
    /// remote peer's leaf certificate.
    pub fn peer_verifying_key(&self) -> Result<(Fingerprint, VerifyingKey), tls::Error> {
        let cert = self
            .peer_cert()
            .ok_or_else(|| tls::Error::CertParse("missing peer certificate".into()))?;
        tls::extract_verifying_key(&cert)
    }

    /// Immediately terminate this connection with an application error code.
    pub fn close(&self, error_code: u32, reason: &[u8]) {
        self.inner.close(error_code.into(), reason);
    }
}

// ---------------------------------------------------------------------------
// Internal config builders
// ---------------------------------------------------------------------------

/// Build the hardened `TransportConfig` shared by server and client.
///
/// Two connection-level caps:
///
/// - `max_idle_timeout`: connections silent for `QUIC_IDLE_TIMEOUT`
///   are dropped. Without this, a peer that completes the TLS
///   handshake but never sends an envelope holds state forever
///   (slow-loris).
/// - `keep_alive_interval`: keeps legitimate-but-idle connections
///   alive without the operator having to think about it.
///
/// Plus `max_concurrent_uni_streams` to cap per-connection
/// fan-out — the protocol is sequential one-stream-per-envelope so
/// 8 is plenty.
fn hardened_transport_config(options: &TransportOptions) -> TransportConfig {
    let mut cfg = TransportConfig::default();
    cfg.max_idle_timeout(Some(
        QUIC_IDLE_TIMEOUT
            .try_into()
            .expect("QUIC_IDLE_TIMEOUT fits in VarInt"),
    ));
    cfg.keep_alive_interval(Some(QUIC_KEEPALIVE_INTERVAL));
    cfg.max_concurrent_uni_streams(options.max_concurrent_uni_streams.into());
    cfg.max_concurrent_bidi_streams(options.max_concurrent_bidi_streams.into());
    cfg
}

fn build_server_config(
    material: &Arc<TlsMaterial>,
    client_verifier: Arc<dyn ClientCertVerifier>,
    options: &TransportOptions,
) -> Result<ServerConfig, Error> {
    let provider = Arc::new(tls::pq_crypto_provider());
    let resolver = Arc::new(SingleCertAndKey::from(material.certified_key.clone()));
    let mut rustls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(Error::Rustls)?
        .with_client_cert_verifier(client_verifier)
        .with_cert_resolver(resolver);
    rustls_cfg.ignore_client_order = true;
    rustls_cfg
        .alpn_protocols
        .clone_from(&options.alpn_protocols);

    let quic_cfg = QuicServerConfig::with_initial(Arc::new(rustls_cfg), tls::quic_initial_suite())
        .map_err(Error::NoQuicCrypto)?;
    let mut server = ServerConfig::with_crypto(Arc::new(quic_cfg));
    server.transport_config(Arc::new(hardened_transport_config(options)));
    Ok(server)
}

fn build_client_config<R>(
    material: &Arc<TlsMaterial>,
    server_verifier: Arc<PinnedCertVerifier<R>>,
    options: &TransportOptions,
) -> Result<ClientConfig, Error>
where
    R: FingerprintResolver + 'static,
{
    let provider = Arc::new(tls::pq_crypto_provider());
    let resolver = Arc::new(SingleCertAndKey::from(material.certified_key.clone()));
    let mut rustls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(Error::Rustls)?
        .dangerous()
        .with_custom_certificate_verifier(server_verifier as Arc<dyn ServerCertVerifier>)
        .with_client_cert_resolver(resolver);
    rustls_cfg
        .alpn_protocols
        .clone_from(&options.alpn_protocols);

    let quic_cfg = QuicClientConfig::with_initial(Arc::new(rustls_cfg), tls::quic_initial_suite())
        .map_err(Error::NoQuicCrypto)?;
    let mut client = ClientConfig::new(Arc::new(quic_cfg));
    client.transport_config(Arc::new(hardened_transport_config(options)));
    Ok(client)
}

// ---------------------------------------------------------------------------
// Helper: pin a server name. Quinn requires SNI even when our verifier
// ignores it.
// ---------------------------------------------------------------------------

#[allow(dead_code)] // reserved for future per-peer SNI customization
fn fixed_server_name() -> ServerName<'static> {
    ServerName::try_from("bowery.local").expect("static server name parses")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{Sealer, StaticResolver, Verifier};
    use bowery_proto::WhisperPayload;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    fn loopback() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    #[tokio::test]
    #[allow(clippy::similar_names)] // alpha/beta is more obscure than a/b suffixes
    async fn two_endpoints_exchange_signed_heartbeat() {
        let id_alpha = Arc::new(Identity::generate());
        let id_beta = Arc::new(Identity::generate());

        // Each side pins the other.
        let mut resolver_alpha = StaticResolver::new();
        resolver_alpha.insert(id_beta.verifying_key());
        let mut resolver_beta = StaticResolver::new();
        resolver_beta.insert(id_alpha.verifying_key());

        let dial_verifier = Arc::new(PinnedCertVerifier::expecting(
            resolver_alpha.clone(),
            id_beta.fingerprint(),
        ));
        let accept_verifier_alpha = Arc::new(PinnedCertVerifier::new(resolver_alpha));
        let accept_verifier_beta = Arc::new(PinnedCertVerifier::new(resolver_beta));

        let endpoint_beta = BoweryEndpoint::bind(id_beta.clone(), accept_verifier_beta, loopback())
            .expect("bind beta");
        let endpoint_alpha =
            BoweryEndpoint::bind(id_alpha.clone(), accept_verifier_alpha, loopback())
                .expect("bind alpha");

        let beta_addr = endpoint_beta.local_addr().unwrap();

        // Beta accepts and reads one envelope.
        let endpoint_beta_clone = endpoint_beta.clone();
        let mut resolver_for_verify = StaticResolver::new();
        resolver_for_verify.insert(id_alpha.verifying_key());
        let envelope_verifier = Verifier::new(resolver_for_verify, id_beta.fingerprint());
        let alpha_fp = id_alpha.fingerprint();

        let beta_task = tokio::spawn(async move {
            let conn = endpoint_beta_clone
                .accept()
                .await
                .expect("incoming")
                .expect("connection ok");
            let bytes = conn.recv_envelope().await.expect("recv");
            let opened = envelope_verifier.open(&bytes).expect("verify");
            assert_eq!(opened.sender, alpha_fp);
            opened
        });

        // Alpha dials beta and sends a signed heartbeat.
        let conn = endpoint_alpha
            .dial(dial_verifier, beta_addr)
            .await
            .expect("dial");

        let sealer = Sealer::new(id_alpha.clone());
        let bytes = sealer.seal_for(&id_beta.fingerprint(), &WhisperPayload::heartbeat("0.0.1"));
        conn.send_envelope(&bytes).await.expect("send");

        let opened = tokio::time::timeout(Duration::from_secs(5), beta_task)
            .await
            .expect("beta_task timeout")
            .expect("beta_task panic");

        match opened.payload.body {
            Some(bowery_proto::Body::Heartbeat(hb)) => {
                assert_eq!(hb.agent_version, "0.0.1");
            }
            other => panic!("unexpected body: {other:?}"),
        }

        endpoint_alpha.close().await;
        endpoint_beta.close().await;
    }

    #[tokio::test]
    #[allow(clippy::similar_names)]
    async fn dial_to_unpinned_peer_fails() {
        let id_alpha = Arc::new(Identity::generate());
        let id_beta = Arc::new(Identity::generate());
        let id_unrelated = Identity::generate();

        // Alpha pins an unrelated key; beta's cert won't match.
        let mut resolver_alpha = StaticResolver::new();
        resolver_alpha.insert(id_unrelated.verifying_key());

        let mut resolver_beta = StaticResolver::new();
        resolver_beta.insert(id_alpha.verifying_key());

        let dial_verifier = Arc::new(PinnedCertVerifier::new(resolver_alpha.clone()));
        let accept_verifier_alpha = Arc::new(PinnedCertVerifier::new(resolver_alpha));
        let accept_verifier_beta = Arc::new(PinnedCertVerifier::new(resolver_beta));

        let endpoint_beta =
            BoweryEndpoint::bind(id_beta, accept_verifier_beta, loopback()).unwrap();
        let endpoint_alpha =
            BoweryEndpoint::bind(id_alpha, accept_verifier_alpha, loopback()).unwrap();

        // Spawn an accept task so the QUIC handshake progresses to the
        // cert-verification stage where it must fail.
        let endpoint_beta_clone = endpoint_beta.clone();
        let _beta_task = tokio::spawn(async move {
            if let Some(incoming) = endpoint_beta_clone.accept().await {
                let _ = incoming;
            }
        });

        let result = endpoint_alpha
            .dial(dial_verifier, endpoint_beta.local_addr().unwrap())
            .await;
        assert!(
            result.is_err(),
            "dial should fail when server cert is unpinned: {result:?}"
        );

        endpoint_alpha.close().await;
        endpoint_beta.close().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn edge_client_only_dials_dropbox_server_delivers_uni_and_cannot_open_bidi_or_reverse_uni()
     {
        use crate::mesh_trust::RevocationStore;
        use crate::tls::DropboxClientCertVerifier;
        use bowery_proto::{GrantRole, MembershipGrant};
        use prost::Message as _;

        let operator = Identity::generate();
        let dropbox_id = Arc::new(Identity::generate());
        let edge_id = Arc::new(Identity::generate());

        let mut operators = StaticResolver::new();
        operators.insert(operator.verifying_key());
        let control = StaticResolver::new();
        let revocations = Arc::new(RevocationStore::in_memory());

        let dropbox_verifier = Arc::new(DropboxClientCertVerifier::new(
            control,
            operators,
            revocations,
            "prod",
        ));
        let dropbox_ep = BoweryEndpoint::bind_with_options(
            dropbox_id.clone(),
            dropbox_verifier,
            loopback(),
            TransportOptions::dropbox_server(),
        )
        .expect("bind dropbox");
        let dropbox_addr = dropbox_ep.local_addr().unwrap();

        // Mint an EdgeIngress grant and bind a client-only endpoint with
        // allow_reverse_uni = false (0 inbound streams permitted).
        let grant_input = MembershipGrant::signing_input_with_role(
            edge_id.fingerprint().as_bytes(),
            "prod",
            1_700_000_000_000,
            0,
            operator.fingerprint().as_bytes(),
            GrantRole::EdgeIngress,
        );
        let grant = MembershipGrant {
            agent_fp: edge_id.fingerprint().as_bytes().to_vec(),
            cluster_id: "prod".into(),
            issued_unix_ms: 1_700_000_000_000,
            expires_unix_ms: 0,
            operator_fp: operator.fingerprint().as_bytes().to_vec(),
            sig: operator.sign(&grant_input).to_vec(),
            role: GrantRole::EdgeIngress as i32,
        };
        let mut edge_opts = TransportOptions::edge_client(false, grant.encode_to_vec());
        edge_opts.sni = "telemetry.example.com".into();

        let edge_ep = BoweryEndpoint::bind_client_only(edge_id.clone(), loopback(), edge_opts)
            .expect("bind client-only edge");

        let mut dropbox_pin = StaticResolver::new();
        dropbox_pin.insert(dropbox_id.verifying_key());
        let dial_verifier = Arc::new(PinnedCertVerifier::expecting(
            dropbox_pin,
            dropbox_id.fingerprint(),
        ));

        let expected_edge_fp = edge_id.fingerprint();
        let dropbox_ep_clone = dropbox_ep.clone();
        let server_task = tokio::spawn(async move {
            let conn = dropbox_ep_clone
                .accept()
                .await
                .expect("incoming")
                .expect("handshake ok");
            let (peer_fp, peer_vk) = conn.peer_verifying_key().expect("peer identity");
            assert_eq!(peer_fp, expected_edge_fp);

            let mut dynamic_resolver = StaticResolver::new();
            dynamic_resolver.insert(peer_vk);
            let verifier = Verifier::new(dynamic_resolver, dropbox_ep_clone.fingerprint());
            let raw = conn.recv_envelope().await.expect("recv uni");
            let opened = verifier.open(&raw).expect("verify envelope");
            assert_eq!(opened.sender, expected_edge_fp);

            // Dropbox attempting to open a reverse uni stream to an edge node
            // with allow_reverse_uni = false must block on withheld stream credit.
            let rev = tokio::time::timeout(
                Duration::from_millis(75),
                conn.send_envelope(b"reverse-blocked"),
            )
            .await;
            assert!(
                rev.is_err(),
                "edge node with 0 uni stream credit must not accept reverse uni streams: {rev:?}"
            );
            // Return `conn` so the server half stays open while the client
            // verifies outbound bidirectional stream blocking below.
            conn
        });

        let conn = edge_ep
            .dial(dial_verifier, dropbox_addr)
            .await
            .expect("edge dial");
        let sealer = Sealer::new(edge_id.clone());
        let msg = sealer.seal_for(
            &dropbox_id.fingerprint(),
            &WhisperPayload::heartbeat("edge"),
        );
        conn.send_envelope(&msg).await.expect("send uni");

        let server_conn = tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server_task timeout")
            .expect("server_task join");

        // Attempting to open a bidirectional request stream from the edge node
        // while `server_conn` is open must block on 0 bidi stream credit.
        let bidi_attempt =
            tokio::time::timeout(Duration::from_millis(75), conn.request(&msg)).await;
        assert!(
            bidi_attempt.is_err(),
            "dropbox with 0 bidi stream credit must block edge bidi queries: {bidi_attempt:?}"
        );

        drop(server_conn);
        edge_ep.close().await;
        dropbox_ep.close().await;
    }
}
