//! Post-quantum TLS 1.3 layer for the whispering protocol.
//!
//! Bowery uses RFC-7250-style raw-public-key authentication, expressed as
//! self-signed X.509 v3 certificates (RFC 5280 / RFC 9881) whose Subject Public
//! Key Info carries the principal's 1,952-byte NIST FIPS 204 **ML-DSA-65**
//! verifying key (`id-ml-dsa-65`, OID `2.16.840.1.101.3.4.3.18`). There is no
//! external CA hierarchy on the mesh: peers authenticate each other by
//! `SHA-256(pubkey)` — the same [`Fingerprint`] used in envelope signatures —
//! looked up against a [`FingerprintResolver`].
//!
//! Transport cryptography invariants enforced by [`pq_crypto_provider`]:
//! - **Protocol version**: TLS 1.3 exclusively (TLS 1.2 is never offered or
//!   accepted).
//! - **Key exchange**: NIST FIPS 203 **ML-KEM-768** (`NamedGroup::MLKEM768`,
//!   `0x0201`) exclusively — zero classical ECDHE/FFDHE groups.
//! - **Handshake authentication**: NIST FIPS 204 **ML-DSA-65**
//!   (`SignatureScheme::ML_DSA_65`, `0x0905`) exclusively, signing directly
//!   through `Arc<Identity>` without copying private key bytes out of
//!   [`Identity`].
//! - **Traffic encryption**: 256-bit AEAD cipher suites exclusively
//!   (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`), providing
//!   128-bit post-quantum symmetric security against Grover's algorithm
//!   (`TLS13_AES_128_GCM_SHA256` is excluded from TLS negotiation and supplied
//!   solely to Quinn's `with_initial` hook as mandated by RFC 9001 §5.2 for
//!   unencrypted QUIC v1 Initial packet header obfuscation).

use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

use bowery_crypto::kem::{
    ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN, MlKem768Ephemeral, ml_kem_768_encapsulate,
};
use bowery_crypto::{Fingerprint, Identity, PUBLIC_KEY_LEN, Signature, VerifyingKey};
use bowery_proto::{GrantRole, MembershipGrant};
use prost::Message as _;
use rand::RngCore as _;
use rand::rngs::OsRng;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
    WebPkiSupportedAlgorithms,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, ServerName,
    SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer, UnixTime, alg_id,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, Signer as TlsSigner, SigningKey as TlsSigningKey};
use rustls::{
    CipherSuiteCommon, DigitallySignedStruct, DistinguishedName as RustlsDn, Error as RustlsError,
    NamedGroup, PeerIncompatible, PeerMisbehaved, ProtocolVersion, SignatureAlgorithm,
    SignatureScheme, SupportedCipherSuite, Tls13CipherSuite,
};
use thiserror::Error;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;
use zeroize::Zeroizing;

use crate::envelope::FingerprintResolver;
use crate::mesh_trust::{RevocationStore, verify_grant_for_role};

/// OID arc sequence for `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`, RFC 9881).
const ML_DSA_65_OID_ARCS: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 18];

/// Inner DER value bytes of `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`).
const ML_DSA_65_OID: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

/// OID arcs for X.509 `commonName` (`2.5.4.3`) and `subjectAltName` (`2.5.29.17`).
const OID_COMMON_NAME: &[u64] = &[2, 5, 4, 3];
const OID_SUBJECT_ALT_NAME: &[u64] = &[2, 5, 29, 17];

const CERT_VALIDITY_DAYS: i64 = 365 * 100;
const X25519_LEN: usize = 32;

/// Private X.509 non-critical extension OID carrying a prost-encoded
/// [`MembershipGrant`] on edge client certificates so `bowery-dropbox` can
/// enforce operator-signed `EdgeIngress` admission during the TLS 1.3
/// handshake itself.
pub const GRANT_CERT_EXTENSION_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 59999, 1, 1];

#[derive(Debug, Error)]
pub enum Error {
    #[error("x509 certificate encoding failed: {0}")]
    Encode(String),

    #[error("unsupported certificate algorithm; expected ml-dsa-65")]
    UnsupportedAlgorithm,

    #[error("certificate parse failed: {0}")]
    CertParse(String),

    #[error("ml-dsa-65 public key has unexpected length: {0}")]
    BadKeyLength(usize),

    #[error("ml-dsa-65 public key is invalid")]
    InvalidPublicKey,

    #[error("embedded membership grant failed to decode: {0}")]
    GrantDecode(String),
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust ASN.1 DER encoder for self-signed ML-DSA-65 X.509 v3 certs
// ---------------------------------------------------------------------------

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(5 + len);
    out.push(tag);
    if len < 0x80 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        #[allow(clippy::cast_possible_truncation)]
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        #[allow(clippy::cast_possible_truncation)]
        {
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
    } else {
        out.push(0x83);
        #[allow(clippy::cast_possible_truncation)]
        {
            out.push((len >> 16) as u8);
            out.push(((len >> 8) & 0xFF) as u8);
            out.push((len & 0xFF) as u8);
        }
    }
    out.extend_from_slice(content);
    out
}

fn der_sequence(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_oid(arcs: &[u64]) -> Vec<u8> {
    assert!(arcs.len() >= 2, "OID requires at least two arcs");
    let mut body = Vec::with_capacity(arcs.len() * 2);
    #[allow(clippy::cast_possible_truncation)]
    body.push((arcs[0] * 40 + arcs[1]) as u8);
    for &arc in &arcs[2..] {
        if arc == 0 {
            body.push(0);
            continue;
        }
        let mut tmp = [0u8; 10];
        let mut n = 0usize;
        let mut val = arc;
        while val > 0 {
            #[allow(clippy::cast_possible_truncation)]
            {
                tmp[n] = (val & 0x7F) as u8;
            }
            val >>= 7;
            n += 1;
        }
        for i in (0..n).rev() {
            let cont = if i > 0 { 0x80 } else { 0x00 };
            body.push(tmp[i] | cont);
        }
    }
    der_tlv(0x06, &body)
}

fn der_bit_string(raw: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + raw.len());
    body.push(0x00); // 0 unused trailing bits
    body.extend_from_slice(raw);
    der_tlv(0x03, &body)
}

/// Encode `OffsetDateTime` per RFC 5280 §4.1.2.5 (`UTCTime` through 2049,
/// `GeneralizedTime` from 2050 onward).
fn der_x509_time(dt: time::OffsetDateTime) -> Vec<u8> {
    let year = dt.year();
    let month = u8::from(dt.month());
    let day = dt.day();
    let hour = dt.hour();
    let minute = dt.minute();
    let second = dt.second();
    if (1950..=2049).contains(&year) {
        let s = format!(
            "{:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z",
            year.rem_euclid(100)
        );
        der_tlv(0x17, s.as_bytes())
    } else {
        let s = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        der_tlv(0x18, s.as_bytes())
    }
}

fn encode_ml_dsa_65_alg_id() -> Vec<u8> {
    let oid = der_oid(ML_DSA_65_OID_ARCS);
    der_sequence(&[&oid])
}

fn encode_ml_dsa_65_spki(pk_bytes: &[u8; PUBLIC_KEY_LEN]) -> Vec<u8> {
    let alg_id = encode_ml_dsa_65_alg_id();
    let pk_bits = der_bit_string(pk_bytes);
    der_sequence(&[&alg_id, &pk_bits])
}

fn encode_common_name_dn(cn: &str) -> Vec<u8> {
    let oid = der_oid(OID_COMMON_NAME);
    let val = der_tlv(0x0C, cn.as_bytes()); // UTF8String
    let atv = der_sequence(&[&oid, &val]);
    let rdn = der_tlv(0x31, &atv); // SET
    der_sequence(&[&rdn])
}

fn encode_extension(oid_arcs: &[u64], extn_value: &[u8]) -> Vec<u8> {
    let oid = der_oid(oid_arcs);
    let octets = der_tlv(0x04, extn_value); // OCTET STRING
    der_sequence(&[&oid, &octets])
}

// ---------------------------------------------------------------------------
// Cert generation & rustls SigningKey
// ---------------------------------------------------------------------------

/// Self-signed ML-DSA-65 X.509 certificate paired with a `rustls`
/// [`CertifiedKey`] backed directly by the principal's [`Identity`].
#[derive(Debug, Clone)]
pub struct TlsMaterial {
    pub cert: CertificateDer<'static>,
    pub certified_key: Arc<CertifiedKey>,
}

impl TlsMaterial {
    /// SHA-256 fingerprint of the certificate's ML-DSA-65 public key.
    pub fn fingerprint(&self) -> Result<Fingerprint, Error> {
        extract_pubkey_fingerprint(&self.cert)
    }
}

/// Build a self-signed ML-DSA-65 X.509 v3 DER certificate from `identity`.
pub fn build_self_signed_cert(identity: &Identity) -> Result<CertificateDer<'static>, Error> {
    build_self_signed_cert_with_grant(identity, None)
}

/// Build a self-signed ML-DSA-65 X.509 v3 DER certificate optionally embedding
/// a prost-encoded [`MembershipGrant`] in [`GRANT_CERT_EXTENSION_OID`].
pub fn build_self_signed_cert_with_grant(
    identity: &Identity,
    grant_bytes: Option<&[u8]>,
) -> Result<CertificateDer<'static>, Error> {
    let version = der_tlv(0xA0, &[0x02, 0x01, 0x02]); // [0] EXPLICIT INTEGER 2 (v3)

    let mut serial_raw = [0u8; 16];
    OsRng.fill_bytes(&mut serial_raw);
    serial_raw[0] = (serial_raw[0] & 0x7F) | 0x40; // positive, fixed 16-byte minimal DER
    let serial = der_tlv(0x02, &serial_raw);

    let sig_alg = encode_ml_dsa_65_alg_id();
    let dn = encode_common_name_dn("bowery");

    let now = time::OffsetDateTime::now_utc();
    let not_before = der_x509_time(now - time::Duration::days(1));
    let not_after = der_x509_time(now + time::Duration::days(CERT_VALIDITY_DAYS));
    let validity = der_sequence(&[&not_before, &not_after]);

    let vk = identity.verifying_key();
    let spki = encode_ml_dsa_65_spki(vk.as_bytes());

    // SubjectAltName: GeneralNames ::= SEQUENCE { dNSName [2] IA5String("bowery.local") }
    let dns_name = der_tlv(0x82, b"bowery.local");
    let san_seq = der_sequence(&[&dns_name]);
    let san_ext = encode_extension(OID_SUBJECT_ALT_NAME, &san_seq);

    let mut ext_list = Vec::with_capacity(san_ext.len() + grant_bytes.map_or(0, |g| g.len() + 32));
    ext_list.extend_from_slice(&san_ext);
    if let Some(raw_grant) = grant_bytes {
        let grant_ext = encode_extension(GRANT_CERT_EXTENSION_OID, raw_grant);
        ext_list.extend_from_slice(&grant_ext);
    }
    let ext_seq = der_tlv(0x30, &ext_list);
    let extensions = der_tlv(0xA3, &ext_seq); // [3] EXPLICIT Extensions

    let tbs_der = der_sequence(&[
        &version,
        &serial,
        &sig_alg,
        &dn,
        &validity,
        &dn,
        &spki,
        &extensions,
    ]);

    let signature = identity.sign(&tbs_der);
    let sig_bits = der_bit_string(signature.as_bytes());
    let cert_der = der_sequence(&[&tbs_der, &sig_alg, &sig_bits]);

    Ok(CertificateDer::from(cert_der))
}

/// Build [`TlsMaterial`] pairing a self-signed ML-DSA-65 certificate with a
/// `rustls` [`CertifiedKey`] backed directly by `identity` (zero extra copies
/// of private key bytes in memory).
pub fn build_tls_material(
    identity: Arc<Identity>,
    grant_bytes: Option<&[u8]>,
) -> Result<TlsMaterial, Error> {
    let cert = build_self_signed_cert_with_grant(&identity, grant_bytes)?;
    let spki_der = encode_ml_dsa_65_spki(identity.verifying_key().as_bytes());
    let signing_key: Arc<dyn TlsSigningKey> = Arc::new(MlDsa65TlsSigningKey { identity, spki_der });
    let certified_key = Arc::new(CertifiedKey::new(vec![cert.clone()], signing_key));
    Ok(TlsMaterial {
        cert,
        certified_key,
    })
}

struct MlDsa65TlsSigningKey {
    identity: Arc<Identity>,
    spki_der: Vec<u8>,
}

impl fmt::Debug for MlDsa65TlsSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65TlsSigningKey")
            .field("fingerprint", &self.identity.fingerprint())
            .finish_non_exhaustive()
    }
}

impl TlsSigningKey for MlDsa65TlsSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn TlsSigner>> {
        if offered.contains(&SignatureScheme::ML_DSA_65) {
            Some(Box::new(MlDsa65TlsSigner {
                identity: self.identity.clone(),
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki_der.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

struct MlDsa65TlsSigner {
    identity: Arc<Identity>,
}

impl fmt::Debug for MlDsa65TlsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65TlsSigner")
            .field("scheme", &SignatureScheme::ML_DSA_65)
            .finish()
    }
}

impl TlsSigner for MlDsa65TlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        Ok(self.identity.sign(message).to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ML_DSA_65
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust post-quantum CryptoProvider (ML-KEM-768 + ML-DSA-65 + 256-bit AEAD)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct MlDsa65VerifyAlg;

impl SignatureVerificationAlgorithm for MlDsa65VerifyAlg {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_65
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_65
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let vk = VerifyingKey::from_bytes(public_key).map_err(|_| InvalidSignature)?;
        let sig = Signature::from_slice(signature).map_err(|_| InvalidSignature)?;
        vk.verify(message, &sig).map_err(|_| InvalidSignature)
    }
}

static ML_DSA_65_VERIFY_ALG: &dyn SignatureVerificationAlgorithm = &MlDsa65VerifyAlg;
static PQ_VERIFY_ALL: &[&dyn SignatureVerificationAlgorithm] = &[ML_DSA_65_VERIFY_ALG];
static PQ_VERIFY_MAPPING: &[(SignatureScheme, &[&dyn SignatureVerificationAlgorithm])] =
    &[(SignatureScheme::ML_DSA_65, &[ML_DSA_65_VERIFY_ALG])];

const PQ_SUPPORTED_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: PQ_VERIFY_ALL,
    mapping: PQ_VERIFY_MAPPING,
};

/// Pure-Rust NIST FIPS 203 **ML-KEM-768** TLS 1.3 key exchange group
/// (`NamedGroup::MLKEM768`, `0x0201`).
#[derive(Debug)]
struct MlKem768KxGroup;

static MLKEM768_KX_GROUP: MlKem768KxGroup = MlKem768KxGroup;

impl SupportedKxGroup for MlKem768KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let eph = MlKem768Ephemeral::generate()
            .map_err(|e| RustlsError::General(format!("ML-KEM-768 keygen: {e}")))?;
        Ok(Box::new(ActiveMlKem768 { eph }))
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, RustlsError> {
        let enc = ml_kem_768_encapsulate(peer_pub_key)
            .map_err(|_| RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        Ok(CompletedKeyExchange {
            group: NamedGroup::MLKEM768,
            pub_key: enc.ciphertext.to_vec(),
            secret: SharedSecret::from(enc.shared_secret.as_slice()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveMlKem768 {
    eph: MlKem768Ephemeral,
}

impl ActiveKeyExchange for ActiveMlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        let ssk = self
            .eph
            .decapsulate(peer_pub_key)
            .map_err(|_| RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        Ok(SharedSecret::from(ssk.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        self.eph.encaps_key_bytes()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }
}

/// IETF `X25519MLKEM768` (`0x11ec`) TLS 1.3 key exchange group exposed **only**
/// in [`external_webpki_pq_crypto_provider`] so outbound CLI connections to
/// third-party Internet HTTPS/SMTP endpoints (`www.virustotal.com`,
/// `smtp.gmail.com`) negotiate post-quantum ML-KEM-768 key exchange even when
/// the remote CDN has not enabled standalone `0x0201` `MLKEM768` yet.
///
/// `hybrid_component()` is deliberately left `None` so `ClientHello` never
/// includes a standalone classical `X25519` share — making downgrade to
/// classical ECDHE impossible.
#[derive(Debug)]
struct X25519MlKem768KxGroup;

static X25519_MLKEM768_KX_GROUP: X25519MlKem768KxGroup = X25519MlKem768KxGroup;

impl SupportedKxGroup for X25519MlKem768KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let pq = MLKEM768_KX_GROUP.start()?;
        let classical = rustls::crypto::ring::kx_group::X25519.start()?;
        let mut combined_pub = Vec::with_capacity(ML_KEM_768_EK_LEN + X25519_LEN);
        combined_pub.extend_from_slice(pq.pub_key());
        combined_pub.extend_from_slice(classical.pub_key());
        Ok(Box::new(ActiveX25519MlKem768 {
            pq,
            classical,
            combined_pub,
        }))
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, RustlsError> {
        if peer_pub_key.len() != ML_KEM_768_EK_LEN + X25519_LEN {
            return Err(RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let (pq_share, cl_share) = peer_pub_key.split_at(ML_KEM_768_EK_LEN);
        let pq = MLKEM768_KX_GROUP.start_and_complete(pq_share)?;
        let cl = rustls::crypto::ring::kx_group::X25519.start_and_complete(cl_share)?;

        let mut combined_pub = Vec::with_capacity(ML_KEM_768_CT_LEN + X25519_LEN);
        combined_pub.extend_from_slice(&pq.pub_key);
        combined_pub.extend_from_slice(&cl.pub_key);

        let mut combined_secret = Zeroizing::new([0u8; 64]);
        combined_secret[..32].copy_from_slice(pq.secret.secret_bytes());
        combined_secret[32..].copy_from_slice(cl.secret.secret_bytes());

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: combined_pub,
            secret: SharedSecret::from(combined_secret.as_slice()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    pq: Box<dyn ActiveKeyExchange>,
    classical: Box<dyn ActiveKeyExchange>,
    combined_pub: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        if peer_pub_key.len() != ML_KEM_768_CT_LEN + X25519_LEN {
            return Err(RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let (pq_share, cl_share) = peer_pub_key.split_at(ML_KEM_768_CT_LEN);
        let pq_secret = self.pq.complete(pq_share)?;
        let cl_secret = self.classical.complete(cl_share)?;

        let mut combined = Zeroizing::new([0u8; 64]);
        combined[..32].copy_from_slice(pq_secret.secret_bytes());
        combined[32..].copy_from_slice(cl_secret.secret_bytes());
        Ok(SharedSecret::from(combined.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

struct QuicInitialSentinelAlgorithm;

static QUIC_INITIAL_SENTINEL_ALG: QuicInitialSentinelAlgorithm = QuicInitialSentinelAlgorithm;

struct DisabledPacketKey;

impl rustls::quic::PacketKey for DisabledPacketKey {
    fn encrypt_in_place(
        &self,
        _packet_number: u64,
        _header: &[u8],
        _payload: &mut [u8],
    ) -> Result<rustls::quic::Tag, RustlsError> {
        Err(RustlsError::EncryptError)
    }

    fn decrypt_in_place<'a>(
        &self,
        _packet_number: u64,
        _header: &[u8],
        _payload: &'a mut [u8],
    ) -> Result<&'a [u8], RustlsError> {
        Err(RustlsError::DecryptError)
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn confidentiality_limit(&self) -> u64 {
        1
    }

    fn integrity_limit(&self) -> u64 {
        1
    }
}

struct DisabledHeaderProtectionKey;

impl rustls::quic::HeaderProtectionKey for DisabledHeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        _sample: &[u8],
        _first: &mut u8,
        _packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        Err(RustlsError::EncryptError)
    }

    fn decrypt_in_place(
        &self,
        _sample: &[u8],
        _first: &mut u8,
        _packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        Err(RustlsError::DecryptError)
    }

    fn sample_len(&self) -> usize {
        16
    }
}

impl rustls::quic::Algorithm for QuicInitialSentinelAlgorithm {
    fn packet_key(
        &self,
        _key: rustls::crypto::cipher::AeadKey,
        _iv: rustls::crypto::cipher::Iv,
    ) -> Box<dyn rustls::quic::PacketKey> {
        Box::new(DisabledPacketKey)
    }

    fn header_protection_key(
        &self,
        _key: rustls::crypto::cipher::AeadKey,
    ) -> Box<dyn rustls::quic::HeaderProtectionKey> {
        Box::new(DisabledHeaderProtectionKey)
    }

    fn aead_key_len(&self) -> usize {
        16
    }
}

/// Non-operational `TLS13_AES_128_GCM_SHA256` sentinel entry required solely by
/// `rustls::quic`'s internal `check_quic()` presence assertion (RFC 9001 §5.2).
///
/// Actual QUIC Initial header protection uses [`quic_initial_suite`] via
/// `QuicServerConfig::with_initial` / `QuicClientConfig::with_initial`, while
/// any attempt by a rogue peer to negotiate 128-bit AES for session traffic
/// hits [`DisabledPacketKey`] and aborts immediately before exchanging data.
fn quic_initial_sentinel_suite() -> SupportedCipherSuite {
    static SENTINEL: OnceLock<&'static Tls13CipherSuite> = OnceLock::new();
    let suite = *SENTINEL.get_or_init(|| {
        let base = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .expect("TLS 1.3 suite");
        Box::leak(Box::new(Tls13CipherSuite {
            common: CipherSuiteCommon {
                suite: base.common.suite,
                hash_provider: base.common.hash_provider,
                confidentiality_limit: base.common.confidentiality_limit,
            },
            hkdf_provider: base.hkdf_provider,
            aead_alg: base.aead_alg,
            quic: Some(&QUIC_INITIAL_SENTINEL_ALG),
        }))
    });
    SupportedCipherSuite::Tls13(suite)
}

/// Strict post-quantum `rustls` [`CryptoProvider`] for all Bowery QUIC
/// endpoints:
/// - TLS 1.3 256-bit AEAD suites (`AES-256-GCM-SHA384`,
///   `CHACHA20-POLY1305-SHA256`) for all handshake and 1-RTT session traffic;
///   128-bit AES traffic keys are disabled by `DisabledPacketKey`.
/// - Pure FIPS 203 `ML-KEM-768` key exchange only.
/// - Pure FIPS 204 `ML-DSA-65` handshake signature verification only.
#[allow(deprecated)]
// `ring::default_provider` is used solely for `SystemRandom` + 256-bit AEAD; PQ KX and signatures replace its classical algorithms.
#[must_use]
pub fn pq_crypto_provider() -> CryptoProvider {
    let base = rustls::crypto::ring::default_provider();
    CryptoProvider {
        cipher_suites: vec![
            rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            quic_initial_sentinel_suite(),
        ],
        kx_groups: vec![&MLKEM768_KX_GROUP],
        signature_verification_algorithms: PQ_SUPPORTED_ALGS,
        secure_random: base.secure_random,
        key_provider: base.key_provider,
    }
}

/// Post-quantum `rustls` [`CryptoProvider`] for outbound CLI connections to
/// external `WebPKI` Internet services (`bowery vt` HTTPS, `bowery notify` SMTP
/// TLS):
/// - TLS 1.3 256-bit AEAD cipher suites only (`AES-256-GCM-SHA384`,
///   `CHACHA20-POLY1305-SHA256`; no AES-128, no TLS 1.2).
/// - Post-quantum key exchange groups only (`MLKEM768` and `X25519MLKEM768`,
///   with zero classical-only ECDHE fallback).
/// - `WebPKI` root CA signature verification augmented with `ML-DSA-65`.
#[allow(deprecated)]
// `ring::default_provider` supplies `SystemRandom` + 256-bit AEAD; `kx_groups` are replaced with PQ `MLKEM768` + `X25519MLKEM768`.
#[must_use]
pub fn external_webpki_pq_crypto_provider() -> CryptoProvider {
    let base = rustls::crypto::ring::default_provider();
    CryptoProvider {
        cipher_suites: vec![
            rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![&MLKEM768_KX_GROUP, &X25519_MLKEM768_KX_GROUP],
        signature_verification_algorithms: base.signature_verification_algorithms,
        secure_random: base.secure_random,
        key_provider: base.key_provider,
    }
}

/// Idempotently install [`external_webpki_pq_crypto_provider`] as the
/// process-wide `rustls` default provider so `reqwest` and `lettre` negotiate
/// post-quantum TLS 1.3 key exchange and 256-bit AEAD ciphers.
pub fn install_external_pq_provider() {
    let _ = CryptoProvider::install_default(external_webpki_pq_crypto_provider());
}

/// RFC 9001 §5.2 QUIC v1 Initial-packet header obfuscation suite, passed
/// exclusively to `QuicServerConfig::with_initial` /
/// `QuicClientConfig::with_initial` so `TLS13_AES_128_GCM_SHA256` is never
/// offered as a negotiable TLS traffic cipher suite.
#[must_use]
pub(crate) fn quic_initial_suite() -> rustls::quic::Suite {
    rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .expect("TLS 1.3 suite")
        .quic_suite()
        .expect("QUIC initial suite")
}

// ---------------------------------------------------------------------------
// Pubkey & grant extraction
// ---------------------------------------------------------------------------

/// Extract the ML-DSA-65 verifying key and its SHA-256 fingerprint from a leaf
/// certificate.
pub fn extract_verifying_key(
    cert: &CertificateDer<'_>,
) -> Result<(Fingerprint, VerifyingKey), Error> {
    let (_, parsed) =
        X509Certificate::from_der(cert.as_ref()).map_err(|e| Error::CertParse(e.to_string()))?;
    let spki = &parsed.tbs_certificate.subject_pki;
    let alg = spki.algorithm.algorithm.as_bytes();
    if alg != ML_DSA_65_OID {
        return Err(Error::UnsupportedAlgorithm);
    }
    let pubkey = spki.subject_public_key.data.as_ref();
    if pubkey.len() != PUBLIC_KEY_LEN {
        return Err(Error::BadKeyLength(pubkey.len()));
    }
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| Error::InvalidPublicKey)?;
    Ok((vk.fingerprint(), vk))
}

/// Extract the ML-DSA-65 public key from a leaf certificate and return its
/// SHA-256 fingerprint.
pub fn extract_pubkey_fingerprint(cert: &CertificateDer<'_>) -> Result<Fingerprint, Error> {
    extract_verifying_key(cert).map(|(fp, _)| fp)
}

/// Extract an embedded [`MembershipGrant`] from [`GRANT_CERT_EXTENSION_OID`],
/// if present on `cert`.
pub fn extract_membership_grant(
    cert: &CertificateDer<'_>,
) -> Result<Option<MembershipGrant>, Error> {
    let (_, parsed) =
        X509Certificate::from_der(cert.as_ref()).map_err(|e| Error::CertParse(e.to_string()))?;
    for ext in parsed.tbs_certificate.extensions() {
        let matches_oid = ext
            .oid
            .iter()
            .is_some_and(|it| it.eq(GRANT_CERT_EXTENSION_OID.iter().copied()));
        if matches_oid {
            let grant = MembershipGrant::decode(ext.value)
                .map_err(|e| Error::GrantDecode(e.to_string()))?;
            return Ok(Some(grant));
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Verifier
// ---------------------------------------------------------------------------

/// `rustls` verifier shared by both ends of a Bowery handshake.
///
/// Pins by `SHA-256(ML-DSA-65 pubkey)` and resolves through the caller's
/// [`FingerprintResolver`]. When `expected` is set, the resolved fingerprint
/// must additionally equal that value (used by clients dialing a specific
/// known peer).
pub struct PinnedCertVerifier<R> {
    resolver: R,
    expected: Option<Fingerprint>,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl<R> fmt::Debug for PinnedCertVerifier<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedCertVerifier")
            .field("expected", &self.expected)
            .finish_non_exhaustive()
    }
}

impl<R> PinnedCertVerifier<R> {
    pub fn new(resolver: R) -> Self {
        Self {
            resolver,
            expected: None,
            supported_algs: PQ_SUPPORTED_ALGS,
        }
    }

    pub fn expecting(resolver: R, expected: Fingerprint) -> Self {
        Self {
            expected: Some(expected),
            ..Self::new(resolver)
        }
    }
}

impl<R: FingerprintResolver> PinnedCertVerifier<R> {
    fn check(&self, end_entity: &CertificateDer<'_>) -> Result<(), RustlsError> {
        let fp = extract_pubkey_fingerprint(end_entity)
            .map_err(|e| RustlsError::General(format!("bowery cert: {e}")))?;
        if let Some(expected) = self.expected
            && fp != expected
        {
            return Err(RustlsError::General(format!(
                "peer fingerprint {fp} does not match expected {expected}"
            )));
        }
        if self.resolver.resolve(&fp).is_none() {
            return Err(RustlsError::General(format!(
                "peer fingerprint {fp} is not pinned"
            )));
        }
        Ok(())
    }
}

impl<R: FingerprintResolver + 'static> ServerCertVerifier for PinnedCertVerifier<R> {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

impl<R: FingerprintResolver + 'static> ClientCertVerifier for PinnedCertVerifier<R> {
    fn root_hint_subjects(&self) -> &[RustlsDn] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        self.check(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

/// Server-side client-certificate verifier for `bowery-dropbox`.
///
/// Admits two disjoint classes of callers during the post-quantum TLS 1.3
/// handshake:
/// 1. **Trusted control peers** (bridges and operators) pinned in `control`.
/// 2. **Edge ingress hosts** carrying an operator-signed [`MembershipGrant`]
///    with [`GrantRole::EdgeIngress`] embedded in [`GRANT_CERT_EXTENSION_OID`].
///
/// Any identity present in `revocations` is unconditionally refused at the TLS
/// handshake before a QUIC connection can be established.
pub struct DropboxClientCertVerifier<C, O> {
    control: C,
    operators: O,
    revocations: Arc<RevocationStore>,
    cluster_id: String,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl<C, O> fmt::Debug for DropboxClientCertVerifier<C, O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DropboxClientCertVerifier")
            .field("cluster_id", &self.cluster_id)
            .finish_non_exhaustive()
    }
}

impl<C, O> DropboxClientCertVerifier<C, O> {
    pub fn new(
        control: C,
        operators: O,
        revocations: Arc<RevocationStore>,
        cluster_id: impl Into<String>,
    ) -> Self {
        Self {
            control,
            operators,
            revocations,
            cluster_id: cluster_id.into(),
            supported_algs: PQ_SUPPORTED_ALGS,
        }
    }
}

impl<C, O> DropboxClientCertVerifier<C, O>
where
    C: FingerprintResolver,
    O: FingerprintResolver,
{
    fn check(&self, end_entity: &CertificateDer<'_>, now: UnixTime) -> Result<(), RustlsError> {
        let (fp, _vk) = extract_verifying_key(end_entity)
            .map_err(|e| RustlsError::General(format!("bowery cert: {e}")))?;
        if self.revocations.is_revoked(&fp) {
            return Err(RustlsError::General(format!(
                "peer fingerprint {fp} is revoked"
            )));
        }
        if self.control.resolve(&fp).is_some() {
            return Ok(());
        }
        let grant = extract_membership_grant(end_entity)
            .map_err(|e| RustlsError::General(format!("bowery cert grant: {e}")))?
            .ok_or_else(|| {
                RustlsError::General(format!(
                    "peer fingerprint {fp} is neither pinned control nor carries an EdgeIngress grant"
                ))
            })?;
        let sys_now = UNIX_EPOCH + Duration::from_secs(now.as_secs());
        verify_grant_for_role(
            &grant,
            &fp,
            &self.cluster_id,
            &|op_fp| self.operators.resolve(op_fp),
            sys_now,
            GrantRole::EdgeIngress,
        )
        .map_err(|e| RustlsError::General(format!("edge grant rejected for {fp}: {e}")))
    }
}

impl<C, O> ClientCertVerifier for DropboxClientCertVerifier<C, O>
where
    C: FingerprintResolver + 'static,
    O: FingerprintResolver + 'static,
{
    fn root_hint_subjects(&self) -> &[RustlsDn] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        self.check(end_entity, now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::StaticResolver;
    use rustls::CipherSuite;
    use rustls::pki_types::ServerName;

    #[test]
    fn cert_fingerprint_matches_identity_fingerprint() {
        let id = Arc::new(Identity::generate());
        let mat = build_tls_material(id.clone(), None).expect("tls material");
        assert_eq!(mat.fingerprint().unwrap(), id.fingerprint());
    }

    #[test]
    fn self_signed_ml_dsa_65_cert_verifies_spki_and_signature_alg() {
        let id = Identity::generate();
        let cert = build_self_signed_cert(&id).unwrap();
        let (_, parsed) = X509Certificate::from_der(cert.as_ref()).unwrap();
        let spki_pk = parsed
            .tbs_certificate
            .subject_pki
            .subject_public_key
            .data
            .as_ref();
        let tbs_raw = parsed.tbs_certificate.as_ref();
        let cert_sig = parsed.signature_value.data.as_ref();

        ML_DSA_65_VERIFY_ALG
            .verify_signature(spki_pk, tbs_raw, cert_sig)
            .expect("self-signed X.509 tbsCertificate ML-DSA-65 signature must verify");
    }

    #[test]
    fn pq_provider_enforces_mlkem768_mldsa65_and_256bit_ciphers_only() {
        let provider = pq_crypto_provider();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::MLKEM768);
        assert!(provider.kx_groups[0].name().post_quantum_secure());

        assert_eq!(
            provider
                .signature_verification_algorithms
                .supported_schemes(),
            vec![SignatureScheme::ML_DSA_65]
        );

        assert_eq!(
            provider.cipher_suites[0].suite(),
            CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        assert_eq!(
            provider.cipher_suites[1].suite(),
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        );

        let ext = external_webpki_pq_crypto_provider();
        for group in &ext.kx_groups {
            assert!(group.name().post_quantum_secure());
        }
        for suite in &ext.cipher_suites {
            assert!(matches!(
                suite.suite(),
                CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            ));
        }
    }

    #[test]
    fn extract_pubkey_fingerprint_matches() {
        let id = Identity::generate();
        let cert = build_self_signed_cert(&id).unwrap();
        let fp = extract_pubkey_fingerprint(&cert).unwrap();
        assert_eq!(fp, id.fingerprint());
    }

    #[test]
    fn server_verifier_accepts_pinned_cert() {
        let id = Identity::generate();
        let cert = build_self_signed_cert(&id).unwrap();
        let mut resolver = StaticResolver::new();
        resolver.insert(id.verifying_key());
        let verifier = PinnedCertVerifier::new(resolver);

        let server_name = ServerName::try_from("bowery.local").unwrap();
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1));
        verifier
            .verify_server_cert(&cert, &[], &server_name, &[], now)
            .expect("pinned cert should verify");
    }

    #[test]
    fn server_verifier_rejects_unpinned_cert() {
        let id = Identity::generate();
        let cert = build_self_signed_cert(&id).unwrap();
        let resolver = StaticResolver::new();
        let verifier = PinnedCertVerifier::new(resolver);

        let server_name = ServerName::try_from("bowery.local").unwrap();
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1));
        let err = verifier
            .verify_server_cert(&cert, &[], &server_name, &[], now)
            .unwrap_err();
        assert!(format!("{err}").contains("not pinned"));
    }

    #[test]
    fn server_verifier_rejects_when_expected_fingerprint_mismatches() {
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let cert = build_self_signed_cert(&id_a).unwrap();
        let mut resolver = StaticResolver::new();
        resolver.insert(id_a.verifying_key());
        let verifier = PinnedCertVerifier::expecting(resolver, id_b.fingerprint());

        let server_name = ServerName::try_from("bowery.local").unwrap();
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1));
        let err = verifier
            .verify_server_cert(&cert, &[], &server_name, &[], now)
            .unwrap_err();
        assert!(format!("{err}").contains("does not match expected"));
    }

    #[test]
    fn client_verifier_accepts_pinned_cert() {
        let id = Identity::generate();
        let cert = build_self_signed_cert(&id).unwrap();
        let mut resolver = StaticResolver::new();
        resolver.insert(id.verifying_key());
        let verifier: PinnedCertVerifier<_> = PinnedCertVerifier::new(resolver);

        let now = UnixTime::since_unix_epoch(Duration::from_secs(1));
        ClientCertVerifier::verify_client_cert(&verifier, &cert, &[], now)
            .expect("pinned client cert should verify");
    }

    #[test]
    fn rejects_classical_ed25519_cert() {
        // Synthesize a minimal X.509 v3 DER certificate carrying classical
        // id-Ed25519 OID (1.3.101.112) in its SPKI and confirm we reject it.
        let version = der_tlv(0xA0, &[0x02, 0x01, 0x02]);
        let serial = der_tlv(0x02, &[0x01]);
        let ed_oid = der_oid(&[1, 3, 101, 112]);
        let ed_alg = der_sequence(&[&ed_oid]);
        let dn = encode_common_name_dn("legacy");
        let now = time::OffsetDateTime::now_utc();
        let validity = der_sequence(&[
            &der_x509_time(now - time::Duration::days(1)),
            &der_x509_time(now + time::Duration::days(1)),
        ]);
        let spki = der_sequence(&[&ed_alg, &der_bit_string(&[0u8; 32])]);
        let tbs = der_sequence(&[&version, &serial, &ed_alg, &dn, &validity, &dn, &spki]);
        let cert_der =
            CertificateDer::from(der_sequence(&[&tbs, &ed_alg, &der_bit_string(&[0u8; 64])]));

        let err = extract_pubkey_fingerprint(&cert_der).unwrap_err();
        assert!(matches!(err, Error::UnsupportedAlgorithm));
    }

    #[test]
    fn dropbox_verifier_admits_edge_grant_rejects_mesh_grant_and_honours_revocation() {
        use bowery_proto::Revocation;

        let operator = Identity::generate();
        let bridge = Identity::generate();
        let edge_agent = Identity::generate();
        let mesh_agent = Identity::generate();

        let mut operators = StaticResolver::new();
        operators.insert(operator.verifying_key());
        let mut control = StaticResolver::new();
        control.insert(bridge.verifying_key());
        let revocations = Arc::new(RevocationStore::in_memory());

        let verifier =
            DropboxClientCertVerifier::new(control, operators, revocations.clone(), "prod");
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_700_000_500));

        // 1. Pinned bridge passes with no grant extension.
        let bridge_cert = build_self_signed_cert(&bridge).unwrap();
        verifier
            .verify_client_cert(&bridge_cert, &[], now)
            .expect("pinned bridge must pass");

        // 2. Edge agent with an EdgeIngress grant passes.
        let edge_input = MembershipGrant::signing_input_with_role(
            edge_agent.fingerprint().as_bytes(),
            "prod",
            1_700_000_000_000,
            0,
            operator.fingerprint().as_bytes(),
            GrantRole::EdgeIngress,
        );
        let edge_grant = MembershipGrant {
            agent_fp: edge_agent.fingerprint().as_bytes().to_vec(),
            cluster_id: "prod".into(),
            issued_unix_ms: 1_700_000_000_000,
            expires_unix_ms: 0,
            operator_fp: operator.fingerprint().as_bytes().to_vec(),
            sig: operator.sign(&edge_input).to_vec(),
            role: GrantRole::EdgeIngress as i32,
        };
        let edge_cert =
            build_self_signed_cert_with_grant(&edge_agent, Some(&edge_grant.encode_to_vec()))
                .unwrap();
        assert_eq!(
            extract_membership_grant(&edge_cert).unwrap(),
            Some(edge_grant)
        );
        verifier
            .verify_client_cert(&edge_cert, &[], now)
            .expect("valid EdgeIngress grant must pass");

        // 3. MeshPeer grant is rejected by DropboxClientCertVerifier.
        let mesh_input = MembershipGrant::signing_input(
            mesh_agent.fingerprint().as_bytes(),
            "prod",
            1_700_000_000_000,
            0,
            operator.fingerprint().as_bytes(),
        );
        let mesh_grant = MembershipGrant {
            agent_fp: mesh_agent.fingerprint().as_bytes().to_vec(),
            cluster_id: "prod".into(),
            issued_unix_ms: 1_700_000_000_000,
            expires_unix_ms: 0,
            operator_fp: operator.fingerprint().as_bytes().to_vec(),
            sig: operator.sign(&mesh_input).to_vec(),
            role: GrantRole::MeshPeer as i32,
        };
        let mesh_cert =
            build_self_signed_cert_with_grant(&mesh_agent, Some(&mesh_grant.encode_to_vec()))
                .unwrap();
        assert!(verifier.verify_client_cert(&mesh_cert, &[], now).is_err());

        // 4. Revoking the edge identity immediately blocks handshake admission.
        let rev_input = Revocation::signing_input(
            edge_agent.fingerprint().as_bytes(),
            "prod",
            1_700_000_100_000,
            "decommissioned",
            operator.fingerprint().as_bytes(),
        );
        let rev = Revocation {
            agent_fp: edge_agent.fingerprint().as_bytes().to_vec(),
            cluster_id: "prod".into(),
            issued_unix_ms: 1_700_000_100_000,
            reason: "decommissioned".into(),
            operator_fp: operator.fingerprint().as_bytes().to_vec(),
            sig: operator.sign(&rev_input).to_vec(),
        };
        revocations.insert(edge_agent.fingerprint(), &rev).unwrap();
        assert!(verifier.verify_client_cert(&edge_cert, &[], now).is_err());
    }
}
