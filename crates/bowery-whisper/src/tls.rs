//! TLS layer for the whispering protocol.
//!
//! Bowery uses RFC-7250-style raw-public-key authentication, expressed as
//! self-signed X.509 certificates whose Subject Public Key Info is the
//! agent's Ed25519 verifying key. There is no PKI: peers authenticate each
//! other by SHA-256(pubkey) — the same [`Fingerprint`] used in envelope
//! signatures — looked up against a [`FingerprintResolver`].
//!
//! This module covers:
//! - [`build_self_signed_cert`]: derive a `(cert, key)` pair from an
//!   [`Identity`].
//! - [`extract_pubkey_fingerprint`]: hash a leaf certificate's Ed25519
//!   public key.
//! - [`PinnedCertVerifier`]: a rustls verifier that implements both
//!   `ServerCertVerifier` and `ClientCertVerifier` using fingerprint
//!   pinning instead of chain validation.

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use bowery_crypto::{Fingerprint, Identity};
use bowery_proto::{GrantRole, MembershipGrant};
use ed25519_dalek::VerifyingKey;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use prost::Message as _;
use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair, PKCS_ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    DigitallySignedStruct, DistinguishedName as RustlsDn, Error as RustlsError, SignatureScheme,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

use crate::envelope::FingerprintResolver;
use crate::mesh_trust::{RevocationStore, verify_grant_for_role};

/// DER encoding of the ed25519 OID (`1.3.101.112`).
const ED25519_OID: &[u8] = &[0x2B, 0x65, 0x70];
const ED25519_PUBKEY_LEN: usize = 32;
const CERT_VALIDITY_DAYS: i64 = 365 * 100;

/// Private X.509 non-critical extension OID carrying a prost-encoded
/// [`MembershipGrant`] on edge client certificates so `bowery-dropbox` can
/// enforce operator-signed `EdgeIngress` admission during the TLS 1.3
/// handshake itself.
pub const GRANT_CERT_EXTENSION_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 59999, 1, 1];

#[derive(Debug, Error)]
pub enum Error {
    #[error("failed to encode identity to PKCS8: {0}")]
    Pkcs8(String),

    #[error("rcgen error: {0}")]
    Rcgen(String),

    #[error("unsupported certificate algorithm; expected ed25519")]
    UnsupportedAlgorithm,

    #[error("certificate parse failed: {0}")]
    CertParse(String),

    #[error("ed25519 public key has unexpected length: {0}")]
    BadKeyLength(usize),

    #[error("ed25519 public key point is invalid")]
    InvalidPublicKey,

    #[error("embedded membership grant failed to decode: {0}")]
    GrantDecode(String),
}

// ---------------------------------------------------------------------------
// Cert generation
// ---------------------------------------------------------------------------

/// A self-signed certificate paired with its private key, ready to feed into
/// rustls.
#[derive(Debug)]
pub struct TlsMaterial {
    pub cert: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
}

impl TlsMaterial {
    /// SHA-256 fingerprint of the certificate's Ed25519 public key.
    pub fn fingerprint(&self) -> Result<Fingerprint, Error> {
        extract_pubkey_fingerprint(&self.cert)
    }
}

/// Build a self-signed X.509 certificate from the agent's identity.
///
/// The certificate's Subject Public Key is the identity's Ed25519 verifying
/// key. SHA-256 of that pubkey is the same [`Fingerprint`] used elsewhere in
/// the protocol, so a single pinning store covers both envelope signatures
/// and TLS handshakes.
pub fn build_self_signed_cert(identity: &Identity) -> Result<TlsMaterial, Error> {
    build_self_signed_cert_with_grant(identity, None)
}

/// Build a self-signed X.509 certificate optionally embedding a prost-encoded
/// [`MembershipGrant`] in [`GRANT_CERT_EXTENSION_OID`].
pub fn build_self_signed_cert_with_grant(
    identity: &Identity,
    grant_bytes: Option<&[u8]>,
) -> Result<TlsMaterial, Error> {
    let pkcs8_doc = identity
        .signing_key()
        .to_pkcs8_der()
        .map_err(|e| Error::Pkcs8(e.to_string()))?;
    let pkcs8_bytes = pkcs8_doc.as_bytes();

    let pkcs8_der = PrivatePkcs8KeyDer::from(pkcs8_bytes.to_vec());
    let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8_der, &PKCS_ED25519)
        .map_err(|e| Error::Rcgen(e.to_string()))?;

    let mut params = CertificateParams::new(vec!["bowery.local".to_string()])
        .map_err(|e| Error::Rcgen(e.to_string()))?;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "bowery");
    params.distinguished_name = name;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(CERT_VALIDITY_DAYS);
    if let Some(raw_grant) = grant_bytes {
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                GRANT_CERT_EXTENSION_OID,
                raw_grant.to_vec(),
            ));
    }

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| Error::Rcgen(e.to_string()))?;

    Ok(TlsMaterial {
        cert: cert.der().clone(),
        key: PrivateKeyDer::Pkcs8(pkcs8_der),
    })
}

// ---------------------------------------------------------------------------
// Pubkey & grant extraction
// ---------------------------------------------------------------------------

/// Extract the Ed25519 verifying key and its SHA-256 fingerprint from a leaf
/// certificate.
pub fn extract_verifying_key(
    cert: &CertificateDer<'_>,
) -> Result<(Fingerprint, VerifyingKey), Error> {
    let (_, parsed) =
        X509Certificate::from_der(cert.as_ref()).map_err(|e| Error::CertParse(e.to_string()))?;
    let spki = &parsed.tbs_certificate.subject_pki;
    let alg = spki.algorithm.algorithm.as_bytes();
    if alg != ED25519_OID {
        return Err(Error::UnsupportedAlgorithm);
    }
    let pubkey = spki.subject_public_key.data.as_ref();
    let arr: [u8; ED25519_PUBKEY_LEN] = pubkey
        .try_into()
        .map_err(|_| Error::BadKeyLength(pubkey.len()))?;
    let vk = VerifyingKey::from_bytes(&arr).map_err(|_| Error::InvalidPublicKey)?;
    let mut hasher = Sha256::new();
    hasher.update(arr);
    let mut fp_bytes = [0u8; 32];
    fp_bytes.copy_from_slice(&hasher.finalize());
    Ok((Fingerprint::from_bytes(fp_bytes), vk))
}

/// Extract the Ed25519 public key from a leaf certificate and return its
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

/// rustls verifier shared by both ends of a Bowery handshake.
///
/// Pins by SHA-256(Ed25519 pubkey) and resolves through the caller's
/// [`FingerprintResolver`]. When `expected` is set, the resolved fingerprint
/// must additionally equal that value (used by clients dialing a specific
/// known peer).
pub struct PinnedCertVerifier<R> {
    resolver: R,
    expected: Option<Fingerprint>,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl<R> std::fmt::Debug for PinnedCertVerifier<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedCertVerifier")
            .field("expected", &self.expected)
            .finish_non_exhaustive()
    }
}

/// `ring`-backed `rustls` crypto provider.
///
/// Bowery deliberately selects `ring` rather than `aws-lc-rs` so static
/// `aarch64-unknown-linux-musl` builds stay free of a C/CMake TLS
/// dependency (`Cargo.toml`).
#[allow(deprecated)]
pub(crate) fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

impl<R> PinnedCertVerifier<R> {
    pub fn new(resolver: R) -> Self {
        Self {
            resolver,
            expected: None,
            supported_algs: ring_crypto_provider().signature_verification_algorithms,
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
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algs)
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
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algs)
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
/// Admits two disjoint classes of callers during the TLS 1.3 handshake:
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

impl<C, O> std::fmt::Debug for DropboxClientCertVerifier<C, O> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
            supported_algs: ring_crypto_provider().signature_verification_algorithms,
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
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algs)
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
    use rustls::pki_types::ServerName;

    fn make_cert(identity: &Identity) -> TlsMaterial {
        build_self_signed_cert(identity).expect("self-signed cert")
    }

    #[test]
    fn cert_fingerprint_matches_identity_fingerprint() {
        let id = Identity::generate();
        let mat = make_cert(&id);
        assert_eq!(mat.fingerprint().unwrap(), id.fingerprint());
    }

    #[test]
    fn extract_pubkey_fingerprint_matches() {
        let id = Identity::generate();
        let mat = make_cert(&id);
        let fp = extract_pubkey_fingerprint(&mat.cert).unwrap();
        assert_eq!(fp, id.fingerprint());
    }

    #[test]
    fn server_verifier_accepts_pinned_cert() {
        let id = Identity::generate();
        let mat = make_cert(&id);
        let mut resolver = StaticResolver::new();
        resolver.insert(id.verifying_key());
        let verifier = PinnedCertVerifier::new(resolver);

        let server_name = ServerName::try_from("bowery.local").unwrap();
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1));
        verifier
            .verify_server_cert(&mat.cert, &[], &server_name, &[], now)
            .expect("pinned cert should verify");
    }

    #[test]
    fn server_verifier_rejects_unpinned_cert() {
        let id = Identity::generate();
        let mat = make_cert(&id);
        let resolver = StaticResolver::new(); // no pins
        let verifier = PinnedCertVerifier::new(resolver);

        let server_name = ServerName::try_from("bowery.local").unwrap();
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1));
        let err = verifier
            .verify_server_cert(&mat.cert, &[], &server_name, &[], now)
            .unwrap_err();
        assert!(format!("{err}").contains("not pinned"));
    }

    #[test]
    fn server_verifier_rejects_when_expected_fingerprint_mismatches() {
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let mat = make_cert(&id_a);
        let mut resolver = StaticResolver::new();
        resolver.insert(id_a.verifying_key());
        let verifier = PinnedCertVerifier::expecting(resolver, id_b.fingerprint());

        let server_name = ServerName::try_from("bowery.local").unwrap();
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1));
        let err = verifier
            .verify_server_cert(&mat.cert, &[], &server_name, &[], now)
            .unwrap_err();
        assert!(format!("{err}").contains("does not match expected"));
    }

    #[test]
    fn client_verifier_accepts_pinned_cert() {
        let id = Identity::generate();
        let mat = make_cert(&id);
        let mut resolver = StaticResolver::new();
        resolver.insert(id.verifying_key());
        let verifier: PinnedCertVerifier<_> = PinnedCertVerifier::new(resolver);

        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1));
        ClientCertVerifier::verify_client_cert(&verifier, &mat.cert, &[], now)
            .expect("pinned client cert should verify");
    }

    #[test]
    fn rejects_non_ed25519_cert() {
        // Build an RSA-style cert via rcgen and confirm we reject it.
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["other".to_string()]).unwrap();
        let mut name = rcgen::DistinguishedName::new();
        name.push(rcgen::DnType::CommonName, "other");
        params.distinguished_name = name;
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().clone();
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
            .verify_client_cert(&bridge_cert.cert, &[], now)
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
            sig: operator.sign(&edge_input).to_bytes().to_vec(),
            role: GrantRole::EdgeIngress as i32,
        };
        let edge_cert =
            build_self_signed_cert_with_grant(&edge_agent, Some(&edge_grant.encode_to_vec()))
                .unwrap();
        assert_eq!(
            extract_membership_grant(&edge_cert.cert).unwrap(),
            Some(edge_grant)
        );
        verifier
            .verify_client_cert(&edge_cert.cert, &[], now)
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
            sig: operator.sign(&mesh_input).to_bytes().to_vec(),
            role: GrantRole::MeshPeer as i32,
        };
        let mesh_cert =
            build_self_signed_cert_with_grant(&mesh_agent, Some(&mesh_grant.encode_to_vec()))
                .unwrap();
        assert!(
            verifier
                .verify_client_cert(&mesh_cert.cert, &[], now)
                .is_err()
        );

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
            sig: operator.sign(&rev_input).to_bytes().to_vec(),
        };
        revocations.insert(edge_agent.fingerprint(), &rev).unwrap();
        assert!(
            verifier
                .verify_client_cert(&edge_cert.cert, &[], now)
                .is_err()
        );
    }
}
