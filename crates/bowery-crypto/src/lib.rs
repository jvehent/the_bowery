//! Post-quantum identity keys, signing, and fingerprints for The Bowery.
//!
//! Each agent, broker, and operator owns a NIST FIPS 204 **ML-DSA-65**
//! (Security Category 3) identity keypair. Across the mesh, a key is referred
//! to by its 32-byte SHA-256 [`Fingerprint`] of the 1,952-byte ML-DSA-65
//! verifying (public) key.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroize;

pub mod kem;
pub mod ratchet;
pub mod seal;

pub use seal::{
    ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN, SEAL_ALGORITHM, SEAL_KEY_SEED_LEN, SEALED_BOX_VERSION,
    SealKey, SealPublicKey, SealedBox,
};

/// Required mode for an identity or seal key file.
pub(crate) const KEY_FILE_MODE: u32 = 0o600;

/// Schema version for post-quantum ML-DSA-65 identity files.
/// Version 1 (legacy classical Ed25519) is rejected to prevent downgrade.
pub const CURRENT_IDENTITY_FILE_VERSION: u32 = 2;

/// Canonical algorithm identifier stored in on-disk [`Identity`] TOML files.
pub const IDENTITY_ALGORITHM: &str = "ml-dsa-65";

/// Length in bytes of an ML-DSA-65 key-generation seed (`ξ`, FIPS 204 §6.1).
pub const IDENTITY_SEED_LEN: usize = 32;

/// Encoded byte length of an ML-DSA-65 verifying (public) key (`1,952` bytes).
pub const PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;

/// Encoded byte length of an ML-DSA-65 detached signature (`3,309` bytes).
pub const SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;

#[derive(Debug, Error)]
pub enum Error {
    #[error("io error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("key or envelope material is malformed: {0}")]
    Malformed(String),

    #[error(
        "unsupported key/envelope version {0}; this build supports post-quantum v{CURRENT_IDENTITY_FILE_VERSION}"
    )]
    UnsupportedVersion(u32),

    #[error("key file at {path} has insecure permissions {mode:o}; expected {KEY_FILE_MODE:o}")]
    InsecurePermissions { path: PathBuf, mode: u32 },

    #[error("key file already exists at {0}; refusing to overwrite")]
    AlreadyExists(PathBuf),

    #[error("signature verification failed")]
    BadSignature,

    #[error("payload seal failed: {0}")]
    Seal(String),

    #[error("sealed box authentication or decryption failed")]
    Open,
}

pub type Result<T> = std::result::Result<T, Error>;

// ---------------------------------------------------------------------------
// Fingerprint
// ---------------------------------------------------------------------------

/// SHA-256 fingerprint of an ML-DSA-65 verifying (public) key. 32 bytes.
///
/// Compute the SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Displayed as 64 lowercase hex characters. This is the principal's stable
/// identity across the mesh.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    #[must_use]
    pub fn from_verifying_key(vk: &VerifyingKey) -> Self {
        Self::from_public_key_bytes(vk.as_bytes())
    }

    #[must_use]
    pub fn from_public_key_bytes(pk_bytes: &[u8; PUBLIC_KEY_LEN]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(pk_bytes);
        Self(hasher.finalize().into())
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Parse a 64-character hex fingerprint.
    pub fn from_hex(s: &str) -> Result<Self> {
        let bytes = hex::decode(s)
            .map_err(|e| Error::Malformed(format!("invalid hex fingerprint: {e}")))?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::Malformed(format!("expected 32 bytes, got {}", bytes.len())))?;
        Ok(Self(arr))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self.to_hex())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

// ---------------------------------------------------------------------------
// VerifyingKey & Signature (FIPS 204 ML-DSA-65)
// ---------------------------------------------------------------------------

struct VerifyingKeyInner {
    bytes: [u8; PUBLIC_KEY_LEN],
    parsed: ml_dsa_65::PublicKey,
}

/// NIST FIPS 204 ML-DSA-65 public verifying key (`1,952` encoded bytes).
///
/// Internally reference-counted so passing and storing keys in resolver tables
/// and peer descriptors is `O(1)` without copying 2 KiB buffers on the stack.
#[derive(Clone)]
pub struct VerifyingKey(Arc<VerifyingKeyInner>);

impl VerifyingKey {
    fn from_raw(parsed: ml_dsa_65::PublicKey) -> Self {
        let bytes = parsed.clone().into_bytes();
        Self(Arc::new(VerifyingKeyInner { bytes, parsed }))
    }

    /// Parse and validate a `1,952`-byte ML-DSA-65 public key per FIPS 204 §7.2
    /// (`pkDecode`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| {
            Error::Malformed(format!(
                "expected {PUBLIC_KEY_LEN}-byte ML-DSA-65 public key, got {}",
                bytes.len()
            ))
        })?;
        let parsed = ml_dsa_65::PublicKey::try_from_bytes(arr)
            .map_err(|e| Error::Malformed(format!("invalid ML-DSA-65 public key: {e}")))?;
        Ok(Self(Arc::new(VerifyingKeyInner { bytes: arr, parsed })))
    }

    /// Decode and validate a base64-encoded ML-DSA-65 public key.
    pub fn from_base64(encoded: &str) -> Result<Self> {
        let raw = BASE64
            .decode(encoded.trim().as_bytes())
            .map_err(|e| Error::Malformed(format!("invalid base64 ML-DSA-65 public key: {e}")))?;
        Self::from_bytes(&raw)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0.bytes
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.bytes
    }

    #[must_use]
    pub fn to_base64(&self) -> String {
        BASE64.encode(self.0.bytes)
    }

    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::from_public_key_bytes(&self.0.bytes)
    }

    /// Verify a detached ML-DSA-65 signature with empty FIPS 204 context
    /// (`ctx = b""`).
    ///
    /// Enforces full FIPS 204 Algorithm 3 / Algorithm 27 (`sigDecode` &
    /// `HintBitUnpack`) non-malleability invariants: canonical strictly
    /// ascending hint indices, zeroed spare hint padding, and `||z||_∞ < γ_1 - β`.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<()> {
        if self.0.parsed.verify(msg, sig.as_bytes(), &[]) {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.bytes == other.0.bytes
    }
}

impl Eq for VerifyingKey {}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey({})", self.fingerprint())
    }
}

/// NIST FIPS 204 ML-DSA-65 detached signature (`3,309` bytes), heap-allocated
/// to keep async task stack frames small.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Box<[u8; SIGNATURE_LEN]>);

impl Signature {
    #[must_use]
    pub fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; SIGNATURE_LEN] = bytes.try_into().map_err(|_| {
            Error::Malformed(format!(
                "expected {SIGNATURE_LEN}-byte ML-DSA-65 signature, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self::from_bytes(arr))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        *self.0
    }

    #[must_use]
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature(ml-dsa-65, {}..)", hex::encode(&self.0[..8]))
    }
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

/// An agent's, broker's, or operator's local post-quantum identity: an
/// ML-DSA-65 keypair.
///
/// Private key material is zeroized on drop (`PrivateKey` via `fips204`'s
/// `ZeroizeOnDrop`, and `seed` in `Identity::drop`). Deliberately not `Clone`
/// so there is only one copy of the private key in RAM per process.
pub struct Identity {
    seed: [u8; IDENTITY_SEED_LEN],
    signing_key: Box<ml_dsa_65::PrivateKey>,
    verifying_key: VerifyingKey,
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl Identity {
    /// Generate a fresh ML-DSA-65 keypair using 32 bytes from the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut seed = [0u8; IDENTITY_SEED_LEN];
        OsRng.fill_bytes(&mut seed);
        let id = Self::from_seed(seed);
        seed.zeroize();
        id
    }

    /// Deterministically derive an ML-DSA-65 keypair from a 32-byte FIPS 204
    /// `ξ` seed (`ML-DSA.KeyGen_internal`).
    #[must_use]
    pub fn from_seed(seed: [u8; IDENTITY_SEED_LEN]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        Self {
            seed,
            signing_key: Box::new(sk),
            verifying_key: VerifyingKey::from_raw(pk),
        }
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key.clone()
    }

    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.verifying_key.fingerprint()
    }

    /// Sign `msg` using FIPS 204 §5.2 hedged ML-DSA-65 (`ctx = b""`) with fresh
    /// randomness from `OsRng`.
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> Signature {
        let sig = self
            .signing_key
            .try_sign_with_rng(&mut OsRng, msg, &[])
            .expect("OS CSPRNG available for ML-DSA-65 hedged signing");
        Signature::from_bytes(sig)
    }

    /// Verify a detached ML-DSA-65 signature against a verifying key.
    pub fn verify(vk: &VerifyingKey, msg: &[u8], sig: &Signature) -> Result<()> {
        vk.verify(msg, sig)
    }

    /// Persist to disk as a TOML envelope with mode 0600. Refuses to overwrite
    /// an existing file. Writes are atomic (write-temp + rename).
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if path.exists() {
            return Err(Error::AlreadyExists(path.to_path_buf()));
        }

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| Error::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let private_key_b64 = BASE64.encode(self.seed);
        let envelope = IdentityFile {
            version: CURRENT_IDENTITY_FILE_VERSION,
            algorithm: IDENTITY_ALGORITHM.to_string(),
            created: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .map_err(|e| Error::Malformed(e.to_string()))?,
            fingerprint: self.fingerprint().to_hex(),
            public_key: self.verifying_key.to_base64(),
            private_key: private_key_b64,
        };

        let mut body =
            toml::to_string_pretty(&envelope).map_err(|e| Error::Malformed(e.to_string()))?;
        let header = "# Bowery ML-DSA-65 identity key — KEEP SECRET, mode 0600.\n# Auto-generated; do not edit.\n\n";
        let mut contents = format!("{header}{body}");
        body.zeroize();

        let tmp = tmp_path_for(path);
        let write_res = write_with_mode(&tmp, contents.as_bytes(), KEY_FILE_MODE);
        contents.zeroize();
        write_res?;
        fs::rename(&tmp, path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    }

    /// Load an ML-DSA-65 identity from disk. Refuses to load if file mode is
    /// not 0600, if the version/algorithm is legacy classical, or if the
    /// on-disk public key / fingerprint does not match the seed.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        verify_key_permissions(path)?;

        let mut contents = fs::read_to_string(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let parse_res: std::result::Result<IdentityFile, _> = toml::from_str(&contents);
        contents.zeroize();
        let mut envelope = parse_res.map_err(|e| Error::Malformed(e.to_string()))?;

        if envelope.version != CURRENT_IDENTITY_FILE_VERSION {
            envelope.private_key.zeroize();
            return Err(Error::UnsupportedVersion(envelope.version));
        }
        if envelope.algorithm != IDENTITY_ALGORITHM {
            envelope.private_key.zeroize();
            return Err(Error::Malformed(format!(
                "unsupported identity algorithm: {} (expected {IDENTITY_ALGORITHM})",
                envelope.algorithm
            )));
        }

        let mut decoded = BASE64
            .decode(envelope.private_key.as_bytes())
            .map_err(|e| Error::Malformed(format!("base64 decode failed: {e}")))?;
        envelope.private_key.zeroize();
        if decoded.len() != IDENTITY_SEED_LEN {
            decoded.zeroize();
            return Err(Error::Malformed(format!(
                "expected {IDENTITY_SEED_LEN}-byte ML-DSA-65 private seed, got {}",
                decoded.len()
            )));
        }

        let mut seed = [0u8; IDENTITY_SEED_LEN];
        seed.copy_from_slice(&decoded);
        decoded.zeroize();

        let identity = Self::from_seed(seed);
        seed.zeroize();

        if let Some(stored_pk) = envelope.stored_public_key()
            && identity.verifying_key().to_base64() != stored_pk
        {
            return Err(Error::Malformed(
                "stored public_key does not match ML-DSA-65 seed".into(),
            ));
        }
        if identity.fingerprint().to_hex() != envelope.fingerprint {
            return Err(Error::Malformed(
                "stored fingerprint does not match ML-DSA-65 private key".into(),
            ));
        }
        Ok(identity)
    }

    /// Load if the file exists, otherwise generate a fresh identity, save it,
    /// and return it. The boolean is `true` when a new key was generated.
    pub fn load_or_generate(path: impl AsRef<Path>) -> Result<(Self, bool)> {
        let path = path.as_ref();
        if path.exists() {
            Ok((Self::load(path)?, false))
        } else {
            let id = Self::generate();
            id.save(path)?;
            Ok((id, true))
        }
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("algorithm", &IDENTITY_ALGORITHM)
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// On-disk envelope
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    version: u32,
    algorithm: String,
    created: String,
    fingerprint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    public_key: String,
    private_key: String,
}

// We treat an empty `public_key` as absent only if omitted; on v2 files saved
// by `Identity::save` it is always populated and verified on load.
impl IdentityFile {
    fn stored_public_key(&self) -> Option<&str> {
        (!self.public_key.is_empty()).then_some(self.public_key.as_str())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

pub(crate) fn tmp_path_for(path: &Path) -> PathBuf {
    bowery_platform::tmp_path_for(path)
}

pub(crate) fn verify_key_permissions(path: &Path) -> Result<()> {
    bowery_platform::verify_private_file(path, true).map_err(|err| match err {
        bowery_platform::PrivateFileError::InsecurePermissions { mode, .. } => {
            Error::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            }
        }
        other => Error::Io {
            path: path.to_path_buf(),
            source: other.into_io_error(),
        },
    })
}

pub(crate) fn write_with_mode(path: &Path, bytes: &[u8], _mode: u32) -> Result<()> {
    bowery_platform::write_private_new(path, bytes).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_sha256_of_pubkey() {
        let id = Identity::generate();
        let vk = id.verifying_key();
        let mut hasher = Sha256::new();
        hasher.update(vk.as_bytes());
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(vk.as_bytes().len(), PUBLIC_KEY_LEN);
        assert_eq!(id.fingerprint().as_bytes(), &expected);
    }

    #[test]
    fn fingerprint_hex_roundtrip() {
        let id = Identity::generate();
        let fp = id.fingerprint();
        let parsed = Fingerprint::from_hex(&fp.to_hex()).unwrap();
        assert_eq!(fp, parsed);
    }

    #[test]
    fn sign_and_verify() {
        let id = Identity::generate();
        let msg = b"the bowery is watching (post-quantum)";
        let sig = id.sign(msg);
        assert_eq!(sig.as_bytes().len(), SIGNATURE_LEN);
        Identity::verify(&id.verifying_key(), msg, &sig).unwrap();
    }

    #[test]
    fn verify_rejects_tampered_message_and_malleated_signature() {
        let id = Identity::generate();
        let msg = b"original";
        let sig = id.sign(msg);
        assert!(matches!(
            Identity::verify(&id.verifying_key(), b"tampered", &sig),
            Err(Error::BadSignature)
        ));

        // Flip a bit in the trailing FIPS 204 hint vector (`h` occupies the
        // final omega + k = 55 + 6 = 61 bytes of an ML-DSA-65 signature).
        let mut raw = sig.to_bytes();
        raw[SIGNATURE_LEN - 1] ^= 0x01;
        let malleated = Signature::from_bytes(raw);
        assert!(matches!(
            Identity::verify(&id.verifying_key(), msg, &malleated),
            Err(Error::BadSignature)
        ));
    }

    #[test]
    fn save_then_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");

        let original = Identity::generate();
        original.save(&path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, KEY_FILE_MODE, "key file must be mode 0600");
        }
        verify_key_permissions(&path).unwrap();

        let loaded = Identity::load(&path).unwrap();
        assert_eq!(original.fingerprint(), loaded.fingerprint());
        assert_eq!(original.verifying_key(), loaded.verifying_key());

        let sig = loaded.sign(b"roundtrip-check");
        Identity::verify(&original.verifying_key(), b"roundtrip-check", &sig).unwrap();
    }

    #[test]
    fn load_rejects_legacy_v1_ed25519_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.key");
        let legacy = r#"
version = 1
algorithm = "ed25519"
created = "2026-01-01T00:00:00Z"
fingerprint = "0000000000000000000000000000000000000000000000000000000000000000"
private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
"#;
        write_with_mode(&path, legacy.as_bytes(), KEY_FILE_MODE).unwrap();
        assert!(matches!(
            Identity::load(&path),
            Err(Error::UnsupportedVersion(1))
        ));
    }

    #[test]
    fn save_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");

        Identity::generate().save(&path).unwrap();
        let err = Identity::generate().save(&path).unwrap_err();
        assert!(matches!(err, Error::AlreadyExists(_)));
    }

    #[test]
    fn load_rejects_loose_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        Identity::generate().save(&path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        #[cfg(windows)]
        {
            let sid = bowery_platform::win32::current_user_sid_string().unwrap();
            let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})(A;;FR;;;WD)");
            bowery_platform::win32::apply_sddl_dacl(&path, &sddl).unwrap();
        }
        let err = Identity::load(&path).unwrap_err();
        assert!(matches!(err, Error::InsecurePermissions { .. }));
    }

    #[test]
    fn load_or_generate_first_then_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");

        let (first, generated) = Identity::load_or_generate(&path).unwrap();
        assert!(generated);

        let (second, generated_again) = Identity::load_or_generate(&path).unwrap();
        assert!(!generated_again);
        assert_eq!(first.fingerprint(), second.fingerprint());
    }

    #[test]
    fn load_detects_fingerprint_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        Identity::generate().save(&path).unwrap();

        let raw = fs::read_to_string(&path).unwrap();
        let tampered = raw.replace(
            "fingerprint = \"",
            "fingerprint = \"00000000000000000000000000000000000000000000000000000000000000",
        );
        bowery_platform::write_private_atomic(&path, tampered.as_bytes()).unwrap();

        let err = Identity::load(&path).unwrap_err();
        assert!(matches!(err, Error::Malformed(_)));
    }
}
