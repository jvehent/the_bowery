//! Post-quantum asymmetric payload sealing for zero-knowledge intermediary relays.
//!
//! Edge hosts seal telemetry batches directly to a trusted bridge's static
//! NIST FIPS 203 **ML-KEM-768** [`SealPublicKey`]. An untrusted DMZ broker
//! (`bowery-dropbox`) buffers the resulting [`SealedBox`] opaque bytes without
//! holding any decryption material, defending against both active compromise of
//! the broker and Harvest-Now-Decrypt-Later (HNDL) quantum adversaries.
//!
//! Construction:
//! - NIST FIPS 203 **ML-KEM-768** key encapsulation (`1,184`-byte public
//!   encapsulation key, `1,088`-byte ciphertext, `32`-byte shared secret) with
//!   FIPS 203 §7.2 encapsulation-key modulus validation and constant-time
//!   implicit rejection on decapsulation.
//! - Domain-separated **HKDF-SHA256** key derivation binding the 32-byte
//!   ML-KEM shared secret, `SHA-256(kem_ciphertext)`, and
//!   `SHA-256(recipient_encaps_key)`.
//! - **ChaCha20-Poly1305** 256-bit AEAD (RFC 8439, 128-bit post-quantum
//!   security against Grover's algorithm) with a 96-bit random nonce and
//!   caller-supplied associated data (AAD).

use std::fmt;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use fips203::ml_kem_768;
use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
use rand::RngCore as _;
use rand::rngs::OsRng;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroize;

use crate::{Error, KEY_FILE_MODE, Result, tmp_path_for, verify_key_permissions, write_with_mode};

/// Wire format version prefix for post-quantum ML-KEM-768 [`SealedBox`] frames.
/// Version 1 (legacy classical X25519) is rejected to prevent quantum downgrade.
pub const SEALED_BOX_VERSION: u8 = 2;

/// Encoded byte length of an ML-KEM-768 encapsulation (public) key (`1,184` B).
pub const ML_KEM_768_EK_LEN: usize = ml_kem_768::EK_LEN;

/// Encoded byte length of an ML-KEM-768 ciphertext (`1,088` B).
pub const ML_KEM_768_CT_LEN: usize = ml_kem_768::CT_LEN;

/// Byte length of the `(d || z)` seed pair backing a persisted [`SealKey`]
/// (FIPS 203 §7.1 `ML-KEM.KeyGen_internal(d, z)`).
pub const SEAL_KEY_SEED_LEN: usize = 64;

/// Canonical algorithm identifier stored in on-disk [`SealKey`] TOML files.
pub const SEAL_ALGORITHM: &str = "ml-kem-768";

const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 1 + ML_KEM_768_CT_LEN + NONCE_LEN;
const SEAL_KEY_FILE_VERSION: u32 = 2;
const SEAL_KDF_SALT: &[u8] = b"bowery/crypto/ml-kem-768-seal/salt/v1";
const SEAL_KDF_INFO: &[u8] = b"bowery/crypto/ml-kem-768-seal/key/v1";

struct HkdfKey32;

impl KeyType for HkdfKey32 {
    fn len(&self) -> usize {
        32
    }
}

struct SealPublicKeyInner {
    bytes: [u8; ML_KEM_768_EK_LEN],
    ek: ml_kem_768::EncapsKey,
}

/// Static ML-KEM-768 public encapsulation key (`1,184` bytes) used by edge
/// senders to encrypt payloads for a bridge or operator receiver.
#[derive(Clone)]
pub struct SealPublicKey(Arc<SealPublicKeyInner>);

impl SealPublicKey {
    fn from_raw(ek: ml_kem_768::EncapsKey) -> Self {
        let bytes = ek.clone().into_bytes();
        Self(Arc::new(SealPublicKeyInner { bytes, ek }))
    }

    /// Parse and validate a `1,184`-byte ML-KEM-768 encapsulation key,
    /// enforcing the FIPS 203 §7.2 modulus check (`ByteDecode_12`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; ML_KEM_768_EK_LEN] = bytes.try_into().map_err(|_| {
            Error::Malformed(format!(
                "expected {ML_KEM_768_EK_LEN}-byte ML-KEM-768 seal pubkey, got {}",
                bytes.len()
            ))
        })?;
        let ek = ml_kem_768::EncapsKey::try_from_bytes(arr)
            .map_err(|e| Error::Malformed(format!("invalid ML-KEM-768 seal pubkey: {e}")))?;
        Ok(Self(Arc::new(SealPublicKeyInner { bytes: arr, ek })))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_KEM_768_EK_LEN] {
        &self.0.bytes
    }

    #[must_use]
    pub fn to_base64(&self) -> String {
        BASE64.encode(self.0.bytes)
    }

    pub fn from_base64(encoded: &str) -> Result<Self> {
        let raw = BASE64
            .decode(encoded.trim().as_bytes())
            .map_err(|e| Error::Malformed(format!("invalid base64 seal pubkey: {e}")))?;
        Self::from_bytes(&raw)
    }

    /// Encrypt `plaintext` using ML-KEM-768 + HKDF-SHA256 + ChaCha20-Poly1305
    /// so only the holder of the matching [`SealKey`] can recover it with the
    /// exact same `aad`.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<SealedBox> {
        let (ssk, ct) = self
            .0
            .ek
            .try_encaps_with_rng(&mut OsRng)
            .map_err(|e| Error::Seal(format!("ML-KEM-768 encapsulate failed: {e}")))?;
        let ct_bytes = Box::new(ct.into_bytes());

        let mut shared = ssk.into_bytes();
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let mut aead_key_bytes = derive_aead_key(&shared, &ct_bytes, &self.0.bytes)?;
        shared.zeroize();

        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &aead_key_bytes)
            .map_err(|_| Error::Seal("failed to initialize ChaCha20-Poly1305 key".into()))?;
        aead_key_bytes.zeroize();
        let key = LessSafeKey::new(unbound);

        let mut ciphertext = Vec::with_capacity(plaintext.len() + TAG_LEN);
        ciphertext.extend_from_slice(plaintext);
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut ciphertext,
        )
        .map_err(|_| Error::Seal("AEAD seal failed".into()))?;

        Ok(SealedBox {
            kem_ciphertext: ct_bytes,
            nonce,
            ciphertext,
        })
    }
}

impl PartialEq for SealPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.bytes == other.0.bytes
    }
}

impl Eq for SealPublicKey {}

impl Hash for SealPublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.bytes.hash(state);
    }
}

impl fmt::Debug for SealPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digest = Sha256::digest(self.0.bytes);
        write!(
            f,
            "SealPublicKey(ml-kem-768, sha256={}..)",
            hex::encode(&digest[..8])
        )
    }
}

impl fmt::Display for SealPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base64())
    }
}

/// Static ML-KEM-768 private decapsulation key held by a trusted bridge to open
/// [`SealedBox`] frames produced by edge hosts.
///
/// Zeroizes both the 64-byte `(d || z)` seed and the expanded `DecapsKey` on
/// drop.
pub struct SealKey {
    seed: [u8; SEAL_KEY_SEED_LEN],
    dk: Box<ml_kem_768::DecapsKey>,
    pk: SealPublicKey,
}

impl Drop for SealKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl SealKey {
    #[must_use]
    pub fn generate() -> Self {
        let mut seed = [0u8; SEAL_KEY_SEED_LEN];
        OsRng.fill_bytes(&mut seed);
        let key = Self::from_seed_bytes(seed);
        seed.zeroize();
        key
    }

    /// Deterministically derive an ML-KEM-768 keypair from the 64-byte
    /// `(d || z)` FIPS 203 §7.1 seed.
    #[must_use]
    pub fn from_seed_bytes(seed: [u8; SEAL_KEY_SEED_LEN]) -> Self {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        d.copy_from_slice(&seed[..32]);
        z.copy_from_slice(&seed[32..]);
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
        d.zeroize();
        z.zeroize();
        Self {
            seed,
            dk: Box::new(dk),
            pk: SealPublicKey::from_raw(ek),
        }
    }

    #[must_use]
    pub fn public_key(&self) -> SealPublicKey {
        self.pk.clone()
    }

    /// Decrypt and authenticate `sealed` using `aad`.
    pub fn open(&self, aad: &[u8], sealed: &SealedBox) -> Result<Vec<u8>> {
        if sealed.ciphertext.len() < TAG_LEN {
            return Err(Error::Open);
        }
        let ct = ml_kem_768::CipherText::try_from_bytes(*sealed.kem_ciphertext)
            .map_err(|_| Error::Open)?;
        let ssk = self.dk.try_decaps(&ct).map_err(|_| Error::Open)?;
        let mut shared = ssk.into_bytes();

        let mut aead_key_bytes =
            derive_aead_key(&shared, &sealed.kem_ciphertext, self.pk.as_bytes())?;
        shared.zeroize();

        let unbound =
            UnboundKey::new(&CHACHA20_POLY1305, &aead_key_bytes).map_err(|_| Error::Open)?;
        aead_key_bytes.zeroize();
        let key = LessSafeKey::new(unbound);

        let mut buf = sealed.ciphertext.clone();
        let plain_len = key
            .open_in_place(
                Nonce::assume_unique_for_key(sealed.nonce),
                Aad::from(aad),
                &mut buf,
            )
            .map_err(|_| Error::Open)?
            .len();
        buf.truncate(plain_len);
        Ok(buf)
    }

    /// Persist to disk as a mode-0600 TOML file. Refuses to overwrite an
    /// existing file.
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
        let envelope = SealKeyFile {
            version: SEAL_KEY_FILE_VERSION,
            algorithm: SEAL_ALGORITHM.to_string(),
            created: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .map_err(|e| Error::Malformed(e.to_string()))?,
            public_key: self.pk.to_base64(),
            private_key: private_key_b64,
        };
        let mut body =
            toml::to_string_pretty(&envelope).map_err(|e| Error::Malformed(e.to_string()))?;
        let header = "# Bowery ML-KEM-768 seal key — KEEP SECRET, mode 0600.\n# Auto-generated; do not edit.\n\n";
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

    /// Load a [`SealKey`] from a mode-0600 TOML file, verifying public-key
    /// consistency and refusing legacy classical key files.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        verify_key_permissions(path)?;

        let mut contents = fs::read_to_string(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let parse_res: std::result::Result<SealKeyFile, _> = toml::from_str(&contents);
        contents.zeroize();
        let mut envelope = parse_res.map_err(|e| Error::Malformed(e.to_string()))?;

        if envelope.version != SEAL_KEY_FILE_VERSION {
            envelope.private_key.zeroize();
            return Err(Error::UnsupportedVersion(envelope.version));
        }
        if envelope.algorithm != SEAL_ALGORITHM {
            envelope.private_key.zeroize();
            return Err(Error::Malformed(format!(
                "unsupported seal algorithm: {} (expected {SEAL_ALGORITHM})",
                envelope.algorithm
            )));
        }

        let mut decoded = BASE64
            .decode(envelope.private_key.as_bytes())
            .map_err(|e| Error::Malformed(format!("base64 decode failed: {e}")))?;
        envelope.private_key.zeroize();
        if decoded.len() != SEAL_KEY_SEED_LEN {
            decoded.zeroize();
            return Err(Error::Malformed(format!(
                "expected {SEAL_KEY_SEED_LEN}-byte ML-KEM-768 seal seed, got {}",
                decoded.len()
            )));
        }

        let mut seed = [0u8; SEAL_KEY_SEED_LEN];
        seed.copy_from_slice(&decoded);
        decoded.zeroize();

        let key = Self::from_seed_bytes(seed);
        seed.zeroize();
        if key.public_key().to_base64() != envelope.public_key {
            return Err(Error::Malformed(
                "stored seal public_key does not match private_key".into(),
            ));
        }
        Ok(key)
    }

    pub fn load_or_generate(path: impl AsRef<Path>) -> Result<(Self, bool)> {
        let path = path.as_ref();
        if path.exists() {
            Ok((Self::load(path)?, false))
        } else {
            let key = Self::generate();
            key.save(path)?;
            Ok((key, true))
        }
    }
}

impl fmt::Debug for SealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealKey")
            .field("algorithm", &SEAL_ALGORITHM)
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

/// Post-quantum encrypted envelope produced by [`SealPublicKey::seal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBox {
    pub kem_ciphertext: Box<[u8; ML_KEM_768_CT_LEN]>,
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext concatenated with the 16-byte Poly1305 authentication tag.
    pub ciphertext: Vec<u8>,
}

impl SealedBox {
    /// Encode as `version (1 B, 0x02) || kem_ciphertext (1088 B) || nonce (12 B) || ciphertext`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.ciphertext.len());
        out.push(SEALED_BOX_VERSION);
        out.extend_from_slice(self.kem_ciphertext.as_slice());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decode a byte slice previously produced by [`Self::to_bytes`].
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() < HEADER_LEN + TAG_LEN {
            return Err(Error::Malformed(format!(
                "sealed box too short ({} bytes; minimum {})",
                raw.len(),
                HEADER_LEN + TAG_LEN
            )));
        }
        let version = raw[0];
        if version != SEALED_BOX_VERSION {
            return Err(Error::UnsupportedVersion(u32::from(version)));
        }
        let mut kem_ciphertext = Box::new([0u8; ML_KEM_768_CT_LEN]);
        kem_ciphertext.copy_from_slice(&raw[1..=ML_KEM_768_CT_LEN]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&raw[1 + ML_KEM_768_CT_LEN..HEADER_LEN]);
        let ciphertext = raw[HEADER_LEN..].to_vec();
        Ok(Self {
            kem_ciphertext,
            nonce,
            ciphertext,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct SealKeyFile {
    version: u32,
    algorithm: String,
    created: String,
    public_key: String,
    private_key: String,
}

fn derive_aead_key(
    shared: &[u8; 32],
    kem_ct: &[u8; ML_KEM_768_CT_LEN],
    recipient_ek: &[u8; ML_KEM_768_EK_LEN],
) -> Result<[u8; 32]> {
    let ct_hash: [u8; 32] = Sha256::digest(kem_ct).into();
    let ek_hash: [u8; 32] = Sha256::digest(recipient_ek).into();

    let mut ikm = [0u8; 96];
    ikm[..32].copy_from_slice(shared);
    ikm[32..64].copy_from_slice(&ct_hash);
    ikm[64..].copy_from_slice(&ek_hash);

    let salt = Salt::new(HKDF_SHA256, SEAL_KDF_SALT);
    let prk = salt.extract(&ikm);
    ikm.zeroize();

    let okm = prk
        .expand(&[SEAL_KDF_INFO], HkdfKey32)
        .map_err(|_| Error::Seal("HKDF expand failed".into()))?;
    let mut key = [0u8; 32];
    okm.fill(&mut key)
        .map_err(|_| Error::Seal("HKDF fill failed".into()))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_seed_produces_consistent_ml_kem_768_keypair() {
        let seed = [0x42u8; SEAL_KEY_SEED_LEN];
        let k1 = SealKey::from_seed_bytes(seed);
        let k2 = SealKey::from_seed_bytes(seed);
        assert_eq!(k1.public_key(), k2.public_key());
        assert_eq!(k1.public_key().as_bytes().len(), ML_KEM_768_EK_LEN);
    }

    #[test]
    fn rejects_non_canonical_encaps_key_modulus_overflow() {
        // Every 12-bit coefficient in ML-KEM-768's t_hat vector must be < q (3329).
        // All-0xFF bytes encode coefficients of 4095 >= 3329 and must be rejected
        // by FIPS 203 §7.2 encapsulation-key validation.
        let bad_ek = [0xFFu8; ML_KEM_768_EK_LEN];
        assert!(matches!(
            SealPublicKey::from_bytes(&bad_ek),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn rejects_legacy_v1_sealed_box_and_key_file() {
        let mut legacy_frame = vec![1u8];
        legacy_frame.resize(HEADER_LEN + TAG_LEN + 8, 0u8);
        assert!(matches!(
            SealedBox::from_bytes(&legacy_frame),
            Err(Error::UnsupportedVersion(1))
        ));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy-seal.key");
        let legacy_toml = r#"
version = 1
algorithm = "x25519"
created = "2026-01-01T00:00:00Z"
public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
"#;
        write_with_mode(&path, legacy_toml.as_bytes(), KEY_FILE_MODE).unwrap();
        assert!(matches!(
            SealKey::load(&path),
            Err(Error::UnsupportedVersion(1))
        ));
    }

    #[test]
    fn seal_and_open_roundtrip_through_bytes() {
        let recipient = SealKey::generate();
        let pubkey = recipient.public_key();
        let aad = b"bowery/edge-seal/v1|edge-fp|bridge-fp|42";
        let plaintext = b"telemetry payload hidden from dmz relay (post-quantum ML-KEM-768)";

        let sealed = pubkey.seal(aad, plaintext).unwrap();
        let wire = sealed.to_bytes();
        assert_eq!(wire[0], SEALED_BOX_VERSION);
        let decoded = SealedBox::from_bytes(&wire).unwrap();
        let opened = recipient.open(aad, &decoded).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn wrong_aad_or_wrong_key_or_tampered_ciphertext_or_kem_ct_fails_open() {
        let recipient = SealKey::generate();
        let wrong_recipient = SealKey::generate();
        let aad = b"aad-1";
        let sealed = recipient.public_key().seal(aad, b"secret").unwrap();

        assert!(matches!(
            recipient.open(b"aad-2", &sealed),
            Err(Error::Open)
        ));
        assert!(matches!(
            wrong_recipient.open(aad, &sealed),
            Err(Error::Open)
        ));

        let mut tampered = sealed.clone();
        tampered.ciphertext[0] ^= 0x01;
        assert!(matches!(recipient.open(aad, &tampered), Err(Error::Open)));

        // Corrupting ML-KEM-768 ciphertext triggers FIPS 203 implicit rejection,
        // deriving an independent key that fails Poly1305 AEAD verification.
        let mut tampered_kem = sealed;
        tampered_kem.kem_ciphertext[0] ^= 0x01;
        assert!(matches!(
            recipient.open(aad, &tampered_kem),
            Err(Error::Open)
        ));
    }

    #[test]
    fn save_and_load_enforces_0600_and_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bridge-seal.key");
        let key = SealKey::generate();
        key.save(&path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, KEY_FILE_MODE);
        }
        verify_key_permissions(&path).unwrap();

        let loaded = SealKey::load(&path).unwrap();
        assert_eq!(key.public_key(), loaded.public_key());

        let msg = key.public_key().seal(b"ctx", b"hello").unwrap();
        assert_eq!(loaded.open(b"ctx", &msg).unwrap(), b"hello");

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
        assert!(matches!(
            SealKey::load(&path),
            Err(Error::InsecurePermissions { .. })
        ));
    }
}
