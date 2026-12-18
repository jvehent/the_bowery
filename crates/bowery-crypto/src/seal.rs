//! Asymmetric payload sealing for zero-knowledge intermediary relays.
//!
//! Edge hosts seal telemetry batches directly to a trusted bridge's static
//! X25519 [`SealPublicKey`]. An untrusted DMZ broker (`bowery-dropbox`) buffers
//! the resulting [`SealedBox`] opaque bytes without holding any decryption
//! material.
//!
//! Construction:
//! - Ephemeral-static X25519 key agreement (RFC 7748) with constant-time
//!   rejection of low-order points yielding an all-zero shared secret.
//! - HKDF-SHA256 key derivation bound to both the ephemeral and recipient
//!   X25519 public keys.
//! - ChaCha20-Poly1305 AEAD (RFC 8439) with a 96-bit random nonce and
//!   caller-supplied associated data (AAD).

use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use curve25519_dalek::montgomery::MontgomeryPoint;
use rand::RngCore as _;
use rand::rngs::OsRng;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, KEY_FILE_MODE, Result, tmp_path_for, write_with_mode};

/// Wire format version prefix for serialized [`SealedBox`] frames.
pub const SEALED_BOX_VERSION: u8 = 1;

const X25519_KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 1 + X25519_KEY_LEN + NONCE_LEN;
const SEAL_KEY_FILE_VERSION: u32 = 1;
const SEAL_KDF_SALT: &[u8] = b"bowery/crypto/x25519-seal/salt/v1";
const SEAL_KDF_INFO: &[u8] = b"bowery/crypto/x25519-seal/key/v1";

struct HkdfKey32;

impl KeyType for HkdfKey32 {
    fn len(&self) -> usize {
        32
    }
}

/// Static X25519 public key used by edge senders to encrypt payloads for a
/// bridge or operator receiver.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SealPublicKey([u8; X25519_KEY_LEN]);

impl SealPublicKey {
    #[must_use]
    pub fn from_bytes(bytes: [u8; X25519_KEY_LEN]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }

    #[must_use]
    pub fn to_base64(&self) -> String {
        BASE64.encode(self.0)
    }

    pub fn from_base64(encoded: &str) -> Result<Self> {
        let raw = BASE64
            .decode(encoded.trim().as_bytes())
            .map_err(|e| Error::Malformed(format!("invalid base64 seal pubkey: {e}")))?;
        let arr: [u8; X25519_KEY_LEN] = raw.as_slice().try_into().map_err(|_| {
            Error::Malformed(format!(
                "expected {X25519_KEY_LEN}-byte seal pubkey, got {}",
                raw.len()
            ))
        })?;
        Ok(Self(arr))
    }

    /// Encrypt `plaintext` so only the holder of the matching [`SealKey`] can
    /// recover it with the exact same `aad`.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<SealedBox> {
        let mut eph_secret = [0u8; X25519_KEY_LEN];
        OsRng.fill_bytes(&mut eph_secret);
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let result = self.seal_deterministic(&eph_secret, nonce, aad, plaintext);
        eph_secret.zeroize();
        result
    }

    fn seal_deterministic(
        &self,
        eph_secret: &[u8; X25519_KEY_LEN],
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<SealedBox> {
        let eph_pub = MontgomeryPoint::mul_base_clamped(*eph_secret).to_bytes();
        let mut shared = x25519_dh(eph_secret, &self.0)?;
        let mut aead_key_bytes = derive_aead_key(&shared, &eph_pub, &self.0)?;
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
            ephemeral_pk: eph_pub,
            nonce,
            ciphertext,
        })
    }
}

impl fmt::Debug for SealPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealPublicKey({})", self.to_base64())
    }
}

impl fmt::Display for SealPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base64())
    }
}

/// Static X25519 private key held by a trusted bridge to open [`SealedBox`]
/// frames produced by edge hosts.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SealKey {
    secret: [u8; X25519_KEY_LEN],
}

impl SealKey {
    #[must_use]
    pub fn generate() -> Self {
        let mut secret = [0u8; X25519_KEY_LEN];
        OsRng.fill_bytes(&mut secret);
        Self { secret }
    }

    #[must_use]
    pub fn from_secret_bytes(secret: [u8; X25519_KEY_LEN]) -> Self {
        Self { secret }
    }

    #[must_use]
    pub fn public_key(&self) -> SealPublicKey {
        SealPublicKey(MontgomeryPoint::mul_base_clamped(self.secret).to_bytes())
    }

    /// Decrypt and authenticate `sealed` using `aad`.
    pub fn open(&self, aad: &[u8], sealed: &SealedBox) -> Result<Vec<u8>> {
        if sealed.ciphertext.len() < TAG_LEN {
            return Err(Error::Open);
        }
        let recipient_pub = self.public_key();
        let mut shared = x25519_dh(&self.secret, &sealed.ephemeral_pk)?;
        let mut aead_key_bytes =
            derive_aead_key(&shared, &sealed.ephemeral_pk, recipient_pub.as_bytes())?;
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

        let private_key_b64 = BASE64.encode(self.secret);
        let envelope = SealKeyFile {
            version: SEAL_KEY_FILE_VERSION,
            algorithm: "x25519".to_string(),
            created: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .map_err(|e| Error::Malformed(e.to_string()))?,
            public_key: self.public_key().to_base64(),
            private_key: private_key_b64,
        };
        let mut body =
            toml::to_string_pretty(&envelope).map_err(|e| Error::Malformed(e.to_string()))?;
        let header = "# Bowery X25519 seal key — KEEP SECRET, mode 0600.\n# Auto-generated; do not edit.\n\n";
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
    /// consistency.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let metadata = fs::metadata(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode != KEY_FILE_MODE {
            return Err(Error::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }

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
        if envelope.algorithm != "x25519" {
            envelope.private_key.zeroize();
            return Err(Error::Malformed(format!(
                "unsupported seal algorithm: {}",
                envelope.algorithm
            )));
        }

        let mut decoded = BASE64
            .decode(envelope.private_key.as_bytes())
            .map_err(|e| Error::Malformed(format!("base64 decode failed: {e}")))?;
        envelope.private_key.zeroize();
        if decoded.len() != X25519_KEY_LEN {
            decoded.zeroize();
            return Err(Error::Malformed(format!(
                "expected {X25519_KEY_LEN}-byte seal private key, got {}",
                decoded.len()
            )));
        }

        let mut secret = [0u8; X25519_KEY_LEN];
        secret.copy_from_slice(&decoded);
        decoded.zeroize();

        let key = Self::from_secret_bytes(secret);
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
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

/// Encrypted envelope produced by [`SealPublicKey::seal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBox {
    pub ephemeral_pk: [u8; X25519_KEY_LEN],
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext concatenated with the 16-byte Poly1305 authentication tag.
    pub ciphertext: Vec<u8>,
}

impl SealedBox {
    /// Encode as `version (1 B) || ephemeral_pk (32 B) || nonce (12 B) || ciphertext`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.ciphertext.len());
        out.push(SEALED_BOX_VERSION);
        out.extend_from_slice(&self.ephemeral_pk);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decode a byte slice previously produced by [`Self::to_bytes`].
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() < HEADER_LEN + TAG_LEN {
            return Err(Error::Malformed(format!(
                "sealed box too short ({} bytes)",
                raw.len()
            )));
        }
        let version = raw[0];
        if version != SEALED_BOX_VERSION {
            return Err(Error::UnsupportedVersion(u32::from(version)));
        }
        let mut ephemeral_pk = [0u8; X25519_KEY_LEN];
        ephemeral_pk.copy_from_slice(&raw[1..=X25519_KEY_LEN]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&raw[1 + X25519_KEY_LEN..HEADER_LEN]);
        let ciphertext = raw[HEADER_LEN..].to_vec();
        Ok(Self {
            ephemeral_pk,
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

/// RFC 7748 X25519 Diffie-Hellman with constant-time all-zero shared-secret
/// rejection (§6.1).
fn x25519_dh(
    secret: &[u8; X25519_KEY_LEN],
    peer_pub: &[u8; X25519_KEY_LEN],
) -> Result<[u8; X25519_KEY_LEN]> {
    let point = MontgomeryPoint(*peer_pub);
    let shared = point.mul_clamped(*secret).to_bytes();
    if bool::from(shared.ct_eq(&[0u8; X25519_KEY_LEN])) {
        return Err(Error::Open);
    }
    Ok(shared)
}

fn derive_aead_key(
    shared: &[u8; X25519_KEY_LEN],
    ephemeral_pub: &[u8; X25519_KEY_LEN],
    recipient_pub: &[u8; X25519_KEY_LEN],
) -> Result<[u8; 32]> {
    let mut ikm = [0u8; X25519_KEY_LEN * 3];
    ikm[..X25519_KEY_LEN].copy_from_slice(shared);
    ikm[X25519_KEY_LEN..2 * X25519_KEY_LEN].copy_from_slice(ephemeral_pub);
    ikm[2 * X25519_KEY_LEN..].copy_from_slice(recipient_pub);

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

    /// RFC 7748 §6.1 Alice/Bob Diffie-Hellman test vector.
    #[test]
    fn rfc7748_section_6_1_x25519_vector() {
        let alice_priv: [u8; 32] =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap()
                .try_into()
                .unwrap();
        let alice_pub_expected: [u8; 32] =
            hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
                .unwrap()
                .try_into()
                .unwrap();
        let bob_priv: [u8; 32] =
            hex::decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                .unwrap()
                .try_into()
                .unwrap();
        let bob_pub_expected: [u8; 32] =
            hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .unwrap()
                .try_into()
                .unwrap();
        let shared_expected: [u8; 32] =
            hex::decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
                .unwrap()
                .try_into()
                .unwrap();

        let alice = SealKey::from_secret_bytes(alice_priv);
        let bob = SealKey::from_secret_bytes(bob_priv);
        assert_eq!(alice.public_key().as_bytes(), &alice_pub_expected);
        assert_eq!(bob.public_key().as_bytes(), &bob_pub_expected);

        let ab = x25519_dh(&alice_priv, bob.public_key().as_bytes()).unwrap();
        let ba = x25519_dh(&bob_priv, alice.public_key().as_bytes()).unwrap();
        assert_eq!(ab, shared_expected);
        assert_eq!(ba, shared_expected);
    }

    #[test]
    fn rejects_low_order_zero_point() {
        let key = SealKey::generate();
        let low_order = SealedBox {
            ephemeral_pk: [0u8; 32],
            nonce: [1u8; NONCE_LEN],
            ciphertext: vec![0u8; 32],
        };
        assert!(matches!(key.open(b"aad", &low_order), Err(Error::Open)));
    }

    #[test]
    fn seal_and_open_roundtrip_through_bytes() {
        let recipient = SealKey::generate();
        let pubkey = recipient.public_key();
        let aad = b"bowery/edge-seal/v1|edge-fp|bridge-fp|42";
        let plaintext = b"telemetry payload hidden from dmz relay";

        let sealed = pubkey.seal(aad, plaintext).unwrap();
        let wire = sealed.to_bytes();
        let decoded = SealedBox::from_bytes(&wire).unwrap();
        let opened = recipient.open(aad, &decoded).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn wrong_aad_or_wrong_key_or_tampered_ciphertext_fails_open() {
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
    }

    #[test]
    fn save_and_load_enforces_0600_and_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bridge-seal.key");
        let key = SealKey::generate();
        key.save(&path).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, KEY_FILE_MODE);

        let loaded = SealKey::load(&path).unwrap();
        assert_eq!(key.public_key(), loaded.public_key());

        let msg = key.public_key().seal(b"ctx", b"hello").unwrap();
        assert_eq!(loaded.open(b"ctx", &msg).unwrap(), b"hello");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            SealKey::load(&path),
            Err(Error::InsecurePermissions { .. })
        ));
    }
}
