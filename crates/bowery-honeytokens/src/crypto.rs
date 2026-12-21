//! Split-key cryptographic derivation (`HMAC-SHA256` & `HKDF-SHA256`) and
//! `0600` `O_NOFOLLOW` seed persistence for Bowery honeytokens.
//!
//! # Honeychecker Key Segregation (Juels & Rivest 2013)
//!
//! No monitored host needs to hold the fleet-wide [`OrgMasterSeed`]. Instead,
//! an offline operator key or honeychecker derives a host-scoped [`HostSeed`]
//! bound to the agent's ML-DSA-65 [`Fingerprint`]:
//!
//! ```text
//! host_seed = HMAC-SHA256(org_master_seed, "bowery/ht-host/v1\0" || host_fp)
//! ```
//!
//! A root compromise on Host A exposes only `host_seed_A`, revealing **zero**
//! decoys deployed on Host B or Host C. Meanwhile, an operator or peer supplied
//! with peer host seeds (or the master seed) can screen for cross-host
//! credential replay (`honeytoken.fleet_replay`).

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use bowery_crypto::Fingerprint;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::HoneytokenError;

const HMAC_BLOCK_LEN: usize = 64;
const SHA256_OUT_LEN: usize = 32;
const HOST_SEED_DOMAIN: &[u8] = b"bowery/ht-host/v1\0";
const BLIND_HASH_DOMAIN: &[u8] = b"bowery/ht-blind/v1\0";
pub(crate) const HKDF_TOKEN_SALT: &[u8] = b"bowery/ht-lure/v1";

/// Pure-Rust RFC 2104 `HMAC-SHA256` over a slice of message segments,
/// zeroizing intermediate key pads before returning.
#[must_use]
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_OUT_LEN] {
    let mut key_block = [0u8; HMAC_BLOCK_LEN];
    if key.len() > HMAC_BLOCK_LEN {
        let hashed = Sha256::digest(key);
        key_block[..SHA256_OUT_LEN].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; HMAC_BLOCK_LEN];
    let mut opad = [0x5cu8; HMAC_BLOCK_LEN];
    for i in 0..HMAC_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    key_block.zeroize();

    let mut inner_hasher = Sha256::new();
    inner_hasher.update(ipad);
    for part in parts {
        inner_hasher.update(part);
    }
    let mut inner = [0u8; SHA256_OUT_LEN];
    inner.copy_from_slice(&inner_hasher.finalize());
    ipad.zeroize();

    let mut outer_hasher = Sha256::new();
    outer_hasher.update(opad);
    outer_hasher.update(inner);
    let mut out = [0u8; SHA256_OUT_LEN];
    out.copy_from_slice(&outer_hasher.finalize());

    opad.zeroize();
    inner.zeroize();
    out
}

/// Pure-Rust RFC 2104 `HMAC-SHA256`.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; SHA256_OUT_LEN] {
    hmac_sha256_parts(key, &[data])
}

/// Pure-Rust RFC 5869 `HKDF-SHA256` extract-and-expand into `out`.
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), HoneytokenError> {
    if out.len() > 255 * SHA256_OUT_LEN {
        return Err(HoneytokenError::InvalidKeyLength(out.len()));
    }
    let zero_salt = [0u8; SHA256_OUT_LEN];
    let effective_salt = if salt.is_empty() { &zero_salt } else { salt };
    let mut prk = hmac_sha256(effective_salt, ikm);

    let mut prev = [0u8; SHA256_OUT_LEN];
    let mut prev_len = 0usize;
    let mut counter: u8 = 1;
    let mut written = 0usize;

    while written < out.len() {
        let ctr_slice = [counter];
        let block = hmac_sha256_parts(&prk, &[&prev[..prev_len], info, &ctr_slice]);
        let take = (out.len() - written).min(SHA256_OUT_LEN);
        out[written..written + take].copy_from_slice(&block[..take]);
        prev = block;
        prev_len = SHA256_OUT_LEN;
        written += take;
        counter = counter.wrapping_add(1);
    }

    prk.zeroize();
    prev.zeroize();
    Ok(())
}

/// Domain-separated blinded digest (`hex(SHA-256("bowery/ht-blind/v1\0" || token))`)
/// persisted in `baseline.db` and exposed in `bowery_honeytokens` so raw decoy
/// secrets never sit in `SQLite`.
#[must_use]
pub fn blind_token_hash(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(BLIND_HASH_DOMAIN);
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Offline / honeychecker 256-bit organization master seed from which
/// host-scoped [`HostSeed`]s are deterministically derived.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OrgMasterSeed([u8; 32]);

impl fmt::Debug for OrgMasterSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OrgMasterSeed(<redacted>)")
    }
}

impl OrgMasterSeed {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, HoneytokenError> {
        parse_seed_hex(hex_str).map(Self)
    }

    #[must_use]
    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.0))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn load_file(path: &Path) -> Result<Self, HoneytokenError> {
        read_private_seed_file(path).map(Self)
    }

    pub fn load_or_generate(path: &Path) -> Result<Self, HoneytokenError> {
        load_or_create_private_seed_file(path).map(Self)
    }

    /// Deterministically derive the scoped [`HostSeed`] for `host_fp`.
    #[must_use]
    pub fn derive_host_seed(&self, host_fp: &Fingerprint) -> HostSeed {
        derive_host_seed(self, host_fp)
    }
}

/// Per-host 256-bit honeytoken seed (`0600`, `O_NOFOLLOW`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HostSeed([u8; 32]);

impl fmt::Debug for HostSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HostSeed(<redacted>)")
    }
}

impl HostSeed {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, HoneytokenError> {
        parse_seed_hex(hex_str).map(Self)
    }

    #[must_use]
    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.0))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn load_file(path: &Path) -> Result<Self, HoneytokenError> {
        read_private_seed_file(path).map(Self)
    }

    pub fn load_or_generate(path: &Path) -> Result<Self, HoneytokenError> {
        load_or_create_private_seed_file(path).map(Self)
    }

    pub fn write_private_file(&self, path: &Path) -> Result<(), HoneytokenError> {
        write_private_seed_file(path, &self.0)
    }
}

/// Derive a host-scoped [`HostSeed`] from an [`OrgMasterSeed`] and the host's
/// ML-DSA-65 [`Fingerprint`].
#[must_use]
pub fn derive_host_seed(master: &OrgMasterSeed, host_fp: &Fingerprint) -> HostSeed {
    let raw = hmac_sha256_parts(master.as_bytes(), &[HOST_SEED_DOMAIN, host_fp.as_bytes()]);
    HostSeed(raw)
}

fn parse_seed_hex(hex_str: &str) -> Result<[u8; 32], HoneytokenError> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return Err(HoneytokenError::InvalidSeedFormat(format!(
            "expected 64 hex characters (32 bytes), got {} chars",
            trimmed.len()
        )));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(trimmed, &mut out)
        .map_err(|e| HoneytokenError::InvalidSeedFormat(format!("invalid hex: {e}")))?;
    Ok(out)
}

fn ensure_private_parent(path: &Path) -> Result<(), HoneytokenError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() || parent.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(parent)
            .map_err(|source| HoneytokenError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent).map_err(|source| HoneytokenError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

fn read_private_seed_file(path: &Path) -> Result<[u8; 32], HoneytokenError> {
    let sym_meta = fs::symlink_metadata(path).map_err(|source| HoneytokenError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if sym_meta.file_type().is_symlink() {
        return Err(HoneytokenError::InsecureSeedFile {
            path: path.to_path_buf(),
            reason: "seed path is a symlink".into(),
        });
    }
    if !sym_meta.is_file() {
        return Err(HoneytokenError::InsecureSeedFile {
            path: path.to_path_buf(),
            reason: "seed path is not a regular file".into(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = sym_meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(HoneytokenError::InsecureSeedFile {
                path: path.to_path_buf(),
                reason: format!("permissions {mode:04o} allow group/world access; require 0600"),
            });
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path).map_err(|source| HoneytokenError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut raw = Zeroizing::new(String::new());
    file.read_to_string(&mut raw)
        .map_err(|source| HoneytokenError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    parse_seed_hex(&raw)
}

fn write_private_seed_file(path: &Path, seed: &[u8; 32]) -> Result<(), HoneytokenError> {
    ensure_private_parent(path)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("honeytoken.seed");
    let mut nonce = [0u8; 8];
    OsRng.fill_bytes(&mut nonce);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", hex::encode(nonce)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp_path).map_err(|source| HoneytokenError::Io {
        path: tmp_path.clone(),
        source,
    })?;
    let mut encoded = Zeroizing::new(hex::encode(seed));
    encoded.push('\n');
    if let Err(source) = file
        .write_all(encoded.as_bytes())
        .and_then(|()| file.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(HoneytokenError::Io {
            path: tmp_path,
            source,
        });
    }
    drop(file);

    if let Ok(sym) = fs::symlink_metadata(path)
        && sym.file_type().is_symlink()
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(HoneytokenError::InsecureSeedFile {
            path: path.to_path_buf(),
            reason: "refusing to overwrite symlink at seed path".into(),
        });
    }

    if let Err(source) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(HoneytokenError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

fn load_or_create_private_seed_file(path: &Path) -> Result<[u8; 32], HoneytokenError> {
    if path.exists() || fs::symlink_metadata(path).is_ok() {
        return read_private_seed_file(path);
    }
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    write_private_seed_file(path, &seed)?;
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bowery_crypto::Identity;

    #[test]
    fn rfc4231_hmac_sha256_vectors() {
        // Test Case 1
        let key1 = [0x0bu8; 20];
        let data1 = b"Hi There";
        assert_eq!(
            hex::encode(hmac_sha256(&key1, data1)),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // Test Case 2
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // Test Case 6 (key > 64 bytes: 131 bytes of 0xaa)
        let key6 = [0xaau8; 131];
        let data6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            hex::encode(hmac_sha256(&key6, data6)),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn rfc5869_hkdf_sha256_vectors() {
        // RFC 5869 Appendix A.1 — Test Case 1
        let ikm1 = [0x0bu8; 22];
        let salt1 = hex::decode("000102030405060708090a0b0c").unwrap();
        let info1 = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let mut okm1 = [0u8; 42];
        hkdf_sha256(&ikm1, &salt1, &info1, &mut okm1).unwrap();
        assert_eq!(
            hex::encode(okm1),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );

        // RFC 5869 Appendix A.3 — Test Case 3 (zero-length salt & info)
        let mut okm3 = [0u8; 42];
        hkdf_sha256(&ikm1, &[], &[], &mut okm3).unwrap();
        assert_eq!(
            hex::encode(okm3),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }

    #[test]
    fn split_key_host_seeds_are_isolated_per_fingerprint() {
        let master = OrgMasterSeed::generate();
        let host_a = Identity::generate().fingerprint();
        let host_b = Identity::generate().fingerprint();
        let seed_a1 = master.derive_host_seed(&host_a);
        let seed_a2 = master.derive_host_seed(&host_a);
        let seed_b = master.derive_host_seed(&host_b);

        assert_eq!(seed_a1.as_bytes(), seed_a2.as_bytes());
        assert_ne!(seed_a1.as_bytes(), seed_b.as_bytes());
        assert_eq!(format!("{master:?}"), "OrgMasterSeed(<redacted>)");
        assert_eq!(format!("{seed_a1:?}"), "HostSeed(<redacted>)");
    }

    #[test]
    fn seed_file_enforces_0600_and_rejects_symlinks_and_world_readable() {
        let dir = tempfile::tempdir().unwrap();
        let seed_path = dir.path().join("sub").join("honeytoken.seed");
        let created = HostSeed::load_or_generate(&seed_path).unwrap();
        let reloaded = HostSeed::load_file(&seed_path).unwrap();
        assert_eq!(created.as_bytes(), reloaded.as_bytes());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&seed_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            // Broadening permissions must be refused.
            fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o644)).unwrap();
            let err = HostSeed::load_file(&seed_path).unwrap_err();
            assert!(matches!(err, HoneytokenError::InsecureSeedFile { .. }));
            fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o600)).unwrap();

            // Symlinks must be refused outright.
            let link_path = dir.path().join("link.seed");
            std::os::unix::fs::symlink(&seed_path, &link_path).unwrap();
            let err = HostSeed::load_file(&link_path).unwrap_err();
            assert!(matches!(err, HoneytokenError::InsecureSeedFile { .. }));
        }
    }
}
