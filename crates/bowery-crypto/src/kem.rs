//! NIST FIPS 203 **ML-KEM-768** key encapsulation primitives.
//!
//! Used by both [`crate::seal`] (asymmetric `SealedBox` payload encryption for
//! zero-knowledge DMZ relays) and `bowery-whisper`'s TLS 1.3 post-quantum key
//! exchange (`NamedGroup::MLKEM768`, `0x0201`).

use std::fmt;

use fips203::ml_kem_768;
use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Encoded byte length of an ML-KEM-768 public encapsulation key (`1,184` B).
pub const ML_KEM_768_EK_LEN: usize = ml_kem_768::EK_LEN;

/// Encoded byte length of an ML-KEM-768 ciphertext (`1,088` B).
pub const ML_KEM_768_CT_LEN: usize = ml_kem_768::CT_LEN;

/// Byte length of an ML-KEM-768 shared secret (`32` B).
pub const ML_KEM_768_SS_LEN: usize = fips203::SSK_LEN;

/// Ephemeral ML-KEM-768 keypair for a single TLS 1.3 handshake (`ClientHello`
/// key share + `ServerHello` decapsulation).
///
/// The inner `DecapsKey` implements `ZeroizeOnDrop` in `fips203`.
pub struct MlKem768Ephemeral {
    ek_bytes: Box<[u8; ML_KEM_768_EK_LEN]>,
    dk: Box<ml_kem_768::DecapsKey>,
}

impl MlKem768Ephemeral {
    /// Generate a fresh ephemeral ML-KEM-768 keypair from `OsRng`.
    pub fn generate() -> Result<Self> {
        let (ek, dk) = ml_kem_768::KG::try_keygen_with_rng(&mut OsRng)
            .map_err(|e| Error::Seal(format!("ML-KEM-768 keygen failed: {e}")))?;
        Ok(Self {
            ek_bytes: Box::new(ek.into_bytes()),
            dk: Box::new(dk),
        })
    }

    #[must_use]
    pub fn encaps_key_bytes(&self) -> &[u8; ML_KEM_768_EK_LEN] {
        &self.ek_bytes
    }

    /// Decapsulate `ciphertext_bytes` (`1,088` B) and consume the ephemeral
    /// decapsulation key.
    pub fn decapsulate(
        self,
        ciphertext_bytes: &[u8],
    ) -> Result<Zeroizing<[u8; ML_KEM_768_SS_LEN]>> {
        let ct_arr: [u8; ML_KEM_768_CT_LEN] =
            ciphertext_bytes.try_into().map_err(|_| Error::Open)?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr).map_err(|_| Error::Open)?;
        let ssk = self.dk.try_decaps(&ct).map_err(|_| Error::Open)?;
        Ok(Zeroizing::new(ssk.into_bytes()))
    }
}

impl fmt::Debug for MlKem768Ephemeral {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKem768Ephemeral").finish_non_exhaustive()
    }
}

/// Output of [`ml_kem_768_encapsulate`]: the `1,088`-byte KEM ciphertext and
/// zeroize-on-drop `32`-byte shared secret.
#[derive(Debug)]
pub struct MlKem768Encapsulated {
    pub ciphertext: Box<[u8; ML_KEM_768_CT_LEN]>,
    pub shared_secret: Zeroizing<[u8; ML_KEM_768_SS_LEN]>,
}

/// Validate an ML-KEM-768 public encapsulation key (`1,184` B, enforcing the
/// FIPS 203 §7.2 modulus check) and encapsulate a fresh 256-bit shared secret.
pub fn ml_kem_768_encapsulate(encaps_key_bytes: &[u8]) -> Result<MlKem768Encapsulated> {
    let ek_arr: [u8; ML_KEM_768_EK_LEN] = encaps_key_bytes.try_into().map_err(|_| {
        Error::Malformed(format!(
            "expected {ML_KEM_768_EK_LEN}-byte ML-KEM-768 encapsulation key, got {}",
            encaps_key_bytes.len()
        ))
    })?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| Error::Malformed(format!("invalid ML-KEM-768 encapsulation key: {e}")))?;
    let (ssk, ct) = ek
        .try_encaps_with_rng(&mut OsRng)
        .map_err(|e| Error::Seal(format!("ML-KEM-768 encaps failed: {e}")))?;
    Ok(MlKem768Encapsulated {
        ciphertext: Box::new(ct.into_bytes()),
        shared_secret: Zeroizing::new(ssk.into_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_kem_roundtrip_and_rejects_bad_lengths() {
        let client = MlKem768Ephemeral::generate().unwrap();
        let enc = ml_kem_768_encapsulate(client.encaps_key_bytes()).unwrap();
        let client_ss = client.decapsulate(enc.ciphertext.as_slice()).unwrap();
        assert_eq!(*enc.shared_secret, *client_ss);

        assert!(ml_kem_768_encapsulate(&[0u8; 32]).is_err());
        let client2 = MlKem768Ephemeral::generate().unwrap();
        assert!(client2.decapsulate(&[0u8; 32]).is_err());
    }
}
