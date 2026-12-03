use crate::error::CryptoError;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use std::fmt;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;

/// A 256-bit secret key. Zeroized on drop, never printed, not `Clone`.
pub struct SecretKey(Zeroizing<[u8; KEY_LEN]>);

impl SecretKey {
    /// Generate a fresh random key from the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut b = Zeroizing::new([0u8; KEY_LEN]);
        OsRng
            .try_fill_bytes(&mut b[..])
            .map_err(|_| CryptoError::Rng)?;
        Ok(Self(b))
    }

    /// Wrap existing key bytes (e.g. after unwrapping from storage).
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Export raw bytes for wrapping. Caller must handle the result as a secret.
    pub fn expose_for_wrapping(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(*self.0)
    }

    /// Derive a purpose-separated subkey with HKDF-SHA256.
    /// `info` must be a unique, versioned label such as `b"hexvault/v1/metadata"`.
    pub fn derive_subkey(&self, info: &[u8]) -> Result<SecretKey, CryptoError> {
        let hk = Hkdf::<Sha256>::from_prk(&self.0[..]).map_err(|_| CryptoError::KeyDerivation)?;
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        hk.expand(info, &mut out[..])
            .map_err(|_| CryptoError::KeyDerivation)?;
        Ok(Self(out))
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let k = SecretKey::from_bytes([7u8; KEY_LEN]);
        assert_eq!(format!("{k:?}"), "SecretKey(<redacted>)");
    }

    #[test]
    fn subkeys_are_separated_and_deterministic() {
        let k = SecretKey::from_bytes([1u8; KEY_LEN]);
        let a1 = k.derive_subkey(b"hexvault/v1/a").unwrap();
        let a2 = k.derive_subkey(b"hexvault/v1/a").unwrap();
        let b = k.derive_subkey(b"hexvault/v1/b").unwrap();
        assert_eq!(a1.as_bytes(), a2.as_bytes());
        assert_ne!(a1.as_bytes(), b.as_bytes());
        assert_ne!(a1.as_bytes(), k.as_bytes());
    }
}
