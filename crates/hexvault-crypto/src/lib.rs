#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
//! HexVault cryptographic primitives. This is the only crate that calls
//! cryptographic libraries directly.
//!
//! Rules:
//! - Reviewed RustCrypto implementations only. No custom algorithms.
//! - Every sealed blob carries an explicit crypto version, authenticated as AAD.
//! - Callers bind each ciphertext to a context so it cannot be moved between uses.
//! - Errors never contain key material, plaintext, or passwords.

pub mod aead;
pub mod error;
pub mod kdf;
pub mod key;
pub mod totp;

pub use aead::{open, seal};
pub use error::CryptoError;
pub use kdf::{derive_kek, generate_salt, KdfParams, SALT_LEN};
pub use key::SecretKey;
pub use totp::TotpAlgorithm;

use rand_core::{OsRng, RngCore};

/// Version tag written into every sealed blob.
/// Version 1 = XChaCha20-Poly1305 with a random 192-bit nonce.
pub const CRYPTO_VERSION: u8 = 1;

/// Fill `dest` from the operating system CSPRNG.
pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    OsRng.try_fill_bytes(dest).map_err(|_| CryptoError::Rng)
}

/// Draw `N` random bytes from the operating system CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}
