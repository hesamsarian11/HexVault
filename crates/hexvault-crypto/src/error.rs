use thiserror::Error;

/// Errors are deliberately coarse: they never echo secrets or plaintext, and
/// `Decrypt` does not distinguish wrong key from tampered data.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("secure random number generator failed")]
    Rng,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed: wrong key, wrong context, or corrupted data")]
    Decrypt,
    #[error("sealed blob is malformed")]
    Malformed,
    #[error("unsupported crypto version {0}")]
    UnsupportedVersion(u8),
    #[error("key derivation failed")]
    KeyDerivation,
    #[error("KDF parameters rejected: {0}")]
    InvalidKdfParams(&'static str),
    #[error("salt must be at least {min} bytes")]
    SaltTooShort { min: usize },
    #[error("one-time password: {0}")]
    Totp(&'static str),
}
