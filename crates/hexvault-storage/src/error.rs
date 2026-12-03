use hexvault_crypto::CryptoError;
use std::fmt;

/// Storage and format errors. Display text never includes plaintext or keys.
#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    Crypto(CryptoError),
    /// Wrong password, or the key slot / header binding was damaged.
    UnlockFailed,
    /// Authenticated data did not verify, or a recorded hash did not match.
    Integrity,
    Malformed(&'static str),
    TooLarge(&'static str),
    NotFound,
    AlreadyExists,
    Busy,
    InvalidArgument(&'static str),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "storage i/o error: {e}"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::UnlockFailed => write!(
                f,
                "could not unlock the vault (wrong password, or the key slot is damaged)"
            ),
            Self::Integrity => write!(f, "integrity check failed"),
            Self::Malformed(m) => write!(f, "malformed vault data: {m}"),
            Self::TooLarge(m) => write!(f, "rejected oversized input: {m}"),
            Self::NotFound => write!(f, "no such object"),
            Self::AlreadyExists => write!(f, "refusing to overwrite existing data"),
            Self::Busy => write!(f, "vault is already open in another process"),
            Self::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<CryptoError> for StoreError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

pub type StoreResult<T> = Result<T, StoreError>;
