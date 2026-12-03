use hexvault_crypto::CryptoError;
use hexvault_storage::StoreError;
use std::fmt;

#[derive(Debug)]
pub enum CoreError {
    Store(StoreError),
    Crypto(CryptoError),
    Policy(&'static str),
    Clipboard(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(err) => write!(f, "{err}"),
            Self::Crypto(err) => write!(f, "{err}"),
            Self::Policy(msg) => write!(f, "{msg}"),
            Self::Clipboard(msg) => write!(f, "clipboard: {msg}"),
        }
    }
}

impl std::error::Error for CoreError {}

impl From<StoreError> for CoreError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

impl From<CryptoError> for CoreError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

pub type CoreResult<T> = Result<T, CoreError>;

impl CoreError {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Policy(_) | Self::Clipboard(_) => 1,
            Self::Store(StoreError::Io(_)) => 3,
            Self::Store(_) | Self::Crypto(_) => 2,
        }
    }
}
