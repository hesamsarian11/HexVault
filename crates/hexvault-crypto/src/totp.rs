//! Time-based one-time passwords (RFC 6238 on top of RFC 4226).
//!
//! The HMAC comes from the RustCrypto `hmac` crate. This module only does the
//! counter encoding and the dynamic truncation that the RFC describes.

use crate::error::CryptoError;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;

pub const MIN_SECRET_LEN: usize = 10;
pub const MAX_SECRET_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => Some(Self::Sha1),
            "SHA256" | "SHA-256" => Some(Self::Sha256),
            "SHA512" | "SHA-512" => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// RFC 4226 HOTP value for one counter, as a zero-padded decimal string.
pub fn hotp(
    secret: &[u8],
    counter: u64,
    algorithm: TotpAlgorithm,
    digits: u32,
) -> Result<String, CryptoError> {
    if !(6..=8).contains(&digits) {
        return Err(CryptoError::Totp("digits must be 6 to 8"));
    }
    if secret.len() < MIN_SECRET_LEN || secret.len() > MAX_SECRET_LEN {
        return Err(CryptoError::Totp("secret length is out of range"));
    }
    let message = counter.to_be_bytes();
    let digest: Vec<u8> = match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret)
                .map_err(|_| CryptoError::Totp("secret rejected"))?;
            mac.update(&message);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret)
                .map_err(|_| CryptoError::Totp("secret rejected"))?;
            mac.update(&message);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(secret)
                .map_err(|_| CryptoError::Totp("secret rejected"))?;
            mac.update(&message);
            mac.finalize().into_bytes().to_vec()
        }
    };
    let offset = usize::from(digest.last().copied().unwrap_or(0) & 0x0f);
    let window = digest
        .get(offset..offset + 4)
        .ok_or(CryptoError::Totp("digest too short"))?;
    let raw = <[u8; 4]>::try_from(window).map_err(|_| CryptoError::Totp("digest too short"))?;
    let value = u32::from_be_bytes(raw) & 0x7fff_ffff;
    let modulus = 10u32.pow(digits);
    Ok(format!(
        "{:0width$}",
        value % modulus,
        width = usize::try_from(digits).unwrap_or(6)
    ))
}

/// The code for the time step that contains `unix`.
pub fn totp(
    secret: &[u8],
    unix: u64,
    period: u64,
    algorithm: TotpAlgorithm,
    digits: u32,
) -> Result<String, CryptoError> {
    if !(15..=120).contains(&period) {
        return Err(CryptoError::Totp("period must be 15 to 120 seconds"));
    }
    hotp(secret, unix / period, algorithm, digits)
}

/// Checks a candidate against the steps around `unix` (`window` steps either
/// side) and returns the step that matched. Every step is computed and the
/// comparison is constant time, so timing reveals neither which step matched
/// nor how many digits were right.
pub fn verify_totp(
    secret: &[u8],
    unix: u64,
    period: u64,
    algorithm: TotpAlgorithm,
    digits: u32,
    candidate: &str,
    window: u64,
) -> Result<Option<u64>, CryptoError> {
    if !(15..=120).contains(&period) {
        return Err(CryptoError::Totp("period must be 15 to 120 seconds"));
    }
    let cleaned: String = candidate.chars().filter(|c| !c.is_whitespace()).collect();
    let wanted = usize::try_from(digits).unwrap_or(6);
    if cleaned.len() != wanted || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let current = unix / period;
    let first = current.saturating_sub(window);
    let last = current.saturating_add(window);
    let mut matched = None;
    for step in first..=last {
        let expected = hotp(secret, step, algorithm, digits)?;
        if bool::from(expected.as_bytes().ct_eq(cleaned.as_bytes())) {
            matched = Some(step);
        }
    }
    Ok(matched)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA1_KEY: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_sha1_vectors() {
        let cases = [
            (59u64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ];
        for (time, expected) in cases {
            assert_eq!(
                totp(SHA1_KEY, time, 30, TotpAlgorithm::Sha1, 8).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn rfc6238_sha256_and_sha512_vectors() {
        let key256 = b"12345678901234567890123456789012";
        let key512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        assert_eq!(
            totp(key256, 59, 30, TotpAlgorithm::Sha256, 8).unwrap(),
            "46119246"
        );
        assert_eq!(
            totp(key512, 59, 30, TotpAlgorithm::Sha512, 8).unwrap(),
            "90693936"
        );
    }

    #[test]
    fn six_digit_codes_are_padded() {
        let code = totp(SHA1_KEY, 59, 30, TotpAlgorithm::Sha1, 6).unwrap();
        assert_eq!(code, "287082");
    }

    #[test]
    fn verify_accepts_neighbour_steps_only() {
        let now = 1_700_000_000u64;
        let current = totp(SHA1_KEY, now, 30, TotpAlgorithm::Sha1, 6).unwrap();
        let previous = totp(SHA1_KEY, now - 30, 30, TotpAlgorithm::Sha1, 6).unwrap();
        let old = totp(SHA1_KEY, now - 120, 30, TotpAlgorithm::Sha1, 6).unwrap();
        let ok = |code: &str| {
            verify_totp(SHA1_KEY, now, 30, TotpAlgorithm::Sha1, 6, code, 1)
                .unwrap()
                .is_some()
        };
        assert!(ok(&current));
        assert!(ok(&previous));
        assert!(ok(&format!(" {} {} ", &current[..3], &current[3..])));
        assert!(!ok(&old));
        assert!(!ok("12345"));
        assert!(!ok("abcdef"));
    }

    #[test]
    fn rejects_short_secrets_and_bad_parameters() {
        assert!(totp(b"short", 59, 30, TotpAlgorithm::Sha1, 6).is_err());
        assert!(totp(SHA1_KEY, 59, 5, TotpAlgorithm::Sha1, 6).is_err());
        assert!(totp(SHA1_KEY, 59, 30, TotpAlgorithm::Sha1, 4).is_err());
    }
}
