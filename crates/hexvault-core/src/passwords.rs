//! Password generation uses the OS CSPRNG via `hexvault-crypto`.
//! The alphabet skips easily confused characters. That is a usability choice,
//! not a claim about strength.

use crate::error::{CoreError, CoreResult};
use hexvault_crypto::fill_random;
use zeroize::Zeroizing;

const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?";

#[derive(Debug, Clone)]
pub struct GeneratedPassword {
    pub password: Zeroizing<String>,
    pub length: usize,
    pub symbols: bool,
}

#[derive(Debug, Clone)]
pub struct PasswordFields {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    /// Authenticator key or `otpauth://` link. Empty means none.
    pub totp: String,
    pub folder: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PasswordSecret {
    pub title: String,
    pub username: String,
    pub url: String,
    pub password: Zeroizing<String>,
    pub notes: Zeroizing<String>,
    /// `otpauth://` link for the stored authenticator key. Empty means none.
    pub totp: Zeroizing<String>,
    pub folder: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RecordFields {
    pub title: String,
    pub folder: String,
    pub tags: Vec<String>,
    pub fields: Vec<crate::RecordField>,
}

pub fn generate_password(length: usize, symbols: bool) -> CoreResult<GeneratedPassword> {
    if !(8..=128).contains(&length) {
        return Err(CoreError::Policy("password length must be 8 to 128"));
    }
    let mut sets: Vec<&[u8]> = vec![LOWER, UPPER, DIGITS];
    if symbols {
        sets.push(SYMBOLS);
    }
    let mut alphabet = Vec::new();
    for set in &sets {
        alphabet.extend_from_slice(set);
    }
    let mut chars = vec![0u8; length];
    // One character from each class, then fill. Positions are shuffled.
    for (i, set) in sets.iter().enumerate() {
        chars[i] = pick(set)?;
    }
    for byte in chars.iter_mut().skip(sets.len()) {
        *byte = pick(&alphabet)?;
    }
    // Fisher-Yates with unbiased indexes.
    for i in (1..chars.len()).rev() {
        let j = random_index(i + 1)?;
        chars.swap(i, j);
    }
    let password =
        String::from_utf8(chars).map_err(|_| CoreError::Policy("generator produced non-utf8"))?;
    Ok(GeneratedPassword {
        length,
        symbols,
        password: Zeroizing::new(password),
    })
}

fn pick(set: &[u8]) -> CoreResult<u8> {
    let index = random_index(set.len())?;
    set.get(index)
        .copied()
        .ok_or(CoreError::Policy("alphabet index"))
}

/// Unbiased index in `0..upper` using rejection sampling.
fn random_index(upper: usize) -> CoreResult<usize> {
    if upper == 0 || upper > 256 {
        return Err(CoreError::Policy("bad alphabet"));
    }
    let limit = (256 / upper) * upper;
    let mut byte = [0u8; 1];
    for _ in 0..64 {
        fill_random(&mut byte)?;
        let value = usize::from(byte[0]);
        if value < limit {
            return Ok(value % upper);
        }
    }
    Err(CoreError::Policy("rng rejection sampling failed"))
}

#[cfg(test)]
mod tests {
    use super::generate_password;

    #[test]
    fn generator_covers_each_requested_class() {
        let generated = generate_password(24, true).expect("generator");
        let value = generated.password.as_str();
        assert_eq!(value.chars().count(), 24);
        assert!(value.chars().any(|c| c.is_ascii_lowercase()));
        assert!(value.chars().any(|c| c.is_ascii_uppercase()));
        assert!(value.chars().any(|c| c.is_ascii_digit()));
        assert!(value.chars().any(|c| "!@#$%^&*-_=+?".contains(c)));
        assert!(generate_password(7, false).is_err());
    }
}
