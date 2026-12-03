//! Authenticated encryption: XChaCha20-Poly1305, random 192-bit nonce.
//!
//! Sealed blob layout (version 1):
//! `version (1 byte) || nonce (24 bytes) || ciphertext || tag (16 bytes)`
//!
//! The AEAD associated data is `version || context`, so the version byte is
//! authenticated and callers bind each blob to its purpose (e.g. object id).

use crate::{error::CryptoError, key::SecretKey, CRYPTO_VERSION};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

fn full_aad(version: u8, context: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(1 + context.len());
    aad.push(version);
    aad.extend_from_slice(context);
    aad
}

/// Encrypt `plaintext` under `key`, binding it to `context`.
pub fn seal(key: &SecretKey, context: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.as_bytes()));
    let mut nonce = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| CryptoError::Rng)?;
    let aad = full_aad(CRYPTO_VERSION, context);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(CRYPTO_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a blob produced by [`seal`]. Fails closed on any mismatch.
pub fn open(
    key: &SecretKey,
    context: &[u8],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if blob.len() < 1 + NONCE_LEN + TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    let version = blob[0];
    if version != CRYPTO_VERSION {
        return Err(CryptoError::UnsupportedVersion(version));
    }
    let (nonce, ct) = blob[1..].split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.as_bytes()));
    let aad = full_aad(version, context);
    let pt = cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> SecretKey {
        SecretKey::from_bytes([b; 32])
    }

    #[test]
    fn roundtrip() {
        let blob = seal(&key(1), b"obj:1", b"hello").unwrap();
        assert_eq!(&open(&key(1), b"obj:1", &blob).unwrap()[..], b"hello");
    }

    #[test]
    fn nonces_are_fresh() {
        let a = seal(&key(1), b"c", b"x").unwrap();
        let b = seal(&key(1), b"c", b"x").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn wrong_key_context_and_tamper_fail() {
        let blob = seal(&key(1), b"obj:1", b"hello").unwrap();
        assert_eq!(open(&key(2), b"obj:1", &blob), Err(CryptoError::Decrypt));
        assert_eq!(open(&key(1), b"obj:2", &blob), Err(CryptoError::Decrypt));
        for i in 0..blob.len() {
            let mut t = blob.clone();
            t[i] ^= 1;
            assert!(open(&key(1), b"obj:1", &t).is_err(), "byte {i}");
        }
    }

    #[test]
    fn rejects_short_and_unknown_version() {
        assert_eq!(open(&key(1), b"c", &[1, 2, 3]), Err(CryptoError::Malformed));
        let mut blob = seal(&key(1), b"c", b"x").unwrap();
        blob[0] = 99;
        assert_eq!(
            open(&key(1), b"c", &blob),
            Err(CryptoError::UnsupportedVersion(99))
        );
    }
}
