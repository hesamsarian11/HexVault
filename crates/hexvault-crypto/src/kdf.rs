//! Password-based key derivation: Argon2id.
//!
//! Parameters are stored per vault and validated on load. Because a vault file
//! is untrusted input, parameters are bounded on both sides: a floor so an
//! attacker cannot downgrade the KDF, and a ceiling so a crafted file cannot
//! exhaust memory or CPU.

use crate::{error::CryptoError, key::SecretKey};
use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

pub const SALT_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Floor: 19 MiB, t=2, p=1. Below this, `derive_kek` refuses to run.
    pub const MIN_M_KIB: u32 = 19 * 1024;
    pub const MIN_T: u32 = 2;
    /// Ceiling: 1 GiB, 10 iterations, 16 lanes.
    pub const MAX_M_KIB: u32 = 1024 * 1024;
    pub const MAX_T: u32 = 10;
    pub const MAX_P: u32 = 16;

    /// Default for new vaults: 64 MiB, t=3, p=1.
    ///
    /// Chosen as a moderate interactive cost: above the floor, and small enough
    /// that a laptop can unlock without a multi-second stall on one core.
    /// Raise `m_cost_kib` on machines that can spare the RAM. The stored
    /// parameters travel with the vault, so this default is not a format lock.
    pub const DEFAULT_V1: KdfParams = KdfParams {
        m_cost_kib: 64 * 1024,
        t_cost: 3,
        p_cost: 1,
    };

    /// Lowest parameters the floor allows. Used by tests and by operators who
    /// explicitly ask for the minimum. This is not a second, weaker algorithm.
    pub const MINIMUM: KdfParams = KdfParams {
        m_cost_kib: Self::MIN_M_KIB,
        t_cost: Self::MIN_T,
        p_cost: 1,
    };

    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.m_cost_kib < Self::MIN_M_KIB || self.t_cost < Self::MIN_T || self.p_cost < 1 {
            return Err(CryptoError::InvalidKdfParams("below minimum"));
        }
        if self.m_cost_kib > Self::MAX_M_KIB
            || self.t_cost > Self::MAX_T
            || self.p_cost > Self::MAX_P
        {
            return Err(CryptoError::InvalidKdfParams("above maximum"));
        }
        Ok(())
    }
}

pub fn generate_salt() -> Result<[u8; SALT_LEN], CryptoError> {
    let mut s = [0u8; SALT_LEN];
    OsRng.try_fill_bytes(&mut s).map_err(|_| CryptoError::Rng)?;
    Ok(s)
}

/// Derive the key-encryption key (KEK) from a password.
pub fn derive_kek(
    password: &[u8],
    salt: &[u8],
    params: &KdfParams,
) -> Result<SecretKey, CryptoError> {
    params.validate()?;
    if salt.len() < SALT_LEN {
        return Err(CryptoError::SaltTooShort { min: SALT_LEN });
    }
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| CryptoError::InvalidKdfParams("rejected by argon2"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, &mut out[..])
        .map_err(|_| CryptoError::KeyDerivation)?;
    Ok(SecretKey::from_bytes(*out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{Algorithm as Alg, Argon2 as A2, Params as P, Version as V};

    const FAST: KdfParams = KdfParams::MINIMUM;

    #[test]
    fn deterministic_and_input_sensitive() {
        let salt = [9u8; SALT_LEN];
        let a = derive_kek(b"pw", &salt, &FAST).unwrap();
        let b = derive_kek(b"pw", &salt, &FAST).unwrap();
        let c = derive_kek(b"pw2", &salt, &FAST).unwrap();
        let d = derive_kek(b"pw", &[8u8; SALT_LEN], &FAST).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert_ne!(a.as_bytes(), c.as_bytes());
        assert_ne!(a.as_bytes(), d.as_bytes());
    }

    #[test]
    fn rejects_weak_and_abusive_params() {
        let salt = [0u8; SALT_LEN];
        let weak = KdfParams {
            m_cost_kib: 8,
            ..FAST
        };
        let huge = KdfParams {
            m_cost_kib: u32::MAX,
            ..FAST
        };
        assert!(derive_kek(b"pw", &salt, &weak).is_err());
        assert!(derive_kek(b"pw", &salt, &huge).is_err());
        assert!(derive_kek(b"pw", &[0u8; 4], &FAST).is_err());
    }

    #[test]
    fn default_params_are_valid() {
        assert!(KdfParams::DEFAULT_V1.validate().is_ok());
        assert!(KdfParams::MINIMUM.validate().is_ok());
    }

    /// RFC 9106 §5.3 Argon2id, empty secret and associated data.
    /// Memory is 32 KiB, which is below the vault floor, so this calls the
    /// primitive directly. It checks the library, not `derive_kek`'s policy.
    #[test]
    fn rfc9106_argon2id_vector_no_secret() {
        let password = [0x01u8; 32];
        let salt = [0x02u8; 16];
        let params = P::new(32, 3, 4, Some(32)).unwrap();
        let argon = A2::new(Alg::Argon2id, V::V0x13, params);
        let mut out = [0u8; 32];
        argon
            .hash_password_into(&password, &salt, &mut out)
            .unwrap();
        let expected =
            hex_to_32("03aab965c12001c9d7d0d2de33192c0494b684bb148196d73c1df1acaf6d0c2e");
        assert_eq!(out, expected);
    }

    fn hex_to_32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        let b = s.as_bytes();
        for i in 0..32 {
            let hi = hex_val(b[i * 2]);
            let lo = hex_val(b[i * 2 + 1]);
            out[i] = (hi << 4) | lo;
        }
        out
    }

    fn hex_val(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => 0,
        }
    }
}
