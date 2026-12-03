//! A second step for opening a vault through the web interface.
//!
//! The authenticator key and the recovery codes live in one reserved note
//! inside the encrypted catalog, so the vault directory alone reveals nothing
//! about them. This is a gate on the local web API, not a second encryption
//! key: a tool that opens the directory directly with the password does not
//! pass through it. SECURITY.md says so in plain words.

use crate::error::{CoreError, CoreResult};
use crate::totp::TotpConfig;
use crate::{put_note, read_note, update_note, Note};
use hexvault_crypto::fill_random;
use hexvault_storage::{ObjectKind, ObjectView, Unlocked};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Name of the reserved note. It is hidden from every listing.
pub const TWO_FACTOR_NAME: &str = "hexvault:two-factor";

const RECOVERY_COUNT: usize = 8;
const RECOVERY_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    totp: TotpConfig,
    recovery: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TwoFactorStatus {
    pub enabled: bool,
    pub recovery_remaining: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondFactorUse {
    /// A fresh authenticator code. Carries its time step so replays can be refused.
    Totp(u64),
    /// A one-time recovery code. It has been used up.
    Recovery,
}

/// True for the reserved note that holds the second-step settings.
pub fn is_internal(view: &ObjectView) -> bool {
    view.kind == ObjectKind::Note && view.name == TWO_FACTOR_NAME
}

fn load(vault: &Unlocked) -> CoreResult<Option<(String, Stored)>> {
    let Some(view) = vault
        .list(Some(ObjectKind::Note))
        .into_iter()
        .find(is_internal)
    else {
        return Ok(None);
    };
    let note = read_note(vault, &view.id)?;
    let stored: Stored = serde_json::from_str(&note.body)
        .map_err(|_| CoreError::Policy("the second-step record is damaged"))?;
    Ok(Some((view.id, stored)))
}

fn note_for(stored: &Stored) -> CoreResult<Note> {
    let body = serde_json::to_string(stored)
        .map_err(|_| CoreError::Policy("the second-step record could not be written"))?;
    Ok(Note {
        title: TWO_FACTOR_NAME.to_string(),
        body,
        folder: String::new(),
        tags: Vec::new(),
    })
}

pub fn two_factor_status(vault: &Unlocked) -> CoreResult<TwoFactorStatus> {
    Ok(match load(vault)? {
        Some((_, stored)) => TwoFactorStatus {
            enabled: true,
            recovery_remaining: stored.recovery.len(),
        },
        None => TwoFactorStatus {
            enabled: false,
            recovery_remaining: 0,
        },
    })
}

pub fn two_factor_enabled(vault: &Unlocked) -> CoreResult<bool> {
    Ok(load(vault)?.is_some())
}

fn pick(alphabet: &[u8]) -> CoreResult<char> {
    let limit = 256 - (256 % alphabet.len());
    loop {
        let mut byte = [0u8; 1];
        fill_random(&mut byte)?;
        let value = usize::from(byte[0]);
        if value < limit {
            let index = value % alphabet.len();
            return Ok(char::from(alphabet.get(index).copied().unwrap_or(b'a')));
        }
    }
}

fn new_recovery_codes() -> CoreResult<Vec<String>> {
    let mut codes = Vec::with_capacity(RECOVERY_COUNT);
    for _ in 0..RECOVERY_COUNT {
        let mut code = String::with_capacity(9);
        for i in 0..8 {
            if i == 4 {
                code.push('-');
            }
            code.push(pick(RECOVERY_ALPHABET)?);
        }
        codes.push(code);
    }
    Ok(codes)
}

fn hash_recovery(code: &str) -> String {
    let normalised: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let mut hasher = Sha256::new();
    hasher.update(b"hexvault-recovery-v1:");
    hasher.update(normalised.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A new key for the person to add to their authenticator app. Nothing is
/// stored until `enable_two_factor` confirms a code from it.
pub fn begin_two_factor() -> CoreResult<TotpConfig> {
    TotpConfig::generate()
}

/// Turns the second step on after the person proves their app works. Returns
/// the recovery codes. This is the only time they are shown.
pub fn enable_two_factor(
    vault: &mut Unlocked,
    pending: &TotpConfig,
    code: &str,
    unix: u64,
) -> CoreResult<Vec<String>> {
    if load(vault)?.is_some() {
        return Err(CoreError::Policy("the second step is already on"));
    }
    if pending.verify(code, unix)?.is_none() {
        return Err(CoreError::Policy(
            "that code did not match. Check the time on your phone and try again",
        ));
    }
    let codes = new_recovery_codes()?;
    let stored = Stored {
        totp: pending.clone(),
        recovery: codes.iter().map(|c| hash_recovery(c)).collect(),
    };
    put_note(vault, &note_for(&stored)?)?;
    Ok(codes)
}

/// Checks a code typed at sign-in. `last_step` is the newest authenticator
/// step already accepted for this vault, so a captured code cannot be reused.
/// Returns `None` when the code is wrong, replayed, or already spent.
pub fn verify_second_factor(
    vault: &mut Unlocked,
    code: &str,
    unix: u64,
    last_step: u64,
) -> CoreResult<Option<SecondFactorUse>> {
    let Some((id, mut stored)) = load(vault)? else {
        return Err(CoreError::Policy("the second step is not turned on"));
    };
    if let Some(step) = stored.totp.verify(code, unix)? {
        if step <= last_step {
            return Ok(None);
        }
        return Ok(Some(SecondFactorUse::Totp(step)));
    }
    let hashed = hash_recovery(code);
    if let Some(position) = stored.recovery.iter().position(|h| *h == hashed) {
        stored.recovery.remove(position);
        update_note(vault, &id, &note_for(&stored)?)?;
        return Ok(Some(SecondFactorUse::Recovery));
    }
    Ok(None)
}

pub fn disable_two_factor(vault: &mut Unlocked) -> CoreResult<()> {
    if let Some((id, _)) = load(vault)? {
        vault.delete(&id, false).map_err(CoreError::from)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_codes_have_the_documented_shape() {
        let codes = new_recovery_codes().unwrap();
        assert_eq!(codes.len(), RECOVERY_COUNT);
        for code in &codes {
            assert_eq!(code.len(), 9);
            assert_eq!(code.as_bytes().get(4), Some(&b'-'));
        }
        let distinct: std::collections::BTreeSet<_> = codes.iter().collect();
        assert_eq!(distinct.len(), RECOVERY_COUNT);
    }

    #[test]
    fn recovery_hash_ignores_case_and_dashes() {
        assert_eq!(hash_recovery("abcd-efgh"), hash_recovery("ABCDEFGH"));
        assert_ne!(hash_recovery("abcd-efgh"), hash_recovery("abcd-efgi"));
    }
}
