//! Public vault header. Everything in this file is visible to anyone who can
//! read the vault directory or package. Names, notes, and secrets are not here.

use crate::codec::{b64_decode, b64_encode};
use crate::error::{StoreError, StoreResult};
use crate::limits::{FORMAT_VERSION, MAX_CHUNK_SIZE, MAX_HEADER_LEN, MIN_CHUNK_SIZE, MIN_READER};
use hexvault_crypto::{KdfParams, SALT_LEN};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub format_version: u16,
    pub min_reader: u16,
    /// 32 lowercase hex characters. A random id, not a secret.
    pub vault_id: String,
    pub chunk_size: u32,
    pub kdf: KdfHeader,
    pub slots: Vec<SlotHeader>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KdfHeader {
    pub alg: String,
    pub version: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SlotHeader {
    pub id: String,
    pub kind: String,
    /// Sealed VMK (`hexvault_crypto::seal` blob), base64.
    pub wrapped_vmk_b64: String,
}

impl Header {
    pub fn to_json(&self) -> StoreResult<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|_| StoreError::Malformed("header encode"))?;
        if bytes.len() > usize::try_from(MAX_HEADER_LEN).unwrap_or(usize::MAX) {
            return Err(StoreError::TooLarge("header"));
        }
        Ok(bytes)
    }

    pub fn from_json(bytes: &[u8]) -> StoreResult<Self> {
        if bytes.len() > usize::try_from(MAX_HEADER_LEN).unwrap_or(0) {
            return Err(StoreError::TooLarge("header"));
        }
        let header: Header =
            serde_json::from_slice(bytes).map_err(|_| StoreError::Malformed("header json"))?;
        header.validate()?;
        Ok(header)
    }

    pub fn validate(&self) -> StoreResult<()> {
        if self.format_version != FORMAT_VERSION {
            return Err(StoreError::Malformed("unsupported format version"));
        }
        if self.min_reader > FORMAT_VERSION {
            return Err(StoreError::Malformed("vault requires a newer reader"));
        }
        if self.min_reader != MIN_READER {
            return Err(StoreError::Malformed("unsupported minimum reader"));
        }
        if self.chunk_size < MIN_CHUNK_SIZE || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(StoreError::Malformed("chunk size out of range"));
        }
        if self.vault_id.len() != 32
            || !self
                .vault_id
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return Err(StoreError::Malformed("vault id"));
        }
        if self.kdf.alg != "argon2id" || self.kdf.version != "0x13" {
            return Err(StoreError::Malformed("unsupported kdf"));
        }
        let params = self.kdf_params()?;
        params.validate()?;
        let salt = self.salt()?;
        if salt.len() != SALT_LEN {
            return Err(StoreError::Malformed("salt length"));
        }
        if self.slots.is_empty() || self.slots.len() > 8 {
            return Err(StoreError::Malformed("key slots"));
        }
        for slot in &self.slots {
            if slot.id.len() > 32
                || slot.id.is_empty()
                || !slot
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            {
                return Err(StoreError::Malformed("slot id"));
            }
            if slot.kind != "password" {
                return Err(StoreError::Malformed("unsupported key slot kind"));
            }
            let wrapped = b64_decode(&slot.wrapped_vmk_b64, 256)?;
            if wrapped.len() < 1 + 24 + 16 + 32 {
                return Err(StoreError::Malformed("wrapped key"));
            }
        }
        Ok(())
    }

    pub fn kdf_params(&self) -> StoreResult<KdfParams> {
        Ok(KdfParams {
            m_cost_kib: self.kdf.m_cost_kib,
            t_cost: self.kdf.t_cost,
            p_cost: self.kdf.p_cost,
        })
    }

    pub fn salt(&self) -> StoreResult<Vec<u8>> {
        b64_decode(&self.kdf.salt_b64, 64)
    }

    pub fn password_slot(&self) -> StoreResult<&SlotHeader> {
        self.slots
            .iter()
            .find(|s| s.kind == "password")
            .ok_or(StoreError::Malformed("missing password slot"))
    }
}

pub fn kdf_header(params: &KdfParams, salt: &[u8]) -> KdfHeader {
    KdfHeader {
        alg: "argon2id".to_string(),
        version: "0x13".to_string(),
        m_cost_kib: params.m_cost_kib,
        t_cost: params.t_cost,
        p_cost: params.p_cost,
        salt_b64: b64_encode(salt),
    }
}

/// Associated data for the VMK wrap. Deliberately excludes the ciphertext.
pub fn vmk_aad(
    vault_id: &[u8; 16],
    format_version: u16,
    chunk_size: u32,
    params: &KdfParams,
    salt: &[u8],
    slot_id: &str,
) -> Vec<u8> {
    let mut a = Vec::with_capacity(64 + salt.len() + slot_id.len());
    a.extend_from_slice(b"hexvault/v1/vmk-wrap\0");
    a.extend_from_slice(slot_id.as_bytes());
    a.push(0);
    a.extend_from_slice(vault_id);
    a.extend_from_slice(&format_version.to_le_bytes());
    a.extend_from_slice(&chunk_size.to_le_bytes());
    a.extend_from_slice(&params.m_cost_kib.to_le_bytes());
    a.extend_from_slice(&params.t_cost.to_le_bytes());
    a.extend_from_slice(&params.p_cost.to_le_bytes());
    a.extend_from_slice(salt);
    a
}

pub fn catalog_aad(vault_id: &[u8; 16]) -> Vec<u8> {
    let mut a = Vec::with_capacity(24 + 16);
    a.extend_from_slice(b"hexvault/v1/catalog\0");
    a.extend_from_slice(vault_id);
    a
}

pub fn dek_aad(vault_id: &[u8; 16], object_id: &[u8; 16]) -> Vec<u8> {
    let mut a = Vec::with_capacity(32 + 32);
    a.extend_from_slice(b"hexvault/v1/dek-wrap\0");
    a.extend_from_slice(vault_id);
    a.extend_from_slice(object_id);
    a
}

pub fn chunk_aad(
    vault_id: &[u8; 16],
    object_id: &[u8; 16],
    content_gen: u64,
    index: u32,
) -> Vec<u8> {
    let mut a = Vec::with_capacity(48);
    a.extend_from_slice(b"hexvault/v1/chunk\0");
    a.extend_from_slice(vault_id);
    a.extend_from_slice(object_id);
    a.extend_from_slice(&content_gen.to_le_bytes());
    a.extend_from_slice(&index.to_le_bytes());
    a
}
