#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
//! On-disk vaults and portable `.hvault` packages.
//!
//! Cryptography lives in `hexvault-crypto`. This crate applies it: authenticated
//! headers, a sealed catalog, and fixed-size ciphertext chunks so a large file
//! is never held whole in memory.

mod codec;
mod error;
mod header;
mod limits;
mod model;
mod package;
mod vault;

pub use error::{StoreError, StoreResult};
pub use hexvault_crypto::KdfParams;
pub use limits::{max_object_bytes, DEFAULT_CHUNK_SIZE, MAX_CHUNKS_PER_OBJECT};
pub use model::{NewObject, ObjectKind, ObjectView};
pub use package::{export_package, import_package};
pub use vault::{
    inspect, inspect_structure, validate_password, CreateOptions, DoctorReport, Unlocked,
    VaultPublicInfo,
};
