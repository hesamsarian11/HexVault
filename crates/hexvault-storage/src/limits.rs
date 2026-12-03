//! Hard bounds applied before allocation. These are format and safety limits,
//! not a small "maximum file size" product cap.

/// Live directory vault marker at the start of `HEADER`.
pub const DIR_MAGIC: &[u8; 8] = b"HVLTDIR1";
/// Single-file package marker.
pub const PKG_MAGIC: &[u8; 8] = b"HVAULT1\0";
pub const FRAME_MAGIC: &[u8; 4] = b"CHNK";
pub const OBJ_MAGIC: &[u8; 4] = b"OBJH";
pub const CATALOG_MAGIC: &[u8; 4] = b"CATL";
pub const END_MAGIC: &[u8; 4] = b"END!";

pub const FORMAT_VERSION: u16 = 1;
pub const MIN_READER: u16 = 1;

pub const DEFAULT_CHUNK_SIZE: u32 = 1024 * 1024;
pub const MIN_CHUNK_SIZE: u32 = 64 * 1024;
pub const MAX_CHUNK_SIZE: u32 = 4 * 1024 * 1024;

pub const MAX_HEADER_LEN: u32 = 64 * 1024;
pub const MAX_CATALOG_LEN: u64 = 32 * 1024 * 1024;
/// 1 MiB chunks × this count = 1 TiB of plaintext per object.
pub const MAX_CHUNKS_PER_OBJECT: u32 = 1_048_576;
pub const MAX_OBJECTS: usize = 100_000;

pub const MAX_NAME_LEN: usize = 512;
pub const MAX_LABEL_LEN: usize = 128;
pub const MAX_FOLDER_LEN: usize = 1024;
pub const MAX_TAG_LEN: usize = 64;
pub const MAX_TAGS: usize = 32;
pub const MAX_FIELD_KEY: usize = 128;
pub const MAX_FIELD_VALUE: usize = 16 * 1024;
pub const MAX_FIELDS: usize = 64;
pub const MAX_FOLDER_DEPTH: usize = 16;

/// `version || nonce || tag` added by `hexvault_crypto::seal`.
pub const SEAL_OVERHEAD: u64 = 1 + 24 + 16;

pub const PRIMARY_SLOT: &str = "primary";

pub fn max_object_bytes(chunk_size: u32) -> u64 {
    u64::from(chunk_size) * u64::from(MAX_CHUNKS_PER_OBJECT)
}

pub fn max_sealed_chunk(chunk_size: u32) -> u64 {
    u64::from(chunk_size) + SEAL_OVERHEAD
}
