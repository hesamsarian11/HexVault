//! Small binary helpers. Hex and base64 stay here so object ids used as path
//! components are checked before any join.

use crate::error::{StoreError, StoreResult};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0f)] as char);
    }
    s
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

pub fn decode_hex_16(s: &str) -> StoreResult<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 32 {
        return Err(StoreError::Malformed(
            "object id must be 32 lowercase hex chars",
        ));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi =
            hex_val(b[i * 2]).ok_or(StoreError::Malformed("object id is not lowercase hex"))?;
        let lo =
            hex_val(b[i * 2 + 1]).ok_or(StoreError::Malformed("object id is not lowercase hex"))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

pub fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn b64_decode(s: &str, max: usize) -> StoreResult<Vec<u8>> {
    if s.len() > max.saturating_mul(2).saturating_add(16) {
        return Err(StoreError::TooLarge("base64 field"));
    }
    let out = STANDARD
        .decode(s.trim().as_bytes())
        .map_err(|_| StoreError::Malformed("base64 field"))?;
    if out.len() > max {
        return Err(StoreError::TooLarge("decoded field"));
    }
    Ok(out)
}

/// Read a file that must already be within `max` bytes.
pub fn read_limited(path: &Path, max: u64) -> StoreResult<Vec<u8>> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() > max {
        return Err(StoreError::TooLarge("bounded read"));
    }
    let mut buf = Vec::new();
    file.take(max.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(StoreError::TooLarge("bounded read"));
    }
    Ok(buf)
}

pub fn read_exact_n<R: Read>(r: &mut R, n: usize) -> StoreResult<Vec<u8>> {
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

/// Read until `buf` is full or EOF. Returns bytes filled.
pub fn read_fill<R: std::io::Read>(r: &mut R, buf: &mut [u8]) -> StoreResult<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = r.read(
            buf.get_mut(filled..)
                .ok_or(StoreError::Malformed("read buffer"))?,
        )?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}
