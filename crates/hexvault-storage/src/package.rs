//! Single-file `.hvault` package.
//!
//! A package is a password-protected copy of selected objects. It is re-encrypted
//! under a new vault master key, so the package password does not unlock the
//! source vault and the source password does not unlock the package.
//!
//! The package is not anonymous and not a private channel. Anyone who can see
//! the file can see its size and the public header (KDF parameters, vault id).
//! Anyone who can intercept it can keep a copy. There is no server and no
//! recipient public key in this version: protection is the package password.
//!
//! Layout (little-endian):
//! ```text
//! magic "HVAULT1\\0" | version u16 | flags u16 | header_len u32 | header json
//! repeated:
//!   "OBJH" | object_id[16] | dek_len u32 | wrapped dek
//!   repeated "CHNK" | object_id[16] | index u32 | sealed_len u32 | sealed chunk
//! "CATL" | catalog_len u64 | sealed catalog
//! "END!"
//! ```
//! Chunks are the same XChaCha20-Poly1305 blobs as the live vault, with AAD
//! bound to the package vault id. Callers can stream: one chunk is in memory
//! at a time.

use crate::codec::{b64_encode, encode_hex, read_exact_n};
use crate::error::{StoreError, StoreResult};
use crate::header::{catalog_aad, chunk_aad, dek_aad, kdf_header, vmk_aad, Header, SlotHeader};
use crate::limits::{
    max_sealed_chunk, CATALOG_MAGIC, END_MAGIC, FORMAT_VERSION, FRAME_MAGIC, MAX_CATALOG_LEN,
    MAX_CHUNKS_PER_OBJECT, MAX_HEADER_LEN, MAX_OBJECTS, MIN_READER, OBJ_MAGIC, PKG_MAGIC,
    PRIMARY_SLOT, SEAL_OVERHEAD,
};
use crate::model::{validate_catalog, Catalog, NewObject, ObjectKind, ObjectRecord, ObjectView};
use crate::vault::{validate_password, Unlocked};
use hexvault_crypto::{aead, derive_kek, generate_salt, random_bytes, KdfParams, SecretKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use zeroize::Zeroize;

pub fn export_package<W: Write>(
    vault: &Unlocked,
    mut out: W,
    password: &[u8],
    kdf: KdfParams,
    ids: Option<&[String]>,
) -> StoreResult<usize> {
    validate_password(password)?;
    kdf.validate()?;
    let selected = select(vault, ids)?;
    let vault_id: [u8; 16] = random_bytes()?;
    let salt = generate_salt()?;
    let vmk = SecretKey::generate()?;
    let catalog_key = vmk.derive_subkey(b"hexvault/v1/catalog")?;
    let wrap_key = vmk.derive_subkey(b"hexvault/v1/dek-wrap")?;
    let chunk_size = vault.public_info().chunk_size;
    let kek = derive_kek(password, &salt, &kdf)?;
    let aad = vmk_aad(
        &vault_id,
        FORMAT_VERSION,
        chunk_size,
        &kdf,
        &salt,
        PRIMARY_SLOT,
    );
    let wrapped_vmk = aead::seal(&kek, &aad, vmk.expose_for_wrapping().as_slice())?;
    let header = Header {
        format_version: FORMAT_VERSION,
        min_reader: MIN_READER,
        vault_id: encode_hex(&vault_id),
        chunk_size,
        kdf: kdf_header(&kdf, &salt),
        slots: vec![SlotHeader {
            id: PRIMARY_SLOT.to_string(),
            kind: "password".to_string(),
            wrapped_vmk_b64: b64_encode(&wrapped_vmk),
        }],
    };
    header.validate()?;
    write_preamble(&mut out, &header)?;

    let mut records = Vec::with_capacity(selected.len());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for view in &selected {
        let object_id: [u8; 16] = random_bytes()?;
        let dek = SecretKey::generate()?;
        let wrapped_dek = aead::seal(
            &wrap_key,
            &dek_aad(&vault_id, &object_id),
            dek.expose_for_wrapping().as_slice(),
        )?;
        write_obj_header(&mut out, &object_id, &wrapped_dek)?;
        let mut sealer = Sealer {
            out: &mut out,
            buf: vec![0u8; chunk_size as usize],
            filled: 0,
            chunk_size: chunk_size as usize,
            index: 0,
            hasher: Sha256::new(),
            total: 0,
            dek,
            vault_id,
            object_id,
        };
        vault.read_to(&view.id, &mut sealer)?;
        let finished = sealer.finish()?;
        if finished.size != view.size || finished.hash_hex != view.sha256 {
            return Err(StoreError::Integrity);
        }
        records.push(ObjectRecord {
            id: encode_hex(&object_id),
            kind: view.kind,
            name: view.name.clone(),
            folder: view.folder.clone(),
            tags: view.tags.clone(),
            mime: view.mime.clone(),
            size: finished.size,
            created_unix: view.created_unix,
            updated_unix: now,
            content_gen: 1,
            chunk_count: finished.chunk_count,
            dek_wrapped_b64: b64_encode(&wrapped_dek),
            plaintext_sha256_hex: finished.hash_hex,
            fields: view.fields.clone(),
        });
    }

    let catalog = Catalog {
        generation: 1,
        label: vault.label().to_string(),
        objects: records,
    };
    validate_catalog(&catalog)?;
    let plain =
        serde_json::to_vec(&catalog).map_err(|_| StoreError::Malformed("catalog encode"))?;
    if plain.len() as u64 > MAX_CATALOG_LEN {
        return Err(StoreError::TooLarge("catalog"));
    }
    let sealed = aead::seal(&catalog_key, &catalog_aad(&vault_id), &plain)?;
    out.write_all(CATALOG_MAGIC)?;
    out.write_all(&(sealed.len() as u64).to_le_bytes())?;
    out.write_all(&sealed)?;
    out.write_all(END_MAGIC)?;
    Ok(selected.len())
}

pub fn import_package<R: Read>(
    dest: &mut Unlocked,
    mut reader: R,
    password: &[u8],
) -> StoreResult<Vec<ObjectView>> {
    validate_password(password)?;
    let (header, keys) = read_preamble(&mut reader, password)?;
    let mut state = PkgState {
        reader,
        look: None,
        keys,
        chunk_size: header.chunk_size,
    };
    let mut staged: Vec<Staged> = Vec::new();
    let outcome = (|| -> StoreResult<Vec<ObjectView>> {
        loop {
            let item = state.pull()?;
            match item {
                Item::End => return Err(StoreError::Malformed("package ended before the catalog")),
                Item::Catalog(bytes) => {
                    let views = finish_import(dest, &mut staged, &state.keys, &bytes)?;
                    match state.pull()? {
                        Item::End => {}
                        _ => return Err(StoreError::Malformed("data after catalog")),
                    }
                    let mut extra = [0u8; 1];
                    if state.reader.read(&mut extra)? != 0 {
                        return Err(StoreError::Malformed("trailing bytes"));
                    }
                    return Ok(views);
                }
                Item::Object { id, dek } => {
                    if staged.len() >= MAX_OBJECTS
                        || dest.object_count() + staged.len() >= MAX_OBJECTS
                    {
                        return Err(StoreError::TooLarge("object count"));
                    }
                    let mut plain = ObjectPlain {
                        state: &mut state,
                        id,
                        dek,
                        expect: 0,
                        pending: Vec::new(),
                        off: 0,
                        eof: false,
                    };
                    let spec = NewObject {
                        kind: ObjectKind::File,
                        name: "package-import".to_string(),
                        folder: String::new(),
                        tags: Vec::new(),
                        mime: "application/octet-stream".to_string(),
                        fields: BTreeMap::new(),
                    };
                    let view = dest.import_reader(spec, &mut plain)?;
                    staged.push(Staged {
                        package_id: encode_hex(&id),
                        dest_id: view.id.clone(),
                        size: view.size,
                        sha256: view.sha256.clone(),
                    });
                }
            }
        }
    })();
    if outcome.is_err() {
        for item in &staged {
            let _ = dest.delete(&item.dest_id, false);
        }
    }
    outcome
}

struct Staged {
    package_id: String,
    dest_id: String,
    size: u64,
    sha256: String,
}

struct PkgKeys {
    vault_id: [u8; 16],
    wrap_key: SecretKey,
    catalog_key: SecretKey,
}

struct PkgState<R> {
    reader: R,
    look: Option<Item>,
    keys: PkgKeys,
    chunk_size: u32,
}

enum Item {
    Object { id: [u8; 16], dek: SecretKey },
    Catalog(Vec<u8>),
    End,
}

struct FinishedSeal {
    chunk_count: u32,
    size: u64,
    hash_hex: String,
}

struct Sealer<'a, W> {
    out: &'a mut W,
    buf: Vec<u8>,
    filled: usize,
    chunk_size: usize,
    index: u32,
    hasher: Sha256,
    total: u64,
    dek: SecretKey,
    vault_id: [u8; 16],
    object_id: [u8; 16],
}

impl<W: Write> Sealer<'_, W> {
    fn seal_current(&mut self) -> StoreResult<()> {
        if self.index >= MAX_CHUNKS_PER_OBJECT {
            return Err(StoreError::TooLarge("chunk count"));
        }
        let piece = self
            .buf
            .get(..self.filled)
            .ok_or(StoreError::Malformed("seal buffer"))?;
        self.hasher.update(piece);
        let aad = chunk_aad(&self.vault_id, &self.object_id, 1, self.index);
        let sealed = aead::seal(&self.dek, &aad, piece)?;
        write_chunk(self.out, &self.object_id, self.index, &sealed)?;
        self.total = self.total.saturating_add(self.filled as u64);
        self.index = self.index.saturating_add(1);
        self.filled = 0;
        Ok(())
    }

    fn finish(mut self) -> StoreResult<FinishedSeal> {
        if self.filled > 0 {
            self.seal_current()?;
        }
        let hash_hex = encode_hex(self.hasher.clone().finalize().as_slice());
        self.buf.zeroize();
        Ok(FinishedSeal {
            chunk_count: self.index,
            size: self.total,
            hash_hex,
        })
    }
}

impl<W: Write> Write for Sealer<'_, W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let mut off = 0;
        while off < data.len() {
            let space = self.chunk_size.saturating_sub(self.filled);
            let n = std::cmp::min(space, data.len() - off);
            let dest = self
                .buf
                .get_mut(self.filled..self.filled + n)
                .ok_or_else(|| std::io::Error::other("seal buffer"))?;
            let src = data
                .get(off..off + n)
                .ok_or_else(|| std::io::Error::other("seal input"))?;
            dest.copy_from_slice(src);
            self.filled += n;
            off += n;
            if self.filled == self.chunk_size {
                self.seal_current().map_err(io_store)?;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<W> Drop for Sealer<'_, W> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

struct ObjectPlain<'a, R> {
    state: &'a mut PkgState<R>,
    id: [u8; 16],
    dek: SecretKey,
    expect: u32,
    pending: Vec<u8>,
    off: usize,
    eof: bool,
}

impl<R: Read> Read for ObjectPlain<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.off >= self.pending.len() {
            if self.eof {
                return Ok(0);
            }
            self.pull_more().map_err(io_store)?;
            if self.off >= self.pending.len() {
                return Ok(0);
            }
        }
        let src = self
            .pending
            .get(self.off..)
            .ok_or_else(|| std::io::Error::other("plain buffer"))?;
        let n = std::cmp::min(buf.len(), src.len());
        buf.get_mut(..n)
            .ok_or_else(|| std::io::Error::other("output buffer"))?
            .copy_from_slice(
                src.get(..n)
                    .ok_or_else(|| std::io::Error::other("plain buffer"))?,
            );
        self.off += n;
        if self.off >= self.pending.len() {
            self.pending.zeroize();
            self.pending.clear();
            self.off = 0;
        }
        Ok(n)
    }
}

impl<R: Read> ObjectPlain<'_, R> {
    fn pull_more(&mut self) -> StoreResult<()> {
        let magic = match read_magic_or_eof(&mut self.state.reader)? {
            Some(m) => m,
            None => return Err(StoreError::Malformed("truncated package")),
        };
        if magic == *FRAME_MAGIC {
            let (id, index, sealed) =
                read_chunk_body(&mut self.state.reader, self.state.chunk_size)?;
            if id != self.id || index != self.expect {
                return Err(StoreError::Malformed("chunk sequence"));
            }
            let aad = chunk_aad(&self.state.keys.vault_id, &self.id, 1, index);
            let mut plain =
                aead::open(&self.dek, &aad, &sealed).map_err(|_| StoreError::Integrity)?;
            self.pending = plain.to_vec();
            plain.zeroize();
            self.off = 0;
            self.expect = self.expect.saturating_add(1);
            if self.expect > MAX_CHUNKS_PER_OBJECT {
                return Err(StoreError::TooLarge("chunk count"));
            }
            return Ok(());
        }
        let item = read_item_rest(
            magic,
            &mut self.state.reader,
            &self.state.keys,
            self.state.chunk_size,
        )?;
        self.state.look = Some(item);
        self.eof = true;
        Ok(())
    }
}

impl<R: Read> PkgState<R> {
    fn pull(&mut self) -> StoreResult<Item> {
        if let Some(item) = self.look.take() {
            return Ok(item);
        }
        let magic = read_magic_or_eof(&mut self.reader)?
            .ok_or(StoreError::Malformed("truncated package"))?;
        read_item_rest(magic, &mut self.reader, &self.keys, self.chunk_size)
    }
}

fn finish_import(
    dest: &mut Unlocked,
    staged: &mut [Staged],
    keys: &PkgKeys,
    sealed_catalog: &[u8],
) -> StoreResult<Vec<ObjectView>> {
    if sealed_catalog.len() as u64 > MAX_CATALOG_LEN + SEAL_OVERHEAD {
        return Err(StoreError::TooLarge("catalog"));
    }
    let plain = aead::open(
        &keys.catalog_key,
        &catalog_aad(&keys.vault_id),
        sealed_catalog,
    )
    .map_err(|_| StoreError::Integrity)?;
    let catalog: Catalog =
        serde_json::from_slice(plain.as_slice()).map_err(|_| StoreError::Malformed("catalog"))?;
    validate_catalog(&catalog)?;
    if catalog.objects.len() != staged.len() {
        return Err(StoreError::Malformed(
            "catalog does not match package frames",
        ));
    }
    for (view, obj) in staged.iter().zip(catalog.objects.iter()) {
        if view.package_id != obj.id
            || view.size != obj.size
            || view.sha256 != obj.plaintext_sha256_hex
        {
            return Err(StoreError::Integrity);
        }
    }
    let mut out = Vec::with_capacity(staged.len());
    for (view, obj) in staged.iter().zip(catalog.objects.iter()) {
        let updated = dest.update_meta(
            &view.dest_id,
            NewObject {
                kind: obj.kind,
                name: obj.name.clone(),
                folder: obj.folder.clone(),
                tags: obj.tags.clone(),
                mime: obj.mime.clone(),
                fields: obj.fields.clone(),
            },
        )?;
        out.push(updated);
    }
    Ok(out)
}

fn select(vault: &Unlocked, ids: Option<&[String]>) -> StoreResult<Vec<ObjectView>> {
    match ids {
        None => Ok(vault.list(None)),
        Some(list) => {
            if list.len() > MAX_OBJECTS {
                return Err(StoreError::TooLarge("object count"));
            }
            let mut out = Vec::with_capacity(list.len());
            for id in list {
                out.push(vault.get(id)?);
            }
            Ok(out)
        }
    }
}

fn write_preamble<W: Write>(out: &mut W, header: &Header) -> StoreResult<()> {
    let json = header.to_json()?;
    out.write_all(PKG_MAGIC)?;
    out.write_all(&FORMAT_VERSION.to_le_bytes())?;
    out.write_all(&0u16.to_le_bytes())?;
    let len = u32::try_from(json.len()).map_err(|_| StoreError::TooLarge("header"))?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(&json)?;
    Ok(())
}

fn write_obj_header<W: Write>(out: &mut W, id: &[u8; 16], wrapped_dek: &[u8]) -> StoreResult<()> {
    out.write_all(OBJ_MAGIC)?;
    out.write_all(id)?;
    let len = u32::try_from(wrapped_dek.len()).map_err(|_| StoreError::TooLarge("wrapped dek"))?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(wrapped_dek)?;
    Ok(())
}

fn write_chunk<W: Write>(out: &mut W, id: &[u8; 16], index: u32, sealed: &[u8]) -> StoreResult<()> {
    out.write_all(FRAME_MAGIC)?;
    out.write_all(id)?;
    out.write_all(&index.to_le_bytes())?;
    let len = u32::try_from(sealed.len()).map_err(|_| StoreError::TooLarge("chunk"))?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(sealed)?;
    Ok(())
}

fn read_preamble<R: Read>(reader: &mut R, password: &[u8]) -> StoreResult<(Header, PkgKeys)> {
    let magic = read_array::<8>(reader)?;
    if &magic != PKG_MAGIC {
        return Err(StoreError::Malformed("package magic"));
    }
    let version = u16::from_le_bytes(read_array::<2>(reader)?);
    if version != FORMAT_VERSION {
        return Err(StoreError::Malformed("unsupported package version"));
    }
    let flags = u16::from_le_bytes(read_array::<2>(reader)?);
    if flags != 0 {
        return Err(StoreError::Malformed("unsupported package flags"));
    }
    let header_len = u32::from_le_bytes(read_array::<4>(reader)?);
    if header_len > MAX_HEADER_LEN {
        return Err(StoreError::TooLarge("header"));
    }
    let json = read_exact_n(reader, header_len as usize)?;
    let header = Header::from_json(&json)?;
    let vault_id_bytes = crate::codec::decode_hex_16(&header.vault_id)?;
    let params = header.kdf_params()?;
    let salt = header.salt()?;
    let kek = derive_kek(password, &salt, &params)?;
    let slot = header.password_slot()?;
    let aad = vmk_aad(
        &vault_id_bytes,
        header.format_version,
        header.chunk_size,
        &params,
        &salt,
        &slot.id,
    );
    let wrapped = crate::codec::b64_decode(&slot.wrapped_vmk_b64, 512)?;
    let plain = aead::open(&kek, &aad, &wrapped).map_err(|_| StoreError::UnlockFailed)?;
    if plain.len() != 32 {
        return Err(StoreError::UnlockFailed);
    }
    let mut raw = zeroize::Zeroizing::new([0u8; 32]);
    raw.copy_from_slice(plain.as_slice());
    let vmk = SecretKey::from_bytes(*raw);
    let keys = PkgKeys {
        vault_id: vault_id_bytes,
        catalog_key: vmk.derive_subkey(b"hexvault/v1/catalog")?,
        wrap_key: vmk.derive_subkey(b"hexvault/v1/dek-wrap")?,
    };
    Ok((header, keys))
}

fn read_item_rest<R: Read>(
    magic: [u8; 4],
    reader: &mut R,
    keys: &PkgKeys,
    chunk_size: u32,
) -> StoreResult<Item> {
    if magic == *OBJ_MAGIC {
        let id = read_array::<16>(reader)?;
        let dek_len = u32::from_le_bytes(read_array::<4>(reader)?);
        if !(32..=512).contains(&dek_len) {
            return Err(StoreError::Malformed("wrapped dek length"));
        }
        let wrapped = read_exact_n(reader, dek_len as usize)?;
        let plain = aead::open(keys.wrap_key_ref(), &dek_aad(&keys.vault_id, &id), &wrapped)
            .map_err(|_| StoreError::Integrity)?;
        if plain.len() != 32 {
            return Err(StoreError::Integrity);
        }
        let mut raw = zeroize::Zeroizing::new([0u8; 32]);
        raw.copy_from_slice(plain.as_slice());
        return Ok(Item::Object {
            id,
            dek: SecretKey::from_bytes(*raw),
        });
    }
    if magic == *CATALOG_MAGIC {
        let len = u64::from_le_bytes(read_array::<8>(reader)?);
        if len > MAX_CATALOG_LEN + SEAL_OVERHEAD {
            return Err(StoreError::TooLarge("catalog"));
        }
        let n = usize::try_from(len).map_err(|_| StoreError::TooLarge("catalog"))?;
        return Ok(Item::Catalog(read_exact_n(reader, n)?));
    }
    if magic == *END_MAGIC {
        return Ok(Item::End);
    }
    if magic == *FRAME_MAGIC {
        // A chunk with no object header is not a valid stream position here.
        let _ = read_chunk_body(reader, chunk_size)?;
        return Err(StoreError::Malformed("chunk before object header"));
    }
    Err(StoreError::Malformed("unknown package frame"))
}

fn read_chunk_body<R: Read>(
    reader: &mut R,
    chunk_size: u32,
) -> StoreResult<([u8; 16], u32, Vec<u8>)> {
    let id = read_array::<16>(reader)?;
    let index = u32::from_le_bytes(read_array::<4>(reader)?);
    let sealed_len = u32::from_le_bytes(read_array::<4>(reader)?);
    if u64::from(sealed_len) > max_sealed_chunk(chunk_size) {
        return Err(StoreError::TooLarge("chunk"));
    }
    let sealed = read_exact_n(reader, sealed_len as usize)?;
    Ok((id, index, sealed))
}

fn read_magic_or_eof<R: Read>(reader: &mut R) -> StoreResult<Option<[u8; 4]>> {
    let mut buf = [0u8; 4];
    let mut filled = 0;
    while filled < 4 {
        let n = reader.read(
            buf.get_mut(filled..)
                .ok_or(StoreError::Malformed("magic"))?,
        )?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(StoreError::Malformed("truncated package"));
        }
        filled += n;
    }
    Ok(Some(buf))
}

fn read_array<const N: usize>(reader: &mut impl Read) -> StoreResult<[u8; N]> {
    let mut buf = [0u8; N];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

fn io_store(err: StoreError) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string())
}

impl PkgKeys {
    fn wrap_key_ref(&self) -> &SecretKey {
        &self.wrap_key
    }
}
