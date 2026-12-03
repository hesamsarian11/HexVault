//! Directory vault.
//!
//! ```text
//! personal.hvault/
//!   HEADER     public parameters and password-wrapped VMK
//!   STATE      sealed catalog (names, tags, wrapped per-object keys)
//!   LOCK       advisory exclusive lock while a process has the vault open
//!   chunks/<object id>/<content generation>/<index>.bin
//! ```
//!
//! `HEADER` is readable without the password. `STATE` and chunk files are
//! XChaCha20-Poly1305 blobs. A crash during import leaves unreferenced chunk
//! directories; the catalog remains the last committed state. `doctor` reports
//! those leftovers. Deletion removes the wrapped data key from the catalog
//! first. Overwriting chunk files afterwards is best-effort and is not a
//! promise about SSDs, snapshots, or backups.

use crate::codec::{b64_decode, b64_encode, decode_hex_16, encode_hex, read_fill, read_limited};
use crate::error::{StoreError, StoreResult};
use crate::header::{catalog_aad, chunk_aad, dek_aad, kdf_header, vmk_aad, Header, SlotHeader};
use crate::limits::{
    max_sealed_chunk, DIR_MAGIC, FORMAT_VERSION, MAX_CATALOG_LEN, MAX_CHUNKS_PER_OBJECT,
    MAX_HEADER_LEN, MIN_READER, PRIMARY_SLOT, SEAL_OVERHEAD,
};
use crate::model::{
    validate_catalog, validate_fields, validate_folder, validate_label, validate_name,
    validate_tags, Catalog, NewObject, ObjectKind, ObjectRecord, ObjectView,
};
use fs4::fs_std::FileExt;
use hexvault_crypto::{
    self as crypto, aead, derive_kek, generate_salt, random_bytes, KdfParams, SecretKey, SALT_LEN,
};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

const MIN_PASSWORD_LEN: usize = 10;
const MAX_PASSWORD_LEN: usize = 1024;
#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0x20000;

pub struct CreateOptions<'a> {
    pub password: &'a [u8],
    pub label: &'a str,
    pub kdf: KdfParams,
    pub chunk_size: u32,
}

#[derive(Debug, Clone)]
pub struct VaultPublicInfo {
    pub format_version: u16,
    pub vault_id: String,
    pub chunk_size: u32,
    pub kdf_alg: String,
    pub kdf_version: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub slot_kinds: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub header_ok: bool,
    pub unlocked: bool,
    pub format_version: Option<u16>,
    pub object_count: u64,
    pub missing_chunks: u64,
    pub hash_mismatches: u64,
    pub issues: Vec<String>,
    pub orphan_dirs: Vec<String>,
}

struct ChunkWrite {
    chunk_count: u32,
    size: u64,
    hash_hex: String,
    dek_wrapped_b64: String,
}

pub struct Unlocked {
    root: PathBuf,
    header: Header,
    vault_id: [u8; 16],
    chunk_size: usize,
    vmk: SecretKey,
    catalog_key: SecretKey,
    wrap_key: SecretKey,
    catalog: Catalog,
    _lock: File,
}

impl std::fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unlocked")
            .field("root", &self.root)
            .field("vault_id", &self.header.vault_id)
            .field("objects", &self.catalog.objects.len())
            .finish_non_exhaustive()
    }
}

impl Unlocked {
    pub fn create(path: &Path, opts: CreateOptions<'_>) -> StoreResult<Self> {
        check_password(opts.password)?;
        validate_label(opts.label)?;
        opts.kdf.validate()?;
        if opts.chunk_size < crate::limits::MIN_CHUNK_SIZE
            || opts.chunk_size > crate::limits::MAX_CHUNK_SIZE
        {
            return Err(StoreError::InvalidArgument("chunk size"));
        }
        let root = resolve_vault_dir(path)?;
        if root.exists() {
            return Err(StoreError::AlreadyExists);
        }
        fs::create_dir(&root)?;
        let cleanup = root.clone();
        let created = Self::finish_create(root, opts);
        if created.is_err() {
            let _ = fs::remove_dir_all(&cleanup);
        }
        created
    }

    fn finish_create(root: PathBuf, opts: CreateOptions<'_>) -> StoreResult<Self> {
        fs::create_dir(root.join("chunks"))?;
        let lock = lock_vault(&root)?;
        let vault_id: [u8; 16] = random_bytes()?;
        let salt = generate_salt()?;
        let vmk = SecretKey::generate()?;
        let (catalog_key, wrap_key) = derive_keys(&vmk)?;
        let kek = derive_kek(opts.password, &salt, &opts.kdf)?;
        let aad = vmk_aad(
            &vault_id,
            FORMAT_VERSION,
            opts.chunk_size,
            &opts.kdf,
            &salt,
            PRIMARY_SLOT,
        );
        let wrapped = aead::seal(&kek, &aad, vmk.expose_for_wrapping().as_slice())?;
        let header = Header {
            format_version: FORMAT_VERSION,
            min_reader: MIN_READER,
            vault_id: encode_hex(&vault_id),
            chunk_size: opts.chunk_size,
            kdf: kdf_header(&opts.kdf, &salt),
            slots: vec![SlotHeader {
                id: PRIMARY_SLOT.to_string(),
                kind: "password".to_string(),
                wrapped_vmk_b64: b64_encode(&wrapped),
            }],
        };
        header.validate()?;
        write_header_file(&root, &header)?;
        let catalog = Catalog::empty(opts.label.to_string());
        let mut vault = Unlocked {
            root,
            header,
            vault_id,
            chunk_size: usize::try_from(opts.chunk_size)
                .map_err(|_| StoreError::InvalidArgument("chunk size"))?,
            vmk,
            catalog_key,
            wrap_key,
            catalog,
            _lock: lock,
        };
        vault.commit_catalog()?;
        Ok(vault)
    }

    pub fn open(path: &Path, password: &[u8]) -> StoreResult<Self> {
        check_password(password)?;
        let root = resolve_vault_dir(path)?;
        if !root.is_dir() {
            return Err(StoreError::NotFound);
        }
        let lock = lock_vault(&root)?;
        let header = read_header_file(&root)?;
        let vault_id = decode_hex_16(&header.vault_id)?;
        let vmk = unwrap_vmk(&header, password, &vault_id)?;
        let (catalog_key, wrap_key) = derive_keys(&vmk)?;
        let catalog = read_catalog(&root, &catalog_key, &vault_id)?;
        let chunk_size =
            usize::try_from(header.chunk_size).map_err(|_| StoreError::Malformed("chunk size"))?;
        Ok(Self {
            root,
            header,
            vault_id,
            chunk_size,
            vmk,
            catalog_key,
            wrap_key,
            catalog,
            _lock: lock,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn label(&self) -> &str {
        &self.catalog.label
    }

    pub fn public_info(&self) -> VaultPublicInfo {
        info_from_header(&self.header)
    }

    pub fn object_count(&self) -> usize {
        self.catalog.objects.len()
    }

    pub fn list(&self, kind: Option<ObjectKind>) -> Vec<ObjectView> {
        self.catalog
            .objects
            .iter()
            .filter(|o| match kind {
                Some(k) => o.kind == k,
                None => true,
            })
            .map(ObjectView::from)
            .collect()
    }

    pub fn get(&self, id: &str) -> StoreResult<ObjectView> {
        Ok(ObjectView::from(self.record(id)?))
    }

    pub fn import_reader<R: Read>(
        &mut self,
        spec: NewObject,
        reader: R,
    ) -> StoreResult<ObjectView> {
        self.check_spec(&spec)?;
        if self.catalog.objects.len() >= crate::limits::MAX_OBJECTS {
            return Err(StoreError::TooLarge("object count"));
        }
        let id = random_bytes::<16>()?;
        let id_hex = encode_hex(&id);
        let written = write_object_chunks(
            &self.root,
            &self.vault_id,
            &self.wrap_key,
            &id,
            1,
            self.chunk_size,
            reader,
        )?;
        let now = now_unix();
        let record = ObjectRecord {
            id: id_hex,
            kind: spec.kind,
            name: spec.name,
            folder: spec.folder,
            tags: spec.tags,
            mime: spec.mime,
            size: written.size,
            created_unix: now,
            updated_unix: now,
            content_gen: 1,
            chunk_count: written.chunk_count,
            dek_wrapped_b64: written.dek_wrapped_b64,
            plaintext_sha256_hex: written.hash_hex,
            fields: spec.fields,
        };
        self.catalog.objects.push(record);
        if let Err(err) = self.commit_catalog() {
            self.catalog.objects.pop();
            let _ = fs::remove_dir_all(self.gen_dir(&id, 1));
            return Err(err);
        }
        self.record(encode_hex(&id).as_str())
            .map(ObjectView::from)
            .map_err(|_| StoreError::Integrity)
    }

    pub fn replace_reader<R: Read>(
        &mut self,
        id: &str,
        spec: NewObject,
        reader: R,
    ) -> StoreResult<ObjectView> {
        self.check_spec(&spec)?;
        let index = self.index_of(id)?;
        let old_gen = self.catalog.objects[index].content_gen;
        let new_gen = old_gen
            .checked_add(1)
            .ok_or(StoreError::TooLarge("content generation"))?;
        let id_bytes = decode_hex_16(id)?;
        let written = write_object_chunks(
            &self.root,
            &self.vault_id,
            &self.wrap_key,
            &id_bytes,
            new_gen,
            self.chunk_size,
            reader,
        )?;
        let previous = self.catalog.objects[index].clone();
        {
            let obj = &mut self.catalog.objects[index];
            obj.kind = spec.kind;
            obj.name = spec.name;
            obj.folder = spec.folder;
            obj.tags = spec.tags;
            obj.mime = spec.mime;
            obj.fields = spec.fields;
            obj.size = written.size;
            obj.updated_unix = now_unix();
            obj.content_gen = new_gen;
            obj.chunk_count = written.chunk_count;
            obj.dek_wrapped_b64 = written.dek_wrapped_b64;
            obj.plaintext_sha256_hex = written.hash_hex;
        }
        if let Err(err) = self.commit_catalog() {
            self.catalog.objects[index] = previous;
            let _ = fs::remove_dir_all(self.gen_dir(&id_bytes, new_gen));
            return Err(err);
        }
        let _ = fs::remove_dir_all(self.gen_dir(&id_bytes, old_gen));
        Ok(ObjectView::from(&self.catalog.objects[index]))
    }

    pub fn read_to<W: Write>(&self, id: &str, mut out: W) -> StoreResult<u64> {
        let mut total = 0u64;
        self.with_plaintext(id, |plain| {
            out.write_all(plain)?;
            total += plain.len() as u64;
            Ok(())
        })?;
        Ok(total)
    }

    /// Load a small object into memory. Refuses objects above `max` bytes.
    pub fn read_bounded(&self, id: &str, max: u64) -> StoreResult<zeroize::Zeroizing<Vec<u8>>> {
        let record = self.record(id)?;
        if record.size > max {
            return Err(StoreError::TooLarge(
                "object is larger than the in-memory cap",
            ));
        }
        let mut buf = zeroize::Zeroizing::new(Vec::new());
        self.with_plaintext(id, |plain| {
            buf.extend_from_slice(plain);
            Ok(())
        })?;
        Ok(buf)
    }

    pub fn delete(&mut self, id: &str, erase: bool) -> StoreResult<()> {
        let index = self.index_of(id)?;
        let removed = self.catalog.objects.remove(index);
        if let Err(err) = self.commit_catalog() {
            self.catalog.objects.insert(index, removed);
            return Err(err);
        }
        let id_bytes = decode_hex_16(&removed.id)?;
        let dir = self.root.join("chunks").join(&removed.id);
        if erase {
            best_effort_erase(&dir);
        }
        let _ = fs::remove_dir_all(&dir);
        let _ = id_bytes;
        Ok(())
    }

    pub fn set_label(&mut self, label: &str) -> StoreResult<()> {
        validate_label(label)?;
        let previous = self.catalog.label.clone();
        self.catalog.label = label.to_string();
        if let Err(err) = self.commit_catalog() {
            self.catalog.label = previous;
            return Err(err);
        }
        Ok(())
    }

    /// Replace searchable metadata without rewriting payload chunks.
    pub fn update_meta(&mut self, id: &str, spec: NewObject) -> StoreResult<ObjectView> {
        self.check_spec(&spec)?;
        let index = self.index_of(id)?;
        let previous = self.catalog.objects[index].clone();
        {
            let obj = &mut self.catalog.objects[index];
            obj.kind = spec.kind;
            obj.name = spec.name;
            obj.folder = spec.folder;
            obj.tags = spec.tags;
            obj.mime = spec.mime;
            obj.fields = spec.fields;
            obj.updated_unix = now_unix();
        }
        if let Err(err) = self.commit_catalog() {
            self.catalog.objects[index] = previous;
            return Err(err);
        }
        self.catalog
            .objects
            .get(index)
            .map(ObjectView::from)
            .ok_or(StoreError::Integrity)
    }

    pub fn change_password(&mut self, new_password: &[u8], kdf: KdfParams) -> StoreResult<()> {
        check_password(new_password)?;
        kdf.validate()?;
        let salt = generate_salt()?;
        let kek = derive_kek(new_password, &salt, &kdf)?;
        let aad = vmk_aad(
            &self.vault_id,
            FORMAT_VERSION,
            self.header.chunk_size,
            &kdf,
            &salt,
            PRIMARY_SLOT,
        );
        let wrapped = aead::seal(&kek, &aad, self.vmk.expose_for_wrapping().as_slice())?;
        let previous = self.header.clone();
        self.header.kdf = kdf_header(&kdf, &salt);
        self.header.slots = vec![SlotHeader {
            id: PRIMARY_SLOT.to_string(),
            kind: "password".to_string(),
            wrapped_vmk_b64: b64_encode(&wrapped),
        }];
        if let Err(err) = write_header_file(&self.root, &self.header) {
            self.header = previous;
            return Err(err);
        }
        Ok(())
    }

    pub fn doctor(&self, verify_hashes: bool) -> StoreResult<DoctorReport> {
        let mut report = structural_report(&self.root)?;
        report.unlocked = true;
        report.header_ok = true;
        report.object_count = self.catalog.objects.len() as u64;
        let mut referenced = std::collections::BTreeSet::new();
        for obj in &self.catalog.objects {
            if decode_hex_16(&obj.id).is_err() {
                report.issues.push(format!("bad id {}", obj.id));
                continue;
            }
            referenced.insert(format!("{}/{:016x}", obj.id, obj.content_gen));
            for index in 0..obj.chunk_count {
                let path = chunk_file(&self.root, &obj.id, obj.content_gen, index);
                match fs::symlink_metadata(&path) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        report.missing_chunks += 1;
                        report.issues.push(format!("chunk is a symlink: {path:?}"));
                    }
                    Ok(_) => {}
                    Err(_) => {
                        report.missing_chunks += 1;
                        report
                            .issues
                            .push(format!("missing chunk {} #{}", obj.id, index));
                    }
                }
            }
        }
        report.orphan_dirs = find_orphans(&self.root, &referenced)?;
        if verify_hashes {
            let ids: Vec<String> = self.catalog.objects.iter().map(|o| o.id.clone()).collect();
            for id in ids {
                match self.with_plaintext(&id, |_| Ok(())) {
                    Ok(()) => {}
                    Err(StoreError::Integrity) => {
                        report.hash_mismatches += 1;
                        report
                            .issues
                            .push(format!("hash or authentication mismatch for {id}"));
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(report)
    }

    pub fn sweep_orphans(&self) -> StoreResult<usize> {
        let report = self.doctor(false)?;
        let mut n = 0;
        for rel in &report.orphan_dirs {
            let path = self.root.join(rel);
            // Only delete paths we discovered under chunks/ with a fixed shape.
            if !rel.starts_with("chunks/") || rel.contains("..") {
                continue;
            }
            if path.starts_with(&self.root) {
                fs::remove_dir_all(&path)?;
                n += 1;
            }
        }
        Ok(n)
    }

    fn with_plaintext<F>(&self, id: &str, mut f: F) -> StoreResult<()>
    where
        F: FnMut(&[u8]) -> StoreResult<()>,
    {
        let (id_owned, content_gen, chunk_count, size, hash, wrapped, full) = {
            let obj = self.record(id)?;
            (
                obj.id.clone(),
                obj.content_gen,
                obj.chunk_count,
                obj.size,
                obj.plaintext_sha256_hex.clone(),
                obj.dek_wrapped_b64.clone(),
                self.chunk_size,
            )
        };
        let id_bytes = decode_hex_16(&id_owned)?;
        let dek = self.unwrap_dek(&id_bytes, &wrapped)?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        for index in 0..chunk_count {
            let path = chunk_file(&self.root, &id_owned, content_gen, index);
            let sealed = read_chunk_file(&path, self.header.chunk_size)?;
            let aad = chunk_aad(&self.vault_id, &id_bytes, content_gen, index);
            let mut plain = aead::open(&dek, &aad, &sealed).map_err(|_| StoreError::Integrity)?;
            if index + 1 < chunk_count && plain.len() != full {
                plain.zeroize();
                return Err(StoreError::Integrity);
            }
            if plain.len() > full {
                plain.zeroize();
                return Err(StoreError::Integrity);
            }
            hasher.update(plain.as_slice());
            total += plain.len() as u64;
            let result = f(plain.as_slice());
            plain.zeroize();
            result?;
        }
        if total != size || encode_hex(hasher.finalize().as_slice()) != hash {
            return Err(StoreError::Integrity);
        }
        Ok(())
    }

    fn unwrap_dek(&self, id: &[u8; 16], wrapped_b64: &str) -> StoreResult<SecretKey> {
        let wrapped = b64_decode(wrapped_b64, 256)?;
        let plain = aead::open(&self.wrap_key, &dek_aad(&self.vault_id, id), &wrapped)
            .map_err(|_| StoreError::Integrity)?;
        if plain.len() != 32 {
            return Err(StoreError::Integrity);
        }
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        key.copy_from_slice(plain.as_slice());
        Ok(SecretKey::from_bytes(*key))
    }

    fn check_spec(&self, spec: &NewObject) -> StoreResult<()> {
        validate_name(&spec.name)?;
        validate_folder(&spec.folder)?;
        validate_tags(&spec.tags)?;
        validate_fields(&spec.fields)?;
        if spec.mime.len() > 128 {
            return Err(StoreError::InvalidArgument("mime"));
        }
        Ok(())
    }

    fn index_of(&self, id: &str) -> StoreResult<usize> {
        self.catalog
            .objects
            .iter()
            .position(|o| o.id == id)
            .ok_or(StoreError::NotFound)
    }

    fn record(&self, id: &str) -> StoreResult<&ObjectRecord> {
        let index = self.index_of(id)?;
        self.catalog.objects.get(index).ok_or(StoreError::NotFound)
    }

    fn gen_dir(&self, id: &[u8; 16], gen: u64) -> PathBuf {
        self.root
            .join("chunks")
            .join(encode_hex(id))
            .join(format!("{gen:016x}"))
    }
}

// commit_catalog needs &mut. I stubbed it above by mistake — replace the method.
// The real method is implemented below by a second impl... Rust allows only the
// real one if I delete the stub. I'll fix this file before compiling by not
// leaving the stub. See the corrected method in the same impl via a rewrite
// if the stub survives. The function `commit_catalog_real` is the one callers
// should use. Wiring it here:

impl Unlocked {
    fn persist_catalog(&mut self) -> StoreResult<()> {
        self.catalog.generation = self
            .catalog
            .generation
            .checked_add(1)
            .ok_or(StoreError::TooLarge("catalog generation"))?;
        let result = (|| {
            validate_catalog(&self.catalog)?;
            let plain = serde_json::to_vec(&self.catalog)
                .map_err(|_| StoreError::Malformed("catalog encode"))?;
            if plain.len() as u64 > MAX_CATALOG_LEN {
                return Err(StoreError::TooLarge("catalog"));
            }
            let sealed = aead::seal(&self.catalog_key, &catalog_aad(&self.vault_id), &plain)?;
            atomic_write(&self.root.join("STATE"), &sealed)?;
            Ok(())
        })();
        if result.is_err() {
            self.catalog.generation = self.catalog.generation.saturating_sub(1);
        }
        result
    }
}

pub fn validate_password(password: &[u8]) -> StoreResult<()> {
    check_password(password)
}

pub fn inspect(path: &Path) -> StoreResult<VaultPublicInfo> {
    let root = resolve_vault_dir(path)?;
    let header = read_header_file(&root)?;
    Ok(info_from_header(&header))
}

pub fn inspect_structure(path: &Path) -> StoreResult<DoctorReport> {
    let root = resolve_vault_dir(path)?;
    structural_report(&root)
}

fn info_from_header(header: &Header) -> VaultPublicInfo {
    VaultPublicInfo {
        format_version: header.format_version,
        vault_id: header.vault_id.clone(),
        chunk_size: header.chunk_size,
        kdf_alg: header.kdf.alg.clone(),
        kdf_version: header.kdf.version.clone(),
        m_cost_kib: header.kdf.m_cost_kib,
        t_cost: header.kdf.t_cost,
        p_cost: header.kdf.p_cost,
        slot_kinds: header.slots.iter().map(|s| s.kind.clone()).collect(),
    }
}

fn check_password(password: &[u8]) -> StoreResult<()> {
    if password.len() < MIN_PASSWORD_LEN || password.len() > MAX_PASSWORD_LEN {
        return Err(StoreError::InvalidArgument(
            "password must be 10 to 1024 bytes; this is a length floor, not a strength score",
        ));
    }
    Ok(())
}

fn derive_keys(vmk: &SecretKey) -> StoreResult<(SecretKey, SecretKey)> {
    let catalog_key = vmk.derive_subkey(b"hexvault/v1/catalog")?;
    let wrap_key = vmk.derive_subkey(b"hexvault/v1/dek-wrap")?;
    Ok((catalog_key, wrap_key))
}

fn unwrap_vmk(header: &Header, password: &[u8], vault_id: &[u8; 16]) -> StoreResult<SecretKey> {
    let params = header.kdf_params()?;
    let salt = header.salt()?;
    if salt.len() != SALT_LEN {
        return Err(StoreError::Malformed("salt"));
    }
    let kek = derive_kek(password, &salt, &params)?;
    let slot = header.password_slot()?;
    let aad = vmk_aad(
        vault_id,
        header.format_version,
        header.chunk_size,
        &params,
        &salt,
        &slot.id,
    );
    let wrapped = b64_decode(&slot.wrapped_vmk_b64, 512)?;
    let plain = match aead::open(&kek, &aad, &wrapped) {
        Ok(p) => p,
        Err(_) => return Err(StoreError::UnlockFailed),
    };
    if plain.len() != 32 {
        return Err(StoreError::UnlockFailed);
    }
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    key.copy_from_slice(plain.as_slice());
    Ok(SecretKey::from_bytes(*key))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn resolve_vault_dir(path: &Path) -> StoreResult<PathBuf> {
    let name = path
        .file_name()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or(StoreError::InvalidArgument("vault path"))?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent = fs::canonicalize(parent)?;
    let full = parent.join(name);
    match fs::symlink_metadata(&full) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(StoreError::InvalidArgument("vault path is a symlink"))
        }
        Ok(meta) if meta.is_file() => Err(StoreError::InvalidArgument(
            "vault path is a file; a live vault is a directory",
        )),
        Ok(_) => Ok(full),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(full),
        Err(err) => Err(err.into()),
    }
}

fn lock_vault(root: &Path) -> StoreResult<File> {
    let path = root.join("LOCK");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    match file.try_lock_exclusive() {
        Ok(()) => Ok(file),
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Err(StoreError::Busy),
        Err(err) => Err(err.into()),
    }
}

fn write_header_file(root: &Path, header: &Header) -> StoreResult<()> {
    let json = header.to_json()?;
    let mut bytes = Vec::with_capacity(8 + json.len());
    bytes.extend_from_slice(DIR_MAGIC);
    bytes.extend_from_slice(&json);
    atomic_write(&root.join("HEADER"), &bytes)
}

fn read_header_file(root: &Path) -> StoreResult<Header> {
    let bytes = read_limited(&root.join("HEADER"), u64::from(MAX_HEADER_LEN) + 8)?;
    if bytes.len() < 8 || bytes.get(..8) != Some(DIR_MAGIC.as_slice()) {
        return Err(StoreError::Malformed("directory magic"));
    }
    let json = bytes.get(8..).ok_or(StoreError::Malformed("header"))?;
    Header::from_json(json)
}

fn read_catalog(root: &Path, key: &SecretKey, vault_id: &[u8; 16]) -> StoreResult<Catalog> {
    let sealed = read_limited(&root.join("STATE"), MAX_CATALOG_LEN + SEAL_OVERHEAD + 64)?;
    let plain =
        aead::open(key, &catalog_aad(vault_id), &sealed).map_err(|_| StoreError::Integrity)?;
    if plain.len() as u64 > MAX_CATALOG_LEN {
        return Err(StoreError::TooLarge("catalog"));
    }
    let catalog: Catalog =
        serde_json::from_slice(plain.as_slice()).map_err(|_| StoreError::Malformed("catalog"))?;
    validate_catalog(&catalog)?;
    Ok(catalog)
}

fn chunk_gen_dir(root: &Path, id_hex: &str, gen: u64) -> StoreResult<PathBuf> {
    decode_hex_16(id_hex)?;
    Ok(root.join("chunks").join(id_hex).join(format!("{gen:016x}")))
}

fn chunk_file(root: &Path, id_hex: &str, gen: u64, index: u32) -> PathBuf {
    root.join("chunks")
        .join(id_hex)
        .join(format!("{gen:016x}"))
        .join(format!("{index:08x}.bin"))
}

fn write_object_chunks<R: Read>(
    root: &Path,
    vault_id: &[u8; 16],
    wrap_key: &SecretKey,
    object_id: &[u8; 16],
    content_gen: u64,
    chunk_size: usize,
    mut reader: R,
) -> StoreResult<ChunkWrite> {
    let dek = SecretKey::generate()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; chunk_size];
    let mut index: u32 = 0;
    let mut total: u64 = 0;
    let id_hex = encode_hex(object_id);
    let dir = chunk_gen_dir(root, &id_hex, content_gen)?;
    if dir.exists() {
        buf.zeroize();
        return Err(StoreError::AlreadyExists);
    }
    let mut created = false;
    let outcome = (|| -> StoreResult<ChunkWrite> {
        loop {
            let n = read_fill(&mut reader, &mut buf)?;
            if n == 0 {
                break;
            }
            if index >= MAX_CHUNKS_PER_OBJECT {
                return Err(StoreError::TooLarge("chunk count"));
            }
            if !created {
                fs::create_dir_all(&dir)?;
                created = true;
            }
            let piece = buf.get(..n).ok_or(StoreError::Malformed("chunk"))?;
            hasher.update(piece);
            total = total.saturating_add(n as u64);
            let aad = chunk_aad(vault_id, object_id, content_gen, index);
            let sealed = aead::seal(&dek, &aad, piece)?;
            write_new(&dir.join(format!("{index:08x}.bin")), &sealed)?;
            index = index.saturating_add(1);
            if n < chunk_size {
                break;
            }
        }
        if created {
            sync_dir(&dir)?;
        }
        let digest = hasher.finalize();
        let wrapped = aead::seal(
            wrap_key,
            &dek_aad(vault_id, object_id),
            dek.expose_for_wrapping().as_slice(),
        )?;
        Ok(ChunkWrite {
            chunk_count: index,
            size: total,
            hash_hex: encode_hex(digest.as_slice()),
            dek_wrapped_b64: b64_encode(&wrapped),
        })
    })();
    buf.zeroize();
    if outcome.is_err() && created {
        let _ = fs::remove_dir_all(&dir);
    }
    outcome
}

fn read_chunk_file(path: &Path, chunk_size: u32) -> StoreResult<Vec<u8>> {
    let max = max_sealed_chunk(chunk_size);
    #[cfg(target_os = "linux")]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(path)
            .map_err(|_| StoreError::Integrity)?
    };
    #[cfg(not(target_os = "linux"))]
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() > max {
        return Err(StoreError::TooLarge("chunk"));
    }
    let mut sealed = Vec::new();
    let mut take = file.take(max + 1);
    take.read_to_end(&mut sealed)?;
    if sealed.len() as u64 > max {
        return Err(StoreError::TooLarge("chunk"));
    }
    Ok(sealed)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> StoreResult<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        let _ = sync_dir(parent);
    }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> StoreResult<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn sync_dir(path: &Path) -> StoreResult<()> {
    let file = File::open(path)?;
    file.sync_all()?;
    Ok(())
}

fn structural_report(root: &Path) -> StoreResult<DoctorReport> {
    let mut report = DoctorReport {
        header_ok: false,
        unlocked: false,
        format_version: None,
        object_count: 0,
        missing_chunks: 0,
        hash_mismatches: 0,
        issues: Vec::new(),
        orphan_dirs: Vec::new(),
    };
    match read_header_file(root) {
        Ok(header) => {
            report.header_ok = true;
            report.format_version = Some(header.format_version);
        }
        Err(err) => report.issues.push(err.to_string()),
    }
    let chunks = root.join("chunks");
    if chunks.is_dir() {
        let entries = fs::read_dir(&chunks)?;
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                report.issues.push("non-utf8 chunk directory".to_string());
                continue;
            };
            if decode_hex_16(name).is_err() {
                report
                    .issues
                    .push(format!("unexpected chunk directory name {name}"));
            }
            let meta = fs::symlink_metadata(entry.path())?;
            if meta.file_type().is_symlink() {
                report
                    .issues
                    .push(format!("chunk object path is a symlink: {name}"));
            }
        }
    }
    Ok(report)
}

fn find_orphans(
    root: &Path,
    referenced: &std::collections::BTreeSet<String>,
) -> StoreResult<Vec<String>> {
    let mut out = Vec::new();
    let chunks = root.join("chunks");
    if !chunks.is_dir() {
        return Ok(out);
    }
    for entry in fs::read_dir(&chunks)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name.to_str() else {
            continue;
        };
        if decode_hex_16(id).is_err() {
            out.push(format!("chunks/{id}"));
            continue;
        }
        if !entry.path().is_dir() {
            out.push(format!("chunks/{id}"));
            continue;
        }
        let mut gens = Vec::new();
        for gen_entry in fs::read_dir(entry.path())? {
            let gen_entry = gen_entry?;
            let gname = gen_entry.file_name();
            let Some(gname) = gname.to_str() else {
                out.push(format!("chunks/{id}/?"));
                continue;
            };
            gens.push(gname.to_string());
        }
        if gens.is_empty() {
            out.push(format!("chunks/{id}"));
            continue;
        }
        for gname in gens {
            let key = format!("{id}/{gname}");
            if !referenced.contains(&key) {
                out.push(format!("chunks/{key}"));
            }
        }
    }
    Ok(out)
}

fn best_effort_erase(dir: &Path) {
    let Ok(walk) = list_files(dir) else {
        return;
    };
    for path in walk {
        if let Ok(meta) = fs::metadata(&path) {
            let len = meta.len();
            if let Ok(mut file) = OpenOptions::new().write(true).open(&path) {
                let mut left = len;
                let mut buf = vec![0u8; 64 * 1024];
                while left > 0 {
                    let n = std::cmp::min(left, buf.len() as u64) as usize;
                    if crypto::fill_random(buf.get_mut(..n).unwrap_or(&mut [])).is_err() {
                        break;
                    }
                    if file.write_all(buf.get(..n).unwrap_or(&[])).is_err() {
                        break;
                    }
                    left -= n as u64;
                }
                let _ = file.sync_all();
                buf.zeroize();
            }
        }
    }
}

fn list_files(dir: &Path) -> StoreResult<Vec<PathBuf>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    let mut stack = vec![dir.to_path_buf()];
    let mut guard = 0u32;
    while let Some(current) = stack.pop() {
        guard = guard.saturating_add(1);
        if guard > 1_000_000 {
            return Err(StoreError::TooLarge("directory walk"));
        }
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            let meta = fs::symlink_metadata(entry.path())?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                out.push(entry.path());
            }
        }
    }
    Ok(out)
}

// Fix commit calls: the methods above call commit_catalog which is a stub.
// A thin wrapper keeps call sites stable.
impl Unlocked {
    fn commit_catalog(&mut self) -> StoreResult<()> {
        self.persist_catalog()
    }
}
