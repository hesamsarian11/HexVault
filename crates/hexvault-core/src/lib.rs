//! Domain operations on top of `hexvault-storage`.
//! No cryptographic primitive is implemented here.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod clipboard;
mod error;
mod import;
mod passwords;
mod search;
mod totp;
mod twofactor;

pub use clipboard::{copy_to_clipboard, ClipboardReport};
pub use error::{CoreError, CoreResult};
pub use hexvault_storage::{
    inspect, inspect_structure, CreateOptions, DoctorReport, KdfParams, NewObject, ObjectKind,
    ObjectView, Unlocked, VaultPublicInfo, DEFAULT_CHUNK_SIZE,
};
pub use import::import_path;
pub use passwords::{
    generate_password, GeneratedPassword, PasswordFields, PasswordSecret, RecordFields,
};
pub use search::search;
pub use totp::{decode_base32, encode_base32, TotpCode, TotpConfig};
pub use twofactor::{
    begin_two_factor, disable_two_factor, enable_two_factor, is_internal, two_factor_enabled,
    two_factor_status, verify_second_factor, SecondFactorUse, TwoFactorStatus, TWO_FACTOR_NAME,
};

use hexvault_storage::StoreError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::path::Path;
use zeroize::Zeroizing;

const SMALL_OBJECT_MAX: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Note {
    pub title: String,
    pub body: String,
    pub folder: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordField {
    pub key: String,
    pub value: String,
    pub sensitive: bool,
}

pub fn create_vault(
    path: &Path,
    password: &[u8],
    label: &str,
    kdf: KdfParams,
    chunk_size: u32,
) -> CoreResult<Unlocked> {
    Unlocked::create(
        path,
        CreateOptions {
            password,
            label,
            kdf,
            chunk_size,
        },
    )
    .map_err(CoreError::from)
}

pub fn open_vault(path: &Path, password: &[u8]) -> CoreResult<Unlocked> {
    Unlocked::open(path, password).map_err(CoreError::from)
}

pub fn put_note(vault: &mut Unlocked, note: &Note) -> CoreResult<ObjectView> {
    let spec = meta_spec(
        ObjectKind::Note,
        &note.title,
        &note.folder,
        &note.tags,
        "text/plain",
        BTreeMap::new(),
    )?;
    vault
        .import_reader(spec, Cursor::new(note.body.as_bytes()))
        .map_err(CoreError::from)
}

pub fn read_note(vault: &Unlocked, id: &str) -> CoreResult<Note> {
    let view = vault.get(id).map_err(CoreError::from)?;
    if view.kind != ObjectKind::Note {
        return Err(CoreError::Policy("object is not a note"));
    }
    let body = vault
        .read_bounded(id, SMALL_OBJECT_MAX)
        .map_err(CoreError::from)?;
    let text =
        std::str::from_utf8(body.as_slice()).map_err(|_| CoreError::Policy("note is not utf-8"))?;
    Ok(Note {
        title: view.name,
        body: text.to_string(),
        folder: view.folder,
        tags: view.tags,
    })
}

pub fn update_note(vault: &mut Unlocked, id: &str, note: &Note) -> CoreResult<ObjectView> {
    let spec = meta_spec(
        ObjectKind::Note,
        &note.title,
        &note.folder,
        &note.tags,
        "text/plain",
        BTreeMap::new(),
    )?;
    vault
        .replace_reader(id, spec, Cursor::new(note.body.as_bytes()))
        .map_err(CoreError::from)
}

fn optional_totp(raw: &str) -> CoreResult<Option<TotpConfig>> {
    if raw.trim().is_empty() {
        Ok(None)
    } else {
        TotpConfig::parse(raw).map(Some)
    }
}

fn password_meta(entry: &PasswordFields, has_totp: bool) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    fields.insert("username".to_string(), entry.username.clone());
    fields.insert("url".to_string(), entry.url.clone());
    if has_totp {
        // Only a marker. The key itself stays inside the sealed payload.
        fields.insert("totp".to_string(), "1".to_string());
    }
    fields
}

pub fn put_password(vault: &mut Unlocked, entry: &PasswordFields) -> CoreResult<ObjectView> {
    let totp = optional_totp(&entry.totp)?;
    let spec = meta_spec(
        ObjectKind::Password,
        &entry.title,
        &entry.folder,
        &entry.tags,
        "application/vnd.hexvault.password",
        password_meta(entry, totp.is_some()),
    )?;
    let payload = password_payload(&entry.password, &entry.notes, totp)?;
    vault
        .import_reader(spec, Cursor::new(payload.as_slice()))
        .map_err(CoreError::from)
}

pub fn update_password(
    vault: &mut Unlocked,
    id: &str,
    entry: &PasswordFields,
) -> CoreResult<ObjectView> {
    let current = vault.get(id).map_err(CoreError::from)?;
    if current.kind != ObjectKind::Password {
        return Err(CoreError::Policy("object is not a password"));
    }
    let totp = optional_totp(&entry.totp)?;
    let spec = meta_spec(
        ObjectKind::Password,
        &entry.title,
        &entry.folder,
        &entry.tags,
        "application/vnd.hexvault.password",
        password_meta(entry, totp.is_some()),
    )?;
    let payload = password_payload(&entry.password, &entry.notes, totp)?;
    vault
        .replace_reader(id, spec, Cursor::new(payload.as_slice()))
        .map_err(CoreError::from)
}

pub fn read_password(vault: &Unlocked, id: &str) -> CoreResult<PasswordSecret> {
    let view = vault.get(id).map_err(CoreError::from)?;
    if view.kind != ObjectKind::Password {
        return Err(CoreError::Policy("object is not a password"));
    }
    let raw = vault.read_bounded(id, 64 * 1024).map_err(CoreError::from)?;
    let parsed: PasswordPayload = serde_json::from_slice(raw.as_slice())
        .map_err(|_| CoreError::Policy("password payload is damaged"))?;
    Ok(PasswordSecret {
        title: view.name,
        username: view.fields.get("username").cloned().unwrap_or_default(),
        url: view.fields.get("url").cloned().unwrap_or_default(),
        password: Zeroizing::new(parsed.password),
        notes: Zeroizing::new(parsed.notes),
        totp: Zeroizing::new(
            parsed
                .totp
                .as_ref()
                .map(|config| config.uri("Entry", None))
                .unwrap_or_default(),
        ),
        folder: view.folder,
        tags: view.tags,
    })
}

/// The current authenticator code for a stored password entry.
pub fn password_totp_code(vault: &Unlocked, id: &str, unix: u64) -> CoreResult<TotpCode> {
    let view = vault.get(id).map_err(CoreError::from)?;
    if view.kind != ObjectKind::Password {
        return Err(CoreError::Policy("object is not a password"));
    }
    let raw = vault.read_bounded(id, 64 * 1024).map_err(CoreError::from)?;
    let parsed: PasswordPayload = serde_json::from_slice(raw.as_slice())
        .map_err(|_| CoreError::Policy("password payload is damaged"))?;
    let config = parsed
        .totp
        .ok_or(CoreError::Policy("this entry has no authenticator key"))?;
    config.code_at(unix)
}

fn record_parts(record: &RecordFields) -> CoreResult<(NewObject, Vec<u8>)> {
    if record.fields.len() > 64 {
        return Err(CoreError::Policy("too many fields"));
    }
    let mut search = BTreeMap::new();
    for field in &record.fields {
        if !field.sensitive {
            search.insert(field.key.clone(), field.value.clone());
        }
    }
    let spec = meta_spec(
        ObjectKind::Record,
        &record.title,
        &record.folder,
        &record.tags,
        "application/vnd.hexvault.record",
        search,
    )?;
    let payload =
        serde_json::to_vec(&record.fields).map_err(|_| CoreError::Policy("record encode"))?;
    Ok((spec, payload))
}

pub fn put_record(vault: &mut Unlocked, record: &RecordFields) -> CoreResult<ObjectView> {
    let (spec, payload) = record_parts(record)?;
    vault
        .import_reader(spec, Cursor::new(payload.as_slice()))
        .map_err(CoreError::from)
}

pub fn update_record(
    vault: &mut Unlocked,
    id: &str,
    record: &RecordFields,
) -> CoreResult<ObjectView> {
    let current = vault.get(id).map_err(CoreError::from)?;
    if current.kind != ObjectKind::Record {
        return Err(CoreError::Policy("object is not a record"));
    }
    let (spec, payload) = record_parts(record)?;
    vault
        .replace_reader(id, spec, Cursor::new(payload.as_slice()))
        .map_err(CoreError::from)
}

/// Rename or re-file any object without touching its encrypted payload.
pub fn update_object_meta(
    vault: &mut Unlocked,
    id: &str,
    name: &str,
    folder: &str,
    tags: &[String],
) -> CoreResult<ObjectView> {
    let current = vault.get(id).map_err(CoreError::from)?;
    let spec = NewObject {
        kind: current.kind,
        name: name.to_string(),
        folder: folder.to_string(),
        tags: tags.to_vec(),
        mime: current.mime,
        fields: current.fields,
    };
    vault.update_meta(id, spec).map_err(CoreError::from)
}

pub fn read_record(vault: &Unlocked, id: &str) -> CoreResult<RecordFields> {
    let view = vault.get(id).map_err(CoreError::from)?;
    if view.kind != ObjectKind::Record {
        return Err(CoreError::Policy("object is not a record"));
    }
    let raw = vault
        .read_bounded(id, SMALL_OBJECT_MAX)
        .map_err(CoreError::from)?;
    let fields: Vec<RecordField> = serde_json::from_slice(raw.as_slice())
        .map_err(|_| CoreError::Policy("record payload is damaged"))?;
    Ok(RecordFields {
        title: view.name,
        folder: view.folder,
        tags: view.tags,
        fields,
    })
}

pub fn import_file(
    vault: &mut Unlocked,
    path: &Path,
    folder: &str,
    tags: Vec<String>,
) -> CoreResult<ObjectView> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(CoreError::Policy("file name is not utf-8"))?;
    let file = std::fs::File::open(path).map_err(|e| CoreError::Store(StoreError::Io(e)))?;
    let mime = mime_for_name(name);
    let spec = meta_spec(ObjectKind::File, name, folder, &tags, mime, BTreeMap::new())?;
    vault.import_reader(spec, file).map_err(CoreError::from)
}

pub fn export_file(vault: &Unlocked, id: &str, dest: &Path) -> CoreResult<u64> {
    if dest.exists() {
        return Err(CoreError::Store(StoreError::AlreadyExists));
    }
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            return Err(CoreError::Policy("destination directory does not exist"));
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(|e| CoreError::Store(StoreError::Io(e)))?;
    let n = vault.read_to(id, &mut file).map_err(CoreError::from)?;
    file.sync_all()
        .map_err(|e| CoreError::Store(StoreError::Io(e)))?;
    Ok(n)
}

pub fn security_report(vault: Option<&Unlocked>, path: &Path) -> CoreResult<SecurityReport> {
    let public = inspect(path).map_err(CoreError::from)?;
    let (label, objects, locked) = if let Some(vault) = vault {
        (
            Some(vault.label().to_string()),
            Some(vault.object_count()),
            false,
        )
    } else {
        (None, None, true)
    };
    Ok(SecurityReport {
        format_version: public.format_version,
        vault_id: public.vault_id,
        chunk_size: public.chunk_size,
        kdf_alg: public.kdf_alg,
        kdf_version: public.kdf_version,
        m_cost_kib: public.m_cost_kib,
        t_cost: public.t_cost,
        p_cost: public.p_cost,
        slot_kinds: public.slot_kinds,
        locked,
        label,
        objects,
        limitations: LIMITATIONS.iter().map(|s| (*s).to_string()).collect(),
    })
}

pub fn read_stream_to<W: Write>(vault: &Unlocked, id: &str, out: W) -> CoreResult<u64> {
    vault.read_to(id, out).map_err(CoreError::from)
}

fn meta_spec(
    kind: ObjectKind,
    name: &str,
    folder: &str,
    tags: &[String],
    mime: &str,
    fields: BTreeMap<String, String>,
) -> CoreResult<NewObject> {
    Ok(NewObject {
        kind,
        name: name.to_string(),
        folder: folder.to_string(),
        tags: tags.to_vec(),
        mime: mime.to_string(),
        fields,
    })
}

fn password_payload(
    password: &str,
    notes: &str,
    totp: Option<TotpConfig>,
) -> CoreResult<Zeroizing<Vec<u8>>> {
    let payload = PasswordPayload {
        password: password.to_string(),
        notes: notes.to_string(),
        totp,
    };
    let bytes = serde_json::to_vec(&payload).map_err(|_| CoreError::Policy("password encode"))?;
    Ok(Zeroizing::new(bytes))
}

#[derive(Serialize, Deserialize)]
struct PasswordPayload {
    password: String,
    notes: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    totp: Option<TotpConfig>,
}

pub fn mime_for_name(name: &str) -> &'static str {
    let lower = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match lower.as_str() {
        "txt" | "md" | "log" => "text/plain",
        "json" => "application/json",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "csv" => "text/csv",
        _ => "application/octet-stream",
    }
}

#[derive(Debug, Clone)]
pub struct SecurityReport {
    pub format_version: u16,
    pub vault_id: String,
    pub chunk_size: u32,
    pub kdf_alg: String,
    pub kdf_version: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub slot_kinds: Vec<String>,
    pub locked: bool,
    pub label: Option<String>,
    pub objects: Option<usize>,
    pub limitations: Vec<String>,
}

const LIMITATIONS: &[&str] = &[
    "Encryption does not hide vault size, chunk counts, or KDF parameters.",
    "A forgotten password cannot be recovered. There is no backdoor and no recovery key.",
    "Two-step verification guards the web interface and local API. It is not a second encryption key. A tool that opens the vault folder directly with the password skips it.",
    "HexVault does not protect an unlocked vault from malware running as the same user.",
    "zeroize clears HexVault's own copies. It does not wipe swap, crash dumps, or the browser.",
    "Deleting an object drops its wrapped key, then best-effort overwrites files if asked. SSDs, snapshots, and backups may keep old copies.",
    "Replacing the whole vault directory with an older copy is not detectable.",
    "A package is protected by a password. It is not anonymous and not impossible to intercept.",
    "The web UI is not a trust boundary. The local API enforces every check.",
];
