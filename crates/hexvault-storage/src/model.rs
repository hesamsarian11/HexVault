//! Encrypted catalog. This JSON is sealed before it touches disk.

use crate::error::{StoreError, StoreResult};
use crate::limits::{
    MAX_CATALOG_LEN, MAX_FIELDS, MAX_FIELD_KEY, MAX_FIELD_VALUE, MAX_FOLDER_DEPTH, MAX_FOLDER_LEN,
    MAX_LABEL_LEN, MAX_NAME_LEN, MAX_OBJECTS, MAX_TAGS, MAX_TAG_LEN,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ObjectKind {
    File,
    Note,
    Password,
    Record,
}

impl ObjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Note => "note",
            Self::Password => "password",
            Self::Record => "record",
        }
    }

    pub fn parse(s: &str) -> StoreResult<Self> {
        match s {
            "file" => Ok(Self::File),
            "note" => Ok(Self::Note),
            "password" => Ok(Self::Password),
            "record" => Ok(Self::Record),
            _ => Err(StoreError::InvalidArgument("unknown object kind")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObjectRecord {
    pub id: String,
    pub kind: ObjectKind,
    pub name: String,
    pub folder: String,
    pub tags: Vec<String>,
    pub mime: String,
    pub size: u64,
    pub created_unix: u64,
    pub updated_unix: u64,
    /// Bumped when payload chunks are rewritten. Chunk paths include this.
    pub content_gen: u64,
    pub chunk_count: u32,
    pub dek_wrapped_b64: String,
    pub plaintext_sha256_hex: String,
    /// Searchable metadata. Password secrets are never stored here.
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub generation: u64,
    pub label: String,
    pub objects: Vec<ObjectRecord>,
}

impl Catalog {
    pub fn empty(label: String) -> Self {
        Self {
            generation: 1,
            label,
            objects: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewObject {
    pub kind: ObjectKind,
    pub name: String,
    pub folder: String,
    pub tags: Vec<String>,
    pub mime: String,
    pub fields: BTreeMap<String, String>,
}

pub fn validate_name(name: &str) -> StoreResult<()> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(StoreError::InvalidArgument("name length"));
    }
    if name.contains('\0') || name.contains('/') || name.contains('\\') {
        return Err(StoreError::InvalidArgument(
            "name contains a path separator",
        ));
    }
    Ok(())
}

pub fn validate_folder(folder: &str) -> StoreResult<()> {
    if folder.len() > MAX_FOLDER_LEN {
        return Err(StoreError::InvalidArgument("folder length"));
    }
    if folder.is_empty() {
        return Ok(());
    }
    if folder.starts_with('/')
        || folder.ends_with('/')
        || folder.contains('\\')
        || folder.contains('\0')
    {
        return Err(StoreError::InvalidArgument(
            "folder must be a relative vault path",
        ));
    }
    let mut depth = 0;
    for part in folder.split('/') {
        depth += 1;
        if part.is_empty() || part == "." || part == ".." {
            return Err(StoreError::InvalidArgument(
                "folder contains an empty or parent segment",
            ));
        }
        if part.len() > MAX_NAME_LEN {
            return Err(StoreError::InvalidArgument("folder segment"));
        }
    }
    if depth > MAX_FOLDER_DEPTH {
        return Err(StoreError::InvalidArgument("folder is too deep"));
    }
    Ok(())
}

pub fn validate_tags(tags: &[String]) -> StoreResult<()> {
    if tags.len() > MAX_TAGS {
        return Err(StoreError::InvalidArgument("too many tags"));
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.contains(',') || tag.contains('\0') {
            return Err(StoreError::InvalidArgument("tag"));
        }
    }
    Ok(())
}

pub fn validate_fields(fields: &BTreeMap<String, String>) -> StoreResult<()> {
    if fields.len() > MAX_FIELDS {
        return Err(StoreError::InvalidArgument("too many fields"));
    }
    for (k, v) in fields {
        if k.is_empty() || k.len() > MAX_FIELD_KEY || v.len() > MAX_FIELD_VALUE {
            return Err(StoreError::InvalidArgument("field"));
        }
    }
    Ok(())
}

pub fn validate_label(label: &str) -> StoreResult<()> {
    if label.len() > MAX_LABEL_LEN || label.contains('\0') {
        return Err(StoreError::InvalidArgument("label"));
    }
    Ok(())
}

pub fn validate_catalog(catalog: &Catalog) -> StoreResult<()> {
    validate_label(&catalog.label)?;
    if catalog.objects.len() > MAX_OBJECTS {
        return Err(StoreError::TooLarge("object count"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for obj in &catalog.objects {
        if !seen.insert(obj.id.clone()) {
            return Err(StoreError::Malformed("duplicate object id"));
        }
        crate::codec::decode_hex_16(&obj.id)?;
        validate_name(&obj.name)?;
        validate_folder(&obj.folder)?;
        validate_tags(&obj.tags)?;
        validate_fields(&obj.fields)?;
        if obj.mime.len() > 128 || obj.plaintext_sha256_hex.len() != 64 {
            return Err(StoreError::Malformed("object metadata"));
        }
        if obj.content_gen == 0 {
            return Err(StoreError::Malformed("content generation"));
        }
    }
    let encoded =
        serde_json::to_vec(catalog).map_err(|_| StoreError::Malformed("catalog encode"))?;
    if encoded.len() as u64 > MAX_CATALOG_LEN {
        return Err(StoreError::TooLarge("catalog"));
    }
    Ok(())
}

/// What a caller may show. Wrapped keys and plaintext hashes stay inside storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectView {
    pub id: String,
    pub kind: ObjectKind,
    pub name: String,
    pub folder: String,
    pub tags: Vec<String>,
    pub mime: String,
    pub size: u64,
    pub created_unix: u64,
    pub updated_unix: u64,
    pub fields: BTreeMap<String, String>,
    /// Hex SHA-256 of plaintext. Available after unlock. Sealed inside the catalog on disk.
    pub sha256: String,
}

impl From<&ObjectRecord> for ObjectView {
    fn from(obj: &ObjectRecord) -> Self {
        Self {
            id: obj.id.clone(),
            kind: obj.kind,
            name: obj.name.clone(),
            folder: obj.folder.clone(),
            tags: obj.tags.clone(),
            mime: obj.mime.clone(),
            size: obj.size,
            created_unix: obj.created_unix,
            updated_unix: obj.updated_unix,
            fields: obj.fields.clone(),
            sha256: obj.plaintext_sha256_hex.clone(),
        }
    }
}
