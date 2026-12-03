//! Import files or directories. Directory walks do not follow symlinks.

use crate::error::{CoreError, CoreResult};
use crate::import_file;
use hexvault_storage::{ObjectView, Unlocked};
use std::path::Path;

const MAX_FILES: usize = 10_000;
const MAX_DEPTH: usize = 32;

pub fn import_path(
    vault: &mut Unlocked,
    path: &Path,
    folder: &str,
    tags: &[String],
) -> CoreResult<Vec<ObjectView>> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| CoreError::Store(hexvault_storage::StoreError::Io(e)))?;
    if meta.file_type().is_symlink() {
        return Err(CoreError::Policy(
            "refusing to import a symlink; pass the real path",
        ));
    }
    let mut out = Vec::new();
    if meta.is_file() {
        out.push(import_file(vault, path, folder, tags.to_vec())?);
        return Ok(out);
    }
    if !meta.is_dir() {
        return Err(CoreError::Policy("path is not a file or directory"));
    }
    walk(vault, path, path, folder, tags, 0, &mut out)?;
    Ok(out)
}

fn walk(
    vault: &mut Unlocked,
    root: &Path,
    dir: &Path,
    folder: &str,
    tags: &[String],
    depth: usize,
    out: &mut Vec<ObjectView>,
) -> CoreResult<()> {
    if depth > MAX_DEPTH {
        return Err(CoreError::Policy("directory is too deep"));
    }
    if out.len() > MAX_FILES {
        return Err(CoreError::Policy("import stopped at 10000 files"));
    }
    let entries = std::fs::read_dir(dir)
        .map_err(|e| CoreError::Store(hexvault_storage::StoreError::Io(e)))?;
    for entry in entries {
        let entry = entry.map_err(|e| CoreError::Store(hexvault_storage::StoreError::Io(e)))?;
        let meta = std::fs::symlink_metadata(entry.path())
            .map_err(|e| CoreError::Store(hexvault_storage::StoreError::Io(e)))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk(vault, root, &entry.path(), folder, tags, depth + 1, out)?;
        } else if meta.is_file() {
            if out.len() >= MAX_FILES {
                return Err(CoreError::Policy("import stopped at 10000 files"));
            }
            let rel = entry
                .path()
                .parent()
                .and_then(|p| p.strip_prefix(root).ok())
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let logical = match (folder.is_empty(), rel.is_empty()) {
                (true, true) => String::new(),
                (false, true) => folder.to_string(),
                (true, false) => rel,
                (false, false) => format!("{folder}/{rel}"),
            };
            out.push(import_file(vault, &entry.path(), &logical, tags.to_vec())?);
        }
    }
    Ok(())
}
