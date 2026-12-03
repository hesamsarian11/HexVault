use hexvault_storage::{ObjectKind, ObjectView};

/// Case-insensitive substring match over name, folder, tags, and non-secret fields.
/// Password secrets are not in `fields`, so they are not searchable.
pub fn search<'a>(
    objects: &'a [ObjectView],
    query: &str,
    kind: Option<ObjectKind>,
) -> Vec<&'a ObjectView> {
    let terms: Vec<String> = query
        .split_whitespace()
        .map(|t| t.to_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    objects
        .iter()
        .filter(|obj| kind.is_none() || kind == Some(obj.kind))
        .filter(|obj| terms.iter().all(|term| haystack(obj).contains(term)))
        .collect()
}

fn haystack(obj: &ObjectView) -> String {
    let mut parts = Vec::new();
    parts.push(obj.name.to_lowercase());
    parts.push(obj.folder.to_lowercase());
    parts.push(obj.mime.to_lowercase());
    for tag in &obj.tags {
        parts.push(tag.to_lowercase());
    }
    for (key, value) in &obj.fields {
        parts.push(key.to_lowercase());
        parts.push(value.to_lowercase());
    }
    parts.join("\n")
}
