//! Local HTTP API. The browser is not a trust boundary: this process checks
//! every path, size, and password. It does not log request bodies.
//!
//! Default bind is loopback. A session token is a bearer header, not a cookie,
//! so a random web page cannot attach it.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::Stream;
use hexvault_core::{
    begin_two_factor, create_vault, disable_two_factor, enable_two_factor, generate_password,
    is_internal, mime_for_name, open_vault, password_totp_code, put_note, put_password, put_record,
    read_note, read_password, read_record, search, security_report, two_factor_enabled,
    two_factor_status, update_note, update_object_meta, update_password, update_record,
    verify_second_factor, CoreError, KdfParams, NewObject, Note, ObjectKind, ObjectView,
    PasswordFields, RecordField, RecordFields, SecondFactorUse, TotpConfig, Unlocked,
    DEFAULT_CHUNK_SIZE,
};
use hexvault_crypto::fill_random;
use hexvault_storage::{export_package, import_package};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

const VERSION: &str = "0.3.0";
const JSON_CAP: usize = 8 * 1024 * 1024;
/// Wrong second-step codes allowed before the session is thrown away.
const MAX_CODE_FAILURES: u8 = 5;

#[derive(Clone)]
pub struct WebConfig {
    pub data_dir: PathBuf,
    pub session_ttl: Duration,
    /// Directory holding the built web interface (the output of `npm run build`
    /// in `web/`). When `None`, only the API and a short placeholder page are served.
    pub ui_dir: Option<PathBuf>,
}

#[derive(Clone)]
pub struct App {
    inner: Arc<Inner>,
}

struct Inner {
    data_dir: PathBuf,
    ttl: Duration,
    ui_dir: Option<PathBuf>,
    sessions: Mutex<HashMap<String, Arc<Mutex<OpenSession>>>>,
    /// Newest authenticator step accepted per vault, so a code cannot be replayed.
    last_steps: Mutex<HashMap<String, u64>>,
}

struct OpenSession {
    vault: Unlocked,
    name: String,
    last: Instant,
    /// False until the second step is passed. Only the verify and lock routes work.
    verified: bool,
    failures: u8,
    /// Authenticator key shown during setup, not stored until a code confirms it.
    pending: Option<TotpConfig>,
}

pub async fn serve(config: WebConfig, addr: SocketAddr) -> Result<(), String> {
    std::fs::create_dir_all(&config.data_dir).map_err(|e| e.to_string())?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| e.to_string())?;
    axum::serve(listener, router(config))
        .await
        .map_err(|e| e.to_string())
}

pub fn router(config: WebConfig) -> Router {
    let app = App {
        inner: Arc::new(Inner {
            data_dir: config.data_dir,
            ttl: config.session_ttl,
            ui_dir: config.ui_dir,
            sessions: Mutex::new(HashMap::new()),
            last_steps: Mutex::new(HashMap::new()),
        }),
    };
    Router::new()
        .route("/api/health", get(health))
        .route("/api/vaults", get(list_vaults).post(create_vault_route))
        .route("/api/session", post(unlock).delete(lock))
        .route("/api/session/password", post(change_password))
        .route("/api/session/verify", post(verify_session))
        .route("/api/two-factor", get(two_factor_info))
        .route("/api/two-factor/begin", post(two_factor_begin))
        .route("/api/two-factor/enable", post(two_factor_enable))
        .route("/api/two-factor/disable", post(two_factor_disable))
        .route("/api/passwords/{id}/totp", get(password_totp))
        .route("/api/vault", patch(update_vault))
        .route("/api/status", get(status))
        .route("/api/objects", get(list_objects))
        .route(
            "/api/objects/{id}",
            axum::routing::delete(delete_object).patch(patch_object),
        )
        .route("/api/files", post(upload_file))
        .route("/api/files/{id}", get(download_file))
        .route("/api/files/{id}/preview", get(preview_file))
        .route("/api/notes", post(create_note))
        .route("/api/notes/{id}", get(get_note).put(edit_note))
        .route("/api/passwords", post(create_password))
        .route("/api/passwords/generate", post(generate))
        .route("/api/passwords/{id}", get(get_password).put(edit_password))
        .route("/api/records", post(create_record))
        .route("/api/records/{id}", get(get_record).put(edit_record))
        .route("/api/packages/export", post(export_pkg))
        .route("/api/packages/import", post(import_pkg))
        .route("/api/doctor", get(doctor))
        .fallback(static_ui)
        .layer(DefaultBodyLimit::disable())
        .with_state(app)
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }
    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
        }
    }
    fn unauthorized_with(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
        }
    }
    fn unauthorized() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: "vault is locked or the session is unknown".into(),
        }
    }
    fn core(err: CoreError) -> Self {
        let status = match &err {
            CoreError::Store(hexvault_storage::StoreError::NotFound) => StatusCode::NOT_FOUND,
            CoreError::Store(hexvault_storage::StoreError::UnlockFailed) => {
                StatusCode::UNAUTHORIZED
            }
            CoreError::Store(hexvault_storage::StoreError::AlreadyExists) => StatusCode::CONFLICT,
            CoreError::Store(hexvault_storage::StoreError::Busy) => StatusCode::CONFLICT,
            _ => StatusCode::BAD_REQUEST,
        };
        Self {
            status,
            message: err.to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({"error": self.message}))).into_response()
    }
}

fn placeholder_page() -> Response {
    let page = r#"<!doctype html><html lang="en"><meta charset="utf-8"><title>HexVault</title>
<style>body{font:16px/1.5 system-ui,sans-serif;background:#0b1020;color:#e8ecf8;margin:3rem;max-width:40rem}code{background:#1a2140;padding:.1rem .35rem;border-radius:4px}</style>
<h1>HexVault local API</h1>
<p>This process is the trusted core. It does not encrypt in the browser.</p>
<p>The web interface was not found. Build it with <code>npm run build</code> in <code>web/</code> and start this server with <code>--ui-dir web/dist</code>, or call <code>/api/health</code> directly.</p>"#;
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], page).into_response()
}

fn content_type_for(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "txt" => "text/plain; charset=utf-8",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

const UI_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
img-src 'self' blob: data:; connect-src 'self'; object-src 'none'; base-uri 'none'; \
form-action 'self'; frame-ancestors 'none'";

/// Serves the built interface. Paths are never percent-decoded and only plain
/// path segments are accepted, so a request cannot leave the UI directory.
/// Unknown paths without a file extension fall back to `index.html`.
async fn static_ui(
    State(app): State<App>,
    method: axum::http::Method,
    uri: axum::http::Uri,
) -> Response {
    let path = uri.path();
    if path == "/api" || path.starts_with("/api/") {
        let err = ApiError {
            status: StatusCode::NOT_FOUND,
            message: "no such route".into(),
        };
        return err.into_response();
    }
    if method != axum::http::Method::GET && method != axum::http::Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(root) = app.inner.ui_dir.clone() else {
        return placeholder_page();
    };
    let mut target = root.clone();
    for part in path.split('/') {
        if part.is_empty() {
            continue;
        }
        if part == "." || part == ".." || part.contains('\\') || part.contains('\0') {
            return StatusCode::NOT_FOUND.into_response();
        }
        target.push(part);
    }
    let exists = tokio::fs::metadata(&target)
        .await
        .map(|m| m.is_file())
        .unwrap_or(false);
    let file = if exists {
        target
    } else if target.extension().is_some() {
        return StatusCode::NOT_FOUND.into_response();
    } else {
        root.join("index.html")
    };
    let bytes = match tokio::fs::read(&file).await {
        Ok(bytes) => bytes,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    let is_html = file.extension().and_then(|e| e.to_str()) == Some("html");
    let hashed = file.starts_with(root.join("assets"));
    let mut response = Response::new(Body::from(bytes));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, header_value(content_type_for(&file)));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, header_value("nosniff"));
    headers.insert(header::REFERRER_POLICY, header_value("no-referrer"));
    headers.insert(
        header::CACHE_CONTROL,
        header_value(if hashed {
            "public, max-age=31536000, immutable"
        } else {
            "no-store"
        }),
    );
    if is_html {
        headers.insert(header::CONTENT_SECURITY_POLICY, header_value(UI_CSP));
    }
    response
}

async fn health() -> Json<Value> {
    Json(json!({
        "ok": true,
        "version": VERSION,
        "core": "rust",
        "browser_crypto": false
    }))
}

#[derive(Deserialize)]
struct CreateBody {
    name: String,
    password: String,
    label: Option<String>,
    memory_mib: Option<u32>,
    t_cost: Option<u32>,
}

async fn list_vaults(State(app): State<App>) -> Result<Json<Value>, ApiError> {
    let mut names = Vec::new();
    let entries =
        std::fs::read_dir(&app.inner.data_dir).map_err(|e| ApiError::bad(e.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|e| ApiError::bad(e.to_string()))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(stem) = name.strip_suffix(".hvault") {
            if valid_name(stem) {
                names.push(stem.to_string());
            }
        }
    }
    names.sort();
    Ok(Json(json!({"vaults": names})))
}

async fn create_vault_route(
    State(app): State<App>,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let mut body: CreateBody = read_json(req, 64 * 1024).await?;
    let result = {
        let path = vault_path(&app, &body.name)?;
        let kdf = kdf_from(body.memory_mib, body.t_cost)?;
        let label = body.label.clone().unwrap_or_default();
        let password = body.password.clone();
        tokio::task::spawn_blocking(move || {
            create_vault(&path, password.as_bytes(), &label, kdf, DEFAULT_CHUNK_SIZE)
        })
        .await
        .map_err(|_| ApiError::bad("create task failed"))?
        .map_err(ApiError::core)
    };
    body.password.zeroize();
    let _vault = result?;
    // Dropping the unlocked vault releases the lock so the user can open a session.
    Ok(Json(json!({"name": body.name, "created": true})))
}

#[derive(Deserialize)]
struct UnlockBody {
    vault: String,
    password: String,
}

async fn unlock(
    State(app): State<App>,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let mut body: UnlockBody = read_json(req, 64 * 1024).await?;
    let path = vault_path(&app, &body.vault)?;
    let name = body.vault.clone();
    let password = body.password.clone();
    let opened = tokio::task::spawn_blocking(move || open_vault(&path, password.as_bytes()))
        .await
        .map_err(|_| ApiError::bad("unlock task failed"))?
        .map_err(ApiError::core)?;
    body.password.zeroize();
    let second_step = two_factor_enabled(&opened).map_err(ApiError::core)?;
    let token = new_token().map_err(ApiError::core)?;
    let mut map = app
        .inner
        .sessions
        .lock()
        .map_err(|_| ApiError::bad("session lock"))?;
    if map.len() >= 16 {
        return Err(ApiError::bad("too many open sessions"));
    }
    map.insert(
        token.clone(),
        Arc::new(Mutex::new(OpenSession {
            vault: opened,
            name,
            last: Instant::now(),
            verified: !second_step,
            failures: 0,
            pending: None,
        })),
    );
    let ttl = app.inner.ttl.as_secs();
    Ok(Json(json!({
        "token": token,
        "ttl_secs": ttl,
        "two_factor_required": second_step
    })))
}

async fn lock(State(app): State<App>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    let token = bearer(&headers)?;
    let mut map = app
        .inner
        .sessions
        .lock()
        .map_err(|_| ApiError::bad("session lock"))?;
    map.remove(&token);
    Ok(Json(json!({"locked": true})))
}

async fn status(State(app): State<App>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    let token = bearer(&headers)?;
    let session = app.session(&token)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let path = vault_path(&app, &guard.name)?;
    let report = security_report(Some(&guard.vault), &path).map_err(ApiError::core)?;
    let hidden = guard
        .vault
        .list(Some(ObjectKind::Note))
        .iter()
        .filter(|view| is_internal(view))
        .count();
    let two_factor = two_factor_status(&guard.vault).map_err(ApiError::core)?;
    Ok(Json(json!({
        "locked": false,
        "two_factor": two_factor.enabled,
        "recovery_codes_left": two_factor.recovery_remaining,
        "vault": guard.name,
        "format_version": report.format_version,
        "vault_id": report.vault_id,
        "chunk_size": report.chunk_size,
        "kdf_alg": report.kdf_alg,
        "kdf_version": report.kdf_version,
        "m_cost_kib": report.m_cost_kib,
        "t_cost": report.t_cost,
        "p_cost": report.p_cost,
        "slot_kinds": report.slot_kinds,
        "label": report.label,
        "objects": report.objects.map(|count| count.saturating_sub(hidden)),
        "limitations": report.limitations,
        "encrypted_at_rest": true,
        "browser_is_trust_boundary": false
    })))
}

#[derive(Deserialize)]
struct ListQuery {
    kind: Option<String>,
    q: Option<String>,
}

async fn list_objects(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let kind = match q.kind.as_deref() {
        None | Some("") => None,
        Some(value) => Some(
            ObjectKind::parse(value)
                .map_err(CoreError::from)
                .map_err(ApiError::core)?,
        ),
    };
    let all: Vec<ObjectView> = guard
        .vault
        .list(kind)
        .into_iter()
        .filter(|view| !is_internal(view))
        .collect();
    let matched: Vec<ObjectView> = if let Some(query) = q.q.as_deref().filter(|s| !s.is_empty()) {
        search(&all, query, None).into_iter().cloned().collect()
    } else {
        all
    };
    Ok(Json(
        json!({"objects": matched.iter().map(object_json).collect::<Vec<_>>() }),
    ))
}

async fn upload_file(
    State(app): State<App>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<Json<Value>, ApiError> {
    let session = app.session(&bearer(&headers)?)?;
    let mut folder = String::new();
    let mut tags = String::new();
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad(e.to_string()))?
    {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" {
            let file_name = std::path::Path::new(field.file_name().unwrap_or("upload"))
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("upload")
                .to_string();
            let (tx, rx) = std::sync::mpsc::sync_channel(4);
            let session = session.clone();
            let folder = folder.clone();
            let tags = parse_tags(&tags);
            let join = tokio::task::spawn_blocking(move || {
                let mut guard = session
                    .lock()
                    .map_err(|_| CoreError::Policy("session lock"))?;
                touch(&mut guard);
                let spec = NewObject {
                    kind: ObjectKind::File,
                    name: file_name.clone(),
                    folder,
                    tags,
                    mime: mime_for_name(&file_name).to_string(),
                    fields: BTreeMap::new(),
                };
                let reader = ChanReader {
                    rx,
                    buf: Vec::new(),
                    pos: 0,
                };
                guard
                    .vault
                    .import_reader(spec, reader)
                    .map_err(CoreError::from)
            });
            while let Some(chunk) = field
                .chunk()
                .await
                .map_err(|e| ApiError::bad(e.to_string()))?
            {
                if tx.send(Ok(chunk.to_vec())).is_err() {
                    break;
                }
            }
            drop(tx);
            let view = join
                .await
                .map_err(|_| ApiError::bad("import task failed"))?
                .map_err(ApiError::core)?;
            return Ok(Json(object_json(&view)));
        } else if name == "folder" {
            folder = field
                .text()
                .await
                .map_err(|e| ApiError::bad(e.to_string()))?;
        } else if name == "tags" {
            tags = field
                .text()
                .await
                .map_err(|e| ApiError::bad(e.to_string()))?;
        }
    }
    Err(ApiError::bad(
        "missing file field; put folder and tags before the file",
    ))
}

async fn download_file(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    stream_object(&app, &headers, &id, false).await
}

async fn preview_file(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    stream_object(&app, &headers, &id, true).await
}

async fn stream_object(
    app: &App,
    headers: &HeaderMap,
    id: &str,
    preview: bool,
) -> Result<Response, ApiError> {
    let session = app.session(&bearer(headers)?)?;
    let meta = {
        let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
        touch(&mut guard);
        guard
            .vault
            .get(id)
            .map_err(CoreError::from)
            .map_err(ApiError::core)?
    };
    if preview && !preview_allowed(&meta.mime) {
        return Err(ApiError::bad(
            "this type is not previewed inline; download it instead. HTML and SVG are never rendered.",
        ));
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, String>>(1);
    let id = id.to_string();
    let session = session.clone();
    tokio::task::spawn_blocking(move || {
        let guard = match session.lock() {
            Ok(g) => g,
            Err(_) => {
                let _ = tx.blocking_send(Err("session lock".into()));
                return;
            }
        };
        let mut writer = ChanWriter { tx };
        if let Err(err) = guard.vault.read_to(&id, &mut writer) {
            let _ = writer.tx.blocking_send(Err(err.to_string()));
        }
    });
    let stream = ChanStream { rx };
    let disposition = if preview { "inline" } else { "attachment" };
    let filename = safe_filename(&meta.name);
    let mut response = Response::new(Body::from_stream(stream));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, header_value(&meta.mime));
    headers.insert(
        header::CONTENT_DISPOSITION,
        header_value(&format!("{disposition}; filename=\"{filename}\"")),
    );
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, header_value("nosniff"));
    if preview {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            header_value("sandbox; default-src 'none'"),
        );
    }
    Ok(response)
}

#[derive(Deserialize)]
struct EraseQuery {
    erase: Option<String>,
}

async fn delete_object(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<EraseQuery>,
) -> Result<Json<Value>, ApiError> {
    let session = app.session(&bearer(&headers)?)?;
    let erase = matches!(q.erase.as_deref(), Some("1") | Some("true"));
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    guard
        .vault
        .delete(&id, erase)
        .map_err(CoreError::from)
        .map_err(ApiError::core)?;
    Ok(Json(json!({
        "deleted": true,
        "erase": erase,
        "note": "The wrapped data key is removed with the catalog. Overwrite, when requested, is best-effort and does not cover SSDs, snapshots, or backups."
    })))
}

#[derive(Deserialize)]
struct NoteBody {
    title: String,
    body: String,
    folder: Option<String>,
    tags: Option<Vec<String>>,
}

async fn create_note(
    State(app): State<App>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let body: NoteBody = read_json(req, JSON_CAP).await?;
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let view = put_note(
        &mut guard.vault,
        &Note {
            title: body.title,
            body: body.body,
            folder: body.folder.unwrap_or_default(),
            tags: body.tags.unwrap_or_default(),
        },
    )
    .map_err(ApiError::core)?;
    Ok(Json(object_json(&view)))
}

async fn get_note(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let note = read_note(&guard.vault, &id).map_err(ApiError::core)?;
    Ok(Json(json!({
        "id": id,
        "title": note.title,
        "body": note.body,
        "folder": note.folder,
        "tags": note.tags
    })))
}

async fn edit_note(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let body: NoteBody = read_json(req, JSON_CAP).await?;
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let view = update_note(
        &mut guard.vault,
        &id,
        &Note {
            title: body.title,
            body: body.body,
            folder: body.folder.unwrap_or_default(),
            tags: body.tags.unwrap_or_default(),
        },
    )
    .map_err(ApiError::core)?;
    Ok(Json(object_json(&view)))
}

#[derive(Deserialize)]
struct PasswordBody {
    title: String,
    username: Option<String>,
    password: String,
    url: Option<String>,
    notes: Option<String>,
    totp: Option<String>,
    folder: Option<String>,
    tags: Option<Vec<String>>,
}

async fn create_password(
    State(app): State<App>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let mut body: PasswordBody = read_json(req, 64 * 1024).await?;
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let view = put_password(
        &mut guard.vault,
        &PasswordFields {
            title: body.title,
            username: body.username.unwrap_or_default(),
            password: body.password.clone(),
            url: body.url.unwrap_or_default(),
            notes: body.notes.unwrap_or_default(),
            totp: body.totp.clone().unwrap_or_default(),
            folder: body.folder.unwrap_or_default(),
            tags: body.tags.unwrap_or_default(),
        },
    )
    .map_err(ApiError::core);
    body.password.zeroize();
    Ok(Json(object_json(&view?)))
}

async fn get_password(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let secret = read_password(&guard.vault, &id).map_err(ApiError::core)?;
    Ok(Json(json!({
        "id": id,
        "title": secret.title,
        "username": secret.username,
        "password": secret.password.as_str(),
        "url": secret.url,
        "notes": secret.notes.as_str(),
        "totp": secret.totp.as_str(),
        "folder": secret.folder,
        "tags": secret.tags,
        "clipboard_note": "The browser clipboard is not a secure boundary. Clearing it replaces whatever is there, and other programs may already have read it."
    })))
}

#[derive(Deserialize)]
struct GenBody {
    length: Option<usize>,
    symbols: Option<bool>,
}

async fn generate(req: axum::extract::Request) -> Result<Json<Value>, ApiError> {
    let body: GenBody = read_json(req, 1024).await?;
    let generated = generate_password(body.length.unwrap_or(20), body.symbols.unwrap_or(true))
        .map_err(ApiError::core)?;
    Ok(Json(json!({
        "password": generated.password.as_str(),
        "length": generated.length,
        "symbols": generated.symbols
    })))
}

#[derive(Deserialize)]
struct RecordBody {
    title: String,
    folder: Option<String>,
    tags: Option<Vec<String>>,
    fields: Vec<RecordField>,
}

async fn create_record(
    State(app): State<App>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let body: RecordBody = read_json(req, JSON_CAP).await?;
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let view = put_record(
        &mut guard.vault,
        &RecordFields {
            title: body.title,
            folder: body.folder.unwrap_or_default(),
            tags: body.tags.unwrap_or_default(),
            fields: body.fields,
        },
    )
    .map_err(ApiError::core)?;
    Ok(Json(object_json(&view)))
}

async fn get_record(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let record = read_record(&guard.vault, &id).map_err(ApiError::core)?;
    Ok(Json(json!({
        "id": id,
        "title": record.title,
        "folder": record.folder,
        "tags": record.tags,
        "fields": record.fields
    })))
}

#[derive(Deserialize)]
struct ExportBody {
    password: String,
    ids: Option<Vec<String>>,
    memory_mib: Option<u32>,
    t_cost: Option<u32>,
}

async fn export_pkg(
    State(app): State<App>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Result<Response, ApiError> {
    let mut body: ExportBody = read_json(req, 256 * 1024).await?;
    let session = app.session(&bearer(&headers)?)?;
    let kdf = kdf_from(body.memory_mib, body.t_cost)?;
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    let password = body.password.clone();
    let ids = body.ids.clone();
    tokio::task::spawn_blocking(move || {
        let guard = match session.lock() {
            Ok(g) => g,
            Err(_) => {
                let _ = tx.blocking_send(Err("session lock".into()));
                return;
            }
        };
        let mut writer = ChanWriter { tx };
        if let Err(err) = export_package(
            &guard.vault,
            &mut writer,
            password.as_bytes(),
            kdf,
            ids.as_deref(),
        ) {
            let _ = writer.tx.blocking_send(Err(err.to_string()));
        }
    });
    body.password.zeroize();
    let stream = ChanStream { rx };
    let mut response = Response::new(Body::from_stream(stream));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header_value("application/octet-stream"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        header_value("attachment; filename=\"export.hvault\""),
    );
    Ok(response)
}

async fn import_pkg(
    State(app): State<App>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<Json<Value>, ApiError> {
    let session = app.session(&bearer(&headers)?)?;
    let mut password = String::new();
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad(e.to_string()))?
    {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" {
            let (tx, rx) = std::sync::mpsc::sync_channel(4);
            let session = session.clone();
            let password_for_task = password.clone();
            let join =
                tokio::task::spawn_blocking(move || -> Result<Vec<ObjectView>, CoreError> {
                    let mut guard = session
                        .lock()
                        .map_err(|_| CoreError::Policy("session lock"))?;
                    let reader = ChanReader {
                        rx,
                        buf: Vec::new(),
                        pos: 0,
                    };
                    let views =
                        import_package(&mut guard.vault, reader, password_for_task.as_bytes())
                            .map_err(CoreError::from)?;
                    // A package must never bring in someone else's second-step settings.
                    let mut kept = Vec::with_capacity(views.len());
                    for view in views {
                        if is_internal(&view) {
                            let _ = guard.vault.delete(&view.id, false);
                        } else {
                            kept.push(view);
                        }
                    }
                    Ok(kept)
                });
            while let Some(chunk) = field
                .chunk()
                .await
                .map_err(|e| ApiError::bad(e.to_string()))?
            {
                if tx.send(Ok(chunk.to_vec())).is_err() {
                    break;
                }
            }
            drop(tx);
            let views = join
                .await
                .map_err(|_| ApiError::bad("import task failed"))?
                .map_err(ApiError::core)?;
            password.zeroize();
            return Ok(Json(json!({
                "imported": views.len(),
                "objects": views.iter().map(object_json).collect::<Vec<_>>(),
                "protection": "password",
                "note": "A package is a password-protected copy. It is not anonymous and not a private channel."
            })));
        } else if name == "password" {
            password = field
                .text()
                .await
                .map_err(|e| ApiError::bad(e.to_string()))?;
        }
    }
    password.zeroize();
    Err(ApiError::bad("missing package file"))
}

#[derive(Deserialize)]
struct DoctorQuery {
    verify: Option<String>,
}

async fn doctor(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<DoctorQuery>,
) -> Result<Json<Value>, ApiError> {
    let session = app.session(&bearer(&headers)?)?;
    let verify = matches!(q.verify.as_deref(), Some("1") | Some("true"));
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let report = guard
        .vault
        .doctor(verify)
        .map_err(CoreError::from)
        .map_err(ApiError::core)?;
    Ok(Json(json!({
        "header_ok": report.header_ok,
        "unlocked": report.unlocked,
        "object_count": report.object_count,
        "missing_chunks": report.missing_chunks,
        "hash_mismatches": report.hash_mismatches,
        "orphan_dirs": report.orphan_dirs,
        "issues": report.issues
    })))
}

#[derive(Deserialize)]
struct ChangePasswordBody {
    new_password: String,
    memory_mib: Option<u32>,
    t_cost: Option<u32>,
}

async fn change_password(
    State(app): State<App>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let mut body: ChangePasswordBody = read_json(req, 64 * 1024).await?;
    let session = app.session(&bearer(&headers)?)?;
    let kdf = kdf_from(body.memory_mib, body.t_cost)?;
    let new_password = body.new_password.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut guard = session
            .lock()
            .map_err(|_| CoreError::Policy("session lock"))?;
        touch(&mut guard);
        guard
            .vault
            .change_password(new_password.as_bytes(), kdf)
            .map_err(CoreError::from)
    })
    .await
    .map_err(|_| ApiError::bad("password task failed"))?
    .map_err(ApiError::core);
    body.new_password.zeroize();
    result?;
    Ok(Json(json!({
        "changed": true,
        "recovery": false,
        "note": "The previous password no longer opens this vault. There is still no recovery."
    })))
}

#[derive(Deserialize)]
struct VaultPatch {
    label: String,
}

async fn update_vault(
    State(app): State<App>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let body: VaultPatch = read_json(req, 4 * 1024).await?;
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    guard
        .vault
        .set_label(&body.label)
        .map_err(CoreError::from)
        .map_err(ApiError::core)?;
    Ok(Json(json!({"label": body.label})))
}

#[derive(Deserialize)]
struct MetaBody {
    name: String,
    folder: Option<String>,
    tags: Option<Vec<String>>,
}

async fn patch_object(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let body: MetaBody = read_json(req, 64 * 1024).await?;
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let folder = body.folder.unwrap_or_default();
    let tags = body.tags.unwrap_or_default();
    let view = update_object_meta(&mut guard.vault, &id, &body.name, &folder, &tags)
        .map_err(ApiError::core)?;
    Ok(Json(object_json(&view)))
}

async fn edit_password(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let mut body: PasswordBody = read_json(req, 64 * 1024).await?;
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let view = update_password(
        &mut guard.vault,
        &id,
        &PasswordFields {
            title: body.title,
            username: body.username.unwrap_or_default(),
            password: body.password.clone(),
            url: body.url.unwrap_or_default(),
            notes: body.notes.unwrap_or_default(),
            totp: body.totp.clone().unwrap_or_default(),
            folder: body.folder.unwrap_or_default(),
            tags: body.tags.unwrap_or_default(),
        },
    )
    .map_err(ApiError::core);
    body.password.zeroize();
    Ok(Json(object_json(&view?)))
}

async fn edit_record(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let body: RecordBody = read_json(req, JSON_CAP).await?;
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let view = update_record(
        &mut guard.vault,
        &id,
        &RecordFields {
            title: body.title,
            folder: body.folder.unwrap_or_default(),
            tags: body.tags.unwrap_or_default(),
            fields: body.fields,
        },
    )
    .map_err(ApiError::core)?;
    Ok(Json(object_json(&view)))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[derive(Deserialize)]
struct CodeBody {
    code: String,
}

async fn verify_session(
    State(app): State<App>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let mut body: CodeBody = read_json(req, 4 * 1024).await?;
    let token = bearer(&headers)?;
    let session = app.session_any(&token)?;
    let now = unix_now();
    let (method, exhausted) = {
        let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
        touch(&mut guard);
        if guard.verified {
            return Ok(Json(json!({"verified": true, "method": "already"})));
        }
        let name = guard.name.clone();
        let last = app.last_step(&name);
        let outcome = verify_second_factor(&mut guard.vault, &body.code, now, last)
            .map_err(ApiError::core)?;
        match outcome {
            Some(SecondFactorUse::Totp(step)) => {
                guard.verified = true;
                app.remember_step(&name, step);
                (Some("authenticator"), false)
            }
            Some(SecondFactorUse::Recovery) => {
                guard.verified = true;
                (Some("recovery"), false)
            }
            None => {
                guard.failures = guard.failures.saturating_add(1);
                (None, guard.failures >= MAX_CODE_FAILURES)
            }
        }
    };
    body.code.zeroize();
    if let Some(method) = method {
        return Ok(Json(json!({"verified": true, "method": method})));
    }
    if exhausted {
        let mut map = app
            .inner
            .sessions
            .lock()
            .map_err(|_| ApiError::bad("session lock"))?;
        map.remove(&token);
        return Err(ApiError::unauthorized_with(
            "too many wrong codes. Enter your password again",
        ));
    }
    Err(ApiError::forbidden("that code did not match"))
}

async fn two_factor_info(
    State(app): State<App>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let status = two_factor_status(&guard.vault).map_err(ApiError::core)?;
    Ok(Json(json!({
        "enabled": status.enabled,
        "recovery_remaining": status.recovery_remaining,
        "scope": "web interface and local API",
        "note": "The second step guards this web interface. It is not a second encryption key. Someone who copies the vault folder and knows the password can open it with other tools."
    })))
}

async fn two_factor_begin(
    State(app): State<App>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    if two_factor_enabled(&guard.vault).map_err(ApiError::core)? {
        return Err(ApiError::bad("the second step is already on"));
    }
    let config = begin_two_factor().map_err(ApiError::core)?;
    let label = format!("HexVault:{}", guard.name);
    let uri = config.uri(&label, Some("HexVault"));
    let reply = json!({
        "secret": config.secret,
        "uri": uri,
        "algorithm": config.algorithm,
        "digits": config.digits,
        "period": config.period
    });
    guard.pending = Some(config);
    Ok(Json(reply))
}

async fn two_factor_enable(
    State(app): State<App>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let mut body: CodeBody = read_json(req, 4 * 1024).await?;
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let Some(pending) = guard.pending.clone() else {
        return Err(ApiError::bad("start the setup first"));
    };
    let codes = enable_two_factor(&mut guard.vault, &pending, &body.code, unix_now())
        .map_err(ApiError::core);
    body.code.zeroize();
    let codes = codes?;
    guard.pending = None;
    Ok(Json(json!({
        "enabled": true,
        "recovery_codes": codes,
        "note": "Each recovery code works once. They are shown only now."
    })))
}

async fn two_factor_disable(
    State(app): State<App>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let mut body: CodeBody = read_json(req, 4 * 1024).await?;
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let outcome =
        verify_second_factor(&mut guard.vault, &body.code, unix_now(), 0).map_err(ApiError::core);
    body.code.zeroize();
    if outcome?.is_none() {
        return Err(ApiError::forbidden("that code did not match"));
    }
    disable_two_factor(&mut guard.vault).map_err(ApiError::core)?;
    Ok(Json(json!({"enabled": false})))
}

async fn password_totp(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let session = app.session(&bearer(&headers)?)?;
    let mut guard = session.lock().map_err(|_| ApiError::bad("session lock"))?;
    touch(&mut guard);
    let code = password_totp_code(&guard.vault, &id, unix_now()).map_err(ApiError::core)?;
    Ok(Json(json!({
        "code": code.code,
        "valid_for": code.valid_for,
        "period": code.period
    })))
}

impl App {
    /// A session that has passed every step. All data routes use this one.
    fn session(&self, token: &str) -> Result<Arc<Mutex<OpenSession>>, ApiError> {
        let session = self.session_any(token)?;
        let verified = session
            .lock()
            .map(|guard| guard.verified)
            .map_err(|_| ApiError::bad("session lock"))?;
        if !verified {
            return Err(ApiError::forbidden(
                "enter your one-time code before using the vault",
            ));
        }
        Ok(session)
    }

    fn last_step(&self, vault: &str) -> u64 {
        self.inner
            .last_steps
            .lock()
            .map(|map| map.get(vault).copied().unwrap_or(0))
            .unwrap_or(0)
    }

    fn remember_step(&self, vault: &str, step: u64) {
        if let Ok(mut map) = self.inner.last_steps.lock() {
            let entry = map.entry(vault.to_string()).or_insert(0);
            if step > *entry {
                *entry = step;
            }
        }
    }

    /// A live session that may still be waiting for its second step.
    fn session_any(&self, token: &str) -> Result<Arc<Mutex<OpenSession>>, ApiError> {
        let mut map = self
            .inner
            .sessions
            .lock()
            .map_err(|_| ApiError::bad("session lock"))?;
        let ttl = self.inner.ttl;
        map.retain(|_, session| {
            session
                .lock()
                .map(|g| g.last.elapsed() < ttl)
                .unwrap_or(false)
        });
        map.get(token).cloned().ok_or_else(ApiError::unauthorized)
    }
}

fn touch(session: &mut OpenSession) {
    session.last = Instant::now();
}

fn vault_path(app: &App, name: &str) -> Result<PathBuf, ApiError> {
    if !valid_name(name) {
        return Err(ApiError::bad(
            "vault name must be lowercase letters, digits, and dashes",
        ));
    }
    Ok(app.inner.data_dir.join(format!("{name}.hvault")))
}

fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 40
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn kdf_from(memory_mib: Option<u32>, t_cost: Option<u32>) -> Result<KdfParams, ApiError> {
    let params = match (memory_mib, t_cost) {
        (None, None) => KdfParams::DEFAULT_V1,
        (memory, time) => KdfParams {
            m_cost_kib: memory.unwrap_or(64).saturating_mul(1024),
            t_cost: time.unwrap_or(3),
            p_cost: 1,
        },
    };
    params
        .validate()
        .map_err(CoreError::from)
        .map_err(ApiError::core)?;
    Ok(params)
}

fn new_token() -> Result<String, CoreError> {
    let mut raw = [0u8; 32];
    fill_random(&mut raw)?;
    Ok(encode_hex(&raw))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0f)] as char);
    }
    s
}

fn bearer(headers: &HeaderMap) -> Result<String, ApiError> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(ApiError::unauthorized)?;
    let token = value
        .strip_prefix("Bearer ")
        .ok_or_else(ApiError::unauthorized)?;
    if token.len() < 32 {
        return Err(ApiError::unauthorized());
    }
    Ok(token.to_string())
}

fn parse_tags(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

fn object_json(view: &ObjectView) -> Value {
    json!({
        "id": view.id,
        "kind": view.kind.as_str(),
        "name": view.name,
        "folder": view.folder,
        "tags": view.tags,
        "mime": view.mime,
        "size": view.size,
        "created_unix": view.created_unix,
        "updated_unix": view.updated_unix,
        "fields": view.fields,
        "sha256": view.sha256
    })
}

fn preview_allowed(mime: &str) -> bool {
    matches!(
        mime,
        "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "text/plain" | "application/pdf"
    )
}

fn safe_filename(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "download".to_string()
    } else {
        out
    }
}

fn header_value(value: &str) -> axum::http::HeaderValue {
    axum::http::HeaderValue::from_str(value).unwrap_or(axum::http::HeaderValue::from_static(
        "application/octet-stream",
    ))
}

async fn read_json<T: for<'de> Deserialize<'de>>(
    req: axum::extract::Request,
    cap: usize,
) -> Result<T, ApiError> {
    let bytes = axum::body::to_bytes(req.into_body(), cap)
        .await
        .map_err(|_| ApiError::bad("body is too large or unreadable"))?;
    serde_json::from_slice(&bytes).map_err(|_| ApiError::bad("invalid json"))
}

struct ChanReader {
    rx: std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    buf: Vec<u8>,
    pos: usize,
}

impl Read for ChanReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.pos < self.buf.len() {
                let available = self.buf.len() - self.pos;
                let n = std::cmp::min(out.len(), available);
                let src = self
                    .buf
                    .get(self.pos..self.pos + n)
                    .ok_or_else(|| std::io::Error::other("buffer"))?;
                let dest = out
                    .get_mut(..n)
                    .ok_or_else(|| std::io::Error::other("buffer"))?;
                dest.copy_from_slice(src);
                self.pos += n;
                if self.pos >= self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                }
                return Ok(n);
            }
            match self.rx.recv() {
                Ok(Ok(next)) => {
                    if next.is_empty() {
                        continue;
                    }
                    self.buf = next;
                    self.pos = 0;
                }
                Ok(Err(err)) => return Err(err),
                Err(_) => return Ok(0),
            }
        }
    }
}

struct ChanWriter {
    tx: tokio::sync::mpsc::Sender<Result<Vec<u8>, String>>,
}

impl Write for ChanWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.tx
            .blocking_send(Ok(data.to_vec()))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "client closed"))?;
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct ChanStream {
    rx: tokio::sync::mpsc::Receiver<Result<Vec<u8>, String>>,
}

impl Stream for ChanStream {
    type Item = Result<Bytes, std::io::Error>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.get_mut().rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Some(Ok(Bytes::from(bytes)))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(std::io::Error::other(err)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}
