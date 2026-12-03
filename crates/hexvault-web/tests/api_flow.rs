#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::time::Duration;
use tempfile::tempdir;
use tower::ServiceExt;

fn app(dir: &std::path::Path) -> axum::Router {
    app_with_ui(dir, None)
}

fn app_with_ui(dir: &std::path::Path, ui_dir: Option<std::path::PathBuf>) -> axum::Router {
    hexvault_web::router(hexvault_web::WebConfig {
        data_dir: dir.to_path_buf(),
        session_ttl: Duration::from_secs(120),
        ui_dir,
    })
}

async fn json_body(response: axum::response::Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn health_note_and_rejected_session() {
    let dir = tempdir().unwrap();
    let router = app(dir.path());

    let health = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let health = json_body(health).await;
    assert_eq!(health["browser_crypto"], false);

    let created = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/vaults")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "name": "personal",
                        "password": "test-password-1",
                        "label": "Personal",
                        "memory_mib": 19,
                        "t_cost": 2
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::OK);

    let unlocked = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"vault": "personal", "password": "test-password-1"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unlocked.status(), StatusCode::OK);
    let token = json_body(unlocked).await["token"]
        .as_str()
        .unwrap()
        .to_string();

    let denied = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

    let note = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/notes")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"title": "Letter", "body": "keep this private", "tags": ["home"]})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(note.status(), StatusCode::OK);

    let listed = router
        .oneshot(
            Request::builder()
                .uri("/api/objects?kind=note&q=letter")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let listed = json_body(listed).await;
    assert_eq!(listed["objects"][0]["name"], "Letter");
}

async fn send(
    router: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> axum::response::Response {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let payload = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    router
        .clone()
        .oneshot(builder.body(payload).unwrap())
        .await
        .unwrap()
}

async fn open_session(router: &axum::Router) -> String {
    let created = send(
        router,
        "POST",
        "/api/vaults",
        None,
        Some(json!({
            "name": "personal",
            "password": "test-password-1",
            "memory_mib": 19,
            "t_cost": 2
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::OK);
    let unlocked = send(
        router,
        "POST",
        "/api/session",
        None,
        Some(json!({"vault": "personal", "password": "test-password-1"})),
    )
    .await;
    assert_eq!(unlocked.status(), StatusCode::OK);
    json_body(unlocked).await["token"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn password_and_record_can_be_edited_in_place() {
    let dir = tempdir().unwrap();
    let router = app(dir.path());
    let token = open_session(&router).await;

    let created = send(
        &router,
        "POST",
        "/api/passwords",
        Some(&token),
        Some(json!({"title": "Mail", "username": "ada", "password": "first-secret"})),
    )
    .await;
    assert_eq!(created.status(), StatusCode::OK);
    let id = json_body(created).await["id"].as_str().unwrap().to_string();

    let edited = send(
        &router,
        "PUT",
        &format!("/api/passwords/{id}"),
        Some(&token),
        Some(json!({"title": "Mail", "username": "ada", "password": "second-secret", "notes": "work"})),
    )
    .await;
    assert_eq!(edited.status(), StatusCode::OK);

    let read = send(
        &router,
        "GET",
        &format!("/api/passwords/{id}"),
        Some(&token),
        None,
    )
    .await;
    let read = json_body(read).await;
    assert_eq!(read["password"], "second-secret");
    assert_eq!(read["notes"], "work");

    let record = send(
        &router,
        "POST",
        "/api/records",
        Some(&token),
        Some(json!({
            "title": "Bank",
            "fields": [{"key": "branch", "value": "north", "sensitive": false}]
        })),
    )
    .await;
    assert_eq!(record.status(), StatusCode::OK);
    let record_id = json_body(record).await["id"].as_str().unwrap().to_string();

    let edited = send(
        &router,
        "PUT",
        &format!("/api/records/{record_id}"),
        Some(&token),
        Some(json!({
            "title": "Bank",
            "fields": [
                {"key": "branch", "value": "south", "sensitive": false},
                {"key": "pin", "value": "0000", "sensitive": true}
            ]
        })),
    )
    .await;
    assert_eq!(edited.status(), StatusCode::OK);
    let read = send(
        &router,
        "GET",
        &format!("/api/records/{record_id}"),
        Some(&token),
        None,
    )
    .await;
    let read = json_body(read).await;
    assert_eq!(read["fields"][0]["value"], "south");
    assert_eq!(read["fields"][1]["key"], "pin");

    // A password id must not be accepted by the record editor.
    let wrong = send(
        &router,
        "PUT",
        &format!("/api/records/{id}"),
        Some(&token),
        Some(json!({"title": "x", "fields": []})),
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn rename_relabel_and_change_password() {
    let dir = tempdir().unwrap();
    let router = app(dir.path());
    let token = open_session(&router).await;

    let note = send(
        &router,
        "POST",
        "/api/notes",
        Some(&token),
        Some(json!({"title": "Draft", "body": "text"})),
    )
    .await;
    let id = json_body(note).await["id"].as_str().unwrap().to_string();

    let renamed = send(
        &router,
        "PATCH",
        &format!("/api/objects/{id}"),
        Some(&token),
        Some(json!({"name": "Final", "folder": "letters", "tags": ["home"]})),
    )
    .await;
    assert_eq!(renamed.status(), StatusCode::OK);
    let renamed = json_body(renamed).await;
    assert_eq!(renamed["name"], "Final");
    assert_eq!(renamed["folder"], "letters");

    let label = send(
        &router,
        "PATCH",
        "/api/vault",
        Some(&token),
        Some(json!({"label": "Household"})),
    )
    .await;
    assert_eq!(label.status(), StatusCode::OK);
    let status = send(&router, "GET", "/api/status", Some(&token), None).await;
    assert_eq!(json_body(status).await["label"], "Household");

    let changed = send(
        &router,
        "POST",
        "/api/session/password",
        Some(&token),
        Some(json!({"new_password": "another-password-2", "memory_mib": 19, "t_cost": 2})),
    )
    .await;
    assert_eq!(changed.status(), StatusCode::OK);

    // Release the vault lock, then check which password opens it.
    let locked = send(&router, "DELETE", "/api/session", Some(&token), None).await;
    assert_eq!(locked.status(), StatusCode::OK);
    drop(router);
    let router = app(dir.path());
    let old = send(
        &router,
        "POST",
        "/api/session",
        None,
        Some(json!({"vault": "personal", "password": "test-password-1"})),
    )
    .await;
    assert_eq!(old.status(), StatusCode::UNAUTHORIZED);
    let new = send(
        &router,
        "POST",
        "/api/session",
        None,
        Some(json!({"vault": "personal", "password": "another-password-2"})),
    )
    .await;
    assert_eq!(new.status(), StatusCode::OK);
}

#[tokio::test]
async fn built_interface_is_served_without_leaving_its_directory() {
    let dir = tempdir().unwrap();
    let ui = tempdir().unwrap();
    std::fs::create_dir_all(ui.path().join("assets")).unwrap();
    std::fs::write(
        ui.path().join("index.html"),
        "<!doctype html><p>vault ui</p>",
    )
    .unwrap();
    std::fs::write(ui.path().join("assets").join("app.js"), "console.log(1)").unwrap();
    std::fs::write(dir.path().join("secret.txt"), "do not serve").unwrap();
    let router = app_with_ui(dir.path(), Some(ui.path().to_path_buf()));

    let index = send(&router, "GET", "/", None, None).await;
    assert_eq!(index.status(), StatusCode::OK);
    assert!(index.headers().contains_key("content-security-policy"));
    let bytes = index.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&bytes).contains("vault ui"));

    let script = send(&router, "GET", "/assets/app.js", None, None).await;
    assert_eq!(script.status(), StatusCode::OK);
    assert_eq!(
        script.headers().get("content-type").unwrap(),
        "text/javascript; charset=utf-8"
    );

    // Client-side routes fall back to the index page.
    let route = send(&router, "GET", "/some/view", None, None).await;
    assert_eq!(route.status(), StatusCode::OK);

    // Missing assets and unknown API paths are real 404s.
    let missing = send(&router, "GET", "/assets/missing.js", None, None).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let api = send(&router, "GET", "/api/nope", None, None).await;
    assert_eq!(api.status(), StatusCode::NOT_FOUND);

    // Parent-directory segments never resolve.
    let escape = send(&router, "GET", "/../secret.txt", None, None).await;
    assert_eq!(escape.status(), StatusCode::NOT_FOUND);
    let escape = send(&router, "GET", "/assets/../../secret.txt", None, None).await;
    assert_eq!(escape.status(), StatusCode::NOT_FOUND);

    let write = send(&router, "POST", "/index.html", None, None).await;
    assert_eq!(write.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn placeholder_page_when_no_interface_is_configured() {
    let dir = tempdir().unwrap();
    let router = app(dir.path());
    let page = send(&router, "GET", "/", None, None).await;
    assert_eq!(page.status(), StatusCode::OK);
    let bytes = page.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&bytes).contains("HexVault local API"));
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn unlock_again(router: &axum::Router) -> (String, Value) {
    let response = send(
        router,
        "POST",
        "/api/session",
        None,
        Some(json!({"vault": "personal", "password": "test-password-1"})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    (body["token"].as_str().unwrap().to_string(), body)
}

#[tokio::test]
async fn password_entries_generate_authenticator_codes() {
    let dir = tempdir().unwrap();
    let router = app(dir.path());
    let token = open_session(&router).await;
    let secret = "JBSWY3DPEHPK3PXP";

    let created = send(
        &router,
        "POST",
        "/api/passwords",
        Some(&token),
        Some(json!({"title": "Mail", "password": "pw-one", "totp": secret})),
    )
    .await;
    assert_eq!(created.status(), StatusCode::OK);
    let created = json_body(created).await;
    assert_eq!(created["fields"]["totp"], "1");
    let id = created["id"].as_str().unwrap().to_string();

    let config = hexvault_core::TotpConfig::parse(secret).unwrap();
    let before = config.code_at(now_secs()).unwrap().code;
    let live = send(
        &router,
        "GET",
        &format!("/api/passwords/{id}/totp"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(live.status(), StatusCode::OK);
    let live = json_body(live).await;
    let after = config.code_at(now_secs()).unwrap().code;
    let code = live["code"].as_str().unwrap().to_string();
    assert!(code == before || code == after);
    assert!(live["valid_for"].as_u64().unwrap() <= 30);

    let read = send(
        &router,
        "GET",
        &format!("/api/passwords/{id}"),
        Some(&token),
        None,
    )
    .await;
    let read = json_body(read).await;
    assert!(read["totp"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/"));

    let bad = send(
        &router,
        "POST",
        "/api/passwords",
        Some(&token),
        Some(json!({"title": "Bad", "password": "x", "totp": "not valid!"})),
    )
    .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    let cleared = send(
        &router,
        "PUT",
        &format!("/api/passwords/{id}"),
        Some(&token),
        Some(json!({"title": "Mail", "password": "pw-one", "totp": ""})),
    )
    .await;
    assert_eq!(cleared.status(), StatusCode::OK);
    assert!(json_body(cleared).await["fields"].get("totp").is_none());
    let none = send(
        &router,
        "GET",
        &format!("/api/passwords/{id}/totp"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(none.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn second_step_gates_the_session() {
    let dir = tempdir().unwrap();
    let router = app(dir.path());
    let token = open_session(&router).await;

    // Set up: begin, confirm with a real code, receive recovery codes once.
    let begin = send(&router, "POST", "/api/two-factor/begin", Some(&token), None).await;
    assert_eq!(begin.status(), StatusCode::OK);
    let begin = json_body(begin).await;
    let config = hexvault_core::TotpConfig::parse(begin["secret"].as_str().unwrap()).unwrap();
    assert!(begin["uri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/"));

    let wrong = send(
        &router,
        "POST",
        "/api/two-factor/enable",
        Some(&token),
        Some(json!({"code": "000000"})),
    )
    .await;
    assert!(
        wrong.status() == StatusCode::BAD_REQUEST
            || config.code_at(now_secs()).unwrap().code == "000000"
    );

    let code = config.code_at(now_secs()).unwrap().code;
    let enabled = send(
        &router,
        "POST",
        "/api/two-factor/enable",
        Some(&token),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(enabled.status(), StatusCode::OK);
    let enabled = json_body(enabled).await;
    let recovery: Vec<String> = enabled["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(recovery.len(), 8);

    // The reserved record never shows up in listings or counts.
    let listed = send(&router, "GET", "/api/objects", Some(&token), None).await;
    assert_eq!(
        json_body(listed).await["objects"].as_array().unwrap().len(),
        0
    );
    let status = send(&router, "GET", "/api/status", Some(&token), None).await;
    let status = json_body(status).await;
    assert_eq!(status["objects"], 0);
    assert_eq!(status["two_factor"], true);

    // A new session is locked until the second step passes.
    let locked = send(&router, "DELETE", "/api/session", Some(&token), None).await;
    assert_eq!(locked.status(), StatusCode::OK);
    let (token2, body) = unlock_again(&router).await;
    assert_eq!(body["two_factor_required"], true);
    let blocked = send(&router, "GET", "/api/objects", Some(&token2), None).await;
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

    let miss = send(
        &router,
        "POST",
        "/api/session/verify",
        Some(&token2),
        Some(json!({"code": "12345"})),
    )
    .await;
    assert_eq!(miss.status(), StatusCode::FORBIDDEN);
    let still = send(&router, "GET", "/api/objects", Some(&token2), None).await;
    assert_eq!(still.status(), StatusCode::FORBIDDEN);

    let code = config.code_at(now_secs()).unwrap().code;
    let passed = send(
        &router,
        "POST",
        "/api/session/verify",
        Some(&token2),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(passed.status(), StatusCode::OK);
    let open = send(&router, "GET", "/api/objects", Some(&token2), None).await;
    assert_eq!(open.status(), StatusCode::OK);
    let _ = send(&router, "DELETE", "/api/session", Some(&token2), None).await;

    // The same authenticator code cannot be replayed, a recovery code works once.
    let (token3, _) = unlock_again(&router).await;
    let replay = send(
        &router,
        "POST",
        "/api/session/verify",
        Some(&token3),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    let spent = send(
        &router,
        "POST",
        "/api/session/verify",
        Some(&token3),
        Some(json!({"code": recovery[0]})),
    )
    .await;
    assert_eq!(spent.status(), StatusCode::OK);
    let _ = send(&router, "DELETE", "/api/session", Some(&token3), None).await;

    let (token4, _) = unlock_again(&router).await;
    let reuse = send(
        &router,
        "POST",
        "/api/session/verify",
        Some(&token4),
        Some(json!({"code": recovery[0]})),
    )
    .await;
    assert_eq!(reuse.status(), StatusCode::FORBIDDEN);

    // Too many wrong codes end the session.
    let mut last = StatusCode::OK;
    for _ in 0..5 {
        let attempt = send(
            &router,
            "POST",
            "/api/session/verify",
            Some(&token4),
            Some(json!({"code": "999999"})),
        )
        .await;
        last = attempt.status();
    }
    assert!(last == StatusCode::UNAUTHORIZED || last == StatusCode::FORBIDDEN);
    let gone = send(&router, "GET", "/api/status", Some(&token4), None).await;
    assert_eq!(gone.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn second_step_can_be_turned_off_with_a_code() {
    let dir = tempdir().unwrap();
    let router = app(dir.path());
    let token = open_session(&router).await;
    let begin = send(&router, "POST", "/api/two-factor/begin", Some(&token), None).await;
    let begin = json_body(begin).await;
    let config = hexvault_core::TotpConfig::parse(begin["secret"].as_str().unwrap()).unwrap();
    let code = config.code_at(now_secs()).unwrap().code;
    let enabled = send(
        &router,
        "POST",
        "/api/two-factor/enable",
        Some(&token),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(enabled.status(), StatusCode::OK);

    let refused = send(
        &router,
        "POST",
        "/api/two-factor/disable",
        Some(&token),
        Some(json!({"code": "123456"})),
    )
    .await;
    assert!(
        refused.status() == StatusCode::FORBIDDEN
            || config.code_at(now_secs()).unwrap().code == "123456"
    );

    let code = config.code_at(now_secs()).unwrap().code;
    let off = send(
        &router,
        "POST",
        "/api/two-factor/disable",
        Some(&token),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(off.status(), StatusCode::OK);
    let info = send(&router, "GET", "/api/two-factor", Some(&token), None).await;
    assert_eq!(json_body(info).await["enabled"], false);
}
