#![allow(clippy::unwrap_used, clippy::expect_used)]

use assert_cmd::Command;
use std::fs;
use tempfile::tempdir;

fn bin() -> Command {
    let mut cmd = Command::cargo_bin("hexvault").expect("binary");
    cmd.env("HEXVAULT_PASSWORD", "test-password-1");
    cmd.env("HEXVAULT_PACKAGE_PASSWORD", "package-password-1");
    cmd.env("HEXVAULT_ENTRY_PASSWORD", "entry-password-1");
    cmd.env("HEXVAULT_NEW_PASSWORD", "new-password-01");
    cmd
}

fn kdf(cmd: &mut Command) {
    cmd.args(["--kdf-memory-mib", "19", "--kdf-t", "2"]);
}

#[test]
fn cli_stores_notes_files_and_packages() {
    let dir = tempdir().unwrap();
    let vault = dir.path().join("personal.hvault");
    let other = dir.path().join("other.hvault");
    let note = dir.path().join("note.txt");
    let file = dir.path().join("hello.txt");
    let exported = dir.path().join("out.txt");
    let package = dir.path().join("copy.hvault");
    fs::write(&note, "keep this private").unwrap();
    fs::write(&file, "file body").unwrap();

    let mut create = bin();
    create.args([
        "--json",
        "vault",
        "create",
        vault.to_str().unwrap(),
        "--label",
        "Personal",
    ]);
    kdf(&mut create);
    create.assert().success();

    bin()
        .args([
            "--json",
            "note",
            "add",
            vault.to_str().unwrap(),
            "--title",
            "Letter",
            "--tags",
            "home,paper",
            "--body-file",
            note.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicates::str::contains("\"kind\":\"note\""));

    bin()
        .args([
            "--json",
            "file",
            "import",
            vault.to_str().unwrap(),
            file.to_str().unwrap(),
        ])
        .assert()
        .success();

    let listed = bin()
        .args([
            "--json",
            "note",
            "list",
            vault.to_str().unwrap(),
            "--query",
            "letter",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let parsed: serde_json::Value = serde_json::from_slice(&listed).unwrap();
    let id = parsed["objects"][0]["id"].as_str().unwrap().to_string();

    bin()
        .args(["note", "show", vault.to_str().unwrap(), &id])
        .assert()
        .success()
        .stdout(predicates::str::contains("keep this private"));

    bin()
        .args(["--json", "password", "generate", "--length", "16"])
        .env_remove("HEXVAULT_PASSWORD")
        .assert()
        .success()
        .stdout(predicates::str::contains("\"length\":16"));

    bin()
        .args([
            "--json",
            "password",
            "add",
            vault.to_str().unwrap(),
            "--title",
            "Mail",
            "--username",
            "ada",
            "--generate",
            "--length",
            "18",
        ])
        .assert()
        .success();

    bin()
        .args([
            "--json",
            "record",
            "add",
            vault.to_str().unwrap(),
            "--title",
            "Bank",
            "--field",
            "branch=north",
            "--secret",
            "pin=0000",
        ])
        .assert()
        .success();

    let files = bin()
        .args(["--json", "file", "list", vault.to_str().unwrap()])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let files: serde_json::Value = serde_json::from_slice(&files).unwrap();
    let file_id = files["objects"][0]["id"].as_str().unwrap();
    bin()
        .args([
            "file",
            "export",
            vault.to_str().unwrap(),
            file_id,
            exported.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert_eq!(fs::read_to_string(&exported).unwrap(), "file body");

    let mut pack = bin();
    pack.args([
        "package",
        "export",
        vault.to_str().unwrap(),
        package.to_str().unwrap(),
    ]);
    kdf(&mut pack);
    pack.assert().success();

    let mut create_other = bin();
    create_other.args(["vault", "create", other.to_str().unwrap()]);
    kdf(&mut create_other);
    create_other.assert().success();
    bin()
        .args([
            "package",
            "import",
            other.to_str().unwrap(),
            package.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicates::str::contains("imported"));

    bin()
        .args(["doctor", vault.to_str().unwrap(), "--verify"])
        .assert()
        .success()
        .stdout(predicates::str::contains("hash_mismatches=0"));

    bin()
        .args(["security", "status", vault.to_str().unwrap()])
        .env_remove("HEXVAULT_PASSWORD")
        .assert()
        .success()
        .stdout(predicates::str::contains("does not protect"));

    bin()
        .args(["vault", "info", vault.to_str().unwrap()])
        .env("HEXVAULT_PASSWORD", "wrong-password-value")
        .assert()
        .success();

    bin()
        .args(["note", "list", vault.to_str().unwrap()])
        .env("HEXVAULT_PASSWORD", "wrong-password-value")
        .assert()
        .failure();

    bin()
        .args([
            "web",
            "--data-dir",
            dir.path().join("data").to_str().unwrap(),
            "--bind",
            "0.0.0.0:9",
        ])
        .assert()
        .failure()
        .stderr(predicates::str::contains("allow-remote"));
}
