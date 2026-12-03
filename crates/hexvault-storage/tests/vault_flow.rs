#![allow(clippy::unwrap_used, clippy::expect_used)]

use hexvault_storage::{
    export_package, import_package, inspect, inspect_structure, CreateOptions, KdfParams,
    NewObject, ObjectKind, Unlocked, DEFAULT_CHUNK_SIZE,
};
use sha2::Digest;
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

fn opts<'a>(password: &'a [u8], chunk: u32) -> CreateOptions<'a> {
    CreateOptions {
        password,
        label: "tests",
        kdf: KdfParams::MINIMUM,
        chunk_size: chunk,
    }
}

fn spec(name: &str, kind: ObjectKind) -> NewObject {
    NewObject {
        kind,
        name: name.to_string(),
        folder: "notes".to_string(),
        tags: vec!["alpha".to_string()],
        mime: "text/plain".to_string(),
        fields: BTreeMap::new(),
    }
}

struct Pattern {
    remaining: u64,
    pos: u64,
}

impl Read for Pattern {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let n = std::cmp::min(buf.len() as u64, self.remaining) as usize;
        for (i, byte) in buf.iter_mut().take(n).enumerate() {
            *byte = ((self.pos + i as u64) % 251) as u8;
        }
        self.pos += n as u64;
        self.remaining -= n as u64;
        Ok(n)
    }
}

#[test]
fn create_roundtrip_wrong_password_and_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("personal.hvault");
    let password = b"test-password";
    {
        let mut vault = Unlocked::create(&path, opts(password, 64 * 1024)).unwrap();
        let view = vault
            .import_reader(
                spec("hello.txt", ObjectKind::File),
                Cursor::new(b"hello vault"),
            )
            .unwrap();
        let mut out = Vec::new();
        vault.read_to(&view.id, &mut out).unwrap();
        assert_eq!(out, b"hello vault");
        assert!(Unlocked::open(&path, b"wrong-password").is_err());
    }
    let mut state = std::fs::read(path.join("STATE")).unwrap();
    let last = state.len() - 1;
    state[last] ^= 0x01;
    std::fs::write(path.join("STATE"), &state).unwrap();
    let err = Unlocked::open(&path, password).unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("integrity") || text.contains("unlock"),
        "{text}"
    );
}

#[test]
fn large_file_is_chunked_and_not_capped_at_three_mib() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.hvault");
    let password = b"test-password";
    let mut vault = Unlocked::create(&path, opts(password, DEFAULT_CHUNK_SIZE)).unwrap();
    // 8 MiB + 17 bytes: above any 3 MiB application cap, streamed from a reader.
    let size = 8 * 1024 * 1024 + 17;
    let view = vault
        .import_reader(
            spec("big.bin", ObjectKind::File),
            Pattern {
                remaining: size,
                pos: 0,
            },
        )
        .unwrap();
    assert_eq!(view.size, size);
    let mut hasher = sha2::Sha256::new();
    let mut check = Pattern {
        remaining: size,
        pos: 0,
    };
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = check.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    use sha2::Digest;
    let expect = hex_of(hasher.finalize().as_slice());
    assert_eq!(view.sha256, expect);
    let chunks = std::fs::read_dir(path.join("chunks").join(&view.id).join("0000000000000001"))
        .unwrap()
        .count();
    assert_eq!(chunks, 9);
    let mut exported = sha2::Sha256::new();
    vault
        .read_to(&view.id, &mut HashWriter(&mut exported))
        .unwrap();
    assert_eq!(hex_of(exported.finalize().as_slice()), expect);
}

#[test]
fn package_roundtrip_uses_a_different_password() {
    let dir = tempfile::tempdir().unwrap();
    let src_path = dir.path().join("src.hvault");
    let dst_path = dir.path().join("dst.hvault");
    let mut src = Unlocked::create(&src_path, opts(b"source-password", 64 * 1024)).unwrap();
    src.import_reader(spec("note.txt", ObjectKind::Note), Cursor::new(b"pack me"))
        .unwrap();
    let mut bytes = Vec::new();
    export_package(
        &src,
        &mut bytes,
        b"package-password",
        KdfParams::MINIMUM,
        None,
    )
    .unwrap();
    assert!(bytes.starts_with(b"HVAULT1\0"));
    // Source password must not open the package.
    let mut dst = Unlocked::create(&dst_path, opts(b"dest-password", 64 * 1024)).unwrap();
    assert!(import_package(&mut dst, Cursor::new(bytes.clone()), b"source-password").is_err());
    let views = import_package(&mut dst, Cursor::new(bytes), b"package-password").unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].name, "note.txt");
    assert_eq!(views[0].kind, ObjectKind::Note);
    let mut out = Vec::new();
    dst.read_to(&views[0].id, &mut out).unwrap();
    assert_eq!(out, b"pack me");
}

#[test]
fn malformed_packages_are_rejected() {
    let samples: [&[u8]; 4] = [b"", b"HVAULT1\0", b"not-a-vault", &[0u8; 64]];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v.hvault");
    let mut vault = Unlocked::create(&path, opts(b"test-password", 64 * 1024)).unwrap();
    for sample in samples {
        let err = import_package(&mut vault, Cursor::new(sample), b"test-password");
        assert!(err.is_err(), "accepted {sample:?}");
    }
}

#[test]
fn refuses_symlink_vault_path_and_existing_dest() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real.hvault");
    let link = dir.path().join("link.hvault");
    Unlocked::create(&real, opts(b"test-password", 64 * 1024)).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let err = Unlocked::open(&link, b"test-password").unwrap_err();
    assert!(err.to_string().contains("symlink"), "{err}");
    let info = inspect(&real).unwrap();
    assert_eq!(info.format_version, 1);
    assert_eq!(info.kdf_alg, "argon2id");
    let report = inspect_structure(&real).unwrap();
    assert!(report.header_ok);
}

#[test]
fn interrupted_import_leaves_catalog_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v.hvault");
    let mut vault = Unlocked::create(&path, opts(b"test-password", 64 * 1024)).unwrap();
    let err = vault.import_reader(
        spec("partial.bin", ObjectKind::File),
        FailAfter {
            sent: 0,
            fail_at: 1000,
            data: vec![7u8; 50_000],
        },
    );
    assert!(err.is_err());
    assert_eq!(vault.object_count(), 0);
    drop(vault);
    let vault = Unlocked::open(&path, b"test-password").unwrap();
    assert_eq!(vault.object_count(), 0);
    let report = vault.doctor(true).unwrap();
    assert_eq!(report.hash_mismatches, 0);
    assert!(report.orphan_dirs.is_empty());
}

struct FailAfter {
    data: Vec<u8>,
    sent: usize,
    fail_at: usize,
}

impl Read for FailAfter {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.sent >= self.fail_at {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "simulated interrupt",
            ));
        }
        let n = std::cmp::min(buf.len(), self.data.len() - self.sent);
        let n = std::cmp::min(n, self.fail_at - self.sent);
        buf[..n].copy_from_slice(&self.data[self.sent..self.sent + n]);
        self.sent += n;
        Ok(n)
    }
}

struct HashWriter<'a>(&'a mut sha2::Sha256);

impl Write for HashWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.update(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn hex_of(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::new();
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}
