# Contributing

Thanks for helping. HexVault protects people's private data, so changes are reviewed with care.

## Layout

| Path | What lives there |
| --- | --- |
| `crates/hexvault-crypto` | Argon2id, HKDF, XChaCha20-Poly1305, HMAC one-time codes. The only crate that calls crypto libraries. |
| `crates/hexvault-storage` | Directory vault, chunks, packages, doctor. |
| `crates/hexvault-core` | Notes, passwords, records, search. |
| `crates/hexvault-web` | Local HTTP API and static server for the interface. |
| `crates/hexvault-cli` | The `hexvault` binary. |
| `web/` | The browser interface (Vite, React, TypeScript). |
| `docs/` | Format description and architecture decisions. |

## Before you open a pull request

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

cd web
npm install
npm test
npm run build
```

## Ground rules

- Do not implement a cipher or hash. Use the RustCrypto crates through `hexvault-crypto`.
- No `unwrap`, `expect`, or `panic!` outside tests. Clippy enforces this.
- Passwords never go in command-line arguments, URLs, logs, or the page hash.
- The browser is not a trust boundary. Every check lives in the Rust process.
- Keep comments and documentation in English.
- Describe limits honestly. If a feature does not protect against something, say so.

## Dedication

By contributing you agree that your contribution is released under the same terms as the project, the MIT License (see `LICENSE`).
