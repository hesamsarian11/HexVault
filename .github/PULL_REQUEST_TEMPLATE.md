## What changes

## How it was checked

- [ ] `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`
- [ ] `npm test` and `npm run build` in `web/` (if the interface changed)
- [ ] No secret, vault file, or session token appears in the diff or the logs
