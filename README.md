<div align="center">

# HexVault

**A private, encrypted vault for your files, notes, passwords, and one-time codes.**
Everything stays in one folder on your own machine, sealed with a password only you know.

[![CI](https://github.com/hesamsarian11/hexvault/actions/workflows/ci.yml/badge.svg)](https://github.com/hesamsarian11/hexvault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-6d7dff.svg)](LICENSE)
![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-informational)
![Node 22+](https://img.shields.io/badge/node-22%2B-informational)

**English** · [简体中文](README.zh-CN.md) · [Español](README.es.md)

</div>

---

## Contents

- [Why HexVault](#why-hexvault)
- [Features](#features)
- [Security at a glance](#security-at-a-glance)
- [Quick start](#quick-start)
- [Two-step verification](#two-step-verification)
- [Authenticator codes for your logins](#authenticator-codes-for-your-logins)
- [Command line](#command-line)
- [Architecture](#architecture)
- [Project layout](#project-layout)
- [Development](#development)
- [FAQ](#faq)
- [License](#license)

## Why HexVault

- **Local first.** No account, no server, no sync. Your data is a folder you can back up like any other.
- **Small and auditable.** One Rust core does all the cryptography. The browser interface does none.
- **Honest about limits.** [SECURITY.md](SECURITY.md) says what it protects against and what it does not.

## Features

| Area | What you get |
| --- | --- |
| **Vault** | Files of any size (streamed in 1 MiB sealed chunks), notes, passwords, and labelled records |
| **Sign-in** | Argon2id password stretching, optional **two-step verification** with an authenticator app and recovery codes |
| **Logins** | Password generator, strength hints, **live one-time codes** stored with each login, password health check |
| **Organising** | Favorites, recent items, folders, tags, search, sort |
| **Safety** | Auto-lock with a countdown, lock when the tab is hidden, clipboard clearing, integrity check |
| **Portability** | Password-protected `.hvault` packages for export and import |
| **Interface** | Calm light and dark themes, keyboard shortcuts, works on small screens |

## Security at a glance

| Protects against | Does **not** protect against |
| --- | --- |
| Someone who copies the vault folder but does not know the password | Malware running as you while the vault is unlocked |
| Tampered, truncated, or swapped data (every chunk and the catalog are authenticated) | A forgotten password. There is no backdoor and no recovery key |
| Weak or abusive key-derivation settings in a crafted file | Someone watching you type, or a stolen unlocked session |
| A captured one-time code being replayed against the web login | A second factor that changes the encryption. See [below](#two-step-verification) |

Cryptography: Argon2id (default 64 MiB, 3 passes; floor 19 MiB, 2 passes), HKDF-SHA256, XChaCha20-Poly1305. Read [SECURITY.md](SECURITY.md) before trusting it with anything you cannot lose.

## Quick start

You need Rust 1.89 or newer and Node 22 or newer.

```sh
# 1. Build the command line
cargo build --release -p hexvault-cli

# 2. Build the browser interface
cd web && npm install && npm run build && cd ..

# 3. Run both from one process
./target/release/hexvault web --data-dir ~/HexVault --ui-dir web/dist
```

Open <http://127.0.0.1:7878>, create a vault, and add your first item **from a category** in the sidebar (Passwords, Notes, Records, or Files).

Develop the interface with hot reload:

```sh
./target/release/hexvault web --data-dir ~/HexVault   # API on 127.0.0.1:7878
cd web && npm run dev                                 # interface on 127.0.0.1:5173
```

## Two-step verification

Open **Security → Two-step verification** and press *Set up*.

1. Add the shown key to an authenticator app (Proton Authenticator, Aegis, 2FAS, Google Authenticator).
2. Type the 6-digit code to confirm. HexVault shows **eight recovery codes once**. Save them offline.
3. From now on, unlocking in the browser asks for the password, then a code.

How it behaves:

- Standard TOTP (RFC 6238). Wrong codes are rejected in constant time. A code that was already used cannot be used again. Five wrong codes end the session.
- Recovery codes work once each and are stored only as hashes.
- Turning it off needs a current code or a recovery code.

> **Scope, in plain words.** The second step guards the web interface and the local API. It is **not** a second encryption key. Someone who copies the vault folder and learns the password can still open it with another program. Details in [SECURITY.md](SECURITY.md).

## Authenticator codes for your logins

Paste a site's setup key (or its `otpauth://` link) into a password entry. HexVault then shows the live code with a countdown, in the entry and on the **Authenticator** page. SHA-1, SHA-256, and SHA-512 keys with 6 to 8 digits are supported. The key lives in the entry's sealed payload, never in searchable metadata.

## Command line

Passwords are never command-line arguments.

```sh
hexvault vault create ~/Documents/personal.hvault --label Personal
hexvault file import ~/Documents/personal.hvault ~/Downloads/report.pdf --folder taxes
hexvault note add ~/Documents/personal.hvault --title Letter --body-file letter.txt
hexvault password generate
hexvault password add ~/Documents/personal.hvault --title Mail --username ada --generate
hexvault record add ~/Documents/personal.hvault --title Bank --field branch=north --secret pin=0000
hexvault doctor ~/Documents/personal.hvault --verify
hexvault package export ~/Documents/personal.hvault ~/Backups/personal.hvault
```

`hexvault web` listens on `127.0.0.1:7878`. Binding elsewhere needs `--allow-remote`, and then every client that can reach the port is trusted. Sessions expire after 15 idle minutes by default (`--session-minutes`).

## Architecture

```text
 Browser (React)                 hexvault web (Rust, loopback)               Disk
┌──────────────────┐  HTTP/JSON  ┌─────────────────────────────────┐   ┌─────────────────┐
│ No cryptography  │ ──────────▶ │ session + second step + API     │   │ vault folder    │
│ Shows decrypted  │ ◀────────── │ core: notes, logins, TOTP       │ ─▶│ sealed chunks   │
│ data you ask for │             │ storage: Argon2id, XChaCha20    │   │ sealed catalog  │
└──────────────────┘             └─────────────────────────────────┘   └─────────────────┘
```

## Project layout

| Path | Role |
| --- | --- |
| `crates/hexvault-crypto` | Argon2id, HKDF, XChaCha20-Poly1305, HMAC one-time codes. The only crate that calls crypto libraries |
| `crates/hexvault-storage` | Directory vault, streaming chunks, packages, integrity check |
| `crates/hexvault-core` | Notes, passwords, records, authenticator keys, search, second step |
| `crates/hexvault-web` | Local HTTP API and static server for the interface |
| `crates/hexvault-cli` | The `hexvault` binary |
| `web/` | Browser interface (Vite, React, TypeScript) |
| `docs/` | [On-disk format](docs/FORMAT.md), [install notes](docs/INSTALL.md), decision records |

## Development

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

cd web && npm test && npm run build
```

Tests use the key-derivation floor (19 MiB, t=2). It is the same Argon2id, not a bypass. See [CONTRIBUTING.md](CONTRIBUTING.md).

## FAQ

**Can I recover my vault if I forget the password?** No. That is the point. Keep the password somewhere safe.

**Does the browser see my key?** No. The key stays in the Rust process. The page receives only the data you open.

**Is the second step a second encryption key?** No. It protects the web login. See [Two-step verification](#two-step-verification).

**Can it check my passwords against known breaches?** No. The health check runs offline in memory and cannot know about breaches.

**Can I use it on another computer?** Export a package, move it, and import it there.

## License

[MIT](LICENSE) © 2026 HexVault contributors.
