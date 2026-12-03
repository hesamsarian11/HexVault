# Changelog

## 0.3.0

- Two-step verification for opening a vault in the browser: authenticator app code after the password, eight single-use recovery codes, replay protection, and a session limit after five wrong codes. It guards the web interface and API, not the encryption itself. See SECURITY.md.
- Authenticator keys in password entries. HexVault shows the live 6-digit code with a countdown (SHA-1, SHA-256, and SHA-512 keys, 6 to 8 digits). Paste a bare key or an `otpauth://` link.
- Authenticator page with every live code, password health check (weak, reused, old, no one-time code), favorites, recent items, folder and tag navigation, and a settings page (auto-lock, lock when the tab is hidden, clipboard clearing).
- Calmer interface: new logo, flat surfaces, one accent colour, more space. New items are created from a category, never from the Everything view.
- New API routes: `POST /api/session/verify`, `GET /api/two-factor`, `POST /api/two-factor/{begin,enable,disable}`, `GET /api/passwords/{id}/totp`.
- License changed to MIT.
- README in English, Chinese, and Spanish.

## 0.2.0

- New browser interface (Vite, React, TypeScript): unlock and create screens, all item types with create, edit, search and sort, drag-and-drop uploads with progress, image and text previews, password generator, package export and import, integrity check, vault rename, password change, light and dark themes, automatic lock with a countdown.
- `hexvault web --ui-dir <dir>` serves the built interface from the same process as the API. `HEXVAULT_UI_DIR` works as well.
- New API routes: `PUT /api/passwords/{id}`, `PUT /api/records/{id}`, `PATCH /api/objects/{id}`, `PATCH /api/vault`, `POST /api/session/password`.
- Core: `update_password`, `update_record`, `update_object_meta`.
- Repository restructured for GitHub: Rust workspace at the root, interface in `web/`, CI and release workflows.
- License changed to the Unlicense (public domain dedication).

## 0.1.0

First release: directory vaults, Argon2id and XChaCha20-Poly1305, files, notes, passwords, records, packages, CLI, and a local API.
