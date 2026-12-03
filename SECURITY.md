# Security

HexVault encrypts data at rest on a machine you control. It is a serious attempt at that job. It is not a guarantee, and it is not a defense against an attacker who already runs code as you.

## Threat model

**In scope**

- Someone who can read the vault directory or a package file, but does not have the password and cannot change the running program.
- Bit flips, truncated files, swapped chunks, and edited catalogs.
- A crafted header that tries to make Argon2id use too little or too much memory.
- A package whose password is not the vault password. Those keys are independent.
- Accidental logging of secrets by HexVault itself. Passwords are not command-line arguments and request bodies are not logged.

**Out of scope**

- Malware, a debugger, or another process running as the same user while the vault is unlocked.
- A stolen unlocked session token from a browser profile.
- Physical access to an unlocked machine.
- The operating system’s swap, crash dumps, and firmware.
- A person who watches you type the password.
- Recovering data after you forget the password. There is no backdoor.
- Proving that a deleted object is gone from an SSD, a copy-on-write snapshot, or a backup.
- Detecting that the entire vault directory was replaced by an older copy.
- Anonymous transfer. A package is a password-protected file. Anyone who sees it learns its size and the public header. Anyone who can intercept it can keep a copy.

## Construction

- Password to key-encryption key: Argon2id (RFC 9106), salt stored in the public header. Floor 19 MiB, t=2, p=1. Default for new vaults 64 MiB, t=3, p=1. Ceiling 1 GiB, t=10, p=16. Parameters are checked again when a file is opened.
- A random 256-bit vault master key (VMK) is sealed under that key-encryption key.
- HKDF-SHA256 derives separate catalog and key-wrapping keys from the VMK. Per-object data keys are random and wrapped. They are not derived from the password directly.
- Catalog, chunks, and wrapped keys use XChaCha20-Poly1305. Each blob starts with a version byte and a random 192-bit nonce. Associated data binds the blob to its role (vault id, object id, chunk index, or key purpose). A blob cannot be moved to another object and still verify.
- Plaintext SHA-256 is stored inside the sealed catalog. `doctor --verify` decrypts and checks it. The hash is not a second authentication mechanism. The AEAD tag is.
- Secrets are held in `zeroize` buffers where the code controls the copy. That does not wipe the kernel, the clipboard, or the browser.

Primitives come from RustCrypto (`argon2`, `chacha20poly1305`, `hkdf`, `sha2`). HexVault does not implement its own cipher.

## The web API

`hexvault web` binds to loopback unless `--allow-remote` is set. Every client that can open the socket is trusted to present a password and, after unlock, to use the session token.

The token is 32 random bytes, sent as `Authorization: Bearer`. It is not a cookie, so a random website cannot attach it. It lives in `sessionStorage` in the bundled interface and expires (default 15 minutes of idle time). The interface keeps the session alive while you work and locks itself when the countdown ends.

The interface is served with a content security policy that allows only its own scripts and no external requests.

HTML and SVG are not rendered inline. Other previews are served with `nosniff` and, for the preview route, a sandbox CSP. That reduces one class of mistake. It does not make the browser a safe place for secrets.

## Two-step verification

A vault can ask for a one-time code from an authenticator app (RFC 6238, HMAC-SHA1, 6 digits, 30 seconds) after the password.

What it does:

- The authenticator key and eight single-use recovery codes are stored in a reserved note inside the encrypted catalog. Recovery codes are kept only as SHA-256 hashes.
- A session opened with the password alone is refused by every data route until the code is verified. Five wrong codes end the session.
- A code that was already accepted for a vault cannot be used again, so a captured code cannot be replayed.
- Importing a package never brings in someone else's second-step settings.

What it does not do:

- It is **not** a second encryption key. The vault is still sealed by the password alone. Someone who copies the vault folder and learns the password can open it with another program, because that program never asks for a code.
- It does not protect against malware on your machine or a stolen unlocked session.
- The command line does not ask for a code.

If you need a second factor that changes the encryption itself, use a long passphrase and keep the vault on an encrypted disk. A key-file factor is a possible future addition.

Authenticator keys you store inside a password entry live in that entry's sealed payload and follow the same rules as the password.

## Reporting

There is no bug bounty and no private disclosure service in this tree. If you publish the repository, open a private security advisory in GitHub when you have one, or mail the maintainer you list. Until then, treat issues as public.

Please include the version (`hexvault --version`), what you expected, and what the program did. Do not include vault contents, passwords, or session tokens.

## Known limitations

These are also printed by `hexvault security status` and by the web status route:

- Encryption does not hide vault size, chunk counts, or KDF parameters.
- A forgotten password cannot be recovered.
- An unlocked vault is exposed to malware running as the same user.
- `zeroize` clears HexVault’s own copies. It does not wipe swap, crash dumps, or the browser.
- Deletion drops the wrapped data key. Overwrite, when requested, is best-effort.
- Replacing the whole directory with an older copy is not detectable.
- A package is protected by a password. It is not anonymous and not impossible to intercept.
- The web UI is not a trust boundary. The local API enforces every check.
