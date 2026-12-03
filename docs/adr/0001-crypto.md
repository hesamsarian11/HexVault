# ADR 0001 — Cryptography

## Status

Accepted for 0.1.

## Decision

One crate, `hexvault-crypto`, calls cryptographic libraries. Everywhere else asks that crate for Argon2id, HKDF-SHA256, XChaCha20-Poly1305, or random bytes.

Reviewed RustCrypto implementations only. No custom cipher or KDF.

Argon2id parameters are stored with the vault and checked on every load against a floor and a ceiling. The floor stops a downgrade. The ceiling stops a hostile file from allocating a huge amount of RAM. The default (64 MiB, t=3, p=1) is a moderate interactive cost, not a claim of a particular security level.

Each sealed blob carries a version byte inside the associated data, plus a caller-supplied context so ciphertext cannot be swapped across purposes.

Keys are `zeroize` buffers and are not printed. `Debug` on key types is redacted.

## Consequences

A forgotten password cannot be recovered. Adding a recovery key later is a format change, not a silent feature.

Tests may use the published floor. They must not use a second, weaker algorithm.
