# Vault format 1

Format version 1. A reader must refuse a higher `min_reader`.

Nothing in `HEADER` is secret. Names, tags, and plaintext live only inside sealed blobs.

## Directory vault

```text
name.hvault/
  HEADER
  STATE
  LOCK
  chunks/<object id hex>/<content generation>/<index>.bin
```

`HEADER` is the 8-byte magic `HVLTDIR1` followed by JSON:

- `format_version`, `min_reader` (both 1)
- `vault_id` (32 lowercase hex characters, random, not secret)
- `chunk_size` (64 KiB through 4 MiB)
- `kdf`: `alg` `argon2id`, `version` `19`, memory, time, lanes, salt
- `slots`: one slot in 0.1, `kind` `password`, `wrapped_vmk_b64`

The wrapped VMK is a versioned XChaCha20-Poly1305 blob. Associated data covers the vault id, format, chunk size, KDF parameters, salt, and slot id.

`STATE` is the sealed catalog. The catalog JSON holds the label, a generation counter, and each object’s name, kind, folder, tags, non-secret fields, timestamps, chunk count, content generation, wrapped data key, and plaintext SHA-256. Password secrets are not fields.

Chunk files are sealed with associated data that includes the vault id, object id, and chunk index. Default chunk size is 1 MiB. At most 1,048,576 chunks per object.

`LOCK` is an advisory exclusive lock (`flock`) held while a process has the vault open. It is not a security boundary between users.

A crash during import can leave chunk directories that the catalog does not name. The catalog stays at the last commit. `doctor` lists those leftovers.

## Package

A package is one file. Magic `HVAULT1\0`, then little-endian `version u16`, `flags u16` (must be 0), `header_len u32`, and the same public header JSON. The package has its own vault id, salt, and VMK. It does not reuse the source vault’s keys.

Then, for each object:

```text
OBJH | object id (16) | dek_len u32 | wrapped data key
CHNK | object id (16) | index u32 | sealed_len u32 | sealed chunk
```

Then `CATL`, `catalog_len u64`, the sealed catalog, and `END!`.

Import checks version, flags, lengths, chunk indexes, and the plaintext hash before the catalog is updated. A failed import leaves the destination catalog unchanged.

## Object kinds

`file`, `note`, `password`, `record`.

Notes are UTF-8. Passwords and records are small JSON payloads inside the same chunked object container. Search covers names, folders, tags, and non-sensitive fields only.
