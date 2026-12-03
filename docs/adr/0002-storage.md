# ADR 0002 — Storage

## Status

Accepted for 0.1.

## Decision

The live vault is a directory, not one growing file. The public header, the sealed catalog, and the chunks are separate. Import writes chunks first and commits the catalog last, so an interrupted import does not publish a half-written object.

Chunks are 1 MiB by default. Callers stream. The process does not require the whole file in memory. There is no small product cap such as 3 MB. The hard ceiling is `chunk_size × 1,048,576` so a hostile catalog cannot request an unbounded number of chunks.

A package is a new encryption under a new master key, streamed to a single file, for copy and backup. It is not a sync protocol and not an anonymous channel.

Deletion removes the wrapped data key from the catalog first. An optional overwrite of the chunk files is best-effort and is documented as such.

## Consequences

Replacing the whole directory with an older copy is outside what the catalog generation can detect. Doctor reports missing chunks, hash mismatches, and orphan directories. It does not prove the absence of a snapshot.
