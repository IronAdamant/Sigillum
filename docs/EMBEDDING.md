# Embedding the hashing and stamping core

A std-only crate that cannot take external dependencies embeds Velum's
`crypto.rs` and `stamp.rs` subset verbatim under `src/velum/`. Sigillum itself
and its sibling tools (CoordinationHub, Libellus, Relatum, Adsertio) all use
this shared subset, tested against Sigillum's `conformance/vectors.json`.

## Copy

Copy `src/velum_core/crypto.rs` and `src/velum_core/stamp.rs` unchanged from a
Velum release into `src/velum/` in your crate, and add a minimal
`src/velum/mod.rs`:

```rust
#![allow(dead_code)]

pub mod crypto;
pub mod stamp;
```

Declare `pub mod velum;` in `src/lib.rs` and import from `velum::stamp`:

```rust
use crate::velum::stamp::{canonicalise, hash, sha256, verify, Scheme, Stamp};
```

Neither file uses anything outside `std` and `super::crypto`. Do not edit the
copied files, not even comments or formatting: an edit changes the file hash
and fails `velum embed-check` and `tests/velum_copy.rs`. To update, re-copy
from a newer Velum release and update your pinned hashes.

## API

- `hash(bytes, Scheme::C1) -> Result<Stamp, CanonError>`: the stamp of text.
  `Scheme::Raw` for exact bytes. `stamp.to_string()` is `sha256-c1:<64 hex>`.
- `Stamp::parse(text) -> Result<Stamp, StampError>`: read a stored stamp. An
  unknown scheme is an error, never a mismatch.
- `verify(bytes, &stamp) -> Result<Verdict, CanonError>`: `matches`, and the
  `actual` stamp to report on a mismatch.
- `canonicalise(bytes, scheme)`: the exact bytes that are hashed.
- `sha256::{digest, hex, Sha256}`: plain SHA-256, if you need it.

Store stamps whole (`sha256-c1:...`), never bare hex. See `SPEC.md`.

## Verify the copy

1. Run `velum embed-check src/velum` (exits `0` when every copied file matches
   a recorded Velum release and `mod.rs` is clean).
2. Keep `tests/velum_copy.rs` pinning the LF-normalised SHA-256 hash of each
   copied file from Velum's `conformance/core-stamps.txt` so `cargo test` fails
   immediately on drift.
3. Run `conformance/vectors.json` against `velum::stamp` (as Sigillum's
   `tests/vectors.rs` does) to confirm byte-for-byte conformance with `SPEC.md`.

## Legacy `sigillum_core.rs` copies (`sigillum embed-check`)

Releases `0.1.0` through `0.4.0` shipped a single-file `src/sigillum_core.rs`
whose stamps are recorded in `conformance/core-stamps.txt`. `sigillum
embed-check FILE` checks any remaining legacy `sigillum_core.rs` file against
that append-only ledger:

| exit | output | meaning |
|---|---|---|
| 0 | `current (<version>)` | the latest released legacy core |
| 1 | `behind: released in <v>, latest core is <v2>` | an older released legacy core |
| 2 | `not a released Sigillum core: <stamp>` | edited, or not a legacy core (or an error) |

`--json` prints one line: `file`, `stamp`, `status` (`current`, `behind` or
`unreleased`), `released_in`, `latest_core` and `checked_against`.

## Windows: compare stamps, not bytes

Windows CI checks a repo out with CRLF line endings when `core.autocrlf` is
on, and tools on Windows may write CRLF. So a test in a consumer repo must
never compare the raw bytes of text the repo writes or checks in with an
expected byte string: it passes on Linux and macOS and fails on Windows for no
real change. Compare c1 stamps (`hash(bytes, Scheme::C1)`), or normalise CRLF
to LF before hashing. Byte comparison is right only for content that must be
exact (`Scheme::Raw`), and then the file should be marked `-text` in
`.gitattributes`.
