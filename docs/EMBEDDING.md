# Embedding Sigillum's core

A std-only crate that cannot take dependencies can still use Sigillum: copy
one file. This is how the Mem-Harness tools (CoordinationHub, Libellus,
Relatum) use it.

## Copy

Copy `src/sigillum_core.rs` from a Sigillum release tag, unchanged, to
`src/sigillum_core.rs` in your crate, and declare it:

```rust
mod sigillum_core;
use sigillum_core::{hash, verify, Scheme, Stamp};
```

It uses nothing outside `std`. Do not edit the copy, not even its comments: an
edit changes its stamp and fails the test below. To update, copy the file from
a newer tag.

## API

- `hash(bytes, Scheme::C1) -> Result<Stamp, CanonError>`: the stamp of text.
  `Scheme::Raw` for exact bytes. `stamp.to_string()` is `sha256-c1:<64 hex>`.
- `Stamp::parse(text) -> Result<Stamp, StampError>`: read a stored stamp. An
  unknown scheme is an error, never a mismatch.
- `verify(bytes, &stamp) -> Result<Verdict, CanonError>`: `matches`, and the
  `actual` stamp to report on a mismatch.
- `canonicalise(bytes, scheme)`: the exact bytes that are hashed.
- `sha256::{digest, hex, Sha256}`: plain SHA-256, if you need it.

Store stamps whole (`sha256-c1:...`), never bare hex. See SPEC.md.

## Test the copy

Copy `conformance/vectors.json` and `conformance/core-stamps.txt` too (to
`tests/sigillum/` for example), and add this test. It fails if the copy was
edited or if it does not match the spec.

```rust
// tests/sigillum_copy.rs
#[path = "../src/sigillum_core.rs"]
mod sigillum_core;
use sigillum_core::{hash, Scheme};

#[test]
fn copy_is_a_released_sigillum_core() {
    let core = include_str!("../src/sigillum_core.rs");
    let stamp = hash(core.as_bytes(), Scheme::C1).unwrap().to_string();
    let listed = include_str!("sigillum/core-stamps.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .any(|l| l.split_whitespace().nth(1) == Some(stamp.as_str()));
    assert!(listed, "src/sigillum_core.rs is not a released copy: {stamp}");
}
```

Also run the vectors in `tests/sigillum/vectors.json` against the copy, the
way Sigillum's own `tests/vectors.rs` does (each case: `canonicalise` equals
`canonical`, `hash` equals `stamp`, or the case's `error`). Your crate's JSON
reader is enough to parse it.

## Released core stamps

`conformance/core-stamps.txt` lists, per release, the stamp of
`src/sigillum_core.rs`. It is append-only.
