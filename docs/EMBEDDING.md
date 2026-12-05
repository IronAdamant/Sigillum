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
`src/sigillum_core.rs`. It is append-only. A release that does not change
the core repeats the previous stamp (0.2.0 and 0.3.0 share one).

## Is my copy current? `sigillum embed-check`

The test above proves a copy is *a* released core. `sigillum embed-check`
also says whether it is the *latest* one, from the list compiled into the
sigillum binary:

```sh
$ sigillum embed-check src/sigillum_core.rs
current (0.3.0)
```

| exit | output | meaning |
|---|---|---|
| 0 | `current (<version>)` | the latest released core; `<version>` is the newest release this binary knows |
| 1 | `behind: released in <v>, latest core is <v2>` | an older released core: update from a newer tag |
| 2 | `not a released Sigillum core: <stamp>` | edited, or not a core at all (or an error) |

`--json` prints one line: `file`, `stamp`, `status` (`current`, `behind` or
`unreleased`), `released_in`, `latest_core` and `checked_against`.

A consumer can run it in its own CI with no install step, through the npm
launcher (it fetches the latest release):

```yaml
- uses: actions/setup-node@v4
  with:
    node-version: "22"
- run: npx -y @iron_adamant/sigillum embed-check src/sigillum_core.rs
```

That fails the job when a newer core is released, which is the point: the
copy is updated on purpose, not found stale months later. A repo that would
rather not fail on a new release can run it with `|| true` and read the
output, or rely on the weekly check below.

### The weekly check in Sigillum

`.github/workflows/embedded-copies.yml` runs every Monday (and on demand).
It builds sigillum, fetches `src/sigillum_core.rs` from the `main` branch of
CoordinationHub, Libellus and Relatum with `gh api`, and runs `embed-check`
on each. When any copy is behind, not a released core, or cannot be fetched,
it opens (or updates) one issue in Sigillum, "Embedded core copies behind",
listing them. When every copy is current it closes that issue. It reads the
other repos only (`contents: read`) and writes issues only in Sigillum
(`issues: write`). A new consumer is added to `REPOS` in that file.

## Windows: compare stamps, not bytes

Windows CI checks a repo out with CRLF line endings when `core.autocrlf` is
on, and tools on Windows may write CRLF. So a test in a consumer repo must
never compare the raw bytes of text the repo writes or checks in (a note, a
golden file, a copied doc) with an expected byte string: it passes on Linux
and macOS and fails on Windows for no real change. Compare c1 stamps
(`hash(bytes, Scheme::C1)`), or compare the text with line endings
normalised. Byte comparison is right only for content that must be exact
(`Scheme::Raw`), and then the file should be marked `-text` in
`.gitattributes`.

The copy check above already works this way: it compares c1 stamps, so a
CRLF checkout of an unedited `src/sigillum_core.rs` still passes, and so does
`embed-check`.
