# Sigillum

SHA-256 on everything. Sigillum canonicalises content, hashes it, and checks
later that it has not changed. One std-only Rust binary, zero crates, MIT: a
CLI and a stdio MCP server over the same core.

The hard part of "hash everything" is not SHA-256. It is that two machines
must turn the same content into the same bytes first, or the hashes differ
when nothing really changed. Sigillum owns that step: line endings, trailing
spaces and tabs, the final newline and byte order marks are settled by a
frozen, versioned canonical form (c1, see [SPEC.md](SPEC.md)).

```sh
$ sigillum hash plan.md
sha256-c1:4b2be311a57a15c9aafd09c3777ce8061fa8db0f6b04118f0bc064ca40205b10  plan.md

# Saved on Windows with CRLF and trailing spaces: same content, same stamp.
$ sigillum verify sha256-c1:4b2be311...05b10 plan.md
OK  plan.md

# Someone changed "Ship v2." to "Ship v1.":
$ sigillum verify sha256-c1:4b2be311...05b10 plan.md
MISMATCH  plan.md
  expected sha256-c1:4b2be311a57a15c9aafd09c3777ce8061fa8db0f6b04118f0bc064ca40205b10
  actual   sha256-c1:8e15cac5d9719962ffb454c722010d804a70dcc86fa9a233d52904ec83229bf3
$ echo $?
1
```

(Stamps are shortened with `...` here for reading; pass the whole stamp.)

A stamp names its scheme, so it can always be rechecked:

- `sha256-c1:<hex>` text, canonicalised (the default).
- `sha256:<hex>` exact bytes (`--raw`): the same digest as `sha256sum` and
  the same meaning as an OCI digest, for binary files or when every byte
  matters.

## Manifests

A manifest stamps many files at once, one `sha256sum`-style line each,
sorted, with one stamp for the whole set:

```sh
$ sigillum manifest docs src/lib.rs
sha256-c1:...  docs/EMBEDDING.md
sha256-c1:...  docs/PERFORMANCE.md
sha256-c1:...  docs/WIRING.md
sha256-c1:...  src/lib.rs
$ sigillum manifest docs src/lib.rs > delivered.txt
$ sigillum manifest --stamp docs src/lib.rs
sha256-c1:...
$ sigillum verify --manifest delivered.txt
OK  docs/EMBEDDING.md
OK  docs/PERFORMANCE.md
OK  docs/WIRING.md
OK  src/lib.rs
```

Text files get `sha256-c1`, binary files `sha256` (`--raw`: `sha256` for
all). Directories are walked, skipping `.git`; symbolic links are refused, so
list files explicitly when a tree has them (`git ls-files -z | sigillum
manifest --files-from -`). `verify --manifest` prints `OK`, `MISMATCH` or
`MISSING` per file and exits 1 on any failure; add `--strict` to also fail
(`UNLISTED`, exit 1) when extra regular files exist under `--root`. The format
is SPEC.md section 9, with its own conformance vectors.

## Detached signatures

Verify detached OpenSSH signatures without adding Rust crypto crates:

```sh
$ sigillum verify-sig --signers allowed_signers --sig policy.yaml.sig policy.yaml
OK  policy.yaml  (human-reviewer, sigillum, sha256-c1:...)
```

`verify-sig` delegates to `ssh-keygen -Y find-principals` and
`ssh-keygen -Y verify` over `sha256-c1` canonical bytes by default (or exact
bytes with `--raw`). Pass `--namespace` (default `sigillum`), `--principal`,
or `--json` for structured output. Fails closed on missing `ssh-keygen`,
untrusted signers, tampered files or signatures, wrong namespaces, symlinks,
and `..` traversal.

A stamp proves content has not changed since it was stamped. It does not
prove who stamped it, so keep expected stamps somewhere the content's
editor cannot also rewrite.

## Install

Release binaries for Linux, macOS and Windows (x64 and arm64) are on the
[releases page](https://github.com/IronAdamant/Sigillum/releases), with
`SHA256SUMS`. Or build from source:

```sh
cargo install --locked --git https://github.com/IronAdamant/Sigillum
```

## MCP

Run `sigillum-mcp` (or `sigillum mcp`). Tools: `sigillum_hash`,
`sigillum_verify`, `sigillum_canonicalise`, `sigillum_manifest`,
`sigillum_verify_manifest` and `sigillum_verify_sig`. Hash and verify take a
batch (`items`), confine `path` arguments to the working folder (refusing
absolute paths, `..` and symlinks), and stream raw files. All six are
read-only.

```json
{ "mcpServers": { "sigillum": { "command": "sigillum-mcp" } } }
```

In Antigravity (AGY): `agy mcp add sigillum -- sigillum-mcp`.

## Embedding

Std-only crates that take no dependencies copy one file,
`src/sigillum_core.rs`, and test the copy: see
[docs/EMBEDDING.md](docs/EMBEDDING.md). `sigillum embed-check
src/sigillum_core.rs` says whether a copy is the latest released core
(`current (0.4.0)`), an older one, or not a released core at all.

## Other implementations

`conformance/vectors.json` holds the test vectors, and
`conformance/generate.py` is an independent Python implementation of c1 that
writes them. An implementation that passes every vector matches Sigillum.

## Build

```sh
cargo build --release --locked
cargo test --locked
cargo run --release --example bench
```

Throughput and memory: [docs/PERFORMANCE.md](docs/PERFORMANCE.md). About
200 MB/s; `--raw` streams, so it hashes a file of any size in a few MB.

## Inside Mem-Harness

Standalone, Sigillum is stateless. In Mem-Harness it is the integrity
primitive: Libellus stamps each note, Relatum carries a note's ID and
expected stamp on handoff, and CoordinationHub owns the ID to current-stamp
registry and the plan state, so an agent working from a stale copy is
stopped by a mismatch before it acts. Mem-Harness also runs Sigillum as a
backend, so agents can hash, verify and build manifests; `sigillum ready
--json` answers its readiness check (always ready: there is no store).

## Licence

MIT.
