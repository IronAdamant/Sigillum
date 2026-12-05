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
`sigillum_verify`, `sigillum_canonicalise`. Hash and verify take a batch
(`items`). All three are read-only.

```json
{ "mcpServers": { "sigillum": { "command": "sigillum-mcp" } } }
```

## Embedding

Std-only crates that take no dependencies copy one file,
`src/sigillum_core.rs`, and test the copy: see
[docs/EMBEDDING.md](docs/EMBEDDING.md).

## Other implementations

`conformance/vectors.json` holds the test vectors, and
`conformance/generate.py` is an independent Python implementation of c1 that
writes them. An implementation that passes every vector matches Sigillum.

## Build

```sh
cargo build --release --locked
cargo test --locked
```

## Inside Mem-Harness

Standalone, Sigillum is stateless. In Mem-Harness it is the integrity
primitive: Libellus stamps each note, Relatum carries a note's ID and
expected stamp on handoff, and CoordinationHub owns the ID to current-stamp
registry and the plan state, so an agent working from a stale copy is
stopped by a mismatch before it acts.

## Licence

MIT.
