# Sigillum

Canonicalise, SHA-256 and verify content. One std-only Rust crate: the
`sigillum` CLI and the `sigillum-mcp` stdio server (`sigillum mcp` is the same
program). `SPEC.md` is the authority for the canonical forms and stamps.

## Rules

- `[dependencies]`, `[dev-dependencies]` and `[build-dependencies]` stay empty;
  `tests/zero_deps.rs` checks it. Do not add a crate.
- A released canonical form never changes. A new rule is a new scheme (`c2`)
  added beside the old ones, with its own cases in `conformance/vectors.json`.
  Never edit an existing case's `canonical` or `stamp`.
- Reference digests for new vectors come from an independent SHA-256
  (`shasum -a 256`, Python `hashlib`), not from this crate.
- Invalid UTF-8 under c1 is an error, never a lossy conversion. An unknown
  scheme is an error, never a mismatch.
- The core is stateless: no registry, no files written. The ID to stamp
  registry belongs to CoordinationHub, not here.
- Unknown arguments are errors. New MCP tools go in the `tools::TOOLS` table.
- No TODO or FIXME markers in `src/`.
- Docs use Australian spelling and plain ASCII: no em-dashes.

## Commands

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

## Layout

- `src/sha256.rs` SHA-256. `src/canon.rs` the canonical forms (`Scheme`).
- `src/lib.rs` `Stamp`, `hash`, `verify`.
- `src/tools.rs` the MCP tool table. `src/mcp.rs` the server.
  `src/json.rs` bounded JSON (shared with Libellus).
- `src/cli.rs` the command line.
- `conformance/vectors.json` the language-neutral test vectors.
