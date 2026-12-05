# Sigillum

Canonicalise, SHA-256 and verify content. One std-only Rust crate: the
`sigillum` CLI and the `sigillum-mcp` stdio server (`sigillum mcp` is the same
program). `SPEC.md` is the authority for the canonical forms and stamps.

## Rules

- `[dependencies]`, `[dev-dependencies]` and `[build-dependencies]` stay empty;
  `tests/zero_deps.rs` checks it. Do not add a crate.
- Schemes `sha256-c1` and `sha256` are frozen. A new rule is a new scheme
  (`sha256-c2`) added beside the old ones. Never change what an existing
  scheme produces.
- `conformance/vectors.json` is append-only and is written by
  `conformance/generate.py` (independent Python, `hashlib`), never by this
  crate. Add new cases at the end of its lists.
- Read SPEC.md section 1 before proposing a normalisation: only differences
  tools introduce constantly *and* that carry no meaning may be merged.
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

- `src/sigillum_core.rs` the whole core: SHA-256, the canonical forms
  (`Scheme`), `Stamp`, `hash`, `verify`. Self-contained (std only, no
  `crate::`): other crates copy it verbatim (`docs/EMBEDDING.md`). Any change
  to it needs a new line in `conformance/core-stamps.txt` (`tests/core_file.rs`).
- `src/lib.rs` re-exports the core.
- `src/tools.rs` the MCP tool table. `src/mcp.rs` the server.
  `src/json.rs` bounded JSON (shared with Libellus).
- `src/cli.rs` the command line.
- `conformance/vectors.json` the test vectors; `conformance/generate.py`
  the independent implementation that writes them.
- `docs/WIRING.md` the Mem-Harness wiring design. `docs/EMBEDDING.md`.
- `npm/` the launcher and platform packages. `server.json` the MCP Registry entry.
