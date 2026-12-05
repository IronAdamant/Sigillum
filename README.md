# Sigillum

SHA-256 on everything. Sigillum canonicalises content, hashes it, and checks
later that it has not changed. One std-only Rust binary, zero crates, MIT: a
CLI and a stdio MCP server over the same core.

The hard part of "hash everything" is not SHA-256. It is that two machines
must turn the same content into the same bytes first, or the hashes differ
when nothing really changed. Sigillum owns that step: line endings, trailing
whitespace, the final newline and byte order marks are settled by a frozen,
versioned canonical form (`c1`, see [SPEC.md](SPEC.md)).

```sh
$ printf 'hello\r\n' | sigillum hash
c1:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03

$ sigillum hash notes.md plan.md
c1:...  notes.md
c1:...  plan.md

$ sigillum verify c1:5891b5b5...6be03 notes.md
MISMATCH  notes.md
  expected c1:5891b5b5...
  actual   c1:9f86d081...
$ echo $?
1
```

A stamp carries its scheme (`c1:` or `raw:`), so it can always be rechecked,
even after a future `c2` exists. `--raw` hashes bytes exactly (binary files,
or when every byte matters); `sigillum hash --raw f` gives the same digest as
`sha256sum f`.

## MCP

Run `sigillum-mcp` (or `sigillum mcp`). Tools: `sigillum_hash`,
`sigillum_verify`, `sigillum_canonicalise`. Hash and verify take a batch
(`items`). All three are read-only.

```json
{ "mcpServers": { "sigillum": { "command": "sigillum-mcp" } } }
```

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
