# Changelog

## 0.2.0 (2026-12-06)

- The whole core (SHA-256, canonical forms, stamps) is now one self-contained
  file, `src/sigillum_core.rs`, made to be copied into other std-only crates.
  `docs/EMBEDDING.md` says how; `conformance/core-stamps.txt` lists each
  release's core stamp so a copy can prove it is unedited.
- No change to the spec, stamps or output: every 0.1.0 stamp verifies the same.
- `docs/WIRING.md`: the Mem-Harness wiring design (registry, plan state, gate).
- Releases also list the server in the MCP Registry. CI uses actions/checkout@v5.

## 0.1.0 (2026-12-06)

- First release. Schemes `sha256-c1` (canonical text) and `sha256` (exact
  bytes) are frozen from here: SPEC.md version 1.
- Stamps (`<scheme>:<hex>`); `hash`, `verify` and `canon` commands; the
  `sigillum_hash`, `sigillum_verify` and `sigillum_canonicalise` MCP tools.
- 30 conformance vectors, written by an independent Python implementation.
