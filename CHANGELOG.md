# Changelog

## 0.4.0 (2026-12-13)

- Detached OpenSSH signature verification (zero external crates):
  `sigillum verify-sig --signers FILE --sig FILE [--namespace NS] [--principal ID] [--raw] [--json] FILE`
  and read-only MCP tool `sigillum_verify_sig` delegate to OS
  `ssh-keygen -Y find-principals` and `ssh-keygen -Y verify` over `sha256-c1`
  canonical bytes by default (or exact bytes with `--raw`). Fails closed on
  missing `ssh-keygen`, untrusted signers, wrong principal or namespace,
  tampered content or signatures, symlinks, and path traversal.
- MCP path containment and raw streaming: `sigillum_hash`, `sigillum_verify`,
  `sigillum_verify_sig`, and `sigillum_verify_manifest` (`root`) enforce
  working-folder containment (`manifest::normalise` + `no_links`) and refuse
  absolute paths, `..` traversal, and symbolic links; raw `sha256:` reads
  stream via `stream::raw_file`.
- Strict manifest verification: opt-in `--strict` on `sigillum verify --manifest`
  and `strict: true` on `sigillum_verify_manifest` walk `--root` (skipping
  `.git`, refusing symlinks) and fail closed when unlisted regular files exist.
- No change to the frozen core: `src/sigillum_core.rs` is byte-identical to
  0.2.0 and 0.3.0, and `conformance/core-stamps.txt` lists `0.4.0` with the
  same stamp.

## 0.3.0 (2026-12-06)

- Manifests, format 1 (SPEC.md section 9): `sigillum manifest [--raw]
  [--stamp] [--files-from FILE|-] PATH...` writes one `<stamp>  <path>` line
  per regular file, sorted by path; text files get `sha256-c1`, binary files
  `sha256`. `sigillum verify --manifest FILE [--root DIR]` checks every
  listed file (OK, MISMATCH, MISSING). MCP tools `sigillum_manifest` and
  `sigillum_verify_manifest`. 14 manifest vectors appended to
  `conformance/vectors.json` as a new `manifests` list, written by
  `conformance/generate.py`; the 30 existing cases are byte-identical.
- `sigillum ready [--json]`: the Mem-Harness readiness line (always ready).
- `sigillum embed-check [--json] FILE`: is a copied `sigillum_core.rs` the
  latest released core, an older one, or not a released core. A weekly
  workflow checks the copies in CoordinationHub, Libellus and Relatum and
  keeps one issue open while any is behind.
- `hash --raw` and `verify` against a `sha256:` stamp stream the file: a
  1 GB file now takes 2 MB of memory instead of 2 GB. Same stamps.
  `examples/bench.rs` and `docs/PERFORMANCE.md`.
- No change to the core, the schemes or any stamp: `src/sigillum_core.rs`
  has the same stamp as in 0.2.0, so embedded copies stay current.
- Docs: EMBEDDING.md (embed-check, the Windows CRLF lesson), WIRING.md
  (the follow-up round: per-repo gate, Rule 5 on unknown fields, the
  CoordinationHub `seals` CLI, Mem-Harness 0.9.0).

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
