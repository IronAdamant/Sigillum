# Changelog

## Unreleased (vNext — Ideas 1.1, 1.4, 1.12, Velum v0.3.6 & Combined Suite #2 / Meta-Review #2 Hardening)

- Meta-Review #2 hardening (`MR2-S-4`, `MR2-S-14`, `MR2-S-15`, `Velum v0.3.6`):
  - `MR2-S-4`: Resolved production externalized applied-unlocks anti-replay ledger strictly
    from trusted `guard::os_home_dir()` (removing caller env-var overrides
    `SIGILLUM_STATE_DIR` / `LOCALAPPDATA` / `XDG_STATE_HOME` / `HOME` / `USERPROFILE`
    in production binaries so env redirection cannot bypass replay checks).
  - `MR2-S-14` & `MR2-S-15`: Enforced per-component `symlink_metadata` + `is_symlink_or_reparse`
    checks *before* `fs::canonicalize` in `src/git_exec.rs`, switched all `.is_symlink()`
    checks in `manifest_path.rs`/`spec_lock.rs`/`allowlist.rs`/`guard.rs`/`manifest.rs`
    to `is_symlink_or_reparse`, and added main-worktree `extensions.worktreeConfig` support.
  - Verified embedded 8-file `src/velum/` subset (`stamp=3245656a...`) at `Velum v0.3.6` (`114` tests).
- Combined Suite #2 hardening (`C2-RT-5`, `C2-CB-1`, `C2-E2E-1`):
  - `C2-RT-5`: Mirrored and verified applied `spec-unlock-v2`/`v1` payload digests in
    a user-local externalized anti-replay ledger (`$SIGILLUM_STATE_DIR/applied-unlocks`
    or platform local data/state dir `%LOCALAPPDATA%\sigillum\applied-unlocks` /
    `~/.local/state/sigillum/applied-unlocks`, keyed by `sha256(repo_id)` and guarded
    against symlinks/NTFS reparse points) in addition to `.sigillum/applied-unlocks.jsonl`,
    blocking revert-and-replay even when the working-tree ledger is deleted or reverted.
  - `C2-CB-1`: Extracted any primitive top-level `"id"` from the buffered prefix of
    oversized (`>4 MiB`) MCP JSON-RPC requests and echoed it in the `-32600` error
    response (ignoring nested or non-primitive `"id"`s) so callers never hang waiting
    for an unmatched `id: null` error.
  - `C2-E2E-1`: Added pure-Rust `core.autocrlf` lookup in `src/git_exec.rs` checking
    local `.git/config` (and linked worktree `commondir`/`config.worktree`) first and
    falling back to trusted `<GitInstallDir>/etc/gitconfig` (Windows) or root-owned
    `/etc/gitconfig` (Unix), keeping clean CRLF checkouts clean while preserving
    `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=NUL`/`/dev/null`, and `-c core.fsmonitor=false`.
- Updated embedded `src/velum/` subset verbatim from Velum `v0.3.4` (`compact.rs`,
  `crypto.rs`, `health.rs`, `json.rs`, `json_parse.rs`, `root.rs`, `stamp.rs`),
  verified via `velum embed-check src/velum` and pinned in `tests/velum_copy.rs`.
- Added Idea 1.1 Spec-Lock Manifest Mode (`sigillum spec-lock init|verify|apply-unlock`):
  manages `<repo>/.sigillum/spec-lock.manifest` (+ optional `.sig`), `sha256-c1`
  hashes, symlink/path-escape refusal, replay-proof `spec-unlock-v1` payloads
  verified under `-n sigillum-spec-lock` against `<os-home>/.config/sigillum/allowed_signers`,
  interactive TTY + agent-session env refusal on `init` & `apply-unlock`, and
  strictly read-only MCP tool `sigillum_verify_spec_lock`.
- Added Idea 1.4 signed hash-bound allowlist verification (`sigillum verify-allowlist`
  and read-only MCP `sigillum_verify_allowlist`): hardcoded `.sigillum/allowlist.json`
  (+ `.sig` strictly under `-n sigillum-allowlist`), zero-entry fast path, zero
  `--allowlist` override, strict schema rejecting unknown fields (`approvedBy`),
  and live disk `lineSha256` (`sha256-c1`) verification.
- Added Idea 1.12 `sigillum verify-bundle-parity` CLI helper comparing
  `git ls-tree -r -z HEAD -- <bundle>/` SHA-256 digests against an installed
  directory (reporting mismatches, missing files, and extra files).
- Adopted the 4 Shared Standalone Conventions: optional per-call `project_root`
  (hard-refusing `$HOME` and filesystem roots unless `allow_home_root: true`),
  compact-by-default MCP/JSON outputs (`<= 2 KB`, opt-in `verbose: true`), and
  5-state `health` (`READY` / `ERROR`) in `sigillum ready --json`.

## 0.5.0 (2026-12-18)

- MCP path containment on Windows: a path segment holding `:` (a drive such
  as `x/D:/...`, which replaced the whole path when joined, or an alternate
  data stream such as `a.txt:s`), a segment ending in `.` or a space, and a
  bare device name (`NUL`, `CON`, `COM1`...) are refused in every path an
  MCP tool takes (`path`, `paths`, `root`, `sig`, `signers`, items) and on
  manifest lines. A field report showed `sigillum_hash` returning the stamp
  of a file on another drive, and `sigillum_verify_manifest` taking the same
  form as `root`. The CLI is unchanged (its paths are the caller's own).
- Refused paths now say what to do: "pass a path relative to the root
  <folder>", naming the folder, in place of "manifest paths are relative to
  the root".
- A delivery is one call: `sigillum verify --manifest` and
  `sigillum_verify_manifest` also read `sha256sum` output (`<64 hex>  <path>`
  and `<64 hex> *<path>` lines, escaped names, `./` paths) as `sha256:`
  stamps of the exact bytes, so a `SHA256SUMS` file checks as it is. The
  tool's description now leads with that moment. Stamps and schemes are
  unchanged.
- `--strict` no longer reports the manifest file itself as `UNLISTED` when it
  lies under the root (the README's own example failed).
- `verify-sig`: a file `ssh-keygen` could not open is now an error, "could
  not read <file>" (exit 2), not "signer not trusted" (exit 1). On Windows a
  `\\?\C:\...` path is passed to `ssh-keygen` in its plain form, so Git for
  Windows' `ssh-keygen` verifies it as `System32\OpenSSH`'s does (a valid
  signature was reported as untrusted).
- Docs and `sigillum help` show the commands that sign a file, for c1
  (`sigillum canon FILE | ssh-keygen -Y sign ...`, CRLF files included) and
  for `--raw`.
- Release builds carry no debug info: `[profile.release]` sets
  `debug = false` and `strip = "debuginfo"`. A build with
  `CARGO_PROFILE_RELEASE_DEBUG=true` was 10.7 MB (12 debug sections) and is
  now 1.5 MB (none). The AGENTS.md advice to build with debug info is gone.
- New: "were these contents moved byte for byte?" is one call.
  `sigillum compare [--raw] [--lines-a N-M] [--lines-b N-M] [--json] A B`
  and MCP `sigillum_compare {a, b, a_lines?, b_lines?, raw?}` stamp two
  files, or a range of lines in each, and answer same or not with both
  stamps and, when they differ, the first line in each file and the column
  where they part. A field report did this by hand with `cmp`.
- Embedded Velum's `crypto.rs` and `stamp.rs` verbatim under `src/velum/`
  in place of `src/sigillum_core.rs` (`tests/velum_copy.rs` pins both file
  hashes; `conformance/vectors.json` stays the reference test suite).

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
