# Sigillum - Agent Guide

Single-file reference for AI coding agents working in or integrating with `Sigillum` (`v0.4.0`).

## Purpose & Suite Role

Sigillum is the **stateless integrity primitive** of the IronAdamant suite (Mem-Harness): canonicalising content, computing and verifying SHA-256 stamps, stamping/verifying file manifests, and verifying detached OpenSSH signatures.

- **Single-owner boundary:** Sigillum owns canonical form `c1`, raw `sha256` hashing, manifest format 1, and detached OpenSSH verification (`verify-sig`).
- **What Sigillum does NOT own:** ID-to-stamp registries, file locks, plan state, or note storage. Those belong to CoordinationHub, Relatum, and Libellus. Sigillum never writes state files or creates stores.
- **Authority documents:** `SPEC.md` is the normative authority for canonical forms, stamps, and manifest format 1. `docs/WIRING.md` covers Mem-Harness wiring. `docs/EMBEDDING.md` covers embedding the Velum `crypto.rs` + `stamp.rs` subset (`src/velum/`) and checking historical `sigillum_core.rs` copies.

## Architecture & Module Map

- `src/velum/` (`mod.rs`, `compact.rs`, `crypto.rs`, `health.rs`, `json.rs`, `json_parse.rs`, `root.rs`, `stamp.rs`) - **Embedded Velum v0.3.4 subset** (std-only, zero `crate::` imports). Copied verbatim from Velum and verified by `velum embed-check src/velum`.
- `src/guard.rs` - Per-call `project_root` & `$HOME`/root refusal (`velum::root`), OS account `allowed_signers` lookup, interactive TTY + agent-env refusal gate, and `velum::compact` JSON shaping.
- `src/spec_lock.rs` & `src/spec_lock_unlock.rs` - Idea 1.1 `spec-lock` manifest parser/initializer/verifier (`sigillum_verify_spec_lock`) and replay-proof `spec-unlock-v1` CLI `apply-unlock` under `-n sigillum-spec-lock`.
- `src/allowlist.rs` - Idea 1.4 `verify-allowlist` (`sigillum_verify_allowlist`) for hardcoded `.sigillum/allowlist.json` (+ `.sig` under `-n sigillum-allowlist`), zero-entry fast path, strict schema rejecting `approvedBy`, and live `lineSha256` check.
- `src/bundle_parity.rs` - Idea 1.12 `verify-bundle-parity` comparing `git ls-tree -r -z HEAD -- <bundle>/` SHA-256 hashes against an installed directory.
- `src/lib.rs` - Public library entry; re-exports `velum::stamp::*` and exposes crate modules.
- `src/main.rs` - `sigillum` CLI binary entrypoint.
- `src/bin/sigillum_mcp.rs` - `sigillum-mcp` stdio MCP server binary entrypoint.
- `src/cli.rs` - CLI dispatch (`hash`, `verify`, `verify-sig`, `manifest`, `embed-check`, `ready`, `canon`, `mcp`, `help`, `--version`) and exit code mapping (`0`/`1`/`2`).
- `src/commands.rs` - CLI implementations for `manifest`, `verify --manifest`, `verify-sig`, `embed-check`, `ready`.
- `src/manifest.rs` & `src/manifest_path.rs` - Manifest format 1 (`<stamp>  <path>`), `sha256sum` parsing, path normalisation (`normalise`), working-folder containment (`contained_file`, `contained_dir`), symlink refusal (`no_links`), directory walk (skipping `.git`), and `--strict` unlisted-file detection (`unlisted`).
- `src/manifest_tools.rs` - MCP handlers for `sigillum_manifest` and `sigillum_verify_manifest` (`MAX_PATHS = 1000`, `MAX_FILES = 10_000`).
- `src/verify_sig.rs` - Detached OpenSSH signature verification via OS `ssh-keygen -Y find-principals` and `ssh-keygen -Y verify`; CLI file checks (`check_cli_file`), namespace/principal validation, `Outcome` JSON serialisation.
- `src/stream.rs` - Streaming SHA-256 for raw `sha256:` files (`raw_file`, `raw_stamp`) so large files run in constant memory (~2 MB).
- `src/embed.rs` - `embed-check` implementation; embeds `conformance/core-stamps.txt` via `include_str!` to classify historical `sigillum_core.rs` copies.
- `src/ready.rs` - `sigillum ready [--json]` Mem-Harness readiness probe (always ready; no store).
- `src/tools.rs` - Declarative MCP tool table (`TOOLS`), `READ_ONLY` list, schema generation, strict argument validation (`additionalProperties: false`), batching (`MAX_ITEMS = 1000`), and handlers.
- `src/mcp.rs` - Newline-delimited JSON-RPC 2.0 stdio server (`MAX_LINE = 4 MiB`, hostile-input resilient, panic-catching via `catch_unwind`).
- `src/json.rs` - Bounded zero-dep JSON parser/emitter (shared design with Libellus).
- `conformance/vectors.json` & `conformance/generate.py` - Append-only conformance vectors written by independent Python (`hashlib`).
- `conformance/core-stamps.txt` - Append-only historical release stamps for `sigillum_core.rs`.
- `tests/` - Integration tests: `cli.rs`, `manifest.rs`, `mcp.rs`, `vectors.rs`, `velum_copy.rs`, `verify_sig.rs`, `zero_deps.rs`.
- `npm/` & `server.json` - npm wrapper/platform packages and MCP Registry metadata.

## Hard Invariants

1. **Zero external crates:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` in `Cargo.toml` must stay empty, no `[target.*]` dependencies, and `Cargo.lock` must hold strictly `1` package (`sigillum`). Enforced by `tests/zero_deps.rs`.
2. **Rust-only runtime:** Do not add shell/Python/Node helper scripts for runtime features. (`conformance/generate.py` is the only Python file and exists strictly as an independent reference vector generator.)
3. **Frozen schemes & frozen core:**
   - `sha256-c1` and `sha256` are frozen forever. Any new normalisation requires a new scheme (e.g., `sha256-c2`) beside the old ones.
   - `src/velum/crypto.rs` and `src/velum/stamp.rs` are copied verbatim from Velum and pinned in `tests/velum_copy.rs` (verified by `velum embed-check src/velum`); never hand-edit copied files.
4. **Stateless & read-side non-creation (#153):** Sigillum never creates directories, lockfiles, or store files on read or check operations. All 7 MCP tools are read-only (`readOnlyHint: true`).
5. **Fail-closed semantics:**
   - Invalid UTF-8 under `c1` is an error (never lossy).
   - Unknown scheme is an error (never a mismatch).
   - Unknown CLI flags and unknown MCP arguments are errors.
   - `verify-sig` fails closed on missing `ssh-keygen`, untrusted signers, invalid signature format, wrong namespace/principal, tampered content, symlinks, non-regular files, and `..` traversal. A file `ssh-keygen` cannot open is "could not read <file>" (exit 2), never "signer not trusted".
   - MCP path arguments (`path`, `sig`, `signers`, `paths`, `root`, and paths on manifest lines) must stay strictly inside the working folder (no absolute paths, no `..`, no symlinks, no control characters; on Windows no segment with `:`, none ending in `.` or a space, no bare device name). Every check goes through `manifest::normalise_under`; the error names the root.
6. **MCP budgets & protocol:** `MAX_LINE = 4 * 1024 * 1024` (4 MiB), `MAX_ITEMS = 1000`, `MAX_PATHS = 1000`, `MAX_FILES = 10_000`. Supported MCP protocol versions: `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`.
7. **Hygiene & style:**
   - No `TODO` or `FIXME` markers in `src/`.
   - Docs use Australian spelling (`canonicalise`, `normalise`, `licence`) and plain ASCII: no em-dashes.
   - `conformance/vectors.json` is append-only and regenerated only via `conformance/generate.py`.

## Features & Schemas

### 1. Detached OpenSSH Signature Verification
- **CLI:** `sigillum verify-sig --signers FILE --sig FILE [--namespace NS] [--principal ID] [--raw] [--json] FILE` (use `-` for stdin). Default namespace: `sigillum`.
- **MCP tool (`sigillum_verify_sig`):**
  - Input: `path` (required), `sig` (required), `signers` (required), `namespace` (optional, default `"sigillum"`), `principal` (optional; resolved via `ssh-keygen -Y find-principals` when omitted), `raw` (optional bool, default `false` = `sha256-c1` canonical bytes).
  - Output JSON: `{ valid, path, sig, signers, namespace, principal?, scheme, stamp, backend: "ssh-keygen", error? }`.
  - Exit codes (CLI): `0` valid, `1` invalid/untrusted/tampered, `2` usage/file/symlink/UTF-8/missing `ssh-keygen`/a file `ssh-keygen` could not open.
  - Signing (default c1): `sigillum canon FILE | ssh-keygen -Y sign -f KEY -n sigillum > FILE.sig`; with `--raw`: `ssh-keygen -Y sign -f KEY -n sigillum FILE`. A CRLF file signed the raw way verifies only with `--raw`.
  - On Windows, `verify_sig::for_ssh_keygen` passes `\\?\C:\...` paths in plain form (Git for Windows' `ssh-keygen` cannot open the long form).

### 2. MCP Path Containment & Raw Streaming
- `sigillum_hash` (`path`), `sigillum_verify` (`path`), `sigillum_verify_sig` (`path`, `sig`, `signers`), `sigillum_manifest` (`paths`), `sigillum_verify_manifest` (`root`, manifest lines) and `sigillum_compare` (`a`, `b`) enforce `manifest::contained_file` / `manifest::contained_dir` / `manifest::normalise_under` (refusing absolute paths, `..`, symlinks along any path segment, and on Windows drive segments, alternate data streams, names ending in `.` or a space, and bare device names). Tested with the reported call in `tests/mcp.rs` `mcp_windows_paths_never_leave_the_working_folder`.
- Raw `sha256:` file operations stream via `stream::raw_file` instead of loading entire files into memory.

### 3. Checking a Delivery (manifests, SHA256SUMS, strict mode)
- `verify --manifest` / `sigillum_verify_manifest` also read `sha256sum` lines (`<64 hex>  <path>`, `<64 hex> *<path>`, `\`-escaped names) as `sha256:` stamps, so a `SHA256SUMS` file checks as it is (`manifest::sha256sum_line`).
- **CLI:** `sigillum verify --manifest FILE [--root DIR] [--strict]` prints `UNLISTED  <path>` and exits `1` if extra regular files exist under `--root` (skipping `.git`, refusing symlinks). The manifest FILE itself, when under the root, is not counted.
- **MCP (`sigillum_verify_manifest`):** accepts `strict: true` (default `false`); returns `{ stamp, all_match, checked, ok, failures }`, where unlisted entries have `{ path, status: "unlisted" }`.

### 4. Comparing Two Files or Ranges (`src/compare.rs`)
- **CLI:** `sigillum compare [--raw] [--lines-a N-M] [--lines-b N-M] [--json] FILE_A FILE_B`: `SAME` + stamp (exit 0) or `DIFFERENT` + first line of each and column (exit 1). Ranges are `N`, `N-M`, `N-`, 1-based, lines split as `c1` splits them.
- Default compares the `c1` form of each selection (line endings and trailing spaces ignored); `raw` compares exact bytes. A file that is not UTF-8 under `c1` is an error that names `raw: true`.

### MCP Tool Inventory (9 Tools, All `readOnlyHint: true`)
1. `sigillum_hash`: `{ content?, path?, scheme?, items?, project_root?, allow_home_root?, verbose? }` -> `{ path?, stamp }` (or `{ results }`)
2. `sigillum_verify`: `{ content?, path?, expected, scheme?, items?, project_root?, allow_home_root?, verbose? }` -> `{ path?, match, expected, actual }` (or `{ all_match, results }`)
3. `sigillum_canonicalise`: `{ content, verbose? }` -> `{ canonical, changed }`
4. `sigillum_manifest`: `{ paths, raw?, project_root?, allow_home_root?, verbose? }` -> `{ manifest, stamp, files }`
5. `sigillum_verify_manifest`: `{ manifest, root?, strict?, project_root?, allow_home_root?, verbose? }` -> `{ stamp, all_match, checked, ok, failures }`
6. `sigillum_verify_sig`: `{ path, sig, signers, namespace?, principal?, raw?, project_root?, allow_home_root?, verbose? }` -> `{ valid, path, sig, signers, namespace, principal?, scheme, stamp, backend, error? }`
7. `sigillum_compare`: `{ a, b, a_lines?, b_lines?, raw?, project_root?, allow_home_root?, verbose? }` -> `{ same, scheme, a, b, first_difference? }`
8. `sigillum_verify_spec_lock`: `{ project_root?, allow_home_root?, require_sig?, verbose? }` -> `{ schema_version, status, signature_verified, locked_count, violations, principal?, error? }` (CLI-only `init` and `apply-unlock` are NEVER exposed over MCP)
9. `sigillum_verify_allowlist`: `{ project_root?, allow_home_root?, verbose? }` -> `{ schema_version, status, valid, signature_verified, entry_count, entries, violations, principal?, error? }`

## Build, Lint & Test Commands

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

The release profile sets `debug = false` and `strip = "debuginfo"`, so a release binary carries no debug info even when `CARGO_PROFILE_RELEASE_DEBUG` is set (about 1.5 MB instead of 10.7 MB; held by `tests/zero_deps.rs`).

## Gotchas & Safety Notes

- **Velum subset (`src/velum/`):** `crypto.rs` and `stamp.rs` are copied verbatim from Velum and pinned in `tests/velum_copy.rs`; verify with `velum embed-check src/velum`. Never hand-edit copied files.
- **Trust anchor separation:** A stamp or manifest only protects integrity if the expected stamp (and `allowed_signers` file for `verify-sig`) lives outside the write boundary of the agent editing the target file.
- **`ssh-keygen` availability:** `tests/verify_sig.rs` exercises real `ssh-keygen` signing/verification where installed and tests fail-closed missing-binary handling when `PATH` has no `ssh-keygen`.
- **Adding new MCP tools:** Register in `src/tools.rs` (`TOOLS` and `READ_ONLY` if read-only) so schema generation and unknown-argument rejection stay in sync from one table.
- **No `README.md` / `AGENTS.md` `include_str!`:** Only `src/sigillum_core.rs` and `conformance/core-stamps.txt` are embedded into the binary via `include_str!`.
