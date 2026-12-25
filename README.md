# Sigillum

**A tamper-evident seal for everything your AI coding assistants read, write, and hand off.**

When people or AI coding assistants collaborate on a software project, work moves constantly between plans, notes, specifications, and source files. A subtle problem happens all the time: one assistant starts building from a plan that someone else already updated, or a policy file changes quietly between review and execution. Worse, standard file fingerprints often trigger false alarms simply because Windows and macOS save line breaks differently.

Sigillum solves both problems in one tiny, self-contained tool.

## Why It Matters (Plain English)

Think of Sigillum like a **wax seal on an envelope**, paired with a **standardized photocopy rule**:

- **Catches real drift immediately:** If anyone changes even one word in a plan (`"Ship v2."` -> `"Ship v1."`), a file list, or a signed policy, Sigillum flags a mismatch before an AI assistant acts on outdated instructions.
- **Ignores harmless formatting noise:** Saving the same text file on Windows vs. macOS/Linux (different line endings or invisible trailing spaces) produces the exact same seal. Teams do not waste time chasing phantom diffs.
- **Verifies human approval without heavy setup:** For critical rules or policies, Sigillum can check cryptographic OpenSSH signatures (`verify-sig`) to confirm an authorised reviewer actually approved the exact text, and refuses to pass if anything looks suspicious.
- **Stamps whole folders as a single receipt:** Bundle an entire set of files into one manifest receipt, and optionally verify in strict mode so unexpected extra files cannot sneak into a deliverable.
- **Zero supply-chain bloat:** Built as a single standalone Rust binary with zero third-party libraries. Nothing to download at runtime, nothing to phone home, and no background state to corrupt.

### Everyday Examples

- **Preventing stale AI handoffs:** Agent A writes a design spec and attaches its Sigillum stamp. Before Agent B edits code based on that spec, it verifies the stamp. If the spec moved on in the meantime, Agent B stops and re-reads the current version.
- **Checking a delivered folder:** Package a release or review drop with `sigillum manifest`, then verify every file matches (and with `--strict`, that no unlisted stray files were left behind).
- **Gating protected policies:** Require a human-signed OpenSSH signature next to a policy or lock-bypass document so an automated assistant can verify approval locally before proceeding.

---

## Technical Reference

> **AI coding agents:** Read [AGENTS.md](AGENTS.md) first for the single-file architecture map, frozen core invariants, MCP schemas, and exact build/test commands.

### Overview & Guarantees

Sigillum (`v0.5.0+`) canonicalises content, computes SHA-256 stamps, builds and verifies file manifests, verifies detached OpenSSH signatures, enforces Spec-Lock manifests (`spec-lock`), verifies signed hash-bound allowlists (`verify-allowlist`), and checks Git-to-installed plugin bundle parity (`verify-bundle-parity`).

- **Zero external dependencies:** Pure Rust standard library (`[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are all empty; `Cargo.lock` contains strictly 1 package). MIT licence.
- **Single codebase, dual surface:** Ships `sigillum` (CLI) and `sigillum-mcp` (stdio JSON-RPC 2.0 MCP server; `sigillum mcp` runs the same server) over the same stateless core.
- **Stateless & read-only:** Never creates stores, registries, or side-effect files. Every MCP tool is annotated with `readOnlyHint: true`.
- **Frozen canonical forms (`SPEC.md`):**
  - `sha256-c1:<64 hex>` (default): UTF-8 text canonicalised under frozen scheme `c1` (LF line endings, trailing spaces/tabs stripped per line, BOM stripped, single trailing newline; invalid UTF-8 is an error, never lossy).
  - `sha256:<64 hex>` (`--raw`): exact bytes, identical to `sha256sum` and OCI digests, streamed directly from disk for binary files or arbitrarily large payloads.

### What's New in `v0.4.0`

- **Detached OpenSSH signature verification (`verify-sig` / `sigillum_verify_sig`):** Delegates to OS `ssh-keygen -Y find-principals` and `ssh-keygen -Y verify` with zero Rust crypto crates. Defaults to `sha256-c1` canonical bytes (`--raw` for exact bytes). Fails closed on missing `ssh-keygen`, untrusted signers, wrong namespace or principal, tampered files or signatures, symlinks, and `..` traversal.
- **MCP path containment & raw streaming:** `sigillum_hash`, `sigillum_verify`, `sigillum_verify_sig`, and `sigillum_verify_manifest` (`root`) confine paths to the server's working folder (`manifest::normalise` + `no_links`), rejecting absolute paths, `..` segments, and symlinks. Raw `sha256:` file reads stream via `stream::raw_file`.
- **Strict manifest verification (`--strict` / `strict: true`):** Walks `--root` (skipping `.git`, refusing symlinks) and fails closed (`UNLISTED`, exit code `1`, or `status: "unlisted"` in MCP) whenever unlisted regular files exist.
- **Embedded Velum core (`src/velum/`):** `src/velum/crypto.rs` and `src/velum/stamp.rs` are embedded verbatim from Velum and pinned in `tests/velum_copy.rs`, preserving the frozen `sha256-c1` and `sha256` schemes against `conformance/vectors.json`.

### CLI Quickstart

```sh
# Hash text using canonical c1 (default)
$ sigillum hash plan.md
sha256-c1:4b2be311a57a15c9aafd09c3777ce8061fa8db0f6b04118f0bc064ca40205b10  plan.md

# Saved on Windows with CRLF and trailing spaces: same content, same stamp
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

*(Stamps above are shortened with `...` for readability; pass the full 64-hex stamp in real invocations.)*

#### Manifests (`SPEC.md` section 9)

Stamp a set of files into sorted `<stamp>  <path>` lines (text files get `sha256-c1`, binary files get `sha256`; `--raw` uses `sha256` for all; directories are walked skipping `.git`; symlinks are refused):

```sh
$ sigillum manifest docs src/lib.rs > delivered.txt
$ sigillum manifest --stamp docs src/lib.rs
sha256-c1:...
$ sigillum verify --manifest delivered.txt
OK  docs/EMBEDDING.md
OK  docs/PERFORMANCE.md
OK  docs/WIRING.md
OK  src/lib.rs

# Fail closed if any unlisted regular file exists under --root
# (the manifest file itself is not counted)
$ sigillum verify --manifest delivered.txt --root . --strict

# A delivery that came with a SHA256SUMS file checks as it is
$ sigillum verify --manifest SHA256SUMS

# Explicit file list when a tree contains symlinks elsewhere
$ git ls-files -z | sigillum manifest --files-from -
```

`verify --manifest` prints `OK`, `MISMATCH`, `MISSING`, or (with `--strict`) `UNLISTED` per file and exits `1` on any failure. It also reads `sha256sum` output (`<64 hex>  <path>` and `<64 hex> *<path>` lines) as `sha256:` stamps of the exact bytes, so `sha256sum -c` is one Sigillum call.

#### Detached Signatures (`verify-sig`)

```sh
$ sigillum verify-sig --signers allowed_signers --sig policy.yaml.sig policy.yaml
OK  policy.yaml  (human-reviewer, sigillum, sha256-c1:...)
```

Options: `--namespace NS` (default `sigillum`), `--principal ID`, `--raw` (exact bytes instead of `c1`), `--json` (structured output).

Signing. `verify-sig` checks the signature over the file's `c1` text by default, so sign that text, not the file's bytes: a file with CRLF line endings or trailing spaces signed with plain `ssh-keygen -Y sign` verifies only with `--raw`.

```sh
# c1 (the default): sign the canonical text
$ sigillum canon policy.yaml | ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n sigillum > policy.yaml.sig
# --raw: sign the exact bytes
$ ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n sigillum policy.yaml    # writes policy.yaml.sig
```

The `allowed_signers` file holds one `<principal> <key type> <public key>` line per trusted signer. A file `ssh-keygen` cannot open is an error (`could not read <file>`, exit 2), never a verdict on the signature. On Windows a `\\?\C:\...` path is passed to `ssh-keygen` in its plain form, because the `ssh-keygen` that ships with Git for Windows cannot open the long form.

#### Comparing Two Files (`compare`)

"Was this section moved byte for byte?" is one call. `compare` stamps two files, or a range of lines in each (`--lines-a N-M`, `--lines-b N`, `N-` runs to the end), and says `SAME` with the stamp, or `DIFFERENT` with the first line in each file and the column where they part. Under `c1` (the default) line endings and trailing spaces do not count; `--raw` compares the exact bytes.

```sh
$ sigillum compare --lines-a 40-95 --lines-b 1- old.md part.md
SAME  old.md:40-95  part.md:1-  sha256-c1:...
```

Exit `0` same, `1` different, `2` error (`--json` for the structured answer).

#### Readiness & Embed Verification

```sh
sigillum ready --json                  # Mem-Harness readiness check (always ready)
sigillum embed-check path/to/sigillum_core.rs  # Check a legacy embedded copy against released core stamps
sigillum canon plan.md                 # Print exact c1 canonical bytes to stdout
```

A stamp proves content has not changed since it was stamped. It does not prove who stamped it: keep expected stamps (and `allowed_signers` trust anchors) where the content's editor cannot also rewrite them.

### MCP Server (`sigillum-mcp`)

Run `sigillum-mcp` (or `sigillum mcp`). All 9 tools are read-only (`readOnlyHint: true`) and support optional per-call `project_root` (refusing `$HOME`/filesystem roots unless `allow_home_root: true`) and compact-by-default `<= 2 KB` responses (`verbose: true` opt-in):

| Tool | Purpose | Key Parameters |
| --- | --- | --- |
| `sigillum_hash` | Canonicalise and SHA-256 content or file(s); supports `items` batch | `content` or `path`, `scheme` (`c1`/`raw`), `items`, `project_root?`, `verbose?` |
| `sigillum_verify` | Check content or file(s) against an expected stamp; supports `items` batch | `content` or `path`, `expected`, `scheme`, `items`, `project_root?`, `verbose?` |
| `sigillum_canonicalise` | Return exact `c1` text and `changed` boolean for debugging mismatches | `content`, `verbose?` |
| `sigillum_manifest` | Stamp files/directories into sorted manifest text + manifest stamp | `paths` (1..1000), `raw`, `project_root?`, `verbose?` |
| `sigillum_verify_manifest` | A delivery arrives: check every file its manifest or `SHA256SUMS` text lists, under `root` | `manifest`, `root`, `strict`, `project_root?`, `verbose?` |
| `sigillum_verify_sig` | Verify detached OpenSSH signature via `ssh-keygen -Y` | `path`, `sig`, `signers`, `namespace`, `principal`, `raw`, `project_root?`, `verbose?` |
| `sigillum_compare` | Were these contents moved byte for byte? Same or not, both stamps, and where they first differ | `a`, `b`, `a_lines`, `b_lines`, `raw`, `project_root?`, `verbose?` |
| `sigillum_verify_spec_lock` | Read-only verification of `<repo>/.sigillum/spec-lock.manifest` (+ `.sig` under `-n sigillum-spec-lock`) | `project_root?`, `allow_home_root?`, `require_sig?`, `verbose?` |
| `sigillum_verify_allowlist` | Read-only verification of hardcoded `<repo>/.sigillum/allowlist.json` (+ `.sig` under `-n sigillum-allowlist`) | `project_root?`, `allow_home_root?`, `verbose?` |

Every path an MCP tool is given (and every path on a manifest line it checks) stays inside the server's working folder: absolute paths, `..`, symbolic links, and on Windows drive segments (`x/D:/...`), alternate data streams (`a.txt:s`), names ending in `.` or a space and bare device names (`NUL`) are refused with "pass a path relative to the root <folder>".

MCP client configuration:

```json
{ "mcpServers": { "sigillum": { "command": "sigillum-mcp" } } }
```

In Antigravity (AGY):

```sh
agy mcp add sigillum -- sigillum-mcp
```

### Contracts, Limits & Exit Codes

- **CLI exit codes:** `0` = ok / match / valid, `1` = mismatch / missing / unlisted / invalid signature / behind core, `2` = usage, I/O, UTF-8, symlink, traversal, unknown scheme, or missing `ssh-keygen` error.
- **MCP bounds:**
  - Max input JSON-RPC line: `4 MiB` (`4 * 1024 * 1024` bytes; oversized lines skipped without buffering).
  - Max batch `items` (`sigillum_hash`, `sigillum_verify`): `1000`.
  - Max `paths` entries (`sigillum_manifest`): `1000`; max files per manifest build/verify: `10000`.
  - Path containment: relative to server working folder only; absolute paths, `..`, control characters, and symlinks are refused.
- **Performance:** ~200 MB/s throughput; `--raw` streams in ~2 MB RAM regardless of file size. See [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

### Embedding & Conformance

- **Zero-dep embedding:** Sigillum and sibling std-only crates embed Velum's `crypto.rs` + `stamp.rs` subset verbatim under `src/velum/` and pin its hashes in `tests/velum_copy.rs` (see [docs/EMBEDDING.md](docs/EMBEDDING.md)). `sigillum embed-check FILE` checks historical `sigillum_core.rs` copies against `conformance/core-stamps.txt`.
- **Independent test vectors:** `conformance/vectors.json` holds the frozen canonical/stamp and manifest vectors, written by `conformance/generate.py` (an independent Python implementation using `hashlib`). Any implementation passing all vectors matches Sigillum.

### Inside IronAdamant / Mem-Harness

Standalone, Sigillum is stateless. Inside the IronAdamant suite (Mem-Harness), Sigillum is the integrity primitive:

- **Libellus** stamps each private/working note with the shared Velum `crypto.rs` + `stamp.rs` subset.
- **Relatum** carries note IDs and expected stamps on handoff, and uses `verify-sig` for immutable-note unlock verification.
- **CoordinationHub** owns the ID-to-current-stamp seal registry and write gate.
- **Mem-Harness** runs `sigillum ready --json` on startup and exposes Sigillum for hashing, manifests, and detached signature checks. See [docs/WIRING.md](docs/WIRING.md).

### Install & Build

Pre-built binaries for Linux, macOS, and Windows (x64 and arm64) with `SHA256SUMS` are published on the [releases page](https://github.com/IronAdamant/Sigillum/releases) and via npm (`npm/`). Or build from source (Rust `1.83+`):

```sh
cargo install --locked --git https://github.com/IronAdamant/Sigillum
```

Local development build, lint, test, and benchmark:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
cargo run --release --example bench
```

### Licence

MIT.
