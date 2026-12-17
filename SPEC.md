# Sigillum specification

Version 1. Frozen from release 0.1.0: the schemes `sha256-c1` and `sha256`
defined here never change. A different rule is a new scheme (section 5).

This file is the authority. `src/velum/crypto.rs` and `src/velum/stamp.rs`
(embedded verbatim from Velum) implement sections 2 to 4; `src/manifest.rs`
implements section 9.
`conformance/vectors.json` checks it; `conformance/generate.py` is a second,
independent implementation that writes those vectors. Another implementation
matches Sigillum when it passes every case in that file.

## 1. Principle

Every rule below follows one test. A **false mismatch** (content judged
changed when it was not) costs one re-read. A **false match** (content judged
unchanged when it was not) lets an agent act on the wrong thing, silently.
So a canonical form may only merge differences that tools and platforms
introduce constantly *and* that carry no meaning in notes, plans, summaries
and handoffs. Anything that fails either half is kept, and costs at most a
re-read.

## 2. Stamps

A stamp records a digest and the scheme it was made under:

```
<scheme>:<digest>
```

- `scheme` is a name from section 3: `sha256-c1` or `sha256`. Names are
  exact: lower case, no aliases.
- `digest` is the SHA-256 (FIPS 180-4) of the scheme's canonical bytes, as
  64 hex digits. Writers emit lower case. Readers accept upper case.
- Readers ignore whitespace around the whole stamp, and nothing else.

Examples:

```
sha256-c1:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
sha256:cd2eca3535741f27a8ae40c31b0c41d4057a7a7b912b33b9aed86485d1c84676
```

The first is the stamp of the text `hello` (and of `hello\n`, `hello\r\n`,
`hello  \n\n`). The second is the stamp of the exact bytes `hello\r\n`.

Why this shape:

- The scheme names the hash function and the canonical form together, so a
  stamp is self-describing to a person or an agent that has never read this
  file, and a stamp written today can be rechecked in ten years.
- `sha256:<hex>` means "SHA-256 of these exact bytes", the same meaning as an
  OCI or Docker digest and the output of `sha256sum`. Anyone can check one
  without Sigillum.
- `sha256-c1:` is deliberately different, so a canonicalised text stamp can
  never be mistaken for a plain file digest and wrongly reported as drift by
  `sha256sum`.
- Store the full stamp, never the bare digest. A bare 64-hex digest is
  accepted only where the caller names the scheme to read it under.

## 3. Schemes

### 3.1 `sha256-c1`: text (c1 for short)

The input is a sequence of bytes. In order:

1. **Encoding.** The input must be valid UTF-8 (overlong forms, encoded
   surrogates and truncated sequences are invalid). If it is not, there is
   no c1 form: this is an error, never a lossy conversion, because a lossy
   conversion makes different inputs collide. Binary content uses `sha256`.
2. **Byte order marks.** Remove every U+FEFF at the very start. A U+FEFF
   anywhere else is content and is kept.
3. **Lines.** Split into lines. Each of CR LF, a lone LF and a lone CR ends a
   line (as XML 1.0 section 2.11 does). CR LF counts as one line ending.
4. **Trailing whitespace.** From the end of each line, remove U+0020 (space)
   and U+0009 (tab). No other character counts: a no-break space, form
   feed, vertical tab, U+0085 or U+2028 is content.
5. **Trailing blank lines.** Remove every line at the end that is empty after
   step 4.
6. **Join.** If no lines remain, the canonical form is empty (zero bytes).
   Otherwise join the lines with LF and add one LF at the end.

c1 is idempotent: c1(c1(x)) = c1(x).

Why each rule passes the test in section 1:

| difference merged | introduced by | meaning in notes and plans |
|---|---|---|
| CR LF, lone CR vs LF | Windows, git `autocrlf`, editors, copy and paste | none |
| trailing spaces and tabs | editors and formatters that strip them, LLM output | none, except a Markdown hard break (below) |
| missing or extra final newline, trailing blank lines | editors, `echo`, heredocs, tool writes | none |
| leading BOM | Windows editors, some exporters | none |

What c1 keeps, and why:

- **Indentation and tabs**, never expanded: indentation is structure
  (Markdown lists, YAML, code).
- **Blank lines at the start and between lines**: paragraph structure.
- **Unicode exactly as written: no normalisation (NFC or other).** The
  composed and decomposed forms of e-acute hash differently. Normalisation
  needs the Unicode tables, which change between Unicode versions; a frozen
  form cannot depend on a moving table, or two correct implementations
  built a year apart could disagree. The cost is a false mismatch (a
  re-read), which section 1 accepts. In practice agents and editors emit
  composed text, so it is rare.
- **Every other character**, including control characters and NUL.

Known cost: a Markdown hard line break written as two trailing spaces is
removed, so moving or removing one does not change the stamp. Content where
trailing whitespace matters (patches, some Markdown, whitespace-sensitive
data) should use `sha256`.

### 3.2 `sha256`: bytes

The canonical form is the input unchanged. Use it for binary files and for
anything where every byte matters.

## 4. Operations

- `canonicalise(content, scheme) -> bytes`
- `hash(content, scheme) -> stamp`: canonicalise, then SHA-256.
- `verify(content, stamp) -> match, actual`: hash under the stamp's scheme
  and compare digests. The result includes the actual stamp, so a mismatch
  can be reported.

Verifying against a stamp whose scheme the reader does not know is an
**error**, not a mismatch. An unknown scheme means a newer canonical form,
not drifted content, and must not be reported as drift.

## 5. Versioning

A scheme never changes once released. A different rule is a new scheme
(`sha256-c2`; or `<hash>-c1` if SHA-256 is ever retired) added beside the old
ones. Every implementation keeps reading every scheme it has ever known, so
every stored stamp stays checkable. Vectors in `conformance/vectors.json`
are append-only.

## 6. What a stamp proves

A stamp proves that content is byte-for-byte (after canonicalisation) what
was stamped. It does not prove who stamped it: anyone who can change the
content can also compute a new stamp. A stamp detects drift and tampering
only when the expected stamp comes from somewhere the content's editor
cannot also rewrite. Inside Mem-Harness that place is CoordinationHub's
registry. Sigillum is not a signature or a MAC.

SHA-256 has no known practical collision or preimage attack, so two
different canonical forms with the same stamp are not a practical concern.

## 7. Interfaces

### Command line

```
sigillum hash [--raw] [FILE...]       one "<stamp>  <file>" line per file;
                                      stdin (no file) prints the stamp alone
sigillum verify [--raw] STAMP [FILE]  "OK  <file>", or "MISMATCH" with both stamps
sigillum canon [FILE]                 the c1 bytes
sigillum manifest [--raw] [--stamp] [--files-from FILE|-] PATH...
                                      a manifest (section 9); --stamp prints
                                      only the manifest's own stamp
sigillum verify --manifest FILE [--root DIR] [--strict]
                                      "OK", "MISMATCH" or "MISSING" per file
                                      (and "UNLISTED" with --strict); FILE may
                                      also be a sha256sum file (section 9)
sigillum compare [--raw] [--lines-a N-M] [--lines-b N-M] [--json] FILE_A FILE_B
                                      "SAME" with stamp or "DIFFERENT" with the
                                      first line and column where they part
sigillum embed-check [--json] FILE    is FILE the latest released core copy
sigillum ready [--json]               readiness line (always ready)
sigillum mcp                          the MCP server
```

`--raw` selects `sha256`. Exit status: 0 ok or match, 1 mismatch (or a
missing file, or an embedded core that is behind), 2 error (unreadable file,
not UTF-8 under c1, malformed stamp, unknown scheme, bad arguments, a path a
manifest cannot hold, a symbolic link, a file that is not a released core).

`hash --raw` and `verify` against a `sha256:` stamp read files in chunks, so
memory stays small however large the file. c1 reads the whole file.

### MCP (stdio, newline-delimited JSON-RPC 2.0)

| tool | arguments | result |
|---|---|---|
| `sigillum_hash` | `content` or `path`; `scheme` | `{"stamp"}` |
| `sigillum_verify` | `content` or `path`; `expected`; `scheme` (only for a bare digest) | `{"match","expected","actual"}` |
| `sigillum_canonicalise` | `content` | `{"canonical","changed"}` |
| `sigillum_manifest` | `paths` (1 to 1000); `raw` | `{"manifest","stamp","files"}` |
| `sigillum_verify_manifest` | `manifest` (the text, format 1 or sha256sum); `root`; `strict` | `{"stamp","all_match","checked","ok","failures"}` |
| `sigillum_verify_sig` | `path`, `sig`, `signers`; `namespace`; `principal`; `raw` | `{"valid","path","sig","signers","namespace","principal","scheme","stamp","backend","error"}` |
| `sigillum_compare` | `a`, `b`; `a_lines`; `b_lines`; `raw` | `{"same","scheme","a","b","first_difference"?}` |

`scheme` takes `c1` (the default) or `raw`, or the full names. `sigillum_hash`
and `sigillum_verify` also take `items`, a list of argument objects (1 to
1000), in place of the top-level arguments. The result is
`{"results": [...]}`, and for verify also `"all_match"`. Any bad item fails
the whole call and names the item. Unknown arguments are errors. A `path` is
read relative to the server's working folder, and a `path` result includes
it. The manifest tools read relative to the same folder (or `root`), stamp
or check at most 10000 files, and list in `failures` only the files that are
not ok (`status` `mismatch` with `actual`, `missing`, `unlisted` with
`strict`, or `error`). All seven tools are read-only.

No path an MCP tool is given (`path`, `paths`, `root`, `sig`, `signers`, `a`, `b`, or
a path on a manifest line) reaches outside the working folder: an absolute
path, a `..` segment, a symbolic link on the way, or a control character is
refused, and on Windows so is a segment that Windows would not read as a
plain name in its folder: one holding `:` (a drive such as `D:`, which would
replace the path before it, or an alternate data stream such as `a.txt:s`),
one ending in `.` or a space, and a bare device name (`CON`, `NUL`, `COM1`
and the like). The error says to pass a path relative to the root and
names that folder.

## 8. Out of scope for the core

No state. The core keeps no registry of IDs and stamps, writes no files, and
assumes no harness. Inside Mem-Harness, CoordinationHub owns the ID to
current-stamp registry and the plan state; Libellus, Relatum and
CoordinationHub store stamps made by this spec. Finer granularity (one stamp
per entry or per line of a structured document) is a future scheme or a
caller's choice of what to hash, not a change to c1.

## 9. Manifests, format 1

A manifest stamps a set of files at once: a release, a delivered change, a
folder handed to another agent. It adds no scheme: every line carries a
stamp made under section 3, so sections 1 to 5 are unchanged.

```
sha256:d44c4eee8f72efac76c1f294e7260408825c8dad42adaaf6e9bee7e7ef4c7de3  img.bin
sha256-c1:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03  notes/a.txt
```

Format:

- One line per regular file: `<stamp>  <path>` and LF, two spaces between,
  as `sha256sum` prints. No header, no comments, at least one line.
- **Paths** are relative to the manifest's root, with `/` separators, and in
  this exact form: no empty, `.` or `..` segment, no leading `/`, no
  backslash, no control character (so no CR or LF), and no trailing space
  (c1 would drop it). UTF-8. Spaces inside a path are kept.
- **Order**: lines sorted by the path's UTF-8 bytes. Each path once.
- **Scheme per file**: `sha256-c1` when the file is valid UTF-8, otherwise
  `sha256`. With `--raw` (`raw: true`), `sha256` for every file. Because the
  stamp names its scheme, a file that changes between text and binary is a
  mismatch, never a false match.

Building one (`sigillum manifest PATH...`):

- Each PATH is a file or a directory, relative (an absolute path or a `..`
  component is refused, exit 2). `./a` and `a//b` are read as `a` and `a/b`.
  On Windows `\` is also a separator; elsewhere a backslash in a path is
  refused, because Windows would read it as one.
- Directories are walked recursively. Anything named `.git` (folder or
  file) is skipped.
- A symbolic link, given or found, is refused (exit 2, naming the link),
  including a link to a folder on the way to a file. List the files
  themselves, or pass a list: `--files-from FILE` (or `-` for stdin) takes
  NUL-separated paths when the list holds a NUL (`git ls-files -z`), else one
  per line.
- A name that is not UTF-8, or that a manifest line cannot hold, is an
  error. So is a set of PATHs that holds no file.

The **manifest's own stamp** is the `sha256-c1` stamp of its text
(`sigillum manifest --stamp`). Store it, or deliver the manifest file in a
`done` seal as `file:<manifest>@<stamp>`.

Checking one (`sigillum verify --manifest FILE [--root DIR]`):

- The manifest is read in its c1 form, so CRLF, trailing whitespace, a BOM
  and trailing blank lines do not matter (none changes its stamp). Every
  line must then be in the format above; a malformed line, a duplicate path
  or an **unknown scheme** is an error (exit 2) before any file is read.
- Each file is checked under its line's scheme: `OK  <path>`,
  `MISMATCH  <path>` with the expected and actual stamps, or
  `MISSING  <path>`. A `sha256-c1` line whose file is no longer UTF-8 is a
  mismatch, reported with the file's `sha256` stamp.
- A listed path that is now a symbolic link (or has one on its way), a
  directory, or unreadable cannot be checked: an error on stderr.
- Exit 0 when every file is OK, 1 on any mismatch or missing file, 2 on any
  error.

Files that are not listed are not checked: a manifest says what it covers,
not that nothing else exists. With `--strict` (`strict: true`) every regular
file under the root (skipping `.git`) must be listed, and each one that is
not is reported `UNLISTED  <path>` (exit 1). On the CLI (`verify --manifest FILE --strict`),
the manifest file itself, when it lies under the root, is not counted, since
it cannot list its own stamp. In MCP (`sigillum_verify_manifest`), only the
manifest text is passed (not its path), so if a manifest file also sits under
`root`, `strict: true` reports it as `unlisted`.

**sha256sum files.** The checker also reads the lines `sha256sum` writes,
so a `SHA256SUMS` file that came with a delivery checks as it is:
`<64 hex>  <path>` (text mode) and `<64 hex> *<path>` (binary mode), with
upper- or lower-case hex, and a leading `\` when the name was escaped
(`\\`, `\n`, `\r`). The digest is of the file's exact bytes, so each such
line is read as a `sha256:` stamp; nothing about c1 changes. Its path is
read as a path given to `manifest` is (`./a` is `a`), and is held to the
same rules. Both kinds of line may share one file. A builder never writes
this form.

The cases in `conformance/vectors.json` under `manifests` (written by
`conformance/generate.py`) check a builder: create the files, build from the
given paths, and get exactly the manifest and stamp, or refuse the path.
