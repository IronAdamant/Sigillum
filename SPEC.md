# Sigillum specification

Status: c1 and raw are defined here. c1 is proposed as frozen with the first
public release (0.1.0). Until then it may still change; after it, never.

This file is the authority. `src/canon.rs` implements it and
`conformance/vectors.json` checks it. Another implementation matches
Sigillum when it passes every case in that file.

## 1. Stamps

A stamp records a digest and the canonical form it was made under:

```
<scheme>:<digest>
```

- `scheme` is a canonical form name from section 2: `c1` or `raw`.
- `digest` is the SHA-256 (FIPS 180-4) of the canonical bytes, as 64 hex
  digits. Writers emit lower case. Readers accept upper case.
- Readers ignore whitespace around the whole stamp, and nothing else.

Example: `c1:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03`
is the stamp of `hello` (and of `hello\n`, `hello\r\n`, `hello  \n\n`).

Store the full stamp, never the bare digest: the scheme is what lets a reader
recheck it in ten years.

A bare 64-hex digest (as from `sha256sum`) is accepted only where the caller
names the scheme to read it under. Without that it is an error.

## 2. Canonical forms

### 2.1 `c1`: text

The input is a sequence of bytes. In order:

1. **Encoding.** The input must be valid UTF-8. If it is not, there is no
   c1 form: this is an error, never a lossy conversion, so two different
   inputs can never be made to collide. Binary content uses `raw`.
2. **Byte order marks.** Remove every U+FEFF (bytes `EF BB BF`) at the very
   start. A U+FEFF anywhere else is content and is kept.
3. **Lines.** Split into lines. Each of CR LF, a lone LF and a lone CR ends a
   line. CR LF counts as one line ending, not two.
4. **Trailing whitespace.** From the end of each line, remove U+0020 (space)
   and U+0009 (tab). No other character counts as whitespace here: a
   no-break space, form feed or vertical tab is content.
5. **Trailing blank lines.** Remove every line at the end that is empty after
   step 4.
6. **Join.** If no lines remain, the canonical form is empty (zero bytes).
   Otherwise join the lines with LF and add one LF at the end.

What c1 deliberately keeps:

- leading whitespace and indentation, and tabs (never expanded);
- blank lines at the start and between lines;
- letter case, and every character not named above;
- Unicode as written: there is **no Unicode normalisation** (NFC). `e` +
  combining acute and the single character `e-acute` hash differently.
  Normalisation needs the Unicode tables, which change between Unicode
  versions; a canonical form must not.

Consequences worth knowing:

- Line endings, trailing spaces and tabs, a missing or extra final newline,
  and a BOM never cause a mismatch. These are what editors, git and
  operating systems change without anyone meaning to.
- A Markdown hard line break written as two trailing spaces is removed.
  Content that depends on trailing whitespace should use `raw`.
- c1 is idempotent: c1(c1(x)) = c1(x).

### 2.2 `raw`: bytes

The canonical form is the input unchanged. Use it for binary files and for
anything where every byte matters.

## 3. Operations

- `canonicalise(content, scheme) -> bytes`
- `hash(content, scheme) -> stamp`: canonicalise, then SHA-256.
- `verify(content, stamp) -> match, actual`: hash under the stamp's scheme
  and compare digests. The result includes the actual stamp, so a mismatch
  can be reported.

Verifying against a stamp whose scheme the reader does not know is an
**error**, not a mismatch. An unknown scheme means a newer canonical form,
not drifted content, and must not be reported as drift.

## 4. Versioning

A canonical form never changes once released. A different rule is a new
scheme name (`c2`), added alongside the old one. Every implementation keeps
reading every scheme it has ever known, so every stored stamp stays
checkable.

## 5. Interfaces

### Command line

```
sigillum hash [--raw] [FILE...]       one "<stamp>  <file>" line per file;
                                      stdin (no file) prints the stamp alone
sigillum verify [--raw] STAMP [FILE]  "OK  <file>", or "MISMATCH" with both stamps
sigillum canon [FILE]                 the c1 bytes
sigillum mcp                          the MCP server
```

Exit status: 0 ok or match, 1 mismatch, 2 error (unreadable file, not UTF-8
under c1, malformed stamp, unknown scheme, bad arguments).

### MCP (stdio, newline-delimited JSON-RPC 2.0)

| tool | arguments | result |
|---|---|---|
| `sigillum_hash` | `content` or `path`; `scheme` (default `c1`) | `{"stamp"}` |
| `sigillum_verify` | `content` or `path`; `expected`; `scheme` (only for a bare digest) | `{"match","expected","actual"}` |
| `sigillum_canonicalise` | `content` | `{"canonical","changed"}` |

`sigillum_hash` and `sigillum_verify` also take `items`, a list of argument
objects (1 to 1000), in place of the top-level arguments. The result is
`{"results": [...]}`, and for verify also `"all_match"`. Any bad item fails
the whole call and names the item. Unknown arguments are errors. A `path` is
read relative to the server's working folder; a `path` result includes it.

## 6. Out of scope for the core

No state. The core keeps no registry of IDs and stamps, writes no files, and
assumes no harness. Inside Mem-Harness, CoordinationHub owns the ID to
current-stamp registry and the plan state; Libellus, Relatum and
CoordinationHub store stamps made by this spec.
