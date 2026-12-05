# Performance

Measured 2026-12-06 on an Apple Silicon Mac (macOS, aarch64), release build,
Sigillum 0.3.0. SHA-256 is the portable std-only implementation in
`src/sigillum_core.rs` (no CPU SHA extensions), so these numbers are about
the same on any modern 64-bit machine.

## Throughput: `examples/bench.rs`

```sh
cargo run --release --example bench
SIGILLUM_BENCH_1GB=1 cargo run --release --example bench   # adds 1 GB
```

The input is generated text: lines of ASCII with CRLF endings, trailing
spaces and tabs, so c1 has real work to do. Times are for `hash` on bytes
already in memory.

| input | c1 (`sha256-c1`) | raw (`sha256`) | raw, streamed |
|---|---|---|---|
| 1 MB | 112 MB/s | 139 MB/s | 147 MB/s |
| 100 MB | 206 MB/s | 242 MB/s | 243 MB/s |
| 1 GB | 211 MB/s | 195 MB/s | 233 MB/s |

SHA-256 itself is the cost: c1 canonicalisation adds about 15 per cent.
The 1 MB row includes warm-up noise. Raw through `hash` copies the input
once (the core's `canonicalise` returns a new buffer), which shows at 1 GB;
the streamed path has no copy.

The bench prints peak memory (VmHWM) on Linux only, because std has no
portable way to read it.

## Memory: the CLI on a 1 GB file

Measured with `/usr/bin/time -l` (maximum resident set size):

| command | 0.2.0 | 0.3.0 | time |
|---|---|---|---|
| `sigillum hash big.txt` (c1) | 2.09 GB | 2.09 GB | 5.2 s |
| `sigillum hash --raw big.txt` | 2.15 GB | 2.3 MB | 4.4 s |
| `sigillum manifest --raw big.txt` | | 2.4 MB | 4.4 s |
| `sigillum manifest big.txt` (c1) | | 2.09 GB | 5.0 s |

Before 0.3.0 the CLI read the whole file and the core copied it, so memory
was about twice the file size under either scheme. From 0.3.0 the raw path
streams the file in 256 KiB chunks (`src/stream.rs`, outside the core):
`hash --raw`, `verify` against a `sha256:` stamp, `manifest --raw`, and the
check of a `sha256:` manifest line. The stamps are unchanged (the same
SHA-256 of the same bytes; a test checks streamed against one-shot).

c1 still reads the whole file: canonicalisation needs the text, and the
core, which owns it, is frozen and takes a byte slice. Peak memory for c1 is
about twice the file (the file plus its canonical form). For text that is
fine: notes, plans and source files are kilobytes. For a large file whose
every byte matters, use `--raw`, which is also the right scheme for it.

A manifest holds one file in memory at a time, so its peak is set by the
largest file it stamps, not by the total.

The MCP server reads `content` from its 4 MiB request line, and `path`
files whole; it is for agent-sized content, not multi-gigabyte files.
