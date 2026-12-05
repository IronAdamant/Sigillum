//! Throughput of `hash` (c1 and raw) on generated input.
//!
//! cargo run --release --example bench
//! SIGILLUM_BENCH_1GB=1 cargo run --release --example bench   (adds 1 GB)
//!
//! Text input is lines of ASCII with some CRLF endings and trailing spaces,
//! so c1 has real work to do. Peak memory (VmHWM) is printed on Linux only;
//! elsewhere measure the CLI with `/usr/bin/time` (docs/PERFORMANCE.md).

use sigillum::{hash, stream, Scheme};
use std::time::Instant;

const MB: usize = 1024 * 1024;

fn text(n: usize) -> Vec<u8> {
    let lines: [&[u8]; 4] = [
        b"- [ ] the plan says ship v2 on Friday, then review   \n",
        b"fn main() { println!(\"hello\"); }\r\n",
        b"\tindented line with a tab and trailing tab\t\n",
        b"Plain prose about sealing notes and checking stamps.\n",
    ];
    let mut out = Vec::with_capacity(n);
    let mut i = 0;
    while out.len() < n {
        out.extend_from_slice(lines[i % lines.len()]);
        i += 1;
    }
    out.truncate(n);
    out
}

fn rate(bytes: usize, secs: f64) -> String {
    format!("{:8.1} MB/s", bytes as f64 / MB as f64 / secs)
}

fn peak() -> String {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .map(|l| l["VmHWM:".len()..].trim().to_string())
        })
        .unwrap_or_else(|| "n/a on this platform".into())
}

fn time<T>(f: impl FnOnce() -> T) -> f64 {
    let t = Instant::now();
    std::hint::black_box(f());
    t.elapsed().as_secs_f64()
}

fn main() {
    let mut sizes = vec![MB, 100 * MB];
    if std::env::var_os("SIGILLUM_BENCH_1GB").is_some() {
        sizes.push(1024 * MB);
    }
    println!(
        "sigillum {} bench ({} {})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    for n in sizes {
        let data = text(n);
        let label = format!("{} MB", n / MB);
        // Warm up once on small input so the first timing is not a page-fault test.
        let _ = hash(&data[..data.len().min(MB)], Scheme::C1);
        let c1 = time(|| hash(&data, Scheme::C1).unwrap());
        let raw = time(|| hash(&data, Scheme::Raw).unwrap());
        let streamed = time(|| stream::raw_stamp(&data[..]).unwrap());
        println!(
            "{label:>8}  c1 {}  raw {}  raw streamed {}",
            rate(n, c1),
            rate(n, raw),
            rate(n, streamed)
        );
    }
    println!("peak resident memory: {}", peak());
}
