//! `src/sigillum_core.rs` is the file other crates copy. It must stay
//! self-contained, and its stamp must be listed for this version in
//! `conformance/core-stamps.txt`, so every copy can prove which release it is.

use sigillum::{hash, Scheme};

const CORE: &str = include_str!("../src/sigillum_core.rs");
const STAMPS: &str = include_str!("../conformance/core-stamps.txt");

#[test]
fn core_uses_only_std() {
    for (n, line) in CORE.lines().enumerate() {
        let t = line.trim_start();
        if t.starts_with("use ") {
            assert!(
                t.starts_with("use std::") || t == "use super::*;",
                "line {}: {t}",
                n + 1
            );
        }
        assert!(!t.contains("crate::"), "line {}: {t}", n + 1);
    }
}

#[test]
fn core_stamp_is_listed_for_this_version() {
    let stamp = hash(CORE.as_bytes(), Scheme::C1).unwrap().to_string();
    let version = env!("CARGO_PKG_VERSION");
    let listed = STAMPS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .any(|l| l.split_whitespace().collect::<Vec<_>>() == [version, stamp.as_str()]);
    assert!(
        listed,
        "add `{version} {stamp}` to conformance/core-stamps.txt (the core file changed)"
    );
}
