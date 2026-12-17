//! Verify that the embedded Velum subset (`src/velum/crypto.rs` and
//! `src/velum/stamp.rs`) matches the pinned release hashes and stays
//! self-contained (`std` + `super::*` only, zero `crate::`).

use std::fs;
use std::path::Path;

use sigillum::velum::crypto::sha256_hex;

const EXPECTED_FILES: &[(&str, &str)] = &[
    (
        "crypto.rs",
        "2a776531d786a0f01cc657cc6020f3a1a9c5aa1c97a8e419c0086e1bf50cebfd",
    ),
    (
        "stamp.rs",
        "ba9ebcf492419381b73f6507bf029915f8c47984eaaf0e8bc5d28bfcd9b5ec65",
    ),
];

fn normalize_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

#[test]
fn velum_subset_matches_pinned_hashes() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/velum");
    for &(name, expected) in EXPECTED_FILES {
        let raw = fs::read(dir.join(name)).unwrap_or_else(|e| panic!("read {name}: {e}"));
        let actual = sha256_hex(&normalize_crlf(&raw));
        assert_eq!(
            actual, expected,
            "src/velum/{name} drifted from pinned Velum release"
        );
    }
}

#[test]
fn velum_subset_uses_only_std_and_super() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/velum");
    for &(name, _) in EXPECTED_FILES {
        let text = fs::read_to_string(dir.join(name)).unwrap();
        for (n, line) in text.lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with("use ") {
                assert!(
                    t.starts_with("use std::") || t.starts_with("use super::"),
                    "{name}:{}: {t}",
                    n + 1
                );
            }
            assert!(!t.contains("crate::"), "{name}:{}: {t}", n + 1);
        }
    }
}
