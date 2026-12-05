//! SHA-256 against NIST vectors, and the canonical forms against
//! `conformance/vectors.json` (reference digests from an independent SHA-256).

use sigillum::json::{self, Value};
use sigillum::sha256::{digest, hex, Sha256};
use sigillum::{canonicalise, hash, verify, CanonError, Scheme, Stamp};

#[test]
fn nist_sha256() {
    let cases: [(&[u8], &str); 3] = [
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ];
    for (m, want) in cases {
        assert_eq!(hex(&digest(m)), want);
    }
    assert_eq!(
        hex(&digest(&vec![b'a'; 1_000_000])),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn incremental_matches_one_shot() {
    let data: Vec<u8> = (0..1280u32).map(|i| (i % 256) as u8).collect();
    let want = "d414b085826eb06778483ba35564dc849e643359f69ed9747878ba6e54985bed";
    assert_eq!(hex(&digest(&data)), want);
    for step in [1, 3, 55, 56, 63, 64, 65, 127, 1000] {
        let mut h = Sha256::new();
        for chunk in data.chunks(step) {
            h.update(chunk);
        }
        assert_eq!(hex(&h.finish()), want, "step {step}");
    }
    // Every length around the padding boundary.
    for n in 0..200 {
        let mut h = Sha256::new();
        h.update(&data[..n / 2]);
        h.update(&data[n / 2..n]);
        assert_eq!(h.finish(), digest(&data[..n]), "len {n}");
    }
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn conformance_vectors() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/vectors.json"
    ))
    .unwrap();
    let doc = json::parse(&text).unwrap();
    let cases = doc.get("cases").and_then(Value::as_array).unwrap();
    assert!(cases.len() >= 30);
    let field = |c: &Value, k: &str| c.get(k).and_then(Value::as_str).map(str::to_string);
    for c in cases {
        let name = field(c, "name").unwrap();
        let scheme = Scheme::from_name(&field(c, "scheme").unwrap()).unwrap();
        let input = match (field(c, "input"), field(c, "input_hex")) {
            (Some(t), None) => t.into_bytes(),
            (None, Some(h)) => unhex(&h),
            _ => panic!("{name}: input or input_hex"),
        };
        if let Some(err) = field(c, "error") {
            assert_eq!(err, "not-utf8", "{name}");
            assert!(
                matches!(
                    canonicalise(&input, scheme),
                    Err(CanonError::NotUtf8 { .. })
                ),
                "{name}"
            );
            continue;
        }
        if let Some(canonical) = field(c, "canonical") {
            assert_eq!(
                canonicalise(&input, scheme).unwrap(),
                canonical.as_bytes(),
                "{name}"
            );
        }
        let stamp = Stamp::parse(&field(c, "stamp").unwrap()).unwrap();
        assert_eq!(hash(&input, scheme).unwrap(), stamp, "{name}");
        assert_eq!(
            hash(&input, scheme).unwrap().to_string(),
            field(c, "stamp").unwrap()
        );
        assert!(verify(&input, &stamp).unwrap().matches, "{name}");
    }
}

#[test]
fn stamps() {
    let s = hash(b"hello", Scheme::C1).unwrap();
    let text = s.to_string();
    assert_eq!(Stamp::parse(&text).unwrap(), s);
    let upper = format!("sha256-c1:{}", text["sha256-c1:".len()..].to_uppercase());
    assert_eq!(Stamp::parse(&upper).unwrap(), s);
    // Scheme names are exact: no case folding, no short aliases in a stamp.
    assert!(Stamp::parse(&text.to_uppercase()).is_err());
    assert!(Stamp::parse(&text.replacen("sha256-c1", "c1", 1)).is_err());
    assert_eq!(Stamp::parse(&format!("  {text}\n")).unwrap(), s);
    assert!(Stamp::parse(&text.replacen("c1", "c2", 1))
        .unwrap_err()
        .0
        .contains("unknown scheme"));
    assert!(Stamp::parse("sha256-c1:abc").is_err());
    assert!(Stamp::parse(&format!("sha256:{}", "g".repeat(64))).is_err());
    assert_eq!(
        text,
        "sha256-c1:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
    );
    let raw = hash(b"hello", Scheme::Raw).unwrap().to_string();
    assert!(raw.starts_with("sha256:"), "{raw}");
    let bare = sigillum::sha256::hex(&s.digest);
    assert!(Stamp::parse(&bare).is_err());
    assert_eq!(Stamp::parse_or_bare(&bare, Scheme::C1).unwrap(), s);
    assert_eq!(
        Stamp::parse_or_bare(&bare, Scheme::Raw).unwrap().scheme,
        Scheme::Raw
    );
}

#[test]
fn verify_catches_drift() {
    let s = hash(b"plan: ship v2\n", Scheme::C1).unwrap();
    assert!(verify(b"plan: ship v2\r\n", &s).unwrap().matches);
    let v = verify(b"plan: ship v1\n", &s).unwrap();
    assert!(!v.matches);
    assert_ne!(v.actual, s);
    // raw sees what c1 forgives.
    let r = hash(b"x\n", Scheme::Raw).unwrap();
    assert!(!verify(b"x\r\n", &r).unwrap().matches);
}

#[test]
fn binary_needs_raw() {
    assert_eq!(
        hash(b"\x00\xFF", Scheme::C1),
        Err(CanonError::NotUtf8 { offset: 1 })
    );
    assert!(hash(b"\x00\xFF", Scheme::Raw).is_ok());
}
