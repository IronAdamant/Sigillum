//! The `sigillum` command line, run as a process.

use std::io::Write;
use std::process::{Command, Stdio};

const HELLO: &str = "sha256-c1:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";

fn run(args: &[&str], stdin: &[u8]) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sigillum"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn temp(name: &str, body: &[u8]) -> String {
    let dir = std::env::temp_dir().join(format!("sigillum-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn hash_stdin_and_files() {
    assert_eq!(
        run(&["hash"], b"hello\r\n"),
        (0, format!("{HELLO}\n"), String::new())
    );
    let a = temp("a.txt", b"hello");
    let b = temp("b.txt", b"hello  \n\n");
    let (code, out, _) = run(&["hash", &a, &b], b"");
    assert_eq!(code, 0);
    assert_eq!(out, format!("{HELLO}  {a}\n{HELLO}  {b}\n"));
}

#[test]
fn raw_hash() {
    let (code, out, _) = run(&["hash", "--raw"], b"hello\r\n");
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "sha256:cd2eca3535741f27a8ae40c31b0c41d4057a7a7b912b33b9aed86485d1c84676\n"
    );
}

#[test]
fn verify_codes() {
    let f = temp("v.txt", b"hello\n");
    assert_eq!(run(&["verify", HELLO, &f], b"").0, 0);
    assert_eq!(run(&["verify", HELLO], b"hello").0, 0);
    let (code, out, _) = run(&["verify", HELLO], b"goodbye");
    assert_eq!(code, 1);
    assert!(out.starts_with("MISMATCH"), "{out}");
    assert!(out.contains(&format!("expected {HELLO}")), "{out}");
    let bare = &HELLO["sha256-c1:".len()..];
    assert_eq!(run(&["verify", bare], b"hello").0, 0);
    assert_eq!(run(&["verify", "--raw", bare], b"hello").0, 1);
    let (code, _, err) = run(&["verify", &HELLO.replacen("c1", "c9", 1)], b"hello");
    assert_eq!(code, 2);
    assert!(err.contains("unknown scheme"), "{err}");
}

#[test]
fn errors_exit_2() {
    let (code, _, err) = run(&["hash"], b"\xFF");
    assert_eq!(code, 2);
    assert!(err.contains("not valid UTF-8"), "{err}");
    assert_eq!(run(&["hash", "--nope"], b"").0, 2);
    assert_eq!(run(&["frob"], b"").0, 2);
    assert_eq!(run(&[], b"").0, 2);
    let missing = std::path::Path::new(&temp("x", b""))
        .with_file_name("missing-file")
        .to_string_lossy()
        .into_owned();
    let (code, _, err) = run(&["hash", &missing], b"");
    assert_eq!(code, 2);
    assert!(err.contains("cannot read"), "{err}");
}

#[test]
fn canon_prints_canonical_bytes() {
    assert_eq!(run(&["canon"], b"\xEF\xBB\xBFa \r\nb\r\n\r\n").1, "a\nb\n");
}

#[test]
fn help_and_version() {
    let help = run(&["help"], b"").1;
    assert!(help.contains("Usage:"));
    assert!(help.contains("verify-sig"));
    assert!(help.contains("--strict"));
    assert_eq!(
        run(&["--version"], b"").1,
        format!("sigillum {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn ready_line() {
    let (code, out, _) = run(&["ready", "--json"], b"");
    assert_eq!(code, 0);
    let v = sigillum::json::parse(out.trim()).unwrap();
    let s = |k: &str| {
        v.get(k)
            .and_then(sigillum::json::Value::as_str)
            .map(str::to_string)
    };
    assert_eq!(s("tool").as_deref(), Some("sigillum"));
    assert_eq!(s("version").as_deref(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(s("state").as_deref(), Some("ready"));
    assert_eq!(
        v.get("ready").and_then(sigillum::json::Value::as_bool),
        Some(true)
    );
    assert_eq!(v.get("fix"), Some(&sigillum::json::Value::Null));
    assert_eq!(out.lines().count(), 1);
    let (code, out, _) = run(&["ready"], b"");
    assert_eq!(code, 0);
    assert!(out.contains("stateless"), "{out}");
    assert_eq!(run(&["ready", "--yaml"], b"").0, 2);
}

#[test]
fn embed_check() {
    let core = concat!(env!("CARGO_MANIFEST_DIR"), "/src/sigillum_core.rs");
    let (code, out, _) = run(&["embed-check", core], b"");
    assert_eq!(
        (code, out),
        (0, format!("current ({})\n", env!("CARGO_PKG_VERSION")))
    );
    // CRLF checkout of the same file (stdin): still current.
    let crlf = std::fs::read_to_string(core).unwrap().replace('\n', "\r\n");
    assert_eq!(run(&["embed-check", "-"], crlf.as_bytes()).0, 0);
    let (code, out, _) = run(&["embed-check", "--json", "-"], b"// edited\n");
    assert_eq!(code, 2);
    assert!(out.contains(r#""status":"unreleased""#), "{out}");
    assert!(out.contains(r#""released_in":null"#), "{out}");
    let (code, out, _) = run(&["embed-check", "-"], b"// edited\n");
    assert_eq!(code, 2);
    assert!(out.starts_with("not a released Sigillum core"), "{out}");
    assert_eq!(run(&["embed-check"], b"").0, 2);
    assert_eq!(run(&["embed-check", "a", "b"], b"").0, 2);
}

#[test]
fn raw_hash_streams_the_same_stamp() {
    let body: Vec<u8> = (0..700_000u32).map(|i| (i % 253) as u8).collect();
    let f = temp("big.bin", &body);
    let want = sigillum::hash(&body, sigillum::Scheme::Raw)
        .unwrap()
        .to_string();
    assert_eq!(run(&["hash", "--raw", &f], b"").1, format!("{want}  {f}\n"));
    assert_eq!(run(&["hash", "--raw"], &body).1, format!("{want}\n"));
    assert_eq!(run(&["verify", &want, &f], b"").0, 0);
    assert_eq!(run(&["verify", &want], &body[1..]).0, 1);
}

#[test]
fn compare_two_files_or_two_ranges() {
    let dir = std::env::temp_dir().join(format!("sigillum-cli-cmp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (a, b) = (dir.join("a.md"), dir.join("b.md"));
    std::fs::write(&a, "intro\r\nmoved one\r\nmoved two\r\n").unwrap();
    std::fs::write(&b, "moved one\nmoved too\n").unwrap();
    let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());
    let (code, out, err) = run(&["compare", "--lines-a", "2", "--lines-b", "1", a, b], b"");
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        out.starts_with("SAME  ") && out.contains(":2  ") && out.contains("sha256-c1:"),
        "{out}"
    );
    let (code, out, _) = run(&["compare", "--lines-a", "2-", a, b], b"");
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("first difference: line 3 of a, line 2 of b, column 8"),
        "{out}"
    );
    assert!(out.contains("  a: moved two\n  b: moved too\n"), "{out}");
    let (code, out, _) = run(&["compare", "--json", "--raw", a, a], b"");
    assert_eq!(code, 0, "{out}");
    assert!(
        out.starts_with(r#"{"same":true,"scheme":"sha256","#),
        "{out}"
    );
    // `-` reads stdin without needing `--`.
    let (code, out, err) = run(&["compare", "-", b], b"moved one\nmoved too\n");
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.starts_with("SAME  -  "), "{out}");
    let (code, _, err) = run(&["compare", a], b"");
    assert_eq!(code, 2);
    assert!(err.contains("two files"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
