//! Integration tests for detached OpenSSH signature verification:
//! `sigillum verify-sig` CLI and `sigillum_verify_sig` MCP tool.
//! Uses real `ssh-keygen` on PATH with temporary Ed25519 keypairs.

use sigillum::json::{self, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn fresh(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sigillum-vsig-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let key = dir.join(name);
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", ""])
        .arg("-f")
        .arg(&key)
        .stdin(Stdio::null())
        .output()
        .expect("ssh-keygen must be installed on PATH");
    assert!(
        out.status.success(),
        "ssh-keygen keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pub_key = std::fs::read_to_string(dir.join(format!("{name}.pub")))
        .unwrap()
        .trim()
        .to_string();
    (key, pub_key)
}

fn sign_bytes(dir: &Path, key: &Path, namespace: &str, stem: &str, payload: &[u8]) -> PathBuf {
    let tmp = dir.join(stem);
    std::fs::write(&tmp, payload).unwrap();
    let out = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(key)
        .args(["-n", namespace])
        .arg(&tmp)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ssh-keygen sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    dir.join(format!("{stem}.sig"))
}

fn run_cli(dir: &Path, args: &[&str], stdin: &[u8]) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sigillum"))
        .current_dir(dir)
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

fn call_mcp(dir: &Path, name: &str, args: &Value, empty_path: bool) -> (bool, String) {
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{name}","arguments":{}}}}}"#,
        args.to_json()
    );
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sigillum-mcp"));
    cmd.current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    if empty_path {
        cmd.env("PATH", "");
    }
    let mut child = cmd.spawn().unwrap();
    writeln!(child.stdin.take().unwrap(), "{req}").unwrap();
    let out = child.wait_with_output().unwrap();
    let reply = json::parse(String::from_utf8(out.stdout).unwrap().trim()).unwrap();
    let result = reply.get("result").unwrap();
    let text = result.get("content").unwrap().as_array().unwrap()[0]
        .get("text")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();
    (
        result.get("isError").and_then(Value::as_bool).unwrap(),
        text,
    )
}

fn make_file_symlink(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(target, link).unwrap();
}

fn make_dir_symlink(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(target, link).unwrap();
}

#[test]
fn verify_sig_cli_valid_json_stdin_and_manifest() {
    let dir = fresh("valid");
    let (key, pub_key) = gen_key(&dir, "reviewer");
    std::fs::write(
        dir.join("allowed_signers"),
        format!("human-reviewer {pub_key}\n"),
    )
    .unwrap();

    let text = b"allow: waiver-42\nreason: human-approved\n";
    let canon = sigillum::canonicalise(text, sigillum::Scheme::C1).unwrap();
    let want_stamp = sigillum::hash(text, sigillum::Scheme::C1)
        .unwrap()
        .to_string();
    std::fs::write(dir.join("exceptions.yaml"), text).unwrap();
    let sig = sign_bytes(&dir, &key, "sigillum", "exceptions.yaml", &canon);
    assert!(sig.is_file());

    // Plain output.
    let (code, out, err) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "allowed_signers",
            "--sig",
            "exceptions.yaml.sig",
            "exceptions.yaml",
        ],
        b"",
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("OK  exceptions.yaml"), "{out}");
    assert!(out.contains("human-reviewer"), "{out}");

    // JSON output matching Contract 2.
    let (code, out, err) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "allowed_signers",
            "--sig",
            "exceptions.yaml.sig",
            "--json",
            "exceptions.yaml",
        ],
        b"",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.lines().count(), 1);
    let v = json::parse(out.trim()).unwrap();
    assert_eq!(v.get("valid").and_then(Value::as_bool), Some(true));
    assert_eq!(
        v.get("path").and_then(Value::as_str),
        Some("exceptions.yaml")
    );
    assert_eq!(
        v.get("sig").and_then(Value::as_str),
        Some("exceptions.yaml.sig")
    );
    assert_eq!(
        v.get("signers").and_then(Value::as_str),
        Some("allowed_signers")
    );
    assert_eq!(v.get("namespace").and_then(Value::as_str), Some("sigillum"));
    assert_eq!(
        v.get("principal").and_then(Value::as_str),
        Some("human-reviewer")
    );
    assert_eq!(v.get("scheme").and_then(Value::as_str), Some("sha256-c1"));
    assert_eq!(
        v.get("stamp").and_then(Value::as_str),
        Some(want_stamp.as_str())
    );
    assert_eq!(v.get("backend").and_then(Value::as_str), Some("ssh-keygen"));
    assert_eq!(v.get("error"), None);

    // Explicit matching --principal and stdin (`-`).
    let (code, _, err) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "allowed_signers",
            "--sig",
            "exceptions.yaml.sig",
            "--principal",
            "human-reviewer",
            "-",
        ],
        b"allow: waiver-42  \r\nreason: human-approved\r\n\r\n",
    );
    assert_eq!(code, 0, "{err}");

    // Signed manifest file verifies cleanly.
    let (mcode, manifest_text, merr) = run_cli(&dir, &["manifest", "exceptions.yaml"], b"");
    assert_eq!(mcode, 0, "{merr}");
    let m_canon = sigillum::canonicalise(manifest_text.as_bytes(), sigillum::Scheme::C1).unwrap();
    sign_bytes(&dir, &key, "sigillum", "manifest.txt", &m_canon);
    let (code, _, err) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "allowed_signers",
            "--sig",
            "manifest.txt.sig",
            "manifest.txt",
        ],
        b"",
    );
    assert_eq!(code, 0, "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_sig_c1_newline_normalization_and_raw_streaming() {
    let dir = fresh("c1raw");
    let (key, pub_key) = gen_key(&dir, "k");
    std::fs::write(dir.join("allowed_signers"), format!("alice {pub_key}\n")).unwrap();

    // Sign c1 canonical bytes (LF), then verify a CRLF + BOM + trailing spaces file.
    let lf = b"line one\nline two\n";
    let crlf = b"\xEF\xBB\xBFline one  \r\nline two\t\r\n\r\n";
    sign_bytes(&dir, &key, "sigillum", "c1_msg", lf);
    std::fs::write(dir.join("crlf.txt"), crlf).unwrap();

    let (code, out, err) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "allowed_signers",
            "--sig",
            "c1_msg.sig",
            "--json",
            "crlf.txt",
        ],
        b"",
    );
    assert_eq!(code, 0, "{err}");
    let v = json::parse(out.trim()).unwrap();
    assert_eq!(v.get("valid").and_then(Value::as_bool), Some(true));
    assert_eq!(v.get("scheme").and_then(Value::as_str), Some("sha256-c1"));

    // Same file fails under --raw because exact bytes differ from LF.
    let (code, out, _) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "allowed_signers",
            "--sig",
            "c1_msg.sig",
            "--raw",
            "--json",
            "crlf.txt",
        ],
        b"",
    );
    assert_eq!(code, 1, "{out}");
    let v = json::parse(out.trim()).unwrap();
    assert_eq!(v.get("valid").and_then(Value::as_bool), Some(false));
    assert_eq!(v.get("scheme").and_then(Value::as_str), Some("sha256"));

    // Large binary file (>256 KiB chunk): signed raw, verified raw, fails on 1-byte tamper,
    // and fails with exit 2 under c1 (non-UTF-8).
    let mut bin: Vec<u8> = (0..400_000u32).map(|i| (i % 256) as u8).collect();
    sign_bytes(&dir, &key, "sigillum", "blob.bin", &bin);
    let (code, out, err) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "allowed_signers",
            "--sig",
            "blob.bin.sig",
            "--raw",
            "--json",
            "blob.bin",
        ],
        b"",
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(r#""valid":true"#), "{out}");
    assert!(out.contains(r#""scheme":"sha256""#), "{out}");

    // Binary under default c1 -> exit 2 (not UTF-8).
    let (code, _, err) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "allowed_signers",
            "--sig",
            "blob.bin.sig",
            "blob.bin",
        ],
        b"",
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("not valid UTF-8"), "{err}");

    // 1-byte tamper in binary -> exit 1.
    bin[12345] ^= 0x01;
    std::fs::write(dir.join("blob.bin"), &bin).unwrap();
    let (code, out, _) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "allowed_signers",
            "--sig",
            "blob.bin.sig",
            "--raw",
            "--json",
            "blob.bin",
        ],
        b"",
    );
    assert_eq!(code, 1, "{out}");
    assert!(out.contains(r#""valid":false"#), "{out}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_sig_rejects_tampered_wrong_principal_untrusted_and_wrong_namespace() {
    let dir = fresh("fail");
    let (key1, pub1) = gen_key(&dir, "k1");
    let (_key2, pub2) = gen_key(&dir, "k2");
    std::fs::write(dir.join("signers1"), format!("reviewer-1 {pub1}\n")).unwrap();
    std::fs::write(dir.join("signers2"), format!("reviewer-2 {pub2}\n")).unwrap();

    sign_bytes(&dir, &key1, "sigillum", "doc.md", b"approved\n");

    // 1. Tampered payload -> exit 1.
    std::fs::write(dir.join("tampered.md"), b"approved!\n").unwrap();
    let (code, out, _) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "signers1",
            "--sig",
            "doc.md.sig",
            "--json",
            "tampered.md",
        ],
        b"",
    );
    assert_eq!(code, 1, "{out}");
    let v = json::parse(out.trim()).unwrap();
    assert_eq!(v.get("valid").and_then(Value::as_bool), Some(false));
    assert!(v.get("error").and_then(Value::as_str).is_some(), "{out}");

    // 2. Tampered signature -> exit 1.
    let mut sig_bytes = std::fs::read_to_string(dir.join("doc.md.sig")).unwrap();
    let lines: Vec<&str> = sig_bytes.lines().collect();
    let mut bad_lines: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    if let Some(mid) = bad_lines.get_mut(2) {
        let flipped = if mid.starts_with('A') { 'B' } else { 'A' };
        mid.replace_range(0..1, &flipped.to_string());
    }
    sig_bytes = bad_lines.join("\n") + "\n";
    std::fs::write(dir.join("bad.sig"), sig_bytes).unwrap();
    let (code, out, _) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "signers1",
            "--sig",
            "bad.sig",
            "--json",
            "doc.md",
        ],
        b"",
    );
    assert_eq!(code, 1, "{out}");
    assert!(out.contains(r#""valid":false"#), "{out}");

    // Corrupt non-armor sig -> exit 1, principal omitted.
    std::fs::write(dir.join("garbage.sig"), "not an ssh sig\n").unwrap();
    let (code, out, _) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "signers1",
            "--sig",
            "garbage.sig",
            "--json",
            "doc.md",
        ],
        b"",
    );
    assert_eq!(code, 1, "{out}");
    let v = json::parse(out.trim()).unwrap();
    assert_eq!(v.get("valid").and_then(Value::as_bool), Some(false));
    assert_eq!(v.get("principal"), None);

    // 3. Wrong explicit --principal -> exit 1.
    let (code, out, _) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "signers1",
            "--sig",
            "doc.md.sig",
            "--principal",
            "someone-else",
            "--json",
            "doc.md",
        ],
        b"",
    );
    assert_eq!(code, 1, "{out}");
    assert!(out.contains(r#""valid":false"#), "{out}");

    // 4. Untrusted signer (key not in signers2) -> exit 1, principal omitted.
    let (code, out, _) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "signers2",
            "--sig",
            "doc.md.sig",
            "--json",
            "doc.md",
        ],
        b"",
    );
    assert_eq!(code, 1, "{out}");
    let v = json::parse(out.trim()).unwrap();
    assert_eq!(v.get("valid").and_then(Value::as_bool), Some(false));
    assert_eq!(v.get("principal"), None);
    assert_eq!(
        v.get("error").and_then(Value::as_str),
        Some("signer not trusted by allowed_signers")
    );

    // 5. Wrong namespace -> exit 1; matching custom namespace -> exit 0.
    let (code, out, _) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "signers1",
            "--sig",
            "doc.md.sig",
            "--namespace",
            "other-ns",
            "--json",
            "doc.md",
        ],
        b"",
    );
    assert_eq!(code, 1, "{out}");
    assert!(out.contains(r#""valid":false"#), "{out}");

    sign_bytes(&dir, &key1, "gate/v1", "custom.md", b"ok\n");
    let (code, out, err) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            "signers1",
            "--sig",
            "custom.md.sig",
            "--namespace",
            "gate/v1",
            "--json",
            "custom.md",
        ],
        b"",
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(r#""namespace":"gate/v1""#), "{out}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_sig_ignores_empty_path_and_uses_trusted_os_ssh_keygen() {
    let dir = fresh("nosh");
    let (key, pub_key) = gen_key(&dir, "k");
    std::fs::write(dir.join("allowed_signers"), format!("alice {pub_key}\n")).unwrap();
    sign_bytes(&dir, &key, "sigillum", "doc.txt", b"hello\n");

    // Empty PATH must NOT break verification (Sigillum resolves trusted OS ssh-keygen directly).
    let out = Command::new(env!("CARGO_BIN_EXE_sigillum"))
        .current_dir(&dir)
        .env("PATH", "")
        .args([
            "verify-sig",
            "--signers",
            "allowed_signers",
            "--sig",
            "doc.txt.sig",
            "doc.txt",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Same with MCP under empty PATH.
    let args = Value::obj(vec![
        ("path", Value::str("doc.txt")),
        ("sig", Value::str("doc.txt.sig")),
        ("signers", Value::str("allowed_signers")),
    ]);
    let (is_err, text) = call_mcp(&dir, "sigillum_verify_sig", &args, true);
    assert!(!is_err, "{text}");
    assert!(text.contains(r#""valid":true"#), "{text}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_sig_refuses_symlinks_traversal_and_usage_errors() {
    let dir = fresh("sym");
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    let (key, pub_key) = gen_key(&dir, "k");
    std::fs::write(
        dir.join("sub/allowed_signers"),
        format!("alice {pub_key}\n"),
    )
    .unwrap();
    sign_bytes(&dir, &key, "sigillum", "sub/doc.txt", b"hello\n");

    make_file_symlink(&dir.join("sub/doc.txt"), &dir.join("link_doc.txt"));
    make_file_symlink(&dir.join("sub/doc.txt.sig"), &dir.join("link.sig"));
    make_file_symlink(&dir.join("sub/allowed_signers"), &dir.join("link_signers"));
    make_dir_symlink(&dir.join("sub"), &dir.join("dlink"));

    for (args, want) in [
        (
            &[
                "verify-sig",
                "--signers",
                "sub/allowed_signers",
                "--sig",
                "sub/doc.txt.sig",
                "link_doc.txt",
            ][..],
            "symbolic link",
        ),
        (
            &[
                "verify-sig",
                "--signers",
                "sub/allowed_signers",
                "--sig",
                "link.sig",
                "sub/doc.txt",
            ],
            "symbolic link",
        ),
        (
            &[
                "verify-sig",
                "--signers",
                "link_signers",
                "--sig",
                "sub/doc.txt.sig",
                "sub/doc.txt",
            ],
            "symbolic link",
        ),
        (
            &[
                "verify-sig",
                "--signers",
                "sub/allowed_signers",
                "--sig",
                "sub/doc.txt.sig",
                "dlink/doc.txt",
            ],
            "symbolic link",
        ),
        (
            &[
                "verify-sig",
                "--signers",
                "sub/allowed_signers",
                "--sig",
                "sub/doc.txt.sig",
                "sub/../sub/doc.txt",
            ],
            "`..`",
        ),
        (
            &[
                "verify-sig",
                "--signers",
                "sub/allowed_signers",
                "--sig",
                "sub/doc.txt.sig",
                "--namespace",
                "bad ns",
                "sub/doc.txt",
            ],
            "invalid namespace",
        ),
        (
            &["verify-sig", "--sig", "sub/doc.txt.sig", "sub/doc.txt"],
            "--signers is required",
        ),
        (
            &[
                "verify-sig",
                "--signers",
                "sub/allowed_signers",
                "sub/doc.txt",
            ],
            "--sig is required",
        ),
        (
            &[
                "verify-sig",
                "--signers",
                "sub/allowed_signers",
                "--sig",
                "sub/doc.txt.sig",
            ],
            "takes one FILE",
        ),
    ] {
        let (code, _, err) = run_cli(&dir, args, b"");
        assert_eq!(code, 2, "{args:?}: {err}");
        assert!(err.contains(want), "{args:?}: {err}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_sig_mcp_roundtrip_and_containment() {
    let dir = fresh("mcp");
    let (key, pub_key) = gen_key(&dir, "k");
    std::fs::write(dir.join("allowed_signers"), format!("critic {pub_key}\n")).unwrap();
    sign_bytes(&dir, &key, "sigillum", "note.md", b"verdict: confirmed\n");
    // Overwrite note.md with CRLF + trailing spaces to verify c1 normalization in MCP.
    std::fs::write(dir.join("note.md"), b"verdict: confirmed  \r\n\r\n").unwrap();

    let args = Value::obj(vec![
        ("path", Value::str("note.md")),
        ("sig", Value::str("note.md.sig")),
        ("signers", Value::str("allowed_signers")),
    ]);
    let (is_err, text) = call_mcp(&dir, "sigillum_verify_sig", &args, false);
    assert!(!is_err, "{text}");
    let v = json::parse(&text).unwrap();
    assert_eq!(v.get("valid").and_then(Value::as_bool), Some(true));
    assert_eq!(v.get("principal").and_then(Value::as_str), Some("critic"));
    assert_eq!(v.get("scheme").and_then(Value::as_str), Some("sha256-c1"));
    assert_eq!(v.get("backend").and_then(Value::as_str), Some("ssh-keygen"));

    // raw: true fails on the CRLF file since LF was signed.
    let raw_args = Value::obj(vec![
        ("path", Value::str("note.md")),
        ("sig", Value::str("note.md.sig")),
        ("signers", Value::str("allowed_signers")),
        ("raw", Value::Bool(true)),
    ]);
    let (is_err, text) = call_mcp(&dir, "sigillum_verify_sig", &raw_args, false);
    assert!(!is_err, "{text}");
    assert!(text.contains(r#""valid":false"#), "{text}");

    // Containment and symlink refusal in MCP on path, sig and signers.
    make_file_symlink(&dir.join("note.md"), &dir.join("sym.md"));
    let abs = dir.join("note.md").to_string_lossy().into_owned();
    for (bad_args, want) in [
        (
            Value::obj(vec![
                ("path", Value::str(abs.as_str())),
                ("sig", Value::str("note.md.sig")),
                ("signers", Value::str("allowed_signers")),
            ]),
            "absolute",
        ),
        (
            Value::obj(vec![
                ("path", Value::str("../note.md")),
                ("sig", Value::str("note.md.sig")),
                ("signers", Value::str("allowed_signers")),
            ]),
            "`..`",
        ),
        (
            Value::obj(vec![
                ("path", Value::str("sym.md")),
                ("sig", Value::str("note.md.sig")),
                ("signers", Value::str("allowed_signers")),
            ]),
            "symbolic link",
        ),
        (
            Value::obj(vec![
                ("path", Value::str("note.md")),
                ("sig", Value::str("../note.md.sig")),
                ("signers", Value::str("allowed_signers")),
            ]),
            "`..`",
        ),
        (
            Value::obj(vec![
                ("path", Value::str("note.md")),
                ("sig", Value::str("note.md.sig")),
                ("signers", Value::str("../allowed_signers")),
            ]),
            "`..`",
        ),
    ] {
        let (is_err, text) = call_mcp(&dir, "sigillum_verify_sig", &bad_args, false);
        assert!(is_err, "{text}");
        assert!(text.contains(want), "{text}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// The `ssh-keygen` programs a Windows machine may have: the one that ships
/// with Git for Windows and the one in `System32\OpenSSH`. Each is run with
/// its own folder first on PATH.
#[cfg(windows)]
fn windows_ssh_keygen_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for var in ["ProgramFiles", "ProgramW6432"] {
        if let Ok(pf) = std::env::var(var) {
            dirs.push(PathBuf::from(pf).join("Git").join("usr").join("bin"));
        }
    }
    if let Ok(root) = std::env::var("SystemRoot") {
        dirs.push(PathBuf::from(root).join("System32").join("OpenSSH"));
    }
    dirs.retain(|d| d.join("ssh-keygen.exe").is_file());
    dirs.dedup();
    dirs
}

#[cfg(windows)]
fn run_cli_with_path_first(dir: &Path, first: &Path, args: &[&str]) -> (i32, String, String) {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut parts = vec![first.to_path_buf()];
    parts.extend(std::env::split_paths(&path));
    let out = Command::new(env!("CARGO_BIN_EXE_sigillum"))
        .current_dir(dir)
        .env("PATH", std::env::join_paths(parts).unwrap())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// A field report: a valid signature given as `\\?\C:\...` paths was
/// reported "signer not trusted", because Git's `ssh-keygen` cannot open
/// that form. Now the plain form is passed on, so it verifies with either
/// `ssh-keygen`; and a file `ssh-keygen` cannot open is "could not read"
/// (exit 2), never a verdict on the signature.
#[cfg(windows)]
#[test]
fn verify_sig_windows_verbatim_paths_and_unreadable_files() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = fresh("verbatim");
    let (key, pub_key) = gen_key(&dir, "reviewer");
    std::fs::write(dir.join("allowed_signers"), format!("rev {pub_key}\n")).unwrap();
    sign_bytes(&dir, &key, "sigillum", "f.txt", b"hello\n");
    let full = std::fs::canonicalize(&dir).unwrap();
    let full = full.to_str().unwrap();
    assert!(full.starts_with(r"\\?\"), "{full}");
    let signers = format!(r"{full}\allowed_signers");
    let sig = format!(r"{full}\f.txt.sig");
    let file = format!(r"{full}\f.txt");
    let dirs = windows_ssh_keygen_dirs();
    assert!(!dirs.is_empty(), "no ssh-keygen found");
    let mut ran_usable = 0usize;
    for kg in &dirs {
        // Regardless of which directory is prepended to PATH, Sigillum resolves
        // `<System32>\OpenSSH\ssh-keygen.exe` via GetSystemDirectoryW directly.
        let args = [
            "verify-sig",
            "--signers",
            signers.as_str(),
            "--sig",
            sig.as_str(),
            file.as_str(),
        ];
        ran_usable += 1;
        let (code, out, err) = run_cli_with_path_first(&dir, kg, &args);
        assert_eq!(code, 0, "{}: {out}{err}", kg.display());
        assert!(out.starts_with("OK  "), "{}: {out}", kg.display());

        // Held open with no sharing: ssh-keygen cannot open the signature.
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(dir.join("f.txt.sig"))
            .unwrap();
        let (code, out, err) = run_cli_with_path_first(
            &dir,
            kg,
            &[
                "verify-sig",
                "--signers",
                "allowed_signers",
                "--sig",
                "f.txt.sig",
                "f.txt",
            ],
        );
        drop(lock);
        assert_eq!(code, 2, "{}: {out}{err}", kg.display());
        assert!(
            err.contains("could not read f.txt.sig"),
            "{}: {err}",
            kg.display()
        );
        assert!(!out.contains("not trusted"), "{}: {out}", kg.display());

        // Held open with no sharing: ssh-keygen cannot open allowed_signers
        // (both with and without --principal).
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(dir.join("allowed_signers"))
            .unwrap();
        for extra in [&[][..], &["--principal", "rev"][..]] {
            let mut cmd = vec![
                "verify-sig",
                "--signers",
                "allowed_signers",
                "--sig",
                "f.txt.sig",
            ];
            cmd.extend_from_slice(extra);
            cmd.push("f.txt");
            let (code, out, err) = run_cli_with_path_first(&dir, kg, &cmd);
            assert_eq!(code, 2, "{}: {out}{err}", kg.display());
            assert!(
                err.contains("could not read allowed_signers"),
                "{}: {err}",
                kg.display()
            );
            assert!(!out.contains("not trusted"), "{}: {out}", kg.display());
        }
        drop(lock);
    }
    assert!(ran_usable >= 1, "no usable ssh-keygen ran in {dirs:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_sig_rejects_absolute_parent_dir_symlinks_and_junctions() {
    let dir = fresh("absjunc");
    let keys = dir.join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    let (key, pub_key) = gen_key(&keys, "k");
    std::fs::write(keys.join("allowed_signers"), format!("alice {pub_key}\n")).unwrap();
    sign_bytes(&keys, &key, "sigillum", "doc.txt", b"hello\n");

    let link_dir = dir.join("junc_keys");
    #[cfg(windows)]
    {
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_dir.to_string_lossy(),
                &keys.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn cmd mklink /J");
        assert!(status.success(), "mklink /J failed");
    }
    #[cfg(unix)]
    make_dir_symlink(&keys, &link_dir);

    let abs_real_signers = keys.join("allowed_signers").to_string_lossy().into_owned();
    let abs_real_sig = keys.join("doc.txt.sig").to_string_lossy().into_owned();
    let abs_real_doc = keys.join("doc.txt").to_string_lossy().into_owned();

    let abs_junc_signers = link_dir
        .join("allowed_signers")
        .to_string_lossy()
        .into_owned();
    let abs_junc_sig = link_dir.join("doc.txt.sig").to_string_lossy().into_owned();
    let abs_junc_doc = link_dir.join("doc.txt").to_string_lossy().into_owned();

    // Baseline: absolute real paths succeed.
    let (code, _, err) = run_cli(
        &dir,
        &[
            "verify-sig",
            "--signers",
            &abs_real_signers,
            "--sig",
            &abs_real_sig,
            "--json",
            &abs_real_doc,
        ],
        b"",
    );
    assert_eq!(code, 0, "baseline real abs paths must verify: {err}");

    // SG1: Absolute path through junction/symlink parent MUST exit 2 for --signers, --sig, and FILE.
    for (signers, sig, file) in [
        (&abs_junc_signers, &abs_real_sig, &abs_real_doc),
        (&abs_real_signers, &abs_junc_sig, &abs_real_doc),
        (&abs_real_signers, &abs_real_sig, &abs_junc_doc),
    ] {
        let (code, _, err) = run_cli(
            &dir,
            &[
                "verify-sig",
                "--signers",
                signers,
                "--sig",
                sig,
                "--json",
                file,
            ],
            b"",
        );
        assert_eq!(code, 2, "must reject junctioned abs path: {err}");
        assert!(err.contains("symbolic link"), "{err}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}
