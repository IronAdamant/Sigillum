//! The stdio MCP server, run as a process.

use sigillum::json::{self, Value};
use std::io::Write;
use std::process::{Command, Stdio};

const HELLO: &str = "sha256-c1:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";

fn session(lines: &[String]) -> Vec<Value> {
    session_in(&std::env::current_dir().unwrap(), lines)
}

fn session_in(dir: &std::path::Path, lines: &[String]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sigillum-mcp"))
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for l in lines {
            writeln!(stdin, "{l}").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| json::parse(l).unwrap())
        .collect()
}

fn call(name: &str, args: &str) -> (bool, String) {
    call_in(&std::env::current_dir().unwrap(), name, args)
}

fn call_in(dir: &std::path::Path, name: &str, args: &str) -> (bool, String) {
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{name}","arguments":{args}}}}}"#
    );
    let r = session_in(dir, &[req]).remove(0);
    let result = r.get("result").unwrap();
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

#[test]
fn initialize_and_list() {
    let r = session(&[
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#.into(),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.into(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.into(),
        "not json".into(),
    ]);
    assert_eq!(r.len(), 3);
    let info = r[0].get("result").unwrap();
    assert_eq!(
        info.get("protocolVersion").and_then(Value::as_str),
        Some("2025-06-18")
    );
    let tools = r[1]
        .get("result")
        .unwrap()
        .get("tools")
        .unwrap()
        .as_array()
        .unwrap();
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t.get("name").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "sigillum_hash",
            "sigillum_verify",
            "sigillum_canonicalise",
            "sigillum_manifest",
            "sigillum_verify_manifest",
            "sigillum_verify_sig",
            "sigillum_compare",
            "sigillum_verify_spec_lock",
            "sigillum_verify_allowlist",
        ]
    );
    assert!(!names
        .iter()
        .any(|n| n.contains("init") || n.contains("unlock")));
    for t in tools {
        let hint = t
            .get("annotations")
            .and_then(|a| a.get("readOnlyHint"))
            .and_then(Value::as_bool);
        assert_eq!(hint, Some(true), "{t:?}");
    }
    let paths = tools[3]
        .get("inputSchema")
        .and_then(|s| s.get("properties"))
        .and_then(|p| p.get("paths"))
        .unwrap();
    assert_eq!(paths.get("type").and_then(Value::as_str), Some("array"));
    assert_eq!(
        paths
            .get("items")
            .and_then(|i| i.get("type"))
            .and_then(Value::as_str),
        Some("string")
    );
    assert_eq!(
        r[2].get("error").unwrap().get("code").unwrap(),
        &Value::int(-32700)
    );
}

#[test]
fn hash_and_verify() {
    let (err, text) = call("sigillum_hash", r#"{"content":"hello\r\n"}"#);
    assert!(!err);
    assert_eq!(text, format!(r#"{{"stamp":"{HELLO}"}}"#));
    let (err, text) = call(
        "sigillum_verify",
        &format!(r#"{{"content":"hello","expected":"{HELLO}"}}"#),
    );
    assert!(!err);
    assert!(text.starts_with(r#"{"match":true"#), "{text}");
    let (_, text) = call(
        "sigillum_verify",
        &format!(r#"{{"content":"bye","expected":"{HELLO}"}}"#),
    );
    assert!(text.starts_with(r#"{"match":false"#), "{text}");
}

#[test]
fn batches() {
    let (err, text) = call(
        "sigillum_verify",
        &format!(
            r#"{{"items":[{{"content":"hello","expected":"{HELLO}"}},{{"content":"x","expected":"{HELLO}"}}]}}"#
        ),
    );
    assert!(!err, "{text}");
    assert!(
        text.starts_with(r#"{"all_match":false,"results":[{"match":true"#),
        "{text}"
    );
    let (err, text) = call(
        "sigillum_hash",
        r#"{"items":[{"content":"a"},{"content":"b","path":"x"}]}"#,
    );
    assert!(err);
    assert!(text.starts_with("item 1:"), "{text}");
}

#[test]
fn argument_errors() {
    for (tool, args, want) in [
        (
            "sigillum_hash",
            r#"{"content":"a","bogus":1}"#,
            "unknown argument",
        ),
        ("sigillum_hash", r#"{}"#, "give content or path"),
        (
            "sigillum_hash",
            r#"{"content":"a","scheme":"c7"}"#,
            "unknown scheme",
        ),
        (
            "sigillum_verify",
            r#"{"content":"a"}"#,
            "expected is required",
        ),
        (
            "sigillum_verify",
            &format!(r#"{{"content":"a","expected":"{HELLO}","scheme":"raw"}}"#),
            "does not agree",
        ),
        (
            "sigillum_hash",
            r#"{"path":"/definitely/not/here"}"#,
            "absolute",
        ),
        ("sigillum_hash", r#"{"path":"../Cargo.toml"}"#, "`..`"),
        ("sigillum_hash", r#"{"path":"."}"#, "names no file"),
        (
            "sigillum_hash",
            r#"{"path":"definitely/not/here"}"#,
            "cannot read",
        ),
    ] {
        let (err, text) = call(tool, args);
        assert!(err, "{tool} {args}");
        assert!(text.contains(want), "{tool} {args}: {text}");
    }
}

#[test]
fn canonicalise_tool() {
    let (err, text) = call("sigillum_canonicalise", r#"{"content":"a \r\n"}"#);
    assert!(!err);
    assert_eq!(text, r#"{"canonical":"a\n","changed":true}"#);
}

fn temp_tree(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("sigillum-mcp-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("docs")).unwrap();
    std::fs::write(dir.join("docs/a.md"), "hello\r\n").unwrap();
    std::fs::write(dir.join("logo.bin"), b"\x00\xff").unwrap();
    dir
}

#[test]
fn manifest_tools() {
    let dir = temp_tree("m");
    let (err, text) = call_in(&dir, "sigillum_manifest", r#"{"paths":["."]}"#);
    assert!(!err, "{text}");
    let v = json::parse(&text).unwrap();
    let manifest = v
        .get("manifest")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();
    assert_eq!(
        manifest,
        format!(
            "{HELLO}  docs/a.md\nsha256:{}  logo.bin\n",
            sigillum::sha256::hex(&sigillum::sha256::digest(b"\x00\xff"))
        )
    );
    assert_eq!(v.get("files").and_then(Value::as_u64), Some(2));
    let stamp = v.get("stamp").and_then(Value::as_str).unwrap();
    assert_eq!(
        stamp,
        sigillum::hash(manifest.as_bytes(), sigillum::Scheme::C1)
            .unwrap()
            .to_string()
    );
    let (_, raw) = call_in(
        &dir,
        "sigillum_manifest",
        r#"{"paths":["docs"],"raw":true}"#,
    );
    assert!(raw.contains(r#""manifest":"sha256:"#), "{raw}");

    let args = Value::obj(vec![("manifest", Value::str(manifest.as_str()))]).to_json();
    let (err, text) = call_in(&dir, "sigillum_verify_manifest", &args);
    assert!(!err, "{text}");
    assert!(text.contains(r#""all_match":true"#), "{text}");
    assert!(text.contains(r#""failures":[]"#), "{text}");

    // Checked against another root: a.md drifted, logo.bin is missing.
    let other = dir.join("other");
    std::fs::create_dir_all(other.join("docs")).unwrap();
    std::fs::write(other.join("docs/a.md"), "goodbye\n").unwrap();
    let args = Value::obj(vec![
        ("manifest", Value::str(manifest.as_str())),
        ("root", Value::str("other")),
    ])
    .to_json();
    let (err, text) = call_in(&dir, "sigillum_verify_manifest", &args);
    assert!(!err, "{text}");
    assert!(text.contains(r#""all_match":false"#), "{text}");
    assert!(text.contains(r#""status":"mismatch""#), "{text}");
    assert!(text.contains(r#""status":"missing""#), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn manifest_tool_errors() {
    let dir = temp_tree("e");
    for (tool, args, want) in [
        ("sigillum_manifest", r#"{"paths":[]}"#, "1 to 1000"),
        (
            "sigillum_manifest",
            r#"{"paths":"docs"}"#,
            "list of strings",
        ),
        ("sigillum_manifest", r#"{"paths":[1]}"#, "list of strings"),
        (
            "sigillum_manifest",
            r#"{"paths":["docs"],"raw":"yes"}"#,
            "boolean",
        ),
        ("sigillum_manifest", r#"{"paths":["../x"]}"#, "`..`"),
        ("sigillum_manifest", r#"{"paths":["/etc"]}"#, "absolute"),
        ("sigillum_manifest", r#"{"paths":["nope"]}"#, "not found"),
        (
            "sigillum_manifest",
            r#"{"paths":["docs"],"x":1}"#,
            "unknown argument",
        ),
        ("sigillum_verify_manifest", r#"{}"#, "manifest is required"),
        ("sigillum_verify_manifest", r#"{"manifest":""}"#, "no files"),
        (
            "sigillum_verify_manifest",
            &format!(r#"{{"manifest":"{}  a"}}"#, HELLO.replacen("c1", "c2", 1)),
            "unknown scheme",
        ),
        (
            "sigillum_verify_manifest",
            &format!(r#"{{"manifest":"{HELLO}  a","root":"nowhere"}}"#),
            "not a directory",
        ),
    ] {
        let (err, text) = call_in(&dir, tool, args);
        assert!(err, "{tool} {args}: {text}");
        assert!(text.contains(want), "{tool} {args}: {text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn make_file_symlink(target: &std::path::Path, link: &std::path::Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(target, link).unwrap();
}

fn make_dir_symlink(target: &std::path::Path, link: &std::path::Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(target, link).unwrap();
}

#[test]
fn mcp_path_containment_streaming_and_symlinks() {
    let dir = temp_tree("contain");
    let big: Vec<u8> = (0..600_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(dir.join("big.bin"), &big).unwrap();
    make_file_symlink(&dir.join("docs/a.md"), &dir.join("link.md"));
    make_dir_symlink(&dir.join("docs"), &dir.join("dlink"));

    // Valid relative file under c1 and streamed raw.
    let (err, text) = call_in(&dir, "sigillum_hash", r#"{"path":"docs/a.md"}"#);
    assert!(!err, "{text}");
    assert_eq!(text, format!(r#"{{"path":"docs/a.md","stamp":"{HELLO}"}}"#));

    let want_raw = sigillum::hash(&big, sigillum::Scheme::Raw)
        .unwrap()
        .to_string();
    let (err, text) = call_in(
        &dir,
        "sigillum_hash",
        r#"{"path":"big.bin","scheme":"raw"}"#,
    );
    assert!(!err, "{text}");
    assert_eq!(
        text,
        format!(r#"{{"path":"big.bin","stamp":"{want_raw}"}}"#)
    );

    // sigillum_verify streams raw files even when `scheme` is inferred from `expected`.
    let (err, text) = call_in(
        &dir,
        "sigillum_verify",
        &format!(r#"{{"path":"big.bin","expected":"{want_raw}"}}"#),
    );
    assert!(!err, "{text}");
    assert!(text.contains(r#""match":true"#), "{text}");

    // Symlinks, traversal, absolute paths and directories are refused on both hash and verify.
    let abs = dir.join("docs/a.md");
    let abs_args = Value::obj(vec![("path", Value::str(abs.to_string_lossy()))]).to_json();
    let (err, text) = call_in(&dir, "sigillum_hash", &abs_args);
    assert!(err, "{text}");
    assert!(text.contains("absolute"), "{text}");

    for (tool, args, want) in [
        ("sigillum_hash", r#"{"path":"../outside.txt"}"#, "`..`"),
        ("sigillum_hash", r#"{"path":"link.md"}"#, "symbolic link"),
        ("sigillum_hash", r#"{"path":"dlink/a.md"}"#, "symbolic link"),
        ("sigillum_hash", r#"{"path":"docs"}"#, "not a regular file"),
        (
            "sigillum_verify",
            &format!(r#"{{"path":"../outside.txt","expected":"{HELLO}"}}"#),
            "`..`",
        ),
        (
            "sigillum_verify",
            &format!(r#"{{"path":"link.md","expected":"{HELLO}"}}"#),
            "symbolic link",
        ),
        (
            "sigillum_verify",
            &format!(r#"{{"path":"dlink/a.md","expected":"{HELLO}"}}"#),
            "symbolic link",
        ),
    ] {
        let (err, text) = call_in(&dir, tool, args);
        assert!(err, "{tool} {args}: {text}");
        assert!(text.contains(want), "{tool} {args}: {text}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_strict_manifest_mode_and_root_containment() {
    let dir = temp_tree("strict");
    std::fs::create_dir_all(dir.join(".git")).unwrap();
    std::fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

    let (err, text) = call_in(&dir, "sigillum_manifest", r#"{"paths":["."]}"#);
    assert!(!err, "{text}");
    let manifest = json::parse(&text)
        .unwrap()
        .get("manifest")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();

    // Clean tree with .git ignored passes strict mode.
    let strict_args = Value::obj(vec![
        ("manifest", Value::str(manifest.as_str())),
        ("strict", Value::Bool(true)),
    ])
    .to_json();
    let (err, text) = call_in(&dir, "sigillum_verify_manifest", &strict_args);
    assert!(!err, "{text}");
    assert!(text.contains(r#""all_match":true"#), "{text}");

    // Extra unlisted file fails strict mode with status "unlisted", passes default mode.
    std::fs::write(dir.join("extra.txt"), "unlisted\n").unwrap();
    let non_strict = Value::obj(vec![("manifest", Value::str(manifest.as_str()))]).to_json();
    let (err, text) = call_in(&dir, "sigillum_verify_manifest", &non_strict);
    assert!(!err, "{text}");
    assert!(text.contains(r#""all_match":true"#), "{text}");

    let (err, text) = call_in(&dir, "sigillum_verify_manifest", &strict_args);
    assert!(!err, "{text}");
    assert!(text.contains(r#""all_match":false"#), "{text}");
    assert!(
        text.contains(r#"{"path":"extra.txt","status":"unlisted"}"#),
        "{text}"
    );

    // Symlink in tree fails strict mode closed as error.
    std::fs::remove_file(dir.join("extra.txt")).unwrap();
    make_file_symlink(&dir.join("docs/a.md"), &dir.join("sym.md"));
    let (err, text) = call_in(&dir, "sigillum_verify_manifest", &strict_args);
    assert!(err, "{text}");
    assert!(text.contains("symbolic link"), "{text}");

    // root containment rejects traversal, absolute paths and symlink dirs.
    make_dir_symlink(&dir.join("docs"), &dir.join("symroot"));
    for (root, want) in [
        ("../elsewhere", "`..`"),
        ("/etc", "absolute"),
        ("symroot", "symbolic link"),
    ] {
        let args = Value::obj(vec![
            ("manifest", Value::str(manifest.as_str())),
            ("root", Value::str(root)),
        ])
        .to_json();
        let (err, text) = call_in(&dir, "sigillum_verify_manifest", &args);
        assert!(err, "{root}: {text}");
        assert!(text.contains(want), "{root}: {text}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_read_calls_create_zero_files() {
    let dir = std::env::temp_dir().join(format!("sigillum-mcp-153-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let reqs = vec![
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#.into(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.into(),
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sigillum_hash","arguments":{"content":"hello"}}}"#.into(),
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sigillum_hash","arguments":{"path":"missing.txt"}}}"#.into(),
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sigillum_verify_manifest","arguments":{"manifest":"sha256-c1:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03  a.txt","strict":true}}}"#.into(),
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"sigillum_verify_sig","arguments":{"path":"a.txt","sig":"a.txt.sig","signers":"allowed_signers"}}}"#.into(),
    ];
    let replies = session_in(&dir, &reqs);
    assert_eq!(replies.len(), 6);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

    let _ = std::fs::remove_dir_all(&dir);
}

/// A field report: from a folder on C:, `sigillum_hash` with
/// `x/D:/<repo>/Cargo.toml` returned that file's stamp, and
/// `sigillum_verify_manifest` took the same form as `root`: a `D:` segment
/// replaced everything before it. Every tool that takes a path is checked
/// with that form and with the other Windows forms that leave the folder.
#[cfg(windows)]
#[test]
fn mcp_windows_paths_never_leave_the_working_folder() {
    let dir = temp_tree("windrive");
    let outside = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let outside = outside.to_str().unwrap().replace('\\', "/");
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .to_str()
        .unwrap()
        .replace('\\', "/");
    let drive_seg = format!("x/{outside}");
    let stamp = sigillum::hash(
        &std::fs::read(env!("CARGO_MANIFEST_DIR").to_string() + "/Cargo.toml").unwrap(),
        sigillum::Scheme::C1,
    )
    .unwrap()
    .to_string();
    let forms = [
        drive_seg.clone(),
        format!("x/{}", &outside[..2]) + "Cargo.toml",
        "docs/a.md:stream".to_string(),
        "docs/a.md::$DATA".to_string(),
        format!("//?/{outside}"),
        format!("\\\\?\\{}", outside.replace('/', "\\")),
        "\\\\localhost\\c$\\Windows\\win.ini".to_string(),
        "docs/a.md.".to_string(),
        "NUL".to_string(),
    ];
    for form in &forms {
        let p = Value::str(form.as_str());
        let calls = [
            ("sigillum_hash", Value::obj(vec![("path", p.clone())])),
            (
                "sigillum_verify",
                Value::obj(vec![
                    ("path", p.clone()),
                    ("expected", Value::str(stamp.as_str())),
                ]),
            ),
            (
                "sigillum_hash",
                Value::obj(vec![(
                    "items",
                    Value::Array(vec![Value::obj(vec![("path", p.clone())])]),
                )]),
            ),
            (
                "sigillum_manifest",
                Value::obj(vec![("paths", Value::Array(vec![p.clone()]))]),
            ),
            (
                "sigillum_verify_manifest",
                Value::obj(vec![
                    (
                        "manifest",
                        Value::str(format!("{stamp}  Cargo.toml\n").as_str()),
                    ),
                    ("root", p.clone()),
                ]),
            ),
            (
                "sigillum_verify_manifest",
                Value::obj(vec![(
                    "manifest",
                    Value::str(format!("{stamp}  {form}\n").as_str()),
                )]),
            ),
            (
                "sigillum_verify_manifest",
                Value::obj(vec![(
                    "manifest",
                    Value::str(format!("{}  {form}\n", &stamp["sha256-c1:".len()..]).as_str()),
                )]),
            ),
            (
                "sigillum_verify_sig",
                Value::obj(vec![
                    ("path", p.clone()),
                    ("sig", Value::str("docs/a.md")),
                    ("signers", Value::str("docs/a.md")),
                ]),
            ),
            (
                "sigillum_verify_sig",
                Value::obj(vec![
                    ("path", Value::str("docs/a.md")),
                    ("sig", p.clone()),
                    ("signers", Value::str("docs/a.md")),
                ]),
            ),
            (
                "sigillum_verify_sig",
                Value::obj(vec![
                    ("path", Value::str("docs/a.md")),
                    ("sig", Value::str("docs/a.md")),
                    ("signers", p.clone()),
                ]),
            ),
            (
                "sigillum_compare",
                Value::obj(vec![("a", p.clone()), ("b", Value::str("docs/a.md"))]),
            ),
            (
                "sigillum_compare",
                Value::obj(vec![("a", Value::str("docs/a.md")), ("b", p.clone())]),
            ),
        ];
        for (tool, args) in calls {
            let (err, text) = call_in(&dir, tool, &args.to_json());
            assert!(err, "{tool} {form}: {text}");
            assert!(!text.contains(&stamp[11..]), "{tool} {form} leaked: {text}");
            assert!(!text.contains("all_match"), "{tool} {form}: {text}");
        }
    }
    // The error says what to do: name a path under the working folder.
    let (_, text) = call_in(
        &dir,
        "sigillum_hash",
        &Value::obj(vec![("path", Value::str(drive_seg.as_str()))]).to_json(),
    );
    assert!(text.contains("pass a path relative to the root "), "{text}");
    let (_, text) = call_in(
        &dir,
        "sigillum_hash",
        &Value::obj(vec![(
            "path",
            Value::str(format!("{repo}/Cargo.toml").as_str()),
        )])
        .to_json(),
    );
    assert!(
        text.contains("is absolute; pass a path relative to the root "),
        "{text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The tool's moment: a delivery arrives with a SHA256SUMS file; its text
/// is passed as it is and every file is checked in one call.
#[test]
fn verify_manifest_takes_sha256sums_text() {
    let dir = temp_tree("sums");
    let hex = |b: &[u8]| sigillum::sha256::hex(&sigillum::sha256::digest(b));
    let sums = format!(
        "{}  ./docs/a.md\n{} *logo.bin\n",
        hex(b"hello\r\n"),
        hex(b"\x00\xff")
    );
    let args = Value::obj(vec![("manifest", Value::str(sums.as_str()))]).to_json();
    let (err, text) = call_in(&dir, "sigillum_verify_manifest", &args);
    assert!(!err, "{text}");
    assert!(text.contains(r#""all_match":true"#), "{text}");
    assert!(text.contains(r#""checked":2"#), "{text}");
    // A bad path inside a manifest line names the root folder.
    let bad_manifest = format!("{}  /etc/passwd\n", hex(b"hello\r\n"));
    let args = Value::obj(vec![("manifest", Value::str(bad_manifest.as_str()))]).to_json();
    let (err, text) = call_in(&dir, "sigillum_verify_manifest", &args);
    assert!(err, "{text}");
    assert!(
        text.contains("pass a path relative to the root ") && text.contains("sums"),
        "{text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// "Were these sections moved byte for byte": one call, two ranges.
#[test]
fn compare_tool() {
    let dir = temp_tree("cmp");
    std::fs::write(dir.join("old.md"), "# Old\r\n## Part\r\nkeep  \r\nthis\r\n").unwrap();
    std::fs::write(dir.join("new.md"), "## Part\nkeep\nthis\n# Other\n").unwrap();
    let args = r#"{"a":"old.md","a_lines":"2-","b":"new.md","b_lines":"1-3"}"#;
    let (err, text) = call_in(&dir, "sigillum_compare", args);
    assert!(!err, "{text}");
    let v = json::parse(&text).unwrap();
    assert_eq!(v.get("same").and_then(Value::as_bool), Some(true), "{text}");
    assert!(text.contains(r#""lines":"2-""#), "{text}");
    let args = r#"{"a":"old.md","a_lines":"2-","b":"new.md","b_lines":"1-3","raw":true}"#;
    let (err, text) = call_in(&dir, "sigillum_compare", args);
    assert!(!err, "{text}");
    assert!(text.contains(r#""same":false"#), "{text}");
    assert!(
        text.contains(r#""first_difference":{"a_line":2,"b_line":1,"column":8"#),
        "{text}"
    );
    for (args, want) in [
        (r#"{"a":"old.md"}"#, "a and b are required"),
        (
            r#"{"a":"old.md","b":"new.md","a_lines":"0"}"#,
            "lines count from 1",
        ),
        (
            r#"{"a":"old.md","b":"new.md","b_lines":"9-"}"#,
            "the file has 4 lines",
        ),
        (r#"{"a":"logo.bin","b":"new.md"}"#, "raw: true"),
    ] {
        let (err, text) = call_in(&dir, "sigillum_compare", args);
        assert!(err, "{args}: {text}");
        assert!(text.contains(want), "{args}: {text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
