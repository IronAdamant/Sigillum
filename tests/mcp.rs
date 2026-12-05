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
            "sigillum_verify_manifest"
        ]
    );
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
