//! The stdio MCP server, run as a process.

use sigillum::json::{self, Value};
use std::io::Write;
use std::process::{Command, Stdio};

const HELLO: &str = "sha256-c1:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";

fn session(lines: &[String]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sigillum-mcp"))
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
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{name}","arguments":{args}}}}}"#
    );
    let r = session(&[req]).remove(0);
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
        ["sigillum_hash", "sigillum_verify", "sigillum_canonicalise"]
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
