//! A stdio MCP server: newline-delimited JSON-RPC 2.0.
//!
//! Hostile input never crashes it. Invalid UTF-8, malformed or deeply nested
//! JSON, oversized lines, and batches each get a JSON-RPC error and the loop
//! carries on. Unknown methods are errors. A failed tool call sets `isError`.

use crate::json::{self, Value};
use crate::tools::{self, Tool};
use std::io::{BufRead, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Longest accepted input line, in bytes.
pub const MAX_LINE: usize = 4 * 1024 * 1024;

const PROTOCOLS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

pub struct Server {
    pub name: &'static str,
    pub version: &'static str,
    pub instructions: &'static str,
    pub tools: &'static [Tool],
    /// Tools that change nothing, sent with `readOnlyHint` in `tools/list`.
    pub read_only: &'static [&'static str],
}

pub const INSTRUCTIONS: &str = "Sigillum stamps content so drift is caught at the moment of use. \
sigillum_hash returns a stamp (sha256-c1:<64 hex> for text); store it next to the content. \
Before trusting content you were handed with a stamp, call sigillum_verify: match false means it \
changed since it was stamped, so re-read the source. When a delivery of files arrives with a \
manifest or a SHA256SUMS file, check it first with one sigillum_verify_manifest call. c1 (the default) ignores line-ending and \
trailing-whitespace differences; raw (sha256:) hashes bytes exactly. A stamp proves content is \
unchanged only if the stamp itself came from a trusted place.";

/// The Sigillum server.
pub fn server() -> Server {
    Server {
        name: "sigillum",
        version: env!("CARGO_PKG_VERSION"),
        instructions: INSTRUCTIONS,
        tools: tools::TOOLS,
        read_only: tools::READ_ONLY,
    }
}

enum Next {
    Eof,
    Data(Vec<u8>),
    TooLong(Value),
}

/// Maximum byte length allowed for an extracted string `"id"` on an oversized line.
const MAX_EXTRACTED_ID_BYTES: usize = 4096;

fn read_line(r: &mut impl BufRead) -> std::io::Result<Next> {
    let mut buf: Vec<u8> = Vec::new();
    let mut too_long = false;
    let mut too_long_id = Value::Null;
    loop {
        let chunk = r.fill_buf()?;
        if chunk.is_empty() {
            return Ok(if buf.is_empty() && !too_long {
                Next::Eof
            } else if too_long {
                Next::TooLong(too_long_id)
            } else {
                Next::Data(buf)
            });
        }
        let (take, done) = match chunk.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if !too_long {
            if buf.len() + take > MAX_LINE + 1 {
                let room = MAX_LINE.saturating_sub(buf.len());
                let copy_len = room.min(take);
                buf.extend_from_slice(&chunk[..copy_len]);
                too_long_id = extract_top_level_id(&buf);
                too_long = true;
                buf = Vec::new();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        r.consume(take);
        if done {
            if too_long {
                return Ok(Next::TooLong(too_long_id));
            }
            while matches!(buf.last(), Some(b'\n' | b'\r')) {
                buf.pop();
            }
            return Ok(Next::Data(buf));
        }
    }
}

/// Extract a primitive top-level `"id"` (string or number) from a possibly
/// truncated JSON-RPC object prefix without recursion. Returns `Value::Null`
/// when absent, nested, non-primitive (object/array/bool), malformed, or truncated.
pub fn extract_top_level_id(prefix: &[u8]) -> Value {
    let mut i = skip_ws(prefix, 0);
    if prefix.get(i) != Some(&b'{') {
        return Value::Null;
    }
    i += 1;
    loop {
        i = skip_ws(prefix, i);
        if prefix.get(i) != Some(&b'"') {
            return Value::Null;
        }
        let Some(key_end) = skip_json_string(prefix, i) else {
            return Value::Null;
        };
        let is_id = key_end - i <= 64
            && std::str::from_utf8(&prefix[i..key_end])
                .ok()
                .and_then(|s| json::parse(s).ok())
                .is_some_and(|v| matches!(v, Value::String(ref k) if k == "id"));
        i = skip_ws(prefix, key_end);
        if prefix.get(i) != Some(&b':') {
            return Value::Null;
        }
        i = skip_ws(prefix, i + 1);
        if is_id {
            return parse_primitive_id(prefix, i);
        }
        let Some(after_val) = skip_json_value(prefix, i) else {
            return Value::Null;
        };
        i = skip_ws(prefix, after_val);
        if prefix.get(i) == Some(&b',') {
            i += 1;
        } else {
            return Value::Null;
        }
    }
}

fn parse_primitive_id(prefix: &[u8], start: usize) -> Value {
    match prefix.get(start) {
        Some(b'"') => {
            let Some(end) = skip_json_string(prefix, start) else {
                return Value::Null;
            };
            if end - start > MAX_EXTRACTED_ID_BYTES {
                return Value::Null;
            }
            let after = skip_ws(prefix, end);
            if !matches!(prefix.get(after), Some(b',' | b'}')) {
                return Value::Null;
            }
            std::str::from_utf8(&prefix[start..end])
                .ok()
                .and_then(|s| json::parse(s).ok())
                .filter(|v| matches!(v, Value::String(_)))
                .unwrap_or(Value::Null)
        }
        Some(b'-' | b'0'..=b'9') => {
            let mut end = start;
            while matches!(
                prefix.get(end),
                Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
            ) {
                end += 1;
            }
            if !matches!(
                prefix.get(end),
                Some(b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}')
            ) {
                return Value::Null;
            }
            let after = skip_ws(prefix, end);
            if !matches!(prefix.get(after), Some(b',' | b'}')) {
                return Value::Null;
            }
            std::str::from_utf8(&prefix[start..end])
                .ok()
                .and_then(|s| json::parse(s).ok())
                .filter(|v| matches!(v, Value::Number(_)))
                .unwrap_or(Value::Null)
        }
        _ => Value::Null,
    }
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while matches!(bytes.get(i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        i += 1;
    }
    i
}

fn skip_json_string(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some(i + 1),
            b'\\' => i = i.checked_add(2)?,
            0x00..=0x1f => return None,
            _ => i += 1,
        }
    }
    None
}

fn skip_json_value(bytes: &[u8], start: usize) -> Option<usize> {
    match bytes.get(start)? {
        b'"' => skip_json_string(bytes, start),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut i = start;
            while i < bytes.len() {
                match bytes[i] {
                    b'"' => i = skip_json_string(bytes, i)?,
                    b'{' | b'[' => {
                        depth += 1;
                        i += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        i += 1;
                        if depth == 0 {
                            return Some(i);
                        }
                    }
                    _ => i += 1,
                }
            }
            None
        }
        _ => {
            let mut i = start;
            while i < bytes.len()
                && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']')
            {
                i += 1;
            }
            (i > start).then_some(i)
        }
    }
}

pub fn serve(server: &Server) -> i32 {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    loop {
        let reply = match read_line(&mut input) {
            Ok(Next::Eof) => return 0,
            Ok(Next::TooLong(id)) => Some(rpc_error(
                &id,
                -32600,
                &format!("line longer than {MAX_LINE} bytes"),
            )),
            Ok(Next::Data(bytes)) if bytes.iter().all(u8::is_ascii_whitespace) => None,
            Ok(Next::Data(bytes)) => handle(server, &bytes),
            Err(e) => {
                eprintln!("{}: stdin error: {e}", server.name);
                return 1;
            }
        };
        if let Some(r) = reply {
            if writeln!(out, "{r}").and_then(|_| out.flush()).is_err() {
                return 0;
            }
        }
    }
}

/// Handle one raw line. `None` means no reply (a notification).
pub fn handle(server: &Server, bytes: &[u8]) -> Option<String> {
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(_) => {
            return Some(rpc_error(
                &Value::Null,
                -32700,
                "parse error: input is not valid UTF-8",
            ))
        }
    };
    let msg = match json::parse(text) {
        Ok(v) => v,
        Err(e) => {
            return Some(rpc_error(
                &Value::Null,
                -32700,
                &format!("parse error: {e}"),
            ))
        }
    };
    if !matches!(msg, Value::Object(_)) {
        let why = if matches!(msg, Value::Array(_)) {
            "batches are not supported"
        } else {
            "request must be an object"
        };
        return Some(rpc_error(&Value::Null, -32600, why));
    }
    let id = msg.get("id");
    let id_ok = matches!(
        id,
        None | Some(Value::Null | Value::String(_) | Value::Number(_))
    );
    if !id_ok {
        return Some(rpc_error(
            &Value::Null,
            -32600,
            "id must be a string, number or null",
        ));
    }
    let reply_id = id.cloned().unwrap_or(Value::Null);
    match msg.get("jsonrpc").and_then(Value::as_str) {
        Some("2.0") => {}
        _ => return Some(rpc_error(&reply_id, -32600, "jsonrpc must be \"2.0\"")),
    }
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        // A response from the client (`result` or `error` with an id) is
        // never answered: replying to a reply would loop. A message with an
        // id and neither a method nor a result is a bad request.
        let response = msg.get("result").is_some() || msg.get("error").is_some();
        return if id.is_some() && !response {
            Some(rpc_error(&reply_id, -32600, "missing method"))
        } else {
            None
        };
    };
    let params = msg.get("params");
    let is_notification = id.is_none();
    let result = match method {
        "initialize" => Ok(initialize(server, params)),
        "ping" => Ok(Value::obj(vec![])),
        "tools/list" => Ok(list(server)),
        "tools/call" => call(server, params),
        m if m.starts_with("notifications/") => return None,
        m => Err((-32601, format!("method not found: {m}"))),
    };
    if is_notification {
        return None;
    }
    Some(match result {
        Ok(v) => rpc_ok(&reply_id, v),
        Err((code, m)) => rpc_error(&reply_id, code, &m),
    })
}

fn initialize(server: &Server, params: Option<&Value>) -> Value {
    let asked = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str);
    let version = match asked {
        Some(v) if PROTOCOLS.contains(&v) => v,
        _ => PROTOCOLS[1],
    };
    Value::obj(vec![
        ("protocolVersion", Value::str(version)),
        (
            "capabilities",
            Value::obj(vec![(
                "tools",
                Value::obj(vec![("listChanged", Value::Bool(false))]),
            )]),
        ),
        (
            "serverInfo",
            Value::obj(vec![
                ("name", Value::str(server.name)),
                ("version", Value::str(server.version)),
            ]),
        ),
        ("instructions", Value::str(server.instructions)),
    ])
}

fn list(server: &Server) -> Value {
    let tools: Vec<Value> = server
        .tools
        .iter()
        .map(|t| {
            let mut pairs = vec![
                ("name", Value::str(t.name)),
                ("description", Value::str(t.description)),
                ("inputSchema", t.schema()),
            ];
            if server.read_only.contains(&t.name) {
                pairs.push((
                    "annotations",
                    Value::obj(vec![("readOnlyHint", Value::Bool(true))]),
                ));
            }
            Value::obj(pairs)
        })
        .collect();
    Value::obj(vec![("tools", Value::Array(tools))])
}

fn call(server: &Server, params: Option<&Value>) -> Result<Value, (i64, String)> {
    let Some(params) = params.filter(|p| matches!(p, Value::Object(_))) else {
        return Err((-32602, "params must be an object with a tool name".into()));
    };
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return Err((-32602, "params.name must be a string".into()));
    };
    let Some(tool) = server.tools.iter().find(|t| t.name == name) else {
        return Err((-32602, format!("unknown tool: {name}")));
    };
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);
    let outcome = tool.validate(&args).and_then(|_| {
        match catch_unwind(AssertUnwindSafe(|| (tool.run)(&args))) {
            Ok(r) => r,
            Err(_) => Err("internal error: the tool panicked; nothing was reported as done".into()),
        }
    });
    Ok(tool_result(outcome))
}

fn tool_result(outcome: Result<Value, String>) -> Value {
    let (text, is_error) = match outcome {
        Ok(v) => (v.to_json(), false),
        Err(e) => (e, true),
    };
    Value::obj(vec![
        (
            "content",
            Value::Array(vec![Value::obj(vec![
                ("type", Value::str("text")),
                ("text", Value::String(text)),
            ])]),
        ),
        ("isError", Value::Bool(is_error)),
    ])
}

fn rpc_ok(id: &Value, result: Value) -> String {
    Value::obj(vec![
        ("jsonrpc", Value::str("2.0")),
        ("id", id.clone()),
        ("result", result),
    ])
    .to_json()
}

fn rpc_error(id: &Value, code: i64, message: &str) -> String {
    Value::obj(vec![
        ("jsonrpc", Value::str("2.0")),
        ("id", id.clone()),
        (
            "error",
            Value::obj(vec![
                ("code", Value::int(code)),
                ("message", Value::str(message)),
            ]),
        ),
    ])
    .to_json()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn long_lines_are_skipped_not_buffered() {
        let mut data = vec![b'x'; MAX_LINE + 10];
        data.extend_from_slice(b"\n{}\n");
        let mut r = Cursor::new(data);
        assert!(matches!(
            read_line(&mut r).unwrap(),
            Next::TooLong(Value::Null)
        ));
        assert!(matches!(read_line(&mut r).unwrap(), Next::Data(b) if b == b"{}"));
        assert!(matches!(read_line(&mut r).unwrap(), Next::Eof));
    }

    #[test]
    fn oversized_line_extracts_primitive_top_level_id() {
        let mut line =
            br#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"x":""#.to_vec();
        line.resize(MAX_LINE + 128, b'A');
        line.extend_from_slice(b"\"}}\n");
        let mut r = Cursor::new(line);
        assert!(matches!(
            read_line(&mut r).unwrap(),
            Next::TooLong(Value::Number(ref n)) if n == "42"
        ));
        assert_eq!(
            extract_top_level_id(br#"{"jsonrpc":"2.0","params":{"id":99},"big":"A"#),
            Value::Null
        );
        assert_eq!(
            extract_top_level_id(br#"{"jsonrpc":"2.0","id":{"obj":1},"big":"A"#),
            Value::Null
        );
        assert_eq!(
            extract_top_level_id(br#"{"jsonrpc":"2.0","id":"req-7","big":"A"#),
            Value::str("req-7")
        );
    }

    #[test]
    fn crlf_is_trimmed() {
        let mut r = Cursor::new(b"{}\r\n".to_vec());
        assert!(matches!(read_line(&mut r).unwrap(), Next::Data(b) if b == b"{}"));
    }
}
