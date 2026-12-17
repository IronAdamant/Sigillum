//! The manifest MCP tools: `sigillum_manifest` and
//! `sigillum_verify_manifest`. Both read files only, and both are bounded.

use crate::json::Value;
use crate::manifest::{self, Status};
use std::path::Path;

/// Most paths one `sigillum_manifest` call may name.
pub const MAX_PATHS: usize = 1000;
/// Most files one manifest call may stamp or check.
pub const MAX_FILES: usize = 10_000;

pub fn run_manifest(args: &Value) -> Result<Value, String> {
    let Some(paths) = args.get("paths").and_then(Value::as_array) else {
        return Err("paths is required: a list of files and directories".into());
    };
    if paths.is_empty() || paths.len() > MAX_PATHS {
        return Err(format!("paths must hold 1 to {MAX_PATHS} entries"));
    }
    let inputs = paths
        .iter()
        .enumerate()
        .map(|(i, p)| {
            p.as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("paths[{i}] must be a string, not {}", p.type_name()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let raw = args.get("raw").and_then(Value::as_bool).unwrap_or(false);
    let lines = manifest::build(Path::new("."), &inputs, raw, MAX_FILES)?;
    let text = manifest::text(&lines);
    let stamp = manifest::stamp_of(text.as_bytes())?;
    Ok(Value::obj(vec![
        ("manifest", Value::String(text)),
        ("stamp", Value::String(stamp.to_string())),
        ("files", Value::uint(lines.len() as u64)),
    ]))
}

pub fn run_verify_manifest(args: &Value) -> Result<Value, String> {
    let Some(text) = args.get("manifest").and_then(Value::as_str) else {
        return Err("manifest is required: the manifest text".into());
    };
    let root_arg = args.get("root").and_then(Value::as_str).unwrap_or(".");
    let (_, root) = manifest::contained_dir(Path::new("."), root_arg)?;
    let strict = args.get("strict").and_then(Value::as_bool).unwrap_or(false);
    let lines = manifest::parse_under(text.as_bytes(), MAX_FILES, &root)?;
    let stamp = manifest::stamp_of(text.as_bytes())?;
    let mut ok = 0u64;
    let mut failures = Vec::new();
    for line in &lines {
        let status = manifest::check(&root, line);
        let mut pairs = vec![
            ("path", Value::str(line.path.as_str())),
            ("status", Value::str(status.word())),
            ("expected", Value::String(line.stamp.to_string())),
        ];
        match status {
            Status::Ok => {
                ok += 1;
                continue;
            }
            Status::Mismatch(actual) => pairs.push(("actual", Value::String(actual.to_string()))),
            Status::Missing => {}
            Status::Error(e) => pairs.push(("error", Value::String(e))),
        }
        failures.push(Value::obj(pairs));
    }
    if strict {
        for path in manifest::unlisted(&root, &lines, MAX_FILES)? {
            failures.push(Value::obj(vec![
                ("path", Value::String(path)),
                ("status", Value::str("unlisted")),
            ]));
        }
    }
    Ok(Value::obj(vec![
        ("stamp", Value::String(stamp.to_string())),
        ("all_match", Value::Bool(failures.is_empty())),
        ("checked", Value::uint(lines.len() as u64)),
        ("ok", Value::uint(ok)),
        ("failures", Value::Array(failures)),
    ]))
}
