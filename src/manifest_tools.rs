//! The manifest MCP tools: `sigillum_manifest` and
//! `sigillum_verify_manifest`. Both read files only, enforce per-call
//! `project_root` (`$HOME`/root refusal), and shape output compact-by-default.

use crate::guard::{self, RootPolicy};
use crate::json::Value;
use crate::manifest::{self, Status};
use crate::{compare, verify_sig};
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
    let verbose = args
        .get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let root = guard::resolve_project_root(RootPolicy {
        project_root: args.get("project_root").and_then(Value::as_str),
        allow_home_root: args
            .get("allow_home_root")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        prefer_git_root: false,
    })?;
    let lines = manifest::build(&root, &inputs, raw, MAX_FILES)?;
    let text = manifest::text(&lines);
    let stamp = manifest::stamp_of(text.as_bytes())?;
    let out = Value::obj(vec![
        ("manifest", Value::String(text)),
        ("stamp", Value::String(stamp.to_string())),
        ("files", Value::uint(lines.len() as u64)),
    ]);
    Ok(guard::shape_value(out, verbose))
}

pub fn run_verify_manifest(args: &Value) -> Result<Value, String> {
    let Some(text) = args.get("manifest").and_then(Value::as_str) else {
        return Err("manifest is required: the manifest text".into());
    };
    let base_root = guard::resolve_project_root(RootPolicy {
        project_root: args.get("project_root").and_then(Value::as_str),
        allow_home_root: args
            .get("allow_home_root")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        prefer_git_root: false,
    })?;
    let root_arg = args.get("root").and_then(Value::as_str).unwrap_or(".");
    let (_, root) = manifest::contained_dir(&base_root, root_arg)?;
    let strict = args.get("strict").and_then(Value::as_bool).unwrap_or(false);
    let verbose = args
        .get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false);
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
    let out = Value::obj(vec![
        ("stamp", Value::String(stamp.to_string())),
        ("all_match", Value::Bool(failures.is_empty())),
        ("checked", Value::uint(lines.len() as u64)),
        ("ok", Value::uint(ok)),
        ("failures", Value::Array(failures)),
    ]);
    Ok(guard::shape_value(out, verbose))
}

pub fn run_verify_sig(args: &Value) -> Result<Value, String> {
    let Some(path_arg) = args.get("path").and_then(Value::as_str) else {
        return Err("path is required".into());
    };
    let Some(sig_arg) = args.get("sig").and_then(Value::as_str) else {
        return Err("sig is required".into());
    };
    let Some(signers_arg) = args.get("signers").and_then(Value::as_str) else {
        return Err("signers is required".into());
    };
    let namespace = args
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or(verify_sig::DEFAULT_NAMESPACE);
    let principal = args.get("principal").and_then(Value::as_str);
    let raw = args.get("raw").and_then(Value::as_bool).unwrap_or(false);
    let verbose = args
        .get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let root = guard::resolve_project_root(RootPolicy {
        project_root: args.get("project_root").and_then(Value::as_str),
        allow_home_root: args
            .get("allow_home_root")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        prefer_git_root: false,
    })?;
    let (path_rel, path_full) = manifest::contained_file(&root, path_arg)?;
    let (sig_rel, sig_full) = manifest::contained_file(&root, sig_arg)?;
    let (signers_rel, signers_full) = manifest::contained_file(&root, signers_arg)?;
    let req = verify_sig::Request {
        path_label: &path_rel,
        target: verify_sig::Target::File(&path_full),
        sig_label: &sig_rel,
        sig_path: &sig_full,
        signers_label: &signers_rel,
        signers_path: &signers_full,
        namespace,
        principal,
        raw,
    };
    let outcome = verify_sig::verify_detached(&req)?;
    Ok(guard::shape_value(outcome.to_value(), verbose))
}

pub fn run_compare(args: &Value) -> Result<Value, String> {
    let arg = |name: &str| args.get(name).and_then(Value::as_str);
    let (Some(a), Some(b)) = (arg("a"), arg("b")) else {
        return Err("a and b are required: the two files to compare".into());
    };
    let lines = |name: &str| arg(name).map(compare::Lines::parse).transpose();
    let (a_lines, b_lines) = (lines("a_lines")?, lines("b_lines")?);
    let raw = args.get("raw").and_then(Value::as_bool).unwrap_or(false);
    let verbose = args
        .get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let root = guard::resolve_project_root(RootPolicy {
        project_root: args.get("project_root").and_then(Value::as_str),
        allow_home_root: args
            .get("allow_home_root")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        prefer_git_root: false,
    })?;
    let (a_rel, a_full) = manifest::contained_file(&root, a)?;
    let (b_rel, b_full) = manifest::contained_file(&root, b)?;
    let read =
        |rel: &str, full: &Path| std::fs::read(full).map_err(|e| format!("cannot read {rel}: {e}"));
    let (a_bytes, b_bytes) = (read(&a_rel, &a_full)?, read(&b_rel, &b_full)?);
    let side = |label, bytes, lines| compare::Side {
        label,
        bytes,
        lines,
    };
    let o = compare::compare(
        &side(&a_rel, &a_bytes, a_lines),
        &side(&b_rel, &b_bytes, b_lines),
        raw,
    )?;
    Ok(guard::shape_value(o.to_value(&a_rel, &b_rel), verbose))
}
