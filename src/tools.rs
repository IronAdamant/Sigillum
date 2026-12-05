//! The MCP tools. Each tool lists its parameters once, so the schema and the
//! unknown-argument check come from the same table.

use crate::json::Value;
use crate::manifest_tools::{run_manifest, run_verify_manifest};
use crate::{canonicalise, hash, verify, Scheme, Stamp};
use std::path::Path;

/// Most items one batched call may carry.
pub const MAX_ITEMS: usize = 1000;

pub struct Param {
    pub name: &'static str,
    pub kind: &'static str,
    pub description: &'static str,
}

pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub params: &'static [Param],
    pub run: fn(&Value) -> Result<Value, String>,
}

const CONTENT: Param = Param {
    name: "content",
    kind: "string",
    description: "The text to work on. Give content or path, not both.",
};
const PATH: Param = Param {
    name: "path",
    kind: "string",
    description:
        "A file to read, relative to the server's working folder. Give content or path, not both.",
};
const SCHEME: Param = Param {
    name: "scheme",
    kind: "string",
    description: "c1 (text, the default; stamps read sha256-c1:) or raw (bytes unchanged, for binary files; stamps read sha256:). Full names also accepted.",
};
const EXPECTED: Param = Param {
    name: "expected",
    kind: "string",
    description: "The stamp to check against, such as sha256-c1:<64 hex>. Bare 64 hex is read under `scheme`.",
};
const ITEMS: Param = Param {
    name: "items",
    kind: "array",
    description: "A batch: a list of objects, each with this tool's other parameters. Use instead of the top-level ones.",
};

const PATHS: Param = Param {
    name: "paths",
    kind: "string-array",
    description: "Files and directories, relative to the server's working folder (no absolute paths, no `..`). Directories are walked, skipping .git; symbolic links are refused. 1 to 1000 entries, at most 10000 files.",
};
const RAW: Param = Param {
    name: "raw",
    kind: "boolean",
    description: "true: stamp every file sha256: (exact bytes). Default false: sha256-c1: for UTF-8 text, sha256: for binary.",
};
const MANIFEST: Param = Param {
    name: "manifest",
    kind: "string",
    description:
        "The manifest text: one `<stamp>  <path>` line per file, as sigillum_manifest returns it.",
};
const ROOT: Param = Param {
    name: "root",
    kind: "string",
    description:
        "The folder the manifest's paths are relative to. Default: the server's working folder.",
};

pub static TOOLS: &[Tool] = &[
    Tool {
        name: "sigillum_hash",
        description: "Canonicalise content (or a file) and SHA-256 it. Returns a stamp (sha256-c1:<64 hex> for text, sha256:<64 hex> for raw) to store next to the content and check later with sigillum_verify.",
        params: &[CONTENT, PATH, SCHEME, ITEMS],
        run: run_hash,
    },
    Tool {
        name: "sigillum_verify",
        description: "Check content (or a file) against a stamp. match true: unchanged since stamped. match false: it drifted, so re-read the source before relying on it. An unknown scheme is an error, not a mismatch.",
        params: &[CONTENT, PATH, EXPECTED, SCHEME, ITEMS],
        run: run_verify,
    },
    Tool {
        name: "sigillum_canonicalise",
        description: "Return the exact text that sigillum_hash hashes under c1 (sha256-c1), and whether it differs from the input. For debugging a surprising mismatch.",
        params: &[CONTENT],
        run: run_canonicalise,
    },
    Tool {
        name: "sigillum_manifest",
        description: "Stamp a set of files at once: one `<stamp>  <path>` line per regular file, sorted by path, and the manifest's own stamp (sha256-c1 of its text). Store the manifest, or deliver it in a done seal as file:<manifest>@<stamp>, and check it later with sigillum_verify_manifest.",
        params: &[PATHS, RAW],
        run: run_manifest,
    },
    Tool {
        name: "sigillum_verify_manifest",
        description: "Check every file a manifest lists. all_match true: none changed. failures lists each file that is a mismatch (with its actual stamp), missing, or could not be checked. An unknown scheme in the manifest is an error, not a mismatch.",
        params: &[MANIFEST, ROOT],
        run: run_verify_manifest,
    },
];

pub const READ_ONLY: &[&str] = &[
    "sigillum_hash",
    "sigillum_verify",
    "sigillum_canonicalise",
    "sigillum_manifest",
    "sigillum_verify_manifest",
];

impl Tool {
    pub fn schema(&self) -> Value {
        let props = self
            .params
            .iter()
            .map(|p| {
                let (kind, items) = match p.kind {
                    "array" => ("array", Some("object")),
                    "string-array" => ("array", Some("string")),
                    k => (k, None),
                };
                let mut pairs = vec![
                    ("type", Value::str(kind)),
                    ("description", Value::str(p.description)),
                ];
                if let Some(item) = items {
                    pairs.push(("items", Value::obj(vec![("type", Value::str(item))])));
                }
                (p.name, Value::obj(pairs))
            })
            .collect();
        Value::obj(vec![
            ("type", Value::str("object")),
            ("properties", Value::obj(props)),
            ("additionalProperties", Value::Bool(false)),
        ])
    }

    /// Check names and types against the table; unknown keys are errors.
    pub fn validate(&self, args: &Value) -> Result<(), String> {
        let pairs = match args {
            Value::Null => return Ok(()),
            Value::Object(p) => p,
            other => {
                return Err(format!(
                    "arguments must be an object, not {}",
                    other.type_name()
                ))
            }
        };
        for (k, v) in pairs {
            let Some(p) = self.params.iter().find(|p| p.name == k) else {
                let names: Vec<&str> = self.params.iter().map(|p| p.name).collect();
                return Err(format!(
                    "unknown argument {k:?}; {} takes {}",
                    self.name,
                    names.join(", ")
                ));
            };
            check_kind(k, p.kind, v)?;
        }
        Ok(())
    }
}

fn check_kind(name: &str, kind: &str, v: &Value) -> Result<(), String> {
    let ok = match kind {
        "string" => matches!(v, Value::String(_)),
        "array" => matches!(v, Value::Array(_)),
        "string-array" => match v {
            Value::Array(items) => items.iter().all(|i| matches!(i, Value::String(_))),
            _ => false,
        },
        "boolean" => matches!(v, Value::Bool(_)),
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        let want = if kind == "string-array" {
            "list of strings"
        } else {
            kind
        };
        Err(format!("{name} must be a {want}, not {}", v.type_name()))
    }
}

fn scheme_of(args: &Value) -> Result<Scheme, String> {
    match args.get("scheme").and_then(Value::as_str) {
        None => Ok(Scheme::C1),
        Some(n) => {
            Scheme::from_arg(n).ok_or_else(|| format!("unknown scheme {n:?}; use c1 or raw"))
        }
    }
}

/// The bytes named by `content` or `path`, and the path if one was given.
fn source(args: &Value) -> Result<(Vec<u8>, Option<String>), String> {
    match (args.get("content"), args.get("path")) {
        (Some(_), Some(_)) => Err("give content or path, not both".into()),
        (None, None) => Err("give content or path".into()),
        (Some(c), None) => Ok((c.as_str().unwrap_or_default().as_bytes().to_vec(), None)),
        (None, Some(p)) => {
            let p = p.as_str().unwrap_or_default();
            std::fs::read(Path::new(p))
                .map(|b| (b, Some(p.to_string())))
                .map_err(|e| format!("cannot read {p}: {e}"))
        }
    }
}

/// Run `one` on the top-level arguments, or on each of `items`.
fn batch(
    tool: &Tool,
    args: &Value,
    one: fn(&Value) -> Result<Value, String>,
    summary: fn(&[Value]) -> Vec<(&'static str, Value)>,
) -> Result<Value, String> {
    let Some(items) = args.get("items") else {
        return one(args);
    };
    if let Value::Object(pairs) = args {
        if let Some((k, _)) = pairs.iter().find(|(k, _)| k != "items") {
            return Err(format!("{k} goes inside each item when items is given"));
        }
    }
    let items = items.as_array().unwrap_or_default();
    if items.is_empty() || items.len() > MAX_ITEMS {
        return Err(format!("items must hold 1 to {MAX_ITEMS} objects"));
    }
    let mut results = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let r = tool
            .validate(item)
            .and_then(|_| match item {
                Value::Object(p) if p.iter().any(|(k, _)| k == "items") => {
                    Err("items cannot nest".into())
                }
                Value::Object(_) => one(item),
                _ => Err("each item must be an object".into()),
            })
            .map_err(|e| format!("item {i}: {e}"))?;
        results.push(r);
    }
    let mut pairs = summary(&results);
    pairs.push(("results", Value::Array(results)));
    Ok(Value::obj(pairs))
}

fn tool(name: &str) -> &'static Tool {
    TOOLS
        .iter()
        .find(|t| t.name == name)
        .expect("tool in table")
}

fn with_path(mut pairs: Vec<(&'static str, Value)>, path: Option<String>) -> Value {
    if let Some(p) = path {
        pairs.insert(0, ("path", Value::String(p)));
    }
    Value::obj(pairs)
}

fn hash_one(args: &Value) -> Result<Value, String> {
    let scheme = scheme_of(args)?;
    let (bytes, path) = source(args)?;
    let stamp = hash(&bytes, scheme).map_err(|e| e.to_string())?;
    Ok(with_path(
        vec![("stamp", Value::String(stamp.to_string()))],
        path,
    ))
}

fn run_hash(args: &Value) -> Result<Value, String> {
    batch(tool("sigillum_hash"), args, hash_one, |_| vec![])
}

fn verify_one(args: &Value) -> Result<Value, String> {
    let scheme = scheme_of(args)?;
    let Some(expected) = args.get("expected").and_then(Value::as_str) else {
        return Err("expected is required".into());
    };
    let expected = Stamp::parse_or_bare(expected, scheme).map_err(|e| e.to_string())?;
    if args.get("scheme").is_some() && expected.scheme != scheme {
        return Err(format!(
            "scheme {} does not agree with the stamp's {}",
            scheme.short(),
            expected.scheme.name()
        ));
    }
    let (bytes, path) = source(args)?;
    let v = verify(&bytes, &expected).map_err(|e| e.to_string())?;
    Ok(with_path(
        vec![
            ("match", Value::Bool(v.matches)),
            ("expected", Value::String(expected.to_string())),
            ("actual", Value::String(v.actual.to_string())),
        ],
        path,
    ))
}

fn run_verify(args: &Value) -> Result<Value, String> {
    batch(tool("sigillum_verify"), args, verify_one, |rs| {
        let all = rs
            .iter()
            .all(|r| r.get("match").and_then(Value::as_bool) == Some(true));
        vec![("all_match", Value::Bool(all))]
    })
}

fn run_canonicalise(args: &Value) -> Result<Value, String> {
    let Some(content) = args.get("content").and_then(Value::as_str) else {
        return Err("content is required".into());
    };
    let out = canonicalise(content.as_bytes(), Scheme::C1).map_err(|e| e.to_string())?;
    let changed = out != content.as_bytes();
    let text = String::from_utf8(out).map_err(|_| "internal error: canonical form is not UTF-8")?;
    Ok(Value::obj(vec![
        ("canonical", Value::String(text)),
        ("changed", Value::Bool(changed)),
    ]))
}
