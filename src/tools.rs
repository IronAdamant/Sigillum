//! The MCP tools. Each tool lists its parameters once, so the schema and the
//! unknown-argument check come from the same table. Every MCP tool is strictly
//! read-only (`readOnlyHint: true`): mutating spec-lock operations (`init`,
//! `apply-unlock`) are CLI-only and NEVER exposed over MCP.

use crate::allowlist;
use crate::guard::{self, RootPolicy};
use crate::json::Value;
use crate::manifest;
use crate::manifest_tools::{run_compare, run_manifest, run_verify_manifest, run_verify_sig};
use crate::spec_lock;
use crate::{canonicalise, hash, stream, Scheme, Stamp};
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

const PROJECT_ROOT: Param = Param {
    name: "project_root",
    kind: "string",
    description: "Optional project directory (defaults to CWD/git root; refuses $HOME and filesystem roots unless allow_home_root is true).",
};
const ALLOW_HOME_ROOT: Param = Param {
    name: "allow_home_root",
    kind: "boolean",
    description:
        "Explicit override allowing $HOME or a filesystem root as project_root. Default false.",
};
const VERBOSE: Param = Param {
    name: "verbose",
    kind: "boolean",
    description:
        "true: return full unclipped JSON payload. Default false: compact <= 2 KB response.",
};
const REQUIRE_SIG: Param = Param {
    name: "require_sig",
    kind: "boolean",
    description: "true: fail closed unless .sigillum/spec-lock.manifest.sig verifies under -n sigillum-spec-lock. Default false.",
};

const CONTENT: Param = Param {
    name: "content",
    kind: "string",
    description: "The text to work on. Give content or path, not both.",
};
const PATH: Param = Param {
    name: "path",
    kind: "string",
    description: "A regular file to read, relative to project_root (no absolute paths, drive letters, `..` or symlinks). Give content or path, not both.",
};
const SCHEME: Param = Param {
    name: "scheme",
    kind: "string",
    description:
        "c1 (text, default; sha256-c1:) or raw (exact bytes; sha256:). Full names also accepted.",
};
const EXPECTED: Param = Param {
    name: "expected",
    kind: "string",
    description: "The stamp to check against, such as sha256-c1:<64 hex>. Bare 64 hex is read under `scheme`.",
};
const ITEMS: Param = Param {
    name: "items",
    kind: "array",
    description: "A batch: list of objects, each with this tool's other parameters.",
};
const PATHS: Param = Param {
    name: "paths",
    kind: "string-array",
    description: "Files and directories relative to project_root (no absolute paths, drive letters or `..`). Skips .git; refuses symlinks.",
};
const RAW: Param = Param {
    name: "raw",
    kind: "boolean",
    description: "true: stamp every file sha256: (exact bytes). Default false: sha256-c1: for UTF-8 text, sha256: for binary.",
};
const MANIFEST: Param = Param {
    name: "manifest",
    kind: "string",
    description: "Manifest text (`<stamp>  <path>` lines) or SHA256SUMS text (`<64 hex>  <path>`).",
};
const ROOT: Param = Param {
    name: "root",
    kind: "string",
    description:
        "Subfolder under project_root that manifest paths are relative to. Default: project_root.",
};
const STRICT: Param = Param {
    name: "strict",
    kind: "boolean",
    description: "true: also fail if unlisted regular files exist under root (skipping .git, refusing symlinks). Default false.",
};
const SIG_PATH: Param = Param {
    name: "path",
    kind: "string",
    description: "File to verify, relative to project_root (no absolute paths, drive letters, `..` or symlinks).",
};
const SIG: Param = Param {
    name: "sig",
    kind: "string",
    description: "Detached OpenSSH signature file, relative to project_root.",
};
const SIGNERS: Param = Param {
    name: "signers",
    kind: "string",
    description: "OpenSSH allowed_signers file, relative to project_root.",
};
const NAMESPACE: Param = Param {
    name: "namespace",
    kind: "string",
    description: "OpenSSH signing namespace (-n). Default: \"sigillum\".",
};
const PRINCIPAL: Param = Param {
    name: "principal",
    kind: "string",
    description: "Expected signer principal. Omit to resolve from allowed_signers.",
};
const SIG_RAW: Param = Param {
    name: "raw",
    kind: "boolean",
    description: "true: verify signature over exact raw bytes (sha256:). Default false: sha256-c1 canonical text.",
};
const CMP_A: Param = Param {
    name: "a",
    kind: "string",
    description:
        "First file, relative to project_root (no absolute paths, drive letters, `..` or symlinks).",
};
const CMP_B: Param = Param {
    name: "b",
    kind: "string",
    description: "Second file, relative to project_root (same rules as a).",
};
const CMP_A_LINES: Param = Param {
    name: "a_lines",
    kind: "string",
    description: "Optional 1-based line range of a: \"N\", \"N-M\" or \"N-\". Default: whole file.",
};
const CMP_B_LINES: Param = Param {
    name: "b_lines",
    kind: "string",
    description: "Optional 1-based line range of b, as a_lines.",
};
const CMP_RAW: Param = Param {
    name: "raw",
    kind: "boolean",
    description:
        "true: compare exact bytes (sha256:). Default false: compare c1 text (sha256-c1:).",
};

pub static TOOLS: &[Tool] = &[
    Tool {
        name: "sigillum_hash",
        description: "Canonicalise content or a file and SHA-256 it (sha256-c1 for text, sha256 for raw). Supports items batch and project_root.",
        params: &[CONTENT, PATH, SCHEME, ITEMS, PROJECT_ROOT, ALLOW_HOME_ROOT, VERBOSE],
        run: run_hash,
    },
    Tool {
        name: "sigillum_verify",
        description: "Check content or a file against an expected stamp (match true/false). Supports items batch and project_root.",
        params: &[CONTENT, PATH, EXPECTED, SCHEME, ITEMS, PROJECT_ROOT, ALLOW_HOME_ROOT, VERBOSE],
        run: run_verify,
    },
    Tool {
        name: "sigillum_canonicalise",
        description: "Return exact c1 canonical text and whether it differs from input.",
        params: &[CONTENT, VERBOSE],
        run: run_canonicalise,
    },
    Tool {
        name: "sigillum_manifest",
        description: "Stamp files/directories into sorted `<stamp>  <path>` lines and the manifest's own stamp.",
        params: &[PATHS, RAW, PROJECT_ROOT, ALLOW_HOME_ROOT, VERBOSE],
        run: run_manifest,
    },
    Tool {
        name: "sigillum_verify_manifest",
        description: "Check every file listed in a manifest or SHA256SUMS text under root (strict fails on unlisted files).",
        params: &[MANIFEST, ROOT, STRICT, PROJECT_ROOT, ALLOW_HOME_ROOT, VERBOSE],
        run: run_verify_manifest,
    },
    Tool {
        name: "sigillum_verify_sig",
        description: "Verify a detached OpenSSH signature via ssh-keygen -Y (c1 default, exact bytes with raw: true). Fails closed.",
        params: &[SIG_PATH, SIG, SIGNERS, NAMESPACE, PRINCIPAL, SIG_RAW, PROJECT_ROOT, ALLOW_HOME_ROOT, VERBOSE],
        run: run_verify_sig,
    },
    Tool {
        name: "sigillum_compare",
        description: "Compare two files (or line ranges) by stamp and report the first differing line and column.",
        params: &[CMP_A, CMP_B, CMP_A_LINES, CMP_B_LINES, CMP_RAW, PROJECT_ROOT, ALLOW_HOME_ROOT, VERBOSE],
        run: run_compare,
    },
    Tool {
        name: "sigillum_verify_spec_lock",
        description: "Read-only verification of <repo>/.sigillum/spec-lock.manifest (+ optional/required OpenSSH .sig under -n sigillum-spec-lock).",
        params: &[PROJECT_ROOT, ALLOW_HOME_ROOT, REQUIRE_SIG, VERBOSE],
        run: spec_lock::run_mcp_verify,
    },
    Tool {
        name: "sigillum_verify_allowlist",
        description: "Read-only verification of hardcoded <repo>/.sigillum/allowlist.json (+ .sig under -n sigillum-allowlist) and live lineSha256 bindings.",
        params: &[PROJECT_ROOT, ALLOW_HOME_ROOT, VERBOSE],
        run: allowlist::run_mcp,
    },
];

pub const READ_ONLY: &[&str] = &[
    "sigillum_hash",
    "sigillum_verify",
    "sigillum_canonicalise",
    "sigillum_manifest",
    "sigillum_verify_manifest",
    "sigillum_verify_sig",
    "sigillum_compare",
    "sigillum_verify_spec_lock",
    "sigillum_verify_allowlist",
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

fn verbose_of(args: &Value) -> bool {
    args.get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn resolve_root_of(args: &Value) -> Result<std::path::PathBuf, String> {
    guard::resolve_project_root(RootPolicy {
        project_root: args.get("project_root").and_then(Value::as_str),
        allow_home_root: args
            .get("allow_home_root")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        prefer_git_root: false,
    })
}

fn stamp_source(
    args: &Value,
    parent_root: Option<&Path>,
    scheme: Scheme,
) -> Result<(Stamp, Option<String>), String> {
    if args.get("project_root").is_some() && args.get("content").is_some() {
        let _ = resolve_root_of(args)?;
    }
    match (args.get("content"), args.get("path")) {
        (Some(_), Some(_)) => Err("give content or path, not both".into()),
        (None, None) => Err("give content or path".into()),
        (Some(c), None) => {
            let stamp = hash(c.as_str().unwrap_or_default().as_bytes(), scheme)
                .map_err(|e| e.to_string())?;
            Ok((stamp, None))
        }
        (None, Some(p)) => {
            let given = p.as_str().unwrap_or_default();
            let owned_root;
            let root = match parent_root {
                Some(r) if args.get("project_root").is_none() => r,
                _ => {
                    owned_root = resolve_root_of(args)?;
                    owned_root.as_path()
                }
            };
            let (rel, full) = manifest::contained_file(root, given)?;
            let stamp = if scheme == Scheme::Raw {
                stream::raw_file(&full).map_err(|e| format!("cannot read {given}: {e}"))?
            } else {
                let bytes =
                    std::fs::read(&full).map_err(|e| format!("cannot read {given}: {e}"))?;
                hash(&bytes, Scheme::C1).map_err(|e| e.to_string())?
            };
            Ok((stamp, Some(rel)))
        }
    }
}

fn batch(
    tool: &Tool,
    args: &Value,
    one: fn(&Value, Option<&Path>) -> Result<Value, String>,
    summary: fn(&[Value]) -> Vec<(&'static str, Value)>,
) -> Result<Value, String> {
    let verbose = verbose_of(args);
    let Some(items) = args.get("items") else {
        return Ok(guard::shape_value(one(args, None)?, verbose));
    };
    let parent_root = if args.get("project_root").is_some() {
        Some(resolve_root_of(args)?)
    } else {
        None
    };
    if let Value::Object(pairs) = args {
        if let Some((k, _)) = pairs.iter().find(|(k, _)| {
            !matches!(
                k.as_str(),
                "items" | "project_root" | "allow_home_root" | "verbose"
            )
        }) {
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
                Value::Object(_) => one(item, parent_root.as_deref()),
                _ => Err("each item must be an object".into()),
            })
            .map_err(|e| format!("item {i}: {e}"))?;
        results.push(r);
    }
    let mut pairs = summary(&results);
    pairs.push(("results", Value::Array(results)));
    Ok(guard::shape_value(Value::obj(pairs), verbose))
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

fn hash_one(args: &Value, parent_root: Option<&Path>) -> Result<Value, String> {
    let scheme = scheme_of(args)?;
    let (stamp, path) = stamp_source(args, parent_root, scheme)?;
    Ok(with_path(
        vec![("stamp", Value::String(stamp.to_string()))],
        path,
    ))
}

fn run_hash(args: &Value) -> Result<Value, String> {
    batch(tool("sigillum_hash"), args, hash_one, |_| vec![])
}

fn verify_one(args: &Value, parent_root: Option<&Path>) -> Result<Value, String> {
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
    let (actual, path) = stamp_source(args, parent_root, expected.scheme)?;
    Ok(with_path(
        vec![
            ("match", Value::Bool(actual == expected)),
            ("expected", Value::String(expected.to_string())),
            ("actual", Value::String(actual.to_string())),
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
    let val = Value::obj(vec![
        ("canonical", Value::String(text)),
        ("changed", Value::Bool(changed)),
    ]);
    Ok(guard::shape_value(val, verbose_of(args)))
}
