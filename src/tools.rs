//! The MCP tools. Each tool lists its parameters once, so the schema and the
//! unknown-argument check come from the same table.

use crate::json::Value;
use crate::manifest;
use crate::manifest_tools::{run_manifest, run_verify_manifest};
use crate::{canonicalise, compare, hash, stream, verify_sig, Scheme, Stamp};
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
    description: "A regular file to read, relative to the server's working folder (no absolute paths, drive letters, `..` or symlinks). Give content or path, not both.",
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
    description: "Files and directories, relative to the server's working folder (no absolute paths, drive letters or `..`). Directories are walked, skipping .git; symbolic links are refused. 1 to 1000 entries, at most 10000 files.",
};
const RAW: Param = Param {
    name: "raw",
    kind: "boolean",
    description: "true: stamp every file sha256: (exact bytes). Default false: sha256-c1: for UTF-8 text, sha256: for binary.",
};
const MANIFEST: Param = Param {
    name: "manifest",
    kind: "string",
    description: "The manifest text: one `<stamp>  <path>` line per file, as sigillum_manifest returns it, or the text of a sha256sum file such as SHA256SUMS (`<64 hex>  <path>` or `<64 hex> *<path>` lines, read as sha256: stamps of the exact bytes).",
};
const ROOT: Param = Param {
    name: "root",
    kind: "string",
    description: "The folder the manifest's paths are relative to (relative to the working folder; no absolute paths, drive letters, `..` or symlinks). Default: the working folder.",
};
const STRICT: Param = Param {
    name: "strict",
    kind: "boolean",
    description: "true: also fail if unlisted regular files exist under root (skipping .git, refusing symlinks). Default false.",
};
const SIG_PATH: Param = Param {
    name: "path",
    kind: "string",
    description:
        "File to verify, relative to the working folder (no absolute paths, drive letters, `..` or symlinks).",
};
const SIG: Param = Param {
    name: "sig",
    kind: "string",
    description: "Detached OpenSSH signature file, relative to the working folder (no absolute paths, drive letters, `..` or symlinks).",
};
const SIGNERS: Param = Param {
    name: "signers",
    kind: "string",
    description: "OpenSSH allowed_signers file, relative to the working folder (no absolute paths, drive letters, `..` or symlinks).",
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
    description: "The first file, relative to the working folder (no absolute paths, drive letters, `..` or symlinks).",
};
const CMP_B: Param = Param {
    name: "b",
    kind: "string",
    description: "The second file, relative to the working folder (same rules as a).",
};
const CMP_A_LINES: Param = Param {
    name: "a_lines",
    kind: "string",
    description: "Optional range of a's lines to compare: \"N\", \"N-M\" or \"N-\" (to the end), counting from 1. Default: the whole file.",
};
const CMP_B_LINES: Param = Param {
    name: "b_lines",
    kind: "string",
    description: "Optional range of b's lines, as a_lines.",
};
const CMP_RAW: Param = Param {
    name: "raw",
    kind: "boolean",
    description: "true: compare exact bytes, line endings included (sha256:). Default false: compare the c1 text (sha256-c1:), so CRLF/LF and trailing spaces do not count.",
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
        description: "A delivery arrives: check it in one call before you use it. Pass the manifest or SHA256SUMS text that came with the files; every file it lists is checked under root. all_match true: none changed. failures lists each file that is a mismatch (with its actual stamp), missing, unlisted (when strict is true), or could not be checked. An unknown scheme in the manifest is an error, not a mismatch.",
        params: &[MANIFEST, ROOT, STRICT],
        run: run_verify_manifest,
    },
    Tool {
        name: "sigillum_verify_sig",
        description: "Verify a detached OpenSSH signature over a file via ssh-keygen -Y (sha256-c1 canonical text by default, exact bytes with raw: true). Fails closed on missing ssh-keygen, untrusted signer, wrong namespace, tampered content or symlink.",
        params: &[SIG_PATH, SIG, SIGNERS, NAMESPACE, PRINCIPAL, SIG_RAW],
        run: run_verify_sig,
    },
    Tool {
        name: "sigillum_compare",
        description: "Were these contents moved byte for byte? Compare two files, or a range of lines in each, by stamp. same true: identical (both stamps given). same false: first_difference gives the line in each file and the column where they part, with both lines.",
        params: &[CMP_A, CMP_B, CMP_A_LINES, CMP_B_LINES, CMP_RAW],
        run: run_compare,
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

/// Stamp the bytes named by `content` or `path` under `scheme`, and return
/// the normalised path if one was given. `path` is confined to the working
/// folder with symlink refusal, and `Scheme::Raw` files are streamed.
fn stamp_source(args: &Value, scheme: Scheme) -> Result<(Stamp, Option<String>), String> {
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
            let (rel, full) = manifest::contained_file(Path::new("."), given)?;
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
    let (stamp, path) = stamp_source(args, scheme)?;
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
    let (actual, path) = stamp_source(args, expected.scheme)?;
    Ok(with_path(
        vec![
            ("match", Value::Bool(actual == expected)),
            ("expected", Value::String(expected.to_string())),
            ("actual", Value::String(actual.to_string())),
        ],
        path,
    ))
}

fn run_verify_sig(args: &Value) -> Result<Value, String> {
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

    let cwd = Path::new(".");
    let (path_rel, path_full) = manifest::contained_file(cwd, path_arg)?;
    let (sig_rel, sig_full) = manifest::contained_file(cwd, sig_arg)?;
    let (signers_rel, signers_full) = manifest::contained_file(cwd, signers_arg)?;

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
    Ok(outcome.to_value())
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

fn run_compare(args: &Value) -> Result<Value, String> {
    let arg = |name: &str| args.get(name).and_then(Value::as_str);
    let (Some(a), Some(b)) = (arg("a"), arg("b")) else {
        return Err("a and b are required: the two files to compare".into());
    };
    let lines = |name: &str| arg(name).map(compare::Lines::parse).transpose();
    let (a_lines, b_lines) = (lines("a_lines")?, lines("b_lines")?);
    let raw = args.get("raw").and_then(Value::as_bool).unwrap_or(false);
    let cwd = Path::new(".");
    let (a_rel, a_full) = manifest::contained_file(cwd, a)?;
    let (b_rel, b_full) = manifest::contained_file(cwd, b)?;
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
    Ok(o.to_value(&a_rel, &b_rel))
}
