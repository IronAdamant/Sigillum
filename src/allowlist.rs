//! Idea 1.4 (Law G2): Zero-entry or out-of-band signed, hash-bound allowlist
//! verification (`sigillum verify-allowlist` / `sigillum_verify_allowlist`).
//!
//! Hardcoded path only: `<repo>/.sigillum/allowlist.json` (+ `.sig` strictly
//! under OpenSSH namespace `-n sigillum-allowlist` verified against
//! `<os-home>/.config/sigillum/allowed_signers`). NO `--allowlist` override.

use crate::guard::{self, RootPolicy};
use crate::json::{self, Value};
use crate::manifest;
use crate::ssh_exec::{is_symlink_or_reparse, read_capped_file, MAX_POLICY_FILE_BYTES};
use crate::verify_sig;
use crate::{hash, Scheme, Stamp};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;

/// Hardcoded repository-relative allowlist path (never overridable).
pub const ALLOWLIST_REL: &str = ".sigillum/allowlist.json";
/// Hardcoded repository-relative detached signature path.
pub const ALLOWLIST_SIG_REL: &str = ".sigillum/allowlist.json.sig";
/// Dedicated OpenSSH signing namespace preventing cross-context replay.
pub const NAMESPACE: &str = "sigillum-allowlist";

const ALLOWED_TOP_KEYS: &[&str] = &["schema_version", "repo_id", "entries"];
const ALLOWED_ENTRY_KEYS: &[&str] = &[
    "id",
    "ruleId",
    "path",
    "symbol",
    "line",
    "lineSha256",
    "bodySha256",
    "reason",
];

/// One verified allowlist entry returned to downstream consumers (Chisel/Limes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistEntry {
    pub id: String,
    pub rule_id: String,
    pub path: String,
    pub symbol: String,
    pub line: usize,
    pub line_sha256: Stamp,
    pub body_sha256: Option<Stamp>,
    pub reason: String,
}

impl AllowlistEntry {
    pub fn to_value(&self) -> Value {
        let mut fields = vec![
            ("id", Value::str(self.id.as_str())),
            ("ruleId", Value::str(self.rule_id.as_str())),
            ("path", Value::str(self.path.as_str())),
            ("symbol", Value::str(self.symbol.as_str())),
            ("line", Value::uint(self.line as u64)),
            ("lineSha256", Value::String(self.line_sha256.to_string())),
            ("reason", Value::str(self.reason.as_str())),
        ];
        if let Some(ref body) = self.body_sha256 {
            fields.push(("bodySha256", Value::String(body.to_string())));
        }
        Value::obj(fields)
    }
}

/// One validation violation found while checking `.sigillum/allowlist.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistViolation {
    pub id: String,
    pub path: String,
    pub line: usize,
    pub kind: &'static str,
    pub expected: String,
    pub actual: Option<String>,
}

/// Verification result for `sigillum verify-allowlist` / `sigillum_verify_allowlist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistReport {
    pub status: &'static str,
    pub valid: bool,
    pub signature_verified: bool,
    pub principal: Option<String>,
    pub entries: Vec<AllowlistEntry>,
    pub violations: Vec<AllowlistViolation>,
    pub error: Option<String>,
}

impl AllowlistReport {
    pub fn exit_code(&self) -> i32 {
        if self.valid {
            0
        } else {
            1
        }
    }

    pub fn to_value(&self) -> Value {
        let entries = self.entries.iter().map(AllowlistEntry::to_value).collect();
        let violations = self
            .violations
            .iter()
            .map(|v| {
                Value::obj(vec![
                    ("id", Value::str(v.id.as_str())),
                    ("path", Value::str(v.path.as_str())),
                    ("line", Value::uint(v.line as u64)),
                    ("kind", Value::str(v.kind)),
                    ("expected", Value::str(v.expected.as_str())),
                    (
                        "actual",
                        v.actual.as_deref().map(Value::str).unwrap_or(Value::Null),
                    ),
                ])
            })
            .collect();
        let mut fields = vec![
            ("schema_version", Value::uint(1)),
            ("status", Value::str(self.status)),
            ("valid", Value::Bool(self.valid)),
            ("signature_verified", Value::Bool(self.signature_verified)),
            ("entry_count", Value::uint(self.entries.len() as u64)),
            ("entries", Value::Array(entries)),
            ("violations", Value::Array(violations)),
        ];
        if let Some(who) = &self.principal {
            fields.push(("principal", Value::str(who.as_str())));
        }
        if let Some(err) = &self.error {
            fields.push(("error", Value::str(err.as_str())));
        }
        Value::obj(fields)
    }
}

/// Strictly parse `.sigillum/allowlist.json`, rejecting any unknown field
/// (including self-asserted `"approvedBy"`).
pub fn parse_allowlist(text: &str, root: &Path) -> Result<Vec<AllowlistEntry>, String> {
    parse_allowlist_doc(text, root).map(|(_, entries)| entries)
}

fn parse_allowlist_doc(
    text: &str,
    root: &Path,
) -> Result<(Option<String>, Vec<AllowlistEntry>), String> {
    let doc = json::parse(text).map_err(|e| format!("{ALLOWLIST_REL} is not valid JSON: {e}"))?;
    let Value::Object(top) = &doc else {
        return Err(format!("{ALLOWLIST_REL} must be a JSON object"));
    };
    for (k, _) in top {
        if !ALLOWED_TOP_KEYS.contains(&k.as_str()) {
            return Err(format!(
                "{ALLOWLIST_REL}: unknown field {k:?} rejected (strict schema)"
            ));
        }
    }
    if doc.get("schema_version").and_then(Value::as_u64) != Some(1) {
        return Err(format!("{ALLOWLIST_REL}: schema_version must be 1"));
    }
    let repo_id = match doc.get("repo_id") {
        None => None,
        Some(v) => {
            let s = v
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("{ALLOWLIST_REL}: repo_id must be a non-empty string"))?;
            Some(s.to_string())
        }
    };
    let Some(raw_entries) = doc.get("entries").and_then(Value::as_array) else {
        return Err(format!("{ALLOWLIST_REL}: entries must be an array"));
    };
    let mut seen_ids = BTreeSet::new();
    let mut entries = Vec::with_capacity(raw_entries.len());
    for (idx, item) in raw_entries.iter().enumerate() {
        let entry = parse_entry(item, idx, root)?;
        if !seen_ids.insert(entry.id.clone()) {
            return Err(format!(
                "{ALLOWLIST_REL}: duplicate entry id {:?}",
                entry.id
            ));
        }
        entries.push(entry);
    }
    Ok((repo_id, entries))
}

fn parse_entry(item: &Value, idx: usize, root: &Path) -> Result<AllowlistEntry, String> {
    let Value::Object(pairs) = item else {
        return Err(format!("{ALLOWLIST_REL}: entries[{idx}] must be an object"));
    };
    for (k, _) in pairs {
        if !ALLOWED_ENTRY_KEYS.contains(&k.as_str()) {
            return Err(format!(
                "{ALLOWLIST_REL}: entries[{idx}] contains forbidden/unknown field {k:?}"
            ));
        }
    }
    let req_str = |key: &str| -> Result<String, String> {
        let s = item
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!("{ALLOWLIST_REL}: entries[{idx}].{key} must be a non-empty string")
            })?;
        Ok(s.to_string())
    };
    let raw_path = req_str("path")?;
    let path = manifest::normalise_under(root, &raw_path)
        .map_err(|e| format!("{ALLOWLIST_REL}: entries[{idx}].path: {e}"))?;
    if path.is_empty() {
        return Err(format!(
            "{ALLOWLIST_REL}: entries[{idx}].path names no file"
        ));
    }
    let line = item
        .get("line")
        .and_then(Value::as_u64)
        .filter(|&n| n >= 1)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| format!("{ALLOWLIST_REL}: entries[{idx}].line must be an integer >= 1"))?;
    let line_sha256 = Stamp::parse(&req_str("lineSha256")?)
        .map_err(|e| format!("{ALLOWLIST_REL}: entries[{idx}].lineSha256: {e}"))?;
    if line_sha256.scheme != Scheme::C1 {
        return Err(format!(
            "{ALLOWLIST_REL}: entries[{idx}].lineSha256 must use sha256-c1"
        ));
    }
    let body_sha256 = match item.get("bodySha256") {
        None => None,
        Some(v) => {
            let s = v
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    format!("{ALLOWLIST_REL}: entries[{idx}].bodySha256 must be a non-empty string")
                })?;
            let st = Stamp::parse(s)
                .map_err(|e| format!("{ALLOWLIST_REL}: entries[{idx}].bodySha256: {e}"))?;
            if st.scheme != Scheme::C1 {
                return Err(format!(
                    "{ALLOWLIST_REL}: entries[{idx}].bodySha256 must use sha256-c1"
                ));
            }
            Some(st)
        }
    };
    Ok(AllowlistEntry {
        id: req_str("id")?,
        rule_id: req_str("ruleId")?,
        path,
        symbol: req_str("symbol")?,
        line,
        line_sha256,
        body_sha256,
        reason: req_str("reason")?,
    })
}

/// Compute canonical `sha256-c1` hash of a 1-based line inside `bytes`.
pub fn hash_line_c1(bytes: &[u8], line_no: usize) -> Result<Option<Stamp>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "file is not valid UTF-8".to_string())?;
    let Some(raw_line) = text.split('\n').nth(line_no.saturating_sub(1)) else {
        return Ok(None);
    };
    let clean = raw_line.strip_suffix('\r').unwrap_or(raw_line);
    hash(clean.as_bytes(), Scheme::C1)
        .map(Some)
        .map_err(|e| e.to_string())
}

/// Verify hardcoded `.sigillum/allowlist.json` (+ `.sig` under `-n sigillum-allowlist`).
pub fn verify_allowlist(root: &Path, signers_override: Option<&Path>) -> AllowlistReport {
    if fs::symlink_metadata(root.join(".sigillum")).is_ok_and(|m| is_symlink_or_reparse(&m)) {
        return invalid_report("symlink_rejected", ".sigillum is a symbolic link");
    }
    let file_path = root.join(ALLOWLIST_REL);
    let meta = match fs::symlink_metadata(&file_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return zero_entry_report(),
        Err(e) => {
            return invalid_report(
                "schema_invalid",
                format!("cannot stat {ALLOWLIST_REL}: {e}"),
            )
        }
        Ok(m) => m,
    };
    if is_symlink_or_reparse(&meta) {
        return invalid_report(
            "symlink_rejected",
            format!("{ALLOWLIST_REL} is a symbolic link"),
        );
    }
    if !meta.is_file() {
        return invalid_report(
            "schema_invalid",
            format!("{ALLOWLIST_REL} is not a regular file"),
        );
    }
    let raw_bytes = match read_capped_file(&file_path, ALLOWLIST_REL, MAX_POLICY_FILE_BYTES) {
        Ok(b) => b,
        Err(e) => return invalid_report("schema_invalid", e),
    };
    let text = match String::from_utf8(raw_bytes) {
        Ok(t) => t,
        Err(e) => {
            return invalid_report(
                "schema_invalid",
                format!("{ALLOWLIST_REL} is not valid UTF-8: {e}"),
            )
        }
    };
    let (repo_id, entries) = match parse_allowlist_doc(&text, root) {
        Ok((_, e)) if e.is_empty() => return zero_entry_report(),
        Ok(pair) => pair,
        Err(e) => return invalid_report("schema_invalid", e),
    };
    if let Some(ref expected_repo) = repo_id {
        if let Err(msg) = verify_repo_id(root, expected_repo) {
            return invalid_report("repo_mismatch", msg);
        }
    }
    let principal = match verify_allowlist_sig(root, &file_path, signers_override) {
        Ok(p) => p,
        Err((status, msg)) => return invalid_report(status, msg),
    };
    let violations: Vec<AllowlistViolation> = entries
        .iter()
        .filter_map(|e| check_entry(root, e))
        .collect();
    let valid = violations.is_empty();
    let status = if valid {
        "ok"
    } else if violations.iter().any(|v| v.kind == "symlink_rejected") {
        "symlink_rejected"
    } else {
        "line_drifted"
    };
    AllowlistReport {
        status,
        valid,
        signature_verified: true,
        principal,
        entries,
        violations,
        error: None,
    }
}

fn verify_allowlist_sig(
    root: &Path,
    file_path: &Path,
    signers_override: Option<&Path>,
) -> Result<Option<String>, (&'static str, String)> {
    let sig_path = root.join(ALLOWLIST_SIG_REL);
    match fs::symlink_metadata(&sig_path) {
        Err(_) => {
            return Err((
                "sig_invalid",
                format!(
                    "non-empty {ALLOWLIST_REL} requires detached signature {ALLOWLIST_SIG_REL}"
                ),
            ));
        }
        Ok(m) if is_symlink_or_reparse(&m) => {
            return Err((
                "symlink_rejected",
                format!("{ALLOWLIST_SIG_REL} is a symbolic link"),
            ));
        }
        Ok(m) if !m.is_file() => {
            return Err((
                "sig_invalid",
                format!("{ALLOWLIST_SIG_REL} is not a regular file"),
            ));
        }
        Ok(_) => {}
    }
    let signers = guard::resolve_signers_file(signers_override).map_err(|e| ("sig_invalid", e))?;
    let req = verify_sig::Request {
        path_label: ALLOWLIST_REL,
        target: verify_sig::Target::File(file_path),
        sig_label: ALLOWLIST_SIG_REL,
        sig_path: &sig_path,
        signers_label: "allowed_signers",
        signers_path: &signers,
        namespace: NAMESPACE,
        principal: None,
        raw: false,
    };
    match verify_sig::verify_detached(&req) {
        Ok(out) if out.valid => Ok(out.principal),
        Ok(out) => Err((
            "sig_invalid",
            out.error
                .unwrap_or_else(|| "allowlist signature verification failed".into()),
        )),
        Err(e) => Err(("sig_invalid", e)),
    }
}

fn check_entry(root: &Path, entry: &AllowlistEntry) -> Option<AllowlistViolation> {
    let mk = |kind: &'static str, actual: Option<String>| AllowlistViolation {
        id: entry.id.clone(),
        path: entry.path.clone(),
        line: entry.line,
        kind,
        expected: entry.line_sha256.to_string(),
        actual,
    };
    if manifest::no_links(root, &entry.path).is_err() {
        return Some(mk("symlink_rejected", None));
    }
    let full = manifest::under(root, &entry.path);
    match fs::symlink_metadata(&full) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Some(mk("missing_file", None)),
        Err(_) => return Some(mk("unreadable_file", None)),
        Ok(m) if is_symlink_or_reparse(&m) => return Some(mk("symlink_rejected", None)),
        Ok(m) if !m.is_file() => return Some(mk("unreadable_file", None)),
        Ok(_) => {}
    }
    let Ok(bytes) = fs::read(&full) else {
        return Some(mk("unreadable_file", None));
    };
    match hash_line_c1(&bytes, entry.line) {
        Ok(Some(actual)) if actual == entry.line_sha256 => None,
        Ok(Some(actual)) => Some(mk("line_drifted", Some(actual.to_string()))),
        Ok(None) => Some(mk("missing_line", None)),
        Err(_) => Some(mk("unreadable_file", None)),
    }
}

fn verify_repo_id(root: &Path, expected: &str) -> Result<(), String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["--no-optional-locks", "rev-list", "--max-parents=0", "HEAD"])
        .output()
        .map_err(|e| format!("cannot determine git root commit for repo_id check: {e}"))?;
    if !out.status.success() {
        return Err("allowlist specifies repo_id but repository has no git root commit".into());
    }
    let mut roots: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| l.to_ascii_lowercase())
        .collect();
    roots.sort();
    let expected_norm = expected.trim().to_ascii_lowercase();
    if roots.iter().any(|r| r == &expected_norm) {
        Ok(())
    } else {
        Err(format!(
            "allowlist repo_id {expected:?} does not match repository root commit"
        ))
    }
}

fn zero_entry_report() -> AllowlistReport {
    AllowlistReport {
        status: "zero_entries",
        valid: true,
        signature_verified: false,
        principal: None,
        entries: Vec::new(),
        violations: Vec::new(),
        error: None,
    }
}

fn invalid_report(status: &'static str, error: impl Into<String>) -> AllowlistReport {
    AllowlistReport {
        status,
        valid: false,
        signature_verified: false,
        principal: None,
        entries: Vec::new(),
        violations: Vec::new(),
        error: Some(error.into()),
    }
}

/// CLI entrypoint for `sigillum verify-allowlist` (NO `--allowlist` override!).
pub fn cli(rest: &[String]) -> Result<i32, String> {
    let (mut project_root, mut allow_home_root, mut json, mut verbose) =
        (None, false, false, false);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--project-root" => {
                project_root = Some(it.next().ok_or("--project-root needs DIR")?.as_str());
            }
            "--allow-home-root" => allow_home_root = true,
            "--json" => json = true,
            "--verbose" => verbose = true,
            f if f == "--allowlist" || f.starts_with("--allowlist=") => {
                return Err(
                    "--allowlist override is forbidden (Law G2): allowlist path is hardcoded to .sigillum/allowlist.json"
                        .into(),
                );
            }
            f => return Err(format!("unknown option {f:?}")),
        }
    }
    let root = guard::resolve_project_root(RootPolicy {
        project_root,
        allow_home_root,
        prefer_git_root: true,
    })?;
    let report = verify_allowlist(&root, None);
    if json {
        println!(
            "{}",
            guard::shape_value(report.to_value(), verbose).to_json()
        );
    } else {
        println!(
            "{}  entries={}  sig_verified={}  violations={}",
            report.status.to_ascii_uppercase(),
            report.entries.len(),
            report.signature_verified,
            report.violations.len()
        );
        if let Some(err) = &report.error {
            eprintln!("sigillum: {err}");
        }
    }
    Ok(report.exit_code())
}

/// Strictly read-only MCP handler for `sigillum_verify_allowlist`.
pub fn run_mcp(args: &Value) -> Result<Value, String> {
    let root = guard::resolve_project_root(RootPolicy {
        project_root: args.get("project_root").and_then(Value::as_str),
        allow_home_root: args
            .get("allow_home_root")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        prefer_git_root: true,
    })?;
    let verbose = args
        .get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(guard::shape_value(
        verify_allowlist(&root, None).to_value(),
        verbose,
    ))
}
