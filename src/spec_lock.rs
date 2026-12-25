//! Idea 1.1: Cryptographically enforced Spec-Lock Manifest Mode (`spec-lock`).
//!
//! Core manifest data model, parser, glob initializer, and read-only verifier
//! for `<repo>/.sigillum/spec-lock.manifest` (+ optional `.sig` verified under
//! dedicated OpenSSH namespace `-n sigillum-spec-lock` against
//! `<os-home>/.config/sigillum/allowed_signers`). Replay-proof unlock tokens
//! and CLI/MCP surfaces live in `spec_lock_unlock.rs`.

use crate::guard;
use crate::json::Value;
use crate::manifest;
use crate::spec_lock_repo::{detect_git_repo_id, is_sigillum_control_path};
use crate::ssh_exec::{is_symlink_or_reparse, read_capped_file, MAX_POLICY_FILE_BYTES};
use crate::verify_sig;
use crate::{canonicalise, hash, Scheme, Stamp};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Hardcoded repository-relative path of the spec-lock manifest.
pub const MANIFEST_REL: &str = ".sigillum/spec-lock.manifest";
/// Hardcoded repository-relative path of the detached manifest signature.
pub const MANIFEST_SIG_REL: &str = ".sigillum/spec-lock.manifest.sig";
/// First header line written to `.sigillum/spec-lock.manifest`.
pub const MANIFEST_HEADER: &str = "# sigillum-spec-lock-v1";
/// OpenSSH `-n` namespace dedicated exclusively to Spec-Lock signatures.
pub const NAMESPACE: &str = "sigillum-spec-lock";

pub use crate::spec_lock_repo::{
    external_applied_unlocks_dir, external_applied_unlocks_dir_for, external_unlock_ledger_path,
    external_unlock_ledger_path_for, glob_match, repo_identity, APPLIED_UNLOCKS_REL,
};
pub use crate::spec_lock_unlock::{
    apply_unlock, apply_unlock_with_state_dir, cli, parse_unlock_payload, run_mcp_verify,
    UnlockAction, UnlockPayload, UNLOCK_MAGIC, UNLOCK_MAGIC_V2,
};

/// Parsed `spec-lock.manifest` entries plus optional `# repo-id:` binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedManifest {
    pub entries: BTreeMap<String, Stamp>,
    pub repo_id: Option<String>,
}

/// One violation found while verifying `.sigillum/spec-lock.manifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecViolation {
    pub path: String,
    pub kind: &'static str,
    pub expected: String,
    pub actual: Option<String>,
}

/// Result of `sigillum spec-lock verify` / `sigillum_verify_spec_lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecLockReport {
    pub status: &'static str,
    pub signature_verified: bool,
    pub principal: Option<String>,
    pub locked_count: usize,
    pub violations: Vec<SpecViolation>,
    pub error: Option<String>,
}

impl SpecLockReport {
    pub fn exit_code(&self, require_sig: bool) -> i32 {
        match self.status {
            "ok" => 0,
            "not_configured" if !require_sig => 0,
            _ => 1,
        }
    }

    pub fn to_value(&self) -> Value {
        let viols = self
            .violations
            .iter()
            .map(|v| {
                Value::obj(vec![
                    ("path", Value::str(v.path.as_str())),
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
            ("signature_verified", Value::Bool(self.signature_verified)),
            ("locked_count", Value::uint(self.locked_count as u64)),
            ("violations", Value::Array(viols)),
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

/// Parse a `spec-lock.manifest` text (c1-canonicalised), returning both entries
/// and optional `# repo-id:` metadata.
pub fn parse_manifest_meta(bytes: &[u8]) -> Result<ParsedManifest, String> {
    let canon = canonicalise(bytes, Scheme::C1).map_err(|e| format!("spec-lock manifest: {e}"))?;
    let text =
        String::from_utf8(canon).map_err(|_| "spec-lock manifest is not UTF-8".to_string())?;
    let mut entries = BTreeMap::new();
    let mut repo_id: Option<String> = None;
    for (idx, line) in text.lines().enumerate() {
        let n = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix('#') {
            let body = comment.trim();
            if let Some(ns) = body.strip_prefix("signers-namespace:") {
                let ns = ns.trim();
                if ns != NAMESPACE {
                    return Err(format!(
                        "spec-lock manifest line {n}: unexpected signers-namespace {ns:?}"
                    ));
                }
            } else if let Some(rid) = body.strip_prefix("repo-id:") {
                let rid = rid.trim();
                if rid.is_empty() || rid.chars().any(char::is_whitespace) {
                    return Err(format!(
                        "spec-lock manifest line {n}: invalid repo-id {rid:?}"
                    ));
                }
                if repo_id.replace(rid.to_string()).is_some() {
                    return Err(format!(
                        "spec-lock manifest line {n}: duplicate repo-id header"
                    ));
                }
            }
            continue;
        }
        let Some((stamp_str, path)) = line.split_once("  ") else {
            return Err(format!(
                "spec-lock manifest line {n}: expected `<stamp>  <path>` (two spaces)"
            ));
        };
        let stamp =
            Stamp::parse(stamp_str).map_err(|e| format!("spec-lock manifest line {n}: {e}"))?;
        if stamp.scheme != Scheme::C1 {
            return Err(format!(
                "spec-lock manifest line {n}: spec-lock requires sha256-c1 stamps"
            ));
        }
        let norm =
            manifest::normalise(path).map_err(|e| format!("spec-lock manifest line {n}: {e}"))?;
        if norm.is_empty() || norm != path || path.contains('\\') {
            return Err(format!(
                "spec-lock manifest line {n}: path {path:?} is not in canonical manifest form"
            ));
        }
        if entries.insert(norm, stamp).is_some() {
            return Err(format!(
                "spec-lock manifest line {n}: duplicate path {path}"
            ));
        }
    }
    if entries.is_empty() {
        return Err("spec-lock manifest lists no locked files".into());
    }
    Ok(ParsedManifest { entries, repo_id })
}

/// Parse a `spec-lock.manifest` text (c1-canonicalised).
pub fn parse_manifest(bytes: &[u8]) -> Result<BTreeMap<String, Stamp>, String> {
    parse_manifest_meta(bytes).map(|m| m.entries)
}

/// Format a `spec-lock.manifest` in canonical sorted order.
pub fn render_manifest(entries: &BTreeMap<String, Stamp>) -> String {
    render_manifest_with_repo(entries, None)
}

/// Format a `spec-lock.manifest` with an optional `# repo-id:` header binding.
pub fn render_manifest_with_repo(
    entries: &BTreeMap<String, Stamp>,
    repo_id: Option<&str>,
) -> String {
    use std::fmt::Write;
    let mut out = format!("{MANIFEST_HEADER}\n# signers-namespace: {NAMESPACE}\n");
    if let Some(rid) = repo_id {
        let _ = writeln!(out, "# repo-id: {rid}");
    }
    for (path, stamp) in entries {
        let _ = writeln!(out, "{stamp}  {path}");
    }
    out
}

/// Expand explicit files, directories, and globs (`*`, `**`, `?`) under `root`,
/// refusing symlinks and path escapes, and stamp every matched file `sha256-c1`.
pub fn init_manifest(root: &Path, patterns: &[String]) -> Result<(PathBuf, usize), String> {
    if patterns.is_empty() {
        return Err("spec-lock init requires at least one path or glob (--paths)".into());
    }
    let mut glob_patterns = Vec::new();
    let mut concrete = Vec::new();
    for pat in patterns {
        let norm = pat.replace('\\', "/");
        if norm.starts_with('/')
            || norm.split('/').any(|s| s == "..")
            || (cfg!(windows) && norm.as_bytes().get(1) == Some(&b':'))
        {
            return Err(format!("path {pat:?} escapes repository root"));
        }
        if norm.contains('*') || norm.contains('?') {
            glob_patterns.push(norm.trim_start_matches("./").to_string());
        } else {
            concrete.push(pat.clone());
        }
    }
    let mut matched_paths = Vec::new();
    if !concrete.is_empty() {
        matched_paths.extend(manifest::collect(root, &concrete, 10_000)?);
    }
    if !glob_patterns.is_empty() {
        for rel in manifest::collect(root, &[".".to_string()], 50_000)? {
            if !is_sigillum_control_path(&rel) && glob_patterns.iter().any(|g| glob_match(g, &rel))
            {
                matched_paths.push(rel);
            }
        }
    }
    matched_paths.sort();
    matched_paths.dedup();
    if matched_paths.is_empty() {
        return Err("spec-lock init matched no regular files".into());
    }
    let mut entries = BTreeMap::new();
    for rel in matched_paths {
        if is_sigillum_control_path(&rel) {
            return Err(format!("cannot lock internal control file {rel}"));
        }
        let (_, full) = manifest::contained_file(root, &rel)?;
        let bytes = read_capped_file(&full, &rel, MAX_POLICY_FILE_BYTES)?;
        let stamp = hash(&bytes, Scheme::C1).map_err(|e| format!("{rel}: {e}"))?;
        entries.insert(rel, stamp);
    }
    let rid = repo_identity(root);
    let out_path = write_manifest_atomic(root, &entries, Some(&rid))?;
    Ok((out_path, entries.len()))
}

/// Atomically write `.sigillum/spec-lock.manifest`, refusing symlinks.
pub(crate) fn write_manifest_atomic(
    root: &Path,
    entries: &BTreeMap<String, Stamp>,
    repo_id: Option<&str>,
) -> Result<PathBuf, String> {
    let dir = root.join(".sigillum");
    if let Ok(m) = fs::symlink_metadata(&dir) {
        if is_symlink_or_reparse(&m) || !m.is_dir() {
            return Err(".sigillum is a symlink or non-directory; refusing to write".into());
        }
    } else {
        fs::create_dir_all(&dir).map_err(|e| format!("cannot create .sigillum: {e}"))?;
    }
    let dest = dir.join("spec-lock.manifest");
    if fs::symlink_metadata(&dest).is_ok_and(|m| is_symlink_or_reparse(&m)) {
        return Err(format!(
            "{MANIFEST_REL} is a symbolic link; refusing to write"
        ));
    }
    let tmp = dir.join(format!(".spec-lock.manifest.tmp-{}", std::process::id()));
    fs::write(&tmp, render_manifest_with_repo(entries, repo_id).as_bytes())
        .map_err(|e| format!("cannot write temp manifest: {e}"))?;
    fs::rename(&tmp, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace {MANIFEST_REL}: {e}")
    })?;
    Ok(dest)
}

/// Verify `.sigillum/spec-lock.manifest` (and detached `.sig` when present or
/// `require_sig` is true) strictly read-only.
pub fn verify_spec_lock(
    root: &Path,
    require_sig: bool,
    signers_override: Option<&Path>,
) -> Result<SpecLockReport, String> {
    if fs::symlink_metadata(root.join(".sigillum")).is_ok_and(|m| is_symlink_or_reparse(&m)) {
        return Ok(symlink_report(".sigillum", "directory"));
    }
    let manifest_path = root.join(MANIFEST_REL);
    let meta = match fs::symlink_metadata(&manifest_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(SpecLockReport {
                status: "not_configured",
                signature_verified: false,
                principal: None,
                locked_count: 0,
                violations: Vec::new(),
                error: require_sig.then(|| format!("{MANIFEST_REL} not found (--require-sig)")),
            });
        }
        Err(e) => return Err(format!("cannot stat {MANIFEST_REL}: {e}")),
        Ok(m) => m,
    };
    if is_symlink_or_reparse(&meta) {
        return Ok(symlink_report(MANIFEST_REL, "regular file"));
    }
    if !meta.is_file() {
        return Err(format!("{MANIFEST_REL} is not a regular file"));
    }
    let bytes = read_capped_file(&manifest_path, MANIFEST_REL, MAX_POLICY_FILE_BYTES)?;
    let parsed = parse_manifest_meta(&bytes)?;
    let entries = parsed.entries;

    let live_repo_id = repo_identity(root);
    let sig_exists = fs::symlink_metadata(root.join(MANIFEST_SIG_REL)).is_ok();
    if let Some(ref bound_id) = parsed.repo_id {
        if bound_id != &live_repo_id {
            return Ok(SpecLockReport {
                status: "sig_invalid",
                signature_verified: false,
                principal: None,
                locked_count: entries.len(),
                violations: Vec::new(),
                error: Some(format!(
                    "spec-lock manifest repo-id mismatch: bound to {bound_id}, repository is {live_repo_id}"
                )),
            });
        }
    } else if detect_git_repo_id(root).is_some() && (require_sig || sig_exists) {
        return Ok(SpecLockReport {
            status: "sig_invalid",
            signature_verified: false,
            principal: None,
            locked_count: entries.len(),
            violations: Vec::new(),
            error: Some(
                "signed spec-lock manifest in git repository is missing # repo-id binding".into(),
            ),
        });
    }

    let (sig_verified, principal) =
        match check_manifest_sig(root, &manifest_path, require_sig, signers_override) {
            Ok(pair) => pair,
            Err((viols, err)) => {
                return Ok(SpecLockReport {
                    status: "sig_invalid",
                    signature_verified: false,
                    principal: None,
                    locked_count: entries.len(),
                    violations: viols,
                    error: Some(err),
                });
            }
        };

    let violations: Vec<SpecViolation> = entries
        .iter()
        .filter_map(|(rel, expected)| check_locked_file(root, rel, *expected))
        .collect();
    let status = if violations.is_empty() {
        "ok"
    } else if violations.iter().all(|v| v.kind == "deleted") {
        "missing_file"
    } else {
        "drifted"
    };
    Ok(SpecLockReport {
        status,
        signature_verified: sig_verified,
        principal,
        locked_count: entries.len(),
        violations,
        error: None,
    })
}

fn symlink_report(path: &str, expected: &str) -> SpecLockReport {
    SpecLockReport {
        status: "drifted",
        signature_verified: false,
        principal: None,
        locked_count: 0,
        violations: vec![SpecViolation {
            path: path.into(),
            kind: "symlink_rejected",
            expected: expected.into(),
            actual: None,
        }],
        error: Some(format!("{path} is a symbolic link")),
    }
}

fn check_manifest_sig(
    root: &Path,
    manifest_path: &Path,
    require_sig: bool,
    signers_override: Option<&Path>,
) -> Result<(bool, Option<String>), (Vec<SpecViolation>, String)> {
    let sig_path = root.join(MANIFEST_SIG_REL);
    let sig_meta = fs::symlink_metadata(&sig_path);
    if !require_sig && sig_meta.is_err() {
        return Ok((false, None));
    }
    let meta = sig_meta.map_err(|_| {
        (
            Vec::new(),
            format!("missing signature file {MANIFEST_SIG_REL}"),
        )
    })?;
    if is_symlink_or_reparse(&meta) {
        return Err((
            vec![SpecViolation {
                path: MANIFEST_SIG_REL.into(),
                kind: "symlink_rejected",
                expected: "regular file".into(),
                actual: None,
            }],
            format!("{MANIFEST_SIG_REL} is a symbolic link"),
        ));
    }
    let signers = guard::resolve_signers_file(signers_override).map_err(|e| (Vec::new(), e))?;
    let req = verify_sig::Request {
        path_label: MANIFEST_REL,
        target: verify_sig::Target::File(manifest_path),
        sig_label: MANIFEST_SIG_REL,
        sig_path: &sig_path,
        signers_label: "allowed_signers",
        signers_path: &signers,
        namespace: NAMESPACE,
        principal: None,
        raw: false,
    };
    match verify_sig::verify_detached(&req) {
        Ok(out) if out.valid => Ok((true, out.principal)),
        Ok(out) => Err((
            Vec::new(),
            out.error.unwrap_or_else(|| "signature invalid".into()),
        )),
        Err(e) => Err((Vec::new(), e)),
    }
}

fn check_locked_file(root: &Path, rel: &str, expected: Stamp) -> Option<SpecViolation> {
    let mk = |kind: &'static str, actual: Option<String>| SpecViolation {
        path: rel.to_string(),
        kind,
        expected: expected.to_string(),
        actual,
    };
    if manifest::no_links(root, rel).is_err() {
        return Some(mk("symlink_rejected", None));
    }
    let full = manifest::under(root, rel);
    match fs::symlink_metadata(&full) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(mk("deleted", None)),
        Err(_) => Some(mk("modified", None)),
        Ok(m) if is_symlink_or_reparse(&m) => Some(mk("symlink_rejected", None)),
        Ok(m) if !m.is_file() => Some(mk("modified", None)),
        Ok(_) => {
            let actual = fs::read(&full).ok().and_then(|b| hash(&b, Scheme::C1).ok());
            (actual != Some(expected)).then(|| mk("modified", actual.map(|s| s.to_string())))
        }
    }
}
