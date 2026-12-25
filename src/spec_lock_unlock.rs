//! Replay-proof `spec-unlock-v1` unlock application, CLI handlers, and
//! strictly read-only MCP verification handler for Spec-Lock (Idea 1.1).

use crate::guard::{self, RootPolicy};
use crate::json::Value;
use crate::manifest;
use crate::spec_lock::{
    init_manifest, parse_manifest_meta, verify_spec_lock, write_manifest_atomic, MANIFEST_REL,
    MANIFEST_SIG_REL, NAMESPACE,
};
use crate::spec_lock_repo::{
    check_and_record_unlock_ledger, is_sigillum_control_path, verify_unlock_repo_binding,
};
use crate::ssh_exec::{is_symlink_or_reparse, read_capped_file, MAX_POLICY_FILE_BYTES};
use crate::verify_sig;
use crate::{canonicalise, hash, Scheme, Stamp};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// First line of a `spec-unlock-v1` human unlock payload.
pub const UNLOCK_MAGIC: &str = "spec-unlock-v1";
/// First line of a repo-bound `spec-unlock-v2` human unlock payload.
pub const UNLOCK_MAGIC_V2: &str = "spec-unlock-v2";

/// Supported actions inside a `spec-unlock-v1` human unlock payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockAction {
    Modify,
    Add,
    Delete,
}

impl UnlockAction {
    pub fn as_str(self) -> &'static str {
        match self {
            UnlockAction::Modify => "modify",
            UnlockAction::Add => "add",
            UnlockAction::Delete => "delete",
        }
    }
}

/// Parsed replay-proof `spec-unlock-v1`/`v2` payload bound to repository and file stamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockPayload {
    pub action: UnlockAction,
    pub path: String,
    pub before: Option<Stamp>,
    pub after: Option<Stamp>,
    pub reason: String,
    pub repo_id: Option<String>,
    pub manifest_before: Option<Stamp>,
    pub nonce: Option<String>,
}

/// Parse a `spec-unlock-v1` or `spec-unlock-v2` unlock payload strictly.
pub fn parse_unlock_payload(bytes: &[u8]) -> Result<UnlockPayload, String> {
    let canon = canonicalise(bytes, Scheme::C1).map_err(|e| format!("unlock payload: {e}"))?;
    let text = String::from_utf8(canon).map_err(|_| "unlock payload is not UTF-8".to_string())?;
    let mut lines = text.lines();
    let is_v2 = match lines.next() {
        Some(UNLOCK_MAGIC) => false,
        Some(UNLOCK_MAGIC_V2) => true,
        _ => {
            return Err(format!(
                "unlock payload must start with `{UNLOCK_MAGIC}` or `{UNLOCK_MAGIC_V2}`"
            ));
        }
    };
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    for (idx, line) in lines.enumerate() {
        let n = idx + 2;
        if line.trim().is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(format!("unlock payload line {n}: expected `key: value`"));
        };
        let (k, v) = (k.trim(), v.trim());
        if !matches!(
            k,
            "action"
                | "path"
                | "before"
                | "after"
                | "reason"
                | "repo_id"
                | "manifest_before"
                | "nonce"
        ) {
            return Err(format!("unlock payload line {n}: unknown field {k:?}"));
        }
        if fields.insert(k.to_string(), v.to_string()).is_some() {
            return Err(format!("unlock payload line {n}: duplicate field {k:?}"));
        }
    }
    let need = |k: &str| {
        fields
            .get(k)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("unlock payload missing required field {k:?}"))
    };
    let action = match need("action")?.as_str() {
        "modify" => UnlockAction::Modify,
        "add" => UnlockAction::Add,
        "delete" => UnlockAction::Delete,
        other => return Err(format!("unlock payload: invalid action {other:?}")),
    };
    let raw_path = need("path")?;
    let path = manifest::normalise(raw_path)?;
    if path.is_empty() || path != *raw_path {
        return Err(format!(
            "unlock payload: path {raw_path:?} must be canonical repo-relative"
        ));
    }
    if is_sigillum_control_path(&path) {
        return Err(format!(
            "unlock payload: cannot target internal control file {path}"
        ));
    }
    let before = parse_opt_stamp("before", need("before")?)?;
    let after = parse_opt_stamp("after", need("after")?)?;
    let reason = need("reason")?
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(need("reason")?)
        .trim()
        .to_string();
    if reason.is_empty() {
        return Err("unlock payload: reason must not be empty".into());
    }
    let repo_id = match fields.get("repo_id").map(|s| s.trim()) {
        Some(v) if !v.is_empty() && !v.chars().any(char::is_whitespace) => Some(v.to_string()),
        Some(v) => return Err(format!("unlock payload: invalid repo_id {v:?}")),
        None if is_v2 => return Err("spec-unlock-v2 requires `repo_id`".into()),
        None => None,
    };
    let manifest_before = match fields.get("manifest_before") {
        Some(raw) => {
            let st = Stamp::parse(raw.trim())
                .map_err(|e| format!("unlock payload `manifest_before`: {e}"))?;
            if st.scheme != Scheme::C1 {
                return Err("unlock payload `manifest_before` must use sha256-c1".into());
            }
            Some(st)
        }
        None => None,
    };
    let nonce = fields
        .get("nonce")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match action {
        UnlockAction::Modify if before.is_none() || after.is_none() => {
            return Err("modify unlock requires both `before` and `after` sha256-c1 stamps".into());
        }
        UnlockAction::Add if before.is_some() || after.is_none() => {
            return Err("add unlock requires `before: NONE` and an `after` sha256-c1 stamp".into());
        }
        UnlockAction::Delete if before.is_none() || after.is_some() => {
            return Err(
                "delete unlock requires a `before` sha256-c1 stamp and `after: NONE`".into(),
            );
        }
        _ => {}
    }
    Ok(UnlockPayload {
        action,
        path,
        before,
        after,
        reason,
        repo_id,
        manifest_before,
        nonce,
    })
}

fn parse_opt_stamp(field: &str, raw: &str) -> Result<Option<Stamp>, String> {
    if raw == "NONE" {
        return Ok(None);
    }
    let stamp = Stamp::parse(raw).map_err(|e| format!("unlock payload `{field}`: {e}"))?;
    if stamp.scheme != Scheme::C1 {
        return Err(format!("unlock payload `{field}` must use sha256-c1"));
    }
    Ok(Some(stamp))
}

/// Apply a human-signed replay-proof `spec-unlock-v1`/`v2` payload to
/// `.sigillum/spec-lock.manifest`, using the trusted OS-home external ledger.
pub fn apply_unlock(
    root: &Path,
    payload_path: &Path,
    sig_path: &Path,
    signers_override: Option<&Path>,
) -> Result<Value, String> {
    apply_unlock_with_state_dir(root, payload_path, sig_path, signers_override, None)
}

/// Apply a signed `spec-unlock` payload with an explicit library-only
/// `state_dir_override` for isolated tests (CLI always uses `None`).
pub fn apply_unlock_with_state_dir(
    root: &Path,
    payload_path: &Path,
    sig_path: &Path,
    signers_override: Option<&Path>,
    state_dir_override: Option<&Path>,
) -> Result<Value, String> {
    let signers = guard::resolve_signers_file(signers_override)?;
    let payload_label = payload_path.display().to_string();
    let sig_label = sig_path.display().to_string();
    let req = verify_sig::Request {
        path_label: &payload_label,
        target: verify_sig::Target::File(payload_path),
        sig_label: &sig_label,
        sig_path,
        signers_label: "allowed_signers",
        signers_path: &signers,
        namespace: NAMESPACE,
        principal: None,
        raw: false,
    };
    let sig_out = verify_sig::verify_detached(&req)?;
    if !sig_out.valid {
        return Err(format!(
            "unlock signature verification failed: {}",
            sig_out
                .error
                .unwrap_or_else(|| "invalid OpenSSH signature".into())
        ));
    }

    let payload_bytes = read_capped_file(payload_path, &payload_label, MAX_POLICY_FILE_BYTES)?;
    let token_digest = hash(&payload_bytes, Scheme::C1)
        .map_err(|e| format!("unlock payload: {e}"))?
        .to_string();
    let unlock = parse_unlock_payload(&payload_bytes)?;
    let sig_dir = root.join(".sigillum");
    if fs::symlink_metadata(&sig_dir).is_ok_and(|m| is_symlink_or_reparse(&m)) {
        return Err(".sigillum is a symbolic link; refusing to follow it".into());
    }
    let manifest_path = root.join(MANIFEST_REL);
    let manifest_bytes = read_capped_file(&manifest_path, MANIFEST_REL, MAX_POLICY_FILE_BYTES)?;
    let parsed = parse_manifest_meta(&manifest_bytes)?;
    let mut entries = parsed.entries;

    let live_repo_id =
        verify_unlock_repo_binding(root, parsed.repo_id.as_deref(), &manifest_bytes, &unlock)?;

    apply_unlock_mutation(root, &mut entries, &unlock)?;
    let bound_repo = parsed.repo_id.as_deref().unwrap_or(live_repo_id.as_str());
    check_and_record_unlock_ledger(root, &token_digest, &unlock, bound_repo, state_dir_override)?;
    write_manifest_atomic(root, &entries, Some(bound_repo))?;

    let sig_file = root.join(MANIFEST_SIG_REL);
    let resign_required = match fs::symlink_metadata(&sig_file) {
        Ok(m) if !is_symlink_or_reparse(&m) => fs::remove_file(&sig_file).is_ok(),
        _ => false,
    };
    Ok(Value::obj(vec![
        ("schema_version", Value::uint(1)),
        ("status", Value::str("applied")),
        ("action", Value::str(unlock.action.as_str())),
        ("path", Value::str(unlock.path.as_str())),
        ("reason", Value::str(unlock.reason.as_str())),
        ("repo_id", Value::str(bound_repo)),
        (
            "principal",
            sig_out.principal.map(Value::String).unwrap_or(Value::Null),
        ),
        ("locked_count", Value::uint(entries.len() as u64)),
        ("resign_required", Value::Bool(resign_required)),
    ]))
}

fn apply_unlock_mutation(
    root: &Path,
    entries: &mut BTreeMap<String, Stamp>,
    unlock: &UnlockPayload,
) -> Result<(), String> {
    let check_live = |expected_after: Stamp| -> Result<(), String> {
        let (_, full) = manifest::contained_file(root, &unlock.path)?;
        let bytes = fs::read(&full).map_err(|e| format!("cannot read {}: {e}", unlock.path))?;
        let live = hash(&bytes, Scheme::C1).map_err(|e| e.to_string())?;
        if live != expected_after {
            return Err(format!(
                "unlock rejected (after mismatch): disk file has {live}, payload expects {expected_after}"
            ));
        }
        Ok(())
    };
    match unlock.action {
        UnlockAction::Modify => {
            let before = unlock.before.expect("validated");
            let after = unlock.after.expect("validated");
            let current = entries.get(&unlock.path).ok_or_else(|| {
                format!("unlock rejected: {} is not in {MANIFEST_REL}", unlock.path)
            })?;
            if *current != before {
                return Err(format!(
                    "unlock rejected (replay/before mismatch): manifest has {current}, payload expects {before}"
                ));
            }
            check_live(after)?;
            entries.insert(unlock.path.clone(), after);
        }
        UnlockAction::Add => {
            let after = unlock.after.expect("validated");
            if entries.contains_key(&unlock.path) {
                return Err(format!(
                    "unlock rejected: {} is already locked in {MANIFEST_REL}",
                    unlock.path
                ));
            }
            check_live(after)?;
            entries.insert(unlock.path.clone(), after);
        }
        UnlockAction::Delete => {
            let before = unlock.before.expect("validated");
            let current = entries.get(&unlock.path).ok_or_else(|| {
                format!("unlock rejected: {} is not in {MANIFEST_REL}", unlock.path)
            })?;
            if *current != before {
                return Err(format!(
                    "unlock rejected (replay/before mismatch): manifest has {current}, payload expects {before}"
                ));
            }
            if fs::symlink_metadata(manifest::under(root, &unlock.path)).is_ok() {
                return Err(format!(
                    "unlock rejected: {} still exists on disk",
                    unlock.path
                ));
            }
            entries.remove(&unlock.path);
            if entries.is_empty() {
                return Err("unlock rejected: cannot remove the last locked file".into());
            }
        }
    }
    Ok(())
}

/// CLI entrypoint for `sigillum spec-lock init|verify|apply-unlock`.
pub fn cli(rest: &[String]) -> Result<i32, String> {
    let Some((sub, args)) = rest.split_first() else {
        return Err("spec-lock requires a subcommand: init, verify, or apply-unlock".into());
    };
    match sub.as_str() {
        "init" => cli_init(args),
        "verify" => cli_verify(args),
        "apply-unlock" => cli_apply_unlock(args),
        other => Err(format!(
            "unknown spec-lock subcommand {other:?} (expected init, verify, or apply-unlock)"
        )),
    }
}

fn cli_init(args: &[String]) -> Result<i32, String> {
    guard::require_interactive_human("sigillum spec-lock init")?;
    let (mut paths, mut project_root, mut allow_home_root, mut json) =
        (Vec::new(), None, false, false);
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--paths" => {
                let mut got = false;
                while let Some(next) = it.peek() {
                    if next.starts_with('-') {
                        break;
                    }
                    paths.push(it.next().unwrap().clone());
                    got = true;
                }
                if !got {
                    return Err("--paths requires at least one file, directory, or glob".into());
                }
            }
            "--project-root" => {
                project_root = Some(it.next().ok_or("--project-root needs DIR")?.as_str());
            }
            "--allow-home-root" => allow_home_root = true,
            "--json" => json = true,
            f if f.starts_with('-') => return Err(format!("unknown option {f:?}")),
            other => paths.push(other.to_string()),
        }
    }
    let root = guard::resolve_project_root(RootPolicy {
        project_root,
        allow_home_root,
        prefer_git_root: true,
    })?;
    let (dest, count) = init_manifest(&root, &paths)?;
    if json {
        println!(
            "{}",
            Value::obj(vec![
                ("schema_version", Value::uint(1)),
                ("status", Value::str("initialized")),
                ("manifest", Value::str(dest.display().to_string())),
                ("locked_count", Value::uint(count as u64)),
            ])
            .to_json()
        );
    } else {
        println!("OK  {} ({count} locked file(s))", dest.display());
    }
    Ok(0)
}

fn cli_verify(args: &[String]) -> Result<i32, String> {
    let (mut require_sig, mut project_root, mut allow_home_root, mut json, mut verbose) =
        (false, None, false, false, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--require-sig" => require_sig = true,
            "--project-root" => {
                project_root = Some(it.next().ok_or("--project-root needs DIR")?.as_str());
            }
            "--allow-home-root" => allow_home_root = true,
            "--json" => json = true,
            "--verbose" => verbose = true,
            f => return Err(format!("unknown option {f:?}")),
        }
    }
    let root = guard::resolve_project_root(RootPolicy {
        project_root,
        allow_home_root,
        prefer_git_root: true,
    })?;
    let report = verify_spec_lock(&root, require_sig, None)?;
    if json {
        println!(
            "{}",
            guard::shape_value(report.to_value(), verbose).to_json()
        );
    } else {
        println!(
            "{}  locked={}  sig_verified={}  violations={}",
            report.status.to_ascii_uppercase(),
            report.locked_count,
            report.signature_verified,
            report.violations.len()
        );
        for v in &report.violations {
            println!("  {}  {}", v.kind.to_ascii_uppercase(), v.path);
        }
        if let Some(err) = &report.error {
            eprintln!("sigillum: {err}");
        }
    }
    Ok(report.exit_code(require_sig))
}

fn cli_apply_unlock(args: &[String]) -> Result<i32, String> {
    guard::require_interactive_human("sigillum spec-lock apply-unlock")?;
    let (mut payload, mut sig, mut project_root, mut allow_home_root, mut json) =
        (None, None, None, false, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--payload" => payload = Some(it.next().ok_or("--payload needs FILE")?.as_str()),
            "--sig" => sig = Some(it.next().ok_or("--sig needs FILE")?.as_str()),
            "--project-root" => {
                project_root = Some(it.next().ok_or("--project-root needs DIR")?.as_str());
            }
            "--allow-home-root" => allow_home_root = true,
            "--json" => json = true,
            f => return Err(format!("unknown option {f:?}")),
        }
    }
    let payload_file = verify_sig::check_cli_file(payload.ok_or("--payload is required")?)?;
    let sig_file = verify_sig::check_cli_file(sig.ok_or("--sig is required")?)?;
    let root = guard::resolve_project_root(RootPolicy {
        project_root,
        allow_home_root,
        prefer_git_root: true,
    })?;
    let out = apply_unlock(&root, &payload_file, &sig_file, None)?;
    if json {
        println!("{}", out.to_json());
    } else {
        println!(
            "OK  unlocked {} ({})",
            out.get("path").and_then(Value::as_str).unwrap_or(""),
            out.get("action").and_then(Value::as_str).unwrap_or("")
        );
    }
    Ok(0)
}

/// Strictly read-only MCP handler for `sigillum_verify_spec_lock`.
pub fn run_mcp_verify(args: &Value) -> Result<Value, String> {
    let root = guard::resolve_project_root(RootPolicy {
        project_root: args.get("project_root").and_then(Value::as_str),
        allow_home_root: args
            .get("allow_home_root")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        prefer_git_root: true,
    })?;
    let require_sig = args
        .get("require_sig")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let verbose = args
        .get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let report = verify_spec_lock(&root, require_sig, None)?;
    Ok(guard::shape_value(report.to_value(), verbose))
}
