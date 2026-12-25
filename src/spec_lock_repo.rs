//! Repository identity binding, replay-prevention unlock ledger, control-path
//! matching, and polynomial-time path glob matching for Spec-Lock.

use crate::git_exec::git_cmd;
use crate::guard;
use crate::json::{self, Value};
use crate::spec_lock::UnlockPayload;
use crate::ssh_exec::{is_symlink_or_reparse, read_capped_file, MAX_POLICY_FILE_BYTES};
use crate::velum::{crypto, root as velum_root};
use crate::{hash, Scheme};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;

/// Append-only ledger of applied unlock token digests preventing revert-and-replay.
pub const APPLIED_UNLOCKS_REL: &str = ".sigillum/applied-unlocks.jsonl";

/// True when `rel` targets `.sigillum` or any file under `.sigillum/` (ASCII case-insensitive).
pub(crate) fn is_sigillum_control_path(rel: &str) -> bool {
    rel.split('/')
        .next()
        .is_some_and(|seg| seg.eq_ignore_ascii_case(".sigillum"))
}

fn canonical_dir_digest(root: &Path) -> String {
    let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut norm = velum_root::normalize_separators(&canon);
    if cfg!(windows) {
        norm.make_ascii_lowercase();
    }
    crypto::sha256_hex(norm.as_bytes())
}

/// Detect the git repository identity (`git-root:<sorted-root-commit-oids>`, or
/// `git-unborn:<canonical-dir-sha256>` when HEAD has no commits yet), or `None`
/// if `root` is not a git repository.
pub(crate) fn detect_git_repo_id(root: &Path) -> Option<String> {
    if !velum_root::has_git_marker(root) {
        return None;
    }
    let out = git_cmd(root).ok().and_then(|mut cmd| {
        cmd.args(["rev-list", "--max-parents=0", "HEAD"])
            .stderr(Stdio::null())
            .output()
            .ok()
    });
    if let Some(o) = out.filter(|o| o.status.success()) {
        if let Ok(text) = std::str::from_utf8(&o.stdout) {
            let mut oids: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            if !oids.is_empty() {
                oids.sort();
                oids.dedup();
                return Some(format!("git-root:{}", oids.join(",")));
            }
        }
    }
    Some(format!("git-unborn:{}", canonical_dir_digest(root)))
}

/// Stable repository identity bound into `spec-lock.manifest` and `spec-unlock` tokens.
pub fn repo_identity(root: &Path) -> String {
    detect_git_repo_id(root).unwrap_or_else(|| format!("dir:{}", canonical_dir_digest(root)))
}

/// Enforce repository identity and optional `manifest_before` bindings on an unlock token.
pub(crate) fn verify_unlock_repo_binding(
    root: &Path,
    manifest_repo_id: Option<&str>,
    manifest_bytes: &[u8],
    unlock: &UnlockPayload,
) -> Result<String, String> {
    let live_repo_id = repo_identity(root);
    if let Some(m_id) = manifest_repo_id {
        if m_id != live_repo_id {
            return Err(format!(
                "unlock rejected (repo mismatch): manifest bound to {m_id}, repository is {live_repo_id}"
            ));
        }
    }
    if let Some(ref u_id) = unlock.repo_id {
        if u_id != &live_repo_id {
            return Err(format!(
                "unlock rejected (cross-repo replay): token bound to {u_id}, repository is {live_repo_id}"
            ));
        }
    } else if detect_git_repo_id(root).is_some() {
        return Err(format!(
            "unlock rejected (cross-repo replay guard): git repository requires `repo_id: {live_repo_id}` in unlock payload"
        ));
    }
    if let Some(expected_mb) = unlock.manifest_before {
        let actual_mb =
            hash(manifest_bytes, Scheme::C1).map_err(|e| format!("spec-lock manifest: {e}"))?;
        if actual_mb != expected_mb {
            return Err(format!(
                "unlock rejected (manifest_before mismatch): manifest has {actual_mb}, payload expects {expected_mb}"
            ));
        }
    }
    Ok(live_repo_id)
}

/// Resolve the trusted user-local externalized anti-replay ledger directory
/// strictly from the OS account profile (`<os_home>/AppData/Local/sigillum/applied-unlocks`
/// on Windows, `<os_home>/.local/state/sigillum/applied-unlocks` on Unix — never
/// trusting caller environment variables such as `SIGILLUM_STATE_DIR`, `LOCALAPPDATA`,
/// `XDG_STATE_HOME`, `HOME`, or `USERPROFILE`), refusing symlinks/reparse points.
pub fn external_applied_unlocks_dir() -> Result<PathBuf, String> {
    external_applied_unlocks_dir_for(None)
}

/// Resolve the externalized anti-replay ledger directory, accepting an explicit
/// library-only `state_root_override` for isolated unit/integration tests (CLI and
/// MCP paths always pass `None` and resolve strictly from [`guard::os_home_dir`]).
pub fn external_applied_unlocks_dir_for(
    state_root_override: Option<&Path>,
) -> Result<PathBuf, String> {
    let dir = match state_root_override {
        Some(base) => {
            let s = base.to_string_lossy();
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err("unsafe path rejected: empty state_dir override".into());
            }
            validate_state_path_syntax(trimmed, "state_dir override")?;
            let p = PathBuf::from(trimmed);
            let abs = if p.is_absolute() {
                p
            } else {
                std::env::current_dir()
                    .map_err(|e| format!("cannot read cwd for state_dir override: {e}"))?
                    .join(p)
            };
            velum_root::strip_verbatim_prefix(&abs).join("applied-unlocks")
        }
        None => default_external_applied_unlocks_dir()?,
    };
    check_safe_dir_chain(&dir, false)?;
    Ok(dir)
}

/// Resolve the user-local externalized anti-replay ledger file path keyed by `sha256(repo_id)`.
pub fn external_unlock_ledger_path(repo_id: &str) -> Result<PathBuf, String> {
    external_unlock_ledger_path_for(repo_id, None)
}

/// Resolve the externalized anti-replay ledger file path keyed by `sha256(repo_id)`
/// using an optional library-only `state_root_override` (`None` in production).
pub fn external_unlock_ledger_path_for(
    repo_id: &str,
    state_root_override: Option<&Path>,
) -> Result<PathBuf, String> {
    let dir = external_applied_unlocks_dir_for(state_root_override)?;
    let key = crypto::sha256_hex(repo_id.as_bytes());
    Ok(dir.join(format!("{key}.jsonl")))
}

fn default_external_applied_unlocks_dir() -> Result<PathBuf, String> {
    let home = guard::os_home_dir().ok_or_else(|| {
        "cannot resolve OS account home directory for external unlock ledger".to_string()
    })?;
    #[cfg(windows)]
    {
        Ok(velum_root::strip_verbatim_prefix(&home)
            .join("AppData")
            .join("Local")
            .join("sigillum")
            .join("applied-unlocks"))
    }
    #[cfg(not(windows))]
    {
        Ok(home
            .join(".local")
            .join("state")
            .join("sigillum")
            .join("applied-unlocks"))
    }
}

fn validate_state_path_syntax(raw: &str, label: &str) -> Result<(), String> {
    if raw.chars().any(|c| c.is_ascii_control()) {
        return Err(format!(
            "unsafe path rejected: {label} contains control characters"
        ));
    }
    if velum_root::is_windows_device_path(raw) {
        return Err(format!(
            "unsafe path rejected: {label} targets a Windows device path"
        ));
    }
    let p = Path::new(raw);
    for comp in p.components() {
        match comp {
            Component::ParentDir => {
                return Err(format!(
                    "unsafe path rejected: {label} must not contain `..`"
                ));
            }
            Component::Normal(seg) if seg.to_string_lossy().contains(':') => {
                return Err(format!(
                    "unsafe path rejected: {label} contains NTFS alternate data stream"
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn check_safe_dir_chain(dir: &Path, create_missing: bool) -> Result<(), String> {
    validate_state_path_syntax(&dir.to_string_lossy(), "external unlock ledger dir")?;
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(
                    "unsafe path rejected: external unlock ledger dir contains `..`".into(),
                );
            }
            Component::Normal(seg) => {
                cur.push(seg);
                #[cfg(target_os = "macos")]
                if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
                    continue;
                }
                match fs::symlink_metadata(&cur) {
                    Ok(m) if is_symlink_or_reparse(&m) => {
                        return Err(format!(
                            "external unlock ledger path {} is a symbolic link or reparse point; refusing to follow it",
                            cur.display()
                        ));
                    }
                    Ok(m) if !m.is_dir() => {
                        return Err(format!(
                            "external unlock ledger path {} is not a directory",
                            cur.display()
                        ));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        if !create_missing {
                            break;
                        }
                        match fs::create_dir(&cur) {
                            Ok(()) => {}
                            Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => {}
                            Err(ce) => {
                                return Err(format!(
                                    "cannot create external unlock ledger dir {}: {ce}",
                                    cur.display()
                                ));
                            }
                        }
                        let meta = fs::symlink_metadata(&cur).map_err(|se| {
                            format!(
                                "cannot verify external unlock ledger dir {}: {se}",
                                cur.display()
                            )
                        })?;
                        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                            return Err(format!(
                                "external unlock ledger path {} is a symbolic link or non-directory",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) => {
                        return Err(format!(
                            "cannot stat external unlock ledger path {}: {e}",
                            cur.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn read_and_check_ledger(path: &Path, label: &str, token_digest: &str) -> Result<String, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("cannot stat {label}: {e}")),
        Ok(m) if is_symlink_or_reparse(&m) => {
            Err(format!("{label} is a symbolic link; refusing to follow it"))
        }
        Ok(m) if !m.is_file() => Err(format!("{label} is not a regular file")),
        Ok(_) => {
            let raw = read_capped_file(path, label, MAX_POLICY_FILE_BYTES)?;
            let existing =
                String::from_utf8(raw).map_err(|_| format!("{label} is not valid UTF-8"))?;
            for line in existing.lines().filter(|l| !l.trim().is_empty()) {
                let parsed =
                    json::parse(line).map_err(|e| format!("corrupt {label} entry: {e}"))?;
                if parsed.get("digest").and_then(Value::as_str) == Some(token_digest) {
                    return Err(format!(
                        "unlock rejected (replay): token {token_digest} was already applied"
                    ));
                }
            }
            Ok(existing)
        }
    }
}

fn append_ledger_atomic(
    parent_dir: &Path,
    ledger: &Path,
    label: &str,
    mut existing: String,
    row: &str,
) -> Result<(), String> {
    if fs::symlink_metadata(ledger).is_ok_and(|m| is_symlink_or_reparse(&m)) {
        return Err(format!("{label} is a symbolic link; refusing to write"));
    }
    if !existing.is_empty() && !existing.ends_with('\n') {
        existing.push('\n');
    }
    existing.push_str(row);
    existing.push('\n');
    let tmp = parent_dir.join(format!(
        ".applied-unlocks.tmp-{}-{}",
        std::process::id(),
        crypto::id_hex(6)
    ));
    fs::write(&tmp, existing.as_bytes()).map_err(|e| format!("cannot write {label}: {e}"))?;
    fs::rename(&tmp, ledger).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace {label}: {e}")
    })
}

/// Reject already-applied unlock token digests across BOTH `.sigillum/applied-unlocks.jsonl`
/// and the user-local externalized anti-replay ledger (keyed by `sha256(repo_id)`), then
/// atomically mirror the applied token digest to both ledgers.
pub(crate) fn check_and_record_unlock_ledger(
    root: &Path,
    token_digest: &str,
    unlock: &UnlockPayload,
    repo_id: &str,
    state_root_override: Option<&Path>,
) -> Result<(), String> {
    let sig_dir = root.join(".sigillum");
    if fs::symlink_metadata(&sig_dir).is_ok_and(|m| is_symlink_or_reparse(&m)) {
        return Err(".sigillum is a symbolic link; refusing to follow it".into());
    }
    let local_ledger = root.join(APPLIED_UNLOCKS_REL);
    let local_existing = read_and_check_ledger(&local_ledger, APPLIED_UNLOCKS_REL, token_digest)?;

    let ext_dir = external_applied_unlocks_dir_for(state_root_override)?;
    let ext_key = crypto::sha256_hex(repo_id.as_bytes());
    let ext_ledger = ext_dir.join(format!("{ext_key}.jsonl"));
    let ext_label = format!("external unlock ledger ({})", ext_ledger.display());
    let ext_existing = read_and_check_ledger(&ext_ledger, &ext_label, token_digest)?;

    let row = Value::obj(vec![
        ("digest", Value::str(token_digest)),
        ("action", Value::str(unlock.action.as_str())),
        ("path", Value::str(unlock.path.as_str())),
        ("repo_id", Value::str(repo_id)),
    ])
    .to_json();

    check_safe_dir_chain(&ext_dir, true)?;
    append_ledger_atomic(&ext_dir, &ext_ledger, &ext_label, ext_existing, &row)?;
    append_ledger_atomic(
        &sig_dir,
        &local_ledger,
        APPLIED_UNLOCKS_REL,
        local_existing,
        &row,
    )
}

/// Pure-`std` polynomial-time path glob matcher supporting `**`, `*`, and `?`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let mut p: Vec<&str> = Vec::new();
    for seg in pattern.split('/').filter(|s| !s.is_empty()) {
        if seg == "**" && p.last() == Some(&"**") {
            continue;
        }
        p.push(seg);
    }
    let t: Vec<&str> = text.split('/').filter(|s| !s.is_empty()).collect();
    match_segs_dp(&p, &t)
}

fn match_segs_dp(p: &[&str], t: &[&str]) -> bool {
    let m = t.len();
    let mut prev = vec![false; m + 1];
    prev[0] = true;
    let mut cur = vec![false; m + 1];
    for &pat in p {
        cur.fill(false);
        if pat == "**" {
            let mut seen = false;
            for j in 0..=m {
                if prev[j] {
                    seen = true;
                }
                cur[j] = seen;
            }
        } else {
            for j in 0..m {
                if prev[j] && match_seg(pat.as_bytes(), t[j].as_bytes()) {
                    cur[j + 1] = true;
                }
            }
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[m]
}

fn match_seg(p: &[u8], t: &[u8]) -> bool {
    let (mut pi, mut ti, mut star_p, mut star_t) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}
