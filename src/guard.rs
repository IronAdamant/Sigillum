//! Shared security guards, root resolution, OS account signers lookup,
//! interactive-TTY human gate, and compact output shaping for Sigillum.
//!
//! First principles:
//! 1. Never trust `$HOME`/`USERPROFILE` environment variables when locating the
//!    shared human trust anchor (`<os-home>/.config/sigillum/allowed_signers`);
//!    query the OS account record directly and refuse symlinks on every segment.
//! 2. Never root operations at `$HOME` or a filesystem root unless the caller
//!    explicitly passes `allow_home_root: true` (`--allow-home-root`).
//! 3. Mutating trust-anchor CLI commands (`spec-lock init`, `spec-lock apply-unlock`)
//!    require an interactive human terminal and refuse agent session environments.

use crate::json::Value;
use crate::velum::compact::{self, CompactConfig};
use crate::velum::json::JsonValue;
use crate::velum::root::{self, RootError};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

/// Relative segments under `<os-home>` for the shared human trust anchor.
pub const SIGNERS_REL_PARTS: &[&str] = &[".config", "sigillum", "allowed_signers"];

/// Structured configuration for resolving a per-call project root.
#[derive(Debug, Clone, Copy)]
pub struct RootPolicy<'a> {
    pub project_root: Option<&'a str>,
    pub allow_home_root: bool,
    pub prefer_git_root: bool,
}

/// Resolve and validate the active project root using embedded `velum::root`.
///
/// Hard-refuses `$HOME` (`USERPROFILE`, `HOME`, `C:\Users\*`, `/Users/*`,
/// `/home/*`) and filesystem roots (`C:\`, `/`) unless `allow_home_root` is
/// explicitly true. When `prefer_git_root` is true, discovers the nearest
/// enclosing `.git` root (falling back to the validated non-git directory when
/// no `.git` exists above it, while still enforcing `$HOME`/root refusal).
pub fn resolve_project_root(policy: RootPolicy<'_>) -> Result<PathBuf, String> {
    let base = match policy.project_root {
        Some(raw) => PathBuf::from(raw),
        None => std::env::current_dir()
            .map_err(|e| format!("cannot read current working directory: {e}"))?,
    };
    let validated =
        root::validate_root_path(&base, policy.allow_home_root).map_err(|e| e.to_string())?;
    let abs = if validated.is_absolute() {
        validated
    } else {
        std::env::current_dir()
            .map(|cwd| root::strip_verbatim_prefix(&cwd.join(&validated)))
            .unwrap_or(validated)
    };
    let abs = root::validate_root_path(&abs, policy.allow_home_root).map_err(|e| e.to_string())?;
    if !abs.is_dir() {
        return Err(format!(
            "project_root {} is not an existing directory",
            abs.display()
        ));
    }
    if policy.prefer_git_root {
        match root::discover_git_root(&abs, policy.allow_home_root) {
            Ok(git_root) => return Ok(git_root),
            Err(RootError::NotGitRepo(_)) => return Ok(abs),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(abs)
}

/// Enforce the interactive human terminal gate for `spec-lock init` and
/// `spec-lock apply-unlock`.
///
/// Refuses execution whenever stdin/stdout is not an interactive terminal OR
/// any agent session environment variable (`CLAUDECODE`, `CLAUDE_CODE_*`,
/// `ANTIGRAVITY_*`, `MEM_HARNESS=1`) is set.
pub fn require_interactive_human(action: &str) -> Result<(), String> {
    let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let envs: Vec<(String, String)> = std::env::vars().collect();
    check_human_gate_with(action, is_tty, &envs)
}

/// Pure, deterministic core of [`require_interactive_human`] for unit testing.
pub fn check_human_gate_with(
    action: &str,
    is_tty: bool,
    envs: &[(String, String)],
) -> Result<(), String> {
    for (k, v) in envs {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        let upper = k.to_ascii_uppercase();
        let blocked = upper == "CLAUDECODE"
            || upper.starts_with("CLAUDE_CODE_")
            || upper.starts_with("ANTIGRAVITY_")
            || upper.starts_with("LEGATUS_")
            || upper.starts_with("MEM_HARNESS_")
            || (upper == "MEM_HARNESS" && (trimmed == "1" || trimmed.eq_ignore_ascii_case("true")));
        if blocked {
            return Err(format!(
                "{action} refused: agent session environment variable {k} is set (must be run directly by a human operator at an interactive terminal)"
            ));
        }
    }
    if !is_tty {
        return Err(format!(
            "{action} refused: requires an interactive terminal (TTY on stdin and stdout); cannot be run non-interactively or by an automated agent"
        ));
    }
    Ok(())
}

/// Inspect `<os-home>/.config/sigillum/allowed_signers` (or a test override),
/// refusing symlinks on every segment and refusing non-regular files.
pub fn resolve_signers_file(signers_override: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = signers_override {
        return inspect_explicit_signers(p);
    }
    let home = os_home_dir()
        .ok_or_else(|| "cannot locate OS account home directory for allowed_signers".to_string())?;
    let mut cur = home;
    for (idx, part) in SIGNERS_REL_PARTS.iter().enumerate() {
        cur.push(part);
        let is_last = idx + 1 == SIGNERS_REL_PARTS.len();
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!("allowed_signers not found at {}", cur.display()));
            }
            Err(e) => return Err(format!("cannot stat {}: {e}", cur.display())),
            Ok(meta) if crate::ssh_exec::is_symlink_or_reparse(&meta) => {
                return Err(format!(
                    "{} is a symbolic link; refusing to follow it for allowed_signers",
                    cur.display()
                ));
            }
            Ok(meta) if !is_last && !meta.is_dir() => {
                return Err(format!("{} is not a directory", cur.display()));
            }
            Ok(meta) if is_last && !meta.is_file() => {
                return Err(format!("{} is not a regular file", cur.display()));
            }
            Ok(_) => {}
        }
    }
    Ok(root::strip_verbatim_prefix(&cur))
}

fn inspect_explicit_signers(path: &Path) -> Result<PathBuf, String> {
    let label = path.display().to_string();
    crate::verify_sig::check_abs_ancestors(path, &label)?;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(format!("allowed_signers not found at {}", path.display()))
        }
        Err(e) => Err(format!("cannot stat {}: {e}", path.display())),
        Ok(meta) if crate::ssh_exec::is_symlink_or_reparse(&meta) => Err(format!(
            "{} is a symbolic link; refusing to follow it",
            path.display()
        )),
        Ok(meta) if !meta.is_file() => Err(format!("{} is not a regular file", path.display())),
        Ok(_) => Ok(root::strip_verbatim_prefix(path)),
    }
}

/// Shape a Sigillum JSON [`Value`] using `velum::compact` (`<= 2048` bytes by
/// default; full payload untouched when `verbose == true`).
pub fn shape_value(val: Value, verbose: bool) -> Value {
    if verbose {
        return val;
    }
    let raw = val.to_json();
    if raw.len() <= compact::DEFAULT_MAX_BYTES {
        return val;
    }
    let Ok(vj) = JsonValue::parse(&raw) else {
        return val;
    };
    let shaped = compact::shape_json_object(vj, &CompactConfig::default());
    crate::json::parse(&shaped.serialized).unwrap_or(val)
}

/// Resolve the OS account home directory without trusting `HOME` / `USERPROFILE`.
pub fn os_home_dir() -> Option<PathBuf> {
    let dir = os_home_dir_inner()?;
    if dir.is_absolute() {
        Some(root::strip_verbatim_prefix(&dir))
    } else {
        None
    }
}

#[cfg(windows)]
fn os_home_dir_inner() -> Option<PathBuf> {
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;

    const TOKEN_QUERY: u32 = 0x0008;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
    }
    #[link(name = "userenv")]
    extern "system" {
        fn GetUserProfileDirectoryW(
            token: *mut c_void,
            profile_dir: *mut u16,
            size: *mut u32,
        ) -> i32;
    }

    let mut token: *mut c_void = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle
    // and `token` receives the opened token handle for `TOKEN_QUERY`.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return None;
    }

    struct TokenGuard(*mut c_void);
    impl Drop for TokenGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid handle returned by `OpenProcessToken`.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    let _guard = TokenGuard(token);

    let mut size: u32 = 0;
    // SAFETY: Passing NULL with `size = 0` queries the required buffer size.
    unsafe {
        GetUserProfileDirectoryW(token, std::ptr::null_mut(), &mut size);
    }
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u16; size as usize];
    // SAFETY: `buf` has length `size` UTF-16 code units.
    if unsafe { GetUserProfileDirectoryW(token, buf.as_mut_ptr(), &mut size) } == 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    if end == 0 {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(&buf[..end])))
}

#[cfg(unix)]
fn os_home_dir_inner() -> Option<PathBuf> {
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved = std::env::var_os("HOME");
    std::env::remove_var("HOME");
    #[allow(
        deprecated,
        reason = "std::env::home_dir queries getpwuid_r when HOME is unset without relying on platform-specific passwd struct layout"
    )]
    let home = std::env::home_dir();
    if let Some(val) = saved {
        std::env::set_var("HOME", val);
    }
    home
}

#[cfg(not(any(windows, unix)))]
fn os_home_dir_inner() -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_gate_refuses_agent_env_vars_and_non_tty() {
        assert!(check_human_gate_with("init", true, &[]).is_ok());
        assert!(check_human_gate_with("init", false, &[]).is_err());
        for (k, v) in [
            ("CLAUDECODE", "1"),
            ("claudecode", "1"),
            ("CLAUDE_CODE_SESSION", "abc"),
            ("Claude_Code_Session", "abc"),
            ("ANTIGRAVITY_CLI", "1"),
            ("antigravity_session", "1"),
            ("MEM_HARNESS", "1"),
            ("mem_harness", "true"),
            ("LEGATUS_SUBAGENT", "1"),
            ("legatus_subagent", "1"),
            ("MEM_HARNESS_SUBAGENT", "1"),
            ("mem_harness_subagent", "1"),
            ("LEGATUS_RUN_ID", "run-1"),
            ("MEM_HARNESS_SESSION", "sess-1"),
        ] {
            let err = check_human_gate_with("init", true, &[(k.into(), v.into())]).unwrap_err();
            assert!(err.contains(k), "{err}");
        }
        assert!(check_human_gate_with("init", true, &[("MEM_HARNESS".into(), "0".into())]).is_ok());
    }

    #[test]
    fn shape_value_compacts_large_payload_unless_verbose() {
        let big = Value::obj(vec![
            ("ok", Value::Bool(true)),
            (
                "items",
                Value::Array(
                    (0..120)
                        .map(|i| Value::str(format!("entry-number-{i:04}-payload")))
                        .collect(),
                ),
            ),
        ]);
        let compact = shape_value(big.clone(), false);
        assert!(compact.to_json().len() <= compact::DEFAULT_MAX_BYTES);
        assert!(compact.get("truncated_count").is_some());
        let full = shape_value(big.clone(), true);
        assert_eq!(full, big);
    }
}
