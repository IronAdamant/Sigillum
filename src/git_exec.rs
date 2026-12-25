//! Trusted read-only `git` execution isolated from caller environment hijacking
//! (`GIT_CONFIG_COUNT` -> `core.fsmonitor`, `GIT_CONFIG_GLOBAL`, `GIT_DIR`,
//! `GIT_WORK_TREE`, `GIT_EXEC_PATH`, and spoofed `PATH` `git.cmd`/`.bat`).
//!
//! Resolves the OS `git` binary strictly from fixed system locations (never `PATH`),
//! strips every `GIT_*` variable case-insensitively, pins `PATH` to trusted OS
//! directories, disables system/global git configs, and prepends
//! `--no-optional-locks -c core.fsmonitor=false`.

use crate::ssh_exec::is_symlink_or_reparse;
use crate::velum::root::is_windows_device_path;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Maximum bytes read from `.git/config`, `config.worktree`, or `etc/gitconfig` (256 KiB).
const MAX_GITCONFIG_BYTES: u64 = 256 * 1024;

/// Locate the trusted OS `git` binary strictly from fixed system locations (never `PATH`).
pub fn system_git() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let sys_dir = crate::ssh_exec::windows_system_dir()?;
        let drive = windows_drive_prefix(&sys_dir)?;
        let candidates = [
            format!(r"{drive}\Program Files\Git\cmd\git.exe"),
            format!(r"{drive}\Program Files\Git\mingw64\bin\git.exe"),
            format!(r"{drive}\Program Files\Git\bin\git.exe"),
            format!(r"{drive}\Program Files (x86)\Git\cmd\git.exe"),
            format!(r"{drive}\Program Files (x86)\Git\bin\git.exe"),
        ];
        candidates
            .into_iter()
            .map(PathBuf::from)
            .find(|cand| is_trusted_windows_git(cand))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        const CANDIDATES: &[&str] = &[
            "/usr/bin/git",
            "/bin/git",
            "/usr/local/bin/git",
            "/opt/homebrew/bin/git",
            "/run/current-system/sw/bin/git",
        ];
        for cand in CANDIDATES {
            let path = Path::new(cand);
            if let Ok(meta) = fs::metadata(path) {
                if meta.is_file()
                    && meta.uid() == 0
                    && (meta.mode() & 0o022) == 0
                    && (meta.mode() & 0o111) != 0
                {
                    return Some(path.to_path_buf());
                }
            }
        }
        None
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

/// Build a read-only `git --no-optional-locks -c core.fsmonitor=false -C <repo_root>`
/// command using the trusted OS `git` binary with all `GIT_*` overrides scrubbed
/// case-insensitively and `PATH` pinned to trusted OS directories.
pub fn git_cmd(repo_root: &Path) -> Result<Command, String> {
    let git = system_git()
        .ok_or_else(|| "trusted OS git binary not found at fixed system paths".to_string())?;
    let mut cmd = Command::new(plain_path(&git));
    scrub_git_env(&mut cmd, &git);
    cmd.arg("--no-optional-locks")
        .args(["-c", "core.fsmonitor=false"])
        .arg("-C")
        .arg(plain_path(repo_root))
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_device())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(autocrlf) = resolve_core_autocrlf(repo_root, &git) {
        let arg = match autocrlf {
            "true" => "core.autocrlf=true",
            "input" => "core.autocrlf=input",
            _ => "core.autocrlf=false",
        };
        cmd.args(["-c", arg]);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    Ok(cmd)
}

/// Resolve `core.autocrlf` in pure Rust without invoking `git`: checks local
/// `.git/config` (and linked worktree `commondir`/`config.worktree`) first,
/// falling back to trusted `<GitInstallDir>/etc/gitconfig` (Windows) or
/// root-owned `/etc/gitconfig` (Unix).
pub fn resolve_core_autocrlf(repo_root: &Path, git_bin: &Path) -> Option<&'static str> {
    read_local_core_autocrlf(repo_root).or_else(|| read_system_core_autocrlf(git_bin))
}

/// Parse the last valid `[core]` `autocrlf` value from gitconfig text.
pub fn parse_gitconfig_autocrlf(text: &str) -> Option<&'static str> {
    parse_gitconfig_key(text, "core", "autocrlf")
}

fn parse_gitconfig_key(text: &str, section: &str, key: &str) -> Option<&'static str> {
    let mut in_sec = false;
    let mut result: Option<&'static str> = None;
    for raw_line in text.strip_prefix('\u{feff}').unwrap_or(text).lines() {
        let mut rest = raw_line.trim_start();
        if rest.is_empty() || rest.starts_with('#') || rest.starts_with(';') {
            continue;
        }
        if let Some(after_open) = rest.strip_prefix('[') {
            let Some((header, after_close)) = after_open.split_once(']') else {
                in_sec = false;
                continue;
            };
            in_sec = header.trim().eq_ignore_ascii_case(section);
            rest = after_close.trim_start();
            if rest.is_empty() || rest.starts_with('#') || rest.starts_with(';') {
                continue;
            }
        }
        if !in_sec {
            continue;
        }
        let cleaned = strip_gitconfig_comment(rest).trim();
        if let Some((k, v)) = cleaned.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                if let Some(norm) = normalize_autocrlf(v) {
                    result = Some(norm);
                }
            }
        } else if cleaned.eq_ignore_ascii_case(key) {
            result = Some("true");
        }
    }
    result
}

fn scrub_git_env(cmd: &mut Command, git_bin: &Path) {
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().to_ascii_uppercase().starts_with("GIT_") {
            cmd.env_remove(&k);
        }
    }
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "GIT_NAMESPACE",
        "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        "GIT_SHALLOW_FILE",
        "GIT_GRAFT_FILE",
        "GIT_REPLACE_REF_BASE",
        "GIT_EXTERNAL_DIFF",
    ] {
        cmd.env_remove(var);
    }
    cmd.env("PATH", trusted_path(git_bin));
}

fn trusted_path(git_bin: &Path) -> OsString {
    #[cfg(windows)]
    {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(parent) = git_bin.parent() {
            dirs.push(plain_path(parent));
        }
        if let Some(sys_dir) = crate::ssh_exec::windows_system_dir() {
            dirs.push(plain_path(&sys_dir));
        }
        std::env::join_paths(dirs).unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(parent) = git_bin.parent() {
            dirs.push(parent.to_path_buf());
        }
        dirs.push(PathBuf::from("/usr/bin"));
        dirs.push(PathBuf::from("/bin"));
        std::env::join_paths(dirs).unwrap_or_default()
    }
}

fn plain_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(rest) = s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix("//?/")) {
                if rest.len() >= 4
                    && rest[..3].eq_ignore_ascii_case("unc")
                    && matches!(rest.as_bytes()[3], b'\\' | b'/')
                {
                    return PathBuf::from(format!(r"\\{}", &rest[4..]));
                }
                let bytes = rest.as_bytes();
                if bytes.len() >= 3
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && matches!(bytes[2], b'\\' | b'/')
                {
                    return PathBuf::from(rest);
                }
            }
        }
        path.to_path_buf()
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

const fn null_device() -> &'static str {
    #[cfg(windows)]
    {
        "NUL"
    }
    #[cfg(not(windows))]
    {
        "/dev/null"
    }
}

#[cfg(windows)]
fn is_trusted_windows_git(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if matches!(
            comp,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if is_symlink_or_reparse(&meta) {
            return false;
        }
    }
    fs::symlink_metadata(path)
        .map(|m| !is_symlink_or_reparse(&m) && m.is_file())
        .unwrap_or(false)
}

#[cfg(windows)]
fn windows_drive_prefix(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", bytes[0] as char))
    } else {
        None
    }
}

fn read_local_core_autocrlf(repo_root: &Path) -> Option<&'static str> {
    let (git_dir, common_dir) = find_git_dirs(repo_root)?;
    let common_text = read_small_regular(&common_dir.join("config"), MAX_GITCONFIG_BYTES);
    let mut val = common_text.as_deref().and_then(parse_gitconfig_autocrlf);
    let wt_enabled = common_text
        .as_deref()
        .is_some_and(|t| parse_gitconfig_key(t, "extensions", "worktreeconfig") == Some("true"));
    if git_dir != common_dir || wt_enabled {
        if let Some(wt_val) = read_gitconfig_autocrlf(&git_dir.join("config.worktree"), false) {
            val = Some(wt_val);
        }
    }
    val
}

fn find_git_dirs(start: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut cur = plain_path(start);
    loop {
        let marker = cur.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&marker) {
            if is_symlink_or_reparse(&meta) {
                return None;
            }
            if meta.is_dir() {
                return Some((marker.clone(), marker));
            }
            if !meta.is_file() {
                return None;
            }
            let raw = read_small_regular(&marker, 4096)?;
            let line = raw
                .strip_prefix('\u{feff}')
                .unwrap_or(&raw)
                .lines()
                .find(|l| !l.trim().is_empty())?
                .trim();
            let target = line
                .get(..7)
                .filter(|p| p.eq_ignore_ascii_case("gitdir:"))
                .and_then(|_| line.get(7..))?
                .trim();
            if target.is_empty() || is_windows_device_path(target) {
                return None;
            }
            let git_dir = resolve_rel_path(&cur, Path::new(target))?;
            let gd_meta = fs::symlink_metadata(&git_dir).ok()?;
            if is_symlink_or_reparse(&gd_meta) || !gd_meta.is_dir() {
                return None;
            }
            let common_marker = git_dir.join("commondir");
            let common_dir = match fs::symlink_metadata(&common_marker) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => git_dir.clone(),
                Err(_) => return None,
                Ok(m) if is_symlink_or_reparse(&m) || !m.is_file() => return None,
                Ok(_) => {
                    let s = read_small_regular(&common_marker, 4096)?;
                    let c_target = s.trim();
                    if c_target.is_empty() || is_windows_device_path(c_target) {
                        return None;
                    }
                    let resolved = resolve_rel_path(&git_dir, Path::new(c_target))?;
                    let c_meta = fs::symlink_metadata(&resolved).ok()?;
                    if is_symlink_or_reparse(&c_meta) || !c_meta.is_dir() {
                        return None;
                    }
                    resolved
                }
            };
            return Some((git_dir, common_dir));
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn segment_not_reparse(cur: &Path) -> bool {
    #[cfg(target_os = "macos")]
    if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
        return true;
    }
    fs::symlink_metadata(cur).is_ok_and(|m| !is_symlink_or_reparse(&m))
}

/// Resolve `target` relative to `base`, checking `symlink_metadata` +
/// `is_symlink_or_reparse` on EVERY traversed path component BEFORE calling
/// `fs::canonicalize` so symlinks and Windows NTFS junctions can never be
/// dereferenced silently.
fn resolve_rel_path(base: &Path, target: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut cur = PathBuf::new();
    let step = |cur: &mut PathBuf, comp: Component<'_>| -> bool {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                cur.push(comp.as_os_str());
                true
            }
            Component::CurDir => true,
            Component::ParentDir => {
                cur.pop() && (cur.parent().is_none() || segment_not_reparse(cur))
            }
            Component::Normal(seg) => {
                cur.push(seg);
                segment_not_reparse(cur)
            }
        }
    };
    if !target.is_absolute() {
        for comp in plain_path(base).components() {
            if !step(&mut cur, comp) {
                return None;
            }
        }
    }
    for comp in target.components() {
        if !step(&mut cur, comp) {
            return None;
        }
    }
    fs::canonicalize(&cur).ok().map(|p| plain_path(&p))
}

fn read_system_core_autocrlf(git_bin: &Path) -> Option<&'static str> {
    #[cfg(windows)]
    {
        let base = git_bin.parent()?.parent()?;
        let mut cands = Vec::new();
        let name = base.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if matches!(
            name.to_ascii_lowercase().as_str(),
            "mingw64" | "mingw32" | "usr"
        ) {
            if let Some(root) = base.parent() {
                cands.push(root.join("etc").join("gitconfig"));
            }
        }
        cands.push(base.join("etc").join("gitconfig"));
        cands
            .into_iter()
            .find_map(|c| read_gitconfig_autocrlf(&c, true))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = git_bin;
        let path = Path::new("/etc/gitconfig");
        let meta = fs::symlink_metadata(path).ok()?;
        if is_symlink_or_reparse(&meta)
            || !meta.is_file()
            || meta.uid() != 0
            || (meta.mode() & 0o022) != 0
        {
            return None;
        }
        read_gitconfig_autocrlf(path, true)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = git_bin;
        None
    }
}

fn read_gitconfig_autocrlf(path: &Path, check_ancestors: bool) -> Option<&'static str> {
    if check_ancestors && crate::verify_sig::check_abs_ancestors(path, "gitconfig").is_err() {
        return None;
    }
    let text = read_small_regular(path, MAX_GITCONFIG_BYTES)?;
    parse_gitconfig_autocrlf(&text)
}

fn read_small_regular(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::new();
    File::open(path)
        .ok()?
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    (buf.len() as u64 <= max_bytes).then(|| String::from_utf8_lossy(&buf).into_owned())
}

fn strip_gitconfig_comment(s: &str) -> &str {
    let (mut in_q, mut esc) = (false, false);
    for (idx, b) in s.bytes().enumerate() {
        if in_q {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_q = false;
            }
        } else if b == b'"' {
            in_q = true;
        } else if b == b'#' || b == b';' {
            return &s[..idx];
        }
    }
    s
}

fn normalize_autocrlf(raw: &str) -> Option<&'static str> {
    let t = raw.trim();
    let u = t
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(t)
        .trim();
    match u.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some("true"),
        "false" | "no" | "off" | "0" | "" => Some("false"),
        "input" => Some("input"),
        _ => None,
    }
}
