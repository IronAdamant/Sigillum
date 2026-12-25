//! Path normalisation and containment for manifests and MCP tools.
//!
//! Every path an MCP tool takes, and every path on a manifest line, stays
//! inside its root folder: no absolute paths, no `..`, no symbolic links,
//! no control characters, and on Windows no drive segments, alternate data
//! streams, trailing `.`/space, or bare device names.

use crate::ssh_exec::is_symlink_or_reparse;
use std::path::{Path, PathBuf};

/// Separators a path given on the command line (or found on disk) may use.
/// A manifest itself always uses `/`.
#[cfg(windows)]
pub(crate) const SEPS: &[char] = &['/', '\\'];
#[cfg(not(windows))]
pub(crate) const SEPS: &[char] = &['/'];

/// A path's place in a manifest: relative, `/`-separated, with no empty,
/// `.` or `..` segment. `""` is the root itself (allowed only as a
/// directory given to [`crate::manifest::collect`]).
pub fn normalise(given: &str) -> Result<String, String> {
    normalise_in(given, None)
}

/// [`normalise`], with errors that name the folder `given` must stay in.
pub fn normalise_under(root: &Path, given: &str) -> Result<String, String> {
    normalise_in(given, Some(root))
}

/// "pass a path relative to the root <root>", with the root written out
/// in full so the caller sees which folder that is.
fn relative_hint(root: Option<&Path>) -> String {
    match root {
        None => "pass a path relative to the root".into(),
        Some(r) => {
            let full: PathBuf = std::env::current_dir()
                .map(|cwd| cwd.join(r))
                .unwrap_or_else(|_| r.to_path_buf())
                .components()
                .collect();
            format!("pass a path relative to the root {}", full.display())
        }
    }
}

pub(crate) fn normalise_in(given: &str, root: Option<&Path>) -> Result<String, String> {
    if given.is_empty() {
        return Err("empty path".into());
    }
    check_chars(given)?;
    let p = Path::new(given);
    if given.starts_with(SEPS) || p.has_root() || p.is_absolute() || drive(given) {
        return Err(format!("{given:?} is absolute; {}", relative_hint(root)));
    }
    let mut out: Vec<&str> = Vec::new();
    for seg in given.split(SEPS) {
        match seg {
            "" | "." => {}
            ".." => {
                return Err(format!(
                    "{given:?} has a `..` component; {}",
                    relative_hint(root)
                ))
            }
            s => {
                if let Some(why) = windows_alias(s) {
                    return Err(format!("{given:?}: {why}; {}", relative_hint(root)));
                }
                out.push(s)
            }
        }
    }
    let joined = out.join("/");
    if joined.ends_with(' ') {
        return Err(format!(
            "{given:?} ends in a space, which a manifest line cannot keep (c1 drops it)"
        ));
    }
    Ok(joined)
}

/// `C:` style prefixes are absolute (or drive-relative) on Windows.
fn drive(given: &str) -> bool {
    cfg!(windows) && {
        let b = given.as_bytes();
        b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
    }
}

/// On Windows, a segment that Windows would not read as a plain name inside
/// its folder: a `:` (a drive such as `D:`, which replaces everything before
/// it when joined, or an alternate data stream such as `a.txt:s`), a name
/// ending in `.` or a space (Windows drops those, so it names another file),
/// or a bare device name (`CON`, `NUL`, `COM1`...). `None` elsewhere.
fn windows_alias(seg: &str) -> Option<&'static str> {
    if !cfg!(windows) {
        return None;
    }
    if seg.contains(':') {
        return Some("a segment with `:` names a drive or an alternate data stream, not a file under the root");
    }
    if seg.ends_with(['.', ' ']) {
        return Some("a segment ending in `.` or a space is read by Windows as another name");
    }
    let stem = seg
        .split('.')
        .next()
        .unwrap_or(seg)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let device = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || ((stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.len() == 4
        && matches!(stem.as_bytes()[3], b'1'..=b'9'));
    if device {
        return Some("names a Windows device, not a file");
    }
    None
}

fn check_chars(p: &str) -> Result<(), String> {
    if p.contains(['\r', '\n']) {
        return Err(format!(
            "{p:?} contains a line break; a manifest is one line per file"
        ));
    }
    if p.chars().any(|c| c.is_ascii_control()) {
        return Err(format!("{p:?} contains a control character"));
    }
    if cfg!(not(windows)) && p.contains('\\') {
        return Err(format!(
            "{p:?} contains a backslash, which Windows reads as a separator; rename it or leave it out"
        ));
    }
    Ok(())
}

/// The path of a manifest entry under `root`.
pub fn under(root: &Path, rel: &str) -> PathBuf {
    if rel.is_empty() {
        return root.to_path_buf();
    }
    rel.split('/').fold(root.to_path_buf(), |p, s| p.join(s))
}

/// Refuse a symbolic link anywhere on `rel`'s way down from `root`
/// (`root` itself is trusted). `Ok(())` when a component is missing: the
/// caller reports that.
pub(crate) fn no_links(root: &Path, rel: &str) -> Result<(), String> {
    if rel.is_empty() {
        return Ok(());
    }
    let mut p = root.to_path_buf();
    let mut shown = String::new();
    for seg in rel.split('/') {
        p.push(seg);
        if !shown.is_empty() {
            shown.push('/');
        }
        shown.push_str(seg);
        match std::fs::symlink_metadata(&p) {
            Ok(m) if is_symlink_or_reparse(&m) => {
                return Err(format!(
                    "{shown} is a symbolic link; list the files it points to instead"
                ))
            }
            Ok(_) => {}
            Err(_) => return Ok(()),
        }
    }
    Ok(())
}

/// Resolve a relative regular file strictly under `root`: rejects absolute
/// paths, `..`, control characters, symbolic links and directories.
pub(crate) fn contained_file(root: &Path, given: &str) -> Result<(String, PathBuf), String> {
    let rel = normalise_under(root, given)?;
    if rel.is_empty() {
        return Err(format!("{given:?} names no file"));
    }
    no_links(root, &rel)?;
    let full = under(root, &rel);
    match std::fs::symlink_metadata(&full) {
        Ok(m) if is_symlink_or_reparse(&m) => Err(format!(
            "{rel} is a symbolic link; list the files it points to instead"
        )),
        Ok(m) if !m.is_file() => Err(format!("{rel} is not a regular file")),
        Ok(_) => Ok((rel, full)),
        Err(e) => Err(format!("cannot read {given}: {e}")),
    }
}

/// Resolve a relative directory strictly under `root` (`"."` is `root`
/// itself): rejects absolute paths, `..`, control characters and symlinks.
pub(crate) fn contained_dir(root: &Path, given: &str) -> Result<(String, PathBuf), String> {
    let rel = normalise_under(root, given)?;
    no_links(root, &rel)?;
    let full = under(root, &rel);
    match std::fs::symlink_metadata(&full) {
        Ok(m) if is_symlink_or_reparse(&m) => Err(format!(
            "{rel} is a symbolic link; list the files it points to instead"
        )),
        Ok(m) if m.is_dir() => Ok((rel, full)),
        _ => Err(format!("root {given}: not a directory")),
    }
}
