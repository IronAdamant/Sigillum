//! Manifests, format 1 (SPEC.md section 9): one `<stamp>  <path>` line per
//! regular file, sorted by path bytes, no header. The stamps are made under
//! the frozen schemes; nothing here changes what a stamp is.
//!
//! A file is stamped `sha256-c1` when it is valid UTF-8 and `sha256`
//! otherwise (or always `sha256` with `raw`). The stamp names its scheme, so
//! a file that switches between text and binary is a mismatch, never a false
//! match. A manifest's own stamp is the c1 stamp of its text.

use crate::{hash, stream, CanonError, Scheme, Stamp};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Separators a path given on the command line (or found on disk) may use.
/// A manifest itself always uses `/`.
#[cfg(windows)]
const SEPS: &[char] = &['/', '\\'];
#[cfg(not(windows))]
const SEPS: &[char] = &['/'];

/// One manifest line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub stamp: Stamp,
    pub path: String,
}

/// A path's place in a manifest: relative, `/`-separated, with no empty,
/// `.` or `..` segment. `""` is the root itself (allowed only as a
/// directory given to [`collect`]).
pub fn normalise(given: &str) -> Result<String, String> {
    if given.is_empty() {
        return Err("empty path".into());
    }
    check_chars(given)?;
    let p = Path::new(given);
    if given.starts_with(SEPS) || p.has_root() || p.is_absolute() || drive(given) {
        return Err(format!(
            "{given:?} is absolute; manifest paths are relative to the root"
        ));
    }
    let mut out: Vec<&str> = Vec::new();
    for seg in given.split(SEPS) {
        match seg {
            "" | "." => {}
            ".." => {
                return Err(format!(
                    "{given:?} has a `..` component; manifest paths stay under the root"
                ))
            }
            s => out.push(s),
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
            Ok(m) if m.file_type().is_symlink() => {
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
    let rel = normalise(given)?;
    if rel.is_empty() {
        return Err(format!("{given:?} names no file"));
    }
    no_links(root, &rel)?;
    let full = under(root, &rel);
    match std::fs::symlink_metadata(&full) {
        Ok(m) if m.file_type().is_symlink() => Err(format!(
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
    let rel = normalise(given)?;
    no_links(root, &rel)?;
    let full = under(root, &rel);
    match std::fs::symlink_metadata(&full) {
        Ok(m) if m.file_type().is_symlink() => Err(format!(
            "{rel} is a symbolic link; list the files it points to instead"
        )),
        Ok(m) if m.is_dir() => Ok((rel, full)),
        _ => Err(format!("root {given}: not a directory")),
    }
}

/// Regular files under `root` (skipping `.git`, refusing symbolic links)
/// that are not named in `listed`, sorted by path bytes.
pub fn unlisted(root: &Path, listed: &[Line], limit: usize) -> Result<Vec<String>, String> {
    let mut on_disk = std::collections::BTreeSet::new();
    walk(root, "", &mut on_disk, limit)?;
    let known: std::collections::BTreeSet<&str> = listed.iter().map(|l| l.path.as_str()).collect();
    Ok(on_disk
        .into_iter()
        .filter(|p| !known.contains(p.as_str()))
        .collect())
}

/// Expand `inputs` (files and directories, relative to `root`) into the
/// sorted, de-duplicated manifest paths of regular files. Directories are
/// walked, skipping anything named `.git`. Symbolic links, absolute paths,
/// `..` and line breaks are errors. More than `limit` files is an error.
pub fn collect(root: &Path, inputs: &[String], limit: usize) -> Result<Vec<String>, String> {
    let mut found = std::collections::BTreeSet::new();
    for given in inputs {
        let rel = normalise(given)?;
        no_links(root, &rel)?;
        let full = under(root, &rel);
        let meta = std::fs::symlink_metadata(&full).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                format!("{given}: not found")
            } else {
                format!("cannot read {given}: {e}")
            }
        })?;
        if meta.is_file() {
            if rel.is_empty() {
                return Err(format!("{given:?} names no file"));
            }
            found.insert(rel);
        } else if meta.is_dir() {
            walk(&full, &rel, &mut found, limit)?;
        } else {
            return Err(format!("{given} is not a regular file or directory"));
        }
        if found.len() > limit {
            return Err(format!("more than {limit} files; list fewer"));
        }
    }
    if found.is_empty() {
        return Err("no regular files found; a manifest must list at least one".into());
    }
    Ok(found.into_iter().collect())
}

fn walk(
    dir: &Path,
    rel: &str,
    found: &mut std::collections::BTreeSet<String>,
    limit: usize,
) -> Result<(), String> {
    let shown = if rel.is_empty() { "." } else { rel };
    let entries = std::fs::read_dir(dir).map_err(|e| format!("cannot read {shown}: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read {shown}: {e}"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|n| format!("{shown}/{}: name is not valid UTF-8", n.to_string_lossy()))?;
        if name == ".git" {
            continue;
        }
        let child = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if name.contains(SEPS) || normalise(&child)? != child {
            return Err(format!("{child:?} cannot be written as a manifest path"));
        }
        let ty = entry
            .file_type()
            .map_err(|e| format!("cannot read {child}: {e}"))?;
        if ty.is_symlink() {
            return Err(format!(
                "{child} is a symbolic link; list the files it points to instead"
            ));
        } else if ty.is_dir() {
            walk(&entry.path(), &child, found, limit)?;
        } else if ty.is_file() {
            found.insert(child);
            if found.len() > limit {
                return Err(format!("more than {limit} files; list fewer"));
            }
        } else {
            return Err(format!("{child} is not a regular file or directory"));
        }
    }
    Ok(())
}

/// The stamp a manifest gives these bytes: c1 when they are UTF-8, else raw.
pub fn auto_stamp(bytes: &[u8]) -> Stamp {
    match hash(bytes, Scheme::C1) {
        Ok(s) => s,
        Err(CanonError::NotUtf8 { .. }) => Stamp {
            scheme: Scheme::Raw,
            digest: crate::sha256::digest(bytes),
        },
    }
}

/// The manifest stamp of one file. `raw` streams it; otherwise the file is
/// read whole (c1 needs the whole text).
pub fn file_stamp(path: &Path, raw: bool) -> io::Result<Stamp> {
    if raw {
        return stream::raw_file(path);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?.read_to_end(&mut bytes)?;
    Ok(auto_stamp(&bytes))
}

/// Build the manifest of `inputs` under `root`.
pub fn build(root: &Path, inputs: &[String], raw: bool, limit: usize) -> Result<Vec<Line>, String> {
    collect(root, inputs, limit)?
        .into_iter()
        .map(|path| {
            file_stamp(&under(root, &path), raw)
                .map(|stamp| Line {
                    stamp,
                    path: path.clone(),
                })
                .map_err(|e| format!("cannot read {path}: {e}"))
        })
        .collect()
}

/// The manifest text: `<stamp>  <path>\n` per line.
pub fn text(lines: &[Line]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for l in lines {
        let _ = writeln!(out, "{}  {}", l.stamp, l.path);
    }
    out
}

/// A manifest's own stamp: the c1 stamp of its text.
pub fn stamp_of(text: &[u8]) -> Result<Stamp, String> {
    hash(text, Scheme::C1).map_err(|e| format!("manifest: {e}"))
}

/// Read a manifest. It is read in its c1 form, so line endings, trailing
/// whitespace, a BOM and trailing blank lines do not matter (they do not
/// change its stamp either). Every line must be `<stamp>  <path>` with a
/// known scheme and a path in manifest form; a path may appear once. At
/// most `limit` lines.
pub fn parse(text: &[u8], limit: usize) -> Result<Vec<Line>, String> {
    let canon = crate::canonicalise(text, Scheme::C1).map_err(|e| format!("manifest: {e}"))?;
    let canon = String::from_utf8(canon).map_err(|_| "manifest: not valid UTF-8".to_string())?;
    let mut seen = BTreeMap::new();
    let mut lines = Vec::new();
    for (i, line) in canon.lines().enumerate() {
        let n = i + 1;
        let Some((stamp, path)) = line.split_once("  ") else {
            return Err(format!(
                "manifest line {n}: expected `<stamp>  <path>` (two spaces)"
            ));
        };
        if stamp.is_empty() || stamp.contains(char::is_whitespace) {
            return Err(format!("manifest line {n}: malformed stamp {stamp:?}"));
        }
        let stamp = Stamp::parse(stamp).map_err(|e| format!("manifest line {n}: {e}"))?;
        match normalise(path) {
            Ok(p) if p == path && !p.contains('\\') => {}
            Ok(_) => {
                return Err(format!(
                    "manifest line {n}: path {path:?} is not in manifest form (`/` separators, no `.` or empty segments)"
                ))
            }
            Err(e) => return Err(format!("manifest line {n}: {e}")),
        }
        if let Some(first) = seen.insert(path.to_string(), n) {
            return Err(format!(
                "manifest line {n}: {path} is already listed on line {first}"
            ));
        }
        lines.push(Line {
            stamp,
            path: path.to_string(),
        });
        if lines.len() > limit {
            return Err(format!("manifest lists more than {limit} files"));
        }
    }
    if lines.is_empty() {
        return Err("manifest lists no files".into());
    }
    Ok(lines)
}

/// How one listed file compares with its line.
#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    /// Changed: the stamp it has now, under the line's scheme, or `sha256`
    /// when a c1 line's file is no longer UTF-8.
    Mismatch(Stamp),
    Missing,
    /// Could not be checked: a symbolic link, a directory, unreadable.
    Error(String),
}

impl Status {
    pub fn word(&self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Mismatch(_) => "mismatch",
            Status::Missing => "missing",
            Status::Error(_) => "error",
        }
    }
}

/// Check one line against the file under `root`.
pub fn check(root: &Path, line: &Line) -> Status {
    if let Err(e) = no_links(root, &line.path) {
        return Status::Error(e);
    }
    let full = under(root, &line.path);
    match std::fs::symlink_metadata(&full) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Status::Missing,
        Err(e) => return Status::Error(format!("cannot read {}: {e}", line.path)),
        Ok(m) if !m.is_file() => {
            return Status::Error(format!("{} is not a regular file", line.path))
        }
        Ok(_) => {}
    }
    let actual = match line.stamp.scheme {
        Scheme::Raw => stream::raw_file(&full),
        Scheme::C1 => file_stamp(&full, false),
    };
    match actual {
        Ok(a) if a == line.stamp => Status::Ok,
        Ok(a) => Status::Mismatch(a),
        Err(e) => Status::Error(format!("cannot read {}: {e}", line.path)),
    }
}

/// Split a `--files-from` list: NUL-separated when it holds a NUL (as from
/// `git ls-files -z`), else one path per line (a CR before the LF is
/// dropped). Empty entries are skipped.
pub fn split_list(bytes: &[u8]) -> Result<Vec<String>, String> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| "file list is not valid UTF-8".to_string())?;
    let items: Vec<&str> = if text.contains('\0') {
        text.split('\0').collect()
    } else {
        text.split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect()
    };
    Ok(items
        .into_iter()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalise_paths() {
        assert_eq!(normalise("a/b.txt").unwrap(), "a/b.txt");
        assert_eq!(normalise("./a//b/").unwrap(), "a/b");
        assert_eq!(normalise(".").unwrap(), "");
        for bad in [
            "",
            "/etc/passwd",
            "a/../b",
            "..",
            "a\nb",
            "a\rb",
            "a\tb",
            "x ",
        ] {
            assert!(normalise(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn parse_is_strict_but_reads_the_c1_form() {
        let s = hash(b"x", Scheme::C1).unwrap();
        let good = format!("{s}  a/b\r\n{s}  c d  \n\n");
        let lines = parse(good.as_bytes(), 10).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1].path, "c d");
        for bad in [
            format!("{s} a"),
            format!("{s}  ./a"),
            format!("{s}  a//b"),
            format!("{s}  /a"),
            format!("{s}  a\n{s}  a"),
            format!("{s}  a\n\n{s}  b"),
            s.to_string().replacen("c1", "c9", 1) + "  a",
            String::new(),
        ] {
            assert!(parse(bad.as_bytes(), 10).is_err(), "{bad:?}");
        }
        assert!(parse(format!("{s}  a\n{s}  b").as_bytes(), 1).is_err());
    }

    #[test]
    fn file_lists() {
        assert_eq!(split_list(b"a\0b c\0\0").unwrap(), ["a", "b c"]);
        assert_eq!(split_list(b"a\r\nb\n\n").unwrap(), ["a", "b"]);
    }
}
