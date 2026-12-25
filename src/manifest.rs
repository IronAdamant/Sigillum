//! Manifests, format 1 (SPEC.md section 9): one `<stamp>  <path>` line per
//! regular file, sorted by path bytes, no header. The stamps are made under
//! the frozen schemes; nothing here changes what a stamp is.
//!
//! A file is stamped `sha256-c1` when it is valid UTF-8 and `sha256`
//! otherwise (or always `sha256` with `raw`). The stamp names its scheme, so
//! a file that switches between text and binary is a mismatch, never a false
//! match. A manifest's own stamp is the c1 stamp of its text.

pub(crate) use crate::manifest_path::{contained_dir, contained_file, no_links};
pub use crate::manifest_path::{normalise, normalise_under, under};
use crate::manifest_path::{normalise_in, SEPS};
use crate::{hash, stream, CanonError, Scheme, Stamp};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;

/// One manifest line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub stamp: Stamp,
    pub path: String,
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
        let rel = normalise_under(root, given)?;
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
        let meta = std::fs::symlink_metadata(entry.path())
            .map_err(|e| format!("cannot read {child}: {e}"))?;
        if crate::ssh_exec::is_symlink_or_reparse(&meta) {
            return Err(format!(
                "{child} is a symbolic link; list the files it points to instead"
            ));
        } else if meta.is_dir() {
            walk(&entry.path(), &child, found, limit)?;
        } else if meta.is_file() {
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
/// known scheme and a path in manifest form, or a `sha256sum` line (read as
/// a `sha256:` stamp; see [`sha256sum_line`]), so a `SHA256SUMS` file checks
/// as it is. A path may appear once. At most `limit` lines.
pub fn parse(text: &[u8], limit: usize) -> Result<Vec<Line>, String> {
    parse_in(text, limit, None)
}

/// [`parse`], naming `root` in any path refusal ("pass a path relative to the
/// root <folder>").
pub fn parse_under(text: &[u8], limit: usize, root: &Path) -> Result<Vec<Line>, String> {
    parse_in(text, limit, Some(root))
}

fn parse_in(text: &[u8], limit: usize, root: Option<&Path>) -> Result<Vec<Line>, String> {
    let canon = crate::canonicalise(text, Scheme::C1).map_err(|e| format!("manifest: {e}"))?;
    let canon = String::from_utf8(canon).map_err(|_| "manifest: not valid UTF-8".to_string())?;
    let mut seen = BTreeMap::new();
    let mut lines = Vec::new();
    for (i, line) in canon.lines().enumerate() {
        let n = i + 1;
        let (stamp, path) = match sha256sum_line(line, root) {
            Some(read) => read.map_err(|e| format!("manifest line {n}: {e}"))?,
            None => manifest_line(line, root).map_err(|e| format!("manifest line {n}: {e}"))?,
        };
        if let Some(first) = seen.insert(path.clone(), n) {
            return Err(format!(
                "manifest line {n}: {path} is already listed on line {first}"
            ));
        }
        lines.push(Line { stamp, path });
        if lines.len() > limit {
            return Err(format!("manifest lists more than {limit} files"));
        }
    }
    if lines.is_empty() {
        return Err("manifest lists no files".into());
    }
    Ok(lines)
}

/// A format 1 line: `<stamp>  <path>`, the path in exact manifest form.
fn manifest_line(line: &str, root: Option<&Path>) -> Result<(Stamp, String), String> {
    let Some((stamp, path)) = line.split_once("  ") else {
        return Err(
            "expected `<stamp>  <path>` (two spaces), or a sha256sum line `<64 hex>  <path>`"
                .into(),
        );
    };
    if stamp.is_empty() || stamp.contains(char::is_whitespace) {
        return Err(format!("malformed stamp {stamp:?}"));
    }
    let stamp = Stamp::parse(stamp).map_err(|e| e.to_string())?;
    match normalise_in(path, root) {
        Ok(p) if p == path && !p.contains('\\') => Ok((stamp, p)),
        Ok(_) => Err(format!(
            "path {path:?} is not in manifest form (`/` separators, no `.` or empty segments)"
        )),
        Err(e) => Err(e),
    }
}

/// A line as `sha256sum` writes it: `<64 hex>  <path>` (text mode) or
/// `<64 hex> *<path>` (binary mode), and with a leading `\` when the name
/// holds a `\`, a line feed or a carriage return (escaped as `\\`, `\n`,
/// `\r`). The digest is of the file's exact bytes, so the line becomes a
/// `sha256:` stamp. `./a` is read as `a`. `None`: not a sha256sum line.
fn sha256sum_line(line: &str, root: Option<&Path>) -> Option<Result<(Stamp, String), String>> {
    let (escaped, body) = match line.strip_prefix('\\') {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    let hex = body.get(..64)?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let path = body[64..]
        .strip_prefix("  ")
        .or_else(|| body[64..].strip_prefix(" *"))?;
    Some((|| {
        let stamp = Stamp::parse_or_bare(hex, Scheme::Raw).map_err(|e| e.to_string())?;
        let path = if escaped {
            unescape_sha256sum(path)?
        } else {
            path.to_string()
        };
        let rel = normalise_in(&path, root)?;
        if rel.is_empty() {
            return Err(format!("path {path:?} names no file"));
        }
        Ok((stamp, rel))
    })())
}

fn unescape_sha256sum(path: &str) -> Result<String, String> {
    let mut out = String::with_capacity(path.len());
    let mut chars = path.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            other => {
                return Err(format!(
                    "path {path:?}: unknown sha256sum escape `\\{}`",
                    other.map(String::from).unwrap_or_default()
                ))
            }
        }
    }
    Ok(out)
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
    fn parse_reads_sha256sum_lines() {
        let hex = crate::sha256::hex(&crate::sha256::digest(b"hello\n"));
        let raw = format!("sha256:{hex}");
        let mut text = format!("{hex}  ./a.txt\n{} *bin/b.dat\n", hex.to_uppercase());
        if cfg!(windows) {
            text.push_str(&format!("\\{hex}  odd\\\\name\n"));
        }
        let lines = parse(text.as_bytes(), 10).unwrap();
        let got: Vec<(String, String)> = lines
            .iter()
            .map(|l| (l.stamp.to_string(), l.path.clone()))
            .collect();
        assert_eq!(got[0], (raw.clone(), "a.txt".to_string()));
        assert_eq!(got[1], (raw.clone(), "bin/b.dat".to_string()));
        // An escaped backslash in a name: Windows reads it as a separator
        // (elsewhere it is refused, as in any manifest path).
        if cfg!(windows) {
            assert_eq!(got[2].1, "odd/name");
        } else {
            assert!(parse(format!("\\{hex}  odd\\\\name").as_bytes(), 10).is_err());
        }
        for bad in [
            format!("{hex} a"),
            format!("{hex}  ../a"),
            format!("{hex}  /etc/passwd"),
            format!("\\{hex}  a\\nb"),
            format!("\\{hex}  a\\qb"),
            format!("{hex}  a\n{hex}  ./a"),
            format!("{hex}  ."),
            format!("{hex}  ./"),
            format!("{hex}  ./."),
            format!("{}  a", &hex[..63]),
        ] {
            assert!(parse(bad.as_bytes(), 10).is_err(), "{bad:?}");
        }
    }

    #[test]
    #[cfg(windows)]
    fn windows_names_that_leave_the_root_are_refused() {
        for bad in [
            "x/D:/Coding Projects/Sigillum/Cargo.toml",
            "x/C:top.txt",
            "a.txt:stream",
            "a.txt::$DATA",
            "D:",
            "sub/.. /a",
            "sub/a.",
            "CON",
            "x/nul",
            "COM1",
            "CLOCK$",
            "CONIN$.txt",
            "aux.rs",
            "con.txt",
            "//?/C:/Windows/win.ini",
            "\\\\server\\share\\a",
        ] {
            let e = normalise_under(Path::new("."), bad).unwrap_err();
            assert!(
                e.contains("pass a path relative to the root "),
                "{bad:?}: {e}"
            );
        }
        for good in ["COM10", "a.b/c", "console.rs", "aux_helper.rs"] {
            assert!(normalise(good).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn file_lists() {
        assert_eq!(split_list(b"a\0b c\0\0").unwrap(), ["a", "b c"]);
        assert_eq!(split_list(b"a\r\nb\n\n").unwrap(), ["a", "b"]);
    }
}
