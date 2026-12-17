//! Compare two files, or a range of lines in each, by stamp: "was this
//! section moved byte for byte?" One answer says whether they are the same,
//! gives both stamps, and when they differ, where they first differ.
//!
//! Lines are counted as c1 counts them (CR LF, a lone LF and a lone CR each
//! end a line), 1-based. Under c1 (the default) each side is the c1 form of
//! its selected lines, so line endings and trailing spaces do not count;
//! under `raw` each side is the selected lines' exact bytes, line endings
//! included. Nothing here changes what a stamp is.

use crate::json::Value;
use crate::{canonicalise, sha256, Scheme, Stamp};

/// A range of lines, 1-based and inclusive; `end: None` runs to the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lines {
    pub start: usize,
    pub end: Option<usize>,
}

impl Lines {
    /// Read `N`, `N-M` or `N-` (to the end).
    pub fn parse(text: &str) -> Result<Lines, String> {
        let bad = || format!("line range {text:?}: write N, N-M or N- (lines count from 1)");
        let num = |s: &str| s.trim().parse::<usize>().ok().filter(|&n| n >= 1);
        let range = match text.split_once('-') {
            None => {
                let n = num(text).ok_or_else(bad)?;
                Lines {
                    start: n,
                    end: Some(n),
                }
            }
            Some((a, "")) => Lines {
                start: num(a).ok_or_else(bad)?,
                end: None,
            },
            Some((a, b)) => Lines {
                start: num(a).ok_or_else(bad)?,
                end: Some(num(b).ok_or_else(bad)?),
            },
        };
        if range.end.is_some_and(|e| e < range.start) {
            return Err(bad());
        }
        Ok(range)
    }

    /// `N` for one line, `N-M`, or `N-` when it runs to the end (the forms
    /// `parse` reads).
    pub fn show(&self) -> String {
        match self.end {
            Some(e) if e == self.start => e.to_string(),
            Some(e) => format!("{}-{e}", self.start),
            None => format!("{}-", self.start),
        }
    }
}

/// One side of a comparison.
pub struct Side<'a> {
    pub label: &'a str,
    pub bytes: &'a [u8],
    pub lines: Option<Lines>,
}

/// Where two selections first differ.
#[derive(Debug, PartialEq, Eq)]
pub struct Difference {
    /// The line in each file (absolute, 1-based); `None` when that side
    /// has no such line (it ended first).
    pub a_line: Option<usize>,
    pub b_line: Option<usize>,
    /// 1-based character in the line where they part.
    pub column: usize,
    pub a_text: Option<String>,
    pub b_text: Option<String>,
}

pub struct Outcome {
    pub same: bool,
    pub scheme: Scheme,
    pub a_stamp: Stamp,
    pub b_stamp: Stamp,
    pub a_lines: Option<Lines>,
    pub b_lines: Option<Lines>,
    pub first_difference: Option<Difference>,
}

/// Split into lines as c1 does, each line keeping its own ending.
fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => {
                out.push(&bytes[start..=i]);
                start = i + 1;
            }
            b'\r' => {
                let end = if bytes.get(i + 1) == Some(&b'\n') {
                    i + 1
                } else {
                    i
                };
                out.push(&bytes[start..=end]);
                i = end;
                start = end + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < bytes.len() {
        out.push(&bytes[start..]);
    }
    out
}

/// The selected lines' bytes, or an error naming the side and its length.
fn select(side: &Side<'_>) -> Result<(Vec<u8>, usize), String> {
    let Some(range) = side.lines else {
        return Ok((side.bytes.to_vec(), 1));
    };
    let lines = split_lines(side.bytes);
    let count = lines.len();
    if range.start > count || range.end.is_some_and(|e| e > count) {
        return Err(format!(
            "{}: lines {} asked, the file has {count} lines",
            side.label,
            range.show()
        ));
    }
    let end = range.end.unwrap_or(count);
    Ok((lines[range.start - 1..end].concat(), range.start))
}

/// The form compared and stamped: the c1 form, or the bytes unchanged.
fn form(label: &str, bytes: Vec<u8>, scheme: Scheme) -> Result<Vec<u8>, String> {
    match scheme {
        Scheme::Raw => Ok(bytes),
        Scheme::C1 => canonicalise(&bytes, Scheme::C1)
            .map_err(|e| format!("{label}: {e}; compare it with raw: true (--raw)")),
    }
}

fn clip(line: &[u8]) -> String {
    let text = String::from_utf8_lossy(line);
    let text = text.trim_end_matches(['\n', '\r']);
    let mut out: String = text.chars().take(160).collect();
    if text.chars().count() > 160 {
        out.push_str("...");
    }
    out
}

/// Compare `a` with `b`.
pub fn compare(a: &Side<'_>, b: &Side<'_>, raw: bool) -> Result<Outcome, String> {
    let scheme = if raw { Scheme::Raw } else { Scheme::C1 };
    let (a_sel, a_first) = select(a)?;
    let (b_sel, b_first) = select(b)?;
    let a_form = form(a.label, a_sel, scheme)?;
    let b_form = form(b.label, b_sel, scheme)?;
    let stamp = |bytes: &[u8]| Stamp {
        scheme,
        digest: sha256::digest(bytes),
    };
    let (a_stamp, b_stamp) = (stamp(&a_form), stamp(&b_form));
    let same = a_stamp == b_stamp;
    let first_difference = (!same).then(|| {
        let (al, bl) = (split_lines(&a_form), split_lines(&b_form));
        let i = (0..al.len().max(bl.len()))
            .find(|&i| al.get(i) != bl.get(i))
            .unwrap_or(0);
        let (x, y) = (al.get(i).copied(), bl.get(i).copied());
        let column = match (x, y) {
            (Some(x), Some(y)) => match (std::str::from_utf8(x), std::str::from_utf8(y)) {
                (Ok(sx), Ok(sy)) => {
                    sx.chars()
                        .zip(sy.chars())
                        .take_while(|(p, q)| p == q)
                        .count()
                        + 1
                }
                _ => x.iter().zip(y).take_while(|(p, q)| p == q).count() + 1,
            },
            _ => 1,
        };
        Difference {
            a_line: x.map(|_| a_first + i),
            b_line: y.map(|_| b_first + i),
            column,
            a_text: x.map(clip),
            b_text: y.map(clip),
        }
    });
    Ok(Outcome {
        same,
        scheme,
        a_stamp,
        b_stamp,
        a_lines: a.lines,
        b_lines: b.lines,
        first_difference,
    })
}

impl Outcome {
    pub fn to_value(&self, a_path: &str, b_path: &str) -> Value {
        let side = |path: &str, lines: Option<Lines>, stamp: &Stamp| {
            let mut pairs = vec![("path", Value::str(path))];
            if let Some(l) = lines {
                pairs.push(("lines", Value::String(l.show())));
            }
            pairs.push(("stamp", Value::String(stamp.to_string())));
            Value::obj(pairs)
        };
        let mut pairs = vec![
            ("same", Value::Bool(self.same)),
            ("scheme", Value::str(self.scheme.name())),
            ("a", side(a_path, self.a_lines, &self.a_stamp)),
            ("b", side(b_path, self.b_lines, &self.b_stamp)),
        ];
        if let Some(d) = &self.first_difference {
            let num = |n: Option<usize>| n.map(|n| Value::uint(n as u64)).unwrap_or(Value::Null);
            let text = |t: &Option<String>| t.as_deref().map(Value::str).unwrap_or(Value::Null);
            pairs.push((
                "first_difference",
                Value::obj(vec![
                    ("a_line", num(d.a_line)),
                    ("b_line", num(d.b_line)),
                    ("column", Value::uint(d.column as u64)),
                    ("a_text", text(&d.a_text)),
                    ("b_text", text(&d.b_text)),
                ]),
            ));
        }
        Value::obj(pairs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn side<'a>(label: &'a str, bytes: &'a [u8], lines: Option<&str>) -> Side<'a> {
        Side {
            label,
            bytes,
            lines: lines.map(|l| Lines::parse(l).unwrap()),
        }
    }

    #[test]
    fn ranges() {
        assert_eq!(
            Lines::parse("3").unwrap(),
            Lines {
                start: 3,
                end: Some(3)
            }
        );
        assert_eq!(Lines::parse("2-").unwrap().end, None);
        for shown in ["3", "2-5", "2-"] {
            assert_eq!(Lines::parse(shown).unwrap().show(), shown);
        }
        for bad in ["", "0", "0-2", "5-3", "a-b", "-4", "1-2-3"] {
            assert!(Lines::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_moved_section_is_the_same() {
        let a = b"# Doc\r\nintro\r\n## Part\r\nline one  \r\nline two\r\n";
        let b = b"## Part\nline one\nline two\n\n## Next\n";
        let o = compare(&side("a", a, Some("3-")), &side("b", b, Some("1-3")), false).unwrap();
        assert!(o.same);
        assert_eq!(o.a_stamp, o.b_stamp);
        assert_eq!(o.a_stamp.scheme, Scheme::C1);
        // Exact bytes: CRLF against LF differs at the first line's ending.
        let o = compare(&side("a", a, Some("3-")), &side("b", b, Some("1-3")), true).unwrap();
        assert!(!o.same);
        let d = o.first_difference.unwrap();
        assert_eq!((d.a_line, d.b_line, d.column), (Some(3), Some(1), 8));
    }

    #[test]
    fn says_where_they_first_differ() {
        let a = b"x\ny\nkeep this\nend\n";
        let b = b"keep thus\nend\n";
        let o = compare(&side("a", a, Some("3-4")), &side("b", b, None), false).unwrap();
        assert!(!o.same);
        let d = o.first_difference.unwrap();
        assert_eq!((d.a_line, d.b_line, d.column), (Some(3), Some(1), 8));
        assert_eq!(d.a_text.as_deref(), Some("keep this"));
        assert_eq!(d.b_text.as_deref(), Some("keep thus"));
        // Multi-byte UTF-8: column counts characters, not bytes.
        let o = compare(
            &side("a", "é\n".as_bytes(), None),
            &side("b", "è\n".as_bytes(), None),
            false,
        )
        .unwrap();
        assert_eq!(o.first_difference.unwrap().column, 1);
        let o = compare(
            &side("a", "a😀b\n".as_bytes(), None),
            &side("b", "a😁b\n".as_bytes(), None),
            false,
        )
        .unwrap();
        assert_eq!(o.first_difference.unwrap().column, 2);
        // Raw binary invalid UTF-8: column is 1-based byte offset within line.
        let o = compare(
            &side("a", b"a\x80b\n", None),
            &side("b", b"a\x81b\n", None),
            true,
        )
        .unwrap();
        assert_eq!(o.first_difference.unwrap().column, 2);
        // One side ends first.
        let o = compare(&side("a", b"p\nq\n", None), &side("b", b"p\n", None), false).unwrap();
        let d = o.first_difference.unwrap();
        assert_eq!((d.a_line, d.b_line), (Some(2), None));
        assert_eq!(d.b_text, None);
    }

    #[test]
    fn errors_name_the_side() {
        let e = compare(
            &side("a.md", b"1\n2\n", Some("2-5")),
            &side("b", b"", None),
            false,
        )
        .err()
        .unwrap();
        assert!(e.contains("a.md") && e.contains("has 2 lines"), "{e}");
        let e = compare(&side("a", b"\xff", None), &side("b", b"", None), false)
            .err()
            .unwrap();
        assert!(e.contains("raw: true"), "{e}");
        assert!(
            compare(&side("a", b"\xff", None), &side("b", b"\xff", None), true)
                .unwrap()
                .same
        );
    }

    #[test]
    fn lines_split_as_c1_splits() {
        assert_eq!(
            split_lines(b"a\r\nb\rc\nd"),
            [&b"a\r\n"[..], b"b\r", b"c\n", b"d"]
        );
    }
}
