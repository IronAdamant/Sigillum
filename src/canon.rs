//! The canonical forms. `SPEC.md` is the authority; this file implements it.
//!
//! `sha256-c1` (text, c1 for short): strict UTF-8, leading BOMs dropped, CRLF and lone CR read
//! as LF, trailing spaces and tabs removed from every line, trailing blank
//! lines removed, then exactly one LF at the end unless the result is empty.
//!
//! `sha256` (raw bytes): the bytes unchanged, so the digest is the one
//! `sha256sum` and OCI digests give.
//!
//! A canonical form is frozen once released. A change is a new scheme name
//! (`sha256-c2`), never an edit to c1, so every stamp ever written stays
//! checkable.

use std::fmt;

/// A canonical form together with its hash function. The name is the prefix
/// of a stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// SHA-256 of the c1 text canonical form.
    C1,
    /// SHA-256 of the bytes exactly as given.
    Raw,
}

impl Scheme {
    pub const ALL: [Scheme; 2] = [Scheme::C1, Scheme::Raw];

    pub fn name(self) -> &'static str {
        match self {
            Scheme::C1 => "sha256-c1",
            Scheme::Raw => "sha256",
        }
    }

    /// The short name used in arguments: `c1` or `raw`.
    pub fn short(self) -> &'static str {
        match self {
            Scheme::C1 => "c1",
            Scheme::Raw => "raw",
        }
    }

    /// The scheme a stamp prefix names. Exact: no aliases, no case folding.
    pub fn from_name(name: &str) -> Option<Scheme> {
        Scheme::ALL.into_iter().find(|s| s.name() == name)
    }

    /// The scheme an argument names: the full name or the short one.
    pub fn from_arg(arg: &str) -> Option<Scheme> {
        Scheme::ALL
            .into_iter()
            .find(|s| s.name() == arg || s.short() == arg)
    }
}

/// Content that has no canonical form under the scheme asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum CanonError {
    /// Not valid UTF-8; `offset` is the first bad byte.
    NotUtf8 { offset: usize },
}

impl fmt::Display for CanonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CanonError::NotUtf8 { offset } => write!(
                f,
                "not valid UTF-8 (first bad byte at offset {offset}); hash binary content as raw bytes (scheme sha256)"
            ),
        }
    }
}

const BOM: &[u8] = b"\xEF\xBB\xBF";

/// The canonical bytes of `input` under `scheme`.
pub fn canonicalise(input: &[u8], scheme: Scheme) -> Result<Vec<u8>, CanonError> {
    match scheme {
        Scheme::Raw => Ok(input.to_vec()),
        Scheme::C1 => c1(input),
    }
}

fn c1(input: &[u8]) -> Result<Vec<u8>, CanonError> {
    if let Err(e) = std::str::from_utf8(input) {
        return Err(CanonError::NotUtf8 {
            offset: e.valid_up_to(),
        });
    }
    let mut body = input;
    while let Some(after) = body.strip_prefix(BOM) {
        body = after;
    }
    let mut out = Vec::with_capacity(body.len() + 1);
    // Length of `out` after the last line that had content once trimmed.
    let mut keep = 0;
    let mut rest = body;
    loop {
        let end = rest
            .iter()
            .position(|b| *b == b'\n' || *b == b'\r')
            .unwrap_or(rest.len());
        let mut line = &rest[..end];
        while let [head @ .., b' ' | b'\t'] = line {
            line = head;
        }
        out.extend_from_slice(line);
        if !line.is_empty() {
            keep = out.len();
        }
        if end == rest.len() {
            break;
        }
        let step = if rest[end] == b'\r' && rest.get(end + 1) == Some(&b'\n') {
            2
        } else {
            1
        };
        out.push(b'\n');
        rest = &rest[end + step..];
    }
    out.truncate(keep);
    if !out.is_empty() {
        out.push(b'\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &[u8]) -> Vec<u8> {
        canonicalise(s, Scheme::C1).unwrap()
    }

    #[test]
    fn line_endings() {
        assert_eq!(c(b"a\r\nb\rc\n"), b"a\nb\nc\n");
        assert_eq!(c(b"a\r\r\nb"), b"a\n\nb\n");
        assert_eq!(c(b"a\n\r"), b"a\n");
    }

    #[test]
    fn whitespace_and_trailing_lines() {
        assert_eq!(c(b"a \t\n\t b\t\n\n \n"), b"a\n\t b\n");
        assert_eq!(c(b"\n\na\n\n\nb"), b"\n\na\n\n\nb\n");
        assert_eq!(c(b""), b"");
        assert_eq!(c(b" \r\n\t\n"), b"");
        assert_eq!(c("a\u{a0}".as_bytes()), "a\u{a0}\n".as_bytes());
    }

    #[test]
    fn leading_boms() {
        assert_eq!(c(b"\xEF\xBB\xBFa"), b"a\n");
        assert_eq!(c(b"\xEF\xBB\xBF\xEF\xBB\xBFa"), b"a\n");
        assert_eq!(c(b"a\xEF\xBB\xBF"), b"a\xEF\xBB\xBF\n");
    }

    #[test]
    fn idempotent() {
        for s in [
            &b"x \r\n\r\ny\t"[..],
            b"",
            b"\n",
            b"q",
            b"\xEF\xBB\xBF \n",
            b"\xEF\xBB\xBF\xEF\xBB\xBFz",
        ] {
            let once = c(s);
            assert_eq!(c(&once), once);
        }
    }

    #[test]
    fn bad_utf8() {
        assert_eq!(
            canonicalise(b"ab\xFFc", Scheme::C1),
            Err(CanonError::NotUtf8 { offset: 2 })
        );
        assert_eq!(canonicalise(b"ab\xFF", Scheme::Raw).unwrap(), b"ab\xFF");
    }
}
