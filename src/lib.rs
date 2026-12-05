//! Sigillum: canonicalise content, SHA-256 it, and verify it later.
//!
//! The core is stateless: [`canonicalise`], [`hash`] and [`verify`]. A hash is
//! written as a stamp, `<scheme>:<64 lowercase hex>` (`sha256-c1:...` for
//! text, `sha256:...` for raw bytes), so the canonical form it was made under
//! travels with it. `SPEC.md` is the authority.

pub mod canon;
pub mod cli;
pub mod json;
pub mod mcp;
pub mod sha256;
pub mod tools;

pub use canon::{canonicalise, CanonError, Scheme};
use std::fmt;

/// A digest together with the canonical form it was made under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub scheme: Scheme,
    pub digest: [u8; 32],
}

impl fmt::Display for Stamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.scheme.name(), sha256::hex(&self.digest))
    }
}

/// A stamp that could not be read.
#[derive(Debug, PartialEq, Eq)]
pub struct StampError(pub String);

impl fmt::Display for StampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Stamp {
    /// Read a stamp written as `<scheme>:<hex>`. The hex must be 64 digits;
    /// upper case is accepted and read as lower case. An unknown scheme is an
    /// error, never a mismatch: it means a newer canonical form, not drift.
    pub fn parse(text: &str) -> Result<Stamp, StampError> {
        let Some((name, hex)) = text.trim().split_once(':') else {
            return Err(StampError(format!(
                "not a stamp: {text:?} (expected <scheme>:<64 hex>, for example sha256-c1:...)"
            )));
        };
        let Some(scheme) = Scheme::from_name(name) else {
            let known: Vec<&str> = Scheme::ALL.iter().map(|s| s.name()).collect();
            return Err(StampError(format!(
                "unknown scheme {name:?}; this build knows {}. A newer Sigillum may have written it",
                known.join(", ")
            )));
        };
        Ok(Stamp {
            scheme,
            digest: parse_hex(hex)?,
        })
    }

    /// Like [`Stamp::parse`], but bare 64-digit hex (no scheme) is read under
    /// `bare`. For interop with plain `sha256sum` output (`sha256`).
    pub fn parse_or_bare(text: &str, bare: Scheme) -> Result<Stamp, StampError> {
        let t = text.trim();
        if !t.contains(':') {
            return Ok(Stamp {
                scheme: bare,
                digest: parse_hex(t)?,
            });
        }
        Stamp::parse(t)
    }
}

fn parse_hex(hex: &str) -> Result<[u8; 32], StampError> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(StampError(format!(
            "digest must be 64 hex digits, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
        let hi = nibble(pair[0]);
        let lo = nibble(pair[1]);
        match (hi, lo) {
            (Some(h), Some(l)) => out[i] = h << 4 | l,
            _ => return Err(StampError("digest must be hex digits 0-9 and a-f".into())),
        }
    }
    Ok(out)
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Canonicalise `content` under `scheme`, then SHA-256 it.
pub fn hash(content: &[u8], scheme: Scheme) -> Result<Stamp, CanonError> {
    let bytes = canonicalise(content, scheme)?;
    Ok(Stamp {
        scheme,
        digest: sha256::digest(&bytes),
    })
}

/// The outcome of a check: `actual` is the stamp the content has now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub matches: bool,
    pub actual: Stamp,
}

/// Re-hash `content` under the expected stamp's scheme and compare.
pub fn verify(content: &[u8], expected: &Stamp) -> Result<Verdict, CanonError> {
    let actual = hash(content, expected.scheme)?;
    Ok(Verdict {
        matches: actual.digest == expected.digest,
        actual,
    })
}
