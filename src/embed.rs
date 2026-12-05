//! `sigillum embed-check FILE`: is FILE an unedited copy of a released
//! Sigillum core (`src/sigillum_core.rs`), and is it the latest one? The
//! answer comes from `conformance/core-stamps.txt`, compiled in, compared by
//! c1 stamp (so a CRLF checkout of a good copy still passes).

use crate::{hash, Scheme};

/// The released core stamps known to this build.
pub const CORE_STAMPS: &str = include_str!("../conformance/core-stamps.txt");

/// One `<version> <stamp>` line of `core-stamps.txt`.
pub struct Release {
    pub version: &'static str,
    pub stamp: &'static str,
}

/// Every release listed, oldest first.
pub fn releases() -> Vec<Release> {
    CORE_STAMPS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some(Release {
                version: it.next()?,
                stamp: it.next()?,
            })
        })
        .collect()
}

/// The release that first listed `stamp`, from the compiled-in list.
pub fn released_in(stamp: &str) -> Option<&'static str> {
    first_with(&releases(), stamp)
}

/// The release that first shipped the latest core.
pub fn latest_core() -> Option<&'static str> {
    let list = releases();
    list.last().and_then(|l| first_with(&list, l.stamp))
}

/// The newest release listed: what this build checks against.
pub fn latest_version() -> &'static str {
    releases().last().map(|r| r.version).unwrap_or("")
}

/// What a copy is.
#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    /// The latest core. `checked_against` is the newest release listed.
    Current { checked_against: &'static str },
    /// An older released core: first released in `released_in`; the
    /// latest core was first released in `latest_core`.
    Behind {
        released_in: &'static str,
        latest_core: &'static str,
    },
    /// Not any released core (edited, or not a Sigillum core at all).
    Unreleased,
}

impl Status {
    pub fn word(&self) -> &'static str {
        match self {
            Status::Current { .. } => "current",
            Status::Behind { .. } => "behind",
            Status::Unreleased => "unreleased",
        }
    }

    /// Exit status: 0 current, 1 behind, 2 not a released core.
    pub fn code(&self) -> i32 {
        match self {
            Status::Current { .. } => 0,
            Status::Behind { .. } => 1,
            Status::Unreleased => 2,
        }
    }
}

/// The version that first listed `stamp`.
fn first_with(list: &[Release], stamp: &str) -> Option<&'static str> {
    list.iter().find(|r| r.stamp == stamp).map(|r| r.version)
}

/// Classify a core by its c1 stamp text, against the compiled-in list.
pub fn status_of_stamp(stamp: &str) -> Status {
    classify(&releases(), stamp)
}

/// Classify a core by its c1 stamp text, against `list` (oldest first).
pub fn classify(list: &[Release], stamp: &str) -> Status {
    let Some(latest) = list.last() else {
        return Status::Unreleased;
    };
    if stamp == latest.stamp {
        return Status::Current {
            checked_against: latest.version,
        };
    }
    match first_with(list, stamp) {
        Some(v) => Status::Behind {
            released_in: v,
            latest_core: first_with(list, latest.stamp).unwrap_or(latest.version),
        },
        None => Status::Unreleased,
    }
}

/// Classify a core by its bytes. `None` for the stamp when it is not UTF-8
/// (so not a released core either).
pub fn check(bytes: &[u8]) -> (Option<String>, Status) {
    match hash(bytes, Scheme::C1) {
        Ok(s) => {
            let s = s.to_string();
            let st = status_of_stamp(&s);
            (Some(s), st)
        }
        Err(_) => (None, Status::Unreleased),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_core_is_current() {
        let core = include_str!("sigillum_core.rs");
        let (_, st) = check(core.as_bytes());
        assert_eq!(
            st,
            Status::Current {
                checked_against: env!("CARGO_PKG_VERSION")
            }
        );
        // A CRLF checkout of the same file is the same core.
        let crlf = core.replace('\n', "\r\n");
        assert_eq!(check(crlf.as_bytes()).1.code(), 0);
        assert_eq!(check(b"fn main() {}\n").1, Status::Unreleased);
        assert_eq!(check(b"\xff").1, Status::Unreleased);
    }

    #[test]
    fn behind_names_both_releases() {
        let r = |version, stamp| Release { version, stamp };
        let list = [
            r("0.2.0", "A"),
            r("0.3.0", "A"),
            r("0.4.0", "B"),
            r("0.5.0", "B"),
        ];
        assert_eq!(
            classify(&list, "A"),
            Status::Behind {
                released_in: "0.2.0",
                latest_core: "0.4.0"
            }
        );
        assert_eq!(
            classify(&list, "B"),
            Status::Current {
                checked_against: "0.5.0"
            }
        );
        assert_eq!(classify(&list, "C"), Status::Unreleased);
        assert_eq!(classify(&[], "A"), Status::Unreleased);
    }
}
