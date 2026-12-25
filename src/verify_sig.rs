//! Detached OpenSSH signature verification via `ssh-keygen -Y`.
//!
//! Zero external crates: delegates cryptographic verification to the OS
//! `ssh-keygen` binary (`-Y find-principals` and `-Y verify`). By default,
//! verifies over the `sha256-c1` canonical form so CRLF/LF and trailing
//! whitespace differences never invalidate a signature; `--raw` verifies
//! over exact raw bytes (streamed directly from disk). Fails closed on
//! missing `ssh-keygen`, untrusted signers, wrong principal or namespace,
//! tampered signatures or payloads, symlinks, and path traversal.

use crate::json::Value;
use crate::ssh_exec::{
    check_regular_file_capped, is_symlink_or_reparse, read_capped_file, run_ssh_keygen, StdinFeed,
    MAX_POLICY_FILE_BYTES, MAX_SIGNERS_BYTES, MAX_SIG_BYTES,
};
use crate::velum::root::is_windows_device_path;
use crate::{canonicalise, hash, manifest, sha256, stream, Scheme, Stamp};
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// Default OpenSSH `-n` signing namespace.
pub const DEFAULT_NAMESPACE: &str = "sigillum";
/// Verification backend reported in JSON output.
pub const BACKEND: &str = "ssh-keygen";

/// Target content to verify: a regular file on disk, or stdin (`-`, CLI only).
#[derive(Clone, Copy)]
pub enum Target<'a> {
    File(&'a Path),
    Stdin,
}

/// Inputs to [`verify_detached`].
pub struct Request<'a> {
    pub path_label: &'a str,
    pub target: Target<'a>,
    pub sig_label: &'a str,
    pub sig_path: &'a Path,
    pub signers_label: &'a str,
    pub signers_path: &'a Path,
    pub namespace: &'a str,
    pub principal: Option<&'a str>,
    pub raw: bool,
}

/// Result of a detached signature check (exit 0 when `valid`, 1 otherwise).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub valid: bool,
    pub path: String,
    pub sig: String,
    pub signers: String,
    pub namespace: String,
    pub principal: Option<String>,
    pub scheme: Scheme,
    pub stamp: Stamp,
    pub error: Option<String>,
}

impl Outcome {
    pub fn exit_code(&self) -> i32 {
        if self.valid {
            0
        } else {
            1
        }
    }

    pub fn to_value(&self) -> Value {
        let mut pairs = vec![
            ("valid", Value::Bool(self.valid)),
            ("path", Value::str(self.path.as_str())),
            ("sig", Value::str(self.sig.as_str())),
            ("signers", Value::str(self.signers.as_str())),
            ("namespace", Value::str(self.namespace.as_str())),
        ];
        if let Some(p) = &self.principal {
            pairs.push(("principal", Value::str(p.as_str())));
        }
        pairs.push(("scheme", Value::str(self.scheme.name())));
        pairs.push(("stamp", Value::String(self.stamp.to_string())));
        pairs.push(("backend", Value::str(BACKEND)));
        if let Some(e) = &self.error {
            pairs.push(("error", Value::str(e.as_str())));
        }
        Value::obj(pairs)
    }
}

/// Validate a CLI file argument for `verify-sig`: rejects empty strings,
/// control characters, `..` traversal, symbolic links / NTFS junctions
/// (including every parent directory component on both relative and absolute
/// paths), and non-regular files.
pub fn check_cli_file(given: &str) -> Result<PathBuf, String> {
    if given.is_empty() {
        return Err("empty path".into());
    }
    if given.chars().any(|c| c.is_ascii_control()) {
        return Err(format!("{given:?} contains a control character"));
    }
    if is_windows_device_path(given) {
        return Err(format!("refusing Windows device path {given:?}"));
    }
    let p = Path::new(given);
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "{given:?} has a `..` component; path traversal is not allowed"
        ));
    }
    if p.is_absolute() {
        check_abs_ancestors(p, given)?;
    } else if let Ok(rel) = manifest::normalise(given) {
        if !rel.is_empty() {
            manifest::no_links(Path::new("."), &rel)?;
        }
    } else {
        check_abs_ancestors(p, given)?;
    }
    check_regular_file(p, given)?;
    Ok(p.to_path_buf())
}

/// Refuse a symbolic link or Windows NTFS junction on any ancestor directory
/// (or leaf) of an absolute or drive-prefixed path.
pub(crate) fn check_abs_ancestors(path: &Path, label: &str) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!(
                    "{label:?} has a `..` component; path traversal is not allowed"
                ));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                // macOS ships `/var` -> `/private/var`, `/tmp` -> `/private/tmp`, `/etc` -> `/private/etc`.
                #[cfg(target_os = "macos")]
                if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
                    continue;
                }
                match std::fs::symlink_metadata(&cur) {
                    Ok(m) if is_symlink_or_reparse(&m) => {
                        return Err(format!(
                            "{} is a symbolic link; pass the real file instead",
                            cur.display()
                        ));
                    }
                    Ok(_) => {}
                    Err(_) => return Ok(()),
                }
            }
        }
    }
    Ok(())
}

fn check_regular_file(path: &Path, label: &str) -> Result<(), String> {
    if is_windows_device_path(&path.to_string_lossy()) {
        return Err(format!("refusing Windows device path {label}"));
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if is_symlink_or_reparse(&m) => Err(format!(
            "{label} is a symbolic link; pass the real file instead"
        )),
        Ok(m) if !m.is_file() => Err(format!("{label} is not a regular file")),
        Ok(_) => Ok(()),
        Err(e) => Err(format!("cannot read {label}: {e}")),
    }
}

fn validate_namespace(ns: &str) -> Result<(), String> {
    if ns.is_empty() || !ns.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(format!(
            "invalid namespace {ns:?}: must be non-empty printable ASCII with no whitespace"
        ));
    }
    Ok(())
}

fn validate_principal(p: &str) -> Result<(), String> {
    if p.is_empty() || p.chars().any(|c| c.is_whitespace() || c.is_ascii_control()) {
        return Err(format!(
            "invalid principal {p:?}: must be non-empty with no whitespace or control characters"
        ));
    }
    Ok(())
}

enum Payload<'a> {
    Bytes(Vec<u8>),
    RawFile(&'a Path),
}

fn prepare_payload<'a>(
    target: Target<'a>,
    label: &str,
    raw: bool,
) -> Result<(Stamp, Payload<'a>), String> {
    if raw {
        match target {
            Target::File(p) => {
                let stamp = stream::raw_file(p).map_err(|e| format!("cannot read {label}: {e}"))?;
                Ok((stamp, Payload::RawFile(p)))
            }
            Target::Stdin => {
                let bytes = read_stdin()?;
                let stamp = hash(&bytes, Scheme::Raw).map_err(|e| format!("{label}: {e}"))?;
                Ok((stamp, Payload::Bytes(bytes)))
            }
        }
    } else {
        let bytes = match target {
            Target::File(p) => read_capped_file(p, label, MAX_POLICY_FILE_BYTES)?,
            Target::Stdin => read_stdin()?,
        };
        let canon = canonicalise(&bytes, Scheme::C1).map_err(|e| format!("{label}: {e}"))?;
        let stamp = Stamp {
            scheme: Scheme::C1,
            digest: sha256::digest(&canon),
        };
        Ok((stamp, Payload::Bytes(canon)))
    }
}

fn read_stdin() -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    io::stdin()
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read stdin: {e}"))?;
    Ok(buf)
}

fn first_line(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(200).collect())
}

fn concise_error(stderr: &[u8], stdout: &[u8], fallback: &str) -> String {
    first_line(stderr)
        .or_else(|| first_line(stdout))
        .unwrap_or_else(|| fallback.to_string())
}

/// The path to hand `ssh-keygen`. On Windows a verbatim path
/// (`\\?\C:\...`, `\\?\UNC\server\share\...`) is written in its plain form:
/// the `ssh-keygen` that ships with Git for Windows cannot open the verbatim
/// form (it reads the backslashes as escapes), while the one in
/// `System32\OpenSSH` can open both. Other paths are passed unchanged.
pub fn for_ssh_keygen(p: &Path) -> PathBuf {
    if cfg!(windows) {
        if let Some(s) = p.to_str() {
            if let Some(rest) = s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix("//?/")) {
                if rest.len() >= 4
                    && rest[..3].eq_ignore_ascii_case("UNC")
                    && matches!(rest.as_bytes()[3], b'\\' | b'/')
                {
                    return PathBuf::from(format!(r"\\{}", rest[4..].replace('/', r"\")));
                }
                let b = rest.as_bytes();
                if b.len() >= 3
                    && b[0].is_ascii_alphabetic()
                    && b[1] == b':'
                    && matches!(b[2], b'\\' | b'/')
                {
                    return PathBuf::from(rest);
                }
            }
        }
    }
    p.to_path_buf()
}

/// When `ssh-keygen` failed because it could not open one of the files it
/// was given, the error that says so (exit 2): "could not read <file>".
/// Never "signer not trusted": an unreadable file proves nothing about the
/// signature. `None` for any other failure.
fn unreadable(stderr: &[u8], sig_label: &str, signers_label: &str) -> Option<String> {
    let text = String::from_utf8_lossy(stderr);
    let said = first_line(stderr).unwrap_or_default();
    let which = if text.contains("Couldn't read signature file")
        || text.contains("Couldn't open signature file")
    {
        sig_label.to_string()
    } else if text.contains("allowed keys file") || text.contains("allowed signers file") {
        signers_label.to_string()
    } else if text.contains("No such file or directory") || text.contains("Permission denied") {
        format!("{sig_label} or {signers_label}")
    } else {
        return None;
    };
    Some(format!(
        "could not read {which}: ssh-keygen could not open it ({said}); pass a plain path to a readable file"
    ))
}

/// `ssh-keygen` ends with 0, 1 or 255 (its fatal exit; -1 from the
/// Windows build). Any other status
/// (Windows' 0xC0000142 when the program could not start, or a signal)
/// means it never reached a verdict: an error (exit 2), not "signer not
/// trusted".
fn did_not_run(status: std::process::ExitStatus, stderr: &[u8]) -> Option<String> {
    match status.code() {
        Some(0 | 1 | 255 | -1) => None,
        code => Some(format!(
            "ssh-keygen did not run to a verdict (exit {}{}); check that the ssh-keygen on PATH starts",
            code.map_or("by signal".to_string(), |c| format!("{c:#x}")),
            first_line(stderr).map_or(String::new(), |l| format!(": {l}"))
        )),
    }
}

/// Ask trusted `ssh-keygen -Y find-principals` which allowed_signers principal(s)
/// match the signature key. `Ok(Err(reason))` is a clean verification
/// mismatch (exit 1); `Err(e)` is an operational error (exit 2).
fn find_principals(req: &Request<'_>) -> Result<Result<Vec<String>, String>, String> {
    let args = vec![
        OsString::from("-Y"),
        OsString::from("find-principals"),
        OsString::from("-f"),
        for_ssh_keygen(req.signers_path).into_os_string(),
        OsString::from("-s"),
        for_ssh_keygen(req.sig_path).into_os_string(),
    ];
    let out = run_ssh_keygen(&args, StdinFeed::None)?;

    if !out.status.success() {
        if let Some(e) = did_not_run(out.status, &out.stderr) {
            return Err(e);
        }
        if let Some(e) = unreadable(&out.stderr, req.sig_label, req.signers_label) {
            return Err(e);
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        let reason = if stderr.contains("parse signature") || stderr.contains("sshsig") {
            concise_error(&out.stderr, &out.stdout, "invalid signature format")
        } else {
            "signer not trusted by allowed_signers".to_string()
        };
        return Ok(Err(reason));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let principals: Vec<String> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    if principals.is_empty() {
        Ok(Err("signer not trusted by allowed_signers".to_string()))
    } else {
        Ok(Ok(principals))
    }
}

/// Run trusted `ssh-keygen -Y verify` for one candidate principal. Returns
/// `Ok(Ok(()))` on valid signature, `Ok(Err(reason))` on verification
/// failure (exit 1), and `Err(e)` on spawn/IO/timeout failure (exit 2).
fn verify_one(
    req: &Request<'_>,
    principal: &str,
    payload: &Payload<'_>,
) -> Result<Result<(), String>, String> {
    let args = vec![
        OsString::from("-Y"),
        OsString::from("verify"),
        OsString::from("-f"),
        for_ssh_keygen(req.signers_path).into_os_string(),
        OsString::from("-I"),
        OsString::from(principal),
        OsString::from("-n"),
        OsString::from(req.namespace),
        OsString::from("-s"),
        for_ssh_keygen(req.sig_path).into_os_string(),
    ];
    let feed = match payload {
        Payload::Bytes(b) => StdinFeed::Bytes(b.clone()),
        Payload::RawFile(p) => StdinFeed::File((*p).to_path_buf()),
    };
    let out = run_ssh_keygen(&args, feed)?;
    if out.status.success() {
        Ok(Ok(()))
    } else if let Some(e) = did_not_run(out.status, &out.stderr) {
        Err(e)
    } else if let Some(e) = unreadable(&out.stderr, req.sig_label, req.signers_label) {
        Err(e)
    } else {
        Ok(Err(concise_error(
            &out.stderr,
            &out.stdout,
            "signature verification failed",
        )))
    }
}

/// Verify a detached OpenSSH signature against `req`.
///
/// Returns `Ok(Outcome)` for valid (`valid: true`) and invalid (`valid: false`)
/// signatures, and `Err(message)` for usage, file, symlink, size-cap, UTF-8 or
/// trusted `ssh-keygen` operational errors.
pub fn verify_detached(req: &Request<'_>) -> Result<Outcome, String> {
    validate_namespace(req.namespace)?;
    if let Some(p) = req.principal {
        validate_principal(p)?;
    }
    check_regular_file_capped(req.signers_path, req.signers_label, MAX_SIGNERS_BYTES)?;
    check_regular_file_capped(req.sig_path, req.sig_label, MAX_SIG_BYTES)?;
    if let Target::File(p) = req.target {
        if req.raw {
            check_regular_file(p, req.path_label)?;
        } else {
            check_regular_file_capped(p, req.path_label, MAX_POLICY_FILE_BYTES)?;
        }
    }

    let scheme = if req.raw { Scheme::Raw } else { Scheme::C1 };
    let (stamp, payload) = prepare_payload(req.target, req.path_label, req.raw)?;

    let make_outcome = |valid: bool, principal: Option<String>, error: Option<String>| Outcome {
        valid,
        path: req.path_label.to_string(),
        sig: req.sig_label.to_string(),
        signers: req.signers_label.to_string(),
        namespace: req.namespace.to_string(),
        principal,
        scheme,
        stamp,
        error,
    };

    let (candidates, explicit) = match req.principal {
        Some(p) => (vec![p.to_string()], true),
        None => match find_principals(req)? {
            Ok(list) => (list, false),
            Err(reason) => return Ok(make_outcome(false, None, Some(reason))),
        },
    };

    let mut last_err = None;
    for candidate in &candidates {
        match verify_one(req, candidate, &payload)? {
            Ok(()) => return Ok(make_outcome(true, Some(candidate.clone()), None)),
            Err(reason) => last_err = Some(reason),
        }
    }

    let resolved = if explicit || candidates.len() == 1 {
        Some(candidates[0].clone())
    } else {
        None
    };
    Ok(make_outcome(
        false,
        resolved,
        Some(last_err.unwrap_or_else(|| "signature verification failed".into())),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_namespace_and_principal() {
        assert!(validate_namespace("sigillum").is_ok());
        assert!(validate_namespace("gate/v1.0").is_ok());
        for bad in ["", "a b", "a\tb", "a\nb", "\x07", "na\u{00e9}"] {
            assert!(validate_namespace(bad).is_err(), "{bad:?}");
        }
        assert!(validate_principal("human-reviewer").is_ok());
        assert!(validate_principal("alice@example.com").is_ok());
        for bad in ["", "a b", "a\nb", "\x1b"] {
            assert!(validate_principal(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_unreadable_file_is_never_a_verdict() {
        // What ssh-keygen (Git's and System32's) print when they cannot open
        // a file they were given.
        let sig =
            b"Couldn't read signature file: No such file or directory\nNo principal matched.\n";
        let e = unreadable(sig, "f.sig", "signers").unwrap();
        assert!(e.starts_with("could not read f.sig: "), "{e}");
        let keys =
            b"Unable to open allowed keys file \"\\\\?C:Users\": No such file or directory\n";
        let e = unreadable(keys, "f.sig", "signers").unwrap();
        assert!(e.starts_with("could not read signers: "), "{e}");
        let denied = b"sshsig: Permission denied\n";
        assert!(unreadable(denied, "f.sig", "signers").is_some());
        // Real verdicts stay verdicts.
        for verdict in [
            &b"No principal matched.\n"[..],
            b"Signature verification failed: incorrect signature\nCould not verify signature.\n",
            b"Couldn't parse signature: invalid format\n",
        ] {
            assert_eq!(unreadable(verdict, "f.sig", "signers"), None);
        }
    }

    #[test]
    fn verbatim_paths_are_passed_in_plain_form() {
        let plain = for_ssh_keygen(Path::new(r"\\?\C:\a\b.sig"));
        let slash = for_ssh_keygen(Path::new("//?/C:/a/b.sig"));
        let unc = for_ssh_keygen(Path::new(r"\\?\UNC\srv\share\b.sig"));
        let unc_lower = for_ssh_keygen(Path::new(r"\\?\unc\srv\share\b.sig"));
        let unc_slash = for_ssh_keygen(Path::new("//?/unc/srv/share/b.sig"));
        if cfg!(windows) {
            assert_eq!(plain, Path::new(r"C:\a\b.sig"));
            assert_eq!(slash, Path::new("C:/a/b.sig"));
            assert_eq!(unc, Path::new(r"\\srv\share\b.sig"));
            assert_eq!(unc_lower, Path::new(r"\\srv\share\b.sig"));
            assert_eq!(unc_slash, Path::new(r"\\srv\share\b.sig"));
        } else {
            assert_eq!(plain, Path::new(r"\\?\C:\a\b.sig"));
            assert_eq!(slash, Path::new("//?/C:/a/b.sig"));
        }
        assert_eq!(for_ssh_keygen(Path::new("a/b.sig")), Path::new("a/b.sig"));
    }

    /// A field run: Git's `ssh-keygen` could not start (0xC0000142, no
    /// stderr) and the answer was "signer not trusted".
    #[test]
    fn an_ssh_keygen_that_did_not_run_is_an_error() {
        #[cfg(windows)]
        let status = |code: u32| {
            use std::os::windows::process::ExitStatusExt;
            std::process::ExitStatus::from_raw(code)
        };
        #[cfg(unix)]
        let status = |code: u32| {
            use std::os::unix::process::ExitStatusExt;
            // A wait status: the exit code sits in the second byte (exit(-1)
            // reads back as 255); a low byte of 9 is death by SIGKILL.
            std::process::ExitStatus::from_raw(match code {
                0..=255 => (code << 8) as i32,
                u32::MAX => 255 << 8,
                _ => 9,
            })
        };
        for verdict in [1, 255, u32::MAX] {
            assert_eq!(
                did_not_run(status(verdict), b"No principal matched.\n"),
                None
            );
        }
        let e = did_not_run(status(0xC000_0142), b"").unwrap();
        assert!(e.contains("did not run to a verdict"), "{e}");
        if cfg!(windows) {
            assert!(e.contains("0xc0000142"), "{e}");
        }
    }

    #[test]
    fn cli_file_rejects_traversal_and_controls() {
        assert!(check_cli_file("").is_err());
        assert!(check_cli_file("../Cargo.toml").is_err());
        assert!(check_cli_file("a/../b").is_err());
        assert!(check_cli_file("a\nb").is_err());
    }
}
