//! The command line. Exit codes: 0 done (or match), 1 mismatch, 2 error.

use crate::{
    allowlist, bundle_parity, canonicalise, commands, hash, mcp, spec_lock, stream, verify, Scheme,
    Stamp,
};
use std::io::{Read, Write};

pub const HELP: &str = "\
sigillum: canonicalise, SHA-256 and verify content. std only.

Usage:
  sigillum hash [--raw] [FILE...]       print a stamp for each FILE (stdin if none or -)
  sigillum verify [--raw] STAMP [FILE]  check FILE (or stdin) against STAMP
  sigillum canon [FILE]                 write the c1 canonical bytes to stdout
  sigillum manifest [--raw] [--stamp] [--files-from FILE|-] PATH...
                                        one `<stamp>  <path>` line per file, sorted;
                                        directories are walked (skipping .git);
                                        --stamp prints only the manifest's own stamp
  sigillum verify --manifest FILE [--root DIR] [--strict]
                                        a delivery arrives: check every file its
                                        manifest or SHA256SUMS file lists
                                        (--strict fails on unlisted files; the
                                        manifest file itself is not one)
  sigillum verify-sig --signers FILE --sig FILE [--namespace NS]
                      [--principal ID] [--raw] [--json] FILE
                                        verify a detached OpenSSH signature;
                                        sign with: sigillum canon FILE |
                                        ssh-keygen -Y sign -f KEY -n sigillum > FILE.sig
                                        (--raw: ssh-keygen -Y sign -f KEY -n sigillum FILE)
  sigillum spec-lock init --paths GLOB... [--project-root DIR] [--json]
                                        lock spec files in .sigillum/spec-lock.manifest
                                        (interactive human TTY only)
  sigillum spec-lock verify [--require-sig] [--project-root DIR] [--json] [--verbose]
                                        verify locked spec files (and optional/required .sig)
  sigillum spec-lock apply-unlock --payload FILE --sig FILE [--project-root DIR] [--json]
                                        apply a human-signed spec-unlock-v1 payload
                                        (interactive human TTY only)
  sigillum verify-allowlist [--project-root DIR] [--json] [--verbose]
                                        verify hardcoded .sigillum/allowlist.json (+ .sig
                                        under -n sigillum-allowlist); zero-entry fast path
  sigillum verify-bundle-parity --bundle DIR --installed DIR [--rev REV] [--c1|--raw] [--json]
                                        compare git ls-tree HEAD -- <bundle>/ SHA-256 hashes
                                        against an installed directory
  sigillum compare [--raw] [--lines-a N-M] [--lines-b N-M] [--json] FILE_A FILE_B
                                        were these contents moved byte for byte?
                                        SAME with the stamp, or DIFFERENT and the
                                        first line and column where they part
  sigillum embed-check [--json] FILE    is FILE the latest released sigillum_core.rs?
  sigillum ready [--json]               readiness line for Mem-Harness
  sigillum mcp                          run the stdio MCP server (same as sigillum-mcp)
  sigillum help | --version

A stamp is <scheme>:<64 hex>. Schemes:
  sha256-c1  text, the default: UTF-8, LF line endings, no trailing spaces
             or tabs, one final newline (SPEC.md, c1)
  sha256     raw bytes, unchanged (--raw); same digest as sha256sum
verify takes the scheme from the stamp; --raw only says how to read a bare
64-hex digest (as from sha256sum). A manifest stamps each file sha256-c1
when it is UTF-8 text and sha256 otherwise (--raw: sha256 for all). Paths
are relative, with / separators; symbolic links are refused.

Exit status: 0 ok or match, 1 mismatch (or missing, or behind), 2 error.
";

const OK: i32 = 0;
const MISMATCH: i32 = 1;
const ERROR: i32 = 2;

pub fn main(args: Vec<String>) -> i32 {
    let Some((cmd, rest)) = args.split_first() else {
        eprint!("{HELP}");
        return ERROR;
    };
    let result = match cmd.as_str() {
        "hash" => cmd_hash(rest),
        "verify" if rest.iter().any(|a| a == "--manifest") => commands::verify_manifest(rest),
        "verify" => cmd_verify(rest),
        "verify-sig" => commands::verify_sig(rest),
        "spec-lock" => spec_lock::cli(rest),
        "verify-allowlist" => allowlist::cli(rest),
        "verify-bundle-parity" => bundle_parity::cli(rest),
        "compare" => commands::compare(rest),
        "manifest" => commands::manifest(rest),
        "embed-check" => commands::embed_check(rest),
        "ready" => commands::ready(rest),
        "canon" => cmd_canon(rest),
        "mcp" if rest.is_empty() => return mcp::serve(&mcp::server()),
        "mcp" => Err("mcp takes no arguments".into()),
        "help" | "--help" | "-h" => {
            print!("{HELP}");
            Ok(OK)
        }
        "--version" | "-V" | "version" => {
            println!("sigillum {}", env!("CARGO_PKG_VERSION"));
            Ok(OK)
        }
        other => Err(format!("unknown command {other:?}; see sigillum help")),
    };
    result.unwrap_or_else(|e| {
        eprintln!("sigillum: {e}");
        ERROR
    })
}

/// Split `--raw` from the positional arguments. Other flags are errors;
/// `--` ends flags.
fn parse(rest: &[String]) -> Result<(Scheme, Vec<String>), String> {
    let mut scheme = Scheme::C1;
    let mut pos = Vec::new();
    let mut flags = true;
    for a in rest {
        match a.as_str() {
            "--" if flags => flags = false,
            "--raw" if flags => scheme = Scheme::Raw,
            f if flags && f.starts_with('-') && f != "-" => {
                return Err(format!("unknown option {f:?}"))
            }
            _ => pos.push(a.clone()),
        }
    }
    Ok((scheme, pos))
}

fn read(name: &str) -> Result<Vec<u8>, String> {
    if name == "-" {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read stdin: {e}"))?;
        Ok(buf)
    } else {
        if crate::velum::root::is_windows_device_path(name) {
            return Err(format!("cannot read {name}: refusing Windows device path"));
        }
        std::fs::read(name).map_err(|e| format!("cannot read {name}: {e}"))
    }
}

/// The stamp of a file (or `-`). Raw stamps are streamed, so a large file
/// is never held in memory; c1 needs the whole text.
fn stamp_of(name: &str, scheme: Scheme) -> Result<Stamp, String> {
    if scheme == Scheme::Raw {
        let r = if name == "-" {
            stream::raw_stamp(std::io::stdin().lock())
        } else {
            stream::raw_file(std::path::Path::new(name))
        };
        let shown = if name == "-" { "stdin" } else { name };
        return r.map_err(|e| format!("cannot read {shown}: {e}"));
    }
    let shown = if name == "-" { "stdin" } else { name };
    hash(&read(name)?, scheme).map_err(|e| format!("{shown}: {e}"))
}

fn cmd_hash(rest: &[String]) -> Result<i32, String> {
    let (scheme, files) = parse(rest)?;
    if files.is_empty() {
        let stamp = stamp_of("-", scheme)?;
        println!("{stamp}");
        return Ok(OK);
    }
    if files.iter().filter(|f| *f == "-").count() > 1 {
        return Err("stdin (-) can be read only once".into());
    }
    let mut code = OK;
    for f in &files {
        match stamp_of(f, scheme) {
            Ok(stamp) => println!("{stamp}  {f}"),
            Err(e) => {
                eprintln!("sigillum: {e}");
                code = ERROR;
            }
        }
    }
    Ok(code)
}

fn cmd_verify(rest: &[String]) -> Result<i32, String> {
    let (scheme, pos) = parse(rest)?;
    let (stamp, file) = match pos.as_slice() {
        [s] => (s, "-"),
        [s, f] => (s, f.as_str()),
        _ => return Err("verify takes STAMP and at most one FILE".into()),
    };
    let expected = Stamp::parse_or_bare(stamp, scheme).map_err(|e| e.to_string())?;
    let v = if expected.scheme == Scheme::Raw {
        let actual = stamp_of(file, Scheme::Raw)?;
        crate::Verdict {
            matches: actual == expected,
            actual,
        }
    } else {
        verify(&read(file)?, &expected).map_err(|e| format!("{file}: {e}"))?
    };
    if v.matches {
        println!("OK  {file}");
        Ok(OK)
    } else {
        println!(
            "MISMATCH  {file}\n  expected {expected}\n  actual   {}",
            v.actual
        );
        Ok(MISMATCH)
    }
}

fn cmd_canon(rest: &[String]) -> Result<i32, String> {
    let (scheme, pos) = parse(rest)?;
    if scheme == Scheme::Raw {
        return Err("canon shows the c1 form; --raw would print the input unchanged".into());
    }
    let file = match pos.as_slice() {
        [] => "-",
        [f] => f.as_str(),
        _ => return Err("canon takes at most one FILE".into()),
    };
    let out = canonicalise(&read(file)?, Scheme::C1).map_err(|e| format!("{file}: {e}"))?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&out)
        .and_then(|_| stdout.flush())
        .map_err(|e| format!("cannot write stdout: {e}"))?;
    Ok(OK)
}
