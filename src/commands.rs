//! The commands added in 0.3: `ready`, `manifest`, `verify --manifest` and
//! `embed-check`. Exit codes as everywhere: 0 done (or match), 1 mismatch
//! (or behind), 2 error. Errors come back as `Err` for `cli` to print.

use crate::json::Value;
use crate::manifest::{self, Status};
use crate::{embed, ready};
use std::io::Read;
use std::path::Path;

const OK: i32 = 0;
const FAIL: i32 = 1;
const ERROR: i32 = 2;

fn read_input(name: &str) -> Result<Vec<u8>, String> {
    if name == "-" {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read stdin: {e}"))?;
        Ok(buf)
    } else {
        std::fs::read(name).map_err(|e| format!("cannot read {name}: {e}"))
    }
}

fn unknown(f: &str) -> String {
    format!("unknown option {f:?}")
}

/// `sigillum ready [--json]`. Always exit 0.
pub fn ready(rest: &[String]) -> Result<i32, String> {
    let mut json = false;
    for a in rest {
        match a.as_str() {
            "--json" => json = true,
            f => return Err(format!("ready takes only --json, got {f:?}")),
        }
    }
    let r = ready::report();
    if json {
        println!("{}", r.to_json());
    } else {
        println!("{}", ready::SUMMARY);
    }
    Ok(OK)
}

/// `sigillum manifest [--raw] [--stamp] [--files-from FILE|-] PATH...`
pub fn manifest(rest: &[String]) -> Result<i32, String> {
    let (mut raw, mut stamp_only) = (false, false);
    let mut inputs = Vec::new();
    let mut flags = true;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--" if flags => flags = false,
            "--raw" if flags => raw = true,
            "--stamp" if flags => stamp_only = true,
            "--files-from" if flags => {
                let from = it.next().ok_or("--files-from needs FILE or -")?;
                inputs.extend(manifest::split_list(&read_input(from)?)?);
            }
            f if flags && f.starts_with('-') => return Err(unknown(f)),
            _ => inputs.push(a.clone()),
        }
    }
    if inputs.is_empty() {
        return Err("manifest needs at least one PATH (or --files-from)".into());
    }
    let lines = manifest::build(Path::new("."), &inputs, raw, usize::MAX)?;
    let text = manifest::text(&lines);
    if stamp_only {
        println!("{}", manifest::stamp_of(text.as_bytes())?);
    } else {
        print!("{text}");
    }
    Ok(OK)
}

/// `sigillum verify --manifest FILE [--root DIR]`
pub fn verify_manifest(rest: &[String]) -> Result<i32, String> {
    let (mut file, mut root) = (None, None);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--manifest" => file = Some(it.next().ok_or("--manifest needs FILE or -")?),
            "--root" => root = Some(it.next().ok_or("--root needs DIR")?),
            f if f.starts_with('-') => return Err(unknown(f)),
            other => {
                return Err(format!(
                    "verify --manifest takes no positional arguments, got {other:?}"
                ))
            }
        }
    }
    let file = file.ok_or("--manifest needs FILE")?;
    let root = Path::new(root.map(String::as_str).unwrap_or("."));
    if !root.is_dir() {
        return Err(format!("--root {}: not a directory", root.display()));
    }
    let lines = manifest::parse(&read_input(file)?, usize::MAX)?;
    let (mut failed, mut errored) = (false, false);
    for line in &lines {
        match manifest::check(root, line) {
            Status::Ok => println!("OK  {}", line.path),
            Status::Mismatch(actual) => {
                failed = true;
                println!(
                    "MISMATCH  {}\n  expected {}\n  actual   {actual}",
                    line.path, line.stamp
                );
            }
            Status::Missing => {
                failed = true;
                println!("MISSING  {}", line.path);
            }
            Status::Error(e) => {
                errored = true;
                eprintln!("sigillum: {e}");
            }
        }
    }
    Ok(if errored {
        ERROR
    } else if failed {
        FAIL
    } else {
        OK
    })
}

/// `sigillum embed-check [--json] FILE`
pub fn embed_check(rest: &[String]) -> Result<i32, String> {
    let mut json = false;
    let mut files = Vec::new();
    for a in rest {
        match a.as_str() {
            "--json" => json = true,
            f if f.starts_with('-') && f != "-" => return Err(unknown(f)),
            _ => files.push(a.as_str()),
        }
    }
    let [file] = files.as_slice() else {
        return Err("embed-check takes one FILE".into());
    };
    let (stamp, status) = embed::check(&read_input(file)?);
    if json {
        let opt = |s: Option<&str>| s.map(Value::str).unwrap_or(Value::Null);
        println!(
            "{}",
            Value::obj(vec![
                ("file", Value::str(*file)),
                ("stamp", opt(stamp.as_deref())),
                ("status", Value::str(status.word())),
                (
                    "released_in",
                    opt(stamp.as_deref().and_then(embed::released_in))
                ),
                ("latest_core", opt(embed::latest_core())),
                ("checked_against", Value::str(embed::latest_version())),
            ])
            .to_json()
        );
    } else {
        match &status {
            embed::Status::Current { checked_against } => {
                println!("current ({checked_against})")
            }
            embed::Status::Behind {
                released_in,
                latest_core,
            } => println!("behind: released in {released_in}, latest core is {latest_core}"),
            embed::Status::Unreleased => match &stamp {
                Some(s) => println!("not a released Sigillum core: {s}"),
                None => println!("not a released Sigillum core: not valid UTF-8"),
            },
        }
    }
    Ok(status.code())
}
