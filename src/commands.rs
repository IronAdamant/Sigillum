//! Commands: `ready`, `manifest`, `verify --manifest`, `verify-sig`,
//! `compare` and `embed-check`. Exit codes as everywhere: 0 done (or match), 1 mismatch
//! (or behind), 2 error. Errors come back as `Err` for `cli` to print.

use crate::guard::{self, RootPolicy};
use crate::json::Value;
use crate::manifest::{self, Status};
use crate::ssh_exec::{read_capped_file, MAX_POLICY_FILE_BYTES};
use crate::velum::root::is_windows_device_path;
use crate::{compare, embed, ready, verify_sig};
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
        if is_windows_device_path(name) {
            return Err(format!("cannot read {name}: refusing Windows device path"));
        }
        std::fs::read(name).map_err(|e| format!("cannot read {name}: {e}"))
    }
}

fn read_bounded_input(name: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    if name == "-" {
        let mut buf = Vec::new();
        std::io::stdin()
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read stdin: {e}"))?;
        if buf.len() as u64 > max_bytes {
            return Err(format!(
                "stdin exceeds maximum allowed size (> {max_bytes} bytes)"
            ));
        }
        Ok(buf)
    } else {
        read_capped_file(Path::new(name), name, max_bytes)
    }
}

fn unknown(f: &str) -> String {
    format!("unknown option {f:?}")
}

/// `sigillum ready [--json] [--project-root DIR] [--allow-home-root]`.
pub fn ready(rest: &[String]) -> Result<i32, String> {
    let mut json = false;
    let mut project_root: Option<&str> = None;
    let mut allow_home_root = false;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => json = true,
            "--project-root" => {
                project_root = Some(it.next().ok_or("--project-root needs DIR")?.as_str());
            }
            "--allow-home-root" => allow_home_root = true,
            f => {
                return Err(format!(
                    "ready takes --json/--project-root/--allow-home-root, got {f:?}"
                ))
            }
        }
    }
    let (code, r) = ready::report_for(project_root, allow_home_root);
    if json {
        println!("{}", r.to_json());
    } else if code == 0 {
        println!("{}", ready::SUMMARY);
    } else {
        println!(
            "ERROR  {}",
            r.get("summary").and_then(Value::as_str).unwrap_or("error")
        );
    }
    Ok(code)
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
                inputs.extend(manifest::split_list(&read_bounded_input(
                    from,
                    MAX_POLICY_FILE_BYTES,
                )?)?);
            }
            f if flags && f != "-" && f.starts_with('-') => return Err(unknown(f)),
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

/// `sigillum verify --manifest FILE [--root DIR] [--allow-home-root] [--strict]`
pub fn verify_manifest(rest: &[String]) -> Result<i32, String> {
    let (mut file, mut root, mut strict, mut allow_home_root) = (None, None, false, false);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--manifest" => file = Some(it.next().ok_or("--manifest needs FILE or -")?),
            "--root" => root = Some(it.next().ok_or("--root needs DIR")?),
            "--allow-home-root" => allow_home_root = true,
            "--strict" => strict = true,
            f if f.starts_with('-') => return Err(unknown(f)),
            other => {
                return Err(format!(
                    "verify --manifest takes no positional arguments, got {other:?}"
                ))
            }
        }
    }
    let file = file.ok_or("--manifest needs FILE")?;
    let root_buf = guard::resolve_project_root(RootPolicy {
        project_root: root.map(String::as_str),
        allow_home_root,
        prefer_git_root: false,
    })?;
    let root = root_buf.as_path();
    let lines = manifest::parse_under(
        &read_bounded_input(file, MAX_POLICY_FILE_BYTES)?,
        usize::MAX,
        root,
    )?;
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
    if strict {
        // The manifest file itself, when it lies under the root, is not an
        // unlisted delivery: it cannot list its own stamp.
        let own = (file != "-")
            .then(|| manifest_under_root(Path::new(file), root))
            .flatten();
        match manifest::unlisted(root, &lines, usize::MAX) {
            Ok(extra) => {
                for path in extra.into_iter().filter(|p| Some(p) != own.as_ref()) {
                    failed = true;
                    println!("UNLISTED  {path}");
                }
            }
            Err(e) => {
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

/// The manifest path of `file` under `root` (`/`-separated), when the file
/// lies inside that folder.
fn manifest_under_root(file: &Path, root: &Path) -> Option<String> {
    let file = std::fs::canonicalize(file).ok()?;
    let root = std::fs::canonicalize(root).ok()?;
    let rel = file.strip_prefix(&root).ok()?;
    let parts: Option<Vec<&str>> = rel.components().map(|c| c.as_os_str().to_str()).collect();
    Some(parts?.join("/"))
}

/// `sigillum verify-sig --signers FILE --sig FILE [--namespace NS] [--principal ID] [--raw] [--json] FILE`
pub fn verify_sig(rest: &[String]) -> Result<i32, String> {
    let (mut signers, mut sig, mut namespace, mut principal) = (None, None, None, None);
    let (mut raw, mut json) = (false, false);
    let mut files = Vec::new();
    let mut flags = true;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--" if flags => flags = false,
            "--signers" if flags => {
                signers = Some(it.next().ok_or("--signers needs FILE")?.as_str());
            }
            "--sig" if flags => {
                sig = Some(it.next().ok_or("--sig needs FILE")?.as_str());
            }
            "--namespace" if flags => {
                namespace = Some(it.next().ok_or("--namespace needs NAMESPACE")?.as_str());
            }
            "--principal" if flags => {
                principal = Some(it.next().ok_or("--principal needs PRINCIPAL")?.as_str());
            }
            "--raw" if flags => raw = true,
            "--json" if flags => json = true,
            f if flags && f.starts_with('-') && f != "-" => return Err(unknown(f)),
            _ => files.push(a.as_str()),
        }
    }
    let signers = signers.ok_or("--signers is required")?;
    let sig = sig.ok_or("--sig is required")?;
    let [file] = files.as_slice() else {
        return Err("verify-sig takes one FILE (or - for stdin)".into());
    };
    let signers_path = verify_sig::check_cli_file(signers)?;
    let sig_path = verify_sig::check_cli_file(sig)?;
    let target_buf = if *file == "-" {
        None
    } else {
        Some(verify_sig::check_cli_file(file)?)
    };
    let target = match &target_buf {
        Some(p) => verify_sig::Target::File(p.as_path()),
        None => verify_sig::Target::Stdin,
    };
    let req = verify_sig::Request {
        path_label: file,
        target,
        sig_label: sig,
        sig_path: &sig_path,
        signers_label: signers,
        signers_path: &signers_path,
        namespace: namespace.unwrap_or(verify_sig::DEFAULT_NAMESPACE),
        principal,
        raw,
    };
    let outcome = verify_sig::verify_detached(&req)?;
    if json {
        println!("{}", outcome.to_value().to_json());
    } else if outcome.valid {
        let who = outcome.principal.as_deref().unwrap_or("");
        println!(
            "OK  {}  ({who}, {}, {})",
            outcome.path, outcome.namespace, outcome.stamp
        );
    } else {
        let why = outcome
            .error
            .as_deref()
            .unwrap_or("signature verification failed");
        println!("INVALID  {}  ({why})", outcome.path);
    }
    Ok(outcome.exit_code())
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

/// `sigillum compare [--raw] [--lines-a N-M] [--lines-b N-M] [--json] FILE_A FILE_B`
pub fn compare(rest: &[String]) -> Result<i32, String> {
    let (mut raw, mut json) = (false, false);
    let (mut lines_a, mut lines_b) = (None, None);
    let mut files = Vec::new();
    let mut flags = true;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--" if flags => flags = false,
            "--raw" if flags => raw = true,
            "--json" if flags => json = true,
            "--lines-a" if flags => {
                let r = it.next().ok_or("--lines-a needs N-M")?;
                lines_a = Some(compare::Lines::parse(r)?);
            }
            "--lines-b" if flags => {
                let r = it.next().ok_or("--lines-b needs N-M")?;
                lines_b = Some(compare::Lines::parse(r)?);
            }
            f if flags && f != "-" && f.starts_with('-') => return Err(unknown(f)),
            _ => files.push(a.as_str()),
        }
    }
    let [a, b] = files.as_slice() else {
        return Err("compare takes two files: FILE_A FILE_B".into());
    };
    if *a == "-" && *b == "-" {
        return Err("stdin (-) can be read only once".into());
    }
    let (a_bytes, b_bytes) = (read_input(a)?, read_input(b)?);
    let side = |label, bytes, lines| compare::Side {
        label,
        bytes,
        lines,
    };
    let o = compare::compare(
        &side(a, &a_bytes, lines_a),
        &side(b, &b_bytes, lines_b),
        raw,
    )?;
    if json {
        println!("{}", o.to_value(a, b).to_json());
    } else {
        let at = |path: &str, lines: Option<compare::Lines>| match lines {
            Some(l) => format!("{path}:{}", l.show()),
            None => path.to_string(),
        };
        let (sa, sb) = (at(a, o.a_lines), at(b, o.b_lines));
        match &o.first_difference {
            None => println!("SAME  {sa}  {sb}  {}", o.a_stamp),
            Some(d) => {
                let line = |n: Option<usize>| n.map_or("(ended)".to_string(), |n| n.to_string());
                println!(
                    "DIFFERENT  {sa}  {sb}\n  first difference: line {} of a, line {} of b, column {}",
                    line(d.a_line),
                    line(d.b_line),
                    d.column
                );
                println!("  a: {}", d.a_text.as_deref().unwrap_or("(no line)"));
                println!("  b: {}", d.b_text.as_deref().unwrap_or("(no line)"));
            }
        }
    }
    Ok(if o.same { OK } else { FAIL })
}
