//! Integration tests for Ideas 1.1 (`spec-lock`), 1.4 (`verify-allowlist`),
//! 1.12 (`verify-bundle-parity`), and the 4 Shared Standalone Conventions
//! (per-call `project_root` with `$HOME` refusal, compact default vs `verbose`,
//! and 5-state `health` in `sigillum ready --json`).

use sigillum::allowlist;
use sigillum::json::{self, Value};
use sigillum::{bundle_parity, hash, spec_lock, Scheme};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn fresh(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sigillum-pg-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let key = dir.join(name);
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", ""])
        .arg("-f")
        .arg(&key)
        .stdin(Stdio::null())
        .output()
        .expect("ssh-keygen required");
    assert!(out.status.success(), "{:?}", out);
    let pub_key = fs::read_to_string(dir.join(format!("{name}.pub")))
        .unwrap()
        .trim()
        .to_string();
    (key, pub_key)
}

fn sign_c1(dir: &Path, key: &Path, namespace: &str, stem: &str, raw: &[u8]) -> PathBuf {
    let canon = sigillum::canonicalise(raw, Scheme::C1).unwrap();
    let msg = dir.join(format!("{stem}.canon"));
    fs::write(&msg, &canon).unwrap();
    let out = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(key)
        .args(["-n", namespace])
        .arg(&msg)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    dir.join(format!("{stem}.canon.sig"))
}

fn run_cli(dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sigillum"));
    cmd.current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, _) in std::env::vars() {
        let u = k.to_ascii_uppercase();
        if u == "CLAUDECODE"
            || u.starts_with("CLAUDE_CODE_")
            || u.starts_with("ANTIGRAVITY_")
            || u.starts_with("LEGATUS_")
            || u.starts_with("MEM_HARNESS_")
            || u == "MEM_HARNESS"
        {
            cmd.env_remove(&k);
        }
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn call_mcp(dir: &Path, name: &str, args: &Value) -> (bool, String) {
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{name}","arguments":{}}}}}"#,
        args.to_json()
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_sigillum-mcp"))
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{req}").unwrap();
    let out = child.wait_with_output().unwrap();
    let reply = json::parse(String::from_utf8(out.stdout).unwrap().trim()).unwrap();
    let result = reply.get("result").unwrap();
    let text = result.get("content").unwrap().as_array().unwrap()[0]
        .get("text")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();
    (
        result.get("isError").and_then(Value::as_bool).unwrap(),
        text,
    )
}

fn make_file_symlink(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(target, link).unwrap();
}

#[test]
fn spec_lock_lifecycle_unlock_replay_protection_and_tty_gate() {
    let dir = fresh("speclock");
    let keys = fresh("speclock-keys");
    let state_dir = keys.join("state");
    fs::create_dir_all(dir.join("specs")).unwrap();
    fs::write(dir.join("specs/auth.spec.md"), "token ttl = 3600\n").unwrap();
    fs::write(dir.join("specs/state.spec.md"), "state = init\n").unwrap();

    // Not configured before init.
    let rep = spec_lock::verify_spec_lock(&dir, false, None).unwrap();
    assert_eq!(rep.status, "not_configured");
    assert_eq!(rep.exit_code(false), 0);
    assert_eq!(rep.exit_code(true), 1);

    // CLI init refuses non-TTY and agent env vars fail-closed.
    let (code, _, err) = run_cli(&dir, &["spec-lock", "init", "--paths", "specs/**"], &[]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("interactive terminal"), "{err}");

    let (code, _, err) = run_cli(
        &dir,
        &["spec-lock", "init", "--paths", "specs/**"],
        &[("CLAUDECODE", "1")],
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("CLAUDECODE"), "{err}");

    let (code, _, err) = run_cli(
        &dir,
        &["spec-lock", "init", "--paths", "specs/**"],
        &[("ANTIGRAVITY_SESSION", "xyz")],
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("ANTIGRAVITY_SESSION"), "{err}");

    let (code, _, err) = run_cli(
        &dir,
        &["spec-lock", "init", "--paths", "specs/**"],
        &[("MEM_HARNESS", "1")],
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("MEM_HARNESS"), "{err}");

    // SG2: Case-insensitive agent env vars MUST also trigger env-var refusal (not fall through to TTY).
    for (k, v) in [
        ("antigravity_session", "1"),
        ("claudecode", "1"),
        ("claude_code_session", "abc"),
        ("mem_harness", "1"),
    ] {
        let (code, _, err) = run_cli(
            &dir,
            &["spec-lock", "init", "--paths", "specs/**"],
            &[(k, v)],
        );
        assert_eq!(code, 2, "{k}={v}: {err}");
        assert!(
            err.to_ascii_lowercase().contains("environment variable"),
            "{k}={v} bypassed agent env check: {err}"
        );
    }

    // Library init creates manifest with sha256-c1 stamps.
    let (manifest_path, count) = spec_lock::init_manifest(&dir, &["specs/**".to_string()]).unwrap();
    assert_eq!(count, 2);
    assert!(manifest_path.is_file());

    // Unsigned verify passes when require_sig=false, fails when require_sig=true.
    let ok = spec_lock::verify_spec_lock(&dir, false, None).unwrap();
    assert_eq!(ok.status, "ok");
    assert_eq!(ok.locked_count, 2);
    assert!(!ok.signature_verified);

    let need_sig = spec_lock::verify_spec_lock(&dir, true, None).unwrap();
    assert_eq!(need_sig.status, "sig_invalid");

    // Sign manifest with dedicated namespace `sigillum-spec-lock`.
    let (key, pub_key) = gen_key(&keys, "human");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("human-reviewer {pub_key}\n")).unwrap();
    let m_bytes = fs::read(&manifest_path).unwrap();
    let sig_src = sign_c1(&keys, &key, spec_lock::NAMESPACE, "manifest", &m_bytes);
    fs::copy(&sig_src, dir.join(spec_lock::MANIFEST_SIG_REL)).unwrap();

    let signed_ok = spec_lock::verify_spec_lock(&dir, true, Some(&signers)).unwrap();
    assert_eq!(signed_ok.status, "ok");
    assert!(signed_ok.signature_verified);
    assert_eq!(signed_ok.principal.as_deref(), Some("human-reviewer"));

    // Wrong namespace signature fails closed.
    let wrong_ns = sign_c1(&keys, &key, "sigillum-allowlist", "manifest_bad", &m_bytes);
    fs::copy(&wrong_ns, dir.join(spec_lock::MANIFEST_SIG_REL)).unwrap();
    let bad_ns = spec_lock::verify_spec_lock(&dir, true, Some(&signers)).unwrap();
    assert_eq!(bad_ns.status, "sig_invalid");
    fs::copy(&sig_src, dir.join(spec_lock::MANIFEST_SIG_REL)).unwrap();

    // Modifying a locked file triggers `drifted`.
    let before = hash(b"token ttl = 3600\n", Scheme::C1).unwrap();
    let after = hash(b"token ttl = 900\n", Scheme::C1).unwrap();
    fs::write(dir.join("specs/auth.spec.md"), "token ttl = 900\n").unwrap();
    let drifted = spec_lock::verify_spec_lock(&dir, true, Some(&signers)).unwrap();
    assert_eq!(drifted.status, "drifted");
    assert_eq!(drifted.violations.len(), 1);
    assert_eq!(drifted.violations[0].kind, "modified");

    // Apply replay-proof `spec-unlock-v1` payload.
    let payload_text = format!(
        "spec-unlock-v1\naction: modify\npath: specs/auth.spec.md\nbefore: {before}\nafter: {after}\nreason: \"Tighten TTL\"\n"
    );
    let payload_file = keys.join("unlock.txt");
    fs::write(&payload_file, &payload_text).unwrap();
    let unlock_sig = sign_c1(
        &keys,
        &key,
        spec_lock::NAMESPACE,
        "unlock",
        payload_text.as_bytes(),
    );
    let apply_u = |p: &Path, s: &Path| {
        spec_lock::apply_unlock_with_state_dir(&dir, p, s, Some(&signers), Some(&state_dir))
    };
    let applied = apply_u(&payload_file, &unlock_sig).unwrap();
    assert_eq!(
        applied.get("status").and_then(Value::as_str),
        Some("applied")
    );
    assert_eq!(
        applied.get("principal").and_then(Value::as_str),
        Some("human-reviewer")
    );

    // Replaying the same unlock payload after the change fails (`before` mismatch).
    let replay_err = apply_u(&payload_file, &unlock_sig).unwrap_err();
    assert!(replay_err.contains("before mismatch"), "{replay_err}");

    // Verify now succeeds on updated file.
    let post = spec_lock::verify_spec_lock(&dir, false, Some(&signers)).unwrap();
    assert_eq!(post.status, "ok");

    // Deleted locked file -> `missing_file` with violation kind `deleted`.
    fs::remove_file(dir.join("specs/state.spec.md")).unwrap();
    let missing = spec_lock::verify_spec_lock(&dir, false, Some(&signers)).unwrap();
    assert_eq!(missing.status, "missing_file");
    assert_eq!(missing.violations[0].kind, "deleted");

    // Symlink substitution -> `symlink_rejected`.
    make_file_symlink(
        &dir.join("specs/auth.spec.md"),
        &dir.join("specs/state.spec.md"),
    );
    let sym = spec_lock::verify_spec_lock(&dir, false, Some(&signers)).unwrap();
    assert_eq!(sym.status, "drifted");
    assert_eq!(sym.violations[0].kind, "symlink_rejected");

    // `apply_unlock` refuses symlinked `.sigillum/spec-lock.manifest` before reading.
    let real_manifest = keys.join("real.manifest");
    fs::rename(&manifest_path, &real_manifest).unwrap();
    make_file_symlink(&real_manifest, &manifest_path);
    let sym_unlock_err = apply_u(&payload_file, &unlock_sig).unwrap_err();
    assert!(sym_unlock_err.contains("symbolic link"), "{sym_unlock_err}");
    fs::remove_file(&manifest_path).unwrap();
    fs::rename(&real_manifest, &manifest_path).unwrap();

    // MCP `sigillum_verify_spec_lock` works read-only with `project_root`.
    let (is_err, text) = call_mcp(
        &keys,
        "sigillum_verify_spec_lock",
        &Value::obj(vec![("project_root", Value::str(dir.to_string_lossy()))]),
    );
    assert!(!is_err, "{text}");
    assert!(text.contains(r#""status":"drifted""#), "{text}");

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&keys);
}

#[test]
fn allowlist_zero_entry_strict_schema_sig_line_hash_and_no_override() {
    let dir = fresh("allowlist");
    let keys = fresh("allowlist-keys");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/ffi.rs"), "fn a() {}\nunsafe fn ioctl() {}\n").unwrap();

    // 1. Missing allowlist -> zero_entries fast path (valid, no sig required).
    let rep = allowlist::verify_allowlist(&dir, None);
    assert!(rep.valid);
    assert_eq!(rep.status, "zero_entries");

    // 2. CLI forbids `--allowlist` override.
    let (code, _, err) = run_cli(
        &dir,
        &["verify-allowlist", "--allowlist", "other.json"],
        &[],
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--allowlist override is forbidden"), "{err}");

    // 3. Empty `entries: []` -> zero_entries fast path.
    fs::create_dir_all(dir.join(".sigillum")).unwrap();
    fs::write(
        dir.join(allowlist::ALLOWLIST_REL),
        r#"{"schema_version":1,"entries":[]}"#,
    )
    .unwrap();
    let rep = allowlist::verify_allowlist(&dir, None);
    assert!(rep.valid);
    assert_eq!(rep.status, "zero_entries");

    // 4. Unknown field `approvedBy` is rejected even before signature check.
    let line_stamp = hash(b"unsafe fn ioctl() {}", Scheme::C1).unwrap();
    let forged = format!(
        r#"{{"schema_version":1,"entries":[{{"id":"ALW-1","ruleId":"rust.unsafe","path":"src/ffi.rs","symbol":"ioctl","line":2,"lineSha256":"{line_stamp}","reason":"legacy","approvedBy":"human"}}]}}"#
    );
    fs::write(dir.join(allowlist::ALLOWLIST_REL), &forged).unwrap();
    let rep = allowlist::verify_allowlist(&dir, None);
    assert!(!rep.valid);
    assert_eq!(rep.status, "schema_invalid");
    assert!(rep.error.as_deref().unwrap_or("").contains("approvedBy"));

    // 5. Valid schema without `.sig` fails closed (`sig_invalid`).
    let clean = format!(
        r#"{{"schema_version":1,"entries":[{{"id":"ALW-1","ruleId":"rust.unsafe","path":"src/ffi.rs","symbol":"ioctl","line":2,"lineSha256":"{line_stamp}","reason":"legacy"}}]}}"#
    );
    fs::write(dir.join(allowlist::ALLOWLIST_REL), &clean).unwrap();
    let rep = allowlist::verify_allowlist(&dir, None);
    assert!(!rep.valid);
    assert_eq!(rep.status, "sig_invalid");

    // 6. Signed with wrong namespace (`sigillum-spec-lock`) -> rejected!
    let (key, pub_key) = gen_key(&keys, "reviewer");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("human {pub_key}\n")).unwrap();
    let wrong_ns = sign_c1(
        &keys,
        &key,
        spec_lock::NAMESPACE,
        "alw_wrong",
        clean.as_bytes(),
    );
    fs::copy(&wrong_ns, dir.join(allowlist::ALLOWLIST_SIG_REL)).unwrap();
    let rep = allowlist::verify_allowlist(&dir, Some(&signers));
    assert!(!rep.valid);
    assert_eq!(rep.status, "sig_invalid");

    // 7. Signed with exact namespace `sigillum-allowlist` -> PASSES and returns entries!
    let good_sig = sign_c1(
        &keys,
        &key,
        allowlist::NAMESPACE,
        "alw_good",
        clean.as_bytes(),
    );
    fs::copy(&good_sig, dir.join(allowlist::ALLOWLIST_SIG_REL)).unwrap();
    let rep = allowlist::verify_allowlist(&dir, Some(&signers));
    assert!(rep.valid, "{rep:?}");
    assert_eq!(rep.status, "ok");
    assert!(rep.signature_verified);
    assert_eq!(rep.entries.len(), 1);
    assert_eq!(rep.entries[0].id, "ALW-1");

    // 8. Mutating a single character on the exempted line -> `line_drifted`.
    fs::write(dir.join("src/ffi.rs"), "fn a() {}\nunsafe fn ioctl2() {}\n").unwrap();
    let rep = allowlist::verify_allowlist(&dir, Some(&signers));
    assert!(!rep.valid);
    assert_eq!(rep.status, "line_drifted");
    assert_eq!(rep.violations[0].kind, "line_drifted");

    // 9. MCP read-only check on empty project returns zero_entries cleanly.
    let empty_proj = fresh("allowlist-empty");
    let (is_err, text) = call_mcp(
        &keys,
        "sigillum_verify_allowlist",
        &Value::obj(vec![(
            "project_root",
            Value::str(empty_proj.to_string_lossy()),
        )]),
    );
    assert!(!is_err, "{text}");
    assert!(text.contains(r#""status":"zero_entries""#), "{text}");

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&keys);
    let _ = fs::remove_dir_all(&empty_proj);
}

#[test]
fn verify_bundle_parity_checks_git_head_against_installed_dir() {
    let repo = fresh("bundle-repo");
    let installed = fresh("bundle-inst");
    fs::create_dir_all(repo.join("plugin/rules")).unwrap();
    fs::write(repo.join("plugin/manifest.json"), "{\"v\":1}\n").unwrap();
    fs::write(repo.join("plugin/rules/agents.md"), "# rules\n").unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);

    // Mirror committed bundle into installed directory -> OK.
    fs::create_dir_all(installed.join("rules")).unwrap();
    fs::write(installed.join("manifest.json"), "{\"v\":1}\n").unwrap();
    fs::write(installed.join("rules/agents.md"), "# rules\n").unwrap();

    let rep =
        bundle_parity::verify_bundle_parity(&repo, "HEAD", "plugin", &installed, false).unwrap();
    assert!(rep.matched_all, "{rep:?}");
    assert_eq!(rep.checked, 2);
    assert_eq!(rep.matched, 2);

    // Extra file in installed dir -> drift.
    fs::write(installed.join("stale.md"), "old\n").unwrap();
    let rep =
        bundle_parity::verify_bundle_parity(&repo, "HEAD", "plugin", &installed, false).unwrap();
    assert!(!rep.matched_all);
    assert_eq!(rep.extra, vec!["stale.md"]);
    fs::remove_file(installed.join("stale.md")).unwrap();

    // Modified file -> mismatch.
    fs::write(installed.join("rules/agents.md"), "# modified\n").unwrap();
    let (code, out, err) = run_cli(
        &repo,
        &[
            "verify-bundle-parity",
            "--bundle",
            "plugin",
            "--installed",
            installed.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(code, 1, "{out}{err}");
    assert!(out.contains(r#""status":"drift""#), "{out}");
    assert!(out.contains("rules/agents.md"), "{out}");

    let _ = fs::remove_dir_all(&repo);
    let _ = fs::remove_dir_all(&installed);
}

#[test]
fn standalone_conventions_home_refusal_compact_and_5_state_health() {
    let dir = fresh("conv");
    fs::write(dir.join("hello.txt"), "hello\n").unwrap();

    // 1. `sigillum ready --json` includes 5-state `health: "READY"`.
    let (code, out, err) = run_cli(&dir, &["ready", "--json"], &[]);
    assert_eq!(code, 0, "{err}");
    let v = json::parse(out.trim()).unwrap();
    assert_eq!(v.get("health").and_then(Value::as_str), Some("READY"));
    assert_eq!(v.get("ready").and_then(Value::as_bool), Some(true));

    // 2. Passing `$HOME` as `--project-root` is refused with `health: "ERROR"`.
    let home = if cfg!(windows) {
        r"C:\Users\example_user"
    } else {
        "/home/example_user"
    };
    let (code, out, _) = run_cli(&dir, &["ready", "--json", "--project-root", home], &[]);
    assert_eq!(code, 1, "{out}");
    let v = json::parse(out.trim()).unwrap();
    assert_eq!(v.get("health").and_then(Value::as_str), Some("ERROR"));
    assert_eq!(v.get("ready").and_then(Value::as_bool), Some(false));

    // 3. MCP refuses `$HOME` as `project_root` unless `allow_home_root: true`.
    let (is_err, text) = call_mcp(
        &dir,
        "sigillum_hash",
        &Value::obj(vec![
            ("path", Value::str("hello.txt")),
            ("project_root", Value::str(home)),
        ]),
    );
    assert!(is_err, "{text}");
    assert!(text.contains("refusing home directory"), "{text}");

    // 4. Compact default vs `verbose: true` on large batch output.
    let items: Vec<Value> = (0..60)
        .map(|i| Value::obj(vec![("content", Value::str(format!("payload-{i:04}")))]))
        .collect();
    let (is_err, compact_text) = call_mcp(
        &dir,
        "sigillum_hash",
        &Value::obj(vec![("items", Value::Array(items.clone()))]),
    );
    assert!(!is_err, "{compact_text}");
    assert!(
        compact_text.len() <= 2048,
        "compact len={}",
        compact_text.len()
    );
    assert!(compact_text.contains("truncated_count"), "{compact_text}");

    let (is_err, full_text) = call_mcp(
        &dir,
        "sigillum_hash",
        &Value::obj(vec![
            ("items", Value::Array(items)),
            ("verbose", Value::Bool(true)),
        ]),
    );
    assert!(!is_err, "{full_text}");
    assert!(full_text.len() > 2048, "full len={}", full_text.len());
    assert!(!full_text.contains("truncated_count"), "{full_text}");

    // 5. SG3: `sigillum-mcp --version` / `--help` / invalid flag exit promptly without hanging on stdin.
    for (flag, expect_code, expect_text) in [
        ("--version", 0, "sigillum-mcp "),
        ("-V", 0, "sigillum-mcp "),
        ("--help", 0, "Usage:"),
        ("-h", 0, "Usage:"),
        ("--bogus-flag", 2, "unknown argument"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_sigillum-mcp"))
            .arg(flag)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("run sigillum-mcp flag");
        assert_eq!(out.status.code(), Some(expect_code), "flag={flag}");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(combined.contains(expect_text), "flag={flag}: {combined}");
    }

    // 6. SG3 + VL6: `\\?\CON` is refused unconditionally as UnsafePath (even with --allow-home-root).
    for extra in [&[][..], &["--allow-home-root"][..]] {
        let mut args = vec!["ready", "--json", "--project-root", r"\\?\CON"];
        args.extend_from_slice(extra);
        let (code, out, _) = run_cli(&dir, &args, &[]);
        assert_eq!(code, 1, "{args:?}: {out}");
        assert!(
            out.contains("unsafe path rejected") && out.contains("Windows device path"),
            "{args:?}: {out}"
        );
        assert!(
            !out.contains("refusing filesystem root"),
            "{args:?}: must not misclassify device as filesystem root: {out}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
