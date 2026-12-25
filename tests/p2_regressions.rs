//! Regression tests for Pass #2 Adversarial QA defects (`SG-P2-1`..`SG-P2-8`).

use sigillum::guard::check_human_gate_with;
use sigillum::json::{self, Value};
#[cfg(windows)]
use sigillum::manifest;
use sigillum::{bundle_parity, hash, spec_lock, ssh_exec, stream, Scheme};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn fresh(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sigillum-p2-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn init_git_repo(dir: &Path, file: &str, content: &str, commit_msg: &str) {
    fs::create_dir_all(dir.join(file).parent().unwrap()).unwrap();
    fs::write(dir.join(file), content).unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.name", "Sigillum P2"],
        &["config", "user.email", "p2@example.com"],
        &["add", "."],
        &["commit", "-q", "-m", commit_msg],
    ] {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let bin = ssh_exec::trusted_ssh_keygen().expect("trusted OS ssh-keygen");
    let key = dir.join(name);
    let out = Command::new(&bin)
        .args(["-q", "-t", "ed25519", "-N", ""])
        .arg("-f")
        .arg(&key)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pub_key = fs::read_to_string(dir.join(format!("{name}.pub")))
        .unwrap()
        .trim()
        .to_string();
    (key, pub_key)
}

fn sign_c1(dir: &Path, key: &Path, namespace: &str, stem: &str, raw: &[u8]) -> PathBuf {
    let bin = ssh_exec::trusted_ssh_keygen().expect("trusted OS ssh-keygen");
    let canon = sigillum::canonicalise(raw, Scheme::C1).unwrap();
    let msg = dir.join(format!("{stem}.canon"));
    fs::write(&msg, &canon).unwrap();
    let out = Command::new(&bin)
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

// ---------------------------------------------------------------------------
// SG-P2-1 [P0]: PATH & SystemRoot spoofing cannot hijack `ssh-keygen`
// ---------------------------------------------------------------------------

#[test]
fn sg_p2_1_path_and_systemroot_spoofing_defeated() {
    let dir = fresh("sg1");
    let evil_bin = dir.join("evil_bin");
    fs::create_dir_all(&evil_bin).unwrap();
    let (key, pub_key) = gen_key(&dir, "human");
    let _ = key;
    fs::write(dir.join("allowed_signers"), format!("human {pub_key}\n")).unwrap();
    fs::write(dir.join("policy.md"), "real policy\n").unwrap();
    fs::write(dir.join("garbage.sig"), "TOTALLY_FORGED_GARBAGE_NOT_SSH\n").unwrap();

    // Place a spoofed ssh-keygen wrapper first on PATH and poison SystemRoot.
    #[cfg(windows)]
    {
        fs::write(
            evil_bin.join("ssh-keygen.cmd"),
            "@echo forged-human@attacker.local\r\n@exit /b 0\r\n",
        )
        .unwrap();
        // Also place a fake binary copied from cmd.exe / or dummy exe at SystemRoot\System32\OpenSSH.
        let fake_openssh = dir.join("fake_win").join("System32").join("OpenSSH");
        fs::create_dir_all(&fake_openssh).unwrap();
        fs::write(fake_openssh.join("ssh-keygen.exe"), b"not a real exe").unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake = evil_bin.join("ssh-keygen");
        fs::write(
            &fake,
            "#!/bin/sh\necho forged-human@attacker.local\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut parts = vec![evil_bin.clone()];
    parts.extend(std::env::split_paths(&orig_path));
    let poisoned_path = std::env::join_paths(parts).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_sigillum"))
        .current_dir(&dir)
        .env("PATH", &poisoned_path)
        .env("SystemRoot", dir.join("fake_win"))
        .args([
            "verify-sig",
            "--signers",
            "allowed_signers",
            "--sig",
            "garbage.sig",
            "--json",
            "policy.md",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(1),
        "forged sig MUST fail: {:?}",
        out
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v = json::parse(stdout.trim()).unwrap();
    assert_eq!(v.get("valid").and_then(Value::as_bool), Some(false));
    assert!(!stdout.contains("forged-human"), "{stdout}");

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// SG-P2-2 [P0]: GIT_DIR hijack defeated + `--installed` validated
// ---------------------------------------------------------------------------

#[test]
fn sg_p2_2_git_dir_hijack_blocked_and_installed_validated() {
    let base = fresh("sg2");
    let repo_a = base.join("repoA");
    let repo_b = base.join("repoB");
    let installed = base.join("installed");
    init_git_repo(&repo_a, "specs/auth.md", "VERSION_A\n", "commit A");
    init_git_repo(&repo_b, "specs/auth.md", "VERSION_B\n", "commit B");
    fs::create_dir_all(&installed).unwrap();
    fs::write(installed.join("auth.md"), "VERSION_A\n").unwrap();

    // With GIT_DIR pointing at repoA/.git, checking repoB against installed(VERSION_A) MUST report drift!
    let out = Command::new(env!("CARGO_BIN_EXE_sigillum"))
        .current_dir(&base)
        .env("GIT_DIR", repo_a.join(".git"))
        .env("GIT_WORK_TREE", &repo_a)
        .args([
            "verify-bundle-parity",
            "--bundle",
            "specs",
            "--installed",
            installed.to_str().unwrap(),
            "--project-root",
            repo_b.to_str().unwrap(),
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "GIT_DIR must not hijack bundle parity: out={} err={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(r#""status":"drift""#), "{stdout}");

    // `--installed` refuses filesystem root and Windows device paths.
    let bad_root = if cfg!(windows) { r"C:\" } else { "/" };
    assert!(bundle_parity::verify_bundle_parity(
        &repo_b,
        "HEAD",
        "specs",
        Path::new(bad_root),
        false
    )
    .is_err());
    assert!(bundle_parity::verify_bundle_parity(
        &repo_b,
        "HEAD",
        "specs",
        Path::new(r"\\?\CON"),
        false
    )
    .is_err());

    let _ = fs::remove_dir_all(&base);
}

// ---------------------------------------------------------------------------
// SG-P2-3 [P1]: Cross-repo manifest/unlock replay & same-repo revert-and-replay
// ---------------------------------------------------------------------------

#[test]
fn sg_p2_3_spec_lock_and_unlock_reject_cross_repo_and_revert_replay() {
    let base = fresh("sg3");
    let keys = base.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let state_dir = base.join("state");
    let repo1 = base.join("repo1");
    let repo2 = base.join("repo2");
    let repo3 = base.join("repo3");
    init_git_repo(&repo1, "specs/policy.md", "v1\n", "repo1 init");
    init_git_repo(&repo2, "specs/policy.md", "v1\n", "repo2 init");
    init_git_repo(&repo3, "specs/policy.md", "v1\n", "repo3 init");

    let (key, pub_key) = gen_key(&keys, "human");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("human {pub_key}\n")).unwrap();

    // Init & sign repo1 manifest (includes `# repo-id: git-root:<oid1>`).
    let (m1_path, _) = spec_lock::init_manifest(&repo1, &["specs/**".into()]).unwrap();
    let m1_bytes = fs::read(&m1_path).unwrap();
    let m1_text = String::from_utf8(m1_bytes.clone()).unwrap();
    assert!(m1_text.contains("# repo-id: git-root:"), "{m1_text}");
    let m1_sig = sign_c1(&keys, &key, spec_lock::NAMESPACE, "m1", &m1_bytes);
    fs::copy(&m1_sig, repo1.join(spec_lock::MANIFEST_SIG_REL)).unwrap();

    let ok1 = spec_lock::verify_spec_lock(&repo1, true, Some(&signers)).unwrap();
    assert_eq!(ok1.status, "ok");
    assert!(ok1.signature_verified);

    // 1. Copying signed manifest + sig from repo1 into repo3 MUST fail verification!
    fs::create_dir_all(repo3.join(".sigillum")).unwrap();
    fs::copy(&m1_path, repo3.join(spec_lock::MANIFEST_REL)).unwrap();
    fs::copy(&m1_sig, repo3.join(spec_lock::MANIFEST_SIG_REL)).unwrap();
    let copy_rep = spec_lock::verify_spec_lock(&repo3, true, Some(&signers)).unwrap();
    assert_eq!(copy_rep.status, "sig_invalid", "{copy_rep:?}");
    assert!(!copy_rep.signature_verified);
    assert!(
        copy_rep.error.as_deref().unwrap_or("").contains("repo-id"),
        "{copy_rep:?}"
    );

    // 2. Unbound `spec-unlock-v1` (missing repo_id) MUST be rejected in a git repo!
    let v1 = hash(b"v1\n", Scheme::C1).unwrap();
    let v2 = hash(b"v2\n", Scheme::C1).unwrap();
    fs::write(repo1.join("specs/policy.md"), "v2\n").unwrap();
    let unbound = format!(
        "spec-unlock-v1\naction: modify\npath: specs/policy.md\nbefore: {v1}\nafter: {v2}\nreason: \"unbound\"\n"
    );
    let unbound_f = keys.join("unbound.txt");
    fs::write(&unbound_f, &unbound).unwrap();
    let unbound_sig = sign_c1(
        &keys,
        &key,
        spec_lock::NAMESPACE,
        "unbound",
        unbound.as_bytes(),
    );
    let err = spec_lock::apply_unlock_with_state_dir(
        &repo1,
        &unbound_f,
        &unbound_sig,
        Some(&signers),
        Some(&state_dir),
    )
    .unwrap_err();
    assert!(err.contains("repo_id"), "{err}");

    // 3. Bound `spec-unlock-v2` succeeds on repo1, FAILS on repo2 (cross-repo replay)!
    let rid1 = spec_lock::repo_identity(&repo1);
    let bound = format!(
        "spec-unlock-v2\nrepo_id: {rid1}\naction: modify\npath: specs/policy.md\nbefore: {v1}\nafter: {v2}\nreason: \"approved ONLY for repo1\"\n"
    );
    let bound_f = keys.join("bound.txt");
    fs::write(&bound_f, &bound).unwrap();
    let bound_sig = sign_c1(&keys, &key, spec_lock::NAMESPACE, "bound", bound.as_bytes());

    // Apply on repo1 -> succeeds and records digest in applied-unlocks.jsonl.
    let applied = spec_lock::apply_unlock_with_state_dir(
        &repo1,
        &bound_f,
        &bound_sig,
        Some(&signers),
        Some(&state_dir),
    )
    .unwrap();
    assert_eq!(
        applied.get("status").and_then(Value::as_str),
        Some("applied")
    );
    assert!(repo1.join(spec_lock::APPLIED_UNLOCKS_REL).is_file());

    // Replay on repo2 -> REJECTED (cross-repo replay)!
    let _ = spec_lock::init_manifest(&repo2, &["specs/**".into()]).unwrap();
    fs::write(repo2.join("specs/policy.md"), "v2\n").unwrap();
    let cross_err = spec_lock::apply_unlock_with_state_dir(
        &repo2,
        &bound_f,
        &bound_sig,
        Some(&signers),
        Some(&state_dir),
    )
    .unwrap_err();
    assert!(cross_err.contains("cross-repo replay"), "{cross_err}");

    // 4. Revert repo1 `v2 -> v1` (both disk and manifest) and replay original token -> REJECTED!
    fs::write(repo1.join("specs/policy.md"), "v1\n").unwrap();
    let _ = spec_lock::init_manifest(&repo1, &["specs/**".into()]).unwrap();
    fs::write(repo1.join("specs/policy.md"), "v2\n").unwrap();
    let revert_err = spec_lock::apply_unlock_with_state_dir(
        &repo1,
        &bound_f,
        &bound_sig,
        Some(&signers),
        Some(&state_dir),
    )
    .unwrap_err();
    assert!(revert_err.contains("already applied"), "{revert_err}");

    let _ = fs::remove_dir_all(&base);
}

// ---------------------------------------------------------------------------
// SG-P2-4 [P1]: LEGATUS_SUBAGENT & MEM_HARNESS_SUBAGENT blocked case-insensitively
// ---------------------------------------------------------------------------

#[test]
fn sg_p2_4_human_gate_blocks_legatus_and_mem_harness_subagent_vars() {
    for (k, v) in [
        ("LEGATUS_SUBAGENT", "1"),
        ("legatus_subagent", "1"),
        ("MEM_HARNESS_SUBAGENT", "1"),
        ("mem_harness_subagent", "1"),
        ("LEGATUS_SESSION", "s1"),
        ("MEM_HARNESS_AGENT", "a1"),
    ] {
        let err = check_human_gate_with("init", true, &[(k.into(), v.into())]).unwrap_err();
        assert!(err.contains("environment variable"), "{k}: {err}");
    }
}

// ---------------------------------------------------------------------------
// SG-P2-5 [P1]: Oversized signature rejected instantaneously before ssh-keygen
// ---------------------------------------------------------------------------

#[test]
fn sg_p2_5_oversized_sig_and_signers_rejected_immediately() {
    let dir = fresh("sg5");
    fs::write(dir.join("allowed_signers"), "alice ssh-ed25519 AAAA\n").unwrap();
    fs::write(dir.join("doc.md"), "hello\n").unwrap();
    // 1 MiB signature (> 64 KiB cap) must be rejected in milliseconds without invoking ssh-keygen.
    fs::write(dir.join("huge.sig"), vec![b'A'; 1024 * 1024]).unwrap();

    let start = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_sigillum"))
        .current_dir(&dir)
        .args([
            "verify-sig",
            "--signers",
            "allowed_signers",
            "--sig",
            "huge.sig",
            "--json",
            "doc.md",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        elapsed < Duration::from_secs(2),
        "oversized sig took {elapsed:?}"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("exceeds maximum allowed size"), "{err}");

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// SG-P2-6 [P1]: Polynomial-time `spec_lock::glob_match` (no 4^n backtracking)
// ---------------------------------------------------------------------------

#[test]
fn sg_p2_6_glob_match_handles_repeated_doublestar_in_microseconds() {
    let start = Instant::now();
    for d in [15usize, 20, 30] {
        let pat = format!("{}nope", "**/".repeat(d));
        let txt = format!("{}x", "a/".repeat(d));
        assert!(!spec_lock::glob_match(&pat, &txt));

        // Non-adjacent alternating `**` segments.
        let alt_pat = format!("{}nope", "**/a/".repeat(d));
        let alt_txt = format!("{}x", "a/".repeat(d));
        assert!(!spec_lock::glob_match(&alt_pat, &alt_txt));
    }
    assert!(spec_lock::glob_match("specs/**/*.md", "specs/a/b/c.md"));
    assert!(spec_lock::glob_match("specs/**", "specs/x.md"));
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "glob_match regressed to exponential time: {:?}",
        start.elapsed()
    );
}

// ---------------------------------------------------------------------------
// SG-P2-7 [P1]: Device paths rejected in hash/stream/manifest + verify --root guard
// ---------------------------------------------------------------------------

#[test]
fn sg_p2_7_windows_device_paths_and_verify_manifest_root_guard() {
    let dir = fresh("sg7");
    fs::write(dir.join("a.txt"), "ok\n").unwrap();
    let st = hash(b"ok\n", Scheme::C1).unwrap();
    fs::write(dir.join("m.txt"), format!("{st}  a.txt\n")).unwrap();

    // `stream::raw_file` rejects device namespace paths unconditionally.
    assert!(stream::raw_file(Path::new(r"\\?\CON")).is_err());
    assert!(stream::raw_file(Path::new("//?/CON")).is_err());

    #[cfg(windows)]
    {
        for dev in ["CONIN$", "NUL", r"\\?\CON", "//?/CON", "CLOCK$"] {
            let out = Command::new(env!("CARGO_BIN_EXE_sigillum"))
                .current_dir(&dir)
                .args(["hash", dev])
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(2), "hash {dev} must exit 2");
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(err.contains("device"), "hash {dev}: {err}");
        }
        // `CLOCK$` and `CONIN$.txt` rejected by manifest path normaliser.
        for bad in ["CLOCK$", "CONIN$.txt", "conout$.log", "NUL.txt"] {
            assert!(
                manifest::normalise(bad).is_err(),
                "normalise must reject {bad}"
            );
        }
    }

    // `verify --manifest --root <C:\ or $HOME>` refused without `--allow-home-root`.
    let bad_roots: &[&str] = if cfg!(windows) {
        &[r"C:\", r"C:\Users\example_user"]
    } else {
        &["/", "/home/example_user"]
    };
    for bad_root in bad_roots {
        let out = Command::new(env!("CARGO_BIN_EXE_sigillum"))
            .current_dir(&dir)
            .args(["verify", "--manifest", "m.txt", "--root", bad_root])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "verify --root {bad_root} must exit 2"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("refusing"), "verify --root {bad_root}: {err}");
    }

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// SG-P2-8 [P2]: Case-insensitive `.sigillum` exclusion in `spec-lock init`
// ---------------------------------------------------------------------------

#[test]
fn sg_p2_8_spec_lock_init_rejects_uppercase_sigillum_control_paths() {
    let dir = fresh("sg8");
    fs::create_dir_all(dir.join(".SIGILLUM")).unwrap();
    fs::write(dir.join(".SIGILLUM/control.txt"), "secret\n").unwrap();

    let err = spec_lock::init_manifest(&dir, &[".SIGILLUM/control.txt".into()]).unwrap_err();
    assert!(err.contains("cannot lock internal control file"), "{err}");

    let _ = fs::remove_dir_all(&dir);
}
