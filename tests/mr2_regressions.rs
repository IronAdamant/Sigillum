//! Meta-Adversarial Review #2 regression tests for Sigillum:
//! - `MR2-S-4` [P1]: External applied-unlocks anti-replay ledger resolves
//!   strictly from trusted OS account home (`guard::os_home_dir()`) and cannot
//!   be redirected or defeated via `SIGILLUM_STATE_DIR`, `LOCALAPPDATA`,
//!   `XDG_STATE_HOME`, `HOME`, or `USERPROFILE`.
//! - `MR2-S-14` [P1]: `git_exec::resolve_rel_path` checks `symlink_metadata` +
//!   `is_symlink_or_reparse` per segment BEFORE `fs::canonicalize`, and
//!   `manifest_path` / `spec_lock` / `allowlist` catch Windows NTFS directory
//!   junctions (`FILE_ATTRIBUTE_REPARSE_POINT`).
//! - `MR2-S-15` [P2]: Main-worktree `extensions.worktreeConfig = true` +
//!   `.git/config.worktree`, UTF-8 BOM, and bare boolean `autocrlf`.

use sigillum::git_exec::{parse_gitconfig_autocrlf, resolve_core_autocrlf, system_git};
use sigillum::guard;
use sigillum::json::Value;
use sigillum::manifest;
use sigillum::spec_lock;
use sigillum::velum::crypto;
use sigillum::{hash, Scheme};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sigillum-mr2-{tag}-{}-{}",
            std::process::id(),
            crypto::id_hex(6)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct FileCleanup(PathBuf);

impl Drop for FileCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct EnvRestore {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
}

impl EnvRestore {
    fn set(key: &'static str, val: &Path) -> Self {
        let prev = std::env::var_os(key);
        std::env::set_var(key, val);
        Self { key, prev }
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var(self.key, v),
            None => std::env::remove_var(self.key),
        }
    }
}

fn run_git(dir: &Path, args: &[&str]) {
    let git = system_git().expect("trusted system git");
    let out = Command::new(git)
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Sigillum MR2")
        .env("GIT_AUTHOR_EMAIL", "mr2@sigillum.local")
        .env("GIT_COMMITTER_NAME", "Sigillum MR2")
        .env("GIT_COMMITTER_EMAIL", "mr2@sigillum.local")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir.join("specs")).unwrap();
    run_git(dir, &["init", "-q"]);
    run_git(dir, &["config", "user.name", "Sigillum MR2"]);
    run_git(dir, &["config", "user.email", "mr2@sigillum.local"]);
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
    assert!(out.status.success());
    let pub_key = fs::read_to_string(dir.join(format!("{name}.pub")))
        .unwrap()
        .trim()
        .to_string();
    (key, pub_key)
}

fn sign_c1(dir: &Path, key: &Path, stem: &str, raw: &[u8]) -> PathBuf {
    let canon = sigillum::canonicalise(raw, Scheme::C1).unwrap();
    let msg = dir.join(format!("{stem}.canon"));
    fs::write(&msg, &canon).unwrap();
    let out = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(key)
        .args(["-n", spec_lock::NAMESPACE])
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

fn make_dir_link(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

#[test]
fn mr2_s4_external_ledger_ignores_caller_env_overrides_and_blocks_replay() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = Scratch::new("s4");
    let fake_a = tmp.0.join("fake_state_a");
    let fake_b = tmp.0.join("fake_state_b");
    let keys = tmp.0.join("keys");
    let repo = tmp.0.join("repo");
    fs::create_dir_all(&fake_a).unwrap();
    fs::create_dir_all(&fake_b).unwrap();
    fs::create_dir_all(&keys).unwrap();
    init_repo(&repo);

    fs::write(repo.join("specs/law.md"), "v1\n").unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "v1"]);

    let (key, pub_key) = gen_key(&keys, "reviewer");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("human {pub_key}\n")).unwrap();

    let (manifest_path, _) = spec_lock::init_manifest(&repo, &["specs/**".into()]).unwrap();
    let v1_manifest = fs::read(&manifest_path).unwrap();
    let rid = spec_lock::repo_identity(&repo);
    let v1 = hash(b"v1\n", Scheme::C1).unwrap();
    let v2 = hash(b"v2\n", Scheme::C1).unwrap();

    // Production ledger path must ALWAYS derive from OS account home, ignoring env vars.
    let home = guard::os_home_dir().expect("os home dir");
    #[cfg(windows)]
    let expected_dir = home
        .join("AppData")
        .join("Local")
        .join("sigillum")
        .join("applied-unlocks");
    #[cfg(not(windows))]
    let expected_dir = home
        .join(".local")
        .join("state")
        .join("sigillum")
        .join("applied-unlocks");

    let ext_ledger = spec_lock::external_unlock_ledger_path(&rid).unwrap();
    assert_eq!(ext_ledger.parent(), Some(expected_dir.as_path()));
    let _cleanup = FileCleanup(ext_ledger.clone());

    let _e1 = EnvRestore::set("SIGILLUM_STATE_DIR", &fake_a);
    let _e2 = EnvRestore::set("LOCALAPPDATA", &fake_a);
    let _e3 = EnvRestore::set("XDG_STATE_HOME", &fake_a);
    let _e4 = EnvRestore::set("HOME", &fake_a);
    let _e5 = EnvRestore::set("USERPROFILE", &fake_a);
    assert_eq!(
        spec_lock::external_applied_unlocks_dir().unwrap(),
        expected_dir
    );

    // Apply via production `apply_unlock` (no test override).
    fs::write(repo.join("specs/law.md"), "v2\n").unwrap();
    let payload = format!(
        "spec-unlock-v2\nrepo_id: {rid}\naction: modify\npath: specs/law.md\nbefore: {v1}\nafter: {v2}\nreason: \"mr2 s4 test\"\n"
    );
    let payload_file = keys.join("u.txt");
    fs::write(&payload_file, &payload).unwrap();
    let sig_file = sign_c1(&keys, &key, "u", payload.as_bytes());
    let applied = spec_lock::apply_unlock(&repo, &payload_file, &sig_file, Some(&signers)).unwrap();
    assert_eq!(
        applied.get("status").and_then(Value::as_str),
        Some("applied")
    );
    assert!(ext_ledger.is_file(), "must write real OS-home ledger");
    assert!(
        !fake_a.join("applied-unlocks").exists() && !fake_a.join("sigillum").exists(),
        "must NEVER write to caller-overridden env dirs"
    );

    // Attacker unlinks local ledger, reverts manifest, and redirects ALL env vars to fake_b.
    fs::remove_file(repo.join(spec_lock::APPLIED_UNLOCKS_REL)).unwrap();
    fs::write(&manifest_path, &v1_manifest).unwrap();
    fs::write(repo.join("specs/law.md"), "v2\n").unwrap();
    let _r1 = EnvRestore::set("SIGILLUM_STATE_DIR", &fake_b);
    let _r2 = EnvRestore::set("LOCALAPPDATA", &fake_b);
    let _r3 = EnvRestore::set("XDG_STATE_HOME", &fake_b);
    let _r4 = EnvRestore::set("HOME", &fake_b);
    let _r5 = EnvRestore::set("USERPROFILE", &fake_b);

    let err = spec_lock::apply_unlock(&repo, &payload_file, &sig_file, Some(&signers)).unwrap_err();
    assert!(err.contains("already applied"), "got: {err}");
}

#[test]
fn mr2_s14_reparse_junction_rejected_before_canonicalize_and_in_manifest_and_spec_lock() {
    let tmp = Scratch::new("s14");

    // 1. `git_exec::resolve_rel_path` must reject a junction/symlink in `.git` gitdir
    //    BEFORE `canonicalize` dereferences it!
    let fake_git_install = tmp.0.join("fake_git");
    fs::create_dir_all(fake_git_install.join("cmd")).unwrap();
    fs::create_dir_all(fake_git_install.join("etc")).unwrap();
    let fake_git_bin = fake_git_install.join("cmd/git.exe");
    fs::write(&fake_git_bin, b"stub").unwrap();
    fs::write(
        fake_git_install.join("etc/gitconfig"),
        "[core]\n\tautocrlf = input\n",
    )
    .unwrap();

    let real_gd = tmp.0.join("real_gitdir");
    fs::create_dir_all(&real_gd).unwrap();
    fs::write(real_gd.join("config"), "[core]\n\tautocrlf = false\n").unwrap();

    let junc_gd = tmp.0.join("junc_gitdir");
    let wt_repo = tmp.0.join("wt_repo");
    fs::create_dir_all(&wt_repo).unwrap();
    if make_dir_link(&real_gd, &junc_gd) {
        fs::write(
            wt_repo.join(".git"),
            format!("gitdir: {}\n", junc_gd.display()),
        )
        .unwrap();
        // Because `junc_gitdir` is a junction/symlink, local `autocrlf = false` MUST NOT be read!
        let got = resolve_core_autocrlf(&wt_repo, &fake_git_bin);
        assert_ne!(
            got,
            Some("false"),
            "junction gitdir must be rejected before canonicalize (got {got:?})"
        );
        let _ = fs::remove_dir(&junc_gd);
    }

    // 2. Junction on `commondir` target must also be rejected before canonicalize!
    let wt2_gd = tmp.0.join("wt2_gd");
    let wt2 = tmp.0.join("wt2");
    fs::create_dir_all(&wt2_gd).unwrap();
    fs::create_dir_all(&wt2).unwrap();
    let junc_common = tmp.0.join("junc_common");
    if make_dir_link(&real_gd, &junc_common) {
        fs::write(wt2.join(".git"), format!("gitdir: {}\n", wt2_gd.display())).unwrap();
        fs::write(wt2_gd.join("commondir"), "../junc_common\n").unwrap();
        let got = resolve_core_autocrlf(&wt2, &fake_git_bin);
        assert_ne!(
            got,
            Some("false"),
            "junction commondir must be rejected before canonicalize (got {got:?})"
        );
        let _ = fs::remove_dir(&junc_common);
    }

    // 3. `manifest::collect` and `spec_lock::verify_spec_lock` must reject NTFS directory junctions.
    let outside = tmp.0.join("outside_specs");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.md"), "secret\n").unwrap();

    let proj = tmp.0.join("proj");
    fs::create_dir_all(&proj).unwrap();
    let junc_specs = proj.join("specs");
    if make_dir_link(&outside, &junc_specs) {
        let collect_err = manifest::collect(&proj, &["specs".into()], 100).unwrap_err();
        assert!(
            collect_err.contains("symbolic link"),
            "manifest::collect must reject junction dir: {collect_err}"
        );
        let walk_err = manifest::collect(&proj, &[".".into()], 100).unwrap_err();
        assert!(
            walk_err.contains("symbolic link"),
            "manifest::collect('.') must reject junction dir: {walk_err}"
        );

        let st = hash(b"secret\n", Scheme::C1).unwrap();
        fs::create_dir_all(proj.join(".sigillum")).unwrap();
        fs::write(
            proj.join(spec_lock::MANIFEST_REL),
            format!("# sigillum-spec-lock-v1\n{st}  specs/secret.md\n"),
        )
        .unwrap();
        let rep = spec_lock::verify_spec_lock(&proj, false, None).unwrap();
        assert_eq!(rep.status, "drifted", "{rep:?}");
        assert_eq!(rep.violations.len(), 1);
        assert_eq!(rep.violations[0].kind, "symlink_rejected");
        let _ = fs::remove_dir(&junc_specs);
    }
}

#[test]
fn mr2_s15_bom_bare_boolean_and_main_worktree_config_worktree() {
    assert_eq!(
        parse_gitconfig_autocrlf("\u{feff}[core]\n\tautocrlf\n"),
        Some("true")
    );
    assert_eq!(
        parse_gitconfig_autocrlf("\u{feff}[core]\n\tautocrlf = false\n"),
        Some("false")
    );

    let tmp = Scratch::new("s15");
    let git_bin = system_git().expect("trusted system git");
    let repo = tmp.0.join("main_wt");
    init_repo(&repo);
    // Without extensions.worktreeConfig, `.git/config.worktree` is ignored.
    let _ = Command::new(&git_bin)
        .current_dir(&repo)
        .args(["config", "--unset", "core.autocrlf"])
        .output();
    fs::write(
        repo.join(".git/config.worktree"),
        "[core]\n\tautocrlf = input\n",
    )
    .unwrap();
    assert_ne!(resolve_core_autocrlf(&repo, &git_bin), Some("input"));

    // Enabling `extensions.worktreeConfig = true` activates main-worktree `config.worktree`.
    let mut cfg = fs::read_to_string(repo.join(".git/config")).unwrap();
    cfg.push_str("\n[extensions]\n\tworktreeConfig = true\n");
    fs::write(repo.join(".git/config"), cfg).unwrap();
    assert_eq!(resolve_core_autocrlf(&repo, &git_bin), Some("input"));
}
