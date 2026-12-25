//! Combined Suite #2 regression tests for Sigillum:
//! - C2-RT-5 [P2]: Externalized user-local anti-replay ledger (under
//!   trusted OS account home dir, keyed by
//!   `sha256(repo_id)`, symlink/reparse-guarded) checked & mirrored alongside
//!   `.sigillum/applied-unlocks.jsonl` so unlinking/reverting the working-tree
//!   ledger cannot allow revert-and-replay inside Repo A.
//! - C2-CB-1 [P1]: Oversized (`>4 MiB`) MCP JSON-RPC requests extract and echo
//!   any primitive top-level `"id"` in the `-32600` error response (ignoring
//!   nested or non-primitive `"id"`s) and keep the stdio loop healthy.
//! - C2-E2E-1 [P0]: Pure-Rust `core.autocrlf` lookup respecting local
//!   `.git/config` (and linked worktree `commondir`) first, falling back to
//!   trusted `<GitInstallDir>/etc/gitconfig`, keeping CRLF clean checkouts
//!   clean while preserving `core.fsmonitor=false`.

use sigillum::git_exec::{git_cmd, parse_gitconfig_autocrlf, resolve_core_autocrlf, system_git};
use sigillum::guard;
use sigillum::json::{self, Value};
use sigillum::mcp::MAX_LINE;
use sigillum::spec_lock;
use sigillum::velum::crypto;
use sigillum::{hash, Scheme};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sigillum-c2-{tag}-{}-{}",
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

fn run_git(dir: &Path, args: &[&str]) -> String {
    let git = system_git().expect("trusted system git");
    let out = Command::new(git)
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Sigillum C2")
        .env("GIT_AUTHOR_EMAIL", "c2@sigillum.local")
        .env("GIT_COMMITTER_NAME", "Sigillum C2")
        .env("GIT_COMMITTER_EMAIL", "c2@sigillum.local")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir.join("specs")).unwrap();
    run_git(dir, &["init", "-q"]);
    run_git(dir, &["config", "user.name", "Sigillum C2"]);
    run_git(dir, &["config", "user.email", "c2@sigillum.local"]);
}

fn commit_all(dir: &Path, msg: &str) {
    run_git(dir, &["add", "-A"]);
    run_git(dir, &["commit", "-q", "-m", msg]);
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

fn make_file_link(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

#[test]
fn c2_rt_5_external_anti_replay_ledger_blocks_unlink_revert_and_replay() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = Scratch::new("rt5");
    let state_dir = tmp.0.join("state");
    let keys = tmp.0.join("keys");
    let repo = tmp.0.join("repo_a");
    fs::create_dir_all(&keys).unwrap();
    init_repo(&repo);

    fs::write(repo.join("specs/policy.md"), "v1\n").unwrap();
    commit_all(&repo, "init v1");

    let (key, pub_key) = gen_key(&keys, "reviewer");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("human {pub_key}\n")).unwrap();

    let (manifest_path, _) = spec_lock::init_manifest(&repo, &["specs/**".into()]).unwrap();
    let v1_manifest = fs::read(&manifest_path).unwrap();
    let rid = spec_lock::repo_identity(&repo);
    let v1 = hash(b"v1\n", Scheme::C1).unwrap();
    let v2 = hash(b"v2\n", Scheme::C1).unwrap();

    // 1. Apply valid spec-unlock-v2 token once -> succeeds and writes BOTH ledgers.
    fs::write(repo.join("specs/policy.md"), "v2\n").unwrap();
    let payload = format!(
        "spec-unlock-v2\nrepo_id: {rid}\naction: modify\npath: specs/policy.md\nbefore: {v1}\nafter: {v2}\nreason: \"one-time approval\"\n"
    );
    let payload_file = keys.join("unlock_v2.txt");
    fs::write(&payload_file, &payload).unwrap();
    let sig_file = sign_c1(&keys, &key, "unlock_v2", payload.as_bytes());

    let applied = spec_lock::apply_unlock_with_state_dir(
        &repo,
        &payload_file,
        &sig_file,
        Some(&signers),
        Some(&state_dir),
    )
    .unwrap();
    assert_eq!(
        applied.get("status").and_then(Value::as_str),
        Some("applied")
    );

    let local_ledger = repo.join(spec_lock::APPLIED_UNLOCKS_REL);
    let ext_ledger = spec_lock::external_unlock_ledger_path_for(&rid, Some(&state_dir)).unwrap();
    assert!(local_ledger.is_file(), "working-tree ledger must exist");
    assert!(
        ext_ledger.is_file(),
        "external ledger must exist: {}",
        ext_ledger.display()
    );
    assert_eq!(
        ext_ledger.file_name().and_then(|n| n.to_str()),
        Some(format!("{}.jsonl", crypto::sha256_hex(rid.as_bytes())).as_str())
    );

    // 2. Attacker UNLINKS `.sigillum/applied-unlocks.jsonl` AND reverts manifest + disk to v1,
    //    then re-applies v2 and replays the same signed token -> MUST BE REJECTED!
    fs::remove_file(&local_ledger).unwrap();
    assert!(!local_ledger.exists());
    fs::write(&manifest_path, &v1_manifest).unwrap();
    fs::write(repo.join("specs/policy.md"), "v2\n").unwrap();

    let replay_err = spec_lock::apply_unlock_with_state_dir(
        &repo,
        &payload_file,
        &sig_file,
        Some(&signers),
        Some(&state_dir),
    )
    .unwrap_err();
    assert!(
        replay_err.contains("already applied"),
        "expected external ledger replay block, got: {replay_err}"
    );
    assert_eq!(
        fs::read(&manifest_path).unwrap(),
        v1_manifest,
        "manifest must remain unchanged on rejected replay"
    );

    // 3. Corrupt external ledger -> fails closed even for a brand-new token!
    let v3 = hash(b"v3\n", Scheme::C1).unwrap();
    fs::write(repo.join("specs/policy.md"), "v3\n").unwrap();
    let payload2 = format!(
        "spec-unlock-v2\nrepo_id: {rid}\naction: modify\npath: specs/policy.md\nbefore: {v1}\nafter: {v3}\nreason: \"fresh approval\"\n"
    );
    let payload2_file = keys.join("unlock_v2_fresh.txt");
    fs::write(&payload2_file, &payload2).unwrap();
    let sig2_file = sign_c1(&keys, &key, "unlock_v2_fresh", payload2.as_bytes());

    let saved_ext = fs::read(&ext_ledger).unwrap();
    fs::write(&ext_ledger, b"{not-json\n").unwrap();
    let corrupt_err = spec_lock::apply_unlock_with_state_dir(
        &repo,
        &payload2_file,
        &sig2_file,
        Some(&signers),
        Some(&state_dir),
    )
    .unwrap_err();
    assert!(corrupt_err.contains("corrupt"), "got: {corrupt_err}");

    // 4. Symlink/reparse guards on external ledger dir and file -> fail closed!
    let target_dir = tmp.0.join("junc_target");
    fs::create_dir_all(&target_dir).unwrap();
    let junc_state = tmp.0.join("junc_state");
    if make_dir_link(&target_dir, &junc_state) {
        let err = spec_lock::apply_unlock_with_state_dir(
            &repo,
            &payload2_file,
            &sig2_file,
            Some(&signers),
            Some(&junc_state),
        )
        .unwrap_err();
        assert!(
            err.contains("symbolic link or reparse"),
            "junction state_dir must fail closed: {err}"
        );
        let _ = fs::remove_dir(&junc_state);
    }

    fs::write(&ext_ledger, &saved_ext).unwrap();
    let real_file = tmp.0.join("real_ext.jsonl");
    fs::write(&real_file, "").unwrap();
    fs::remove_file(&ext_ledger).unwrap();
    if make_file_link(&real_file, &ext_ledger) {
        let err = spec_lock::apply_unlock_with_state_dir(
            &repo,
            &payload2_file,
            &sig2_file,
            Some(&signers),
            Some(&state_dir),
        )
        .unwrap_err();
        assert!(
            err.contains("symbolic link"),
            "symlink external ledger file must fail closed: {err}"
        );
        let _ = fs::remove_file(&ext_ledger);
    }
    fs::write(&ext_ledger, &saved_ext).unwrap();

    // 5. Traversal / device path in state_dir override -> fails closed.
    assert!(
        spec_lock::external_applied_unlocks_dir_for(Some(Path::new("../escape")))
            .unwrap_err()
            .contains("unsafe path rejected")
    );

    // 6. Production default ignores caller env overrides and resolves strictly under OS home.
    {
        let poisoned = tmp.0.join("poisoned_env");
        fs::create_dir_all(&poisoned).unwrap();
        let _e1 = EnvRestore::set("SIGILLUM_STATE_DIR", &poisoned);
        let _e2 = EnvRestore::set("LOCALAPPDATA", &poisoned);
        let _e3 = EnvRestore::set("XDG_STATE_HOME", &poisoned);
        let _e4 = EnvRestore::set("HOME", &poisoned);
        let _e5 = EnvRestore::set("USERPROFILE", &poisoned);
        let dir = spec_lock::external_applied_unlocks_dir().unwrap();
        let home = guard::os_home_dir().expect("os home dir");
        #[cfg(windows)]
        let want = home
            .join("AppData")
            .join("Local")
            .join("sigillum")
            .join("applied-unlocks");
        #[cfg(not(windows))]
        let want = home
            .join(".local")
            .join("state")
            .join("sigillum")
            .join("applied-unlocks");
        assert_eq!(dir, want);
    }
}

#[test]
fn c2_cb_1_oversized_mcp_line_echoes_primitive_top_level_id() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sigillum-mcp"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let big_pad = "A".repeat(MAX_LINE + 64);
    let reqs = vec![
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#.to_string(),
        format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"sigillum_hash","arguments":{{"content":"{big_pad}"}}}}}}"#
        ),
        format!(
            r#"{{"jsonrpc":"2.0","id":"req-big-3","method":"tools/call","params":{{"name":"sigillum_hash","arguments":{{"content":"{big_pad}"}}}}}}"#
        ),
        format!(
            r#"{{"jsonrpc":"2.0","method":"tools/call","params":{{"id":999,"arguments":{{"content":"{big_pad}"}}}}}}"#
        ),
        format!(
            r#"{{"jsonrpc":"2.0","id":{{"obj":1}},"method":"tools/call","params":{{"content":"{big_pad}"}}}}"#
        ),
        r#"{"jsonrpc":"2.0","id":6,"method":"ping"}"#.to_string(),
    ];
    {
        let mut stdin = child.stdin.take().unwrap();
        for line in &reqs {
            writeln!(stdin, "{line}").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let replies: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| json::parse(l).unwrap())
        .collect();
    assert_eq!(
        replies.len(),
        6,
        "all 6 requests must get replies: {replies:?}"
    );

    // 1. initialize succeeded
    assert!(replies[0].get("result").is_some());

    // 2. Oversized integer id: 2 echoed in -32600 error!
    assert_eq!(
        replies[1].get("id"),
        Some(&Value::int(2)),
        "{:?}",
        replies[1]
    );
    assert_eq!(
        replies[1].get("error").and_then(|e| e.get("code")),
        Some(&Value::int(-32600))
    );

    // 3. Oversized string id: "req-big-3" echoed in -32600 error!
    assert_eq!(
        replies[2].get("id"),
        Some(&Value::str("req-big-3")),
        "{:?}",
        replies[2]
    );
    assert_eq!(
        replies[2].get("error").and_then(|e| e.get("code")),
        Some(&Value::int(-32600))
    );

    // 4. Nested params.id MUST NOT be echoed -> id: null
    assert_eq!(replies[3].get("id"), Some(&Value::Null), "{:?}", replies[3]);
    assert_eq!(
        replies[3].get("error").and_then(|e| e.get("code")),
        Some(&Value::int(-32600))
    );

    // 5. Non-primitive object id MUST NOT be echoed -> id: null
    assert_eq!(replies[4].get("id"), Some(&Value::Null), "{:?}", replies[4]);
    assert_eq!(
        replies[4].get("error").and_then(|e| e.get("code")),
        Some(&Value::int(-32600))
    );

    // 6. Server stays healthy after oversized lines
    assert_eq!(replies[5].get("id"), Some(&Value::int(6)));
    assert!(replies[5].get("result").is_some());
}

#[test]
fn c2_e2e_1_pure_rust_core_autocrlf_local_first_system_fallback_and_worktree() {
    // 1. Parser unit checks.
    assert_eq!(
        parse_gitconfig_autocrlf("[core]\n\tautocrlf = true\n"),
        Some("true")
    );
    assert_eq!(
        parse_gitconfig_autocrlf("[CORE]\n\tautocrlf = true\n[core]\n\tautocrlf = false\n"),
        Some("false")
    );
    assert_eq!(
        parse_gitconfig_autocrlf("[core] autocrlf = \"input\" # comment\n"),
        Some("input")
    );
    assert_eq!(
        parse_gitconfig_autocrlf("[core \"other\"]\n\tautocrlf = false\n"),
        None
    );

    let git_bin = system_git().expect("trusted system git");
    let tmp = Scratch::new("e2e1");

    // 2. Local `.git/config` `core.autocrlf = false` takes precedence over system `gitconfig`.
    let repo_false = tmp.0.join("repo_false");
    init_repo(&repo_false);
    run_git(&repo_false, &["config", "core.autocrlf", "false"]);
    fs::write(repo_false.join("specs/a.md"), "line1\r\nline2\r\n").unwrap();
    commit_all(&repo_false, "crlf with local false");

    assert_eq!(resolve_core_autocrlf(&repo_false, &git_bin), Some("false"));
    let mut cmd = git_cmd(&repo_false).unwrap();
    let args: Vec<String> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-c" && w[1] == "core.autocrlf=false"),
        "expected -c core.autocrlf=false in {args:?}"
    );
    let st = cmd.args(["status", "--porcelain"]).output().unwrap();
    assert!(st.status.success());
    assert!(
        String::from_utf8_lossy(&st.stdout).trim().is_empty(),
        "clean repo with core.autocrlf=false must have empty status: {}",
        String::from_utf8_lossy(&st.stdout)
    );

    // 3. Local `core.autocrlf = input` respected first.
    run_git(&repo_false, &["config", "core.autocrlf", "input"]);
    assert_eq!(resolve_core_autocrlf(&repo_false, &git_bin), Some("input"));

    // 4. Repo WITHOUT local `core.autocrlf`: falls back to trusted system `etc/gitconfig`
    //    so standard Windows CRLF clean checkouts stay clean under `git_cmd`.
    let repo_sys = tmp.0.join("repo_sys");
    init_repo(&repo_sys);
    fs::write(repo_sys.join("specs/b.md"), "hello\nworld\n").unwrap();
    commit_all(&repo_sys, "lf blob");
    fs::remove_file(repo_sys.join("specs/b.md")).unwrap();
    run_git(&repo_sys, &["checkout", "--", "."]);
    let st_sys = git_cmd(&repo_sys)
        .unwrap()
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(st_sys.status.success());
    assert!(
        String::from_utf8_lossy(&st_sys.stdout).trim().is_empty(),
        "clean checkout under system autocrlf must report clean status: {}",
        String::from_utf8_lossy(&st_sys.stdout)
    );

    // 5. Linked worktree inherits main repo's local `core.autocrlf = false`.
    run_git(&repo_false, &["config", "core.autocrlf", "false"]);
    let wt_dir = tmp.0.join("wt_a");
    run_git(
        &repo_false,
        &["worktree", "add", "-q", &wt_dir.to_string_lossy(), "HEAD"],
    );
    assert!(wt_dir.join(".git").is_file());
    assert_eq!(resolve_core_autocrlf(&wt_dir, &git_bin), Some("false"));
}
