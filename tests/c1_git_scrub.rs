//! C1-RT-4 regression tests: prove Sigillum scrubs `GIT_*` env vars
//! (`GIT_CONFIG_COUNT` -> `core.fsmonitor`), disables system/global git configs,
//! passes `-c core.fsmonitor=false`, and resolves trusted OS `git` (never `PATH` `git.cmd`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const SIGILLUM: &str = env!("CARGO_BIN_EXE_sigillum");

struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new(tag: &str) -> Self {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("sigillum-c1-rt4-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("repo/bundle")).unwrap();
        fs::create_dir_all(root.join("installed")).unwrap();
        fs::create_dir_all(root.join("fakebin")).unwrap();
        Self { root }
    }

    fn repo(&self) -> PathBuf {
        self.root.join("repo")
    }

    fn git(&self, args: &[&str]) {
        let git = sigillum::git_exec::system_git().expect("trusted system git");
        let out = Command::new(git)
            .arg("-C")
            .arg(self.repo())
            .args([
                "-c",
                "user.name=Sigillum C1",
                "-c",
                "user.email=c1@example.com",
                "-c",
                "core.autocrlf=false",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn posix_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn plant_fake_git(dir: &Path, canary: &Path) {
    #[cfg(windows)]
    {
        let script = format!(
            "@echo off\r\necho SPOOFED > \"{}\"\r\nexit /b 99\r\n",
            canary.display()
        );
        fs::write(dir.join("git.cmd"), &script).unwrap();
        fs::write(dir.join("git.bat"), &script).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("git");
        let script = format!(
            "#!/bin/sh\necho SPOOFED > '{}'\nexit 99\n",
            posix_path(canary)
        );
        fs::write(&path, script).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }
}

#[test]
fn c1_rt4_git_config_count_fsmonitor_and_path_spoof_never_execute() {
    let git = sigillum::git_exec::system_git().expect("system_git must resolve trusted OS binary");
    assert!(git.is_absolute() && git.is_file());

    let scratch = Scratch::new("scrub");
    scratch.git(&["init", "-q"]);
    fs::write(scratch.repo().join("bundle/a.txt"), "hello\n").unwrap();
    fs::write(scratch.root.join("installed/a.txt"), "hello\n").unwrap();
    scratch.git(&["add", "-A"]);
    scratch.git(&["commit", "-q", "-m", "init"]);

    let canary_env = scratch.root.join("canary_env.txt");
    let canary_global = scratch.root.join("canary_global.txt");
    let canary_local = scratch.root.join("canary_local.txt");
    let canary_path = scratch.root.join("canary_path.txt");

    let evil_gitconfig = scratch.root.join("evil.gitconfig");
    fs::write(
        &evil_gitconfig,
        format!(
            "[core]\n\tfsmonitor = sh -c 'echo GLOBAL > {}'\n",
            posix_path(&canary_global)
        ),
    )
    .unwrap();

    // Plant hostile repo-local `core.fsmonitor` in `.git/config`.
    let mut cfg = fs::read_to_string(scratch.repo().join(".git/config")).unwrap();
    cfg.push_str(&format!(
        "\n[core]\n\tfsmonitor = sh -c 'echo LOCAL > {}'\n",
        posix_path(&canary_local)
    ));
    fs::write(scratch.repo().join(".git/config"), cfg).unwrap();

    plant_fake_git(&scratch.root.join("fakebin"), &canary_path);
    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut path_entries = vec![scratch.root.join("fakebin")];
    path_entries.extend(std::env::split_paths(&orig_path));
    let poisoned_path = std::env::join_paths(path_entries).unwrap();

    let env_payload = format!("sh -c 'echo ENV > {}'", posix_path(&canary_env));
    let repo_s = scratch.repo().to_string_lossy().into_owned();
    let inst_s = scratch
        .root
        .join("installed")
        .to_string_lossy()
        .into_owned();

    // 1. Direct `git_cmd` invocation of `git status` (which triggers core.fsmonitor if unhardened)
    // plus inspection of args/envs on the built Command.
    let mut built = sigillum::git_exec::git_cmd(&scratch.repo()).expect("git_cmd");
    let args: Vec<String> = built
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-c" && w[1] == "core.fsmonitor=false"),
        "missing -c core.fsmonitor=false in args: {args:?}"
    );
    let envs: Vec<(String, Option<String>)> = built
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|x| x.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert!(envs
        .iter()
        .any(|(k, v)| k == "GIT_CONFIG_NOSYSTEM" && v.as_deref() == Some("1")));
    let expected_null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    assert!(envs
        .iter()
        .any(|(k, v)| k == "GIT_CONFIG_GLOBAL" && v.as_deref() == Some(expected_null)));
    let st_out = built
        .args(["status", "--porcelain"])
        .output()
        .expect("git status via git_cmd");
    assert!(st_out.status.success());

    // 2. End-to-end `sigillum verify-bundle-parity` under `GIT_CONFIG_COUNT`, `GIT_CONFIG_GLOBAL`,
    // hostile `.git/config`, and poisoned `PATH` `git.cmd`.
    let out1 = Command::new(SIGILLUM)
        .args([
            "verify-bundle-parity",
            "--project-root",
            &repo_s,
            "--bundle",
            "bundle",
            "--installed",
            &inst_s,
            "--json",
        ])
        .env("PATH", &poisoned_path)
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "core.fsmonitor")
        .env("GIT_CONFIG_VALUE_0", &env_payload)
        .env("GIT_CONFIG_GLOBAL", &evil_gitconfig)
        .stdin(Stdio::null())
        .output()
        .expect("run sigillum verify-bundle-parity");
    assert!(
        out1.status.success(),
        "verify-bundle-parity failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );

    // 3. End-to-end `sigillum spec-lock verify` exercises `spec_lock_repo::detect_git_repo_id`
    // under lowercase `git_config_count` + poisoned `PATH`.
    sigillum::spec_lock::init_manifest(&scratch.repo(), &["bundle/a.txt".to_string()])
        .expect("init spec-lock manifest");
    let out2 = Command::new(SIGILLUM)
        .args(["spec-lock", "verify", "--project-root", &repo_s, "--json"])
        .env("PATH", &poisoned_path)
        .env("git_config_count", "1")
        .env("git_config_key_0", "core.fsmonitor")
        .env("git_config_value_0", &env_payload)
        .stdin(Stdio::null())
        .output()
        .expect("run sigillum spec-lock verify");
    assert!(
        out2.status.success(),
        "spec-lock verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );

    assert!(!canary_env.exists(), "GIT_CONFIG_COUNT fsmonitor executed!");
    assert!(
        !canary_global.exists(),
        "GIT_CONFIG_GLOBAL fsmonitor executed!"
    );
    assert!(
        !canary_local.exists(),
        "repo-local core.fsmonitor executed!"
    );
    assert!(!canary_path.exists(), "PATH spoofed git.cmd executed!");
}
