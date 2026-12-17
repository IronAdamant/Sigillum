//! Manifests (SPEC.md section 9): the vectors written by
//! `conformance/generate.py`, and the `manifest` and `verify --manifest`
//! commands run as a process.

use sigillum::json::{self, Value};
use sigillum::manifest;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fresh(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sigillum-manifest-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn put(root: &Path, rel: &str, body: &[u8]) {
    let p = manifest::under(root, rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn manifest_vectors() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/vectors.json"
    ))
    .unwrap();
    let doc = json::parse(&text).unwrap();
    let cases = doc.get("manifests").and_then(Value::as_array).unwrap();
    assert!(cases.len() >= 14);
    for (i, c) in cases.iter().enumerate() {
        let name = c.get("name").and_then(Value::as_str).unwrap();
        let root = fresh(&format!("v{i}"));
        for f in c.get("files").and_then(Value::as_array).unwrap_or_default() {
            let path = f.get("path").and_then(Value::as_str).unwrap();
            let body = match (f.get("input"), f.get("input_hex")) {
                (Some(t), None) => t.as_str().unwrap().as_bytes().to_vec(),
                (None, Some(h)) => unhex(h.as_str().unwrap()),
                _ => panic!("{name}: input or input_hex"),
            };
            put(&root, path, &body);
        }
        let paths = strs(c.get("paths").unwrap());
        let raw = c.get("raw").and_then(Value::as_bool).unwrap_or(false);
        let built = manifest::build(&root, &paths, raw, usize::MAX);
        if let Some(err) = c.get("error").and_then(Value::as_str) {
            assert_eq!(err, "bad-path", "{name}");
            assert!(built.is_err(), "{name}: {built:?}");
            for p in &paths {
                assert!(manifest::normalise(p).is_err(), "{name}");
            }
        } else {
            let lines = built.unwrap_or_else(|e| panic!("{name}: {e}"));
            let text = manifest::text(&lines);
            let want = c.get("manifest").and_then(Value::as_str).unwrap();
            assert_eq!(text, want, "{name}");
            let stamp = manifest::stamp_of(text.as_bytes()).unwrap().to_string();
            assert_eq!(
                Some(stamp.as_str()),
                c.get("stamp").and_then(Value::as_str),
                "{name}"
            );
            // The manifest reads back to the same lines, and every file checks.
            assert_eq!(
                manifest::parse(want.as_bytes(), usize::MAX).unwrap(),
                lines,
                "{name}"
            );
            for l in &lines {
                assert_eq!(manifest::check(&root, l), manifest::Status::Ok, "{name}");
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

fn run_in(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sigillum"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn manifest_and_verify_commands() {
    let root = fresh("cli");
    put(&root, "notes/plan.md", b"Ship v2.\r\n");
    put(&root, "notes/logo.bin", b"\x89PNG\x00");
    put(&root, ".git/HEAD", b"ref: x\n");
    let (code, text, err) = run_in(&root, &["manifest", "."]);
    assert_eq!(code, 0, "{err}");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].starts_with("sha256:") && lines[0].ends_with("  notes/logo.bin"));
    assert!(lines[1].starts_with("sha256-c1:") && lines[1].ends_with("  notes/plan.md"));
    let (_, stamp, _) = run_in(&root, &["manifest", "--stamp", "notes"]);
    assert_eq!(
        stamp.trim(),
        manifest::stamp_of(text.as_bytes()).unwrap().to_string()
    );
    // --files-from: NUL- and newline-separated give the same manifest.
    put(&root, "list0", b"notes/plan.md\0notes/logo.bin\0");
    put(&root, "list1", b"notes/logo.bin\r\nnotes/plan.md\n");
    assert_eq!(
        run_in(&root, &["manifest", "--files-from", "list0"]).1,
        text
    );
    assert_eq!(
        run_in(&root, &["manifest", "--files-from", "list1"]).1,
        text
    );
    let (_, raw, _) = run_in(&root, &["manifest", "--raw", "notes/plan.md"]);
    assert!(raw.starts_with("sha256:"), "{raw}");

    put(&root, "m.txt", text.replace('\n', "\r\n").as_bytes());
    let (code, out, _) = run_in(&root, &["verify", "--manifest", "m.txt"]);
    assert_eq!(code, 0);
    assert_eq!(out, "OK  notes/logo.bin\nOK  notes/plan.md\n");

    // Text becoming binary is a mismatch under the line's own scheme.
    put(&root, "notes/plan.md", b"Ship v2.\xff\n");
    std::fs::remove_file(root.join("notes/logo.bin")).unwrap();
    let (code, out, _) = run_in(&root, &["verify", "--manifest", "m.txt"]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.starts_with("MISSING  notes/logo.bin\nMISMATCH  notes/plan.md\n"),
        "{out}"
    );
    assert!(out.contains("  actual   sha256:"), "{out}");

    // --root, and stdin.
    let sub = fresh("cli-root");
    put(&sub, "notes/plan.md", b"Ship v2.\n");
    put(&sub, "notes/logo.bin", b"\x89PNG\x00");
    let m = root.join("m.txt").to_string_lossy().into_owned();
    let (code, _, err) = run_in(
        &root,
        &["verify", "--manifest", &m, "--root", sub.to_str().unwrap()],
    );
    assert_eq!(code, 0, "{err}");
    let _ = std::fs::remove_dir_all(&sub);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn manifest_errors_exit_2() {
    let root = fresh("err");
    put(&root, "a.txt", b"a");
    for args in [
        &["manifest"][..],
        &["manifest", "/etc/hosts"],
        &["manifest", "a/../a.txt"],
        &["manifest", "nope"],
        &["manifest", "--bogus", "a.txt"],
        &["manifest", "--files-from"],
        &["verify", "--manifest"],
        &["verify", "--manifest", "missing.txt"],
    ] {
        let (code, _, err) = run_in(&root, args);
        assert_eq!(code, 2, "{args:?}: {err}");
        assert!(!err.is_empty(), "{args:?}");
    }
    put(&root, "bad.txt", b"sha256-c9:00  a.txt\n");
    let (code, _, err) = run_in(&root, &["verify", "--manifest", "bad.txt"]);
    assert_eq!(code, 2);
    assert!(err.contains("line 1"), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn symlinks_are_refused() {
    let root = fresh("link");
    put(&root, "d/a.txt", b"a");
    std::os::unix::fs::symlink("a.txt", root.join("d/l.txt")).unwrap();
    std::os::unix::fs::symlink("d", root.join("dl")).unwrap();
    for args in [
        &["manifest", "d"][..],
        &["manifest", "d/l.txt"],
        &["manifest", "dl/a.txt"],
    ] {
        let (code, _, err) = run_in(&root, args);
        assert_eq!(code, 2, "{args:?}");
        assert!(err.contains("symbolic link"), "{args:?}: {err}");
    }
    let (code, _, err) = run_in(&root, &["manifest", "d/a.txt"]);
    assert_eq!(code, 0, "{err}");
    // A listed file later replaced by a link cannot be checked: error.
    let (_, text, _) = run_in(&root, &["manifest", "d/a.txt"]);
    put(&root, "m", text.as_bytes());
    std::fs::rename(root.join("d"), root.join("real")).unwrap();
    std::os::unix::fs::symlink("real", root.join("d")).unwrap();
    let (code, _, err) = run_in(&root, &["verify", "--manifest", "m"]);
    assert_eq!(code, 2);
    assert!(err.contains("d is a symbolic link"), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

fn make_file_symlink(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(target, link).unwrap();
}

#[test]
fn strict_manifest_mode_catches_unlisted_and_symlinks() {
    let root = fresh("strict");
    let tree = root.join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    put(&tree, "notes/plan.md", b"Ship v4.\r\n");
    put(&tree, "notes/logo.bin", b"\x89PNG\x00");
    put(&tree, ".git/HEAD", b"ref: refs/heads/main\n");

    let (code, text, err) = run_in(&tree, &["manifest", "."]);
    assert_eq!(code, 0, "{err}");
    put(&root, "delivered.txt", text.as_bytes());
    let m = root.join("delivered.txt").to_string_lossy().into_owned();
    let t = tree.to_string_lossy().into_owned();

    // Clean tree (ignoring .git): strict passes.
    let (code, out, err) = run_in(
        &root,
        &["verify", "--manifest", &m, "--root", &t, "--strict"],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "OK  notes/logo.bin\nOK  notes/plan.md\n");

    // Unlisted extra file: non-strict passes, strict fails closed with exit 1.
    put(&tree, "extra.txt", b"sneaky\n");
    let (code, _, err) = run_in(&root, &["verify", "--manifest", &m, "--root", &t]);
    assert_eq!(code, 0, "{err}");
    let (code, out, _) = run_in(
        &root,
        &["verify", "--manifest", &m, "--root", &t, "--strict"],
    );
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("UNLISTED  extra.txt\n"), "{out}");

    // Symlink under root in strict mode: fails closed with exit 2.
    std::fs::remove_file(tree.join("extra.txt")).unwrap();
    make_file_symlink(&tree.join("notes/plan.md"), &tree.join("sneaky_link.md"));
    let (code, _, err) = run_in(
        &root,
        &["verify", "--manifest", &m, "--root", &t, "--strict"],
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("symbolic link"), "{err}");

    let _ = std::fs::remove_dir_all(&root);
}

/// "A delivery arrives" is one call: a `SHA256SUMS` file as `sha256sum`
/// writes it (text mode `  `, binary mode ` *`, `./` paths, CRLF) checks
/// as it is, and a changed file is a mismatch under `sha256:`.
#[test]
fn verify_reads_sha256sum_files() {
    let root = fresh("sums");
    put(&root, "ref/a.txt", b"alpha\r\n");
    put(&root, "ref/b.bin", b"\x00\x01\x02");
    let hex = |b: &[u8]| sigillum::sha256::hex(&sigillum::sha256::digest(b));
    let sums = format!(
        "{}  ./ref/a.txt\r\n{} *ref/b.bin\r\n",
        hex(b"alpha\r\n"),
        hex(b"\x00\x01\x02")
    );
    put(&root, "SHA256SUMS", sums.as_bytes());
    let (code, out, err) = run_in(&root, &["verify", "--manifest", "SHA256SUMS"]);
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(out, "OK  ref/a.txt\nOK  ref/b.bin\n");
    // The SHA256SUMS file itself is not an unlisted file under --strict.
    let (code, out, err) = run_in(&root, &["verify", "--manifest", "SHA256SUMS", "--strict"]);
    assert_eq!(code, 0, "{out}{err}");
    // sha256sum stamps exact bytes: a CRLF to LF change is a mismatch.
    put(&root, "ref/a.txt", b"alpha\n");
    let (code, out, _) = run_in(&root, &["verify", "--manifest", "SHA256SUMS"]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.starts_with("MISMATCH  ref/a.txt\n  expected sha256:"),
        "{out}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The README's example: a manifest written into the folder it covers
/// passes `--strict` (it cannot list its own stamp); any other new file
/// still fails as unlisted.
#[test]
fn strict_does_not_count_the_manifest_itself() {
    let root = fresh("strict-self");
    put(&root, "docs/a.md", b"# A\n");
    let (_, text, _) = run_in(&root, &["manifest", "docs"]);
    put(&root, "delivered.txt", text.as_bytes());
    let (code, out, err) = run_in(
        &root,
        &[
            "verify",
            "--manifest",
            "delivered.txt",
            "--root",
            ".",
            "--strict",
        ],
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(!out.contains("UNLISTED"), "{out}");
    put(&root, "extra.txt", b"x\n");
    let (code, out, _) = run_in(
        &root,
        &["verify", "--manifest", "./delivered.txt", "--strict"],
    );
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("UNLISTED  extra.txt") && !out.contains("UNLISTED  delivered.txt"),
        "{out}"
    );
    let _ = std::fs::remove_dir_all(&root);
}
