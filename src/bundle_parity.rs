//! Idea 1.12: Phase-2 global plugin SHA-256 parity verification
//! (`sigillum verify-bundle-parity`).
//!
//! Compares every committed file listed by `git ls-tree -r -z <rev> -- <bundle>/`
//! against an installed directory on disk by SHA-256 hash (`sha256:` raw bytes by
//! default, or `sha256-c1:` for UTF-8 text with `--c1`), reporting mismatches,
//! missing files, and unexpected extra files in the installed directory.

use crate::git_exec::git_cmd;
use crate::guard::{self, RootPolicy};
use crate::json::Value;
use crate::manifest;
use crate::ssh_exec::is_symlink_or_reparse;
use crate::velum::root as velum_root;
use crate::verify_sig;
use crate::{hash, stream, Scheme};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// One hash mismatch between `HEAD`'s committed bundle file and installed disk file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParityMismatch {
    pub path: String,
    pub expected: String,
    pub actual: String,
}

/// Structured result of `sigillum verify-bundle-parity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleParityReport {
    pub matched_all: bool,
    pub commit: String,
    pub bundle: String,
    pub installed: String,
    pub checked: usize,
    pub matched: usize,
    pub mismatches: Vec<ParityMismatch>,
    pub missing: Vec<String>,
    pub extra: Vec<String>,
}

impl BundleParityReport {
    pub fn exit_code(&self) -> i32 {
        if self.matched_all {
            0
        } else {
            1
        }
    }

    pub fn to_value(&self) -> Value {
        let mismatches = self
            .mismatches
            .iter()
            .map(|m| {
                Value::obj(vec![
                    ("path", Value::str(m.path.as_str())),
                    ("expected", Value::str(m.expected.as_str())),
                    ("actual", Value::str(m.actual.as_str())),
                ])
            })
            .collect();
        Value::obj(vec![
            ("schema_version", Value::uint(1)),
            (
                "status",
                Value::str(if self.matched_all { "ok" } else { "drift" }),
            ),
            ("match", Value::Bool(self.matched_all)),
            ("commit", Value::str(self.commit.as_str())),
            ("bundle", Value::str(self.bundle.as_str())),
            ("installed", Value::str(self.installed.as_str())),
            ("checked", Value::uint(self.checked as u64)),
            ("matched", Value::uint(self.matched as u64)),
            ("mismatches", Value::Array(mismatches)),
            (
                "missing",
                Value::Array(
                    self.missing
                        .iter()
                        .map(|s| Value::str(s.as_str()))
                        .collect(),
                ),
            ),
            (
                "extra",
                Value::Array(self.extra.iter().map(|s| Value::str(s.as_str())).collect()),
            ),
        ])
    }
}

/// Compare `git ls-tree -r -z <rev> -- <bundle>/` SHA-256 digests against
/// files inside `installed_dir`.
pub fn verify_bundle_parity(
    repo_root: &Path,
    rev: &str,
    bundle: &str,
    installed_dir: &Path,
    use_c1: bool,
) -> Result<BundleParityReport, String> {
    let norm_bundle = manifest::normalise(bundle)?;
    if norm_bundle.is_empty() {
        return Err("bundle path must name a subdirectory inside the repository".into());
    }
    let inst_label = installed_dir.display().to_string();
    velum_root::validate_root_path(installed_dir, false)
        .map_err(|e| format!("invalid installed dir {inst_label}: {e}"))?;
    verify_sig::check_abs_ancestors(installed_dir, &inst_label)?;
    match fs::symlink_metadata(installed_dir) {
        Ok(m) if is_symlink_or_reparse(&m) => {
            return Err(format!(
                "installed dir {} is a symbolic link; refusing to follow it",
                installed_dir.display()
            ));
        }
        Ok(m) if !m.is_dir() => {
            return Err(format!(
                "installed path {} is not a directory",
                installed_dir.display()
            ));
        }
        Err(e) => {
            return Err(format!(
                "cannot access installed dir {}: {e}",
                installed_dir.display()
            ));
        }
        Ok(_) => {}
    }

    let rev_out = git_cmd(repo_root)?
        .args(["rev-parse", "--verify", rev])
        .output()
        .map_err(|e| format!("failed to run git rev-parse: {e}"))?;
    if !rev_out.status.success() {
        return Err(format!(
            "git rev-parse {rev} failed: {}",
            String::from_utf8_lossy(&rev_out.stderr).trim()
        ));
    }
    let commit = String::from_utf8_lossy(&rev_out.stdout).trim().to_string();

    let tree_spec = format!("{norm_bundle}/");
    let ls_out = git_cmd(repo_root)?
        .args(["ls-tree", "-r", "-z", &commit, "--", &tree_spec])
        .output()
        .map_err(|e| format!("failed to run git ls-tree: {e}"))?;
    if !ls_out.status.success() {
        return Err(format!(
            "git ls-tree failed: {}",
            String::from_utf8_lossy(&ls_out.stderr).trim()
        ));
    }

    let expected_blobs = parse_ls_tree(&ls_out.stdout, &norm_bundle)?;
    if expected_blobs.is_empty() {
        return Err(format!(
            "no committed files found under {norm_bundle}/ at {commit}"
        ));
    }

    let mut matched = 0usize;
    let mut mismatches = Vec::new();
    let mut missing = Vec::new();

    for (rel, oid) in &expected_blobs {
        let blob_out = git_cmd(repo_root)?
            .args(["cat-file", "blob", oid])
            .output()
            .map_err(|e| format!("failed to read git blob {oid}: {e}"))?;
        if !blob_out.status.success() {
            return Err(format!("git cat-file blob {oid} failed for {rel}"));
        }
        let expected_stamp = stamp_bytes(&blob_out.stdout, use_c1);

        manifest::no_links(installed_dir, rel)?;
        let full = manifest::under(installed_dir, rel);
        match fs::symlink_metadata(&full) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing.push(rel.clone());
                continue;
            }
            Err(e) => return Err(format!("cannot stat installed {rel}: {e}")),
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!("installed {rel} is a symbolic link"));
            }
            Ok(m) if !m.is_file() => {
                return Err(format!("installed {rel} is not a regular file"));
            }
            Ok(_) => {}
        }
        let actual_stamp = if use_c1 {
            let bytes = fs::read(&full).map_err(|e| format!("cannot read installed {rel}: {e}"))?;
            stamp_bytes(&bytes, true)
        } else {
            stream::raw_file(&full)
                .map_err(|e| format!("cannot read installed {rel}: {e}"))?
                .to_string()
        };
        if actual_stamp == expected_stamp {
            matched += 1;
        } else {
            mismatches.push(ParityMismatch {
                path: rel.clone(),
                expected: expected_stamp,
                actual: actual_stamp,
            });
        }
    }

    let mut installed_files = BTreeSet::new();
    walk_installed(installed_dir, "", &mut installed_files)?;
    let extra: Vec<String> = installed_files
        .into_iter()
        .filter(|p| !expected_blobs.contains_key(p))
        .collect();

    let matched_all = mismatches.is_empty() && missing.is_empty() && extra.is_empty();
    Ok(BundleParityReport {
        matched_all,
        commit,
        bundle: norm_bundle,
        installed: installed_dir.display().to_string(),
        checked: expected_blobs.len(),
        matched,
        mismatches,
        missing,
        extra,
    })
}

fn stamp_bytes(bytes: &[u8], use_c1: bool) -> String {
    if use_c1 {
        manifest::auto_stamp(bytes).to_string()
    } else {
        hash(bytes, Scheme::Raw)
            .expect("raw scheme never fails")
            .to_string()
    }
}

fn parse_ls_tree(stdout: &[u8], norm_bundle: &str) -> Result<BTreeMap<String, String>, String> {
    let prefix = format!("{norm_bundle}/");
    let mut blobs = BTreeMap::new();
    for rec in stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let text = std::str::from_utf8(rec)
            .map_err(|_| "git ls-tree returned a non-UTF-8 path".to_string())?;
        let Some((meta, git_path)) = text.split_once('\t') else {
            return Err("unexpected git ls-tree record format".into());
        };
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() != 3 || parts[1] != "blob" {
            continue;
        }
        let Some(rel) = git_path.strip_prefix(&prefix) else {
            continue;
        };
        let norm_rel = manifest::normalise(rel)?;
        if norm_rel.is_empty() {
            continue;
        }
        blobs.insert(norm_rel, parts[2].to_string());
    }
    Ok(blobs)
}

fn walk_installed(dir: &Path, rel: &str, out: &mut BTreeSet<String>) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|n| format!("non-UTF-8 filename {}", n.to_string_lossy()))?;
        if name == ".git" {
            continue;
        }
        let child = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let ft = entry
            .file_type()
            .map_err(|e| format!("cannot stat {child}: {e}"))?;
        if ft.is_symlink() {
            return Err(format!("installed {child} is a symbolic link"));
        }
        if ft.is_dir() {
            walk_installed(&entry.path(), &child, out)?;
        } else if ft.is_file() {
            out.insert(child);
        }
    }
    Ok(())
}

/// CLI entrypoint for `sigillum verify-bundle-parity`.
pub fn cli(rest: &[String]) -> Result<i32, String> {
    let mut bundle: Option<&str> = None;
    let mut installed: Option<&str> = None;
    let mut project_root: Option<&str> = None;
    let mut allow_home_root = false;
    let mut rev = "HEAD";
    let mut use_c1 = false;
    let mut json = false;
    let mut verbose = false;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--bundle" => bundle = Some(it.next().ok_or("--bundle needs DIR")?.as_str()),
            "--installed" => installed = Some(it.next().ok_or("--installed needs DIR")?.as_str()),
            "--project-root" => {
                project_root = Some(it.next().ok_or("--project-root needs DIR")?.as_str());
            }
            "--allow-home-root" => allow_home_root = true,
            "--rev" => rev = it.next().ok_or("--rev needs REV")?.as_str(),
            "--c1" => use_c1 = true,
            "--raw" => use_c1 = false,
            "--json" => json = true,
            "--verbose" => verbose = true,
            f => return Err(format!("unknown option {f:?}")),
        }
    }
    let bundle = bundle.ok_or("--bundle is required")?;
    let installed = installed.ok_or("--installed is required")?;
    let root = guard::resolve_project_root(RootPolicy {
        project_root,
        allow_home_root,
        prefer_git_root: true,
    })?;
    let report = verify_bundle_parity(&root, rev, bundle, Path::new(installed), use_c1)?;
    if json {
        println!(
            "{}",
            guard::shape_value(report.to_value(), verbose).to_json()
        );
    } else if report.matched_all {
        println!(
            "OK  {} == {} ({} files at {})",
            report.bundle, report.installed, report.checked, report.commit
        );
    } else {
        println!(
            "DRIFT  {} != {} (mismatches={} missing={} extra={})",
            report.bundle,
            report.installed,
            report.mismatches.len(),
            report.missing.len(),
            report.extra.len()
        );
    }
    Ok(report.exit_code())
}
