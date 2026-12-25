//! `sigillum ready [--json] [--project-root DIR] [--allow-home-root]`:
//! reports Sigillum's 5-state operational health (`velum::health::HealthState`)
//! in canonical `ReadyEnvelope` shape for standalone callers and Mem-Harness.

use crate::guard::{self, RootPolicy};
use crate::json::{self, Value};
use crate::velum::health::{HealthState, ReadyEnvelope};

pub const SUMMARY: &str =
    "stateless, no store: hash, verify, canonicalise, manifest, verify-sig, spec-lock and verify-allowlist answer at once";

/// The default stateless readiness envelope (`health: "READY"`).
pub fn report() -> Value {
    let env = ReadyEnvelope::new(
        "sigillum",
        env!("CARGO_PKG_VERSION"),
        HealthState::Ready,
        SUMMARY,
    );
    json::parse(&env.to_json_string()).expect("ReadyEnvelope serializes valid JSON")
}

/// Readiness report optionally validating a caller-supplied `project_root`
/// (refusing `$HOME` and filesystem roots unless `allow_home_root` is true).
pub fn report_for(project_root: Option<&str>, allow_home_root: bool) -> (i32, Value) {
    if project_root.is_some() {
        if let Err(err) = guard::resolve_project_root(RootPolicy {
            project_root,
            allow_home_root,
            prefer_git_root: false,
        }) {
            let env = ReadyEnvelope::new(
                "sigillum",
                env!("CARGO_PKG_VERSION"),
                HealthState::Error,
                err,
            )
            .with_fix(
                "Pass a repository directory to --project-root (or --allow-home-root to override).",
            );
            let val =
                json::parse(&env.to_json_string()).expect("ReadyEnvelope serializes valid JSON");
            return (1, val);
        }
    }
    (0, report())
}
