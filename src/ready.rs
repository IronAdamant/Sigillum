//! `sigillum ready [--json]`: whether Sigillum can answer here, for a host
//! (Mem-Harness) to report without knowing Sigillum's insides. The line has
//! the shape every Mem-Harness backend prints: tool, version, ready, state,
//! summary, fix. Sigillum keeps no store, so it is always ready.

use crate::json::Value;

pub const SUMMARY: &str =
    "stateless, no store: hash, verify, canonicalise, manifest and verify-sig answer at once";

/// The readiness line.
pub fn report() -> Value {
    Value::obj(vec![
        ("tool", Value::str("sigillum")),
        ("version", Value::str(env!("CARGO_PKG_VERSION"))),
        ("ready", Value::Bool(true)),
        ("state", Value::str("ready")),
        ("summary", Value::str(SUMMARY)),
        ("fix", Value::Null),
    ])
}
