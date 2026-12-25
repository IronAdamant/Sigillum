//! Sigillum: canonicalise content, SHA-256 it, and verify it later.
//!
//! The core is stateless: [`canonicalise`], [`hash`] and [`verify`]. A hash is
//! written as a stamp, `<scheme>:<64 lowercase hex>` (`sha256-c1:...` for
//! text, `sha256:...` for raw bytes), so the canonical form it was made under
//! travels with it. `SPEC.md` is the authority. The hashing and stamping core
//! is embedded verbatim from Velum (`src/velum/crypto.rs` and `src/velum/stamp.rs`).

pub mod allowlist;
pub mod bundle_parity;
pub mod cli;
pub mod commands;
pub mod compare;
pub mod embed;
pub mod git_exec;
pub mod guard;
pub mod json;
pub mod manifest;
mod manifest_path;
pub mod manifest_tools;
pub mod mcp;
pub mod ready;
pub mod spec_lock;
mod spec_lock_repo;
mod spec_lock_unlock;
pub mod ssh_exec;
pub mod stream;
pub mod tools;
pub mod velum;
pub mod verify_sig;

pub use velum::stamp::{
    canonicalise, hash, sha256, verify, CanonError, Scheme, Stamp, StampError, Verdict,
};
