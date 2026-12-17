//! Sigillum: canonicalise content, SHA-256 it, and verify it later.
//!
//! The core is stateless: [`canonicalise`], [`hash`] and [`verify`]. A hash is
//! written as a stamp, `<scheme>:<64 lowercase hex>` (`sha256-c1:...` for
//! text, `sha256:...` for raw bytes), so the canonical form it was made under
//! travels with it. `SPEC.md` is the authority. The whole core is
//! `src/sigillum_core.rs`, one file other crates copy (`docs/EMBEDDING.md`).

pub mod cli;
pub mod commands;
pub mod compare;
pub mod embed;
pub mod json;
pub mod manifest;
mod manifest_path;
pub mod manifest_tools;
pub mod mcp;
pub mod ready;
pub mod sigillum_core;
pub mod stream;
pub mod tools;
pub mod verify_sig;

pub use sigillum_core::{
    canonicalise, hash, sha256, verify, CanonError, Scheme, Stamp, StampError, Verdict,
};
