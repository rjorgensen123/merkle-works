// SPDX-License-Identifier: MIT OR Apache-2.0
#![allow(dead_code)]
//! Standalone MTC core for `merkle-works` (`draft-ietf-plants-merkle-tree-certs-09`),
//! using the pure-Rust crates `sha2` and `ml-dsa`, so it builds without a C/MSVC toolchain.

pub mod anchor;
pub mod cert;
pub mod cosign;
pub mod der;
pub mod entry;
pub mod error;
pub mod proof;
pub mod tree;

use sha2::{Digest, Sha256};

/// The pinned draft revision, matching the root crate.
pub const DRAFT: &str = "draft-ietf-plants-merkle-tree-certs-09";

/// Compute SHA-256 over `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
