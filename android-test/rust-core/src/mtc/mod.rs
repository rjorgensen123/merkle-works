// SPDX-License-Identifier: MIT OR Apache-2.0
// Author: Roger Jørgensen <rogerj@gmail.com>
// Co-Authored-By: Antigravity (agy) <antigravity@google.com>
#![allow(dead_code)]
//! Standalone MTC core for `merkle-works` (`draft-ietf-plants-merkle-tree-certs-09`),
//! using pure-Rust `sha2` and `ml-dsa` so it builds and runs on Android (`arm64-v8a`).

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
