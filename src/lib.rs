// SPDX-License-Identifier: MIT OR Apache-2.0
//! merkle-works — the Rust building block for Merkle Tree Certificates (MTC).
//!
//! **0.2.0-rc1 is the current release candidate, not a production release.** This is experimental code: the API and the wire format follow a draft that is still moving.
//!
//! The crate implements `draft-ietf-plants-merkle-tree-certs-09` (pinned in `spec/` and
//! stated in the crate root's `DRAFT` constant): the Merkle tree over a CA's issuance-log
//! entries, inclusion and
//! consistency proofs, the `MTCProof` wire structure carried in the X.509 `signatureValue`
//! under `id-alg-mtcProof`, cosignatures over `CosignedSubtree`, and building standalone MTC
//! certificates and verifying them against a relying party's configuration (draft §7;
//! `verify_standalone_mtc` documents the steps and what it leaves to the caller). It is not a
//! TLS stack; a TLS stack such as `nettls` can take this crate in to serve or verify MTCs.
//!
//! The crate builds no cryptographic primitive of its own: SHA-256, ML-DSA signatures,
//! randomness and encodings come from the `krypto` crate. DER/X.509 parsing is the
//! crate's own minimal, strict reader (`src/der.rs`: definite lengths, minimal length
//! octets, no trailing bytes — no panics on untrusted input); `rustls-pki-types` supplies
//! only the `CertificateDer` hand-over type.
//!
//! This page is the integration guide: everything an application needs. The full contract —
//! every type, every error, every guarantee — is [`docs/API.md`][api]; the longer guide is
//! [`docs/Usage.md`][usage]. The design, the pinned draft revision and the threat model are in
//! `spec/`. The links point to this release's tag in the repository.

// The links of the crate documentation, to this release's tag in the repository.
#![doc = concat!(
    "\n\n[api]: ", env!("CARGO_PKG_REPOSITORY"), "/blob/", env!("CARGO_PKG_VERSION"), "/docs/API.md",
    "\n[usage]: ", env!("CARGO_PKG_REPOSITORY"), "/blob/", env!("CARGO_PKG_VERSION"), "/docs/Usage.md",
)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
// On docs.rs (`--cfg docsrs`), each feature-gated item shows the feature it needs.
#![cfg_attr(docsrs, feature(doc_cfg))]

// The code blocks of the README and the guide are doctests, so a block that no longer
// compiles fails `cargo test --doc`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

#[cfg(doctest)]
#[doc = include_str!("../docs/Usage.md")]
struct UsageDoctests;

pub mod anchor;
pub mod cert;
pub mod cosign;
mod der;
pub mod entry;
pub mod error;
pub mod proof;
pub mod tree;

/// The draft revision this crate implements, pinned deliberately (SPEC.md §4); moved only
/// when a new revision of the draft is evaluated and adopted.
pub const DRAFT: &str = "draft-ietf-plants-merkle-tree-certs-09";

/// The crate version, for consumers that surface component versions. Mirrors `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use anchor::{MAX_TRUST_ANCHOR_ID_BYTES, TrustAnchorId};
pub use cert::{
    ID_ALG_MTC_PROOF_OID, MtcCertParams, ParsedMtc, RevokedRange, TrustAnchors, TrustedCosigner,
    TrustedSubtree, VerifiedMtc, build_standalone_cert, parse_mtc, verify_standalone_mtc,
};
pub use cosign::{COSIGN_LABEL, CosignedSubtree, OID_NAME_PREFIX, sign_mldsa65, verify_mldsa65};
pub use entry::{MtcLogEntry, MtcLogEntryExtension, MtcLogEntryType, TbsCertificateLogEntry};
pub use error::MtcError;
pub use proof::{Cosignature, MAX_SUBTREE_INDEX, MtcProof};
pub use tree::{
    Hash, MerkleTree, covering_subtrees, empty_tree_hash, evaluate_inclusion, is_valid_subtree,
    leaf_hash, node_hash, verify_consistency, verify_subtree_consistency,
};
