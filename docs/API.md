# API — the contract

Every public type and function in `merkle-works`, grouped by module — precise enough to
reimplement the crate from. To get started, read **[Usage](Usage.md)** first. What the crate
is and is not, is in **[Home](Home.md)**.

**The authoritative source is `src/` + `CHANGELOG.md`; on divergence the code wins.** The
version (the `VERSION: &str` constant, derived from `Cargo.toml`) and the pinned draft
revision (the `DRAFT: &str` constant) anchor the active feature set. Every public name must
appear in this file (enforced by a doc-guard test).

The crate implements **draft-ietf-plants-merkle-tree-certs-09**: `DRAFT` names it.

## Root exports

```rust
pub const DRAFT: &str = "draft-ietf-plants-merkle-tree-certs-09";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub use anchor::{TrustAnchorId, MAX_TRUST_ANCHOR_ID_BYTES};
pub use cert::{build_standalone_cert, parse_mtc, verify_standalone_mtc, MtcCertParams, ParsedMtc, TrustedCosigner, TrustAnchors, VerifiedMtc, ID_ALG_MTC_PROOF_OID};
pub use cosign::{sign_mldsa65, verify_mldsa65, CosignedSubtree, COSIGN_LABEL, OID_NAME_PREFIX};
pub use entry::{MtcLogEntry, MtcLogEntryExtension, MtcLogEntryType, TbsCertificateLogEntry};
pub use error::MtcError;
pub use proof::{Cosignature, MtcProof, MAX_SUBTREE_INDEX};
pub use tree::{covering_subtrees, empty_tree_hash, evaluate_inclusion, is_valid_subtree, leaf_hash, node_hash, verify_consistency, verify_subtree_consistency, Hash, MerkleTree};
```

## anchor — trust anchor IDs

```rust
pub const MAX_TRUST_ANCHOR_ID_BYTES: usize = 32;
pub struct TrustAnchorId;
impl TrustAnchorId {
    pub fn from_binary(bytes: &[u8]) -> Result<Self, MtcError>;
    pub fn from_oid_dotted(text: &str) -> Result<Self, MtcError>;
    pub fn as_bytes(&self) -> &[u8];
    pub fn to_oid_dotted(&self) -> String;
    pub fn to_name_der(&self) -> Vec<u8>; // the ID as a PKIX Name (draft-ietf-tls-trust-anchor-ids §4.1)
}
```

## tree — the Merkle tree over log entries

```rust
pub type Hash = [u8; 32];
pub fn empty_tree_hash() -> Hash;
pub fn leaf_hash(entry: &[u8]) -> Hash;
pub fn node_hash(left: &Hash, right: &Hash) -> Hash;
pub fn is_valid_subtree(start: u64, end: u64, n: u64) -> bool;
pub fn evaluate_inclusion(entry_hash: &Hash, index: u64, start: u64, end: u64, proof: &[Hash]) -> Result<Hash, MtcError>;
pub fn verify_subtree_consistency(start: u64, end: u64, n: u64, subtree_hash: &Hash, root_hash: &Hash, proof: &[Hash]) -> Result<(), MtcError>;
pub fn verify_consistency(m: u64, hash_m: &Hash, n: u64, hash_n: &Hash, proof: &[Hash]) -> Result<(), MtcError>;
pub fn covering_subtrees(start: u64, end: u64) -> [(u64, u64); 2];
pub struct MerkleTree;
impl MerkleTree {
    pub fn new() -> Self;
    pub fn append(&mut self, entry: &[u8]);
    pub fn tree_size(&self) -> u64;
    pub fn mth(&self, start: u64, end: u64) -> Result<Hash, MtcError>;
    pub fn inclusion_proof(&self, index: u64, start: u64, end: u64) -> Result<Vec<Hash>, MtcError>;
    pub fn consistency_proof(&self, start: u64, end: u64) -> Result<Vec<Hash>, MtcError>;
}
```

## entry — issuance-log entries

```rust
pub enum MtcLogEntryType { Null, TbsCert }
pub struct MtcLogEntryExtension {
    pub extension_type: u16,
    pub extension_data: Vec<u8>,
}
pub struct MtcLogEntry {
    pub extensions: Vec<MtcLogEntryExtension>,
    pub entry_type: MtcLogEntryType,
    pub tbs_cert_entry_data: Vec<u8>,
}
impl MtcLogEntry {
    pub fn encode(&self) -> Result<Vec<u8>, MtcError>;
    pub fn decode(bytes: &[u8]) -> Result<Self, MtcError>;
}
pub struct TbsCertificateLogEntry {
    pub version: Option<Vec<u8>>,
    pub issuer: Vec<u8>,
    pub validity: Vec<u8>,
    pub subject: Vec<u8>,
    pub subject_public_key_algorithm: Vec<u8>,
    pub subject_public_key_info_hash: Vec<u8>,
    pub issuer_unique_id: Option<Vec<u8>>,
    pub subject_unique_id: Option<Vec<u8>>,
    pub extensions: Option<Vec<u8>>,
}
impl TbsCertificateLogEntry {
    pub fn decode(data: &[u8]) -> Result<Self, MtcError>;
    pub fn encode(&self) -> Vec<u8>;
}
```

## cosign — cosignatures over subtrees

```rust
pub const COSIGN_LABEL: &[u8; 12] = b"subtree/v1\n\0";
pub const OID_NAME_PREFIX: &[u8] = b"oid/1.3.6.1.4.1.";
pub struct CosignedSubtree {
    pub cosigner_name: Vec<u8>,
    pub timestamp: u64,
    pub log_origin: Vec<u8>,
    pub start: u64,
    pub end: u64,
    pub subtree_hash: Hash,
}
impl CosignedSubtree {
    pub fn encode(&self) -> Result<Vec<u8>, MtcError>; // fails if a name is empty or > 255 bytes
}
pub fn oid_name(id: &TrustAnchorId) -> Vec<u8>;
pub fn sign_mldsa65(private_key: &krypto::SecretBuf, subtree: &CosignedSubtree) -> Result<Vec<u8>, MtcError>;
pub fn verify_mldsa65(public_key: &[u8], subtree: &CosignedSubtree, signature: &[u8]) -> Result<(), MtcError>;
```

## proof — the MTCProof wire structure

```rust
pub const MAX_SUBTREE_INDEX: u64 = (1 << 48) - 1;
pub struct Cosignature {
    pub cosigner_id: TrustAnchorId,
    pub signature: Vec<u8>,
}
pub struct MtcProof {
    pub extensions: Vec<u8>,
    pub start: u64,
    pub end: u64,
    pub inclusion_proof: Vec<u8>,
    pub signatures: Vec<Cosignature>,
}
impl MtcProof {
    pub fn encode(&self) -> Result<Vec<u8>, MtcError>;
    pub fn decode(bytes: &[u8]) -> Result<Self, MtcError>;
}
```

## error — the one error type

```rust
pub enum MtcError {
    Malformed,
    InvalidProof,
    BadCosignature,
    UntrustedCosigner,
    QuorumNotMet,
    InvalidCertificate,
    InvalidAnchor,
    InvalidConfig,
    SigningFailed,
}
```

## Features

0.1.4-rc1 has no cargo features.

## Logging

0.1.4-rc1 emits no log events.

| Event | When | Fields |
|---|---|---|

## cert — standalone MTC certificates

```rust
pub const ID_ALG_MTC_PROOF_OID: &str = "1.3.6.1.5.5.7.6.67";
pub struct MtcCertParams {
    pub log_number: u16,
    pub index: u64,
    pub issuer_der: Vec<u8>,
    pub validity_der: Vec<u8>,
    pub subject_der: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub extensions_der: Option<Vec<u8>>,
    pub log_entry_extensions: Vec<u8>,
    pub subtree_start: u64,
    pub subtree_end: u64,
    pub inclusion_proof: Vec<u8>,
    pub cosignatures: Vec<Cosignature>,
}
pub fn build_standalone_cert(params: &MtcCertParams) -> Result<CertificateDer<'static>, MtcError>;
pub struct ParsedMtc {
    pub version: Option<Vec<u8>>,
    pub serial: u64,
    pub issuer_der: Vec<u8>,
    pub validity_der: Vec<u8>,
    pub subject_der: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub extensions_der: Option<Vec<u8>>,
    pub issuer_unique_id: Option<Vec<u8>>,
    pub subject_unique_id: Option<Vec<u8>>,
    pub proof: MtcProof,
}
pub fn parse_mtc(cert_der: &[u8]) -> Result<ParsedMtc, MtcError>;
pub struct TrustedCosigner {
    pub id: TrustAnchorId,
    pub public_key: Vec<u8>,
}
pub struct TrustAnchors {
    pub log_id: TrustAnchorId,
    pub cosigners: Vec<TrustedCosigner>,
    pub quorum: usize,
}
impl TrustAnchors {
    pub fn new(log_id: TrustAnchorId, cosigners: Vec<TrustedCosigner>, quorum: usize) -> Result<Self, MtcError>;
}
pub struct VerifiedMtc {
    pub subject_der: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub serial: u64,
    pub log_number: u16,
    pub index: u64,
}
pub fn verify_standalone_mtc(cert_der: &[u8], anchors: &TrustAnchors) -> Result<VerifiedMtc, MtcError>;
// Note: replaces only the signature-verification part of X.509 path validation (draft
// §7.2) — the relying party must still check expiry and bind the subject name.
// Unrecognized cosigner IDs are ignored; an invalid cosignature from a trusted cosigner
// does not count toward the quorum but does not abort verification either.
```
