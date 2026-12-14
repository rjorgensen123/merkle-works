# API — the contract

Every public type and function in `merkle-works`, grouped by module — precise enough to
reimplement the crate from. To get started, read **[Usage](Usage.md)** first. What the crate
is and is not, is in **[Home](Home.md)**.

**The authoritative source is `src/` + `CHANGELOG.md`; on divergence the code wins.** The
version (the `VERSION: &str` constant, derived from `Cargo.toml`) and the pinned draft
revision (the `DRAFT: &str` constant) anchor the active feature set. Every public name must
appear in this file (enforced by a doc-guard test).

The crate implements **draft-ietf-plants-merkle-tree-certs-09**: `DRAFT` names it.

The line `Applies from version X.` under an entry's heading says that the item has had the
shape shown since version X; `Applies from the next release; not released yet.` says that no
release has it yet. A declaration in an entry that got its present shape in a later version
ends with a comment that says `from version Y`, or `not released yet`, and a declaration
without such a comment applies from its entry's version. Items are added and changed, and
marked so; an item that is to be removed is first announced as such in earlier versions.

## Root exports

The `pub use` lines re-export items that have their own entries, each with the version it
applies from, in the module sections below.

```rust
pub use anchor::{TrustAnchorId, MAX_TRUST_ANCHOR_ID_BYTES};
pub use cert::{build_standalone_cert, parse_mtc, verify_standalone_mtc, MtcCertParams, ParsedMtc, RevokedRange, TrustedCosigner, TrustedSubtree, TrustAnchors, VerifiedMtc, ID_ALG_MTC_PROOF_OID};
pub use cosign::{sign_mldsa65, verify_mldsa65, CosignedSubtree, COSIGN_LABEL, OID_NAME_PREFIX};
pub use entry::{MtcLogEntry, MtcLogEntryExtension, MtcLogEntryType, TbsCertificateLogEntry};
pub use error::MtcError;
pub use proof::{Cosignature, MtcProof, MAX_SUBTREE_INDEX};
pub use tree::{covering_subtrees, empty_tree_hash, evaluate_inclusion, is_valid_subtree, leaf_hash, node_hash, verify_consistency, verify_subtree_consistency, Hash, MerkleTree};
```

### `DRAFT`

Applies from version 0.1.0.

```rust
pub const DRAFT: &str = "draft-ietf-plants-merkle-tree-certs-09";
```

### `VERSION`

Applies from version 0.1.0-rc1.

```rust
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
```

## anchor — trust anchor IDs

### `MAX_TRUST_ANCHOR_ID_BYTES`

Applies from version 0.1.0.

```rust
pub const MAX_TRUST_ANCHOR_ID_BYTES: usize = 32;
```

### `TrustAnchorId`

Applies from version 0.1.0.

```rust
pub struct TrustAnchorId;
impl TrustAnchorId {
    pub fn from_binary(bytes: &[u8]) -> Result<Self, MtcError>;
    pub fn from_oid_dotted(text: &str) -> Result<Self, MtcError>;
    pub fn as_bytes(&self) -> &[u8];
    pub fn to_oid_dotted(&self) -> String;
    pub fn to_name_der(&self) -> Vec<u8>; // the ID as a PKIX Name (draft-ietf-tls-trust-anchor-ids §4.1); from version 0.2.0-rc1
}
```

## tree — the Merkle tree over log entries

### `Hash`

Applies from version 0.1.0.

```rust
pub type Hash = [u8; 32];
```

### `empty_tree_hash`

Applies from version 0.1.0.

```rust
pub fn empty_tree_hash() -> Hash;
```

### `leaf_hash`

Applies from version 0.1.0.

```rust
pub fn leaf_hash(entry: &[u8]) -> Hash;
```

### `node_hash`

Applies from version 0.1.0.

```rust
pub fn node_hash(left: &Hash, right: &Hash) -> Hash;
```

### `is_valid_subtree`

Applies from version 0.1.0.

```rust
pub fn is_valid_subtree(start: u64, end: u64, n: u64) -> bool;
```

### `evaluate_inclusion`

Applies from version 0.1.0.

```rust
pub fn evaluate_inclusion(entry_hash: &Hash, index: u64, start: u64, end: u64, proof: &[Hash]) -> Result<Hash, MtcError>;
```

### `verify_subtree_consistency`

Applies from version 0.1.0.

```rust
pub fn verify_subtree_consistency(start: u64, end: u64, n: u64, subtree_hash: &Hash, root_hash: &Hash, proof: &[Hash]) -> Result<(), MtcError>;
```

### `verify_consistency`

Applies from version 0.1.0.

```rust
pub fn verify_consistency(m: u64, hash_m: &Hash, n: u64, hash_n: &Hash, proof: &[Hash]) -> Result<(), MtcError>;
```

### `covering_subtrees`

Applies from version 0.1.4-rc1.

```rust
pub fn covering_subtrees(start: u64, end: u64) -> [(u64, u64); 2];
```

### `MerkleTree`

Applies from version 0.1.0.

```rust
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

### `MtcLogEntryType`

Applies from version 0.1.0.

```rust
pub enum MtcLogEntryType { Null, TbsCert }
```

### `MtcLogEntryExtension`

Applies from version 0.1.0.

```rust
pub struct MtcLogEntryExtension {
    pub extension_type: u16,
    pub extension_data: Vec<u8>,
}
```

### `MtcLogEntry`

Applies from version 0.1.0.

```rust
pub struct MtcLogEntry {
    pub extensions: Vec<MtcLogEntryExtension>,
    pub entry_type: MtcLogEntryType,
    pub tbs_cert_entry_data: Vec<u8>,
}
impl MtcLogEntry {
    pub fn encode(&self) -> Result<Vec<u8>, MtcError>;
    pub fn decode(bytes: &[u8]) -> Result<Self, MtcError>;
}
```

### `TbsCertificateLogEntry`

Applies from version 0.1.0.

```rust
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

### `COSIGN_LABEL`

Applies from version 0.1.0.

```rust
pub const COSIGN_LABEL: &[u8; 12] = b"subtree/v1\n\0";
```

### `OID_NAME_PREFIX`

Applies from version 0.1.0.

```rust
pub const OID_NAME_PREFIX: &[u8] = b"oid/1.3.6.1.4.1.";
```

### `CosignedSubtree`

Applies from version 0.1.0.

```rust
pub struct CosignedSubtree {
    pub cosigner_name: Vec<u8>,
    pub timestamp: u64,
    pub log_origin: Vec<u8>,
    pub start: u64,
    pub end: u64,
    pub subtree_hash: Hash,
}
impl CosignedSubtree {
    pub fn encode(&self) -> Result<Vec<u8>, MtcError>; // fails if a name is empty or > 255 bytes; from version 0.1.4-rc1
}
```

### `oid_name`

Applies from version 0.1.0.

```rust
pub fn oid_name(id: &TrustAnchorId) -> Vec<u8>;
```

### `sign_mldsa65`

Applies from version 0.1.0.

```rust
pub fn sign_mldsa65(private_key: &krypto::SecretBuf, subtree: &CosignedSubtree) -> Result<Vec<u8>, MtcError>;
```

### `verify_mldsa65`

Applies from version 0.1.0.

```rust
pub fn verify_mldsa65(public_key: &[u8], subtree: &CosignedSubtree, signature: &[u8]) -> Result<(), MtcError>;
```

## proof — the MTCProof wire structure

### `MAX_SUBTREE_INDEX`

Applies from version 0.1.0.

```rust
pub const MAX_SUBTREE_INDEX: u64 = (1 << 48) - 1;
```

### `Cosignature`

Applies from version 0.1.0.

```rust
pub struct Cosignature {
    pub cosigner_id: TrustAnchorId,
    pub signature: Vec<u8>,
}
```

### `MtcProof`

Applies from version 0.1.0.

```rust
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

### `MtcError`

Applies from version 0.1.0.

```rust
pub enum MtcError {
    Malformed,
    InvalidProof,
    BadCosignature,
    UntrustedCosigner,
    QuorumNotMet,
    InvalidCertificate,
    InvalidAnchor,
    InvalidConfig, // from version 0.1.4-rc1
    SigningFailed, // from version 0.1.4-rc1
    Revoked, // the serial number is in a revoked range (draft §7.5); from version 0.2.0-rc1
    IssuerMismatch, // the issuer is not the configured CA ID as a distinguished name; from version 0.2.0-rc1
    CaCosignatureMissing, // no valid signature by the CA cosigner (draft §7.3); from version 0.2.0-rc1
}
```

## Features

Applies from version 0.1.0-rc1.

0.2.1-rc1 has no cargo features.

## Logging

Applies from version 0.1.0-rc1.

0.2.1-rc1 emits no log events.

| Event | When | Fields |
|---|---|---|

## cert — standalone MTC certificates

### `ID_ALG_MTC_PROOF_OID`

Applies from version 0.1.0.

```rust
pub const ID_ALG_MTC_PROOF_OID: &str = "1.3.6.1.5.5.7.6.67";
```

### `MtcCertParams`

Applies from version 0.1.0.

```rust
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
```

### `build_standalone_cert`

Applies from version 0.1.0.

```rust
pub fn build_standalone_cert(params: &MtcCertParams) -> Result<CertificateDer<'static>, MtcError>;
```

### `ParsedMtc`

Applies from version 0.1.0.

```rust
pub struct ParsedMtc {
    pub version: Option<Vec<u8>>,
    pub serial: u64,
    pub issuer_der: Vec<u8>,
    pub validity_der: Vec<u8>,
    pub subject_der: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub extensions_der: Option<Vec<u8>>,
    pub issuer_unique_id: Option<Vec<u8>>, // from version 0.1.4-rc1
    pub subject_unique_id: Option<Vec<u8>>, // from version 0.1.4-rc1
    pub proof: MtcProof,
}
```

### `parse_mtc`

Applies from version 0.1.0.

```rust
pub fn parse_mtc(cert_der: &[u8]) -> Result<ParsedMtc, MtcError>;
```

### `TrustedCosigner`

Applies from version 0.1.0.

```rust
pub struct TrustedCosigner {
    pub id: TrustAnchorId,
    pub public_key: Vec<u8>,
}
```

### `RevokedRange`

Applies from version 0.2.0-rc1.

A revoked range of serial numbers (draft §7.5), from `first` to `last`, both included.

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedRange {
    pub first: u64,
    pub last: u64,
}
```

### `TrustedSubtree`

Applies from version 0.2.0-rc1.

A trusted subtree (draft §7.4): the subtree `[start, end)` of the CA's log `log_number`, and
its hash.

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedSubtree {
    pub log_number: u16,
    pub start: u64,
    pub end: u64,
    pub hash: Hash,
}
```

### `TrustAnchors`

Applies from version 0.1.0.

The relying party's configuration for one CA (draft §7.1). Version 0.2.0-rc1 has the
field `ca_id` in place of `log_id`. `for_ca` and `new` refuse with `InvalidConfig` a quorum of 0 or
above the cosigner count, and a configuration without the CA cosigner, the cosigner whose ID
is the CA ID (draft §5.4). `new` takes the CA ID from a log ID (the CA ID, `0`, and a log
number from 1 to 65535; otherwise `InvalidAnchor`) and revokes every serial number outside
that log: the range below `log_number << 48`, and the range from `(log_number + 1) << 48` up,
which log 65535 does not have. `for_ca` has no revoked ranges and no trusted subtrees.
`with_revoked_ranges` and `with_trusted_subtrees` append, and refuse with `InvalidConfig` a
range whose `first` is above its `last`, and a trusted subtree with log number 0, with
`start` not below `end`, or that is not a valid subtree by `is_valid_subtree`.

```rust
#[non_exhaustive] // from version 0.2.0-rc1
pub struct TrustAnchors {
    pub ca_id: TrustAnchorId, // from version 0.2.0-rc1
    pub cosigners: Vec<TrustedCosigner>,
    pub quorum: usize,
    pub revoked_ranges: Vec<RevokedRange>, // from version 0.2.0-rc1
    pub trusted_subtrees: Vec<TrustedSubtree>, // from version 0.2.0-rc1
}
impl TrustAnchors {
    pub fn for_ca(ca_id: TrustAnchorId, cosigners: Vec<TrustedCosigner>, quorum: usize) -> Result<Self, MtcError>; // from version 0.2.0-rc1
    pub fn new(log_id: TrustAnchorId, cosigners: Vec<TrustedCosigner>, quorum: usize) -> Result<Self, MtcError>; // the CA ID and the revoked ranges from the log ID; from version 0.2.0-rc1
    pub fn with_revoked_ranges(self, ranges: Vec<RevokedRange>) -> Result<Self, MtcError>; // from version 0.2.0-rc1
    pub fn with_trusted_subtrees(self, subtrees: Vec<TrustedSubtree>) -> Result<Self, MtcError>; // from version 0.2.0-rc1
}
```

### `VerifiedMtc`

Applies from version 0.1.0.

`verified_cosigners` holds the IDs of the configured cosigners whose signatures over the
subtree were valid, in the order of the proof, and is empty when a trusted subtree verified
the certificate; `trusted_subtree` says whether one did.

```rust
#[non_exhaustive] // from version 0.2.0-rc1
pub struct VerifiedMtc {
    pub subject_der: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub serial: u64,
    pub log_number: u16,
    pub index: u64,
    pub issuer_der: Vec<u8>, // from version 0.2.0-rc1
    pub validity_der: Vec<u8>, // from version 0.2.0-rc1
    pub extensions_der: Option<Vec<u8>>, // from version 0.2.0-rc1
    pub verified_cosigners: Vec<TrustAnchorId>, // from version 0.2.0-rc1
    pub trusted_subtree: bool, // from version 0.2.0-rc1
}
```

### `verify_standalone_mtc`

Applies from version 0.1.0.

```rust
pub fn verify_standalone_mtc(cert_der: &[u8], anchors: &TrustAnchors) -> Result<VerifiedMtc, MtcError>;
// Note: makes the checks of draft §7.2; steps 4, 5, 6, 11 and 12 run in the draft's order,
// after the certificate is parsed. Before the certificate is read, the rules of the constructors and
// of `with_revoked_ranges` and `with_trusted_subtrees`, applied to every configured entry
// (InvalidConfig). Steps 1-3: parse. Step 4: a serial number in a revoked range (Revoked).
// Step 5: log number 0 (InvalidCertificate). Step 6: the issuer must be the CA ID as a
// distinguished name, byte for byte (IssuerMismatch); the log ID is built from the CA ID and
// the log number. Steps 7-10: the index must lie in the subtree (InvalidCertificate), which
// must be a valid subtree (InvalidProof); the log entry is rebuilt from the certificate and
// the inclusion proof evaluated to the subtree hash. Step 11: a
// trusted subtree with the same log number, start and end (the first such entry decides):
// an equal hash is success without cosignatures, an unequal one InvalidProof. Step 12: no
// cosignature by a configured cosigner (UntrustedCosigner), fewer valid ones than the quorum
// (QuorumNotMet), no valid one by the CA cosigner (CaCosignatureMissing). Unrecognized
// cosigner IDs are ignored; an invalid cosignature from a configured cosigner does not
// count but does not abort either. From version 0.2.0-rc1.
// It replaces only the signature-verification part of X.509 path validation (draft §7.2).
// Left to the caller: the validity time, the name (subject and subjectAltName), key usage,
// extended key usage, basicConstraints, critical extensions, whether the subject public key
// algorithm is acceptable, any revocation beyond the configured ranges, and, for trusted
// subtrees, the assurance draft §7.4 requires before one is configured.
```
