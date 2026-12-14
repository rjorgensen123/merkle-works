// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fmt;

/// Every MTC parsing or verification failure.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum MtcError {
    Malformed,
    InvalidProof,
    BadCosignature,
    UntrustedCosigner,
    QuorumNotMet,
    InvalidCertificate,
    InvalidAnchor,
    UnsupportedAlgorithm,
    /// The trust anchors are not a valid relying party configuration (§7.1).
    InvalidConfig,
    /// The serial number is in one of the relying party's revoked ranges (§7.2 step 4).
    Revoked,
    /// The issuer is not the configured CA ID as a distinguished name (§7.2 step 6).
    IssuerMismatch,
    /// No valid cosignature by the CA cosigner (§7.3).
    CaCosignatureMissing,
}

impl fmt::Display for MtcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self {
            Self::Malformed => "malformed input",
            Self::InvalidProof => "invalid Merkle proof",
            Self::BadCosignature => "cosignature does not verify",
            Self::UntrustedCosigner => "no trusted cosigner for the subtree",
            Self::QuorumNotMet => "cosigner quorum not met",
            Self::InvalidCertificate => "invalid Merkle Tree certificate",
            Self::InvalidAnchor => "invalid trust anchor ID",
            Self::UnsupportedAlgorithm => "unsupported algorithm",
            Self::InvalidConfig => "invalid trust configuration",
            Self::Revoked => "serial number is in a revoked range",
            Self::IssuerMismatch => "certificate issuer is not the CA ID",
            Self::CaCosignatureMissing => "no valid cosignature from the CA cosigner",
        };
        f.write_str(what)
    }
}

impl std::error::Error for MtcError {}
