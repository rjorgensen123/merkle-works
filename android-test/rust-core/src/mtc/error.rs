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
        };
        f.write_str(what)
    }
}

impl std::error::Error for MtcError {}
