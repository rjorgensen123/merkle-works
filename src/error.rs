// SPDX-License-Identifier: MIT OR Apache-2.0
//! The one error type of the crate. Every failure is one of these variants; nothing panics
//! on input and nothing is accepted partially.

use std::fmt;

/// What went wrong. The variants name the layer that failed, not a message: the caller logs
/// the variant and its context.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MtcError {
    /// Bytes did not decode: wrong length, wrong order, trailing bytes, duplicate cosigner.
    Malformed,
    /// An inclusion or consistency proof did not evaluate to the expected hash.
    InvalidProof,
    /// A cosignature did not verify against the cosigner's public key.
    BadCosignature,
    /// No trusted cosigner made the required cosignatures.
    UntrustedCosigner,
    /// The trusted cosigners' quorum was not met.
    QuorumNotMet,
    /// The certificate is not a well-formed MTC: wrong algorithm, serial rule or field mismatch.
    InvalidCertificate,
    /// A trust anchor ID is not a valid relative OID or exceeds 32 bytes in binary form.
    InvalidAnchor,
    /// The signature or hash algorithm named is not one this crate implements.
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
