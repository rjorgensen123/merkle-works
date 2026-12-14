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
    /// No cosignature in the proof carries a trusted cosigner ID.
    UntrustedCosigner,
    /// The trusted cosigners' quorum was not met.
    QuorumNotMet,
    /// The certificate is not a well-formed MTC: wrong algorithm, serial rule or field mismatch.
    InvalidCertificate,
    /// A trust anchor ID is not a valid relative OID or exceeds 32 bytes in binary form, or a
    /// log ID is not a CA ID followed by `0` and a log number from 1 to 65535.
    InvalidAnchor,
    /// A static configuration is invalid (e.g. quorum 0 or above the cosigner count).
    InvalidConfig,
    /// Signing failed (key unusable or the crypto backend refused).
    SigningFailed,
    /// The certificate's serial number is in one of the relying party's revoked ranges
    /// (draft §7.2 step 4, §7.5).
    Revoked,
    /// The certificate's issuer is not the configured CA ID as a distinguished name
    /// (draft §7.2 step 6).
    IssuerMismatch,
    /// No valid signature by the CA cosigner, the configured cosigner whose ID is the CA ID
    /// (draft §5.4, §7.3).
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
            Self::InvalidConfig => "invalid trust configuration",
            Self::SigningFailed => "signing failed",
            Self::Revoked => "serial number in a revoked range",
            Self::IssuerMismatch => "issuer is not the configured CA ID",
            Self::CaCosignatureMissing => "no valid signature by the CA cosigner",
        };
        f.write_str(what)
    }
}

impl std::error::Error for MtcError {}
