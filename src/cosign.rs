// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cosignatures, draft-ietf-plants-merkle-tree-certs-09 §5.3: a cosigner signs a
//! `CosignedSubtree` over a subtree of an issuance log. The format is algorithm-agnostic and
//! shaped for ML-DSA (TLOG-COSIGNATURE); this crate signs and verifies with ML-DSA-65 from
//! `krypto`. The label `subtree/v1\n\0` gives domain separation (draft §12.8).

use crate::anchor::TrustAnchorId;
use crate::error::MtcError;
use crate::tree::Hash;

/// The fixed label of `CosignedSubtree` (12 bytes): `subtree/v1`, newline, zero byte.
pub const COSIGN_LABEL: &[u8; 12] = b"subtree/v1\n\0";

/// The prefix of the ASCII name form of an ID: `oid/` + the PEN arc, per draft §5.3.1.
pub const OID_NAME_PREFIX: &[u8] = b"oid/1.3.6.1.4.1.";

/// The `CosignedSubtree` a cosignature is computed over (draft §5.3.1), TLS presentation
/// language.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CosignedSubtree {
    /// The cosigner's name: `oid/1.3.6.1.4.1.` + the cosigner ID in dotted decimal.
    pub cosigner_name: Vec<u8>,
    /// The timestamp of the cosignature; **zero** when the cosignature is embedded in an
    /// `MTCProof` (draft §6.2).
    pub timestamp: u64,
    /// The log's origin: `oid/1.3.6.1.4.1.` + the log ID in dotted decimal.
    pub log_origin: Vec<u8>,
    /// The subtree's start index.
    pub start: u64,
    /// The subtree's end index (exclusive).
    pub end: u64,
    /// The subtree's hash.
    pub subtree_hash: Hash,
}

impl CosignedSubtree {
    /// Encode in TLS presentation language: label, cosigner_name<1..2^8-1>, timestamp
    /// (uint64), log_origin<1..2^8-1>, start (uint64), end (uint64), subtree_hash.
    /// Fails if either name is empty or longer than 255 bytes (the wire field is
    /// `opaque name<1..2^8-1>`); a silent length truncation would make the signed message
    /// ambiguous.
    pub fn encode(&self) -> Result<Vec<u8>, MtcError> {
        if self.cosigner_name.is_empty()
            || self.cosigner_name.len() > u8::MAX as usize
            || self.log_origin.is_empty()
            || self.log_origin.len() > u8::MAX as usize
        {
            return Err(MtcError::Malformed);
        }
        let mut out = Vec::new();
        out.extend_from_slice(COSIGN_LABEL);
        out.push(self.cosigner_name.len() as u8);
        out.extend_from_slice(&self.cosigner_name);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.push(self.log_origin.len() as u8);
        out.extend_from_slice(&self.log_origin);
        out.extend_from_slice(&self.start.to_be_bytes());
        out.extend_from_slice(&self.end.to_be_bytes());
        out.extend_from_slice(&self.subtree_hash);
        Ok(out)
    }
}

/// The ASCII name form of a trust anchor ID, as used in `cosigner_name` and `log_origin`:
/// `oid/1.3.6.1.4.1.` + the ID's dotted-decimal form (draft §5.3.1).
pub fn oid_name(id: &TrustAnchorId) -> Vec<u8> {
    let mut out = OID_NAME_PREFIX.to_vec();
    out.extend_from_slice(id.to_oid_dotted().as_bytes());
    out
}

/// Sign a subtree with an ML-DSA-65 private key (PKCS#8 seed DER, held as a `krypto`
/// `SecretBuf`). The signature is 3309 bytes, pure ML-DSA with the empty context (RFC 9881).
pub fn sign_mldsa65(
    private_key: &krypto::SecretBuf,
    subtree: &CosignedSubtree,
) -> Result<Vec<u8>, MtcError> {
    let bytes = subtree.encode()?;
    krypto::sign::mldsa65_sign(private_key, &bytes).map_err(|_| MtcError::SigningFailed)
}

/// Verify an ML-DSA-65 cosignature over a subtree against the cosigner's public key
/// (1952 bytes, as it stands in the cosigner's certificate).
pub fn verify_mldsa65(
    public_key: &[u8],
    subtree: &CosignedSubtree,
    signature: &[u8],
) -> Result<(), MtcError> {
    let bytes = subtree.encode()?;
    krypto::sign::mldsa65_verify(public_key, &bytes, signature)
        .map_err(|_| MtcError::BadCosignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchor::TrustAnchorId;

    fn sample_subtree() -> CosignedSubtree {
        let cosigner = TrustAnchorId::from_oid_dotted("32473.1").unwrap();
        let log = TrustAnchorId::from_oid_dotted("32473.0.1").unwrap();
        CosignedSubtree {
            cosigner_name: oid_name(&cosigner),
            timestamp: 0,
            log_origin: oid_name(&log),
            start: 0,
            end: 4,
            subtree_hash: [9u8; 32],
        }
    }

    #[test]
    fn name_encoding_matches_draft_example() {
        // draft §5.3.1: the trust anchor ID 32473.1 encodes as the ASCII "oid/1.3.6.1.4.1.32473.1".
        let id = TrustAnchorId::from_oid_dotted("32473.1").unwrap();
        assert_eq!(oid_name(&id), b"oid/1.3.6.1.4.1.32473.1");
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let (private, public) = krypto::sign::mldsa65_keypair().unwrap();
        let subtree = sample_subtree();
        let sig = sign_mldsa65(&private, &subtree).unwrap();
        assert_eq!(sig.len(), 3309);
        verify_mldsa65(&public, &subtree, &sig).unwrap();
        let mut tampered = subtree.clone();
        tampered.end = 5;
        assert!(verify_mldsa65(&public, &tampered, &sig).is_err());
        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 1;
        assert!(verify_mldsa65(&public, &subtree, &bad_sig).is_err());
    }
}
