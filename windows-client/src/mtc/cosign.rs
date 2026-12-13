// SPDX-License-Identifier: MIT OR Apache-2.0

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use signature::Verifier;

use super::anchor::TrustAnchorId;
use super::error::MtcError;
use super::tree::Hash;

pub const COSIGN_LABEL: &[u8; 12] = b"subtree/v1\n\0";
pub const OID_NAME_PREFIX: &[u8] = b"oid/1.3.6.1.4.1.";

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CosignedSubtree {
    pub cosigner_name: Vec<u8>,
    pub timestamp: u64,
    pub log_origin: Vec<u8>,
    pub start: u64,
    pub end: u64,
    pub subtree_hash: Hash,
}

impl CosignedSubtree {
    pub fn encode(&self) -> Vec<u8> {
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
        out
    }
}

pub fn oid_name(id: &TrustAnchorId) -> Vec<u8> {
    let mut out = OID_NAME_PREFIX.to_vec();
    out.extend_from_slice(id.to_oid_dotted().as_bytes());
    out
}

/// Verify a pure ML-DSA-65 signature (empty context, FIPS 204 / RFC 9881) over arbitrary bytes.
pub fn verify_mldsa65_raw(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), MtcError> {
    let enc_vk =
        EncodedVerifyingKey::<MlDsa65>::try_from(public_key).map_err(|_| MtcError::BadCosignature)?;
    let vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);
    let enc_sig =
        EncodedSignature::<MlDsa65>::try_from(signature).map_err(|_| MtcError::BadCosignature)?;
    let sig = Signature::<MlDsa65>::decode(&enc_sig).ok_or(MtcError::BadCosignature)?;
    vk.verify(message, &sig)
        .map_err(|_| MtcError::BadCosignature)
}

/// Verify an ML-DSA-65 cosignature over a `CosignedSubtree`.
pub fn verify_mldsa65(
    public_key: &[u8],
    subtree: &CosignedSubtree,
    signature: &[u8],
) -> Result<(), MtcError> {
    verify_mldsa65_raw(public_key, &subtree.encode(), signature)
}
