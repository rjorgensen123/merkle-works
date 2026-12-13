// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `MTCProof` wire structure, draft-ietf-plants-merkle-tree-certs-09 §6.2, in TLS
//! presentation language. It is carried in the X.509 `signatureValue` BIT STRING of an MTC
//! (algorithm `id-alg-mtcProof`), with no additional ASN.1 wrapping.

use crate::anchor::TrustAnchorId;
use crate::error::MtcError;

/// The maximum value of the uint48 `start`/`end` fields.
pub const MAX_SUBTREE_INDEX: u64 = (1 << 48) - 1;

/// One cosignature inside an `MTCProof`: the cosigner ID and the signature value (draft §6.2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Cosignature {
    /// The cosigner ID, in binary form (TrustAnchorId).
    pub cosigner_id: TrustAnchorId,
    /// The signature value (draft §5.3.1; timestamp zero).
    pub signature: Vec<u8>,
}

/// The `MTCProof` carried in the `signatureValue` of a Merkle Tree certificate (draft §6.2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MtcProof {
    /// The log entry's extensions, verbatim (`MTCLogEntryExtension extensions<0..2^16-1>`).
    pub extensions: Vec<u8>,
    /// The subtree's start index (uint48).
    pub start: u64,
    /// The subtree's end index, exclusive (uint48).
    pub end: u64,
    /// The subtree inclusion proof for the entry: each hash concatenated in order.
    pub inclusion_proof: Vec<u8>,
    /// The subtree's cosignatures, ordered by cosigner ID (draft §6.2).
    pub signatures: Vec<Cosignature>,
}

impl MtcProof {
    /// Encode in TLS presentation language. Fails if start/end exceed uint48, the
    /// inclusion proof or extensions exceed uint16, the signatures exceed uint24, or the
    /// signatures are not strictly ordered and unique by cosigner ID (shorter first, then
    /// lexicographic — draft §6.2).
    pub fn encode(&self) -> Result<Vec<u8>, MtcError> {
        if self.start > MAX_SUBTREE_INDEX
            || self.end > MAX_SUBTREE_INDEX
            || self.end <= self.start
            || self.extensions.len() > u16::MAX as usize
            || self.inclusion_proof.len() > u16::MAX as usize
        {
            return Err(MtcError::Malformed);
        }
        let mut sigs = Vec::new();
        for s in &self.signatures {
            if s.cosigner_id.as_bytes().len() > u8::MAX as usize
                || s.signature.len() > u16::MAX as usize
            {
                return Err(MtcError::Malformed);
            }
            sigs.push((s.cosigner_id.as_bytes(), s.signature.as_slice()));
        }
        if !is_strictly_ordered(&sigs) {
            return Err(MtcError::Malformed);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&(self.extensions.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.extensions);
        out.extend_from_slice(&u48(self.start));
        out.extend_from_slice(&u48(self.end));
        out.extend_from_slice(&(self.inclusion_proof.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.inclusion_proof);
        let sig_bytes: usize = sigs.iter().map(|(id, s)| 1 + id.len() + 2 + s.len()).sum();
        if sig_bytes > 0x00ff_ffff {
            return Err(MtcError::Malformed);
        }
        out.extend_from_slice(&(sig_bytes as u32).to_be_bytes()[1..]);
        for (id, s) in &sigs {
            out.push(id.len() as u8);
            out.extend_from_slice(id);
            out.extend_from_slice(&(s.len() as u16).to_be_bytes());
            out.extend_from_slice(s);
        }
        Ok(out)
    }

    /// Decode. Strict: exact lengths, no trailing bytes, signatures strictly ordered and
    /// unique by cosigner ID (a parser MUST reject duplicates and wrong order, draft §6.2).
    pub fn decode(bytes: &[u8]) -> Result<Self, MtcError> {
        let (ext_len, mut rest) = take_u16(bytes)?;
        let ext_len = ext_len as usize;
        // After the extensions blob the grammar needs 6 (start) + 6 (end) + 2 (proof
        // length) + 3 (signatures length) = 17 bytes minimum.
        if rest.len() < ext_len + 6 + 6 + 2 + 3 {
            return Err(MtcError::Malformed);
        }
        let (extensions, r) = rest.split_at(ext_len);
        rest = r;
        let (start_bytes, r) = take(rest, 6)?;
        rest = r;
        let (end_bytes, r) = take(rest, 6)?;
        rest = r;
        let start = from_u48(start_bytes);
        let end = from_u48(end_bytes);
        if end <= start {
            return Err(MtcError::Malformed); // same rule as encode: an empty range proves nothing
        }
        let (proof_len, r) = take_u16(rest)?;
        rest = r;
        let proof_len = proof_len as usize;
        if rest.len() < proof_len + 3 {
            return Err(MtcError::Malformed);
        }
        let (inclusion_proof, r) = rest.split_at(proof_len);
        rest = r;
        if rest.len() < 3 {
            return Err(MtcError::Malformed);
        }
        let sig_len = ((rest[0] as usize) << 16) | ((rest[1] as usize) << 8) | rest[2] as usize;
        rest = &rest[3..];
        if rest.len() != sig_len {
            return Err(MtcError::Malformed);
        }
        let mut signatures = Vec::new();
        let mut sigs_rest = rest;
        let mut prev: Option<Vec<u8>> = None;
        while !sigs_rest.is_empty() {
            let id_len = sigs_rest[0] as usize;
            sigs_rest = &sigs_rest[1..];
            if sigs_rest.len() < id_len + 2 {
                return Err(MtcError::Malformed);
            }
            let (id_bytes, r) = sigs_rest.split_at(id_len);
            sigs_rest = r;
            let sig_len = u16::from_be_bytes([sigs_rest[0], sigs_rest[1]]) as usize;
            sigs_rest = &sigs_rest[2..];
            if sigs_rest.len() < sig_len {
                return Err(MtcError::Malformed);
            }
            let (sig, r) = sigs_rest.split_at(sig_len);
            sigs_rest = r;
            let cosigner_id =
                TrustAnchorId::from_binary(id_bytes).map_err(|_| MtcError::Malformed)?;
            if let Some(p) = &prev
                && !draft_order_less(p, id_bytes)
            {
                return Err(MtcError::Malformed); // strictly increasing in the draft's order
            }
            prev = Some(id_bytes.to_vec());
            signatures.push(Cosignature {
                cosigner_id,
                signature: sig.to_vec(),
            });
        }
        Ok(MtcProof {
            extensions: extensions.to_vec(),
            start,
            end,
            inclusion_proof: inclusion_proof.to_vec(),
            signatures,
        })
    }
}

fn u48(v: u64) -> [u8; 6] {
    let b = v.to_be_bytes();
    [b[2], b[3], b[4], b[5], b[6], b[7]]
}

fn from_u48(b: &[u8]) -> u64 {
    let mut v = 0u64;
    for &x in b {
        v = (v << 8) | u64::from(x);
    }
    v
}

fn take(bytes: &[u8], n: usize) -> Result<(&[u8], &[u8]), MtcError> {
    if bytes.len() < n {
        return Err(MtcError::Malformed);
    }
    Ok(bytes.split_at(n))
}

fn take_u16(bytes: &[u8]) -> Result<(u16, &[u8]), MtcError> {
    let (b, rest) = take(bytes, 2)?;
    Ok((u16::from_be_bytes([b[0], b[1]]), rest))
}

/// The draft's cosigner ID order (§6.2): shorter byte strings first, then lexicographic.
fn draft_order_less(a: &[u8], b: &[u8]) -> bool {
    a.len() < b.len() || (a.len() == b.len() && a < b)
}

/// Whether the cosigner IDs are strictly increasing in the draft's order.
fn is_strictly_ordered(sigs: &[(&[u8], &[u8])]) -> bool {
    sigs.windows(2).all(|w| draft_order_less(w[0].0, w[1].0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_proof() -> MtcProof {
        let a = TrustAnchorId::from_oid_dotted("32473.1").unwrap();
        let b = TrustAnchorId::from_oid_dotted("32473.2").unwrap();
        MtcProof {
            extensions: b"ext".to_vec(),
            start: 0,
            end: 4,
            inclusion_proof: vec![1u8; 64],
            signatures: vec![
                Cosignature {
                    cosigner_id: a,
                    signature: vec![0xaa; 3309],
                },
                Cosignature {
                    cosigner_id: b,
                    signature: vec![0xbb; 64],
                },
            ],
        }
    }

    #[test]
    fn proof_roundtrip() {
        let p = sample_proof();
        let bytes = p.encode().unwrap();
        assert_eq!(MtcProof::decode(&bytes).unwrap(), p);
    }

    #[test]
    fn proof_rejects_wrong_order_and_duplicates() {
        let mut p = sample_proof();
        p.signatures.swap(0, 1); // "32473.2" before "32473.1": wrong order
        assert!(p.encode().is_err());
        let p = sample_proof();
        let mut bytes = p.encode().unwrap();
        bytes.push(0); // trailing byte
        assert!(MtcProof::decode(&bytes).is_err());
        let mut dup = sample_proof();
        let id = TrustAnchorId::from_oid_dotted("32473.1").unwrap();
        dup.signatures.push(Cosignature {
            cosigner_id: id,
            signature: vec![1],
        });
        assert!(dup.encode().is_err());
    }

    #[test]
    fn uint48_fields() {
        let mut p = sample_proof();
        p.end = MAX_SUBTREE_INDEX;
        assert!(p.encode().is_ok());
        p.end = 1 << 48;
        assert!(p.encode().is_err());
    }
}
