// SPDX-License-Identifier: MIT OR Apache-2.0

use super::anchor::TrustAnchorId;
use super::error::MtcError;

pub const MAX_SUBTREE_INDEX: u64 = (1 << 48) - 1;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Cosignature {
    pub cosigner_id: TrustAnchorId,
    pub signature: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MtcProof {
    pub extensions: Vec<u8>,
    pub start: u64,
    pub end: u64,
    pub inclusion_proof: Vec<u8>,
    pub signatures: Vec<Cosignature>,
}

impl MtcProof {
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

    pub fn decode(bytes: &[u8]) -> Result<Self, MtcError> {
        let (ext_len, mut rest) = take_u16(bytes)?;
        let ext_len = ext_len as usize;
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
                return Err(MtcError::Malformed);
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

fn draft_order_less(a: &[u8], b: &[u8]) -> bool {
    a.len() < b.len() || (a.len() == b.len() && a < b)
}

fn is_strictly_ordered(sigs: &[(&[u8], &[u8])]) -> bool {
    sigs.windows(2).all(|w| draft_order_less(w[0].0, w[1].0))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wire form of an `MTCProof` for the subtree `[0, 1)` with no inclusion proof and
    /// one cosignature of two octets from `cosigner_id`.
    fn proof_bytes_with_cosigner_id(cosigner_id: &[u8]) -> Vec<u8> {
        let mut sigs = vec![cosigner_id.len() as u8];
        sigs.extend_from_slice(cosigner_id);
        sigs.extend_from_slice(&[0x00, 0x02, 0xaa, 0xbb]);
        let mut out = vec![0x00, 0x00];
        out.extend_from_slice(&u48(0));
        out.extend_from_slice(&u48(1));
        out.extend_from_slice(&[0x00, 0x00]);
        out.extend_from_slice(&(sigs.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&sigs);
        out
    }

    #[test]
    fn invalid_cosigner_id_is_malformed() {
        let proof =
            MtcProof::decode(&proof_bytes_with_cosigner_id(&[0x81, 0xfd, 0x59, 0x01])).unwrap();
        assert_eq!(proof.signatures[0].cosigner_id.to_oid_dotted(), "32473.1");
        // An empty ID, 0x80 as the first octet of a subidentifier, and a dangling
        // continuation bit.
        for id in [&[][..], &[0x80, 0x01], &[0x81]] {
            assert!(matches!(
                MtcProof::decode(&proof_bytes_with_cosigner_id(id)),
                Err(MtcError::Malformed)
            ));
        }
    }
}
