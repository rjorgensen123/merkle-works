// SPDX-License-Identifier: MIT OR Apache-2.0
//! The Merkle tree over an issuance log's entries, per RFC 9162 as used by
//! draft-ietf-plants-merkle-tree-certs-09 §4: SHA-256, leaf hash H(0x00 ‖ entry), node hash
//! H(0x01 ‖ left ‖ right). Subtrees are half-open intervals [start, end). Inclusion proofs are
//! generated and evaluated per draft §4.3; subtree consistency proofs per draft §4.4.

use crate::error::MtcError;

/// A SHA-256 hash (the tree hash of a leaf, node or subtree).
pub type Hash = [u8; 32];

/// The hash of the empty tree: SHA-256 of the empty string.
pub fn empty_tree_hash() -> Hash {
    krypto::sha256(&[])
}

/// Leaf hash: SHA-256(0x00 ‖ entry), where `entry` is the encoded `MTCLogEntry`.
pub fn leaf_hash(entry: &[u8]) -> Hash {
    let mut buf = Vec::with_capacity(entry.len() + 1);
    buf.push(0x00);
    buf.extend_from_slice(entry);
    krypto::sha256(&buf)
}

/// Node hash: SHA-256(0x01 ‖ left ‖ right).
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut buf = Vec::with_capacity(65);
    buf.push(0x01);
    buf.extend_from_slice(left);
    buf.extend_from_slice(right);
    krypto::sha256(&buf)
}

/// Whether [start, end) is a valid subtree of a tree over `n` entries, draft §4.1:
/// 0 <= start <= end <= n and start is a multiple of BIT_CEIL(end - start).
pub fn is_valid_subtree(start: u64, end: u64, n: u64) -> bool {
    if start > end || end > n {
        return false;
    }
    let size = end - start;
    if size > 1 << 63 {
        return start == 0;
    }
    let bit_ceil = size.next_power_of_two();
    (start & (bit_ceil - 1)) == 0
}

/// The largest power of two strictly smaller than `n` (RFC 9162 §2.1).
fn split_point(n: u64) -> u64 {
    let mut k = 1u64;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// An in-memory issuance log: the leaf hashes of the entries appended so far.
#[derive(Default)]
pub struct MerkleTree {
    leaves: Vec<Hash>,
}

impl MerkleTree {
    /// An empty log.
    pub fn new() -> Self {
        Self { leaves: Vec::new() }
    }

    /// Append one entry (its encoded `MTCLogEntry`); the entry's index is its position.
    pub fn append(&mut self, entry: &[u8]) {
        self.leaves.push(leaf_hash(entry));
    }

    /// The number of entries in the log.
    pub fn tree_size(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// The Merkle tree hash of the subtree [start, end), RFC 9162 §2.1.1. `start == end` is
    /// the empty subtree; `end == tree_size` covers the whole log (the checkpoint).
    pub fn mth(&self, start: u64, end: u64) -> Result<Hash, MtcError> {
        if end < start || end > self.tree_size() {
            return Err(MtcError::Malformed);
        }
        Ok(mth_range(&self.leaves, start, end))
    }

    /// The subtree inclusion proof for `index` in [start, end), draft §4.3 (RFC 9162 PATH).
    pub fn inclusion_proof(&self, index: u64, start: u64, end: u64) -> Result<Vec<Hash>, MtcError> {
        if end < start || end > self.tree_size() || !(start <= index && index < end) {
            return Err(MtcError::Malformed);
        }
        Ok(inclusion_proof_range(&self.leaves, index, start, end))
    }

    /// The consistency proof that the subtree [start, end) is consistent with the whole log
    /// [0, tree_size), draft §4.4.1 SUBTREE_PROOF(start, end, D_n).
    pub fn consistency_proof(&self, start: u64, end: u64) -> Result<Vec<Hash>, MtcError> {
        let n = self.tree_size();
        if !is_valid_subtree(start, end, n) {
            return Err(MtcError::Malformed);
        }
        if start == end {
            return Ok(Vec::new()); // draft §4.4.1: SUBTREE_PROOF(start, start, D_n) = {}
        }
        let mut proof = Vec::new();
        subtree_subproof(&self.leaves, start, end, true, &mut proof);
        Ok(proof)
    }
}

fn mth_range(leaves: &[Hash], start: u64, end: u64) -> Hash {
    let n = end - start;
    if n == 0 {
        return empty_tree_hash();
    }
    if n == 1 {
        return leaves[start as usize];
    }
    let k = start + split_point(n);
    node_hash(&mth_range(leaves, start, k), &mth_range(leaves, k, end))
}

fn inclusion_proof_range(leaves: &[Hash], index: u64, start: u64, end: u64) -> Vec<Hash> {
    let n = end - start;
    if n == 1 {
        return Vec::new();
    }
    let k = start + split_point(n);
    if index < k {
        let mut proof = inclusion_proof_range(leaves, index, start, k);
        proof.push(mth_range(leaves, k, end));
        proof
    } else {
        let mut proof = inclusion_proof_range(leaves, index, k, end);
        proof.push(mth_range(leaves, start, k));
        proof
    }
}

/// draft §4.4.1 SUBTREE_SUBPROOF(start, end, D_n, b): `leaves` is the current tree D_n and
/// [start, end) a subtree of it with indices relative to `leaves`.
fn subtree_subproof(leaves: &[Hash], start: u64, end: u64, b: bool, out: &mut Vec<Hash>) {
    let n = leaves.len() as u64;
    if start == end {
        return;
    }
    if start == 0 && end == n {
        if !b {
            out.push(mth_range(leaves, 0, n));
        }
        return;
    }
    let k = split_point(n) as usize;
    if end <= k as u64 {
        subtree_subproof(&leaves[..k], start, end, b, out);
        out.push(mth_range(leaves, k as u64, n));
    } else if k as u64 <= start {
        subtree_subproof(&leaves[k..], start - k as u64, end - k as u64, b, out);
        out.push(mth_range(leaves, 0, k as u64));
    } else {
        // start == 0 < k < end
        subtree_subproof(&leaves[k..], 0, end - k as u64, false, out);
        out.push(mth_range(leaves, 0, k as u64));
    }
}

/// Evaluate a subtree inclusion proof to the expected subtree hash, exactly as draft §4.3.2
/// (RFC 9162 §2.1.3.2 with `r` returned instead of compared): `index` is the entry index,
/// [start, end) the subtree, `entry_hash` the leaf hash, `proof` the hashes in order.
///
/// The result is the expected subtree hash; the caller compares it to the signed subtree hash.
pub fn evaluate_inclusion(
    entry_hash: &Hash,
    index: u64,
    start: u64,
    end: u64,
    proof: &[Hash],
) -> Result<Hash, MtcError> {
    if end <= start || !(start <= index && index < end) {
        return Err(MtcError::InvalidProof);
    }
    let mut fn_ = index - start;
    let mut sn = end - start - 1;
    let mut r = *entry_hash;
    for p in proof {
        if sn == 0 {
            return Err(MtcError::InvalidProof);
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            while fn_ & 1 == 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err(MtcError::InvalidProof);
    }
    Ok(r)
}

/// Verify that the subtree [start, end) of a tree over `n` entries is consistent with the
/// root, draft §4.4.3: `subtree_hash` is MTH of [start, end), `root_hash` of [0, n).
pub fn verify_subtree_consistency(
    start: u64,
    end: u64,
    n: u64,
    subtree_hash: &Hash,
    root_hash: &Hash,
    proof: &[Hash],
) -> Result<(), MtcError> {
    if !is_valid_subtree(start, end, n) {
        return Err(MtcError::InvalidProof);
    }
    if start == end {
        return if proof.is_empty() && *subtree_hash == empty_tree_hash() {
            Ok(())
        } else {
            Err(MtcError::InvalidProof)
        };
    }
    let mut fn_ = start;
    let mut sn = end - 1;
    let mut tn = n - 1;
    if sn == tn {
        while fn_ != sn {
            fn_ >>= 1;
            sn >>= 1;
            tn >>= 1;
        }
    } else {
        // "Until fn is sn or LSB(sn) is not set": shift while fn != sn and sn is odd.
        while fn_ != sn && sn & 1 == 1 {
            fn_ >>= 1;
            sn >>= 1;
            tn >>= 1;
        }
    }
    let mut rest = proof;
    let (mut fr, mut sr) = if fn_ == sn {
        (*subtree_hash, *subtree_hash)
    } else {
        if rest.is_empty() {
            return Err(MtcError::InvalidProof);
        }
        let p = rest[0];
        rest = &rest[1..];
        (p, p)
    };
    for &c in rest {
        if tn == 0 {
            return Err(MtcError::InvalidProof);
        }
        if sn & 1 == 1 || sn == tn {
            if fn_ < sn {
                fr = node_hash(&c, &fr);
            }
            sr = node_hash(&c, &sr);
            while sn & 1 == 0 {
                fn_ >>= 1;
                sn >>= 1;
                tn >>= 1;
            }
        } else {
            sr = node_hash(&sr, &c);
        }
        fn_ >>= 1;
        sn >>= 1;
        tn >>= 1;
    }
    if tn == 0 && fr == *subtree_hash && sr == *root_hash {
        Ok(())
    } else {
        Err(MtcError::InvalidProof)
    }
}

/// Select the two subtrees that together cover [start, end), draft §4.5.1
/// (COVERING_SUBTREES): returns `[(s1, e1), (s2, e2)]` with [s1, e1) and [s2, e2) both valid
/// subtrees and [s1, e1) ∪ [s2, e2) = [start, end). Requires start <= end.
pub fn covering_subtrees(start: u64, end: u64) -> [(u64, u64); 2] {
    assert!(start <= end, "covering_subtrees requires start <= end");
    if end - start <= 1 {
        return [(start, end), (end, end)];
    }
    let last = end - 1;
    let split = 63 - (start ^ last).leading_zeros(); // MSB where start and last differ
    let mid = last & !((1u64 << split) - 1);
    let low = start & ((1u64 << split) - 1);
    let mut left_split = 0u32;
    for b in (0..split).rev() {
        if low & (1u64 << b) == 0 {
            left_split = b + 1;
            break;
        }
    }
    let left_start = start & !((1u64 << left_split) - 1);
    [(left_start, mid), (mid, end)]
}

/// Verify a consistency proof between tree sizes `m` and `n` (0 < m < n), RFC 9162 §2.1.4.2:
/// `hash_m` is the tree hash of [0, m), `hash_n` of [0, n). This is
/// `verify_subtree_consistency(0, m, n, …)`.
pub fn verify_consistency(
    m: u64,
    hash_m: &Hash,
    n: u64,
    hash_n: &Hash,
    proof: &[Hash],
) -> Result<(), MtcError> {
    if m == 0 || m >= n {
        return Err(MtcError::InvalidProof);
    }
    verify_subtree_consistency(0, m, n, hash_m, hash_n, proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree_of(n: usize) -> MerkleTree {
        let mut t = MerkleTree::new();
        for i in 0..n {
            t.append(&[i as u8]);
        }
        t
    }

    #[test]
    fn hash_domain_separation() {
        let l = leaf_hash(b"a");
        assert_eq!(l, krypto::sha256(&[0x00, b'a']));
        let n = node_hash(&l, &l);
        let mut buf = vec![0x01];
        buf.extend_from_slice(&l);
        buf.extend_from_slice(&l);
        assert_eq!(n, krypto::sha256(&buf));
    }

    #[test]
    fn inclusion_proof_roundtrips() {
        for n in [1usize, 2, 3, 4, 5, 8, 9, 16, 17] {
            let t = tree_of(n);
            for index in 0..n as u64 {
                let proof = t.inclusion_proof(index, 0, n as u64).unwrap();
                let expected = t.mth(0, n as u64).unwrap();
                let got =
                    evaluate_inclusion(&leaf_hash(&[index as u8]), index, 0, n as u64, &proof)
                        .unwrap();
                assert_eq!(got, expected, "n={n} index={index}");
            }
        }
    }

    #[test]
    fn inclusion_proof_subtree() {
        let t = tree_of(10);
        let proof = t.inclusion_proof(3, 2, 8).unwrap();
        let expected = t.mth(2, 8).unwrap();
        let got = evaluate_inclusion(&leaf_hash(&[3]), 3, 2, 8, &proof).unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn inclusion_proof_detects_wrong_entry_or_proof() {
        let t = tree_of(6);
        let proof = t.inclusion_proof(2, 0, 6).unwrap();
        let expected = t.mth(0, 6).unwrap();
        // wrong leaf hash evaluates to a different subtree hash (the caller compares)
        let got = evaluate_inclusion(&leaf_hash(&[3]), 2, 0, 6, &proof).unwrap();
        assert_ne!(got, expected);
        // tampered proof hash: still evaluates, but to the wrong hash
        let mut bad = proof.clone();
        bad[0][0] ^= 1;
        let got = evaluate_inclusion(&leaf_hash(&[2]), 2, 0, 6, &bad).unwrap();
        assert_ne!(got, expected);
        // truncated proof: structural failure
        assert!(evaluate_inclusion(&leaf_hash(&[2]), 2, 0, 6, &proof[..proof.len() - 1]).is_err());
        // out-of-range index
        assert!(evaluate_inclusion(&leaf_hash(&[2]), 6, 0, 6, &proof).is_err());
    }

    #[test]
    fn consistency_proof_verifies() {
        for n in [2usize, 3, 5, 9, 16, 17] {
            let t = tree_of(n);
            for m in 1..n as u64 {
                let proof = t.consistency_proof(0, m).unwrap();
                let hm = t.mth(0, m).unwrap();
                let hn = t.mth(0, n as u64).unwrap();
                assert!(
                    verify_consistency(m, &hm, n as u64, &hn, &proof).is_ok(),
                    "n={n} m={m}"
                );
                if !proof.is_empty() {
                    let mut bad = proof.clone();
                    bad[0][0] ^= 1;
                    assert!(verify_consistency(m, &hm, n as u64, &hn, &bad).is_err());
                }
            }
        }
    }

    #[test]
    fn subtree_consistency_verifies() {
        let t = tree_of(12);
        for start in 0..12u64 {
            for end in start..=12u64 {
                if !is_valid_subtree(start, end, 12) {
                    continue;
                }
                let proof = t.consistency_proof(start, end).unwrap();
                let sh = t.mth(start, end).unwrap();
                let rh = t.mth(0, 12).unwrap();
                assert!(
                    verify_subtree_consistency(start, end, 12, &sh, &rh, &proof).is_ok(),
                    "start={start} end={end}"
                );
            }
        }
    }
}
