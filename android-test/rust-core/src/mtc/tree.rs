// SPDX-License-Identifier: MIT OR Apache-2.0

use super::error::MtcError;
use super::sha256;

pub type Hash = [u8; 32];

pub fn empty_tree_hash() -> Hash {
    sha256(&[])
}

pub fn leaf_hash(entry: &[u8]) -> Hash {
    let mut buf = Vec::with_capacity(entry.len() + 1);
    buf.push(0x00);
    buf.extend_from_slice(entry);
    sha256(&buf)
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut buf = Vec::with_capacity(65);
    buf.push(0x01);
    buf.extend_from_slice(left);
    buf.extend_from_slice(right);
    sha256(&buf)
}

#[allow(dead_code)]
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

fn split_point(n: u64) -> u64 {
    let mut k = 1u64;
    while k * 2 < n {
        k *= 2;
    }
    k
}

#[derive(Default)]
pub struct MerkleTree {
    leaves: Vec<Hash>,
}

impl MerkleTree {
    pub fn new() -> Self {
        Self { leaves: Vec::new() }
    }

    pub fn append(&mut self, entry: &[u8]) {
        self.leaves.push(leaf_hash(entry));
    }

    pub fn tree_size(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub fn mth(&self, start: u64, end: u64) -> Result<Hash, MtcError> {
        if end < start || end > self.tree_size() {
            return Err(MtcError::Malformed);
        }
        Ok(mth_range(&self.leaves, start, end))
    }

    pub fn inclusion_proof(&self, index: u64, start: u64, end: u64) -> Result<Vec<Hash>, MtcError> {
        if end < start || end > self.tree_size() || !(start <= index && index < end) {
            return Err(MtcError::Malformed);
        }
        Ok(inclusion_proof_range(&self.leaves, index, start, end))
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
