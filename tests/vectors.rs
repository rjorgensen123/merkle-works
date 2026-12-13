// SPDX-License-Identifier: MIT OR Apache-2.0
//! Test vectors from Appendix C of draft-ietf-plants-merkle-tree-certs-09 (the pinned `DRAFT`):
//! the accumulated subtree vectors C.1.1–C.1.4 for trees of size up to 130 with leaf values
//! d[i] = i, the large-tree validity vectors C.2.1, and the covering-subtree examples C.2.4.
//! The expected final hashes are quoted verbatim from the draft.

use merkle_works::{
    Hash, MerkleTree, evaluate_inclusion, is_valid_subtree, leaf_hash, verify_subtree_consistency,
};
use sha2::{Digest, Sha256};

/// The tree D_n of the test vectors: leaf values d[i] = 0x00, 0x01, ... (draft Appendix C).
fn tree_of(n: u64) -> MerkleTree {
    let mut t = MerkleTree::new();
    for i in 0..n {
        t.append(&[i as u8]);
    }
    t
}

fn hex(h: &Hash) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// Selecting two subtrees covering [start, end), draft §4.5.1.
fn covering_subtrees(start: u64, end: u64) -> ((u64, u64), (u64, u64)) {
    if end - start <= 1 {
        return ((start, end), (end, end));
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
    ((left_start, mid), (mid, end))
}

/// C.1.1: accumulated subtree hashes over all valid subtrees of D_end for end in 0..=130.
#[test]
fn c_1_1_subtree_hashes() {
    let mut h = Sha256::new();
    for end in 0..=130u64 {
        let tree = tree_of(end);
        for start in 0..=end {
            if is_valid_subtree(start, end, end) {
                let mth = tree.mth(start, end).unwrap();
                h.update(format!("[{start}, {end}) {}\n", hex(&mth)).as_bytes());
            }
        }
    }
    assert_eq!(
        hex(&h.finalize().into()),
        "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81"
    );
}

/// C.1.2: accumulated subtree inclusion proofs, plus evaluation and tamper checks.
#[test]
fn c_1_2_subtree_inclusion_proofs() {
    let mut h = Sha256::new();
    for end in 0..=130u64 {
        let tree = tree_of(end);
        for start in 0..=end {
            if !is_valid_subtree(start, end, end) {
                continue;
            }
            for index in start..end {
                let proof = tree.inclusion_proof(index, start, end).unwrap();
                let mut line = format!("{index} [{start}, {end})");
                for p in &proof {
                    line.push(' ');
                    line.push_str(&hex(p));
                }
                h.update(format!("{line}\n").as_bytes());

                // Every generated proof evaluates to the subtree hash (draft step 2).
                let lh = leaf_hash(&[index as u8]);
                let got = evaluate_inclusion(&lh, index, start, end, &proof).unwrap();
                assert_eq!(got, tree.mth(start, end).unwrap());
                // Truncating (step 3) or extending (step 4) the proof must fail.
                if !proof.is_empty() {
                    assert!(
                        evaluate_inclusion(&lh, index, start, end, &proof[..proof.len() - 1])
                            .is_err()
                    );
                }
                let mut ext = proof.clone();
                ext.push([0x42; 32]);
                assert!(evaluate_inclusion(&lh, index, start, end, &ext).is_err());
            }
        }
    }
    assert_eq!(
        hex(&h.finalize().into()),
        "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f"
    );
}

/// C.1.3: accumulated subtree consistency proofs, plus verification and tamper checks.
#[test]
fn c_1_3_subtree_consistency_proofs() {
    let mut h = Sha256::new();
    for n in 0..=130u64 {
        let tree = tree_of(n);
        for end in 0..=n {
            for start in 0..=end {
                if !is_valid_subtree(start, end, n) {
                    continue;
                }
                let proof = tree.consistency_proof(start, end).unwrap();
                let mut line = format!("[{start}, {end}) {n}");
                for p in &proof {
                    line.push(' ');
                    line.push_str(&hex(p));
                }
                h.update(format!("{line}\n").as_bytes());

                // Every generated proof verifies against the root (draft step 2).
                let sub = tree.mth(start, end).unwrap();
                let root = tree.mth(0, n).unwrap();
                verify_subtree_consistency(start, end, n, &sub, &root, &proof).unwrap();
                // Truncated (step 3) / extended (step 4) proofs must fail.
                if !proof.is_empty() {
                    assert!(
                        verify_subtree_consistency(
                            start,
                            end,
                            n,
                            &sub,
                            &root,
                            &proof[..proof.len() - 1]
                        )
                        .is_err()
                    );
                }
                let mut ext = proof.clone();
                ext.push([0x42; 32]);
                assert!(verify_subtree_consistency(start, end, n, &sub, &root, &ext).is_err());
                // Flipped bits in the subtree hash (step 5) or, for a non-empty subtree,
                // the root hash (step 6) must fail.
                let mut bad_sub = sub;
                bad_sub[0] ^= 1;
                assert!(
                    verify_subtree_consistency(start, end, n, &bad_sub, &root, &proof).is_err()
                );
                if start < end {
                    let mut bad_root = root;
                    bad_root[0] ^= 1;
                    assert!(
                        verify_subtree_consistency(start, end, n, &sub, &bad_root, &proof).is_err()
                    );
                }
            }
        }
    }
    assert_eq!(
        hex(&h.finalize().into()),
        "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74"
    );
}

/// C.1.4: accumulated efficient covering subtrees over all intervals of 0..=130.
#[test]
fn c_1_4_covering_subtrees() {
    let mut h = Sha256::new();
    for end in 0..=130u64 {
        for start in 0..=end {
            let ((ls, le), (rs, re)) = covering_subtrees(start, end);
            h.update(format!("[{ls}, {le}) [{rs}, {re})\n").as_bytes());
        }
    }
    assert_eq!(
        hex(&h.finalize().into()),
        "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0"
    );
}

/// C.2.1: subtree validity at sizes up to 2^64-1.
#[test]
fn c_2_1_subtree_validity() {
    let valid = [
        (0u64, 1u64 << 47 | 1),
        (0, (1u64 << 48) - 1),
        (0, 1u64 << 62 | 1),
        (0, (1u64 << 63) - 1),
        (0, (1u64 << 63) + 1),
        (0, u64::MAX),
    ];
    for (s, e) in valid {
        assert!(is_valid_subtree(s, e, u64::MAX), "({s}, {e}) must be valid");
    }
    let invalid = [
        (1u64 << 46, (1u64 << 47) + 1),
        (1u64 << 46, (1u64 << 48) - 1),
        (1u64 << 61, (1u64 << 62) + 1),
        (1u64 << 61, (1u64 << 63) - 1),
        (1u64 << 62, (1u64 << 63) + 1),
        (1u64 << 62, u64::MAX),
    ];
    for (s, e) in invalid {
        assert!(
            !is_valid_subtree(s, e, u64::MAX),
            "({s}, {e}) must be invalid"
        );
    }
}

/// C.2.4: covering-subtree examples at 2^47 scale.
#[test]
fn c_2_4_covering_examples() {
    type Case = (u64, u64, (u64, u64), (u64, u64));
    let cases: &[Case] = &[
        (
            0x0,
            0x8000_0000_0000,
            (0x0, 0x4000_0000_0000),
            (0x4000_0000_0000, 0x8000_0000_0000),
        ),
        (
            0x5000_0000_0000,
            0xd000_0000_0000,
            (0x4000_0000_0000, 0x8000_0000_0000),
            (0x8000_0000_0000, 0xd000_0000_0000),
        ),
        (
            0x7fff_ffff_ffff,
            0x8000_0000_0001,
            (0x7fff_ffff_ffff, 0x8000_0000_0000),
            (0x8000_0000_0000, 0x8000_0000_0001),
        ),
        (
            0xffff_ffff_fffe,
            0xffff_ffff_ffff,
            (0xffff_ffff_fffe, 0xffff_ffff_ffff),
            (0xffff_ffff_ffff, 0xffff_ffff_ffff),
        ),
        (
            0xffff_ffff_ffff,
            0xffff_ffff_ffff,
            (0xffff_ffff_ffff, 0xffff_ffff_ffff),
            (0xffff_ffff_ffff, 0xffff_ffff_ffff),
        ),
    ];
    for (s, e, left, right) in cases {
        assert_eq!(
            covering_subtrees(*s, *e),
            (*left, *right),
            "covering [{s:#x}, {e:#x})"
        );
    }
}
