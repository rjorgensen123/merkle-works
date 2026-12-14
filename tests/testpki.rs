// SPDX-License-Identifier: MIT OR Apache-2.0
//! The public test PKI in `test-pki/`: the shipped sample MTC must verify against the
//! shipped trust anchors. This is the data the demo server publishes and a client fetches.

use std::fs;

use merkle_works::{TrustAnchorId, TrustAnchors, TrustedCosigner, verify_standalone_mtc};

fn read(rel: &str) -> Vec<u8> {
    fs::read(format!("{}/{rel}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// The raw ML-DSA-65 public key out of its SubjectPublicKeyInfo (SEQUENCE { alg, BIT STRING }).
fn raw_key_from_spki(spki: &[u8]) -> Vec<u8> {
    // Minimal DER walk: SEQUENCE -> AlgorithmIdentifier SEQUENCE -> BIT STRING.
    fn read_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        if b.len() < 2 {
            return None;
        }
        let first = b[1];
        let (len, rest) = if first & 0x80 == 0 {
            (first as usize, &b[2..])
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 4 || b.len() < 2 + n {
                return None;
            }
            let mut len = 0usize;
            for &x in &b[2..2 + n] {
                len = (len << 8) | x as usize;
            }
            (len, &b[2 + n..])
        };
        Some((b[0], &rest[..len], &rest[len..]))
    }
    let (t0, c0, _) = read_tlv(spki).expect("SPKI SEQUENCE");
    assert_eq!(t0, 0x30);
    let (t1, _, r1) = read_tlv(c0).expect("alg SEQUENCE");
    assert_eq!(t1, 0x30);
    let (t2, c2, _) = read_tlv(r1).expect("BIT STRING");
    assert_eq!(t2, 0x03);
    assert_eq!(c2[0], 0, "no unused bits");
    c2[1..].to_vec()
}

#[test]
fn shipped_sample_mtc_verifies_against_shipped_anchors() {
    let log_id = TrustAnchorId::from_oid_dotted("32473.100.0.1").unwrap();
    // The CA cosigner's ID is the CA ID, the log ID without its last two arcs (draft §5.4).
    let cosigner_id = TrustAnchorId::from_oid_dotted("32473.100").unwrap();
    let public_key = raw_key_from_spki(&read("test-pki/cosigner-pub.der"));
    assert_eq!(public_key.len(), 1952, "ML-DSA-65 public key length");
    let anchors = TrustAnchors::new(
        log_id.clone(),
        vec![TrustedCosigner {
            id: cosigner_id.clone(),
            public_key,
        }],
        1,
    )
    .unwrap();

    let cert = read("test-pki/mtc.der");
    let v = verify_standalone_mtc(&cert, &anchors).expect("shipped sample MTC must verify");
    // The sample is whichever entry of log 1 was issued last, so its index is not fixed.
    assert_eq!(v.log_number, 1);
    assert_eq!(v.serial, (1u64 << 48) | v.index);

    // The anchors file must agree with what the test just used.
    let txt = String::from_utf8(read("test-pki/anchors.txt")).unwrap();
    assert!(txt.contains(&format!(
            "log_id = {}",
            log_id
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )));
    assert!(txt.contains(&format!(
            "cosigner_id = {}",
            cosigner_id
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )));
}
