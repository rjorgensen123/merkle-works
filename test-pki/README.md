# Test PKI — public half only

This directory holds the **public** part of the merkle-works demo PKI: the trust anchors a
client needs to verify the demo's standalone MTC, and one sample certificate. No private keys
are here, and none belong in this repository.

| File | Contents |
|---|---|
| `anchors.txt` | log ID, cosigner ID (hex and dotted), quorum |
| `cosigner-pub.der` | the cosigner's ML-DSA-65 public key as a DER SubjectPublicKeyInfo (id-ml-dsa-65) |
| `mtc.der` | a sample standalone MTC (X.509, `id-alg-mtcProof`), serial `(1 << 48) \| 0` |

A client (Rust or any other language) verifies `mtc.der` with:

```rust
use merkle_works::{TrustAnchorId, TrustAnchors, TrustedCosigner, verify_standalone_mtc};

let log_id = TrustAnchorId::from_oid_dotted("32473.100.0.1")?;
let cosigner_id = TrustAnchorId::from_oid_dotted("32473.1")?;
let spki = std::fs::read("test-pki/cosigner-pub.der")?;
// strip the SPKI wrapper to get the raw 1952-byte ML-DSA-65 key, then:
let anchors = TrustAnchors::new(log_id, vec![TrustedCosigner { id: cosigner_id, public_key }], 1)?;
let cert = std::fs::read("test-pki/mtc.der")?;
let v = verify_standalone_mtc(&cert, &anchors)?; // v.log_number == 1, v.index == 0
```

`tests/testpki.rs` in this crate does exactly that against these files.

The live demo server, `test-httpserver/` in this repository, serves a certificate from the same PKI; its
private key stays on the server and is never committed.

This code and its documentation were written by Mistral Vibe (AI) guided by Roger Jørgensen.
