# Test PKI — public half only

This directory holds the **public** part of the merkle-works demo PKI: the trust anchors a
client needs to verify the demo's standalone MTC, and one sample certificate. No private keys
are here, and none belong in this repository.

The demo CA has the CA ID `32473.100` and issues into log 1, with the log ID
`32473.100.0.1`. Its CA cosigner's ID is the CA ID, `32473.100`, and the issuer of its
certificates is the CA ID as a distinguished name (draft-ietf-tls-trust-anchor-ids §4.1).

| File | Contents |
|---|---|
| `anchors.txt` | log ID, cosigner ID (hex and dotted), quorum |
| `cosigner-pub.der` | the CA cosigner's ML-DSA-65 public key as a DER SubjectPublicKeyInfo (id-ml-dsa-65) |
| `mtc.der` | a sample standalone MTC (X.509, `id-alg-mtcProof`): the certificate the CA issued last, serial `(1 << 48) \| index` of its log entry |

A client (Rust or any other language) verifies `mtc.der` with:

```rust
use merkle_works::{TrustAnchorId, TrustAnchors, TrustedCosigner, verify_standalone_mtc};

let log_id = TrustAnchorId::from_oid_dotted("32473.100.0.1")?;
let cosigner_id = TrustAnchorId::from_oid_dotted("32473.100")?; // the CA ID
let spki = std::fs::read("test-pki/cosigner-pub.der")?;
// strip the SPKI wrapper to get the raw 1952-byte ML-DSA-65 key, then:
// `new` takes the CA ID 32473.100 from the log ID, requires its CA cosigner among the
// cosigners, and revokes the serial numbers of every other log of the CA.
let anchors = TrustAnchors::new(log_id, vec![TrustedCosigner { id: cosigner_id, public_key }], 1)?;
let cert = std::fs::read("test-pki/mtc.der")?;
let v = verify_standalone_mtc(&cert, &anchors)?; // v.log_number == 1, v.index is the entry's index
```

`tests/testpki.rs` in this crate does exactly that against these files.

The demo server, `test-httpserver/` in this repository, serves a certificate from the same CA.
The CA's private key stays in `test-httpserver/ca/` and the leaf's in
`test-httpserver/demo-pki.bin`, on the machine that issues; neither is committed.

This code and its documentation were written by Mistral Vibe and Claude, AIs, guided by Roger Jørgensen.
