# merkle-works

**In short:** the Rust building block for Merkle Tree Certificates (MTC) — experimental code, see below.

**Repository:** [github.com/rjorgensen123/merkle-works](https://github.com/rjorgensen123/merkle-works) — the
post-quantum-friendly X.509 form from `draft-ietf-plants-merkle-tree-certs-09` — so a
TLS stack like `nettls` can serve and verify MTCs without knowing Merkle trees.

## Why does it exist?

Moving web PKI from P-256 to post-quantum signatures makes certificate chains large —
ML-DSA-65 adds ~9.9 kB of signatures per chain, carried in every TLS handshake. MTC inverts
Certificate Transparency: the CA logs what it certifies, cosigners sign the log's subtrees,
and the handshake carries one small inclusion proof plus cosignatures instead of a chain.
Chrome's 2026 experiment with Cloudflare measured ~9% faster median handshakes with MTC.

The Merkle-cert logic belongs in one small crate below the TLS layer, not spread through
the TLS stack. This crate is that layer: tree proofs, the `MTCProof` wire format, and
cosignatures — all primitives from `krypto`.

## What it is built on

- **Primitives:** `krypto` — SHA-256, ML-DSA signatures, randomness, encodings. The crate
  implements no cryptographic primitive of its own.
- **X.509/DER parsing:** the crate's own minimal, strict DER reader (`src/der.rs`) —
  definite lengths, minimal length octets, no trailing bytes; `rustls-pki-types`
  supplies only the `CertificateDer` hand-over type. TLS itself is not this crate's: a TLS stack such as `nettls` can take this crate in to serve or verify MTCs.

## What it does

- **Builds and evaluates the RFC 9162 Merkle tree** over a CA's issuance-log entries
  (SHA-256): inclusion proofs, consistency proofs, subtree covering.
- **Encodes and decodes the `MTCProof`** wire structure carried in an X.509 `signatureValue`
  under `id-alg-mtcProof`, with the draft's strict ordering rules.
- **Computes and verifies cosignatures** over `CosignedSubtree`, via `krypto`.
- **Builds and verifies standalone MTC certificates**, verifying against a relying party's
  configuration (draft §7.1): the CA ID, the CA cosigner and other trusted cosigners with a
  quorum, revoked ranges of serial numbers, and trusted subtrees.

The guide is [`Usage.md`](Usage.md); the exact surface is in [`API.md`](API.md); who reviewed
the repository, when and at which version, is listed in [`Reviews.md`](Reviews.md); the design,
the pinned draft revision and the threat model are in [`spec/`](../spec/).

## What it does not do

- **It does not implement a cryptographic primitive.** Hash and signatures are `krypto`'s.
- **It is not a TLS stack or an HTTP server.** A TLS stack such as `nettls` can take this
  crate in to serve or verify MTCs. The
  shipped `tests/` (distributed with the crate) demonstrate one — a simple server and a
  minimal client, all Rust, runnable via `cargo test`.
- **It does not operate PKI infrastructure.** Issuance logs, cosigner operation, monitors and
  ACME are outside the crate; it provides the formats and the verification math.
- **It does not do landmark-relative certificates in the first release** — standalone MTCs
  only.

## Author

**Roger Jørgensen** — rogerj@gmail.com

Design, architecture and structure; the decisions about what the crate does and deliberately
does not do.

The code and documentation are written by Mistral Vibe, Antigravity (agy) and Claude, AIs, guided by Roger Jørgensen.

## License

Open source: **MIT / Apache-2.0** — your choice. Free to use and build on.

## Status

Experimental: 0.2.1-rc1 is the current release candidate. The API and the wire format follow
draft-ietf-plants-merkle-tree-certs-09, which is still moving; not ready for production.
