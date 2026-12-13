# Changelog — merkle-works

Every notable change to this crate is recorded here, newest first. The crate follows
semantic versioning.

> **Note:** before 1.0 the API can change between minor versions.

## [Unreleased]

### Notes

- The package is published on crates.io as **mtc-works** (library name stays `merkle_works`);
  the project and repository remain `merkle-works`.

## [0.1.4-rc1] — 2026-12-13

### Added

- `linux-client/`: a Linux test client built on this crate itself (path dependency,
  plus `krypto`), mirroring the windows-client's logic with three modes: `demo` (our own
  `test-pki/` anchors — embedded, `--anchors-dir`, or bootstrapped over TLS from the
  origin's allowlisted `/test-pki/` paths — then a verified connection checking the
  standalone MTC, the subject CN against SNI, and the validity window), `mtc` (any internet
  host: parses and shows the MTC proof and verifies cosignatures when the origin
  publishes anchors, otherwise falls back to the X.509 chain view), and `x509` (plain
  HTTPS verified against the system root store). New `linux-client.yml` CI workflow on
  both GitHub and Gitea.

### Fixed

- The `documentation` link now points at docs.rs/mtc-works (the crates.io package name),
  and the README/Usage dependency snippets use `mtc-works = "..."` (the library is still
  imported as `merkle_works`); the old `merkle-works = "..."` package no longer exists on
  crates.io.

### Notes

- Release candidate, not a production release.

## [0.1.3-rc1] — 2026-12-13

### Notes

- Release candidate, not a production release. CI is split per area: the crate, the
  windows-client and the android-test each run their own tests when their paths change.


## [0.1.0-rc2] — 2026-12-13

### Notes

- The crate is renamed to **merkle-works** (package `merkle-works`, library `merkle_works`);
  an earlier 0.1.0 under the old name was removed from crates.io, and a 0.1.0-rc1 was
  yanked. This release candidate supersedes both.
- Published on crates.io as a **release candidate**, not a production release.
- Experimental code: the API and the wire format follow a draft that is still moving.

## [0.1.0] — 2026-12-13

### Notes

- Published on crates.io as a **release candidate**, not a production release.
- Experimental code: the documentation says so plainly, and the repository field points at
  the public home, github.com/rjorgensen123/merkle-works.

### Added

- `test-pki/`: the public half of the demo PKI shipped in the repository — trust anchors
  (`anchors.txt`, `cosigner-pub.der`) and a sample standalone MTC (`mtc.der`), verified by
  `tests/testpki.rs`. No private keys are committed.

- `tests/vectors.rs`: the pinned draft's Appendix C test vectors — accumulated subtree hashes,
  inclusion proofs and consistency proofs (C.1.1–C.1.3), covering subtrees (C.1.4), large-tree
  validity (C.2.1) and covering examples (C.2.4) — plus per-proof tamper checks. `sha2` joins the
  dev-dependencies (already in `Cargo.lock` via krypto) for the vectors' rolling hash.

- The MTC core, per `spec/SPEC.md`: modules `tree` (RFC 9162 Merkle tree over log entries:
  leaf/node hashes, subtree inclusion proofs, subtree consistency proofs), `entry`
  (`MTCLogEntry` + `TBSCertificateLogEntry` codecs), `proof` (`MTCProof` wire codec with the
  draft's cosigner ordering rules), `cosign` (`CosignedSubtree` + ML-DSA-65 sign/verify via
  `krypto`), `anchor` (trust anchor IDs, binary and OID dotted forms), `error`, and the `DRAFT`
  constant pinning `draft-ietf-plants-merkle-tree-certs-09`. `nettls = "=0.12.0-rc3"` moved to
  dev-dependencies (the shipped demo tests use it for TLS).
- The `cert` module: build a standalone MTC X.509 certificate (`id-alg-mtcProof`, serial
  `(log_number << 48) | index`, `MTCProof` in the signatureValue), parse it, and verify it
  against a `TrustAnchors` configuration (trusted cosigners + quorum) per draft §6–§7.
  Certificates are handed over as `rustls_pki_types::CertificateDer`.

- The specification in `spec/`: `SPEC.md` (purpose, pinned draft revision, scope, API shape,
  tests), `THREAT-MODEL.md`, and `SURVEY-plants-mtc.md` (facts about
  `draft-ietf-plants-merkle-tree-certs-09` and the Chrome/Cloudflare deployment, with
  sources). The crate is scoped as the MTC building block: tree proofs, `MTCProof`,
  cosignatures, certificate build/verify; primitives from `krypto`; not a TLS stack.

## [0.1.0-rc1] — 2026-12-13

The first release candidate. Not ready for production.

### Added

- The crate skeleton: `src/lib.rs` with the `VERSION` constant, `#![forbid(unsafe_code)]`
  and `#![deny(missing_docs)]`.
- The dependency pins `krypto = "=0.10.0-rc4"` and `nettls = "=0.12.0-rc3"`, both from
  crates.io: the cryptographic primitives come from krypto, the TLS building blocks from
  nettls, and the crate implements no primitive of its own.
- The repository guards: `tests/version.rs`, `tests/repository.rs`, `tests/docs.rs` and
  `tests/third_party.rs`, which hold the changelog, the SPDX lines, the CI workflows, the
  public surface against `docs/API.md` and `THIRD_PARTY_LICENSES.md` against `Cargo.lock`.
- The CI workflows (`.github/workflows/`, mirrored in `.gitea/workflows/`) and `deny.toml`.
- The document frame: `spec/` (SPEC.md, THREAT-MODEL.md), `docs/` (API.md, Usage.md, Home.md,
  Reviews.md), `README.md`, `DEVELOPMENT.md`, `SECURITY.md`, `CONTRIBUTING.md`.
