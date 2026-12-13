# Changelog — mtc-windows-client

All notable changes to the standalone Windows MTC test client (`windows-client/`) in
`merkle-works` are documented in this file, newest first. This crate tracks its own
semantic version independently of the root library crate.

## [Unreleased]

### Changed

- `--timeout` is a time limit for each request as a whole (TCP connect, TLS handshake,
  sending the request and reading the response) instead of a timeout per socket connect,
  read and write, so a server that sends one byte just before each timeout can no longer
  keep the client running until the response size limit. A request that runs past the
  limit fails with an error naming `--timeout`, also when part of the response has
  arrived. A failure to set the socket timeout is no longer ignored: the socket read or
  write it was set for is not made, and fails with an error that says what failed.

## [0.4.0] — 2026-12-13

### Added

- Hybrid certificate verification: connects directly first and inspects the leaf
  certificate's `signatureAlgorithm` OID (`id-alg-mtcProof` vs. standard X.509).
- Standard X.509 WebPKI verification via `rustls::client::WebPkiServerVerifier` backed by
  Mozilla root CAs (`webpki-roots`), with optional `--ca-bundle <pem>` for additional
  root CAs.
- `--mtc-only` (fail closed if the server presents a standard X.509 certificate),
  `--bootstrap-test-pki` (explicitly permit demo `/test-pki/` bootstrap for non-32473
  MTCs), and `--full-body` (disable body preview truncation on large HTTP responses).

### Changed

- `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der` bootstrap is no longer
  attempted unconditionally before the initial TLS handshake. It runs only when the
  server presents an `id-alg-mtcProof` certificate with no matching pre-configured anchor
  and either a documentation/demo cosigner ID (RFC 5612 PEN `32473.*`) or
  `--bootstrap-test-pki`.

## [0.3.0] — 2026-12-13

### Added

- HTTPS trust-anchor bootstrap for live connections: by default, fetches strictly
  `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der` from the target HTTPS server,
  builds `TrustAnchors` (`log_id`, `cosigner_id`, `quorum`, and the 1952-byte ML-DSA-65
  public key extracted from SPKI), and opens a verified TLS connection to verify the
  server's standalone MTC against those anchors.
- Strict allowlist and bounded HTTP/1.1 response parser rejecting any other `/test-pki/`
  path, redirects, non-200 responses, and oversized payloads.
- `build.rs` auto-detects whether `../test-pki/` is present at build time for offline
  `--verify-cert` fallback.

### Changed

- Live connections now bootstrap anchors over HTTPS by default instead of reading local
  `test-pki/` files, while `--anchors-dir`, `--log-id`, `--cosigner`, and `--quorum`
  still override the trust anchors manually.
- Updated `windows-client/Cargo.toml` metadata (`https://github.com/rjorgensen123/merkle-works`),
  `windows-client/README.md`, and `windows-client/.gitignore` (`*.exe`, `*.pdb`).

## [0.2.0] — 2026-12-13

### Added

- Default trust anchor loading from the repository's public `test-pki/` directory
  (`anchors.txt` and `cosigner-pub.der`), with automatic on-disk discovery and an
  embedded fallback compiled into the binary so full MTC verification runs out of the box
  without extra flags.
- `--anchors-dir <dir>` option to load trust anchors from a custom directory, and support
  for both dotted-decimal and hex trust anchor IDs in `anchors.txt`, `--log-id`, and
  `--cosigner`.

### Changed

- CLI flags (`--log-id`, `--cosigner`, `--quorum`) now override individual fields of the
  default `test-pki/` trust anchors instead of requiring all flags to be supplied manually.
- Default mode verifies standalone MTCs against the resolved trust anchors; `--inspect`
  explicitly skips cosignature enforcement for unverified inspection.

## [0.1.0] — 2026-12-13

Initial standalone release of `mtc-windows-client` (`mtc-client.exe`).

### Added

- Standalone pure-Rust Windows crate under `windows-client/` in `merkle-works`
  (`draft-ietf-plants-merkle-tree-certs-09`), without `krypto` or C/MSVC dependencies.
- MTC core modules (`src/mtc/`): `anchor` (trust anchor ID binary and OID forms), `der`
  (minimal DER reader/writer and DN/validity formatters), `entry` (`MTCLogEntry` and
  `TBSCertificateLogEntry` codecs), `tree` (RFC 9162 SHA-256 Merkle tree and subtree
  inclusion proof evaluation via `sha2`), `proof` (`MTCProof` codec with strict cosigner
  ordering), `cosign` (`CosignedSubtree` encoding and pure-Rust ML-DSA-65 verification via
  `ml-dsa`), and `cert` (standalone MTC parse, inspect, and quorum verification).
- TLS 1.3 and HTTP/1.1 CLI client (`src/main.rs`) using `rustls` and `rustls-rustcrypto`,
  with a custom `ServerCertVerifier` that verifies TLS handshake signatures directly against
  the leaf SPKI and supports ECDSA, Ed25519, RSA, and ML-DSA-65 handshake schemes.
- CLI modes for live verification (`--log-id`, `--cosigner`, `--quorum`), server
  inspection (`--inspect`), certificate export (`--dump-cert`), offline DER/PEM
  inspection and verification (`--verify-cert`), and version reporting (`-V`/`--version`)
  backed by a changelog version guard test.
