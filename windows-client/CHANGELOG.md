# Changelog — mtc-windows-client

All notable changes to the standalone Windows MTC test client (`windows-client/`) in
`merkle-works` are documented in this file, newest first. This crate tracks its own
semantic version independently of the root library crate.

## [Unreleased]

### Added

- `build.rs` auto-detects whether `../test-pki/` is present at build time so the crate
  builds cleanly before `test-pki/` is merged and automatically embeds the fallback copy
  once present.

### Changed

- Updated `windows-client/Cargo.toml` metadata with repository URL
  (`https://github.com/rjorgensen123/merkle-works`), author, and crate keywords/categories.
- Expanded `windows-client/README.md` with verification steps, full CLI reference,
  authorship, and license information.
- Updated `windows-client/.gitignore` to ignore `*.exe` and `*.pdb` in addition to
  `/target/`, `*.der`, and `*.pem`.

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
