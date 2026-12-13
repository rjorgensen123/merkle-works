# Changelog — mtc-linux-client

All notable changes to the Linux MTC test client (`linux-client/`) in `merkle-works` are
documented in this file, newest first. This tool tracks its own semantic version
independently of the root crate.

## [Unreleased]

## [0.1.0] — 2026-12-13

### Added

- First release: three modes. `demo` fetches the demo trust anchors (embedded
  `test-pki/` copy, `--anchors-dir`, or bootstrapped over TLS from the origin's
  allowlisted `/test-pki/` paths) and verifies the server's standalone MTC with
  `mtc-works` (cosigner quorum), plus subject-CN name binding and validity-window checks.
  `mtc` connects to any host on the internet, reads the presented certificate, and if it
  is an MTC parses and displays the proof (subtree range, inclusion proof, cosigners) and
  verifies cosignatures when the origin publishes anchors; if it is not an MTC, falls
  back to the X.509 view. `x509` does a normal HTTPS GET verified against the system
  root store and prints the certificate chain fingerprints.
