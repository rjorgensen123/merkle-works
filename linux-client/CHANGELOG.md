# Changelog — mtc-linux-client

All notable changes to the Linux MTC test client (`linux-client/`) in `merkle-works` are
documented in this file, newest first. This tool tracks its own semantic version
independently of the root crate.

## [Unreleased]

### Changed

- The fetch of the trust anchors from the server had been removed, and is restored as it
  was before: without `--anchors-dir`, `demo` and `mtc` fetch `/test-pki/anchors.txt` and
  `/test-pki/cosigner-pub.der` from the server, the only two paths the fetch allows, over a
  TLS connection whose certificate is not verified, and verify the server's certificate
  against the anchors built from them. When a fetch fails, they use the anchors built into
  the binary from the `test-pki/` of the checkout it was built in; fetched files that do not
  make valid trust anchors stop the run with an error. With `--anchors-dir`, its anchors
  are used and nothing is fetched. The `Trust anchors` line names the source, for fetched
  anchors `bootstrapped from https://<host>/test-pki/`. The fetch is restored because it is
  the first step of the flow between the demo server and the test clients in
  `spec/SPEC.md` section 6.1.
- `--timeout` is a time limit for each request as a whole (TCP connect, TLS handshake,
  sending the request and reading the response) instead of a timeout per socket connect,
  read and write, so a server that sends one byte just before each timeout can no longer
  keep the client running until the response size limit. A request that runs past the
  limit fails with an error naming `--timeout`. A failure to set the socket timeout is no
  longer ignored: the socket read or write it was set for is not made, and fails with an
  error that says what failed.
- In `mtc` mode, a certificate that is not an MTC is verified as X.509 by rustls's WebPKI
  verifier against the system root store, as the `x509` mode verifies it: chain, server
  name, validity time and the handshake signature. If that verification fails, the
  connection fails with its error; if the system roots cannot be loaded, such a
  certificate is rejected with an error that says so, while an MTC is not affected. After
  a verified fallback the report prints `-> not an MTC: certificate chain VERIFIED against
  the system root store`. Before, a certificate that was not an MTC was accepted with only
  the handshake signature checked against its own key, so a peer with any self-made
  certificate was accepted and its response printed. `demo` mode rejects a certificate
  that is not an MTC, as before.
- The MTC verification the client takes from `mtc-works` also requires the certificate's
  issuer to be the CA ID as a distinguished name, and a valid signature by the CA cosigner,
  whose ID is the CA ID (draft-ietf-plants-merkle-tree-certs-09 §7.2, §7.3). Anchors whose
  cosigner is not the CA cosigner of the log ID are refused with an error that says so.
  Before, the issuer was not checked, valid signatures by the configured cosigners that
  reached the quorum were enough, and such anchors were accepted.

### Fixed

- The chunked-body decoder checks its arithmetic on the chunk size, and a size larger
  than what remains of the response gives `chunked: truncated chunk`. Before, a chunk size
  such as `ffffffffffffffff` or `fffffffffffffffe` made the client panic on an overflow or
  a slice out of range.
- The validity-time parser accepts a UTCTime only as 12 ASCII digits and a `Z`, and a
  GeneralizedTime only as 14 ASCII digits and a `Z`, and rejects any other field as one
  it cannot parse. Before, a time field holding a multi-byte character made the client
  panic on a slice inside a character, before any signature was checked, and bytes after
  the `Z` were ignored.
- Text from the remote party, the body preview, is escaped before it is printed, and so is
  the `anchors.txt` line quoted in a `bad line` error. Every character outside printable
  ASCII becomes `\u{<hex>}` and the backslash becomes `\\`; the body preview keeps its
  line breaks, LF or CRLF, as line feeds. Before, control characters and terminal escape
  sequences from the server reached the terminal.
- A response with neither `Content-Length` nor chunked transfer coding is complete only
  when the connection ended with a TLS `close_notify`; when it ended without one, the
  fetch fails with `incomplete HTTP response: it has neither Content-Length nor chunked
  transfer coding, and the connection ended without a TLS close_notify`. Before, a
  connection that ended without `close_notify` was taken as the end of the response, so a
  response cut short was accepted as whole.
- The error text of a failed TLS handshake, write or read is escaped like other text from
  the remote party before it is printed, since a rustls error can quote names from the
  peer's certificate. The `hostname mismatch` error quotes the certificate CN as `'<cn>'`,
  or says that no CN could be read, instead of in Rust's debug form, so the CN is escaped
  once. Before, control characters and terminal escape sequences in such an error reached
  the terminal.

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
