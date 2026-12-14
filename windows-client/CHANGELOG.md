# Changelog — mtc-windows-client

All notable changes to the standalone Windows MTC test client (`windows-client/`) in
`merkle-works` are documented in this file, newest first. This crate tracks its own
semantic version independently of the root library crate.

## [Unreleased]

## [0.5.0] — 2026-12-14

### Added

- Three-mode network verification order:
  1. **Mode 1 — Server `/test-pki/` bootstrap (first by default):** fetches strictly
     `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der` over HTTPS (hardcoded
     allowlist, HTTP 200 only, 16 KiB cap, strict SPKI 1952-byte ML-DSA-65 check). When
     both files are present and valid, verifies the server's MTC against those anchors on
     a fresh TLS connection.
  2. **Mode 2 — Configured/built-in MTC:** when `/test-pki/` is not served (or
     `--no-bootstrap`, `--anchors-dir`, or `--log-id`+`--cosigner` is given), verifies an
     `id-alg-mtcProof` certificate against configured or built-in MTC trust anchors.
  3. **Mode 3 — Standard X.509 WebPKI:** when the server presents a standard X.509
     certificate (and `--mtc-only` is not set), verifies it against Mozilla WebPKI roots
     (`webpki-roots`) plus any `--ca-bundle` PEM roots.
- `--no-bootstrap` CLI option to skip Mode 1 and go directly to Mode 2/3, and restored
  `--bootstrap-test-pki` as an explicit opt-in alias for Mode 1.

### Changed

- Includes all prior hardening from `main` (draft §7 CA cosigner, revoked ranges, trusted
  subtrees, MTC server-name and validity checks, full-request `--timeout` deadline,
  complete HTTP response validation, and remote-text escaping).

- The client no longer fetches trust anchors from the server it verifies. A connection uses
  `--log-id` together with `--cosigner`, then `--anchors-dir`, otherwise the anchors built
  into the binary from the `test-pki/` of the checkout it was built in, with `--log-id`,
  `--cosigner` and `--quorum` replacing the matching field of the anchors from
  `--anchors-dir` or the built-in ones, and the `Trust Policy` line names them. A binary
  built without `test-pki/` has no built-in anchors: given no anchor option, it verifies an
  X.509 host as before and refuses a Merkle Tree Certificate with an error that says so and
  how to configure anchors; the report's `MTC VERIFICATION` line gives that reason:
  `FAILED (no trust anchors are configured)`. `--bootstrap-test-pki` is retired: given, the
  client exits with an error that says trust anchors are configured and not fetched from a
  server, and how to configure them. A relying party is configured with its trust anchors
  (draft-ietf-plants-merkle-tree-certs-09 §7.1); anchors fetched from the server being
  verified let that server choose what its own certificate is checked against. Before, when
  no anchors were configured and the server presented a Merkle Tree Certificate with a
  cosigner under `32473.*` (with `--bootstrap-test-pki`, any cosigner), the client fetched
  `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der` from that server over a TLS
  connection that did not verify its certificate, verified the certificate against them on
  a new connection, and reported `demo TOFU bootstrap`; the built-in anchors were used only
  by `--verify-cert`.
- `--timeout` is a time limit for each request as a whole (TCP connect, TLS handshake,
  sending the request and reading the response) instead of a timeout per socket connect,
  read and write, so a server that sends one byte just before each timeout can no longer
  keep the client running until the response size limit. A request that runs past the
  limit fails with an error naming `--timeout`, also when part of the response has
  arrived. A failure to set the socket timeout is no longer ignored: the socket read or
  write it was set for is not made, and fails with an error that says what failed.
- A response to the main request is printed only when it is complete. Interim 1xx header
  blocks at its start are skipped, each of them complete, and a stream that ends after
  them is incomplete. For the final response: its header block ends, a body with
  `Content-Length` has at least that many bytes, a chunked body has its terminating
  chunk, and a body with neither ended with a TLS `close_notify` (a 204 or 304 response
  has no body). Otherwise the client fails with an error that says what is missing and
  prints nothing of the response, so a response cut short by a party in the path is no
  longer printed with exit code 0. A read error after the first data, other than the
  connection ending without `close_notify`, is an error instead of the end of the
  response.
- A Merkle Tree Certificate that verifies against the trust anchors is also checked
  against the connection: its subject commonName must equal the server name (without
  regard to ASCII case) and the current time must lie between `notBefore` and `notAfter`,
  both inclusive. Before, a certificate from the trusted log and cosigners was accepted
  for any host and also after it had expired, if the server held its key. A failing
  check fails the TLS handshake with an error that names the check and, when the
  certificate field could be read, the values.
- The MTC parser and verifier in `src/mtc/` reject what the root library crate rejects;
  they were copied from it before it was made stricter, and accepted certificates it
  refuses. A DER length in the long form must be minimal. A trust anchor ID, as a cosigner
  ID in the proof or in hex in the trust anchors, must not end in an octet with the
  continuation bit set, and no subidentifier may start with the octet `0x80`; an invalid
  cosigner ID in the proof is malformed input. Both signature algorithm fields must be
  byte for byte the DER of `id-alg-mtcProof` without parameters, not only an OID that
  decodes to it. A `[0]` version field must hold exactly one INTEGER of one octet with the
  value 1 or 2. The optional TBS fields `issuerUniqueID`, `subjectUniqueID` and
  `extensions` may each appear at most once, and only in that order. The serial number
  must be a minimal, non-negative DER INTEGER of at most 64 bits: `00 01` was accepted,
  and a serial of nine octets lost its top octet. Verification rejects log number 0 and a
  subtree `[start, end)` whose start is not a multiple of the smallest power of two not
  below its size, and fails with "cosigner quorum not met" before it reads the
  certificate when the quorum is 0 or above the number of cosigners, also for trust
  anchors not built by `TrustAnchors::new`.
- `TrustAnchorId::to_oid_dotted` in `src/mtc/` gives the exact decimal value of every arc,
  whatever its width, and `TrustAnchorId::from_oid_dotted` accepts an arc of any width as
  long as the binary form stays within 32 bytes, as in the root library crate.
  `TrustAnchors::new` reads the log number from the log ID's last arc at its full width: an
  arc outside 1 to 65535 is no log number, and the log ID is refused with "invalid trust
  anchor ID". Before, only the low 64 bits of an arc were kept: two different IDs could
  give the same dotted text, and with it the same name in the bytes a cosignature is made
  over; a log ID whose last arc is 2^64 + 1 matched log number 1; and a dotted ID with an
  arc of 2^64 or above was refused.
- Verification in `src/mtc/` follows draft-ietf-plants-merkle-tree-certs-09 §7.
  `TrustAnchors` holds what §7.1 configures: the CA ID (`ca_id`, in place of `log_id`), the
  cosigners, the quorum, revoked ranges of serial numbers and trusted subtrees.
  `TrustAnchors::new` takes a log ID as before: the CA ID is the log ID without its last
  two arcs, which must be `0` and a log number from 1 to 65535, and every serial number
  outside that log is revoked; `TrustAnchors::for_ca` accepts every log of the CA. Both
  refuse trust anchors in which no cosigner has the CA ID. `with_revoked_ranges` and
  `with_trusted_subtrees` add entries, and refuse a range whose first serial number is
  above its last, and a trusted subtree of log number 0, an empty one or one that is not a
  valid subtree. Since the fields are public, verification checks all of these rules again
  before it reads the certificate; a broken entry fails with "invalid trust
  configuration", a quorum out of range with "cosigner quorum not met". A certificate
  whose serial number is in a revoked range fails with "serial number is in a revoked
  range" (§7.2 step 4). Its issuer must be byte for byte the CA ID as a distinguished name
  (`TrustAnchorId::to_name_der`, §5.2.1, §6.2), else it fails with "certificate issuer is
  not the CA ID"; the log ID in the signed `CosignedSubtree` is built from the CA ID and
  the serial's log number (§7.2 step 6). A subtree that matches a trusted subtree is
  accepted when its hash is equal and refused when it is not, without cosignatures
  (§7.2 step 11). Otherwise a valid cosignature from the CA cosigner, the cosigner whose
  ID is the CA ID (§5.4), is required besides the quorum, else the certificate fails with
  "no valid cosignature from the CA cosigner" (§7.2 step 12, §7.3). The client builds its
  anchors with `TrustAnchors::new` from `anchors.txt` and the options; anchors in which no
  cosigner has the CA ID, as from an `anchors.txt` whose `cosigner_id` is another ID
  (from `--anchors-dir` or built in), after `--cosigner` with another ID alone or after
  `--log-id` of another CA, end the client with an error that says the CA cosigner, whose
  ID is the CA ID of the log ID, must be among the cosigners. Before, verification
  compared only the last arc of the log ID with the serial's log number, compared the
  issuer with nothing, and accepted any configured cosigners that reached the quorum.

### Fixed

- Hex values (`--log-id`, `--cosigner`, key files and `anchors.txt`) are accepted only
  when they consist of ASCII hex digits, after whitespace, `:` and a leading `0x` are
  removed. Text with a character outside ASCII, such as `log_id = aé1`, made the client
  panic and end; it is now handled as invalid hex, as other text that is not hex already
  was.
- Text from the remote party is escaped before it is printed: the HTTP response, the
  issuer, subject and validity of the certificate, the WebPKI verification error in the
  certificate report, the error of a failed TLS handshake or TLS read, and the error
  texts that quote the `Content-Length` value or a chunk size; so are the error texts that
  quote a value from `anchors.txt`. Every character outside printable ASCII becomes
  `\u{<hex>}` and a backslash becomes `\\`; a line break in the response, LF or CRLF, is
  printed as a line feed. Before, a server could send control characters and terminal
  escape sequences straight to the terminal.
- The TLS handshake signature of a certificate that the WebPKI verifier does not check (a
  Merkle Tree Certificate) is checked by rustls's `verify_tls13_signature` and
  `verify_tls12_signature` with the key and the algorithm of the certificate's
  `SubjectPublicKeyInfo`, so a signature is accepted only from the kind of key the
  certificate names and only in a scheme the TLS version allows; a failed check gives the
  rustls error. Before, the client dropped the algorithm of the `SubjectPublicKeyInfo`,
  tried the key bytes with every algorithm the crypto provider maps to the scheme (for
  ECDSA, both curves), and accepted RSA PKCS#1 signatures in TLS 1.3, which TLS 1.3 does
  not allow. An ML-DSA-65 signature (scheme `0x0905`) is verified by the client's own code
  with the `ml-dsa` crate, and every other scheme by rustls; an ML-DSA-65 signature is
  accepted only in TLS 1.3 and only when the `SubjectPublicKeyInfo` algorithm is ML-DSA-65.
  The scheme is also
  recognised as rustls decodes it from the handshake (`0x0905`): before, the client
  compared it with a value that a decoded scheme never equalled, so an ML-DSA-65 handshake
  signature was always rejected.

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
