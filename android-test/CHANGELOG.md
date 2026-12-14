# Changelog — mtc-android-test

All notable changes to the Android MTC test app (`android-test/`) in `merkle-works` are
documented in this file, newest first.

Author: Roger Jørgensen <rogerj@gmail.com>
Co-Authored-By: Antigravity (agy) <antigravity@google.com>

## [Unreleased]

## [0.2.3] — 2026-12-14

### Changed

- Restored the 3-stage MTC resolution order in `android-test` while preserving all
  draft §7 verification, CN/validity checks, ML-DSA-65 handshake signature checks,
  request deadlines, and English UI:
  1. First attempts to fetch **only** `/test-pki/anchors.txt` and
     `/test-pki/cosigner-pub.der` from the server over HTTPS (or uses cached anchors
     for that server origin) and validates the server's MTC strictly against them if
     present.
  2. If those files are not published on the server, attempts to verify the server's
     certificate as an MTC using the app's bundled/configured trust anchors.
  3. In **Auto** mode, if MTC verification does not succeed (for example against
     `https://www.cloudflare.com/`), automatically falls back to standard X.509
     verification against Android's platform CA trust store.
- Restored the MTC Trust Anchors card (showing cached origin, IDs, key SHA-256,
  **Fetch test-pki / Refresh anchors**, and **Clear**) and the Advanced toggle for
  server `/test-pki/` fetch.
- Bumped Android `versionCode` to `5`, `versionName` to `0.2.3`, and `mtc-android-core`
  to `0.2.3`.

## [0.2.2] — 2026-12-14

### Changed

- A network fetch that verifies a server's MTC verifies it against the trust anchors
  bundled with the app at build time (`test-pki/anchors.txt` and
  `test-pki/cosigner-pub.der`), with the log ID, cosigner ID and quorum overrides applied,
  and no fetch obtains trust anchors from a server: draft-ietf-plants-merkle-tree-certs-09,
  §7.1, has a relying party configured with the CA's ID and with the CA cosigner as a pair
  of cosigner ID and public key, and does not describe a relying party obtaining them from
  the server it authenticates. Before, a server that presented an MTC served
  `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der` itself, over a connection whose
  certificate was not checked, the app verified that server against them and stored them
  per origin, and later fetches used the stored anchors. The certificate probe still
  decides between MTC and X.509 for the Auto mode. The `bootstrapAnchors` JNI function
  stays exported and returns a result that is not `ok`, with an error that says it is
  retired; the request field `allow_test_pki_bootstrap` and the anchors from the app's
  cache are ignored, and a result no longer carries `bootstrappedAnchors`. An inspect-only
  fetch never verifies against trust anchors; before, it verified against the anchors
  stored for the origin when there were any. The button that fetched anchors, the switch
  that allowed the fetch and the card of stored anchors with its clear button are removed
  from the app; a line in their place, and the Trust Anchors detail of a result, say that
  the anchors are bundled with the app at build time. Testing against another CA means
  replacing the files in `test-pki/` and building again.
- The app's user interface is in English: the labels, buttons, mode descriptions, result
  titles and details were in Norwegian. The two strict modes are labelled **MTC only** and
  **X.509 only**.
- Once a server's MTC has verified against the trust anchors, the verifier also checks that
  the subject CN equals the server name (SNI) without regard to ASCII case, and that the
  current time lies between notBefore and notAfter, both inclusive; a certificate that fails
  either check is rejected with an error naming the check and, when the certificate field
  could be read, the values. Before, any certificate from the same log and cosigners was
  accepted for any host, also an expired one, when the peer held its key.
- `timeout_secs` is now a time limit for each request as a whole (the certificate probe and
  the main fetch), from the start of the TCP connect until the response has been read,
  instead of a limit on each socket operation, so a server that sends a byte just before
  each timeout can no longer hold the worker thread without end. A request that runs out
  of time fails with an error that gives the limit; DNS resolution has no limit. The main
  fetch also reads at most 2 MiB of response and fails beyond that, instead of reading
  without a cap until allocation fails.
- The MTC parser and verifier in `rust-core/src/mtc/` reject what the root library crate
  rejects; they were copied from it before it was made stricter, and accepted certificates
  it refuses. A DER length in the long form must be minimal. A trust anchor ID, as a
  cosigner ID in the proof or in hex in the trust anchors, must not end in an octet with
  the continuation bit set, and no subidentifier may start with the octet `0x80`; an
  invalid cosigner ID in the proof is malformed input. Both signature algorithm fields must
  be byte for byte the DER of `id-alg-mtcProof` without parameters, not only an OID that
  decodes to it. A `[0]` version field must hold exactly one INTEGER of one octet with the
  value 1 or 2. The optional TBS fields `issuerUniqueID`, `subjectUniqueID` and
  `extensions` may each appear at most once, and only in that order. The serial number
  must be a minimal, non-negative DER INTEGER of at most 64 bits: `00 01` was accepted,
  and a serial of nine octets lost its top octet. Verification rejects log number 0 and a
  subtree `[start, end)` whose start is not a multiple of the smallest power of two not
  below its size, and fails with "cosigner quorum not met" before it reads the
  certificate when the quorum is 0 or above the number of cosigners, also for trust
  anchors not built by `TrustAnchors::new`.
- The main fetch uses a response only once it is complete, by the rules of the Windows test
  client (`windows-client/`): interim 1xx header blocks are skipped; the header block of
  the final response must end with an empty line; with chunked transfer coding the
  terminating chunk must be present; with `Content-Length` the body must be at least that
  long, and an invalid `Content-Length` is refused; with neither, the connection must have
  ended with a TLS `close_notify`; a 204 or 304 response has no body. An incomplete
  response fails the request with an error that says what is missing, and the main fetch
  returns no body or headers. A read error after the first data is an error, except a
  connection that ends without `close_notify`, which the completeness check judges. The
  status, the headers and the body are then taken from the final response, the body by its
  framing: at most `Content-Length` bytes, or the decoded chunks. Before, a response cut
  short was taken as whole: 400 of 1000 bytes gave an `ok` result, a partial chunk was
  accepted, and a chunked body without its terminating chunk was shown with its raw chunk
  framing.
- `TrustAnchorId::to_oid_dotted` in `rust-core/src/mtc/` gives the exact decimal value of
  every arc, whatever its width, and `TrustAnchorId::from_oid_dotted` accepts an arc of any
  width as long as the binary form stays within 32 bytes, as in the root library crate.
  `TrustAnchors::new` reads the log number from the log ID's last arc at its full width: an
  arc outside 1 to 65535 is no log number, and the log ID is refused with "invalid trust
  anchor ID". Before, only the low 64 bits of an arc were kept: two different IDs could
  give the same dotted text, and with it the same name in the bytes a cosignature is made
  over; a log ID whose last arc is 2^64 + 1 matched log number 1; and a dotted ID with an
  arc of 2^64 or above was refused.
- Verification in `rust-core/src/mtc/` follows draft-ietf-plants-merkle-tree-certs-09 §7.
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
  "no valid cosignature from the CA cosigner" (§7.2 step 12, §7.3); the result's
  `mtcError` gives these texts, as it gives those of the other verification errors. The
  core builds its anchors with `TrustAnchors::new` from the bundled `anchors.txt` and the
  request's overrides. When the bundled `anchors.txt` has no cosigner with the CA ID, a
  fetch that verifies a server's MTC and the offline self-test fail, and when a
  `cosigner_id` or `log_id` override leaves none, a fetch that verifies a server's MTC
  fails, with an error that says the CA cosigner, whose ID is the CA ID of the log ID, must
  be among the cosigners. Before,
  verification compared only the last arc of the log ID with the serial's log number,
  compared the issuer with nothing, and accepted any configured cosigners that reached the
  quorum.

### Fixed

- `decode_hex` accepts only ASCII hex digits and rejects other text as invalid hex: text
  that is not ASCII, such as `log_id = aé1` in `anchors.txt` or in an override field, made
  it panic, which the app showed as an internal panic.
- A fetch result that is not `ok` reports `mtcVerified: false`: a certificate that verified,
  followed by a failed handshake signature or an empty read, gave a failed result titled as
  a verified MTC.
- The TLS handshake signature of the main fetch is checked by rustls's
  `verify_tls13_signature` and `verify_tls12_signature` with the key and the algorithm of
  the certificate's `SubjectPublicKeyInfo`, so a signature is accepted only
  from the kind of key the certificate names and only in a scheme the TLS version allows; a
  failed check gives the rustls error. Before, the Rust core dropped the algorithm of the
  `SubjectPublicKeyInfo`, tried the key bytes with every algorithm the crypto provider maps
  to the scheme (for ECDSA, both curves), and accepted RSA PKCS#1 signatures in TLS 1.3,
  which TLS 1.3 does not allow. An ML-DSA-65 signature (scheme `0x0905`) is verified by
  the app's own code with the `ml-dsa` crate, and every other scheme goes to rustls; the
  ML-DSA-65 signature is accepted only in TLS 1.3 and only when the
  `SubjectPublicKeyInfo` algorithm is ML-DSA-65. The scheme is also recognised as rustls decodes it from the handshake
  (`0x0905`): before, the Rust core compared it with a value that a decoded scheme never
  equalled, so an ML-DSA-65 handshake signature was always rejected.

## [0.2.1] — 2026-12-13

### Changed

- Probed the server's TLS leaf certificate **before** attempting any `/test-pki/`
  trust-anchor bootstrap: non-MTC servers (such as `https://www.cloudflare.com/`) no
  longer fail on missing `/test-pki/anchors.txt`.
- Added **Auto (MTC → X.509 fallback)** as the default mode alongside **Kun MTC**
  (fail-closed) and **Kun X.509**: when a server presents a standard X.509 certificate
  instead of `id-alg-mtcProof`, Auto mode automatically verifies the chain via Android's
  platform CA trust store (`HttpsURLConnection`) and labels the result as X.509 fallback.
- Added a toggle in Advanced to disable `/test-pki/` demo-bootstrap when strict local
  trust anchors only are desired, plus a quick-fill preset for `www.cloudflare.com`.
- Bumped Android `versionCode` to `3`, `versionName` to `0.2.1`, and `mtc-android-core` to
  `0.2.1`.

## [0.2.0] — 2026-12-13

### Changed

- Live MTC verification now bootstraps public trust anchors over HTTPS from the target
  server at first connection using **only** `/test-pki/anchors.txt` and
  `/test-pki/cosigner-pub.der` (rejecting all other paths, non-200 responses, and invalid
  SPKI payloads), builds `TrustAnchors` from those two files, caches them per server origin
  in app-private storage, and verifies the server's MTC strictly against them.
- Added a Trust Anchors status card in the MTC tab showing the bootstrapped origin,
  `log_id`, `cosigner_id`, `quorum`, and cosigner key SHA-256 fingerprint, with buttons to
  re-fetch or clear cached anchors.
- Persisted the last entered URL across app restarts.
- Bumped Android `versionCode` to `2`, `versionName` to `0.2.0`, and `mtc-android-core` to
  `0.2.0`.

## [0.1.0] — 2026-12-13

### Added

- Standalone Android app (`android-test/`) with Jetpack Compose Material 3 UI and a
  mode toggle between **MTC (Merkle)** and **Standard X.509** verification.
- Pure-Rust JNI engine (`android-test/rust-core/`, `libmtc_android.so` for `arm64-v8a`)
  implementing `draft-ietf-plants-merkle-tree-certs-09` verification (`rustls`,
  `rustls-rustcrypto`, `sha2`, `ml-dsa`) with embedded `test-pki/` trust anchors and
  offline sample self-test (`test-pki/mtc.der`).
- Native Android X.509 client (`StandardX509Client`) using `HttpsURLConnection` against
  the platform CA trust store for side-by-side comparison.
- PowerShell helper (`build-native.ps1`) to cross-compile the Rust library with the
  Android NDK.
