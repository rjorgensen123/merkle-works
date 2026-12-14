# Changelog — merkle-works

Every notable change to this crate is recorded here, newest first. The crate follows
semantic versioning.

> **Note:** before 1.0 the API can change between minor versions.

## [Unreleased]

### Changed

- `demo-server.sh` also issues a new certificate when the one in `demo-pki.bin` is for
  another host name or is not issued by the CA whose trust anchors are in `test-pki/`. The
  new `check` command of `test-httpserver` tells it. Before, the server stopped with an
  error in that case.

## [0.2.1-rc2] — 2026-12-14

### Notes

- Follows 0.2.1-rc1, which was not published on crates.io. The crate's code is the same as
  in 0.2.1-rc1.

### Changed

- `linux-client`, `windows-client` and `android-test` have the three modes of `spec/SPEC.md`
  section 6.1 again, in order: the trust anchors fetched from the server's `/test-pki/`,
  then the client's own trust anchors, then X.509. `linux-client` is run with the host
  alone, with no mode word, and then follows that order. Their own changelogs have the
  details (`windows-client` 0.5.0, `android-test` 0.2.3).

## [0.2.1-rc1] — 2026-12-14

### Changed

- The crate's keywords on crates.io are `mtc`, `merkle`, `certificate`, `x509` and
  `post-quantum`: `certificate` replaces `tls`. The category `authentication` joins
  `cryptography` and `network-programming`.
- `demo-server.sh` chooses the Rust toolchain itself. It builds with the default `cargo`
  when that is the version `test-httpserver/Cargo.toml` names as `rust-version` or newer,
  and otherwise with that version when rustup has it installed; when neither holds it stops
  before anything is written, with an error that names the version needed. The client line
  it prints uses the same toolchain. Before, the script always ran the default `cargo`, so
  on a machine whose default was older the build stopped unless the toolchain was chosen
  by hand.
- `test-httpserver`: the two trust anchor files the server publishes for the clients,
  `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der`, are there whenever they are
  asked for. The server reads them, and the sample certificate `/test-pki/mtc.der` when
  there is one, before it listens, does not start when one of the two is missing or empty
  (the error names the file), prints at start that it publishes them, and answers every
  request for them from memory. Before, each request read the file from disk, and a file
  that could not be read then was answered with 404.
- `spec/SPEC.md` has a section 6.1 on the flow between the demo server and the test
  clients, which is the owner's design: the server publishes the two trust anchor files,
  and a client first verifies with the files it fetches from the server, then, if that
  fails, verifies the certificate as an ordinary MTC with the trust anchors it has itself,
  and then, if that fails, treats the certificate as X.509. `README.md` and
  `test-httpserver/README.md` describe the published files as files the clients fetch.

## [0.2.0-rc1] — 2026-12-14

### Added

- `TrustAnchorId::to_name_der` returns the trust anchor ID as a PKIX distinguished name: the
  DER of a `Name` with one attribute of type `id-rdna-trustAnchorID` (`1.3.6.1.5.5.7.25.3`)
  whose value is the ID as a RELATIVE-OID (draft-ietf-tls-trust-anchor-ids §4.1). The
  issuer of an MTC, in its log entry and in the certificate, is its log's CA ID in this form
  (draft-ietf-plants-merkle-tree-certs-09 §5.2.1, §6.2).
- `TrustAnchors` holds the relying party's configuration of
  draft-ietf-plants-merkle-tree-certs-09 §7.1, with the new fields `ca_id` (the CA ID),
  `revoked_ranges` (§7.5) and `trusted_subtrees` (§7.4) beside `cosigners` and `quorum`.
- `RevokedRange { first, last }`: a revoked range of serial numbers, both ends included, so a
  range can reach 2^64-1. `TrustedSubtree { log_number, start, end, hash }`: a trusted
  subtree of one of the CA's logs. Both are in `cert` and re-exported at the crate root.
- `TrustAnchors::for_ca(ca_id, cosigners, quorum)` builds the configuration for a CA, with no
  revoked ranges and no trusted subtrees. `TrustAnchors::with_revoked_ranges` and
  `TrustAnchors::with_trusted_subtrees` append to it; they refuse with
  `MtcError::InvalidConfig` a range whose `first` is above its `last`, and a trusted subtree
  with log number 0, with `start` not below `end`, or that is not a valid subtree by
  `is_valid_subtree`.
- `VerifiedMtc` has the new fields `issuer_der`, `validity_der` and `extensions_der`, as in
  `ParsedMtc`, `verified_cosigners` (the configured cosigners whose signatures over the
  subtree were valid; empty when a trusted subtree verified the certificate) and
  `trusted_subtree`.
- `MtcError::Revoked` (the serial number is in a revoked range), `MtcError::IssuerMismatch`
  (the issuer is not the configured CA ID as a distinguished name) and
  `MtcError::CaCosignatureMissing` (no valid signature by the CA cosigner).

### Changed

- `verify_standalone_mtc` makes the checks of draft-ietf-plants-merkle-tree-certs-09 §7.2:
  steps 4, 5, 6, 11 and 12 run in the draft's order, after the certificate is parsed. A
  serial number in one of the configured revoked ranges is `MtcError::Revoked` (step 4). When the log number,
  start and end of the certificate's subtree equal those of a configured trusted subtree,
  an equal subtree hash verifies the certificate without its cosignatures, and an unequal
  one is `MtcError::InvalidProof` (step 11). Before, the configuration had no revoked ranges
  and no trusted subtrees.
- `verify_standalone_mtc` requires the certificate's issuer to be the configured CA ID as a
  distinguished name (`TrustAnchorId::to_name_der`), byte for byte, and builds the log ID
  that the cosignatures cover from the CA ID and the log number of the serial number
  (draft §7.2 step 6, §5.2). A certificate with any other issuer no longer verifies:
  `MtcError::IssuerMismatch`. Before, the issuer was compared with nothing, and the log ID
  was taken from the configuration, of which only the last arc was compared with the log
  number.
- `verify_standalone_mtc` requires a valid signature by the CA cosigner, the configured
  cosigner whose ID is the CA ID (draft §5.4, §7.3), besides the quorum of valid signatures by
  configured cosigners. A certificate without one no longer verifies:
  `MtcError::CaCosignatureMissing`, checked after `MtcError::UntrustedCosigner` and
  `MtcError::QuorumNotMet`, which keep their meaning. Before, valid signatures by any
  configured cosigners that reached the quorum were enough.
- `TrustAnchors`: the field `log_id` is replaced by `ca_id`. `TrustAnchors::new(log_id,
  cosigners, quorum)` takes the CA ID from the log ID, which must be the CA ID, `0` and a log
  number from 1 to 65535, else `MtcError::InvalidAnchor`, and revokes every serial number
  outside that log: below `log_number << 48`, and from `(log_number + 1) << 48` up, except
  for log 65535. A certificate from another log of the CA is `MtcError::Revoked`. Before,
  `new` accepted any log ID, and a certificate from another log was
  `MtcError::InvalidCertificate`. `TrustAnchors::new`, `TrustAnchors::for_ca` and
  `verify_standalone_mtc` refuse a configuration without the CA cosigner among the
  cosigners with `MtcError::InvalidConfig` (draft §5.4, §7.3); before, any cosigners were
  accepted. Before it reads the certificate, `verify_standalone_mtc` also refuses with
  `MtcError::InvalidConfig` a revoked range or a trusted subtree that
  `TrustAnchors::with_revoked_ranges` or `TrustAnchors::with_trusted_subtrees` would refuse,
  since the fields are public and an entry put into them directly is not to be without
  effect. `TrustAnchors` and `VerifiedMtc` are `#[non_exhaustive]`.
- `test-httpserver`: the demo server's settings are read from `test-httpserver/server.conf`
  instead of constants in the source, so that changing them needs no change to the code:
  `hostname` (was `SERVER_NAME`), `address` and `port` (was `BIND_ADDR`) and
  `validity_hours` (was 24 hours in `mtc::issue`). The example file `server.conf.example`
  is kept in git. The server stops when its certificate is for another name than the
  configured one. The script `demo-server.sh` creates the file, issues the demo PKI when
  needed and starts the server. Details are in `test-httpserver/README.md`.
- `test-httpserver`: `rustls` and `tokio-rustls` are built without their `tls12` feature.
  The demo server and client pin TLS 1.3, so TLS 1.2 support was never used.
- `test-httpserver`: a failed `accept` no longer stops the server. The error is logged and
  the next `accept` follows after a pause of 100 ms, so one failure (for example too many
  open files) does not end the server and a lasting one does not spin the accept loop.
- `test-httpserver`: the server handles at most 256 connections at a time, and each
  connection gets 10 seconds in total for the TLS handshake, reading the request and
  sending the response; a connection that runs out of time is closed and logged. Further
  peers wait in the kernel's accept queue until a place is free. Before, every connection
  got its own task without limit and could stay open without end, so peers could hold
  server resources without bound.
- `test-httpserver`: `demo-pki.bin` is written with mode 0600 on unix, because it holds the
  leaf's private key. An existing file is replaced by a new file created with
  that mode and renamed over it, not rewritten in place, so a handle opened on the old file
  while it had a wider mode does not read the new keys.
- `test-httpserver`: the server never replaces `demo-pki.bin`. A load failure ends the
  server with an error that names the file, and the file is left untouched. Before, any
  failure (for example a damaged or unreadable file) replaced the file with a new PKI.
- `test-httpserver`: peer-supplied text in the server's log lines (request path, user
  agent, handshake error) is escaped and cut: every character outside printable ASCII
  becomes `\u{<hex>}`, a backslash becomes `\\`, and the escaped text is cut at 200
  characters with `...[cut]`. A peer can no longer put line breaks or terminal escape
  sequences into the log, or more than 200 escaped characters per field.
- `test-httpserver`: the demo CA follows draft-ietf-plants-merkle-tree-certs-09, and the
  server no longer holds the CA's key. The CA has the CA ID `32473.100` and issues into
  log 1 (`32473.100.0.1`); its CA cosigner has the CA ID as its cosigner ID (§5.4), where it
  was `32473.1`. The CA's key and log are kept in `test-httpserver/ca/`, ignored by git:
  `issue` creates the CA on its first run, and from then on appends one entry per
  certificate to the same log and signs with the same key, so the trust anchors stay the
  same across certificates (§5.2, §5.3.3). Before, each issue made a new cosigner key and a
  log of one entry. A certificate's serial is `(1 << 48) | index` of its entry, its
  cosignature covers the subtree `[index, index + 1)` (§6.2, §6.3), and its issuer, in the
  log entry and in the certificate, is the CA ID as a distinguished name (§5.2.1, §6.2),
  where it was the common name `Test MTC CA`. `demo-pki.bin` no longer holds the CA
  cosigner's private key; a file in the earlier format is refused with an error that says
  how to issue a new one. The server no longer issues: when `demo-pki.bin` does not exist,
  it stops with an error that says to run `./demo-server.sh` or the `issue` command. The
  demo client takes its trust anchors from the public files in `test-pki/` instead of
  `demo-pki.bin`, as a relying party is configured with the CA's ID and its CA cosigner
  (§7.1). `issue` holds an exclusive lock on the log file from before it reads the log until
  the certificate and the public files are written, so two runs cannot append the same
  index, and it flushes the new entry to disk before it writes the certificate. A new CA is
  built complete in `test-httpserver/.ca.tmp` and renamed to `ca/`, so a creation that stops
  halfway leaves no `ca/`; a `.ca.tmp` that exists already is an error that names it. On
  unix, the directory that holds `ca/` is flushed to disk after the rename, so the new CA is
  on disk before its first certificate is written. `issue` writes each file in `test-pki/`
  to a temporary file in that directory and renames it over the file, so a reader never sees
  an empty or partial file. Before it listens, the server verifies its certificate against
  the trust anchors in `test-pki/`, and stops with an error that names `demo-pki.bin` when
  the certificate is not issued by that CA.
- `test-pki/`: the public files are re-issued by the new demo CA: the cosigner ID in
  `anchors.txt` is the CA ID `32473.100`, `cosigner-pub.der` is the new CA cosigner's key,
  and `mtc.der` is the certificate that CA issued last. `tests/testpki.rs` no longer expects
  the sample to be entry 0 of the log: it expects log 1 and the serial `(1 << 48) | index`.
- CI: `cargo deny check` also runs for `test-httpserver`, `linux-client`, `windows-client`
  and `android-test/rust-core`, on changes to their `Cargo.toml`, `Cargo.lock` or
  `deny.toml` and in the weekly run. The root `deny.toml` lets a path dependency without a
  version requirement pass in a crate that is not published, which `test-httpserver` and
  `linux-client` need. `windows-client` and `android-test/rust-core` get their own
  `deny.toml` with the root's rules, except that `rsa` is allowed and RUSTSEC-2024-0436
  (an advisory about `paste`) is ignored, both because they arrive through the
  `rustls-rustcrypto` provider. `windows-client` also allows CDLA-Permissive-2.0 for
  `webpki-roots` only.
- `docs/Reviews.md` is a list of who reviewed the repository, on which date and at which
  version: the program, the model and the version reviewed. The findings and fixes of the
  0.1.3-rc1 review round, which the page also listed, are in this changelog under 0.1.4-rc1.
- The documents and comments no longer state the status of other crates and projects: not
  their maturity, audit state or maintenance, what they can or cannot do, or their plans;
  and they no longer call this crate part of a family with other crates. They describe the
  relation to `nettls` as a purpose: a TLS stack such as `nettls` can take this crate in to
  serve or verify MTCs. The related-work table in `spec/SURVEY-plants-mtc.md` says what
  each project is, and what this crate is and does.
- `docs/API.md` says from which version each part of the public surface applies. Every
  public item in the module sections, and the constants `DRAFT` and `VERSION`, is an entry
  with its own heading. The line `Applies from version X.` under the heading names the
  version since which the item has had the shape shown, and `Applies from the next release;
  not released yet.` says that no release has it; a declaration that got its present shape
  in a later version than its entry ends with a comment that says `from version Y`, or
  `not released yet`.
  `tests/docs.rs` requires the form: in the module sections every code block sits under an
  entry heading with exactly one such line before it, and every version the document names
  has a section in this changelog.

### Fixed

- The published crate no longer holds `android-test/README.md`, `android-test/CHANGELOG.md`,
  `android-test/test-pki/README.md` and `spec/README.md`. The `include` patterns in
  `Cargo.toml` were not tied to the repository root, so `README.md`, `CHANGELOG.md` and
  `test-pki/**` also matched files of those names in sub-directories.

- `parse_mtc` and `verify_standalone_mtc` accept the `signatureAlgorithm` and the
  TBSCertificate `signature` only when each is exactly the DER of `id-alg-mtcProof` with
  parameters omitted, compared byte for byte. Any other well-formed field is
  `MtcError::InvalidCertificate`, as for a different algorithm; a field that is not a
  readable DER element is `MtcError::Malformed`, as before. Before, the OID was decoded to a dotted
  string: an OID in which no octet ends a subidentifier (for example `80`) made the parser
  panic, and an unterminated tail, a non-minimal `0x80` group or a subidentifier wider than
  64 bits was accepted.
- `verify_standalone_mtc` returns `MtcError::InvalidConfig` when `TrustAnchors::quorum` is
  0 or greater than the number of cosigners, the rule `TrustAnchors::new` applies, before
  it reads the certificate. The fields of `TrustAnchors` are public, so a configuration
  built without `new` could carry quorum 0, and a certificate without a valid cosignature
  then verified.
- `parse_mtc` and `verify_standalone_mtc` accept a serialNumber whose DER encoding begins
  with a zero octet because the next octet has its high bit set, at every length up to nine
  content octets. Before, every leading zero octet was rejected as non-minimal and every
  content of more than eight octets as too large, so a certificate that
  `build_standalone_cert` built with a log number from 0x80 to 0xFF or from 0x8000 to
  0xFFFF did not parse. Values of 2^64 and above, negative values and non-minimal
  encodings stay rejected.
- `parse_mtc` and `TbsCertificateLogEntry::decode` accept the optional TBS fields only in
  DER order (`[1]` issuerUniqueID, `[2]` subjectUniqueID, `[3]` extensions), and a present
  `[0]` version only as an INTEGER of one content octet with the value 1 (v2) or 2 (v3).
  Any other order, an empty or non-minimal version INTEGER, and an explicit v1 (0), the
  DEFAULT that DER leaves out, are `MtcError::Malformed`; a repeated field is rejected as
  before, with `MtcError::InvalidCertificate` in `parse_mtc`. Before, both accepted the
  optional fields in any order and any INTEGER as the version, so an encoding that is not
  DER was accepted.
- `TrustAnchorId::from_binary` rejects the octet `0x80` only as the first octet of a
  subidentifier, where it marks a non-minimal encoding, and accepts it later in one. Before,
  it rejected `0x80` at every position, so valid IDs such as `16384` (`81 80 00`) and
  `32768.1` (`82 80 00 01`) were refused by `from_binary` and `from_oid_dotted`, and an
  `MTCProof` carrying such a cosigner ID was rejected as `MtcError::Malformed`.
- `test-httpserver`: the validity-time parser in `derx.rs` accepts a UTCTime only as 12
  ASCII digits and a `Z`, and a GeneralizedTime only as 14 ASCII digits and a `Z`, and
  rejects any other field as one it cannot parse. Before, a time field holding a
  multi-byte character made it panic on a slice inside a character, and bytes after the
  `Z` were ignored.
- `TrustAnchorId::to_oid_dotted` gives the exact decimal value of every arc, whatever its
  width, and `TrustAnchorId::from_oid_dotted` accepts an arc of any width as long as the
  binary form stays within `MAX_TRUST_ANCHOR_ID_BYTES`. `TrustAnchors::new` reads the log
  number from the log ID's last arc at its full width: an arc outside 1 to 65535 is no log
  number, and `new` refuses the log ID with `MtcError::InvalidAnchor`. The crate sets no
  upper bound on an arc, so none is cut. Before, `to_oid_dotted` kept only
  the low 64 bits of an arc, while `from_binary` accepts arcs up to 224 bits wide: two
  different IDs such as `83 81 81 81 81 81 81 81 81 01` and `81 81 81 81 81 81 81 81 81 01`
  gave the same dotted text, and with it the same name in the bytes a cosignature is made
  over; a log ID whose last arc is 2^64 + 1 matched log number 1; and `from_oid_dotted`
  refused an arc of 2^64 or above.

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
- Strictness and correctness fixes from review (draft-ietf-plants-merkle-tree-certs-09):
  - `der`: reject non-minimal long-form DER lengths.
  - `anchor`: `TrustAnchorId::from_binary` rejects a dangling continuation bit and
    `0x80` groups.
  - `entry`: `version` [0] must wrap exactly one INTEGER, duplicate [1]/[2]/[3] fields
    are rejected, and the SPKI hash must be exactly 32 bytes.
  - `cosign`: `CosignedSubtree::encode` returns `Result` and rejects empty or >255-byte
    cosigner names; signing failures map to `MtcError::SigningFailed`.
  - `proof`: inclusion-proof decode uses the minimal fixed length (17 bytes), rejects
    `end <= start`, and maps invalid cosigner IDs to `Malformed`.
  - `cert`: `oid_dotted` no longer panics on an empty OID (base-128 first sub-identifier);
    INTEGERs longer than 8 bytes and non-minimal leading zeros are rejected; `build`
    rejects `log_number == 0` and out-of-subtree indices; `verify` rejects `log_number == 0`
    (draft §7.2 step 5), validates the subtree range via `is_valid_subtree`, carries
    `issuerUniqueID`/`subjectUniqueID` into the reconstructed entry (`ParsedMtc`, now
    `#[non_exhaustive]`), counts only valid cosignatures and returns `UntrustedCosigner`
    when no trusted cosigner signed (draft §7.2 step 12).
  - New errors: `MtcError::InvalidConfig`, `MtcError::SigningFailed`; removed the dead
    `UnsupportedAlgorithm` variant.
- `covering_subtrees(start, end)` returns the (at most two) subtrees covering
  a range; `MerkleTree` implements `Default` again.
- Docs no longer claim `x509-parser` — DER/X.509 parsing is the crate's own strict reader
  (`src/der.rs`); `docs/Usage.md` notes that the relying party must check the validity
  window and name binding (draft §7.2).
- `test-httpserver`: `demo-pki.bin` load no longer panics on a truncated file (missing vs
  truncated cosigner key distinguished); the client verifier now binds the requested DNS
  name to the certificate CN and checks the validity window; TLS 1.2 handshake signatures
  are verified with `verify_tls12_signature`; the server caps request headers at 16 KiB
  (431 + close); the module doc points at `server::BIND_ADDR`.
- CI (`rust.yml`, GitHub + Gitea) now also triggers on changes under `test-pki/**`.
- CI: all six workflows (GitHub + Gitea) now have a `concurrency` group
  (`${{ github.workflow }}-${{ github.ref }}`) with `cancel-in-progress: true`, so a
  new push cancels the previous run of that workflow instead of queueing another
  parallel one.
- `test-httpserver`: all demo file paths (`demo-pki.bin`, `test-pki/`) are anchored to the
  crate's own directory via `CARGO_MANIFEST_DIR`, so the tools work from any working
  directory — e.g. `cargo run --release --manifest-path test-httpserver/Cargo.toml -- server`
  from the repository root (the crate is a library, so plain `cargo run` there has no bin
  target; the README shows the exact command).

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
