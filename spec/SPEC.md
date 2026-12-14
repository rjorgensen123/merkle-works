# merkle-works — specification

`merkle-works` is the Rust building block for **Merkle Tree Certificates (MTC)** — the
post-quantum-friendly X.509 form being standardized in the IETF PLANTS working group. A
TLS stack such as `nettls` can take this crate and serve or verify MTCs without knowing
anything about Merkle trees; an application takes it from crates.io and gets a complete,
fail-closed MTC implementation: tree proofs, the `MTCProof` wire format, cosignatures, and
certificate build/verify. The crate is **not** a TLS stack, not an HTTP server, and not a
log operator.

## 1. About this document

**What this document is.** The direction and the frame for the crate: why it exists, what it
is, what it is not, the draft revision it implements, and the API shape. How something is
built — types, function names, file layout, tests — is the developer's to decide and
belongs in `DEVELOPMENT.md`, within the requirements stated here.

**Facts about the draft come from the survey** in this directory and are cited as **MTC §n**
([SURVEY-plants-mtc.md](SURVEY-plants-mtc.md), section n). Where this document leaves a
choice to the developer, it says so in one line and states the requirement the choice must
meet.

**Terms used throughout:**

| Term | Meaning here |
|---|---|
| **MTC** | Merkle Tree Certificate, per the pinned draft revision (§4) |
| **issuance log** | The CA's append-only Merkle-tree log of `MTCLogEntry` values (MTC §3) |
| **checkpoint** | Tree size + tree hash of a log snapshot (MTC §3) |
| **subtree** | A half-open interval [start, end) of the log with its own hash (MTC §4) |
| **inclusion proof** | The hashes proving one entry is in a subtree (MTC §4.3) |
| **cosignature** | A cosigner's signature over a `CosignedSubtree` (MTC §5) |
| **MTCProof** | The structure carried in the X.509 `signatureValue` of an MTC (MTC §6) |
| **standalone certificate** | An MTC with enough cosignatures to be trusted alone (MTC §2) |
| **trust anchor ID** | The binary/OID identifier of a CA, log, or cosigner (MTC §1, §8) |

## 2. Purpose and principle

### 2.1 The problem

Moving web PKI from P-256 to post-quantum signatures makes certificate chains large:
ML-DSA-65 adds ~9.9 kB of signature overhead per chain (MTC §10), and every TLS handshake
carries that chain. MTC inverts the CT process — the CA logs first, cosigners sign the
log's subtrees, and the handshake carries one small inclusion proof plus cosignatures over
a subtree instead of a chain (MTC §2). Chrome's 2026 experiment with Cloudflare measured
~9% faster median handshakes with MTC (MTC §9).

### 2.2 The principle

The Merkle-cert logic belongs in one small crate below the TLS layer, not spread through
the TLS stack. A TLS stack such as `nettls` (and through it, servers and clients) can take
this crate in to serve or verify MTCs; the crate itself stays strictly on the MTC side.
All cryptographic primitives — SHA-256, ML-DSA signatures, randomness, encodings — come from `krypto`; this crate
implements no primitive of its own. X.509/DER parsing is not reinvented either: parsing
is the crate's own minimal strict DER reader (src/der.rs); `rustls-pki-types` supplies only the `CertificateDer` type.

## 3. Scope

The crate does:

- build and evaluate the RFC 9162 Merkle tree over log entries (SHA-256): leaf hashes,
  subtree hashes, inclusion proofs, consistency proofs, two-subtree interval covering
  (MTC §4);
- encode/decode `MTCLogEntry` and `TBSCertificateLogEntry` (MTC §3);
- encode/decode the cosignature input `CosignedSubtree` and compute/verify cosignatures
  over it, with the `oid/1.3.6.1.4.1.…` name encoding (MTC §5);
- encode/decode the `MTCProof` wire structure, including the strict ordering and duplicate
  rules for cosignatures, and embed/extract it in an X.509 `signatureValue` with algorithm
  `id-alg-mtcProof` (MTC §6);
- build a standalone MTC certificate for a log entry (serialNumber =
  `(log_number << 48) | index`, field-equality rules) and verify one, in the steps of the
  draft's §7.2, against the relying party's configuration of the draft's §7.1: the CA ID,
  the CA cosigner and other trusted cosigners with their quorum, revoked ranges of serial
  numbers, and trusted subtrees (MTC §6, §7);
- encode trust anchor IDs in binary and OID dotted-decimal form (MTC §1, §8).

The crate does not:

- run a TLS handshake or an HTTP server (that is `nettls` and the application; the shipped
  `tests/` demonstrate one);
- operate an issuance log, act as CA/cosigner/monitor infrastructure, or speak ACME
  (MTC §9 of the draft covers ACME; out of scope for the library);
- implement landmark-relative certificates in the first release (standalone only; the
  tree and proof machinery is shared, so landmarks are an addition, not a redesign);
- implement a cryptographic primitive (all from `krypto`).

## 4. The pinned draft revision

The crate implements **`draft-ietf-plants-merkle-tree-certs-09` (2026-12-02)** — the
PLANTS WG adoption of the original `draft-davidben-tls-merkle-tree-certs` (MTC §1) — and
says so in the crate root documentation and in a `DRAFT` constant:
`draft-ietf-plants-merkle-tree-certs-09`. When a new revision of the draft appears, it is
evaluated against this spec and the pin is moved deliberately, with a CHANGELOG entry naming
the old and new revision; wire formats of the old revision are not mixed with the new.

## 5. API shape

One crate root, modules by concern, one error type, everything fail-closed:

| Module | Owns |
|---|---|
| `tree` | The Merkle tree over log entries: leaf/subtree hashes, inclusion proof generate/evaluate, consistency proof, interval covering (MTC §4) |
| `entry` | `MTCLogEntry` / `TBSCertificateLogEntry` encode/decode (MTC §3) |
| `cosign` | `CosignedSubtree` encode, cosigner/log name encoding, sign/verify cosignatures via `krypto` (MTC §5) |
| `proof` | `MTCProof` encode/decode with the ordering/duplicate rules (MTC §6) |
| `cert` | Build and parse an MTC X.509 certificate: `id-alg-mtcProof`, serial rule, `signatureValue` embedding, verify against the relying party's configuration (MTC §6–§7) |
| `anchor` | Trust anchor ID binary and OID forms (MTC §1, §8) |
| `error` | `MtcError`: every failure, no panics on input, no partial acceptance |

Rules that bind any implementation:

- `#![forbid(unsafe_code)]`; no panic on untrusted input; unknown or malformed anything is
  an error, never a guess.
- Every parser validates lengths and ordering before accepting (the MTCProof cosigner
  ordering is enforced, MTC §6).
- Verification recomputes everything it can: inclusion proof evaluation to the subtree hash,
  every cosignature of a configured cosigner against that cosigner's key, certificate field
  equality against the log entry. It checks the serial number against the revoked ranges
  and the issuer against the CA ID. For a subtree that is a configured trusted subtree
  the hash must equal the trusted one, and cosignatures are not looked at; for any other
  subtree a valid signature by the CA cosigner is required besides the quorum.
- The public surface is mirrored in `docs/API.md`; `tests/docs.rs` fails in both directions.

## 6. Tests and the demonstration tools

- The tests live in this repository's `tests/` directory, which ships with the crate
  (`tests/**` is in the package `include` list) — that is the test directory we distribute,
  so anyone who downloads the repository (or the crate) can run `cargo test` and see the
  crate work.
- Among them is the demonstration, all Rust: a very simple HTTPS server — TLS via `nettls`,
  one simple page, presenting a standalone MTC it issued from its own in-memory log —
  started in-process, and a really simple client, like a tiny curl, that connects over
  TCP/TLS and verifies the MTC through this crate. Plus the WG test vectors (MTC §10) for the
  tree and proof machinery. No live CA, no external network.
- Larger separate test projects (e.g. browser interop against a running server, MTC §9) live
  in this repository, each its own crate or project: `test-httpserver/`, `linux-client/`,
  `windows-client/` and `android-test/`. The built-in client in `tests/` exists because
  today only Chrome speaks MTC.

### 6.1 The flow between the demo server and the test clients

This flow is the owner's design. It is the architecture of the demonstration, and it is not
changed by a code fix, by a review finding or by a reading of the draft: only the owner
changes it. Code is corrected to follow it.

**The server publishes two files**, its public trust anchors:

- `/test-pki/anchors.txt`: the log ID, the cosigner ID and the quorum;
- `/test-pki/cosigner-pub.der`: the cosigner's public key.

The two files are there whenever a client asks for them. The server reads them before it
listens, does not start without them, and answers every request for them.

**A test client has three modes and tries them in this order:**

1. It fetches the two published files from the server and verifies the server's certificate
   as an MTC with them.
2. If that fails, it verifies the certificate as an ordinary MTC, with the trust anchors the
   client has itself.
3. If that fails, it takes the certificate to be an X.509 certificate and verifies it as one.

The three test clients, `linux-client/`, `windows-client/` and `android-test/`, follow this
flow, and `test-httpserver/` is the server in it.
