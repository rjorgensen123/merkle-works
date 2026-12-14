# Survey — Merkle Tree Certificates: the draft and the deployment

Facts about Merkle Tree Certificates (MTC) that `merkle-works` builds on, cited from here as
**MTC §n**. Sources, and how strong they are, are in §10. This document changes when the
draft it describes changes; the revision it describes is named in §1.

## 1. Document identity and revision

- The design started as an individual draft, `draft-davidben-tls-merkle-tree-certs`
  (latest individual revision `-10`) by D. Benjamin (Google).
- It is now adopted by the IETF **PLANTS** working group ("PKI, Logs, And Tree Signatures")
  and tracked as **`draft-ietf-plants-merkle-tree-certs-09`**, dated **2 December 2026**,
  expiring 5 June 2027, intended status Standards Track. The WG draft is the live one;
  the individual draft is superseded by it.
- It depends on `draft-ietf-tls-trust-anchor-ids` for trust anchor IDs (binary form and
  OID dotted-decimal form, §4 of that draft).
- `merkle-works` pins **`draft-ietf-plants-merkle-tree-certs-09` (2026-12-02)** as the
  revision it implements (see SPEC.md §4); each new revision of the draft is evaluated and
  the pin moved deliberately.

## 2. Issuance architecture (draft §3)

- Roles: **CA** (operates issuance logs), **cosigners** (validate the log, cosign
  checkpoints/subtrees), **monitors** (watch the logs), **mirrors**, the **authenticating
  party** (server wanting a cert), the **relying party** (client).
- Flow: the CA logs a `TBSCertificateLogEntry` into an append-only **issuance log**, signs
  a **checkpoint** (tree size + tree hash) and **subtrees**; cosigners cosign those; a
  certificate handed to the server = the TBSCertificate + an **inclusion proof** to a
  subtree + **cosignatures** on that subtree.
- Two certificate forms: **standalone** (enough cosignatures to be trusted on its own) and
  **landmark-relative** (smaller, inclusion proof to a predistributed landmark subtree;
  no cosignatures needed).

## 3. Issuance logs and checkpoints (draft §5.2, §5.2.1)

- A CA runs logs numbered 1..65535; log ID = CA ID + `.0.` + log number (as a trust anchor
  ID). Only the current log is appended to.
- Entries: at most 2^48-1 per log, index from 0. Entry = `MTCLogEntry` (TLS presentation
  language): extensions TLV list (ascending, unique types), type (`null_entry` /
  `tbs_cert_entry`); `tbs_cert_entry_data` = contents octets of the DER
  `TBSCertificateLogEntry` (version, issuer, validity, subject, subjectPublicKeyAlgorithm,
  subjectPublicKeyInfoHash, uniqueIDs, extensions) — deliberately small, it does not scale
  with public-key or signature size.
- A **checkpoint** = tree size + Merkle tree hash of entries [0, tree_size).

## 4. The Merkle tree (draft §4; tree per RFC 9162)

- Tree over log entries per **RFC 9162**: leaf hash = HASH(0x00 ‖ entry), node =
  HASH(0x01 ‖ left ‖ right). **SHA-256 is RECOMMENDED** (§5.2).
- **Subtrees** [start, end) with subtree inclusion proofs (§4.3, evaluation = RFC 9162
  §2.1.3.2 with leaf_index = index − start, tree_size = end − start), consistency proofs
  (§4.4), and covering arbitrary intervals with two subtrees (§4.5).

## 5. Cosigners and the cosignature format (draft §5.3, §5.3.1)

- A cosigner has a public key and a **cosigner ID** (a trust anchor ID, which pins the key
  and algorithm). Cosigner keys are for this purpose only (§12.8, domain separation).
- A **cosignature** signs a `CosignedSubtree` (TLS presentation language):
  `label = "subtree/v1\n\0"` (12 bytes), `cosigner_name`, `timestamp` (uint64; **zero** when
  used inside an MTCProof), `log_origin`, `start`, `end`, `subtree_hash`.
  `cosigner_name`/`log_origin` = ASCII `oid/1.3.6.1.4.1.` + the trust anchor ID in dotted
  decimal.
- The format is algorithm-agnostic; it is shaped to be compatible with the ML-DSA-44
  construction of TLOG-COSIGNATURE, but other algorithms and tree hashes are allowed.
- The CA itself has a **CA cosigner** role (§5.4) that authenticates the log.

## 6. Certificate format on the wire (draft §6.2, §6.3)

- An MTC is a normal X.509 Certificate whose TBSCertificate's `signature` and the
  Certificate's `signatureAlgorithm` both name **`id-alg-mtcProof`**
  (`{ iso(1) identified-organization(3) dod(6) internet(1) security(5) mechanisms(5)
  pkix(7) algorithms(6) 67 }`, parameters omitted).
- The `signatureValue` BIT STRING carries an **MTCProof** (TLS presentation language, no
  additional ASN.1 wrapping; MSB of first octet first):

  ```
  struct {
      MTCLogEntryExtension extensions<0..2^16-1>;
      uint48 start;
      uint48 end;
      opaque inclusion_proof<0..2^16-1>;
      Cosignature signatures<0..2^24-1>;   // { TrustAnchorID cosigner_id; opaque signature<0..2^16-1>; }
  } MTCProof;
  ```

  `signatures` MUST have unique `cosigner_id`s, ordered (shorter first, then
  lexicographic); a parser MUST reject duplicates or wrong order. GREASE cosignatures are
  allowed. The timestamp in those cosignatures is zero.
- `serialNumber` = `(log_number << 48) | index`.
- TBSCertificate fields (issuer, validity, subject, uniqueIDs, extensions) MUST equal the
  log entry's; `subjectPublicKeyInfo` algorithm MUST match the entry's
  `subjectPublicKeyAlgorithm` and its hash MUST match `subjectPublicKeyInfoHash`.

## 7. Relying-party verification (draft §7)

- Relying parties are configured with **trusted cosigners** (§7.3) and their quorum
  requirements; verification of a certificate = verify each cosignature over the subtree
  (§7.2), evaluate the inclusion proof to the subtree hash, and check the certificate
  fields against the log entry.
- **Trusted subtrees / landmarks** (§7.4, §6.4): the relying party keeps predistributed
  landmark subtrees, validated against a reference checkpoint with cosignatures plus
  consistency proofs; landmark-relative certificates are checked against those.

## 8. TLS integration (draft §8)

- MTCs are carried in the TLS 1.3 `Certificate` message as ordinary X.509 certificates (the
  MTCProof is inside `signatureValue`), so the TLS stack itself needs no new certificate
  parsing — only trust decisions.
- Signalling uses the **`trust_anchors` extension** of `draft-ietf-tls-trust-anchor-ids`:
  standalone cert trust anchor ID = the CA ID; landmark-relative = `{caID, landmarks(1),
  log_number, landmark}`. MTC CAs SHOULD NOT be put in the `certificate_authorities`
  extension.

## 9. Deployment status (as of 2026-12-13)

- **Chrome is the only browser client implementing MTC today.** In 2026 Chrome (Beta 146)
  and Cloudflare ran a large experiment: billions of MTCs served to 50% of Chrome Beta
  users on selected Cloudflare domains; reported ~9% faster median TLS handshake; wound down
  August 2026, with broader rollout planned from early 2027 and a quantum-resistant
  Chrome root store targeted for early 2027. Cloudflare is building a public CA for MTC
  issuance.
- Because only Chrome speaks MTC today, anything else that must connect (our own test
  tooling) needs its own minimal MTC client.

## 10. Related work and overlap (as of 2026-12-13)

Existing implementations, and how merkle-works differs from each:

| Project | What it is | Overlap with us | Difference |
|---|---|---|---|
| PLANTS WG repo (github.com/ietf-plants-wg/merkle-tree-certs) | Go reference implementation; test vectors in draft appendix C and `demo/` | Test vectors we reuse for our tests | This crate is Rust, and its tests use the same vectors |
| `mtcs` (canokeys, crates.io, v0.3.1) | Rust: parse/verify/generate MTC, draft plants-07 | Verification role | This crate is built on `krypto`, pinned to plants-09, and has an issuance side for its test CA |
| `mtc-core` (atoranzo, GitHub) | Rust CA core: issuance log, subtree proofs, ML-DSA cosignatures, verifier; plants-06 | Issuance + verification | This crate is built on `krypto` and pinned to plants-09 |
| `synta-mtc` (crates.io, v0.5.x) | Rust, in the synta ecosystem: disk-backed tree storage, ASN.1 types, validation | Tree/storage | This crate is built on `krypto`, pinned to plants-09, and covers cosignatures and the `MTCProof` |
| rustls/webpki upstream | trust_anchors extension (draft-ietf-tls-trust-anchor-ids-06) in rustls client+server (PR #3376); MTC verification in webpki (PR #547); tracked in rustls issue #3079; example custom `ServerCertVerifier` in arkavo-org/certificate-authority | Client-side MTC verification | This crate is the self-contained MTC building block on `krypto`, pinned to plants-09, which a TLS stack such as `nettls` can take in to serve or verify MTCs |
| `krypto`, `nettls` | Rust: `krypto` supplies this crate's cryptographic primitives; `nettls` is a TLS stack, which this crate's tests use | A TLS stack such as `nettls` can take this crate in to serve or verify MTCs | This crate holds the MTC logic, below the TLS layer, on `krypto` |

Conclusion: not wasted work, provided the crate stays what it is scoped as in SPEC.md — the
MTC building block on `krypto` that a TLS stack such as `nettls` can take in to serve or
verify MTCs, pinned to the current WG revision, with an issuance side for our own test CA,
and with tests that include the WG test vectors.

## 11. Sources

| Fact | Source |
|---|---|
| Draft identity, revision, WG | datatracker.ietf.org/doc/draft-davidben-tls-merkle-tree-certs/ and /doc/draft-ietf-plants-merkle-tree-certs/ |
| Mechanism, wire formats (§2–§8 above) | draft-ietf-plants-merkle-tree-certs-09 text, www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-09.txt |
| Tree definition | RFC 9162 (cited by the draft) |
| Chrome/Cloudflare experiment | blog.cloudflare.com/bootstrap-mtc/ and blog.cloudflare.com/pq-ca-with-mtcs/ |
| PQ sizes (ML-DSA-44 2,420-byte sigs; ML-DSA-65 3,309-byte sigs; chain overhead 7,260/9,927 bytes) | draft §1 |
