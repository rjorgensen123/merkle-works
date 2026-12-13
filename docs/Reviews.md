# Reviews of merkle-works

This page records independent reviews of the crate: who looked, at which version, at what, and
what came of each finding. A review here is a reading of the code and its documents by someone,
or some model, other than the author of the change. It is not an audit by a security firm unless
the entry says so.

## How a review is done

- **One version, named.** A review is of a commit or a released version, and says which. Findings
  are checked against that version's code, not against a description of it.
- **A stated scope.** The whole crate, or a part: the tree and the proofs, the formats, the TLS
  setup, the documents. What was not looked at is said too.
- **The frame is the specification.** `spec/SPEC.md` and `spec/THREAT-MODEL.md` say what the crate
  must do; `docs/API.md` says what it promises. A finding is a place where the code does not hold
  one of them, or where they do not hold up.
- **Read only.** A reviewer reports; changes are made afterwards, each as its own commit.
- **Findings come as [SECURITY.md](../SECURITY.md) asks of a report:** the file and line, what the
  code does there, why that is wrong as a concrete consequence, and how to see it.

## 2026-12-13 — full-crate review of 0.1.3-rc1, fixed in 0.1.4-rc1

- **Reviewer:** internal review (triage of a full read of the crate, the demos, the docs and
  the CI), **scope:** whole repository, frame: `spec/SPEC.md`, `spec/THREAT-MODEL.md`,
  `docs/API.md`. Not an external audit.
- **Findings:** 26, each tracked and closed individually. All fixed in commit `fd4fe85`
  (plus CI follow-ups in `9e7ff99`, demo path fix in `0beebd2`). In brief:
  - Parser strictness: non-minimal DER long-form lengths, invalid base-128 anchor IDs,
    duplicate entry fields, wrong version/SPKI-hash shapes, over-long INTEGERs, a panic in
    `oid_dotted` on empty OIDs, truncation in proof/cosign encoding.
  - Verification (draft-ietf-plants-merkle-tree-certs-09 §7.2): `log_number == 0` and
    subtree-range checks in build/verify, `is_valid_subtree` alignment, uniqueID fields
    carried into the reconstructed entry, cosigner quorum counting only valid signatures
    (`UntrustedCosigner` when none), relying-party duties (validity window, name binding)
    documented and enforced in the demo verifiers.
  - API hygiene: dead error variants removed, `InvalidConfig`/`SigningFailed` added,
    `CosignedSubtree::encode` returns `Result`, `MerkleTree::covering_subtrees` added,
    `ParsedMtc` non-exhaustive.
  - Demos/CI: no panic on a truncated `demo-pki.bin`, TLS 1.2 signature path fixed,
    16 KiB request-header cap, `test-pki/**` in CI paths, `cancel-in-progress` concurrency
    groups on all workflows (GitHub + Gitea).
- **Verification of the fixes:** `cargo fmt --check`, `clippy -D warnings`, all tests and
  doctests, `cargo doc` with `-D warnings`, `cargo deny check` — green; CI green on the
  merge commit.
