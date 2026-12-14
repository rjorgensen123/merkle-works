# Developing merkle-works

How the crate is built: the modules and what each owns, the build forms, the tests and the
gates, and the dependencies. Why the crate exists and the frame it is built in are in
[`spec/`](spec/); the public contract is [`docs/API.md`](docs/API.md).

## Repository layout

```
src/
  lib.rs              crate root: re-exports, VERSION, #![forbid(unsafe_code)]
  anchor.rs           trust anchor IDs: relative OIDs, binary and dotted forms
  cert.rs             standalone MTC certificates: build, parse and verify
  cosign.rs           cosignatures over CosignedSubtree, ML-DSA-65 through krypto
  der.rs              the crate's minimal, strict DER reader and writer (not public)
  entry.rs            issuance-log entries: MTCLogEntry, TBSCertificateLogEntry
  error.rs            MtcError, the crate's one error type
  proof.rs            the MTCProof wire structure
  tree.rs             the Merkle tree over the issuance log's entries, and its proofs
tests/                integration tests; the repository guards hold the docs and files to the code
test-pki/             the public half of the demo PKI: trust anchors, cosigner key, a sample MTC
docs/                 API.md (contract), Usage.md (guide), Home.md, Reviews.md
.github/, .gitea/     the CI workflows, one per segment, the same on both
spec/                 the specification and the threat model (not packaged)
test-httpserver/      its own crate: a demo HTTPS server presenting a standalone MTC, and its client
linux-client/         its own crate: a Linux test client built on this crate
windows-client/       its own crate: a standalone, pure-Rust Windows test client
android-test/         its own project: an Android test app with a Rust core
```

## What each part owns

- **`src/`** is the crate. `#![forbid(unsafe_code)]` at the root; every public item is
  documented (`#![deny(missing_docs)]`); the public surface is mirrored in
  `docs/API.md`, and `tests/docs.rs` fails in both directions when they drift.
- **`tests/`** holds the repository guards: `version.rs` (the changelog has an entry for the
  version built), `repository.rs` (the SPDX line of every source file, the version
  SECURITY.md names, the CI workflows), `docs.rs` (the public surface against
  `docs/API.md`, both ways), `third_party.rs` (`THIRD_PARTY_LICENSES.md` against
  `Cargo.lock`). Behaviour tests join them as the modules land.
- **`spec/`** says why the crate exists and what it does; `docs/API.md` describes the public
  surface. What the crate does is changed when that is wanted, and the change is documented:
  a change that alters what either document says updates that document, and the CHANGELOG,
  in the same change.

## Build forms

- `cargo build` — the library, with the default dependency set.
- `cargo build --all-features` — every feature on; there is no platform-specific API.
- The crate is published on crates.io only (`publish = ["crates-io"]` in `Cargo.toml`), and
  `Cargo.lock` is committed: CI builds with `--locked`.

## Dependencies

- `krypto = "=0.10.0-rc4"` — every cryptographic primitive the crate uses: hashing,
  signatures, AEAD, key agreement, encodings, random bytes. The crate implements no
  primitive of its own.
- `nettls = "=0.12.0-rc3"` — a dev-dependency: the tests use it for TLS; the crate itself
  does not depend on nettls. nettls pins the same krypto release, so the tree holds one krypto.
- Both are exact pins, because a release candidate may still change; krypto's types are part
  of this crate's API. Both come from crates.io as published — no `path`, no `registry` — so
  `deny.toml` refuses any other source.

## Tests and gates

Run all of these before handing a change back:

```sh
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked --all-targets
cargo test --locked --doc
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
cargo deny check
```

The same steps run in CI (`.github/workflows/`, mirrored in `.gitea/workflows/`). CI also
runs `cargo deny check` in each of the four sub-projects, `test-httpserver/`, `linux-client/`,
`windows-client/` and `android-test/rust-core/`, against the nearest `deny.toml`: the root's
for the first two, their own for the other two. The suite needs no network and no live
server: test material is constructed, never captured.
