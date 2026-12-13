# Developing merkle-works

How the crate is built: the modules and what each owns, the build forms, the tests and the
gates, and the dependencies. Why the crate exists and the frame it is built in are in
[`spec/`](spec/); the public contract is [`docs/API.md`](docs/API.md).

## Repository layout

```
src/
  lib.rs              crate root: re-exports, VERSION, #![forbid(unsafe_code)]
tests/                integration tests; the repository guards hold the docs and files to the code
docs/                 API.md (contract), Usage.md (guide), Home.md, Reviews.md
.github/, .gitea/     the CI workflows, one per segment, the same on both
spec/                 the specification and the threat model (not packaged)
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
- **`spec/`** says why the crate exists and what it must do; `docs/API.md` says what it
  promises. A change that contradicts either is a deviation, not a choice.

## Build forms

- `cargo build` — the library, with the default dependency set.
- `cargo build --all-features` — every feature on; there is no platform-specific API.
- The crate is published on crates.io only (`publish = ["crates-io"]` in `Cargo.toml`), and
  `Cargo.lock` is committed: CI builds with `--locked`.

## Dependencies

- `krypto = "=0.10.0-rc4"` — every cryptographic primitive the crate uses: hashing,
  signatures, AEAD, key agreement, encodings, random bytes. The crate implements no
  primitive of its own.
- `nettls = "=0.12.0-rc3"` — the TLS building blocks the HTTPS side is built on. nettls
  pins the same krypto release, so the tree holds one krypto.
- Both are exact pins: their types are part of this crate's API, and a release candidate
  may still change. Both come from crates.io as published — no `path`, no `registry` — so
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

The same steps run in CI (`.github/workflows/`, mirrored in `.gitea/workflows/`). The suite
needs no network and no live server: test material is constructed, never captured.
