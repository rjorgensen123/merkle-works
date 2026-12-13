# merkle-works — the Rust building block for Merkle Tree Certificates

A Rust library implementing Merkle Tree Certificates (MTC) — the post-quantum-friendly X.509
form standardized as `draft-ietf-plants-merkle-tree-certs-09` (IETF PLANTS WG) — so a TLS
stack such as `nettls` can serve and verify MTCs, and an application gets tree proofs,
`MTCProof` and cosignatures from crates.io without further ado.

- **Type:** Rust library
- **Repository:** [github.com/rjorgensen123/merkle-works](https://github.com/rjorgensen123/merkle-works)
- **License:** MIT or Apache-2.0, at your choice
- **Implements:** `draft-ietf-plants-merkle-tree-certs-09` (pinned; see `spec/`) — the
  Merkle tree over issuance-log entries, inclusion/consistency proofs, the `MTCProof` wire
  format in the X.509 `signatureValue`, and cosignatures over `CosignedSubtree`
- **Crypto:** built on `krypto` — SHA-256, ML-DSA signatures, randomness, encodings.
  The crate implements no cryptographic primitive of its own
- **Not included:** a TLS stack or HTTP server — `nettls` takes this crate in for MTC. The
  shipped `tests/` (distributed with the crate) hold a demonstration — one simple server +
  one minimal client, all Rust — that anyone can run with `cargo test`
- **Safety:** `#![forbid(unsafe_code)]`
- **Docs:** overview [`docs/Home.md`](docs/Home.md) · guide [`docs/Usage.md`](docs/Usage.md) ·
  contract [`docs/API.md`](docs/API.md) · reviews [`docs/Reviews.md`](docs/Reviews.md) ·
  design in [`spec/`](spec/) · building it [`DEVELOPMENT.md`](DEVELOPMENT.md)
- **Changes:** [`CHANGELOG.md`](CHANGELOG.md)

## References

Specification and ecosystem posts on Merkle Tree Certificates (MTC):

- [draft-ietf-plants-merkle-tree-certs](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/) — the IETF PLANTS WG draft this crate pins (`draft-...-09`)
- Cloudflare: [introducing Merkle Tree Certificates](https://blog.cloudflare.com/bootstrap-mtc/) · [Building a post-quantum CA with MTCs](https://blog.cloudflare.com/pq-ca-with-mtcs/)
- Google/Chrome: [Cultivating a robust and efficient quantum-safe HTTPS](https://blog.google/security/cultivating-a-robust-and-efficient-quantum-safe-https/) · [Keeping HTTPS connections safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) · [Chrome Quantum-resistant Root Program](https://googlechrome.github.io/chromerootprogram/)
- Mozilla/Firefox: [Accelerating Mozilla's post-quantum cryptography transition](https://blog.mozilla.org/en/mozilla/post-quantum-transition/)
- Let's Encrypt: [A Post-Quantum Future for Let's Encrypt](https://letsencrypt.org/2026/06/03/pq-certs.html)
- Apple: [Root Certificate Program](https://www.apple.com/certificateauthority/ca_program.html)

## Status

**0.1.4-rc1 is the current release candidate, not a production release.** This is experimental code — the API and the wire format follow a draft that is still moving.

## Getting started

```toml
[dependencies]
mtc-works = "0.1.4-rc1"   # the library is imported as `merkle_works`
```

```rust
assert!(!merkle_works::VERSION.is_empty());
```

The walkthrough is [`docs/Usage.md`](docs/Usage.md); the complete contract — every type,
every error, every guarantee — is [`docs/API.md`](docs/API.md).

## Test

```sh
cargo test --all-targets
cargo test --doc
```

`cargo test --test loopback` runs the demonstration: a real TLS server on loopback presenting
a standalone MTC built with this crate, and a real client verifying it with
[`verify_standalone_mtc`](docs/API.md) before trusting the connection.
`cargo test --test testpki` verifies the shipped sample MTC in [`test-pki/`](test-pki/) against
the shipped public trust anchors — the same data external test clients fetch from this
repository.

[`test-httpserver/`](test-httpserver/) holds the live demo — a tiny HTTPS server presenting a
standalone MTC plus a minimal verifying client. From the repository root:

```sh
cargo run --release --manifest-path test-httpserver/Cargo.toml -- server   # terminal 1
cargo run --release --manifest-path test-httpserver/Cargo.toml -- client   # terminal 2
```

[`DEVELOPMENT.md`](DEVELOPMENT.md) lists every gate.

## Reviews

Independent reviews, and what came of their findings, are recorded in
[`docs/Reviews.md`](docs/Reviews.md).

## Author

**Roger Jørgensen** — rogerj@gmail.com

Design, architecture and structure; the decisions about what the crate does and deliberately
does not do.

The code and documentation are written by Mistral Vibe and Antigravity (agy), AIs, guided by Roger Jørgensen.

## License

MIT **or** Apache-2.0, at the recipient's choice.
See [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE).

Both permit the same use. They differ on patents, and that is the reason for offering both:
MIT is silent on them, Apache-2.0 grants one explicitly and withdraws it from anyone who sues
over it (§3). Organisations differ on which of the two their own rules already accept.
Offering both means you take the one you are already cleared for, without having to ask.

### Contributions

**Reports are what is wanted here — not patches.** If something behaves differently from what
the documentation says, or a guarantee does not hold, say so and show how to see it. That is
the most useful thing anyone outside can send. The crate is deliberately narrow, with one
canonical way of doing each thing, so a fix has to fit that canon — and it is quicker and safer
for the fix to be made here than for a patch to be reviewed and reshaped into it.

Code is not refused. It is simply not what is being asked for, and it is not prioritised.
**If you do send it, it is accepted only under the same terms as the crate.** By submitting
code for inclusion you license it as MIT **or** Apache-2.0, at the recipient's choice, with no
additional conditions. Code offered on other terms cannot be merged — not as a judgement on it,
but because the choice this crate gives its users only holds if it holds for every line in it.
A single file on other terms breaks that promise for everyone downstream.

[CONTRIBUTING.md](CONTRIBUTING.md) says how to file a report. [SECURITY.md](SECURITY.md) covers
vulnerabilities, which do not go in the issue tracker.
