# merkle-works — Merkle Tree Certificates in Rust

## What this is

merkle-works is an MTC crate: a Rust implementation of Merkle Tree Certificates, the
post-quantum-friendly form of X.509 certificate described in
`draft-ietf-plants-merkle-tree-certs-09` (IETF PLANTS WG). It is published on crates.io as
`mtc-works`; the library is imported as `merkle_works`.

It is an experiment, and a test tool. Besides the crate, this repository holds what it takes to
try MTC over a real TLS connection, on your own machines:

- **the crate** (`src/`): the Merkle tree over the entries of an issuance log, inclusion and
  consistency proofs (RFC 9162), the `MTCProof` carried in the certificate's `signatureValue`,
  cosignatures (ML-DSA-65) over `CosignedSubtree`, trust anchor IDs, and building and verifying
  standalone certificates;
- **a demo server** ([`test-httpserver/`](test-httpserver/)): a small HTTPS server that presents
  a Merkle Tree Certificate issued by the demo CA with the `issue` command, started with one
  script that runs `issue` when needed;
- **three test clients** that connect to it and verify the certificate: for Linux
  ([`linux-client/`](linux-client/)), Windows ([`windows-client/`](windows-client/)) and Android
  ([`android-test/`](android-test/));
- **a public demo PKI** ([`test-pki/`](test-pki/)): the trust anchors and a sample certificate.

merkle-works is a project of its own. The crate implements no cryptographic primitive itself:
hashing, ML-DSA signatures, randomness and encodings come from `krypto`. `nettls` is the
yardstick the crate is shaped against: it is built so that a TLS stack such as `nettls` can take
it in to handle MTC. The crate itself is not a TLS stack and not an HTTP server, and it has no
`unsafe` code (`#![forbid(unsafe_code)]`).

## Status

**0.2.1-rc2 is the current release candidate, not a production release.** This is experimental code — the API and the wire format follow a draft that is still moving.

The draft is pinned to revision -09 (see [`spec/`](spec/)); the crate follows one revision at a
time. The demo server and the three clients are test tools for trying the crate out, not
products.

## Try it

You need a Linux machine for the server, with a Rust toolchain that meets `rust-version` in
[`Cargo.toml`](Cargo.toml). It does not have to be the default one: when the default is older
and rustup has a new enough version installed, `./demo-server.sh` builds with that one.

### 1. Start the server

```sh
./demo-server.sh
```

The first run creates `test-httpserver/server.conf` from the example file next to it, issues
the demo keys and certificate, and starts the server. Later runs only start the server. With
the example settings the server listens on all IPv4 interfaces on port 18443 and presents a
certificate for the host name `mtc.test`, valid for 24 hours.

To use your own host name:

```sh
./demo-server.sh demo.example.com
```

The settings are in `test-httpserver/server.conf`, not in the code:

| Key | What it sets | In the example file |
|---|---|---|
| `hostname` | the host name the certificate is issued for | `mtc.test` |
| `address` | the IP address the server binds to | `0.0.0.0` (all IPv4 interfaces) |
| `port` | the port the server listens on | `18443` |
| `validity_hours` | how long a newly issued certificate is valid | `24` |

The certificate settings are in the server's configuration file on purpose: the certificate is
issued for this server's own use. A changed `hostname` or `validity_hours` takes effect when a
new certificate is issued: delete `test-httpserver/demo-pki.bin` and run the script again. Do
the same when the certificate has run out. Issuing also rewrites the public files in
`test-pki/`, which the server publishes under `/test-pki/`. The demo CA's key and log are
kept in `test-httpserver/ca/`, outside git; the first `issue` creates them. Every
certificate comes from that CA, so the trust anchors in `test-pki/` stay the same.
[`test-httpserver/README.md`](test-httpserver/README.md) has the details.

### 2. Run a client

Point the client at the server's IP address and give it the certificate's host name, so no
DNS entry is needed. The examples use the example settings and a server at `192.0.2.10`; on the
server's own machine use `127.0.0.1`.

**Linux** ([`linux-client/`](linux-client/README.md)):

```sh
cargo run --release --manifest-path linux-client/Cargo.toml -- demo 192.0.2.10:18443 --sni mtc.test
```

**Windows** ([`windows-client/`](windows-client/README.md)):

```powershell
cargo run --release --manifest-path windows-client/Cargo.toml -- https://192.0.2.10:18443 --sni mtc.test
```

**Android** ([`android-test/`](android-test/README.md)): build and install the app as its README
describes, enter `https://192.0.2.10:18443/` as the URL and, under "Advanced", `mtc.test` as the
SNI / Host override, and fetch.

Each client checks the Merkle Tree Certificate (the inclusion proof and the cosignatures), that
the certificate is for the name you gave, and that it is within its validity time, and then
fetches one page.

The server publishes its public trust anchors, `/test-pki/anchors.txt` and
`/test-pki/cosigner-pub.der`, for the clients to fetch. The flow between the server and the
clients is specified in [`spec/SPEC.md`](spec/SPEC.md), section 6.1: a client first verifies
with the two files it fetches from the server; if that fails it verifies the certificate as an
ordinary MTC with the trust anchors it has itself; if that fails it treats the certificate as
X.509.

### Or build the binaries once and run them directly

Nothing above needs `cargo run` every time. Each program builds to an ordinary binary on its
platform:

```sh
cargo build --release --manifest-path test-httpserver/Cargo.toml   # test-httpserver/target/release/test-httpserver
cargo build --release --manifest-path linux-client/Cargo.toml      # linux-client/target/release/mtc-linux-client
cargo build --release --manifest-path windows-client/Cargo.toml    # windows-client\target\release\mtc-client.exe
```

and is then run like any other program, with the same arguments as above:

```sh
linux-client/target/release/mtc-linux-client demo 192.0.2.10:18443 --sni mtc.test
```

```powershell
windows-client\target\release\mtc-client.exe https://192.0.2.10:18443 --sni mtc.test
```

The two client binaries carry the demo trust anchors inside them and can be copied to another
machine of the same platform. The server binary reads `server.conf`, `demo-pki.bin` and
`test-pki/` from the checkout it was built in, so it is run from there:
`test-httpserver/target/release/test-httpserver server`. On Android the installed app is the
binary.

### 3. Run the crate's own tests

```sh
cargo test --all-targets
cargo test --doc
```

`cargo test --test loopback` runs a TLS server on loopback that presents a standalone MTC built
with this crate, and a client that verifies it with
[`verify_standalone_mtc`](docs/API.md) before it trusts the connection.
`cargo test --test testpki` verifies the sample MTC in [`test-pki/`](test-pki/) against the
public trust anchors next to it. [`DEVELOPMENT.md`](DEVELOPMENT.md) lists every gate.

## Getting started

```toml
[dependencies]
mtc-works = "0.2.1-rc2"   # the library is imported as `merkle_works`
```

```rust
assert!(!merkle_works::VERSION.is_empty());
```

The walkthrough is [`docs/Usage.md`](docs/Usage.md); the complete contract — every type,
every error, every guarantee — is [`docs/API.md`](docs/API.md).

## Where things are

- **Docs:** overview [`docs/Home.md`](docs/Home.md) · guide [`docs/Usage.md`](docs/Usage.md) ·
  contract [`docs/API.md`](docs/API.md) · reviews [`docs/Reviews.md`](docs/Reviews.md)
- **Design:** [`spec/`](spec/) · **Building it:** [`DEVELOPMENT.md`](DEVELOPMENT.md) ·
  **Changes:** [`CHANGELOG.md`](CHANGELOG.md)
- **Repository:** [github.com/rjorgensen123/merkle-works](https://github.com/rjorgensen123/merkle-works)
- **License:** MIT or Apache-2.0, at your choice

## References

Specification and ecosystem posts on Merkle Tree Certificates (MTC):

- [draft-ietf-plants-merkle-tree-certs](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/) — the IETF PLANTS WG draft this crate pins (`draft-...-09`)
- Cloudflare: [introducing Merkle Tree Certificates](https://blog.cloudflare.com/bootstrap-mtc/) · [Building a post-quantum CA with MTCs](https://blog.cloudflare.com/pq-ca-with-mtcs/)
- Google/Chrome: [Cultivating a robust and efficient quantum-safe HTTPS](https://blog.google/security/cultivating-a-robust-and-efficient-quantum-safe-https/) · [Keeping HTTPS connections safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) · [Chrome Quantum-resistant Root Program](https://googlechrome.github.io/chromerootprogram/)
- Mozilla/Firefox: [Accelerating Mozilla's post-quantum cryptography transition](https://blog.mozilla.org/en/mozilla/post-quantum-transition/)
- Let's Encrypt: [A Post-Quantum Future for Let's Encrypt](https://letsencrypt.org/2026/06/03/pq-certs.html)
- Apple: [Root Certificate Program](https://www.apple.com/certificateauthority/ca_program.html)

## Reviews

[`docs/Reviews.md`](docs/Reviews.md) lists who reviewed the repository, on which date and at
which version. What the reviews led to is in [`CHANGELOG.md`](CHANGELOG.md).

## Author

**Roger Jørgensen** — rogerj@gmail.com

Design, architecture and structure; the decisions about what the crate does and deliberately
does not do.

The code and documentation are written by AIs, guided by Roger Jørgensen:

- Mistral Vibe
- Antigravity (agy)
- Claude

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
