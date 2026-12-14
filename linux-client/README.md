# mtc-linux-client

A Linux test client for **Merkle Tree Certificates (MTC)** implementing
`draft-ietf-plants-merkle-tree-certs-09`, part of
[merkle-works](https://github.com/rjorgensen123/merkle-works).

Unlike `windows-client/` (standalone, pure-Rust, because `krypto` did not build on
Windows at the time), this client is built **on the `mtc-works` crate itself** (path
dependency on the repository root) plus `krypto` — the same engine `nettls` will consume.
It exists to prove the crate works for an external client on Linux.

- **Type:** Rust CLI binary (`mtc-linux-client`), blocking std I/O + rustls (aws-lc-rs)
- **License:** MIT or Apache-2.0, at your choice
- **Implements:** standalone MTC verification through `mtc-works` (`parse_mtc`,
  `verify_standalone_mtc` — serial rule, inclusion proof, cosigner quorum), plus the
  relying-party checks the draft leaves to the caller (draft §7.2): subject-CN name
  binding and the validity window
- **Repository:** [https://github.com/rjorgensen123/merkle-works](https://github.com/rjorgensen123/merkle-works)
- **Changes:** [`CHANGELOG.md`](CHANGELOG.md) (versioned independently of the root crate)

## Modes

```sh
# 1. Our own files: demo anchors (embedded test-pki, --anchors-dir, or bootstrapped
#    from the origin's allowlisted /test-pki/ paths), then a verified TLS connection.
#    The demo certificate is issued for the host name in the server's server.conf,
#    'mtc.test' in its example file:
mtc-linux-client demo 127.0.0.1:18443 --sni mtc.test

# 2. Any internet host: reads the presented certificate. If it is an MTC, shows the
#    proof (subtree range, inclusion proof, cosigners) and verifies cosignatures when
#    the origin publishes anchors (same /test-pki/ allowlist); if not, verifies it as
#    X.509 against the system root store, as mode 3 does (chain, server name, validity
#    time), and shows the X.509 view:
mtc-linux-client mtc www.cloudflare.com

# 3. Plain certificate: HTTPS GET verified against the system root store, chain printed:
mtc-linux-client x509 www.example.com
```

Options: `--sni`, `--path`, `--anchors-dir`, `--timeout` (time limit in seconds for each
request as a whole, from the TCP connect until the response has been read; default 15),
`--insecure-no-name-check`, `--insecure-no-time-check`. See `--help`.

## Trust anchor files

`anchors.txt` (log_id, cosigner_id, quorum) + `cosigner-pub.der` (SPKI wrapping the raw
1952-byte ML-DSA-65 public key), as published by the repository's `test-pki/` and by the
demo server under `/test-pki/`. The bootstrap fetch is restricted to those two paths and
never verifies the peer certificate (it only carries public files); the actual connection
is verified.

## Build and test

```sh
cd linux-client
cargo test --all-targets
cargo run -- demo 127.0.0.1:18443 --sni mtc.test   # against test-httpserver's server, example configuration
```
