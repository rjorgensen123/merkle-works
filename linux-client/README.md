# mtc-linux-client

A Linux test client for **Merkle Tree Certificates (MTC)** implementing
`draft-ietf-plants-merkle-tree-certs-09`, part of
[merkle-works](https://github.com/rjorgensen123/merkle-works).

Unlike `windows-client/` (standalone, pure-Rust), this client is built **on the
`mtc-works` crate itself** (path dependency on the repository root) and on `krypto`, which
the crate builds on. It exists to prove the crate works for an external client on Linux.

- **Type:** Rust CLI binary (`mtc-linux-client`), blocking std I/O + rustls (aws-lc-rs)
- **License:** MIT or Apache-2.0, at your choice
- **Implements:** standalone MTC verification through `mtc-works` (`parse_mtc`,
  `verify_standalone_mtc` — the serial numbers of other logs than the one in `anchors.txt`
  revoked, serial rule, issuer is the CA ID, inclusion proof, the CA cosigner's signature
  and the cosigner quorum), plus the
  relying-party checks the draft leaves to the caller (draft §7.2): subject-CN name
  binding and the validity window
- **Repository:** [https://github.com/rjorgensen123/merkle-works](https://github.com/rjorgensen123/merkle-works)
- **Changes:** [`CHANGELOG.md`](CHANGELOG.md) (versioned independently of the root crate)

## Modes

```sh
# 1. Our own files: the demo trust anchors (see "Trust anchor files"), then a verified
#    TLS connection. The demo certificate is issued for the host name in the server's
#    server.conf, 'mtc.test' in its example file:
mtc-linux-client demo 127.0.0.1:18443 --sni mtc.test

# 2. Any internet host: reads the presented certificate. If it is an MTC, shows the
#    proof (subtree range, inclusion proof, cosigners) and verifies its cosignatures
#    against the same trust anchors; if not, verifies it as X.509 against the system
#    root store, as mode 3 does (chain, server name, validity time), and shows the
#    X.509 view:
mtc-linux-client mtc www.cloudflare.com

# 3. Plain certificate: HTTPS GET verified against the system root store, chain printed:
mtc-linux-client x509 www.example.com
```

Options: `--sni`, `--path`, `--anchors-dir`, `--timeout` (time limit in seconds for each
request as a whole, from the TCP connect until the response has been read; default 15),
`--insecure-no-name-check`, `--insecure-no-time-check`. See `--help`.

## Trust anchor files

`demo` and `mtc` take their trust anchors, `anchors.txt` and `cosigner-pub.der`, from the
first of these that applies. The flow between the demo server and the test clients is in
[`spec/SPEC.md`](../spec/SPEC.md), section 6.1.

- **Given with `--anchors-dir DIR`**: a copy of the server's `test-pki/` directory. Nothing
  is fetched from the server.
- **Fetched from the server**: `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der`, the
  two files the demo server publishes. The fetch is restricted to those two paths and never
  verifies the peer certificate (it only carries public files); the actual connection is
  verified. When both files are fetched, the anchors are built from them, and files that do
  not make valid trust anchors stop the run with an error.
- **Built into the binary**, when a fetch fails: `anchors.txt` and `cosigner-pub.der` from the
  `test-pki/` of the checkout the client was built in. The demo server's first `issue` in a
  checkout creates the demo CA and writes its anchors there, and every later certificate
  comes from the same CA, so a client built from the same checkout as the server, after
  that first `issue`, verifies that server, also when the binary is copied to another
  machine.

The `Trust anchors` line of the output names which: `--anchors-dir DIR`,
`bootstrapped from https://<host>/test-pki/` (the SNI name, with the port when it is not
443) or `embedded test-pki/ copy`.

`anchors.txt` holds log_id, cosigner_id and quorum; `cosigner-pub.der` is the SPKI wrapping
the raw 1952-byte ML-DSA-65 public key. The cosigner must be the CA cosigner, whose ID is the
CA ID: the log ID without its last two arcs. Anchors with another cosigner, fetched or not,
are refused with an error that says so.

## Build and test

```sh
cd linux-client
cargo test --all-targets
cargo run -- demo 127.0.0.1:18443 --sni mtc.test   # against test-httpserver's server, example configuration
```
