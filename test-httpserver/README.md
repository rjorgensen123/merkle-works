# test-httpserver

Test tools for the [`merkle-works`](..) crate: a tiny HTTPS server that presents
a standalone Merkle Tree Certificate (MTC) and a minimal client that verifies it with
`merkle-works` — the whole loop, no browser needed.

This crate is not published; it exists to verify that the `merkle-works` crate works over a
real TLS connection.

## What it does

- `mtc.rs` builds a tiny demo PKI entirely with `merkle-works`: an in-memory issuance log
  with one entry, an inclusion proof, one ML-DSA-65 cosignature, and a standalone MTC
  (X.509 certificate whose `signatureValue` carries the `MTCProof`). The server's TLS leaf key
  is P-256.
- `server` (rustls, aws-lc-rs provider, TLS 1.3) serves one HTML page on the configured
  address and port (`https://127.0.0.1:18443/` with the example file) using that MTC as
  its only certificate.
- `client` (rustls with a custom certificate verifier) calls
  `merkle_works::verify_standalone_mtc` on the server certificate, then does one HTTPS GET
  and prints the response.

The server writes its demo PKI (certificate, leaf key, trust anchors) to `demo-pki.bin`;
the client reads the same file, so both sides share one PKI. Delete the file to re-issue.

## Run

From the repository root:

```sh
./demo-server.sh               # host name from server.conf (mtc.test in the example file)
./demo-server.sh example.com   # host name example.com
```

The script first changes to its own directory, so it can be run from any working directory.
When `test-httpserver/server.conf` does not exist, it copies
`test-httpserver/server.conf.example` to it, sets the `hostname` line to the name given, if
any, and issues a new demo PKI. When a name is given that differs from the one in
`server.conf`, it changes only the value of the first `hostname` line and issues a new demo
PKI. It also issues a demo PKI when `demo-pki.bin` does not exist, and then starts the
server; run again without a name, it only starts the server. If issuing fails or is
interrupted, the script puts `server.conf` back as it was before the run. Before the server
starts, it prints the settings and, for an IPv4 address, a command line for the Linux client
on the same machine. `./demo-server.sh --help` prints the usage.

### Configuration

`server.conf` in this crate's directory holds the settings, and is ignored by git. The
example file `server.conf.example` next to it is kept in git. The script creates
`server.conf` from the example file; the file can also be copied by hand
(`cp server.conf.example server.conf` in this directory). The keys, with the values of the
example file:

- `hostname = mtc.test`: the host name the demo certificate is issued for (its subject CN),
  a DNS host name; an IP address is not one.
- `address = 0.0.0.0`: the IP address the server binds to, IPv4 or IPv6. `0.0.0.0` means
  all IPv4 interfaces; an IP address of this machine binds the server to that address only.
- `port = 18443`: the TCP port the server listens on, from 1 to 65535.
- `validity_hours = 24`: for how many hours a newly issued certificate is valid, from 1
  upward. The certificate must end by 2049-12-31T23:59:59Z, the last time its UTCTime
  encoding can hold.

The certificate settings are in the server's configuration file on purpose: the
certificate is issued for this server's own use.

Lines have the form `key = value`; blank lines and lines whose first non-blank character
is `#` are skipped. Each key is required, once. `issue`, `server` and `client` read the
file when they start, and stop with an error that names the file when it is missing or not
valid, and the key when a key is at fault. The client connects to the configured address
and port, or to the loopback address of the same family (`127.0.0.1` or `::1`) when the
address is the unspecified one (`0.0.0.0` or `::`).

A changed `hostname` or `validity_hours` takes effect when a new PKI is issued: delete
`demo-pki.bin` and run `./demo-server.sh` again, or run the `issue` command. The server
stops with an error when the certificate in `demo-pki.bin` is for another name than the
configured one.

### By hand

The `issue` command issues a new demo PKI for the configured host name and validity hours:
the full PKI into `demo-pki.bin`, the public half into the repository's `test-pki/`. The
server issues one itself when `demo-pki.bin` does not exist. With `server.conf` in place,
from the repository root (the crate is not a workspace member, hence `--manifest-path`):

```sh
cargo run --release --manifest-path test-httpserver/Cargo.toml -- server   # terminal 1
cargo run --release --manifest-path test-httpserver/Cargo.toml -- client   # terminal 2
```

or from inside `test-httpserver/`:

```sh
cargo run --release -- server   # terminal 1
cargo run --release -- client   # terminal 2
```

All file paths (`server.conf`, `demo-pki.bin`, `../test-pki/`) are anchored to this crate's
directory, so both forms can be run from any working directory.

The server also publishes the public trust anchors, so clients (Android, Windows, Linux)
can bootstrap without a local copy:

```
GET /test-pki/anchors.txt        # log ID, cosigner ID, quorum
GET /test-pki/cosigner-pub.der    # cosigner ML-DSA-65 public key (SPKI)
GET /test-pki/mtc.der             # sample standalone MTC
```

Expected client output (the name shown is the configured host name, `mtc.test` with the
example file):

```text
MTC verified: serial=281474976710656 log_number=1 index=0 name=mtc.test (cosigner quorum met, in validity window)
TLS handshake done; server certificate is a verified MTC
--- response ---
HTTP/1.1 200 OK ...
```

## References

- [draft-ietf-plants-merkle-tree-certs-09](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/)
- [Bootstrapping Merkle Tree Certificates](https://blog.cloudflare.com/bootstrap-mtc/) (Cloudflare)

## Note

This code and its documentation were written by Mistral Vibe (AI) guided by Roger Jørgensen.
