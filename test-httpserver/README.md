# test-httpserver

Test tools for the [`merkle-works`](..) crate: a tiny HTTPS server that presents
a standalone Merkle Tree Certificate (MTC) and a minimal client that verifies it with
`merkle-works` — the whole loop, no browser needed.

This crate is not published; it exists to verify that the `merkle-works` crate works over a
real TLS connection.

## What it does

- `mtc.rs` holds a small demo CA, built entirely with `merkle-works` and following
  draft-ietf-plants-merkle-tree-certs-09 (see [The demo CA](#the-demo-ca)). The `issue`
  command has it issue a standalone MTC (an X.509 certificate whose `signatureValue`
  carries the `MTCProof`) for a new P-256 leaf key, the server's TLS key.
- `server` (rustls, aws-lc-rs provider, TLS 1.3) serves one HTML page on the configured
  address and port (`https://127.0.0.1:18443/` with the example file) using the MTC in
  `demo-pki.bin` as its only certificate. It holds no CA key and issues nothing.
- `client` (rustls with a custom certificate verifier) calls
  `merkle_works::verify_standalone_mtc` on the server certificate against the CA's public
  trust anchors in the repository's `test-pki/`, then does one HTTPS GET and prints the
  response.

### The demo CA

The CA has the CA ID `32473.100` and one issuance log, log 1, with the log ID
`32473.100.0.1`. Its CA cosigner has the CA ID as its cosigner ID and an ML-DSA-65 key. Each
certificate it issues is a new entry in log 1, at the next index, counted from 0; the CA
cosigner signs the subtree that holds just that entry, and the certificate has the serial
number `(1 << 48) | index` and the CA ID, as a distinguished name, as its issuer.

Its state is in `ca/` in this crate's directory, which is ignored by git:

- `cosigner-key.der`: the CA cosigner's ML-DSA-65 private key, PKCS#8 DER in the seed form;
  mode 0600 on unix.
- `log-1.bin`: the entries of log 1 in index order, each after its length as a 32-bit
  little-endian number.

The first `issue` creates `ca/` with a new key and an empty log. It builds the new CA
complete in `.ca.tmp` beside `ca/` and renames it to `ca/`, so a creation that stops halfway
leaves no `ca/`; a `.ca.tmp` that exists already is an error that names it. Every later
`issue` uses the same key and appends to the same log; entries already in the log are never
rewritten. So the key and the trust anchors (log ID, cosigner ID, cosigner public key) stay
the same across certificates. When `ca/` exists but a file in it cannot be read or parsed,
`issue` stops with an error that names the file, and leaves the directory as it is. `issue`
locks the log file from before it reads the log until the certificate and the public files
are written, so one `issue` runs at a time, and it flushes the new entry to disk before it
writes the certificate. A log holds at most 2^48-1 entries.

`issue` also writes the public half of the CA into the repository's `test-pki/`: the trust
anchors (`anchors.txt`, `cosigner-pub.der`) and the certificate just issued (`mtc.der`).
Clients are configured with these anchors: `client` reads the log ID, the cosigner ID and
the cosigner public key from `test-pki/`, refuses an `anchors.txt` whose cosigner ID is not
the CA ID of its log ID, and requires the CA cosigner's signature (quorum 1).

### Files

All in this crate's directory unless named otherwise:

- `server.conf`: the settings (see [Configuration](#configuration)); ignored by git.
- `server.conf.example`: the example settings, kept in git.
- `demo-pki.bin`: written by `issue` and read by the server: the certificate, the leaf
  private key and the CA's public trust anchors; mode 0600 on unix, ignored by git. The
  server presents the certificate with the leaf key, and verifies it against the trust
  anchors in `test-pki/`; the anchors in this file are checked when it is read and used for
  nothing else. The demo client does not read it. It does not hold the CA's key. A file in
  the earlier format, which also held the cosigner private key, is refused with an error
  that says to delete it and run `./demo-server.sh`, which issues a new one.
- `ca/`: the CA's state, see above; ignored by git.
- `../test-pki/`: the public half, kept in git.

## Run

From the repository root:

```sh
./demo-server.sh               # host name from server.conf (mtc.test in the example file)
./demo-server.sh example.com   # host name example.com
```

The script first changes to its own directory, so it can be run from any working directory.
When `test-httpserver/server.conf` does not exist, it copies
`test-httpserver/server.conf.example` to it, sets the `hostname` line to the name given, if
any, and issues a new certificate. When a name is given that differs from the one in
`server.conf`, it changes only the value of the first `hostname` line and issues a new
certificate. It also issues a new certificate when `demo-pki.bin` does not exist, or when the
certificate in it is for another host name or is not issued by the CA whose trust anchors are
in `test-pki/` (the `check` command tells), and then starts the server; run again without a
name, it only starts the server. Every certificate is
issued by the same demo CA; the first issue creates it. The script never deletes the CA. If
issuing fails or is interrupted, the script puts `server.conf` back as it was before the
run. Before the server starts, it prints the settings and, for an IPv4 address, a command
line for the Linux client on the same machine. `./demo-server.sh --help` prints the usage.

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

A changed `hostname` or `validity_hours` takes effect when a new certificate is issued:
delete `demo-pki.bin` and run `./demo-server.sh` again, or run the `issue` command. The new
certificate comes from the same CA, so the trust anchors stay the same. The server stops
with an error when the certificate in `demo-pki.bin` is for another name than the
configured one, or when it does not verify against the CA's trust anchors in `test-pki/`,
as a certificate from an earlier CA does.

### By hand

The `issue` command issues a new certificate for the configured host name and validity
hours from the demo CA, and creates the CA when `ca/` does not exist. It appends the
certificate's entry to the CA's log first, then writes the certificate, the leaf key and the
public trust anchors into `demo-pki.bin`, and the public half into the repository's
`test-pki/`. The server does not issue: when `demo-pki.bin` does not exist, it stops with an
error that says to run `./demo-server.sh` or the `issue` command. With `server.conf` and
`demo-pki.bin` in place, from the repository root (the crate is not a workspace member,
hence `--manifest-path`):

```sh
cargo run --release --manifest-path test-httpserver/Cargo.toml -- server   # terminal 1
cargo run --release --manifest-path test-httpserver/Cargo.toml -- client   # terminal 2
```

or from inside `test-httpserver/`:

```sh
cargo run --release -- server   # terminal 1
cargo run --release -- client   # terminal 2
```

All file paths (`server.conf`, `demo-pki.bin`, `ca/`, `../test-pki/`) are anchored to this
crate's directory, so both forms can be run from any working directory.

The server also publishes the public trust anchors, so clients (Android, Windows, Linux) can
fetch them and need no local copy. It reads the two trust anchor files before it listens and
does not start without them, so they are there whenever a client asks. The flow between the
server and the clients is specified in `spec/SPEC.md`, section 6.1.

```
GET /test-pki/anchors.txt        # log ID, cosigner ID, quorum
GET /test-pki/cosigner-pub.der    # cosigner ML-DSA-65 public key (SPKI)
GET /test-pki/mtc.der             # sample standalone MTC
```

Expected client output for the CA's first certificate, index 0 (the name shown is the
configured host name, `mtc.test` with the example file; a later certificate has a higher
index and serial):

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

This code and its documentation were written by Mistral Vibe and Claude, AIs, guided by Roger Jørgensen.
