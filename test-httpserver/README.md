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
- `server` (rustls, aws-lc-rs provider, TLS 1.3) serves one HTML page on
  `https://127.0.0.1:18443/` using that MTC as its only certificate.
- `client` (rustls with a custom certificate verifier) calls
  `merkle_works::verify_standalone_mtc` on the server certificate, then does one HTTPS GET
  and prints the response.

The server writes its demo PKI (certificate, leaf key, trust anchors) to `demo-pki.bin`;
the client reads the same file, so both sides share one PKI. Delete the file to re-issue.

## Run

**First: set the domain.** In `src/mtc.rs` at the very top, change `SERVER_NAME`
(currently `"mtc.test"`) to your domain, e.g. `"example.com"`. Port is `BIND_ADDR` at the
top of `src/server.rs`. Then:

From the repository root (the crate is not a workspace member, hence `--manifest-path`):

```sh
cargo run --release --manifest-path test-httpserver/Cargo.toml -- server   # terminal 1
cargo run --release --manifest-path test-httpserver/Cargo.toml -- client   # terminal 2
```

or from inside `test-httpserver/`:

```sh
cargo run --release -- server   # terminal 1
cargo run --release -- client   # terminal 2
```

All file paths (`demo-pki.bin`, `../test-pki/`) are anchored to this crate's directory,
so both forms work from any working directory.

The server also publishes the public trust anchors, so clients (Android, Windows, Linux)
can bootstrap without a local copy:

```
GET /test-pki/anchors.txt        # log ID, cosigner ID, quorum
GET /test-pki/cosigner-pub.der    # cosigner ML-DSA-65 public key (SPKI)
GET /test-pki/mtc.der             # sample standalone MTC
```

Expected client output:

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
