# Using merkle-works

This page is the overall guide: what you do, in what order, and what to watch out for. If you
need to look up a specific type or function, **[API](API.md)** is the reference. What the
crate is and is not, is in **[Home](Home.md)**.

## The short picture

merkle-works gives you one thing: **Merkle Tree Certificates (MTC) as a library** — the
`draft-ietf-plants-merkle-tree-certs-09` wire formats (tree proofs, `MTCProof`,
cosignatures) and certificate build/verify, with every primitive from `krypto`. A TLS stack
such as `nettls` can take this crate in to serve or verify MTCs.

Everything the library does, it does on request. It starts no threads, takes no initiative and
logs nothing. The rhythm is yours.

## Step 1 — put it in

```toml
[dependencies]
mtc-works = "0.1.4-rc1"   # the library is imported as `merkle_works`
```

The crate version is available to the application:

```rust
assert!(!merkle_works::VERSION.is_empty());
```

## Step 2 — the log, the tree, the certificate

The issuing side appends `MTCLogEntry` values to an issuance log, builds the Merkle tree, and
assembles a standalone certificate: TBSCertificate + inclusion proof to a subtree + cosignatures
from the CA cosigner and trusted cosigners.

## Step 3 — verification

The verifying side parses the X.509 certificate, extracts the `MTCProof` from `signatureValue`,
evaluates the inclusion proof to the subtree hash, verifies each cosignature against the
trusted cosigner keys (trust anchor IDs), and checks the certificate fields against the log
entry. Any failure is an error, never a partial acceptance.

Note that, per draft §7.2, the relying party (the client) is responsible for checking that
the certificate is within its validity window and that the requested name matches the
certificate's subject/SAN — `verify_standalone_mtc` checks the Merkle/cosignature/log-binding only.

The exact types, functions and errors are in **[API](API.md)**.
