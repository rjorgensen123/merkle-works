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
mtc-works = "0.2.0-rc1"   # the library is imported as `merkle_works`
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

The verifying side is a relying party, configured as draft §7.1 describes, in a
`TrustAnchors`: the CA ID, the CA cosigner (whose cosigner ID is the CA ID) and any other
trusted cosigners with the quorum of valid signatures it requires, the revoked ranges of
serial numbers, and the trusted subtrees. `TrustAnchors::for_ca` builds one for a CA;
`TrustAnchors::new` builds one from a log ID and revokes the serial numbers of every other log
of that CA.

`verify_standalone_mtc` follows the steps of draft §7.2: it parses the X.509 certificate and
extracts the `MTCProof` from `signatureValue`, refuses a serial number in a revoked range,
requires the issuer to be the CA ID as a distinguished name, rebuilds the log entry from the
certificate's fields and evaluates the inclusion proof to the subtree hash. When the subtree
is a configured trusted subtree, that hash must equal the trusted one, and cosignatures are
not looked at; otherwise the cosignatures over the subtree must include a valid one by the CA
cosigner and reach the quorum. Any failure is an error, never a partial
acceptance.

`verify_standalone_mtc` replaces only the signature verification part of X.509 path
validation (draft §7.2). The checks it leaves to the relying party, such as the validity time
and the name, are listed under `verify_standalone_mtc` in **[API](API.md)**.

The exact types, functions and errors are in **[API](API.md)**.
