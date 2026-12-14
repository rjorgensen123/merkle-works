# mtc-windows-client

A standalone, pure-Rust Windows test client for **Merkle Tree Certificates (MTC)**
implementing `draft-ietf-plants-merkle-tree-certs-09`, part of
[merkle-works](https://github.com/rjorgensen123/merkle-works).

- **Type:** Rust CLI binary (`mtc-client.exe`)
- **License:** MIT or Apache-2.0, at your choice
- **Implements:** `draft-ietf-plants-merkle-tree-certs-09` standalone MTC parsing,
  RFC 9162 Merkle inclusion proof evaluation, and ML-DSA-65 cosignature verification
- **Crypto & TLS:** Pure Rust (`sha2`, `ml-dsa`, `rustls`, `rustls-rustcrypto`,
  `webpki-roots`), so the client builds and runs natively on Windows without POSIX APIs or
  a C/MSVC toolchain
- **Repository:** [https://github.com/rjorgensen123/merkle-works](https://github.com/rjorgensen123/merkle-works)
- **Changes:** [`CHANGELOG.md`](CHANGELOG.md) (versioned independently of the root crate)

## What it verifies

The client connects directly and selects verification based on the server's leaf
certificate `signatureAlgorithm`:

- **Merkle Tree Certificate (`id-alg-mtcProof`, OID `1.3.6.1.5.5.7.6.67`):**
  1. Verifies the TLS 1.3/1.2 `CertificateVerify` handshake signature with the key and the
     algorithm of the leaf `SubjectPublicKeyInfo`. ECDSA, Ed25519 and RSA are checked by
     rustls, which also rejects a scheme the TLS version does not allow, such as RSA
     PKCS#1 in TLS 1.3. An ML-DSA-65 signature is verified by the client's own code with
     the `ml-dsa` crate, and accepted only in TLS 1.3 and only when the
     `SubjectPublicKeyInfo` algorithm is ML-DSA-65 (`2.16.840.1.101.3.4.3.18`).
  2. Checks `id-alg-mtcProof` in both outer certificate and `TBSCertificate`, enforces
     the serial rule `(log_number << 48) | index`, and decodes `MTCProof` with strict
     cosigner ordering.
  3. Reconstructs `TBSCertificateLogEntry` and `MTCLogEntry`, evaluates the RFC 9162
     SHA-256 Merkle inclusion proof to the subtree hash, refuses a serial number outside
     the configured log (every other log of the CA is revoked), and requires the issuer
     to be the CA ID as a distinguished name, byte for byte
     (draft-ietf-plants-merkle-tree-certs-09 §7.2 steps 4 to 6). It then verifies
     ML-DSA-65 cosignatures over `CosignedSubtree` (`subtree/v1\n\0`, timestamp `0`), with
     the log ID built from the CA ID and the serial's log number, requires a valid
     cosignature from the CA cosigner, whose ID is the CA ID, and enforces the quorum
     (§7.2 step 12, §7.3).
  4. Checks that the subject commonName equals the server name (the `--sni` value, or
     else the target host), compared without regard to ASCII case.
  5. Checks that the current time lies between `notBefore` and `notAfter`, both
     inclusive. If this check or the one before fails, the TLS handshake fails with an
     error that names the check and, when the certificate field could be read, the values
     compared.
- **Standard X.509 certificate (any other `signatureAlgorithm`):**
  - Verifies the full certificate chain, validity period, hostname/SNI match, and TLS
    handshake signature via `WebPkiServerVerifier` using Mozilla root CAs
    (`webpki-roots`) plus any extra PEM roots supplied with `--ca-bundle`. (Rejected when
    `--mtc-only` is set.)

## Verification modes

By default, a network connection runs three verification modes in order:

1. **Mode 1 — Server `/test-pki/` bootstrap:** Tries fetching strictly
   `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der` from the target server over
   HTTPS (hardcoded allowlist; no other `/test-pki/` paths, redirects, non-200 responses,
   or bodies over 16 KiB are accepted). If both files are present and valid, builds
   `TrustAnchors` from them and verifies the server's standalone MTC on a fresh TLS
   connection.
2. **Mode 2 — Configured/built-in MTC:** If `/test-pki/` is not present on the server (or
   `--no-bootstrap`, `--anchors-dir`, or `--log-id` + `--cosigner` is given), connects
   directly and — when the server presents an `id-alg-mtcProof` certificate — verifies it
   against `--log-id` + `--cosigner`, `--anchors-dir <dir>`, or the built-in `test-pki/`
   anchors compiled into the binary.
3. **Mode 3 — Standard X.509 WebPKI:** When the server presents a standard X.509
   certificate (not `id-alg-mtcProof`) and `--mtc-only` is not set, verifies the full
   certificate chain, validity period, hostname/SNI match, and TLS handshake signature
   via `WebPkiServerVerifier` using Mozilla root CAs (`webpki-roots`) plus any extra PEM
   roots supplied with `--ca-bundle`.

`--log-id`, `--cosigner` and `--quorum` replace the matching field of the anchors from
Mode 1, `--anchors-dir`, or the built-in ones. The CA ID is the log ID without its last
two arcs (`0` and the log number), and the CA cosigner (whose ID equals the CA ID) must
be among the cosigners. `--verify-cert` looks for a `test-pki/` directory near the
working directory and the binary before using the built-in anchors.

## Building on Windows

Requires the `x86_64-pc-windows-gnu` Rust toolchain (bundled linker; no Visual Studio or
C compiler needed):

```powershell
cargo +stable-x86_64-pc-windows-gnu build --release --manifest-path windows-client/Cargo.toml
```

Run tests:

```powershell
cargo +stable-x86_64-pc-windows-gnu test --manifest-path windows-client/Cargo.toml
```

## Usage

Connect to any HTTPS server — standard X.509 sites are verified via WebPKI roots, while
MTC servers are verified against the trust anchors (see [Trust anchors](#trust-anchors)):

```powershell
.\target\release\mtc-client.exe https://www.cloudflare.com
.\target\release\mtc-client.exe https://mtc.test:18443
```

Require an MTC (reject standard X.509) or supply MTC trust anchors manually:

```powershell
.\target\release\mtc-client.exe https://mtc.test:18443 --mtc-only
.\target\release\mtc-client.exe https://mtc.test:18443 --anchors-dir ..\test-pki
.\target\release\mtc-client.exe https://mtc.test:18443 `
  --log-id 32473.100.0.1 `
  --cosigner 32473.100=..\test-pki\cosigner-pub.der `
  --quorum 1
```

Inspect a server's certificate (MTC or standard X.509) without enforcing trust anchors:

```powershell
.\target\release\mtc-client.exe https://mtc.test:18443 --inspect
```

Export a server's leaf certificate or verify an offline DER/PEM MTC file:

```powershell
.\target\release\mtc-client.exe https://mtc.test:18443 --dump-cert server.der
.\target\release\mtc-client.exe --verify-cert ..\test-pki\mtc.der
```

### CLI options

| Option | Description |
|---|---|
| `<URL\|host:port>` | Target HTTPS server (default port `443`, default path `/`) |
| `--sni <name>` | Override TLS SNI and HTTP `Host` header |
| `--anchors-dir <dir>` | Load MTC `anchors.txt` and cosigner key locally from `<dir>` |
| `--ca-bundle <pem>` | Add extra X.509 root CA certificates (PEM) for standard X.509 |
| `--log-id <oid\|hex>` | Override MTC issuance log trust anchor ID |
| `--cosigner <oid\|hex>=<key>` | Override trusted ML-DSA-65 cosigner(s) (repeatable; raw 1952B, hex, or PEM/DER SPKI) |
| `--quorum <n>` | Override required trusted cosignature count |
| `--no-bootstrap` | Skip Mode 1 (`/test-pki/` fetch) and go directly to Mode 2/3 |
| `--bootstrap-test-pki` | Explicitly enable Mode 1 (`/test-pki/` fetch; active by default) |
| `--mtc-only` | Reject standard X.509 certificates (require `id-alg-mtcProof`) |
| `--inspect` | Inspect MTC or standard X.509 without enforcing trust anchors. On a connection it is ignored when `--anchors-dir`, or `--log-id` with `--cosigner`, is given; otherwise it applies and a lone `--log-id`, `--cosigner` or `--quorum` is ignored. With `--verify-cert` it is ignored when any of `--anchors-dir`, `--log-id`, `--cosigner` or `--quorum` is given |
| `--full-body` | Print the full HTTP response body without preview truncation |
| `--dump-cert <path>` | Write the server's leaf certificate DER to `<path>` |
| `--verify-cert <path>` | Offline verify or inspect a DER/PEM MTC file |
| `--timeout <secs>` | Time limit for each request as a whole, from the TCP connect until the response has been read (default: `10`) |
| `--insecure-skip-tls-sig` | Diagnostic flag to skip TLS `CertificateVerify` check |
| `-V`, `--version` | Print client version and pinned draft revision |
| `-h`, `--help` | Print usage summary |

## Author

**Roger Jørgensen** — rogerj@gmail.com

Design, architecture, and direction.

Code and documentation written by Antigravity, Mistral Vibe and Claude, AIs, guided by Roger Jørgensen.

## License

MIT **or** Apache-2.0, at your choice.
See [`../LICENSE-MIT`](../LICENSE-MIT) and [`../LICENSE-APACHE`](../LICENSE-APACHE).
