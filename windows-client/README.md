# mtc-windows-client

A standalone, pure-Rust Windows test client for **Merkle Tree Certificates (MTC)**
implementing `draft-ietf-plants-merkle-tree-certs-09`, part of
[merkle-works](https://github.com/rjorgensen123/merkle-works).

- **Type:** Rust CLI binary (`mtc-client.exe`)
- **License:** MIT or Apache-2.0, at your choice
- **Implements:** `draft-ietf-plants-merkle-tree-certs-09` standalone MTC parsing,
  RFC 9162 Merkle inclusion proof evaluation, and ML-DSA-65 cosignature verification
- **Crypto & TLS:** Pure Rust (`sha2`, `ml-dsa`, `rustls`, `rustls-rustcrypto`). While
  the Linux library side builds on `krypto` and `nettls`, this client uses pure-Rust
  crates so it builds and runs natively on Windows without POSIX APIs or a C/MSVC
  toolchain
- **Repository:** [https://github.com/rjorgensen123/merkle-works](https://github.com/rjorgensen123/merkle-works)
- **Changes:** [`CHANGELOG.md`](CHANGELOG.md) (versioned independently of the root crate)

## What it verifies

1. **TLS handshake signature:** Extracts `SubjectPublicKeyInfo` directly from the leaf
   certificate and verifies the TLS 1.3/1.2 `CertificateVerify` signature (ECDSA,
   Ed25519, RSA, or ML-DSA-65).
2. **MTC structure (`id-alg-mtcProof`):** Checks OID `1.3.6.1.5.5.7.6.67` in both the
   outer certificate and `TBSCertificate`, enforces the serial rule
   `(log_number << 48) | index`, and decodes `MTCProof` with strict cosigner ordering.
3. **Merkle inclusion proof:** Reconstructs `TBSCertificateLogEntry` and `MTCLogEntry`,
   computes `SHA-256(0x00 || entry)`, and evaluates the RFC 9162 inclusion proof to the
   subtree hash.
4. **Cosignatures and quorum:** Encodes `CosignedSubtree` (`subtree/v1\n\0`, timestamp
   `0`), verifies ML-DSA-65 cosignatures (FIPS 204 / RFC 9881) against trusted cosigner
   keys, and enforces the configured quorum.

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

By default, `mtc-client.exe` bootstraps the server's public trust anchors over HTTPS by
fetching strictly `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der` (nothing else
from `/test-pki/` is requested or accepted), builds `TrustAnchors` from them, and then
opens a verified TLS connection to verify the server's standalone MTC and fetch the
requested path:

```powershell
.\target\release\mtc-client.exe https://mtc.test:18443
```

Override trust anchors locally via `--anchors-dir` or explicit `--log-id`, `--cosigner`,
and `--quorum` flags (dotted OID or hex trust anchor IDs):

```powershell
.\target\release\mtc-client.exe https://mtc.test:18443 --anchors-dir ..\test-pki
.\target\release\mtc-client.exe https://mtc.test:18443 `
  --log-id 32473.100.0.1 `
  --cosigner 32473.1=..\test-pki\cosigner-pub.der `
  --quorum 1
```

Inspect a server's MTC without bootstrapping or verifying cosignatures against trusted
keys:

```powershell
.\target\release\mtc-client.exe https://mtc.test:18443 --inspect
```

Export a server's leaf certificate or verify an offline DER/PEM certificate file (offline
mode loads `../test-pki/` or `--anchors-dir` / CLI flags):

```powershell
.\target\release\mtc-client.exe https://mtc.test:18443 --dump-cert server.der
.\target\release\mtc-client.exe --verify-cert ..\test-pki\mtc.der
```

### CLI options

| Option | Description |
|---|---|
| `<URL\|host:port>` | Target HTTPS server (default port `443`, default path `/`) |
| `--sni <name>` | Override TLS SNI and HTTP `Host` header |
| `--anchors-dir <dir>` | Load `anchors.txt` and cosigner key locally from `<dir>` instead of HTTPS bootstrap |
| `--log-id <oid\|hex>` | Override issuance log trust anchor ID |
| `--cosigner <oid\|hex>=<key>` | Override trusted ML-DSA-65 cosigner(s) (repeatable; raw 1952B, hex, or PEM/DER SPKI) |
| `--quorum <n>` | Override required trusted cosignature count |
| `--inspect` | Parse and evaluate Merkle proof without bootstrapping or enforcing cosignatures |
| `--dump-cert <path>` | Write the server's leaf certificate DER to `<path>` |
| `--verify-cert <path>` | Offline verify or inspect a DER/PEM certificate file |
| `--timeout <secs>` | Socket connect/read/write timeout (default: `10`) |
| `--insecure-skip-tls-sig` | Diagnostic flag to skip TLS `CertificateVerify` check |
| `-V`, `--version` | Print client version and pinned draft revision |
| `-h`, `--help` | Print usage summary |

## Author

**Roger Jørgensen** — rogerj@gmail.com

Design, architecture, and direction.

Code and documentation written by Antigravity (AI) and Mistral Vibe (AI), guided by Roger Jørgensen.

## License

MIT **or** Apache-2.0, at your choice.
See [`../LICENSE-MIT`](../LICENSE-MIT) and [`../LICENSE-APACHE`](../LICENSE-APACHE).
