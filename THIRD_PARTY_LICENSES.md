# Third-party licenses

merkle-works's own code is licensed under MIT OR Apache-2.0, at the recipient's choice; see
[`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE). This file lists what
merkle-works builds on that is not its own, and the license each part declares. Nothing in the
repository itself is third-party code.

The license given for each crate is the one the crate itself declares: the `license` field of its
manifest.

## Rust crates

These are not in the repository: cargo fetches them from crates.io. The list covers every package
in `Cargo.lock` except `merkle-works` itself, with one row per crate name; the versions are in
`Cargo.lock`.

"Used by" says what compiles the crate, on any target platform: `merkle-works` (a build of the
library), `tests and build only` (the dev-dependencies and the build scripts), or `not built` (in
`Cargo.lock`, but no build of merkle-works on x86_64-unknown-linux-gnu compiles it).

| Crate | License | Used by |
|---|---|---|
| aead | MIT OR Apache-2.0 | merkle-works |
| aegis | MIT | merkle-works |
| aes | MIT OR Apache-2.0 | merkle-works |
| aes-gcm | Apache-2.0 OR MIT | merkle-works |
| argon2 | MIT OR Apache-2.0 | merkle-works |
| asn1-rs | MIT OR Apache-2.0 | merkle-works |
| asn1-rs-derive | MIT OR Apache-2.0 | merkle-works |
| asn1-rs-impl | MIT/Apache-2.0 | merkle-works |
| autocfg | Apache-2.0 OR MIT | merkle-works |
| aws-lc-rs | ISC AND (Apache-2.0 OR ISC) | merkle-works |
| aws-lc-sys | ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) | merkle-works |
| base16ct | Apache-2.0 OR MIT | merkle-works |
| base64 | MIT OR Apache-2.0 | merkle-works |
| base64ct | Apache-2.0 OR MIT | merkle-works |
| bit-vec | Apache-2.0 OR MIT | merkle-works |
| blake2 | MIT OR Apache-2.0 | merkle-works |
| block-buffer | MIT OR Apache-2.0 | merkle-works |
| cc | MIT OR Apache-2.0 | merkle-works |
| cfg-if | MIT OR Apache-2.0 | merkle-works |
| chacha20 | MIT OR Apache-2.0 | merkle-works |
| chacha20poly1305 | Apache-2.0 OR MIT | merkle-works |
| cipher | MIT OR Apache-2.0 | merkle-works |
| cmake | MIT OR Apache-2.0 | merkle-works |
| cmov | Apache-2.0 OR MIT | merkle-works |
| const-oid | Apache-2.0 OR MIT | merkle-works |
| cpubits | MIT OR Apache-2.0 | merkle-works |
| cpufeatures | MIT OR Apache-2.0 | merkle-works |
| crypto-bigint | Apache-2.0 OR MIT | merkle-works |
| crypto-common | MIT OR Apache-2.0 | merkle-works |
| ctr | MIT OR Apache-2.0 | merkle-works |
| ctutils | Apache-2.0 OR MIT | merkle-works |
| curve25519-dalek | BSD-3-Clause | merkle-works |
| curve25519-dalek-derive | MIT/Apache-2.0 | merkle-works |
| data-encoding | MIT | merkle-works |
| der | Apache-2.0 OR MIT | merkle-works |
| der-parser | MIT OR Apache-2.0 | merkle-works |
| deranged | MIT OR Apache-2.0 | merkle-works |
| digest | MIT OR Apache-2.0 | merkle-works |
| displaydoc | MIT OR Apache-2.0 | merkle-works |
| dunce | CC0-1.0 OR MIT-0 OR Apache-2.0 | merkle-works |
| ecdsa | Apache-2.0 OR MIT | merkle-works |
| ed25519 | Apache-2.0 OR MIT | merkle-works |
| ed25519-dalek | BSD-3-Clause | merkle-works |
| elliptic-curve | Apache-2.0 OR MIT | merkle-works |
| ff | MIT/Apache-2.0 | merkle-works |
| fiat-crypto | MIT OR Apache-2.0 OR BSD-1-Clause | not built |
| find-msvc-tools | MIT OR Apache-2.0 | merkle-works |
| getrandom | MIT OR Apache-2.0 | merkle-works |
| ghash | Apache-2.0 OR MIT | merkle-works |
| group | MIT/Apache-2.0 | merkle-works |
| hkdf | MIT OR Apache-2.0 | merkle-works |
| hmac | MIT OR Apache-2.0 | merkle-works |
| hybrid-array | MIT OR Apache-2.0 | merkle-works |
| inout | MIT OR Apache-2.0 | merkle-works |
| itoa | MIT OR Apache-2.0 | merkle-works |
| jobserver | MIT OR Apache-2.0 | merkle-works |
| keccak | Apache-2.0 OR MIT | merkle-works |
| kem | Apache-2.0 OR MIT | merkle-works |
| krypto | MIT OR Apache-2.0 | merkle-works |
| lazy_static | MIT OR Apache-2.0 | merkle-works |
| libc | MIT OR Apache-2.0 | merkle-works |
| log | MIT OR Apache-2.0 | merkle-works |
| memchr | Unlicense OR MIT | merkle-works |
| minimal-lexical | MIT/Apache-2.0 | merkle-works |
| ml-dsa | Apache-2.0 OR MIT | merkle-works |
| ml-kem | Apache-2.0 OR MIT | merkle-works |
| module-lattice | Apache-2.0 OR MIT | merkle-works |
| nettls | MIT OR Apache-2.0 | tests and build only |
| nom | MIT | merkle-works |
| num-bigint | MIT OR Apache-2.0 | merkle-works |
| num-conv | MIT OR Apache-2.0 | merkle-works |
| num-integer | MIT OR Apache-2.0 | merkle-works |
| num-traits | MIT OR Apache-2.0 | merkle-works |
| oid-registry | MIT OR Apache-2.0 | merkle-works |
| once_cell | MIT OR Apache-2.0 | merkle-works |
| p256 | Apache-2.0 OR MIT | merkle-works |
| password-hash | MIT OR Apache-2.0 | merkle-works |
| pem | MIT | merkle-works |
| pem-rfc7468 | Apache-2.0 OR MIT | merkle-works |
| phc | Apache-2.0 OR MIT | merkle-works |
| pkcs8 | Apache-2.0 OR MIT | merkle-works |
| pkg-config | MIT OR Apache-2.0 | not built |
| poly1305 | Apache-2.0 OR MIT | merkle-works |
| polyval | Apache-2.0 OR MIT | merkle-works |
| powerfmt | MIT OR Apache-2.0 | merkle-works |
| primefield | Apache-2.0 OR MIT | merkle-works |
| primeorder | Apache-2.0 OR MIT | merkle-works |
| proc-macro2 | MIT OR Apache-2.0 | merkle-works |
| quote | MIT OR Apache-2.0 | merkle-works |
| r-efi | MIT OR Apache-2.0 OR LGPL-2.1-or-later | not built |
| rand_core | MIT OR Apache-2.0 | merkle-works |
| rcgen | MIT OR Apache-2.0 | merkle-works |
| rfc6979 | Apache-2.0 OR MIT | merkle-works |
| ring | Apache-2.0 AND ISC | merkle-works |
| rustc_version | MIT OR Apache-2.0 | merkle-works |
| rusticata-macros | MIT/Apache-2.0 | merkle-works |
| rustls | Apache-2.0 OR ISC OR MIT | merkle-works |
| rustls-pki-types | MIT OR Apache-2.0 | merkle-works |
| rustls-webpki | ISC | merkle-works |
| sec1 | Apache-2.0 OR MIT | merkle-works |
| semver | MIT OR Apache-2.0 | merkle-works |
| serde | MIT OR Apache-2.0 | merkle-works |
| serde_core | MIT OR Apache-2.0 | merkle-works |
| serde_derive | MIT OR Apache-2.0 | merkle-works |
| serde_json | MIT OR Apache-2.0 | merkle-works |
| serdect | Apache-2.0 OR MIT | merkle-works |
| sha2 | MIT OR Apache-2.0 | merkle-works |
| sha3 | MIT OR Apache-2.0 | merkle-works |
| shake | MIT OR Apache-2.0 | merkle-works |
| shlex | MIT OR Apache-2.0 | merkle-works |
| signature | Apache-2.0 OR MIT | merkle-works |
| softaes | MIT | merkle-works |
| spki | Apache-2.0 OR MIT | merkle-works |
| sponge-cursor | MIT OR Apache-2.0 | merkle-works |
| subtle | BSD-3-Clause | merkle-works |
| syn | MIT OR Apache-2.0 | merkle-works |
| synstructure | MIT | merkle-works |
| thiserror | MIT OR Apache-2.0 | merkle-works |
| thiserror-impl | MIT OR Apache-2.0 | merkle-works |
| time | MIT OR Apache-2.0 | merkle-works |
| time-core | MIT OR Apache-2.0 | merkle-works |
| time-macros | MIT OR Apache-2.0 | merkle-works |
| typenum | MIT OR Apache-2.0 | merkle-works |
| unicode-ident | (MIT OR Apache-2.0) AND Unicode-3.0 | merkle-works |
| universal-hash | MIT OR Apache-2.0 | merkle-works |
| untrusted | ISC | merkle-works |
| wasi | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | not built |
| windows-sys | MIT OR Apache-2.0 | not built |
| windows-targets | MIT OR Apache-2.0 | merkle-works |
| windows_aarch64_gnullvm | MIT OR Apache-2.0 | not built |
| windows_aarch64_msvc | MIT OR Apache-2.0 | not built |
| windows_i686_gnu | MIT OR Apache-2.0 | not built |
| windows_i686_gnullvm | MIT OR Apache-2.0 | not built |
| windows_i686_msvc | MIT OR Apache-2.0 | not built |
| windows_x86_64_gnu | MIT OR Apache-2.0 | merkle-works |
| windows_x86_64_gnullvm | MIT OR Apache-2.0 | merkle-works |
| windows_x86_64_msvc | MIT OR Apache-2.0 | merkle-works |
| wnaf | Apache-2.0 OR MIT | merkle-works |
| x-wing | Apache-2.0 OR MIT | merkle-works |
| x25519-dalek | BSD-3-Clause | merkle-works |
| x509-parser | MIT OR Apache-2.0 | merkle-works |
| yasna | MIT OR Apache-2.0 | merkle-works |
| zeroize | Apache-2.0 OR MIT | merkle-works |
| zmij | MIT | merkle-works |
