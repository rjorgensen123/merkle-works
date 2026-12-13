# mtc-android-test

A minimal Android test app for **Merkle Tree Certificates (MTC)** implementing
`draft-ietf-plants-merkle-tree-certs-09`, part of
[merkle-works](https://github.com/rjorgensen123/merkle-works).

It lets you test **Auto (MTC → X.509 fallback)**, **MTC-only**, and **Standard X.509**
verification for any URL/file on an Android phone (`arm64-v8a`, Android 8.0+ / API 26+):

- **Auto (MTC → X.509 fallback):** Inspects the server's leaf certificate first. If the
  server presents an MTC (`id-alg-mtcProof`), it verifies the certificate with the pure-Rust
  MTC engine (`rustls` + `rustls-rustcrypto` + `sha2` + `ml-dsa`, bootstrapping public
  anchors strictly from `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der` when demo
  bootstrap is enabled and no local anchors are cached). If the server presents a standard
  X.509 certificate (for example `https://www.cloudflare.com/`), it skips `/test-pki/` and
  automatically falls back to Android's native `HttpsURLConnection` and system CA trust
  store.
- **Kun MTC (fail-closed):** Requires a valid MTC (`id-alg-mtcProof`, RFC 9162 Merkle
  inclusion proof, ML-DSA-65 cosignature quorum, a subject CN equal to the server name
  without regard to ASCII case, and the current time between notBefore and notAfter, both
  inclusive) and rejects standard X.509 servers.
- **Kun X.509:** Fetches the URL using Android's native `HttpsURLConnection` and platform
  CA trust store, showing X.509 certificate details or the exact platform rejection when a
  server presents an MTC.
- **Offline self-test:** Verifies the bundled `test-pki/mtc.der` natively on-device.

## Building

Requires:
- Rust toolchain with `aarch64-linux-android` target
- Android SDK (`ANDROID_HOME`) with platform 35 and NDK 27+
- JDK 17

1. Build the native Rust JNI library (`libmtc_android.so` for `arm64-v8a`):

   ```powershell
   powershell -ExecutionPolicy Bypass -File android-test\build-native.ps1
   ```

2. Build the installable Android APK:

   ```powershell
   cd android-test
   .\gradlew.bat assembleDebug
   ```

   Output APK: `android-test/app/build/outputs/apk/debug/app-debug.apk`

## Author

**Roger Jørgensen** — rogerj@gmail.com

Design, architecture, and direction.

Code and documentation co-authored by Antigravity (agy), guided by Roger Jørgensen.

## License

MIT **or** Apache-2.0, at your choice.
