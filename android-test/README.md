# mtc-android-test

A minimal Android test app for **Merkle Tree Certificates (MTC)** implementing
`draft-ietf-plants-merkle-tree-certs-09`, part of
[merkle-works](https://github.com/rjorgensen123/merkle-works).

It lets you toggle directly between **MTC (Merkle)** and **Standard X.509** verification
for the same URL/file on an Android phone (`arm64-v8a`, Android 8.0+ / API 26+):

- **MTC (Merkle):** Runs the pure-Rust MTC engine (`rustls` + `rustls-rustcrypto` + `sha2` +
  `ml-dsa`) compiled to `libmtc_android.so` via JNI. At first connection to a server, it
  bootstraps public trust anchors over HTTPS from **only**
  `https://<server>:<port>/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der`, caches
  the parsed public anchors per server origin, and then strictly verifies the server's TLS
  handshake signature (including ML-DSA-65 `0x0905`), `id-alg-mtcProof` structure, RFC 9162
  Merkle inclusion proof, and ML-DSA-65 cosignature quorum (with optional UI overrides and
  `--inspect` mode).
- **Standard X.509:** Fetches the same URL using Android's native `HttpsURLConnection` and
  platform CA trust store, showing X.509 certificate details or the exact platform rejection
  when a server presents an MTC.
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
