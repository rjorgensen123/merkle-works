# mtc-android-test

A minimal Android test app for **Merkle Tree Certificates (MTC)** implementing
`draft-ietf-plants-merkle-tree-certs-09`, part of
[merkle-works](https://github.com/rjorgensen123/merkle-works).

It lets you test **Auto (MTC → X.509 fallback)**, **MTC only**, and **X.509 only**
verification for any URL/file on an Android phone (`arm64-v8a`, Android 8.0+ / API 26+):

- **Auto (server `/test-pki/` → MTC → X.509 fallback):**
  1. Tries fetching **only** `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der` from
     the server over HTTPS (or reuses cached anchors for that origin) and strictly verifies
     the server's MTC against them if published.
  2. If those files are not published on the server, attempts to verify the server's
     certificate as an MTC (`id-alg-mtcProof`) using the bundled `android-test/test-pki/`
     trust anchors.
  3. If MTC verification fails (for example against `https://www.cloudflare.com/`),
     automatically falls back to Android's native `HttpsURLConnection` and system CA trust
     store.
- **MTC only (fail-closed):** Tries server `/test-pki/` anchors first if present, otherwise
  bundled anchors, and requires a valid MTC (`id-alg-mtcProof`, a serial number from the
  configured log, the CA ID as issuer, RFC 9162 Merkle inclusion proof, ML-DSA-65
  cosignature quorum including a valid cosignature from the CA cosigner, whose ID is the CA
  ID, a subject CN equal to the server name without regard to ASCII case, and the current
  time between notBefore and notAfter, both inclusive); rejects standard X.509 servers.
- **X.509 only:** Fetches the URL using Android's native `HttpsURLConnection` and platform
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

Code and documentation co-authored by Antigravity (agy) and Claude, guided by Roger Jørgensen.

## License

MIT **or** Apache-2.0, at your choice.
