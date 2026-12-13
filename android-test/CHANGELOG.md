# Changelog — mtc-android-test

All notable changes to the Android MTC test app (`android-test/`) in `merkle-works` are
documented in this file, newest first.

Author: Roger Jørgensen <rogerj@gmail.com>
Co-Authored-By: Antigravity (agy) <antigravity@google.com>

## [Unreleased]

## [0.1.0] — 2026-12-13

### Added

- Standalone Android app (`android-test/`) with Jetpack Compose Material 3 UI and a
  mode toggle between **MTC (Merkle)** and **Standard X.509** verification.
- Pure-Rust JNI engine (`android-test/rust-core/`, `libmtc_android.so` for `arm64-v8a`)
  implementing `draft-ietf-plants-merkle-tree-certs-09` verification (`rustls`,
  `rustls-rustcrypto`, `sha2`, `ml-dsa`) with embedded `test-pki/` trust anchors and
  offline sample self-test (`test-pki/mtc.der`).
- Native Android X.509 client (`StandardX509Client`) using `HttpsURLConnection` against
  the platform CA trust store for side-by-side comparison.
- PowerShell helper (`build-native.ps1`) to cross-compile the Rust library with the
  Android NDK.
