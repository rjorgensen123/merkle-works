# Changelog — mtc-android-test

All notable changes to the Android MTC test app (`android-test/`) in `merkle-works` are
documented in this file, newest first.

Author: Roger Jørgensen <rogerj@gmail.com>
Co-Authored-By: Antigravity (agy) <antigravity@google.com>

## [Unreleased]

## [0.2.1] — 2026-12-13

### Changed

- Probed the server's TLS leaf certificate **before** attempting any `/test-pki/`
  trust-anchor bootstrap: non-MTC servers (such as `https://www.cloudflare.com/`) no
  longer fail on missing `/test-pki/anchors.txt`.
- Added **Auto (MTC → X.509 fallback)** as the default mode alongside **Kun MTC**
  (fail-closed) and **Kun X.509**: when a server presents a standard X.509 certificate
  instead of `id-alg-mtcProof`, Auto mode automatically verifies the chain via Android's
  platform CA trust store (`HttpsURLConnection`) and labels the result as X.509 fallback.
- Added a toggle in Advanced to disable `/test-pki/` demo-bootstrap when strict local
  trust anchors only are desired, plus a quick-fill preset for `www.cloudflare.com`.
- Bumped Android `versionCode` to `3`, `versionName` to `0.2.1`, and `mtc-android-core` to
  `0.2.1`.

## [0.2.0] — 2026-12-13

### Changed

- Live MTC verification now bootstraps public trust anchors over HTTPS from the target
  server at first connection using **only** `/test-pki/anchors.txt` and
  `/test-pki/cosigner-pub.der` (rejecting all other paths, non-200 responses, and invalid
  SPKI payloads), builds `TrustAnchors` from those two files, caches them per server origin
  in app-private storage, and verifies the server's MTC strictly against them.
- Added a Trust Anchors status card in the MTC tab showing the bootstrapped origin,
  `log_id`, `cosigner_id`, `quorum`, and cosigner key SHA-256 fingerprint, with buttons to
  re-fetch or clear cached anchors.
- Persisted the last entered URL across app restarts.
- Bumped Android `versionCode` to `2`, `versionName` to `0.2.0`, and `mtc-android-core` to
  `0.2.0`.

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
