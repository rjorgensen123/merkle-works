// SPDX-License-Identifier: MIT OR Apache-2.0
//! Detect whether the sibling `../test-pki/` public demo anchors exist at build time so the
//! binary can carry them as its built-in trust anchors when built inside a repository
//! checkout that has them.

use std::path::Path;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_embedded_test_pki)");
    let anchors = Path::new("../test-pki/anchors.txt");
    let pubkey = Path::new("../test-pki/cosigner-pub.der");
    println!("cargo:rerun-if-changed=../test-pki/anchors.txt");
    println!("cargo:rerun-if-changed=../test-pki/cosigner-pub.der");
    if anchors.is_file() && pubkey.is_file() {
        println!("cargo:rustc-cfg=has_embedded_test_pki");
    }
}
