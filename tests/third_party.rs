// SPDX-License-Identifier: MIT OR Apache-2.0
//! Third-party guard.
//!
//! `THIRD_PARTY_LICENSES.md` lists every package in `Cargo.lock` other than
//! `mtc-works`, this crate's own package, each with the license it declares. A dependency added
//! without a row, a row left behind for a dependency that is gone, a row
//! without a license and a crate listed twice all fail here. The published
//! crate carries both files, so nothing here is skipped.

use std::collections::BTreeSet;
use std::fs;

const DOCUMENT: &str = "THIRD_PARTY_LICENSES.md";
const RUST_SECTION: &str = "Rust crates";
const OWN_PACKAGE: &str = "mtc-works";

fn read(rel: &str) -> String {
    fs::read_to_string(format!("{}/{rel}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// The table rows, as cells, under `## <title>` in the document; the header
/// row and the separator row are left out.
fn rows(title: &str) -> Vec<Vec<String>> {
    let text = read(DOCUMENT);
    let body = text
        .split("\n## ")
        .find_map(|part| part.strip_prefix(&format!("{title}\n")))
        .unwrap_or_else(|| panic!("{DOCUMENT} has no section '## {title}'"));
    let rows: Vec<Vec<String>> = body
        .lines()
        .filter(|line| line.starts_with('|'))
        .filter(|line| !line.chars().all(|c| matches!(c, '|' | '-' | ':' | ' ')))
        .skip(1)
        .map(|line| {
            line.trim()
                .trim_matches('|')
                .split('|')
                .map(|cell| cell.trim().to_string())
                .collect()
        })
        .collect();
    assert!(
        !rows.is_empty(),
        "the section '## {title}' in {DOCUMENT} has no table rows"
    );
    rows
}

/// Every package name in `Cargo.lock`, this crate's own package (`mtc-works`) excluded.
fn lock_packages() -> BTreeSet<String> {
    let names: BTreeSet<String> = read("Cargo.lock")
        .lines()
        .filter_map(|line| line.strip_prefix("name = \""))
        .filter_map(|rest| rest.strip_suffix('"'))
        .filter(|name| *name != OWN_PACKAGE)
        .map(str::to_string)
        .collect();
    // Positive control: an empty set would let the comparisons pass for nothing.
    assert!(
        names.contains("krypto"),
        "Cargo.lock does not look as expected"
    );
    names
}

/// Every crate in the lock file has one row with a license, and no row names a crate the
/// lock file does not hold.
#[test]
fn the_list_matches_the_lock_file() {
    let rows = rows(RUST_SECTION);
    let mut seen = BTreeSet::new();
    for row in &rows {
        assert!(
            row.len() == 3 && !row[1].is_empty(),
            "a row under '## {RUST_SECTION}' in {DOCUMENT} has no license: {row:?}"
        );
        assert!(seen.insert(row[0].clone()), "{} is listed twice", row[0]);
    }
    let in_lock = lock_packages();
    let missing: Vec<&String> = in_lock.difference(&seen).collect();
    let stale: Vec<&String> = seen.difference(&in_lock).collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "{DOCUMENT} does not match Cargo.lock: missing {missing:?}, not in the lock {stale:?}"
    );
}
