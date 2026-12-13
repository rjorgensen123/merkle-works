// SPDX-License-Identifier: MIT OR Apache-2.0
//! Version guard. The version lives in ONE place, `Cargo.toml`, and the code
//! derives it from there (`VERSION` is `env!("CARGO_PKG_VERSION")`). What is checked
//! here is that the changelog has an entry for the version being built; the places
//! where a document states the version by hand are held by `tests/repository.rs`.

#[test]
fn changelog_has_an_entry_for_the_current_version() {
    let changelog = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/CHANGELOG.md"))
        .expect("CHANGELOG.md must exist");
    let heading = format!("## [{}]", env!("CARGO_PKG_VERSION"));
    assert!(
        changelog.contains(&heading),
        "CHANGELOG.md has no «{heading}» entry"
    );
}
