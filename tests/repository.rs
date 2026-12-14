// SPDX-License-Identifier: MIT OR Apache-2.0
//! Repository guard: rules about the files around the code. They cover the SPDX line of
//! every source file, the version SECURITY.md states by hand, and the CI workflows.

use std::fs;
use std::path::{Path, PathBuf};

const SPDX_LINE: &str = "// SPDX-License-Identifier: MIT OR Apache-2.0";

fn read(rel: &str) -> String {
    fs::read_to_string(format!("{}/{rel}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// Every `.rs` file under `dir`, at any depth.
fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
    let entries =
        fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|e| panic!("cannot read an entry of {}: {e}", dir.display()))
            .path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn every_source_file_starts_with_its_spdx_line() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for dir in ["src", "tests", "examples"] {
        let path = root.join(dir);
        if path.exists() {
            rust_files(&path, &mut files);
        }
    }
    files.sort();
    // Positive control: finding no files would let the check pass for nothing.
    assert!(
        !files.is_empty(),
        "found no .rs files under src/ and tests/"
    );
    let without: Vec<String> = files
        .iter()
        .filter(|path| {
            let text = fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            text.lines().next() != Some(SPDX_LINE)
        })
        .map(|path| {
            path.strip_prefix(root)
                .unwrap_or(path)
                .display()
                .to_string()
        })
        .collect();
    assert!(
        without.is_empty(),
        "these files do not begin with the line `{SPDX_LINE}`: {without:?}"
    );
}

#[test]
fn security_md_names_this_version() {
    let (major, minor) = (
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
    );
    let text = read("SECURITY.md");
    let section = text
        .split("\n## ")
        .find_map(|part| part.strip_prefix("Supported versions\n"))
        .expect("SECURITY.md has no section '## Supported versions'");
    let rows: Vec<Vec<String>> = section
        .lines()
        .filter(|line| line.starts_with('|'))
        .skip(2)
        .map(|line| {
            line.trim()
                .trim_matches('|')
                .split('|')
                .map(|cell| cell.trim().to_string())
                .collect()
        })
        .collect();
    assert_eq!(
        rows.first(),
        Some(&vec![format!("{major}.{minor}.x"), "yes".to_string()]),
        "the first row under '## Supported versions' in SECURITY.md does not name this version"
    );
}

/// The lines of a workflow file the two CI files must share, with their line numbers.
/// Left out: blank lines, comment lines, every checkout step, and the top-level
/// `permissions:` block.
fn shared_lines(text: &str) -> Vec<(usize, &str)> {
    let mut kept = Vec::new();
    let mut checkout_indent: Option<usize> = None;
    let mut in_permissions = false;
    for (number, line) in text.lines().enumerate() {
        let unindented = line.trim_start_matches(' ');
        if line.trim().is_empty() || unindented.starts_with('#') {
            continue;
        }
        let indent = line.len() - unindented.len();
        let trimmed = line.trim();
        if in_permissions {
            if indent > 0 {
                continue;
            }
            in_permissions = false;
        }
        if let Some(step_indent) = checkout_indent {
            if !(trimmed.starts_with("- name:") && indent == step_indent) {
                continue;
            }
            checkout_indent = None;
        }
        if trimmed.starts_with("- name: Checkout") {
            checkout_indent = Some(indent);
            continue;
        }
        if indent == 0 && trimmed.starts_with("permissions:") {
            in_permissions = true;
            continue;
        }
        kept.push((number + 1, line));
    }
    kept
}

/// The workflows, the same set on GitHub and Gitea, each with the paths that run it and
/// the steps it must hold.
const WORKFLOWS: &[(&str, &[&str], &[&str])] = &[
    (
        "rust.yml",
        &[
            "src/**",
            "tests/**",
            "Cargo.toml",
            "Cargo.lock",
            "CHANGELOG.md",
            "SECURITY.md",
            "THIRD_PARTY_LICENSES.md",
            "docs/API.md",
            "docs/Usage.md",
            "README.md",
            "test-pki/**",
            ".github/workflows/**",
            ".gitea/workflows/**",
        ],
        &[
            "cargo fmt --all --check",
            "cargo clippy --all-targets --locked -- -D warnings",
            "cargo test --locked --all-targets",
            "cargo test --locked --doc",
            "RUSTDOCFLAGS=\"-D warnings\" cargo doc --locked --no-deps --all-features",
        ],
    ),
    (
        "deny.yml",
        &[
            "Cargo.toml",
            "Cargo.lock",
            "deny.toml",
            "test-httpserver/Cargo.toml",
            "test-httpserver/Cargo.lock",
            "test-httpserver/deny.toml",
            "linux-client/Cargo.toml",
            "linux-client/Cargo.lock",
            "linux-client/deny.toml",
            "windows-client/Cargo.toml",
            "windows-client/Cargo.lock",
            "windows-client/deny.toml",
            "android-test/rust-core/Cargo.toml",
            "android-test/rust-core/Cargo.lock",
            "android-test/rust-core/deny.toml",
            ".github/workflows/deny.yml",
            ".gitea/workflows/deny.yml",
        ],
        &[
            "cargo deny check",
            "cd test-httpserver && cargo deny check",
            "cd linux-client && cargo deny check",
            "cd windows-client && cargo deny check",
            "cd android-test/rust-core && cargo deny check",
        ],
    ),
    (
        "windows-client.yml",
        &[
            "windows-client/**",
            ".github/workflows/windows-client.yml",
            ".gitea/workflows/windows-client.yml",
        ],
        &[
            "cd windows-client && cargo clippy --all-targets --locked",
            "cd windows-client && cargo test --locked --all-targets",
        ],
    ),
    (
        "linux-client.yml",
        &[
            "linux-client/**",
            "src/**",
            "Cargo.toml",
            ".github/workflows/linux-client.yml",
            ".gitea/workflows/linux-client.yml",
        ],
        &[
            "cd linux-client && cargo clippy --all-targets --locked",
            "cd linux-client && cargo test --locked --all-targets",
        ],
    ),
    (
        "test-httpserver.yml",
        &[
            "test-httpserver/**",
            "src/**",
            "Cargo.toml",
            ".github/workflows/test-httpserver.yml",
            ".gitea/workflows/test-httpserver.yml",
        ],
        &[
            "cd test-httpserver && cargo clippy --all-targets --locked",
            "cd test-httpserver && cargo test --locked --all-targets",
        ],
    ),
    (
        "android-test.yml",
        &[
            "android-test/**",
            ".github/workflows/android-test.yml",
            ".gitea/workflows/android-test.yml",
        ],
        &[
            "cd android-test/rust-core && cargo clippy --all-targets --locked",
            "cd android-test/rust-core && cargo test --locked --all-targets",
        ],
    ),
];

/// Each workflow exists on both platforms, runs on its paths, holds its steps, and the
/// two copies are the same but for the checkout and GitHub's `permissions` block.
#[test]
fn the_ci_workflows_are_segmented_and_the_same_on_both_platforms() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    if !root.join(".github").exists() && !root.join(".gitea").exists() {
        eprintln!("the published crate does not carry the CI files: nothing to compare");
        return;
    }
    for dir in [".github/workflows", ".gitea/workflows"] {
        let mut found: Vec<String> = fs::read_dir(root.join(dir))
            .unwrap_or_else(|e| panic!("cannot read {dir}: {e}"))
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        found.sort();
        let mut expected: Vec<String> = WORKFLOWS.iter().map(|w| w.0.to_string()).collect();
        expected.sort();
        assert_eq!(found, expected, "the workflows in {dir}");
    }
    for (name, paths, steps) in WORKFLOWS {
        let github = read(&format!(".github/workflows/{name}"));
        let gitea = read(&format!(".gitea/workflows/{name}"));
        for (file, text) in [("GitHub", &github), ("Gitea", &gitea)] {
            for path in *paths {
                assert!(
                    text.contains(&format!("- \"{path}\"")),
                    "{file} {name}: no path {path}"
                );
            }
            for step in *steps {
                assert!(
                    text.lines().any(|l| l.trim() == format!("run: {step}")),
                    "{file} {name}: no step `run: {step}`"
                );
            }
        }
        let (a, b) = (shared_lines(&gitea), shared_lines(&github));
        if let Some(at) =
            (0..a.len().max(b.len())).find(|&at| a.get(at).map(|l| l.1) != b.get(at).map(|l| l.1))
        {
            panic!(
                "{name} differs between Gitea and GitHub, checkout and permissions left out: \
                 {:?} / {:?}",
                a.get(at),
                b.get(at)
            );
        }
    }
}
