// SPDX-License-Identifier: MIT OR Apache-2.0
//! Doc guard: `docs/API.md` and the public surface name the same things.
//!
//! - Every public module, re-export, function, method, constant, type and trait in the
//!   sources, every variant of a public enum and every public field, appears in
//!   `docs/API.md` by name.
//! - Every item `docs/API.md` declares in its code blocks — `pub fn`, `pub struct`,
//!   `pub enum`, `pub const`, `pub trait`, `pub type`, `pub mod` — exists in the sources.
//! - The root re-exports, each enum's variants, each struct's public fields and the log
//!   events are the same in the sources and in `docs/API.md`, both ways; every feature is
//!   named.
//! - In the module sections of `docs/API.md` every code block sits under a `### ` entry
//!   heading, and every entry has exactly one line `Applies from version X.` or
//!   `Applies from the next release; not released yet.` before its code block. Every version
//!   such a line or a code comment `from version Y` names has a section in `CHANGELOG.md`.
//!
//! A surface change that skips the contract, or a contract that promises something the
//! code does not have, fails `cargo test`.

use std::collections::BTreeSet;
use std::fs;

/// The source files whose `pub` items are the crate's public surface: the crate root and its
/// public modules. `der.rs` is a private module (`mod der;`), so its `pub` items are not part
/// of the surface, and it is not listed.
const SOURCES: &[&str] = &[
    "lib.rs",
    "anchor.rs",
    "cert.rs",
    "cosign.rs",
    "entry.rs",
    "error.rs",
    "proof.rs",
    "tree.rs",
];

const DECLARATIONS: &[&str] = &[
    "pub async fn ",
    "pub const fn ",
    "pub fn ",
    "pub const ",
    "pub struct ",
    "pub enum ",
    "pub trait ",
    "pub type ",
    "pub mod ",
];

fn read(rel: &str) -> String {
    fs::read_to_string(format!("{}/{rel}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

fn ident_prefix(s: &str) -> String {
    s.chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

/// Whether `text` holds `name` as a whole identifier.
fn mentions(text: &str, name: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(name).any(|(at, _)| {
        !text[..at].chars().next_back().is_some_and(word)
            && !text[at + name.len()..].chars().next().is_some_and(word)
    })
}

/// The name a line declares, if it begins with one of `DECLARATIONS`.
fn declared(line: &str) -> Option<String> {
    let line = line.trim_start();
    DECLARATIONS.iter().find_map(|prefix| {
        let name = ident_prefix(line.strip_prefix(prefix)?);
        (!name.is_empty()).then_some(name)
    })
}

/// Every public name in the sources: declarations, the root re-exports, the variants
/// of public enums, and public fields.
fn public_names() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let lib = read("src/lib.rs");
    let mut rest = lib.as_str();
    while let Some(i) = rest.find("pub use ") {
        rest = &rest[i + 8..];
        let (Some(open), Some(close)) = (rest.find('{'), rest.find('}')) else {
            break;
        };
        if open < close {
            for n in rest[open + 1..close].split(',') {
                let n = n.trim();
                if !n.is_empty() {
                    names.insert(n.to_string());
                }
            }
        }
        rest = &rest[close..];
    }
    for file in SOURCES {
        let text = read(&format!("src/{file}"));
        let mut in_enum: Option<usize> = None;
        for line in text.lines() {
            let indent = line.len() - line.trim_start().len();
            let trimmed = line.trim_start();
            if let Some(name) = declared(line) {
                names.insert(name);
            }
            if let Some(field) = trimmed.strip_prefix("pub ").map(ident_prefix)
                && !field.is_empty()
                && trimmed[4 + field.len()..].starts_with(':')
            {
                names.insert(field);
            }
            match in_enum {
                Some(at) if indent == at && trimmed.starts_with('}') => in_enum = None,
                Some(at)
                    if indent == at + 4
                        && trimmed.starts_with(|c: char| c.is_ascii_uppercase()) =>
                {
                    names.insert(ident_prefix(trimmed));
                }
                _ => {}
            }
            if trimmed.starts_with("pub enum ") && trimmed.ends_with('{') {
                in_enum = Some(indent);
            }
        }
    }
    names
}

/// Every item `docs/API.md` declares inside its code blocks.
fn contract_declarations(api: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut in_code = false;
    for (number, line) in api.lines().enumerate() {
        if let Some(rest) = line.trim_start().strip_prefix("```") {
            // An opening fence may name a language; a closing fence holds nothing more.
            // Text after a closing fence would leave the block open past it.
            assert!(
                (!in_code && !rest.contains([' ', '`'])) || (in_code && rest.trim().is_empty()),
                "docs/API.md:{}: a code fence with text after it: {line}",
                number + 1
            );
            in_code = !in_code;
            continue;
        }
        if in_code && let Some(name) = declared(line) {
            names.insert(name);
        }
    }
    names
}

/// The names a set of `pub use` lines re-exports: `pub use a::{B, C};`, `pub use a::B;`
/// and `pub use a::B as C;` (which re-exports `C`), with any attribute before them.
fn reexports(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut rest = text;
    while let Some(i) = rest.find("pub use ") {
        rest = &rest[i + 8..];
        let end = rest.find(';').unwrap_or(rest.len());
        let item = &rest[..end];
        let list: Vec<&str> = match (item.find('{'), item.find('}')) {
            (Some(open), Some(close)) => item[open + 1..close].split(',').collect(),
            _ => vec![item],
        };
        for entry in list {
            let entry = entry.split("//").next().unwrap_or("").trim();
            let name = entry
                .rsplit(" as ")
                .next()
                .unwrap_or(entry)
                .rsplit("::")
                .next()
                .unwrap_or("")
                .trim();
            if !name.is_empty() {
                names.insert(name.to_string());
            }
        }
        rest = &rest[end..];
    }
    names
}

/// The root re-exports of `src/lib.rs` and the "Root exports" block of
/// `docs/API.md` name the same items, both ways.
#[test]
fn the_root_reexports_match_the_contract() {
    // Positive control: the extractor reads a re-export list of its own shape.
    let sample = "pub use krypto::SecretString;\npub use tree::{Root, Proof as Inclusion};\n";
    let control = reexports(sample);
    assert!(
        control.contains("SecretString") && control.contains("Inclusion"),
        "the extractor did not collect {control:?}"
    );
    let code: String = read("src/lib.rs")
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let in_code = reexports(&code);
    let api = read("docs/API.md");
    let section = api
        .split("\n## ")
        .find(|part| part.starts_with("Root exports"))
        .expect("docs/API.md has a section «Root exports»");
    let block = section
        .split("```")
        .nth(1)
        .expect("a code block in «Root exports»");
    let in_api = reexports(block);
    let missing: Vec<&String> = in_code.difference(&in_api).collect();
    let extra: Vec<&String> = in_api.difference(&in_code).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "root re-exports differ: in src/lib.rs only {missing:?}; in docs/API.md only {extra:?}"
    );
}

/// Every public name is in `docs/API.md`, and every item `docs/API.md` declares is in the
/// code: the contract and the code, both ways.
#[test]
fn the_public_names_and_the_contract_match_both_ways() {
    let names = public_names();
    // Positive controls: an extractor that finds nothing passes for nothing.
    assert!(!names.is_empty(), "no public names found");
    assert!(
        names.contains("VERSION"),
        "the extractor did not collect VERSION"
    );
    let api = read("docs/API.md");
    let declared = contract_declarations(&api);
    assert!(!declared.is_empty(), "no declarations found in docs/API.md");
    let missing: Vec<&String> = names.iter().filter(|n| !mentions(&api, n)).collect();
    let unknown: Vec<&String> = declared.iter().filter(|n| !names.contains(*n)).collect();
    assert!(
        missing.is_empty() && unknown.is_empty(),
        "docs/API.md does not mention these public names: {missing:?}; \
         it declares items the code does not have: {unknown:?}"
    );
}

/// `text` without comments (`//` to the line's end, `/* … */`) and attributes (`#[…]`).
fn strip_comments_and_attributes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("//") {
            rest = after.find('\n').map_or("", |n| &after[n..]);
        } else if let Some(after) = rest.strip_prefix("/*") {
            rest = after.find("*/").map_or("", |n| &after[n + 2..]);
        } else if let Some(after) = rest.strip_prefix("#[") {
            let mut depth = 1;
            let end = after
                .char_indices()
                .find(|(_, c)| {
                    match c {
                        '[' => depth += 1,
                        ']' => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                })
                .map_or(after.len(), |(i, _)| i + 1);
            rest = &after[end..];
        } else {
            let c = rest.chars().next().unwrap();
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

/// The body between the `{` at `open` and the brace that closes it.
fn braced(text: &str, open: usize) -> &str {
    let mut depth = 0;
    for (i, c) in text[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &text[open + 1..open + i];
                }
            }
            _ => {}
        }
    }
    &text[open + 1..]
}

/// The entries of a body, split at the commas outside any bracket.
fn entries(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut current = String::new();
    for c in body.chars() {
        match c {
            '(' | '{' | '[' | '<' => depth += 1,
            ')' | '}' | ']' | '>' => depth -= 1,
            _ => {}
        }
        if c == ',' && depth == 0 {
            out.push(current.trim().to_string());
            current.clear();
        } else {
            current.push(c);
        }
    }
    out.push(current.trim().to_string());
    out.retain(|e| !e.is_empty());
    out
}

/// Every `pub enum` with its variants and every `pub struct` with its public fields, as
/// `text` declares them: `("enum Name", ["A", "B"])`, `("struct Name", ["a", "b"])`. A
/// struct whose fields are all private has an empty list.
fn shapes(text: &str) -> Vec<(String, Vec<String>)> {
    let text = strip_comments_and_attributes(text);
    let mut out = Vec::new();
    for (keyword, kind) in [("pub enum ", "enum"), ("pub struct ", "struct")] {
        for (at, _) in text.match_indices(keyword) {
            let after = &text[at + keyword.len()..];
            let name = ident_prefix(after);
            let Some(open) = after.find(['{', ';', '(']) else {
                continue;
            };
            if !after[open..].starts_with('{') {
                continue;
            }
            let body = braced(after, open);
            let members: Vec<String> = entries(body)
                .iter()
                .filter_map(|e| match kind {
                    "enum" => Some(ident_prefix(e)),
                    _ => e.strip_prefix("pub ").map(ident_prefix),
                })
                .filter(|n| !n.is_empty())
                .collect();
            out.push((format!("{kind} {name}"), members));
        }
    }
    out
}

/// The code blocks of `docs/API.md` that declare Rust, joined.
fn contract_code(api: &str) -> String {
    let mut code = String::new();
    let mut in_code = false;
    let mut rust = false;
    for line in api.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("```") {
            if !in_code {
                rust = rest == "rust";
            }
            in_code = !in_code;
            continue;
        }
        if in_code && rust {
            code.push_str(line);
            code.push('\n');
        }
    }
    code
}

/// Every enum's variants and every struct's public fields are the same in the sources
/// and in `docs/API.md`, both ways: a variant or a field the contract lacks, or one it
/// declares that the code does not have, fails.
#[test]
fn variants_and_public_fields_match_the_contract() {
    // Positive control: the extractor reads a shape of its own.
    let control = shapes("pub enum E { A, B }\npub struct S { pub a: u8, b: u8 }\n");
    assert!(
        control.contains(&("enum E".to_string(), vec!["A".to_string(), "B".to_string()]))
            && control.contains(&("struct S".to_string(), vec!["a".to_string()])),
        "the extractor did not read the sample shapes: {control:?}"
    );
    let mut code = std::collections::BTreeMap::new();
    for file in SOURCES {
        let text = read(&format!("src/{file}"));
        // Tests in a source file declare nothing public.
        let text = text.split("#[cfg(test)]\nmod tests").next().unwrap_or("");
        for (name, members) in shapes(text) {
            code.insert(name, members);
        }
    }
    let api: std::collections::BTreeMap<_, _> = shapes(&contract_code(&read("docs/API.md")))
        .into_iter()
        .collect();
    let mut differences = Vec::new();
    for (name, members) in &code {
        let declared = api.get(name);
        if name.starts_with("struct ") && members.is_empty() && declared.is_none_or(Vec::is_empty) {
            continue;
        }
        if declared != Some(members) {
            differences.push(format!(
                "{name}: code {members:?}, docs/API.md {declared:?}"
            ));
        }
    }
    for name in api.keys() {
        if !code.contains_key(name) {
            differences.push(format!("{name}: in docs/API.md only"));
        }
    }
    assert!(
        differences.is_empty(),
        "variants or public fields differ:\n{}",
        differences.join("\n")
    );
}

/// Every log event the code emits is in the logging table of `docs/API.md`, and the
/// table names no event the code does not emit.
#[test]
fn log_events_match_the_contract() {
    // Positive control: the extractor reads an event name of its own shape.
    let sample =
        "tracing::event!(target: \"merkle_works\", Level::INFO, event = \"sample_event\");\n";
    let mut control = BTreeSet::new();
    for marker in ["event = \"", "refuse(\""] {
        for (at, _) in sample.match_indices(marker) {
            let rest = &sample[at + marker.len()..];
            if let Some(end) = rest.find('"') {
                control.insert(rest[..end].to_string());
            }
        }
    }
    assert!(
        control.contains("sample_event"),
        "the extractor did not collect {control:?}"
    );
    let mut code = BTreeSet::new();
    for file in SOURCES {
        let text = read(&format!("src/{file}"));
        for marker in ["event = \"", "refuse(\""] {
            for (at, _) in text.match_indices(marker) {
                let rest = &text[at + marker.len()..];
                if let Some(end) = rest.find('"') {
                    code.insert(rest[..end].to_string());
                }
            }
        }
    }
    let api = read("docs/API.md");
    let section = api
        .split("\n## ")
        .find(|part| part.starts_with("Logging"))
        .expect("docs/API.md has a section «Logging»");
    let mut table = BTreeSet::new();
    for row in section.lines().filter(|l| l.starts_with("| `")) {
        let first = row.split('|').nth(1).unwrap_or("");
        for name in first.split('`').skip(1).step_by(2) {
            table.insert(name.to_string());
        }
    }
    let missing: Vec<_> = code.difference(&table).collect();
    let extra: Vec<_> = table.difference(&code).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "log events differ: in the code only {missing:?}; in docs/API.md only {extra:?}"
    );
}

/// Every cargo feature is named in `docs/API.md`.
#[test]
fn every_feature_is_in_the_contract() {
    let manifest = read("Cargo.toml");
    let Some(features) = manifest.split("\n[features]\n").nth(1) else {
        return;
    };
    let api = read("docs/API.md");
    for line in features.lines().take_while(|l| !l.starts_with('[')) {
        let Some((name, _)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || name.starts_with('#') {
            continue;
        }
        assert!(
            api.contains(&format!("`{name}`")),
            "docs/API.md does not name the feature {name}"
        );
    }
}

/// The type an `impl` block header is for: `impl<T: Transport> Session<T>` is `Session`,
/// `impl Display for Menu` is `Menu`.
fn impl_owner(header: &str) -> String {
    let mut rest = header.trim_start_matches("impl").trim_start();
    if rest.starts_with('<') {
        let mut depth = 0;
        let end = rest
            .char_indices()
            .find(|(_, c)| {
                match c {
                    '<' => depth += 1,
                    '>' => depth -= 1,
                    _ => {}
                }
                depth == 0
            })
            .map_or(rest.len(), |(i, _)| i + 1);
        rest = rest[end..].trim_start();
    }
    if let Some((_, target)) = rest.split_once(" for ") {
        rest = target.trim_start();
    }
    let path: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':')
        .collect();
    path.rsplit("::").next().unwrap_or("").to_string()
}

/// Every `pub fn` signature in `text`, keyed by the type whose `impl` block holds it
/// (`Menu::pub fn path(self) -> &'static str`; a free function has no key), normalised:
/// comments and attributes gone, one space between words, `mut` before a parameter and
/// `const` before `fn` dropped, and module paths cut to the item's own name
/// (`krypto::SecretString` is `SecretString`).
fn signatures(text: &str) -> BTreeSet<String> {
    let text = strip_comments_and_attributes(text);
    let mut out = BTreeSet::new();
    let mut blocks: Vec<String> = Vec::new();
    let mut header_from = 0;
    for (i, c) in text.char_indices() {
        match c {
            '{' => {
                blocks.push(text[header_from..i].trim().to_string());
                header_from = i + 1;
            }
            '}' => {
                blocks.pop();
                header_from = i + 1;
            }
            ';' => header_from = i + 1,
            _ => {}
        }
        let rest = &text[i..];
        if !["pub fn ", "pub async fn ", "pub const fn "]
            .iter()
            .any(|m| rest.starts_with(m))
            || text[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_')
        {
            continue;
        }
        let owner = blocks
            .iter()
            .rev()
            .find(|h| h.starts_with("impl"))
            .map(|h| impl_owner(h))
            .unwrap_or_default();
        let end = rest.find(['{', ';']).unwrap_or(rest.len());
        let mut sig = rest[..end].split_whitespace().collect::<Vec<_>>().join(" ");
        sig = sig
            .replace("pub const fn ", "pub fn ")
            .replace("(mut ", "(")
            .replace(", mut ", ", ")
            .replace("( ", "(")
            .replace(" )", ")")
            .replace(",)", ")");
        // Cut module paths: a lowercase segment followed by `::`.
        let mut from = 0;
        while let Some(found) = sig[from..].find("::") {
            let pos = from + found;
            let start = sig[..pos]
                .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
                .map_or(0, |i| i + 1);
            if sig[start..pos].starts_with(|c: char| c.is_ascii_lowercase()) {
                sig.replace_range(start..pos + 2, "");
                from = start;
            } else {
                from = pos + 2;
            }
        }
        out.insert(format!("{owner}::{}", sig.trim()));
    }
    out
}

/// Every public function and method: the signature in `docs/API.md` is the code's, as
/// written — parameters, their types and the return type — both ways, so a name that is
/// also a common word cannot pass for a documented method.
#[test]
fn every_signature_matches_the_contract() {
    // Positive controls: the normalisation reads both sides alike.
    let sample = "impl Tree {\n    pub fn root(&self) -> &Root { }\n}\npub fn verify(proof: Proof, root: &Root) -> bool { true }\n";
    let control = signatures(sample);
    for sig in [
        "Tree::pub fn root(&self) -> &Root",
        "::pub fn verify(proof: Proof, root: &Root) -> bool",
    ] {
        assert!(
            control.contains(sig),
            "the extractor did not read «{sig}» in the sample"
        );
    }
    let mut code = BTreeSet::new();
    for file in SOURCES {
        let text = read(&format!("src/{file}"));
        let text = text.split("#[cfg(test)]\nmod tests").next().unwrap_or("");
        code.extend(signatures(text));
    }
    let api = signatures(&contract_code(&read("docs/API.md")));
    let missing: Vec<_> = code.difference(&api).collect();
    let extra: Vec<_> = api.difference(&code).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "signatures differ:\nin the code only {missing:#?}\nin docs/API.md only {extra:#?}"
    );
}

/// What the line under an entry heading says about the version the entry applies from.
#[derive(Debug, PartialEq)]
enum Applies<'a> {
    /// `Applies from version X.`
    Version(&'a str),
    /// `Applies from the next release; not released yet.`
    NotReleased,
    /// A line that begins with `Applies from` but has neither form.
    Malformed,
}

/// Whether `text` has the shape of a version: ASCII letters, digits, `.` and `-`, not empty.
fn is_version(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// What `line` says as an applies-from line, or `None` when it does not begin with
/// `Applies from`.
fn applies_from(line: &str) -> Option<Applies<'_>> {
    let line = line.trim();
    if !line.starts_with("Applies from") {
        return None;
    }
    if line == "Applies from the next release; not released yet." {
        return Some(Applies::NotReleased);
    }
    Some(
        line.strip_prefix("Applies from version ")
            .and_then(|rest| rest.strip_suffix('.'))
            .filter(|version| is_version(version))
            .map_or(Applies::Malformed, Applies::Version),
    )
}

/// The module sections of `docs/API.md`: each `## ` heading whose first word names a public
/// module in `SOURCES`, with the lines up to the next `## ` heading.
fn module_sections(api: &str) -> Vec<(&str, Vec<&str>)> {
    let modules: Vec<&str> = SOURCES
        .iter()
        .filter_map(|file| file.strip_suffix(".rs"))
        .filter(|module| *module != "lib")
        .collect();
    let mut sections = Vec::new();
    let mut current: Option<(&str, Vec<&str>)> = None;
    for line in api.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            sections.extend(current.take());
            let module = heading.split_whitespace().next().unwrap_or("");
            current = modules.contains(&module).then(|| (heading, Vec::new()));
        } else if let Some((_, lines)) = current.as_mut() {
            lines.push(line);
        }
    }
    sections.extend(current);
    sections
}

/// The number of `### ` entries in the lines of one module section, and what is wrong with
/// them: a code block before the first entry heading, an applies-from line in neither form,
/// an entry without a code block, or an entry without exactly one applies-from line before
/// its code block.
fn entry_problems(section: &str, lines: &[&str]) -> (usize, Vec<String>) {
    let mut problems = Vec::new();
    let mut entries: Vec<(&str, Vec<&str>)> = Vec::new();
    let mut in_code = false;
    for line in lines {
        if let Some(heading) = line.strip_prefix("### ") {
            entries.push((heading, Vec::new()));
        } else if let Some((_, body)) = entries.last_mut() {
            body.push(line);
        } else if line.trim_start().starts_with("```") {
            if !in_code {
                problems.push(format!("«{section}»: a code block before the first entry"));
            }
            in_code = !in_code;
        }
    }
    for (heading, body) in &entries {
        let mut in_code = false;
        let mut blocks = 0;
        let (mut before, mut after) = (0, 0);
        for line in body {
            if line.trim_start().starts_with("```") {
                blocks += usize::from(!in_code);
                in_code = !in_code;
                continue;
            }
            if in_code {
                continue;
            }
            match applies_from(line) {
                Some(Applies::Malformed) => problems.push(format!(
                    "«{section}» {heading}: an applies-from line in neither form: {line}"
                )),
                Some(_) if blocks == 0 => before += 1,
                Some(_) => after += 1,
                None => {}
            }
        }
        if blocks == 0 {
            problems.push(format!("«{section}» {heading}: no code block"));
        }
        if before != 1 || after != 0 {
            problems.push(format!(
                "«{section}» {heading}: {before} applies-from lines before its code block and \
                 {after} after it, where exactly one before it belongs"
            ));
        }
    }
    (entries.len(), problems)
}

/// In the module sections of `docs/API.md`, every code block sits under a `### ` entry
/// heading, and every entry has exactly one line `Applies from version X.` or
/// `Applies from the next release; not released yet.` before its code block.
#[test]
fn every_entry_in_a_module_section_says_from_which_version_it_applies() {
    // Positive control: the reader finds both entries of a sample section, one in each form.
    let sample = "\n### `A`\n\nApplies from version 1.0.0.\n\n```rust\npub const A: u8 = 1;\n```\n\
                  \n### `b`\n\nApplies from the next release; not released yet.\n\n```rust\n\
                  pub fn b();\n```\n";
    let lines: Vec<&str> = sample.lines().collect();
    let (count, problems) = entry_problems("sample", &lines);
    assert!(
        count == 2 && problems.is_empty(),
        "the reader did not read the sample section: {count} entries, {problems:?}"
    );
    let api = read("docs/API.md");
    let sections = module_sections(&api);
    assert!(
        !sections.is_empty(),
        "no module sections found in docs/API.md"
    );
    let mut entries = 0;
    let mut problems = Vec::new();
    for (section, lines) in &sections {
        let (count, found) = entry_problems(section, lines);
        entries += count;
        problems.extend(found);
    }
    assert!(
        entries > 0,
        "no entries found in the module sections of docs/API.md"
    );
    assert!(
        problems.is_empty(),
        "docs/API.md: entries without their version line:\n{}",
        problems.join("\n")
    );
}

/// The versions that have a `## [X]` section in a changelog, `[Unreleased]` aside.
fn released_versions(changelog: &str) -> BTreeSet<String> {
    changelog
        .lines()
        .filter_map(|line| line.strip_prefix("## [")?.split_once(']'))
        .map(|(version, _)| version.to_string())
        .filter(|version| version != "Unreleased")
        .collect()
}

/// Every version a contract text names, with its line number: in an `Applies from version X.`
/// line, and in a comment in a code block that says `from version Y`.
fn named_versions(api: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut in_code = false;
    for (number, line) in api.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            in_code = !in_code;
            continue;
        }
        if in_code {
            let Some(comment) = line.find("//").map(|at| &line[at..]) else {
                continue;
            };
            let marker = "from version ";
            for (at, _) in comment.match_indices(marker) {
                let version: String = comment[at + marker.len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
                    .collect();
                out.push((number + 1, version.trim_end_matches('.').to_string()));
            }
        } else if let Some(Applies::Version(version)) = applies_from(line) {
            out.push((number + 1, version.to_string()));
        }
    }
    out
}

/// Every version `docs/API.md` names, in an `Applies from version X.` line or a code comment
/// that says `from version Y`, has a `## [X]` section in `CHANGELOG.md`. The not-released
/// forms name no version.
#[test]
fn every_version_the_contract_names_has_a_changelog_section() {
    // Positive controls: the readers find the sample versions, and the not-released forms
    // name none.
    let control = released_versions("## [Unreleased]\n\n## [1.1.0-rc1] — date\n\n## [1.0.0]\n");
    assert!(
        control == BTreeSet::from(["1.0.0".to_string(), "1.1.0-rc1".to_string()]),
        "the changelog reader did not collect {control:?}"
    );
    let sample = "Applies from version 1.0.0.\n\n```rust\npub enum E {\n    A, // from version \
                  1.1.0-rc1\n    B, // not released yet\n}\n```\n\nApplies from the next release; \
                  not released yet.\n";
    let control: Vec<String> = named_versions(sample).into_iter().map(|(_, v)| v).collect();
    assert!(
        control == ["1.0.0", "1.1.0-rc1"],
        "the contract reader did not collect {control:?}"
    );
    let releases = released_versions(&read("CHANGELOG.md"));
    let named = named_versions(&read("docs/API.md"));
    assert!(!named.is_empty(), "no versions found in docs/API.md");
    let unknown: Vec<String> = named
        .iter()
        .filter(|(_, version)| !releases.contains(version))
        .map(|(number, version)| format!("docs/API.md:{number}: {version}"))
        .collect();
    assert!(
        unknown.is_empty(),
        "docs/API.md names versions that have no section in CHANGELOG.md: {unknown:?}; \
         the sections are {releases:?}"
    );
}
