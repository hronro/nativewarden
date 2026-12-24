//! Verifies that shipped binaries (`nw-ffi`, `nw-cli`, and the Linux app `nw-linux`) do not
//! pull in third-party copyleft crates.
//!
//! The static library, the `nw` CLI, and the Linux app must remain distributable across app
//! stores and other channels. Third-party crates under copyleft licenses can restrict distribution (which is
//! why this project implements Bitwarden cryptography directly rather than depending on
//! Bitwarden's SDK crate).
//!
//! This test inspects the resolved dependency graph across all release targets and fails if any
//! third-party dependency uses a license outside the approved permissive allowlist. Review new
//! licenses carefully before adding them.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    process::Command,
};

use serde_json::Value;

/// Workspace crates included in distributed builds: the C static library, the `nw` CLI, and
/// the Linux app. The Linux app's crates are bindings to GTK and libadwaita, which are system
/// libraries it links to at run time and are not part of this graph.
const SHIPPED: [&str; 3] = ["nw-ffi", "nw-cli", "nw-linux"];

/// Target triples for shipped builds. Dependencies only pulled in for other targets are ignored.
const PLATFORMS: [&str; 6] = [
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
    "aarch64-pc-windows-msvc",
    "x86_64-pc-windows-msvc",
];

/// Permissive licenses that only require retaining license text and copyright notices.
const PERMISSIVE: [&str; 11] = [
    "0BSD",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "ISC",
    "MIT",
    "Unicode-3.0",
    "Unlicense",
    "Zlib",
];

#[test]
fn nothing_that_is_shipped_is_under_someone_elses_copyleft_licence() {
    let metadata = metadata();
    let packages: HashMap<&str, &Value> = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| (package["id"].as_str().unwrap(), package))
        .collect();
    let nodes: HashMap<&str, &Value> = metadata["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| (node["id"].as_str().unwrap(), node))
        .collect();

    // Walk all normal and build dependencies of shipped crates; dev-dependencies are excluded.
    let mut reached = BTreeSet::new();
    let mut to_visit: Vec<&str> = SHIPPED
        .iter()
        .map(|name| {
            packages
                .iter()
                .find(|(_, package)| package["name"] == *name)
                .map(|(id, _)| *id)
                .unwrap_or_else(|| panic!("{name} is not in the workspace"))
        })
        .collect();
    while let Some(id) = to_visit.pop() {
        if !reached.insert(id) {
            continue;
        }
        for dependency in nodes[id]["deps"].as_array().unwrap() {
            let is_shipped = dependency["dep_kinds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|kind| kind["kind"].is_null() || kind["kind"] == "build");
            if is_shipped {
                to_visit.push(dependency["pkg"].as_str().unwrap());
            }
        }
    }
    assert!(
        reached.len() > 50,
        "only {} packages were found; dependency graph looks incomplete",
        reached.len()
    );

    let mut refused: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for id in reached {
        let package = packages[id];
        // Workspace crates have `source: null` and belong to this repository.
        if package["source"].is_null() {
            continue;
        }
        let licence = package["license"]
            .as_str()
            .unwrap_or("no license specified");
        if !is_permissive(licence) {
            refused.entry(licence.to_owned()).or_default().push(format!(
                "{} {}",
                package["name"].as_str().unwrap(),
                package["version"].as_str().unwrap()
            ));
        }
    }
    assert!(
        refused.is_empty(),
        "shipped crates depend on packages with licenses not in the allowlist. Review them \
         before adding them:\n{refused:#?}"
    );
}

/// Runs `cargo metadata` filtered to the shipped release targets.
fn metadata() -> Value {
    let mut cargo = Command::new(env!("CARGO"));
    cargo.current_dir(env!("CARGO_MANIFEST_DIR")).args([
        "metadata",
        "--format-version",
        "1",
        "--locked",
    ]);
    for platform in PLATFORMS {
        cargo.args(["--filter-platform", platform]);
    }
    let output = cargo.output().expect("cargo should run");
    assert!(
        output.status.success(),
        "cargo metadata failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("cargo metadata should print JSON")
}

/// Returns whether an SPDX license expression can be satisfied using only permissive licenses
/// (all operands of `AND`, at least one operand of `OR`). Unparseable expressions return `false`.
fn is_permissive(expression: &str) -> bool {
    // Support legacy `/` separators still used in some crate manifests.
    let expression = expression.replace('/', " OR ");
    let tokens: Vec<&str> = expression
        .split_whitespace()
        .flat_map(|word| {
            // Split parentheses attached to adjacent tokens.
            let opening = word.len() - word.trim_start_matches('(').len();
            let closing = word.len() - word.trim_end_matches(')').len();
            let name = &word[opening..word.len() - closing];
            std::iter::repeat_n("(", opening)
                .chain((!name.is_empty()).then_some(name))
                .chain(std::iter::repeat_n(")", closing))
        })
        .collect();
    let mut position = 0;
    // Reject malformed expressions or trailing unconsumed tokens.
    any_of(&tokens, &mut position) == Some(true) && position == tokens.len()
}

/// Parses `a OR b OR ...`.
fn any_of(tokens: &[&str], position: &mut usize) -> Option<bool> {
    let mut verdict = all_of(tokens, position)?;
    while tokens.get(*position) == Some(&"OR") {
        *position += 1;
        // Parse the right-hand side without short-circuiting so syntax errors are caught.
        verdict |= all_of(tokens, position)?;
    }
    Some(verdict)
}

/// Parses `a AND b AND ...`.
fn all_of(tokens: &[&str], position: &mut usize) -> Option<bool> {
    let mut verdict = one(tokens, position)?;
    while tokens.get(*position) == Some(&"AND") {
        *position += 1;
        verdict &= one(tokens, position)?;
    }
    Some(verdict)
}

/// Parses a single license identifier (with optional `WITH` exception) or a parenthesized group.
fn one(tokens: &[&str], position: &mut usize) -> Option<bool> {
    let is_word = |token: &str| !["OR", "AND", "WITH", "(", ")"].contains(&token);
    match *tokens.get(*position)? {
        "(" => {
            *position += 1;
            let verdict = any_of(tokens, position)?;
            if tokens.get(*position) != Some(&")") {
                return None;
            }
            *position += 1;
            Some(verdict)
        }
        name if is_word(name) => {
            *position += 1;
            let mut licence = name.to_owned();
            if tokens.get(*position) == Some(&"WITH") {
                let exception = tokens.get(*position + 1).filter(|token| is_word(token))?;
                licence = format!("{licence} WITH {exception}");
                *position += 2;
            }
            Some(PERMISSIVE.contains(&licence.as_str()))
        }
        _ => None,
    }
}

#[test]
fn licence_expressions_are_read_the_way_they_are_meant() {
    for permissive in [
        "MIT",
        "MIT OR Apache-2.0",
        "MIT/Apache-2.0",
        "Apache-2.0 AND ISC",
        "(MIT OR Apache-2.0) AND Unicode-3.0",
        "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
        // A single permissive option in an OR expression is sufficient.
        "GPL-3.0-only OR MIT",
        "MIT OR (GPL-2.0-only AND Apache-2.0)",
    ] {
        assert!(is_permissive(permissive), "{permissive}");
    }
    for other in [
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "AGPL-3.0",
        "LGPL-2.1-or-later",
        "MPL-2.0",
        // Bitwarden SDK's dual license: neither option is in the allowlist.
        "GPL-3.0-only OR LicenseRef-Bitwarden-SDK",
        "MIT AND GPL-3.0-only",
        "(MIT OR Apache-2.0) AND GPL-3.0-only",
        // Unknown exceptions are rejected even when attached to a permissive base license.
        "Apache-2.0 WITH Some-Other-exception",
        "no license specified",
        "",
        // Malformed expressions are always rejected.
        "MIT OR",
        "MIT AND",
        "OR MIT",
        "(MIT",
        "MIT)",
        "()",
        "MIT Apache-2.0",
        "MIT WITH",
        "MIT OR GPL-3.0-only OR",
    ] {
        assert!(!is_permissive(other), "{other}");
    }
}
