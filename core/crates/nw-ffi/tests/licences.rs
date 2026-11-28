//! Keeps what is shipped free of other people's copyleft code.
//!
//! The static library goes into the apps and `nw` goes out as it is, and both are meant to be
//! distributable wherever the project chooses, an app store included. Our own code is ours to
//! license. Somebody else's is not, and code under a licence that says how the whole program
//! must be distributed would take that choice away again. That is what happened with
//! Bitwarden's crate, which is why the cryptography is now written here.
//!
//! So this walks everything the two are built from, on every platform they are built for, and
//! fails if any of it is under a licence that is not on a short list of permissive ones. A licence that is not
//! on the list is not necessarily a problem. It is something a person has to read before it
//! goes in.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    process::Command,
};

use serde_json::Value;

/// What is shipped: the library the apps link, and the command line.
const SHIPPED: [&str; 2] = ["nw-ffi", "nw-cli"];

/// Where it is shipped. A dependency that only another platform would pull in is not in
/// anything that goes out.
const PLATFORMS: [&str; 6] = [
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
    "aarch64-pc-windows-msvc",
    "x86_64-pc-windows-msvc",
];

/// Licences that ask for no more than that their text and the copyright notices are kept.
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

    // Everything reached from what is shipped through dependencies that are built into it,
    // or run to build it. Dependencies of tests are not shipped.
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
        "only {} packages were found, which cannot be all of them",
        reached.len()
    );

    let mut refused: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for id in reached {
        let package = packages[id];
        // A package with no source is one of ours: it comes from this repository.
        if package["source"].is_null() {
            continue;
        }
        let licence = package["license"].as_str().unwrap_or("no licence named");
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
        "what is shipped would be built from code under licences that are not on the list in \
         this test. Read them before adding them to it:\n{refused:#?}"
    );
}

/// The workspace as cargo sees it, for the platforms that count.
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

/// Whether a licence expression can be satisfied with permissive licences alone: every part
/// of an `AND`, and at least one part of an `OR`. An expression that cannot be read is a no.
fn is_permissive(expression: &str) -> bool {
    // An older way of writing `OR`, still found in manifests.
    let expression = expression.replace('/', " OR ");
    let tokens: Vec<&str> = expression
        .split_whitespace()
        .flat_map(|word| {
            // Brackets stick to the words next to them.
            let opening = word.len() - word.trim_start_matches('(').len();
            let closing = word.len() - word.trim_end_matches(')').len();
            let name = &word[opening..word.len() - closing];
            std::iter::repeat_n("(", opening)
                .chain((!name.is_empty()).then_some(name))
                .chain(std::iter::repeat_n(")", closing))
        })
        .collect();
    let mut position = 0;
    // `None` is an expression that does not parse, and so is one with something left over.
    any_of(&tokens, &mut position) == Some(true) && position == tokens.len()
}

/// `a OR b OR …`
fn any_of(tokens: &[&str], position: &mut usize) -> Option<bool> {
    let mut verdict = all_of(tokens, position)?;
    while tokens.get(*position) == Some(&"OR") {
        *position += 1;
        // Both sides are read whatever the first says, to stay in step with the text.
        verdict |= all_of(tokens, position)?;
    }
    Some(verdict)
}

/// `a AND b AND …`
fn all_of(tokens: &[&str], position: &mut usize) -> Option<bool> {
    let mut verdict = one(tokens, position)?;
    while tokens.get(*position) == Some(&"AND") {
        *position += 1;
        verdict &= one(tokens, position)?;
    }
    Some(verdict)
}

/// One licence, with the exception that goes with it if there is one, or a bracketed
/// expression.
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
        // One permissive way to take it is enough.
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
        // What Bitwarden's crate is offered under: neither way of taking it is on the list.
        "GPL-3.0-only OR LicenseRef-Bitwarden-SDK",
        "MIT AND GPL-3.0-only",
        "(MIT OR Apache-2.0) AND GPL-3.0-only",
        // An exception is part of the licence, and one that is not known is not assumed.
        "Apache-2.0 WITH Some-Other-exception",
        "no licence named",
        "",
        // What cannot be read is not waved through, whatever it starts with.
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
