//! Builds and runs minimal C and C++ test shells against the compiled static library.
//!
//! Unit tests inside `nw-ffi` call the exported functions from Rust, which does not verify that
//! `core/include/nativewarden.h` compiles cleanly as C/C++, matches the library's symbols and
//! layouts, or links cleanly from non-Rust toolchains. This integration test compiles
//! `tests/c/shell.c` and `tests/c/shell.cpp` against the committed header, links them with the
//! static library and required system libraries, and runs both binaries.
//!
//! A C compiler is always required (building the core requires one anyway). The C++ test is
//! skipped if no C++ compiler is installed unless `NW_TEST_REQUIRE_CXX` is set.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// Path to the built static library and the native system libraries needed to link it.
struct Library {
    path: PathBuf,
    /// Linker flags reported by rustc (for example, `-lm` or `kernel32.lib`).
    system_libraries: Vec<String>,
}

/// Builds the static library and captures the required native system libraries from rustc.
fn library() -> Library {
    let mut cargo = Command::new(env!("CARGO"));
    cargo
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["rustc", "--package", "nw-ffi", "--lib"])
        .arg("--message-format=json");
    if !cfg!(debug_assertions) {
        cargo.arg("--release");
    }
    cargo.args(["--", "--print", "native-static-libs"]);
    // Strip Cargo package env vars inherited from the test runner so nested build scripts
    // (such as `ring`) don't see different env state and trigger unnecessary rebuilds.
    for (name, _) in std::env::vars_os() {
        let text = name.to_string_lossy();
        if ["CARGO_PKG_", "CARGO_MANIFEST_", "CARGO_BIN_"]
            .iter()
            .any(|prefix| text.starts_with(prefix))
            || [
                "CARGO_CRATE_NAME",
                "CARGO_PRIMARY_PACKAGE",
                "CARGO_TARGET_TMPDIR",
                "OUT_DIR",
            ]
            .contains(&&*text)
        {
            cargo.env_remove(&name);
        }
    }
    let output = cargo.output().expect("cargo should run");
    assert!(
        output.status.success(),
        "building the static library failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let (mut path, mut system_libraries) = (None, None);
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Ok(message) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        match message["reason"].as_str() {
            Some("compiler-artifact") if message["target"]["name"] == "nativewarden" => {
                path = message["filenames"]
                    .as_array()
                    .and_then(|files| files.first())
                    .and_then(|file| file.as_str())
                    .map(PathBuf::from);
            }
            Some("compiler-message") => {
                let text = message["message"]["message"].as_str().unwrap_or_default();
                if let Some(list) = text.strip_prefix("native-static-libs:") {
                    system_libraries = Some(list.split_whitespace().map(str::to_owned).collect());
                }
            }
            _ => {}
        }
    }
    Library {
        path: path.expect("cargo should report the static library path"),
        system_libraries: system_libraries.expect("rustc should report native-static-libs"),
    }
}

/// Returns the host target triple reported by `rustc -vV`.
fn host() -> String {
    let output = Command::new("rustc")
        .arg("-vV")
        .output()
        .expect("rustc should run");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("rustc should report its host triple")
        .to_owned()
}

/// Compiles a C or C++ test source file against `nativewarden.h` and links it with the static
/// library. Returns `None` if compiling C++ and no C++ compiler is available.
fn build(source: &str, library: &Library, out_dir: &Path) -> Option<PathBuf> {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = crate_dir.join("tests/c").join(source);
    let include = crate_dir.join("../../include");
    let cpp = source
        .extension()
        .is_some_and(|extension| extension == "cpp");
    let program = out_dir
        .join(source.file_stem().unwrap())
        .with_extension(std::env::consts::EXE_EXTENSION);

    // Use `cc` to locate the platform compiler (especially MSVC on Windows, which isn't on PATH).
    let host = host();
    let compiler = cc::Build::new()
        .cpp(cpp)
        .target(&host)
        .host(&host)
        .opt_level(0)
        .debug(false)
        .cargo_metadata(false)
        .cargo_warnings(false)
        .get_compiler();
    let mut command = compiler.to_command();
    // Treat warnings as errors so the header compiles cleanly at strict warning levels.
    if compiler.is_like_msvc() {
        command
            .args(["/nologo", "/W4", "/WX"])
            .arg(if cpp { "/std:c++17" } else { "/std:c11" })
            .args(if cpp { &["/EHsc"][..] } else { &[] })
            .arg("/I")
            .arg(&include)
            .arg(&source)
            .arg(format!("/Fo{}\\", out_dir.display()))
            .arg(format!("/Fe{}", program.display()))
            .arg("/link")
            .arg(&library.path)
            .args(&library.system_libraries);
    } else {
        command
            .args(["-Wall", "-Wextra", "-Werror", "-pedantic"])
            .arg(if cpp { "-std=c++17" } else { "-std=c11" })
            .arg("-I")
            .arg(&include)
            .arg(&source)
            .arg(&library.path)
            .args(&library.system_libraries)
            .arg("-o")
            .arg(&program);
    }
    // Format only the command line (without the full environment from `cc`) for failure logs.
    let line = std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|part| part.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    let output = match command.output() {
        Ok(output) => output,
        Err(error) if cpp && error.kind() == std::io::ErrorKind::NotFound => {
            // Fail if CI explicitly requires a C++ compiler.
            assert!(
                std::env::var_os("NW_TEST_REQUIRE_CXX").is_none(),
                "NW_TEST_REQUIRE_CXX is set, but `{line}` cannot be run"
            );
            eprintln!("skipped: no C++ compiler found on this machine");
            return None;
        }
        Err(error) => panic!("failed to run compiler `{line}`: {error}"),
    };
    assert!(
        output.status.success(),
        "failed to compile {} with `{line}`:\n{}{}",
        source.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    Some(program)
}

/// Runs a compiled test shell with an isolated temporary data directory.
fn run(program: &Path) {
    let data_dir = tempfile::tempdir().unwrap();
    let output = Command::new(program)
        .arg(data_dir.path())
        .arg(env!("CARGO_PKG_VERSION"))
        .output()
        .expect("the built shell should run");
    assert!(
        output.status.success(),
        "{} failed ({}):\n{}{}",
        program.display(),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "ok");
}

#[test]
fn a_shell_written_in_c_builds_links_and_runs() {
    let out_dir = tempfile::tempdir().unwrap();
    let program = build("shell.c", &library(), out_dir.path());
    run(&program.expect("C shell test is never skipped"));
}

#[test]
fn a_shell_written_in_cpp_builds_links_and_runs() {
    let out_dir = tempfile::tempdir().unwrap();
    if let Some(program) = build("shell.cpp", &library(), out_dir.path()) {
        run(&program);
    }
}
