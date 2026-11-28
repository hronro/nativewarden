//! Builds a shell written in C, and one in C++, and runs them.
//!
//! The tests inside the crate call the exported functions from Rust. That says nothing about
//! whether the committed header is one a C compiler accepts, whether it agrees with the
//! library about names and layouts, or whether the static library links into a program that is
//! not Rust. The real shells depend on all three, so this does what they do: it compiles
//! `tests/c/shell.c` and `tests/c/shell.cpp` against `core/include/nativewarden.h`, links them
//! with the static library and the system libraries the library says it needs, and runs the
//! result.
//!
//! It needs the platform's C compiler, which building the core needs anyway. A C++ compiler is
//! not something every machine that can build the core has, so the C++ shell is skipped where
//! there is none, unless `NW_TEST_REQUIRE_CXX` is set, as it is where one is known to be.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// The static library, and what a program that links it must link as well.
struct Library {
    path: PathBuf,
    /// As the compiler reports them: `-lm` and the like, or `kernel32.lib` and the like.
    system_libraries: Vec<String>,
}

/// Builds the static library the way a shell's build does, and asks the compiler which system
/// libraries go with it.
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
    // Cargo describes the package under test to the test through its environment. Passed on,
    // those variables would look like changed settings to the build scripts that watch them,
    // `ring`'s for one, and half the dependencies would be built again here, and then once
    // more by the next ordinary build.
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
        path: path.expect("cargo should say where the static library is"),
        system_libraries: system_libraries
            .expect("the compiler should say which system libraries the library needs"),
    }
}

/// The platform this is running on, as the compiler names it.
fn host() -> String {
    let output = Command::new("rustc")
        .arg("-vV")
        .output()
        .expect("rustc should run");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("rustc should name its host")
        .to_owned()
}

/// Compiles one source file against the header and links it with the library. Returns `None`
/// if the source is C++ and this machine has no compiler for it.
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

    // The `cc` crate knows where each platform keeps its compiler, which on Windows is
    // nowhere a program would find by name. It is told what a build script would learn
    // from its environment.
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
    // Warnings are errors: the header is an interface, and a shell should be able to include
    // it at whatever warning level it likes.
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
    // The command line only: what the `cc` crate hands back also carries the whole
    // environment, which is no business of a test log.
    let line = std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|part| part.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    let output = match command.output() {
        Ok(output) => output,
        Err(error) if cpp && error.kind() == std::io::ErrorKind::NotFound => {
            // Where a C++ compiler is known to be installed, its absence is a fault.
            assert!(
                std::env::var_os("NW_TEST_REQUIRE_CXX").is_none(),
                "NW_TEST_REQUIRE_CXX is set, but `{line}` cannot be run"
            );
            eprintln!("skipped: there is no C++ compiler on this machine");
            return None;
        }
        Err(error) => panic!("the compiler should run, but `{line}` gave: {error}"),
    };
    assert!(
        output.status.success(),
        "{} did not build with `{line}`:\n{}{}",
        source.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    Some(program)
}

/// Runs a built shell with a data directory of its own.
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
    run(&program.expect("a C shell is never skipped"));
}

#[test]
fn a_shell_written_in_cpp_builds_links_and_runs() {
    let out_dir = tempfile::tempdir().unwrap();
    if let Some(program) = build("shell.cpp", &library(), out_dir.path()) {
        run(&program);
    }
}
