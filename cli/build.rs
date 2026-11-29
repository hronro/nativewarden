//! Asks for a main stack on Windows as large as the one the other systems give.
//!
//! The thread a process starts on gets eight megabytes of stack on macOS and Linux, and on
//! Windows one, unless the executable asks for more. Reading a command line with as many
//! commands and options as this one takes more than a megabyte in a build that is not
//! optimised, and `nw` would stop at once with a stack overflow, whatever it was asked to do.
//!
//! The size is written into the executable by the linker. Running the program on a thread of
//! its own with a larger stack would do as well on Windows, but not elsewhere: on macOS a
//! closed output pipe then ends the program a moment after the write has failed, instead of
//! at it, and the program complains in between.

fn main() {
    const STACK_BYTES: u32 = 8 * 1024 * 1024;

    let target = |what: &str| std::env::var(format!("CARGO_CFG_TARGET_{what}")).unwrap_or_default();
    if target("OS") == "windows" {
        let argument = match target("ENV").as_str() {
            "msvc" => format!("/STACK:{STACK_BYTES}"),
            _ => format!("-Wl,--stack,{STACK_BYTES}"),
        };
        println!("cargo:rustc-link-arg-bins={argument}");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
