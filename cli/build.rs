//! Requests an 8 MiB main-thread stack on Windows to match macOS and Linux.
//!
//! Windows defaults to a 1 MiB stack for the main thread, whereas macOS and Linux provide 8 MiB.
//! In unoptimized builds, parsing this CLI's subcommands and options exceeds 1 MiB of stack and
//! immediately causes a stack overflow.
//!
//! We set the stack size via linker flags instead of spawning a worker thread with a larger
//! stack: on macOS, running on a secondary thread changes SIGPIPE timing so a closed output pipe
//! reports a write error before terminating the process.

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
