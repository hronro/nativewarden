//! The NativeWarden app for Linux. Everything is in the library, so the tests can drive it.

#[cfg(target_os = "linux")]
fn main() -> gtk::glib::ExitCode {
    nw_linux::run()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This is the NativeWarden app for Linux; it does not run on this system.");
}
