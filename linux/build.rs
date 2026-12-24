//! Compiles the app's own icon, and the icons the app carries copies of, into a resource
//! bundle that is built into the program, so they are there wherever the app runs from. It takes GLib's
//! `glib-compile-resources`, which comes with the files GTK is built against.

fn main() {
    // On other systems this crate is empty, and nothing of GLib's is asked for.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        glib_build_tools::compile_resources(
            // The app's own icon is made with the other apps', in the repository's `icons`.
            &["data", "../icons/linux"],
            "data/nativewarden.gresource.xml",
            "nativewarden.gresource",
        );
    }
}
