//! Keeps `core/include/nativewarden.h` in step with the C ABI defined in this crate.
//!
//! The header is committed so that an ABI change shows up as a diff the shells can be reviewed
//! against. This test fails when the committed header is stale. Regenerate it with
//! `NW_UPDATE_HEADER=1 cargo test -p nw-ffi`.

use std::{env, fs, path::Path};

#[test]
fn committed_header_is_current() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let header_path = crate_dir.join("../../include/nativewarden.h");

    let config = cbindgen::Config::from_file(crate_dir.join("cbindgen.toml"))
        .expect("cbindgen.toml should be readable");
    let mut generated = Vec::new();
    cbindgen::Builder::new()
        .with_crate(crate_dir)
        .with_config(config)
        .generate()
        .expect("cbindgen should be able to generate the header")
        .write(&mut generated);
    let generated = String::from_utf8(generated).expect("the header should be UTF-8");

    if env::var_os("NW_UPDATE_HEADER").is_some() {
        fs::create_dir_all(header_path.parent().expect("the header path has a parent"))
            .expect("the include directory should be creatable");
        fs::write(&header_path, &generated).expect("the header should be writable");
        return;
    }

    let committed = fs::read_to_string(&header_path).unwrap_or_default();
    assert!(
        committed == generated,
        "{} is out of date with the C ABI in nw-ffi.\n\
         Run `NW_UPDATE_HEADER=1 cargo test -p nw-ffi` and commit the result.",
        header_path.display(),
    );
}
