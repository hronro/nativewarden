//! The C ABI of the nativewarden core.
//!
//! This is the only crate that contains `extern "C"` items. It builds the static library that
//! every GUI shell links. Its public surface is mirrored in the committed header
//! `core/include/nativewarden.h`, which `tests/header.rs` keeps current.

use std::{
    ffi::{CString, c_char},
    sync::LazyLock,
};

/// Returns the version of the core as a NUL-terminated UTF-8 string.
///
/// The string is owned by the library and stays valid for the lifetime of the process. The caller
/// must not free it.
#[unsafe(no_mangle)]
pub extern "C" fn nw_version() -> *const c_char {
    static VERSION: LazyLock<CString> =
        LazyLock::new(|| CString::new(nw_core::VERSION).expect("a version string has no NUL byte"));
    VERSION.as_ptr()
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    use super::*;

    #[test]
    fn version_matches_the_core() {
        // SAFETY: `nw_version` returns a pointer to a NUL-terminated string that lives for the
        // rest of the process.
        let version = unsafe { CStr::from_ptr(nw_version()) };
        assert_eq!(version.to_str(), Ok(nw_core::VERSION));
    }
}
