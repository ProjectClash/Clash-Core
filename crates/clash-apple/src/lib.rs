//! The C interface linked into `Clash.xcframework`. `include/ClashCore.h` declares the same functions.
#![allow(unsafe_code, reason = "exported C functions")]

use std::ffi::{CString, c_char};
use std::sync::LazyLock;

static VERSION: LazyLock<CString> =
    LazyLock::new(|| CString::new(clash_core::VERSION).expect("the version holds no NUL byte"));

/// Returns the core's version as a NUL-terminated string that stays valid for the life of the
/// process. The caller must not free it.
#[unsafe(no_mangle)]
pub extern "C" fn clash_core_version() -> *const c_char {
    VERSION.as_ptr()
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    use super::*;

    #[test]
    fn exported_version_is_the_core_version() {
        // SAFETY: the function returns a pointer to a static NUL-terminated string.
        let version = unsafe { CStr::from_ptr(clash_core_version()) };
        assert_eq!(version.to_str(), Ok(clash_core::VERSION));
    }
}
