//! Build hook for `bowery-yara`.
//!
//! When `engine` (`libyara`) is compiled for `x86_64-pc-windows-msvc` /
//! `aarch64-pc-windows-msvc`, `libyara/compiler.c` references POSIX `read()`
//! which MSVC maps to `_read()` through `oldnames.lib`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_WINDOWS").is_ok()
        && std::env::var("CARGO_FEATURE_ENGINE").is_ok()
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        println!("cargo:rustc-link-lib=oldnames");
    }
}
