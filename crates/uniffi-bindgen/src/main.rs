//! Version-locked `uniffi-bindgen` entry point.
//!
//! Generates foreign bindings from a compiled UniFFI library: Kotlin from
//! `vibecast-ffi` for the Android app, and Python from `vibecast-primitives-ffi` for
//! `tools/capture`. For example:
//!
//! ```sh
//! cargo build -p vibecast-ffi
//! cargo run -p uniffi-bindgen -- generate \
//!     --library target/debug/libvibecast_ffi.so \
//!     --language kotlin --out-dir android/app/build/generated/uniffi
//! ```
//!
//! Use a debug build: release builds are stripped, which removes the metadata.

fn main() {
    uniffi::uniffi_bindgen_main()
}
