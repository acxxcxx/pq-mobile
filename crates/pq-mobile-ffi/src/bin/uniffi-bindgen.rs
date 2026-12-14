//! UniFFI binding generator entry point (host-side tool).
//!
//! Run, e.g.:
//! `cargo run -p pq-mobile-ffi --features cli --bin uniffi-bindgen -- \
//!     generate --no-format --library <target>/debug/pq_mobile_ffi.dll --language kotlin \
//!     --out-dir bindings/android`
fn main() {
    uniffi::uniffi_bindgen_main();
}
