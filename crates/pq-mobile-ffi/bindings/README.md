# Generated bindings

UniFFI-generated bindings for the `pq-mobile-ffi` surface. These are build
artifacts — regenerate them; do not hand-edit.

## Regenerate (host side, no NDK needed)

```sh
cargo build -p pq-mobile-ffi
cargo run -p pq-mobile-ffi --features cli --bin uniffi-bindgen -- \
    generate --no-format --library target/debug/pq_mobile_ffi.dll \
    --language kotlin --out-dir crates/pq-mobile-ffi/bindings/android
```

(`--language swift` / `python` for the other targets. On Linux/macOS the library
is `libpq_mobile_ffi.so` / `.dylib`. Pass `--no-format` so output stays
byte-for-byte deterministic regardless of whether `ktlint` is installed locally,
matching CI.)

Current output: `android/uniffi/pq_mobile_ffi/pq_mobile_ffi.kt` — `KeyPair`,
`Encapsulation`, `PqException`, and one function group per parameter set:
`mldsa44/65/87 Keypair/PublicKey/Sign/SignDeterministic/Verify` and
`mlkem512/768/1024 Keypair/Encapsulate/Decapsulate`, 24 functions in all.

**The committed bindings describe the default build**, which carries every
parameter set. A consumer who builds with only some sets
(`--no-default-features --features mldsa-65,mlkem-768`) gets a library that
exports only those, and must regenerate its own bindings from that build —
the committed files would declare functions the trimmed library does not
contain. CI diffs these files against a default build, so regenerating against
a trimmed one will fail the check.

The `.kt` is tracked in git so a Kotlin consumer does not need a Rust
toolchain to read the API, while the per-ABI `.so` files are **not** (see
`.gitignore`): they are built artifacts produced by `cargo-ndk` or CI.
Regenerate the `.kt` whenever the FFI surface changes, in the same commit, so
the two cannot drift.

## Native libraries per ABI

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
    -o crates/pq-mobile-ffi/bindings/android/jniLibs \
    build -p pq-mobile-ffi --release
```

Built against NDK r26b, `minSdk 21`; release profile strips symbols. Drop the
`.so`s into the app's `jniLibs/<abi>/` and the `.kt` into its source set.

For an app, prefer the AAR built by `android/` (see the top-level README): it
runs cargo-ndk itself and adds JNA and the R8 rules, so none of the manual
steps above are needed. Its instrumented tests are the end-to-end Kotlin/JNI
check; they pass on a Snapdragon 680 phone (arm64-v8a) and on an x86_64
emulator.
Remaining: a wider device matrix (battery, thermal, low-end RAM, a 32-bit
`armeabi-v7a` phone).
