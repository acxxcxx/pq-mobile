# Solana ML-DSA-44 demo

An Android app that holds a Solana account controlled by an ML-DSA-44 key
(SIMD-0759). It gets test tokens, shows what a transfer would do, signs it on the
device and sends it.

It works on **Edgenet only**, Solana's public test network for this format. The
endpoint is fixed, and tokens there have no value. Edgenet can be reset at any
time, which empties the account.

## Build and run

Same requirements as the AAR (see the [top-level README](../../README.md)).

```sh
cd android
./gradlew :solana-demo:assembleRelease             # signed with the debug key
./gradlew :solana-demo:connectedDebugAndroidTest   # needs a device or emulator
adb install solana-demo/build/outputs/apk/release/solana-demo-release.apk
```

Offline timings, logged under the tag `PqMobileSolana`:

```sh
adb shell am start -n io.github.armaxlab.pqmobile.solanademo/.MainActivity --ez timing true
```

## What it shows, and what it does not

- The approval dialog is decoded from the message bytes that are then signed, not
  from the form. Anything other than plain transfers from this account is refused.
- The seed is encrypted with an AES key held by the Android Keystore. Signing
  itself is **not** done in secure hardware: the Keystore has no ML-DSA-44, so the
  seed is in the app's memory while it signs.
- There is no backup or recovery. Uninstalling the app loses the account.

`pq-mobile-solana-ffi` is a separate native library, so apps that use the
`pq-mobile` AAR do not carry it. After changing its Rust surface, regenerate the
Kotlin bindings from the repository root (`.so` on Linux, `.dylib` on macOS):

```sh
cargo build -p pq-mobile-solana-ffi
cargo run -p pq-mobile-ffi --features cli --bin uniffi-bindgen -- \
    generate --no-format --library target/debug/pq_mobile_solana_ffi.dll \
    --language kotlin --out-dir crates/pq-mobile-solana-ffi/bindings/android
```
