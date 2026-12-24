# Solana ML-DSA-44 demo

An Android app that holds a Solana account controlled by an ML-DSA-44 key
(SIMD-0759). It gets test tokens, shows what a transfer would do, signs it on the
device and sends it.

It works on **Edgenet only**, Solana's public test network for this format. The
endpoint is fixed, and tokens there have no value. Edgenet can be reset at any
time, which empties the account.

## Demo video

77 seconds, no sound. The wallet signs and sends a transfer of its own, then
`solana-demo-dapp` asks it for one through Mobile Wallet Adapter. Recorded in real
time on the phone described [below](#tested-on-a-phone).

https://github.com/user-attachments/assets/69475efe-2553-4ff3-8993-9aa7e71bd236

## Build and run

Same requirements as the AAR (see the [top-level README](../../README.md)).

```sh
cd android
./gradlew :solana-demo:assembleRelease             # signed with the debug key
adb install solana-demo/build/outputs/apk/release/solana-demo-release.apk

# Need a device or emulator. The first replays the kit vectors through JNI.
./gradlew :pq-mobile-solana:connectedDebugAndroidTest
./gradlew :solana-demo:connectedDebugAndroidTest
```

Offline timings, logged under the tag `PqMobileSolana`:

```sh
adb shell am start -n io.github.armaxlab.pqmobile.solanademo/.MainActivity --ez timing true
```

## With another app: Mobile Wallet Adapter

The demo is also a [Mobile Wallet Adapter](https://github.com/solana-mobile/mobile-wallet-adapter)
2.0 wallet, for apps on the same phone. `solana-demo-dapp` is such an app. It
holds no keys, and asks for a transfer from the account to itself:

```sh
./gradlew :solana-demo-dapp:assembleRelease
adb install solana-demo-dapp/build/outputs/apk/release/solana-demo-dapp-release.apk
```

Put test SOL in the wallet first. The protocol was written for Ed25519 accounts,
so a few answers are this demo's own:

| The protocol says | An ML-DSA-44 account | This demo |
|---|---|---|
| An account's `address` is its public key | The address is derived from a hash of the key | Returns the 32-byte address |
| `sign_and_send_transactions` returns signatures | The network identifies a v2 transaction by a hash of its message | Returns that 32-byte ID followed by 32 bytes of `0xff`, which RPC nodes accept in base58 like a signature |
| Chains are mainnet, testnet and devnet | Only Edgenet accepts these transactions today | Uses `solana:edgenet` and refuses all others |
| `sign_messages` is mandatory | SIMD-0759 covers transactions only, and the [message format proposed for Wallet Standard](https://github.com/amilz/wallet-standard/pull/1) is a draft | Always declines |

Connections from another device are not supported.

## Tested on a phone

On 24 December 2026, on a Snapdragon 680 with Android 13 (arm64-v8a), with the
release builds except for the instrumented tests:

- The app got test SOL from the faucet, then signed and sent a transfer that
  Edgenet finalized.
- `solana-demo-dapp` got a transfer approved, signed and sent by the wallet, also
  finalized. Declining the connection or the transaction reached it as an error.
- The instrumented tests of both modules passed.

Times in ms, JNI included, as the lowest and highest of three runs of the offline
timings above, 200 iterations each:

| Step | Median | 90th percentile |
|---|---|---|
| Seed to address | 1.2–2.9 | 1.3–5.0 |
| Build a transfer message | 0.7 | 0.8 |
| Decode a message for review | 0.4 | 0.4–0.5 |
| Seed and message to signed transaction | 2.6–3.0 | 4.4–4.9 |

## What it shows, and what it does not

- The approval dialog is decoded from the message bytes that are then signed, not
  from the form. Anything other than plain transfers from this account is refused.
- The seed is encrypted with an AES key held by the Android Keystore. Signing
  itself is **not** done in secure hardware: the Keystore has no ML-DSA-44, so the
  seed is in the app's memory while it signs.
- There is no backup or recovery. Uninstalling the app loses the account.

The native code and bindings come from `android/pq-mobile-solana`, so apps that
use the `pq-mobile` AAR do not carry it. After changing its Rust surface,
regenerate the Kotlin bindings from the repository root (`.so` on Linux, `.dylib`
on macOS):

```sh
cargo build -p pq-mobile-solana-ffi
cargo run -p pq-mobile-ffi --features cli --bin uniffi-bindgen -- \
    generate --no-format --library target/debug/pq_mobile_solana_ffi.dll \
    --language kotlin --out-dir crates/pq-mobile-solana-ffi/bindings/android
```
