# pq-mobile

Post-quantum signatures and KEM for mobile — a chain-agnostic, cross-platform
library with a dependency-light Rust core, built so constrained devices can
sign and verify with NIST post-quantum schemes.

> **Status: phase 1 (core schemes + Android FFI).** The `no_std` core defines
> unified traits and wraps **ML-DSA-65** (FIPS 204) and **ML-KEM-768** (FIPS 203)
> behind the `mldsa` / `mlkem` feature flags, using the vetted RustCrypto crates
> (hedged signing by default, deterministic as an explicit opt-in; 32/64-byte
> seeds as the secret-key form). A UniFFI
> surface (`pq-mobile-ffi`) generates Kotlin bindings, and the library
> cross-compiles to Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`). Conformance
> is checked by an in-tree KAT harness (LAMPS key-gen plus NIST ACVP key-gen and
> ML-DSA signature-verification vectors) on top of the upstream crates' own KATs.
> SLH-DSA, signature compression, iOS/Flutter bindings, and the full device
> benchmark matrix come later.

> ⚠️ **Pre-release: do not use this to protect anything of value.** The wrapped
> implementations are not independently audited, constant-time behaviour on real
> hardware is unverified, and the Android FFI path has not yet been run from an
> application. Read [`SECURITY.md`](SECURITY.md) first.

A technical report — design decisions and their rationale, conformance testing,
measured benchmarks, limitations and the open design questions — is in
[`docs/REPORT.md`](docs/REPORT.md).

## Why

OS-native ML-DSA is arriving (Android 17 Keystore, iOS 26 CryptoKit), but only
for ML-DSA, only on recent OS versions, and without signature compression,
SLH-DSA, deterministic Falcon, or battery/thermal-aware scheduling. pq-mobile
targets the rest: older devices, schemes outside the OS APIs, size reduction
(Merkle Tree Ladder Mode, half-aggregation), and chain-agnostic portability.

## Layout

```
crates/
  pq-mobile-core/     # no_std + alloc core: traits, error, rng, ML-DSA / ML-KEM
  pq-mobile-ffi/      # UniFFI surface + generated Kotlin bindings (cdylib)
  pq-mobile-bench/    # single-thread timing harness (host or Android via adb)
```

Planned crates (see roadmap): `pq-mobile-compression`, `pq-mobile-schedule`,
`pq-mobile-cache`, plus iOS / Flutter bindings.

## Build & test

```sh
# Core only, no features: traits alone, zero dependencies.
cargo build -p pq-mobile-core --no-default-features
cargo test  -p pq-mobile-core --no-default-features   # trait-shape smoke tests

# Real ML-DSA / ML-KEM functional tests and KATs.
cargo test --features mldsa,mlkem
cargo clippy --workspace --all-targets --features mldsa,mlkem -- -D warnings
cargo fmt --all --check
```

Note that a bare `cargo test` at the workspace root is *not* the feature-free
build: `pq-mobile-bench` depends on the core with `mldsa,mlkem`, and Cargo's
feature unification turns those on for the whole workspace. Use the
`-p pq-mobile-core --no-default-features` form above to exercise the
dependency-free path.

The `no_std` claim is checked against a target that has no `std` at all, which a
host build cannot do:

```sh
rustup target add thumbv7em-none-eabihf
cargo build -p pq-mobile-core --no-default-features --target thumbv7em-none-eabihf
cargo build -p pq-mobile-core --no-default-features --features mldsa,mlkem \
    --target thumbv7em-none-eabihf
```

Minimum supported Rust version is **1.89**, set by the transitive `keccak`
dependency rather than by this code. CI runs every check above, plus the MSRV
build and the three-ABI Android cross-compile.

The core is `#![no_std]` (uses `alloc`); the `std` feature only adds a
`std::error::Error` impl.

## Design invariants

- Constant-time over secret material (to be `dudect`-tested as schemes land).
- **Signing mode is never implicit.** `SigScheme::sign` is the hedged variant
  where the standard defines one (FIPS 204's own default), because
  deterministic lattice signing is what fault-injection attacks target and a
  phone is a device the attacker can hold. A deterministic variant exists for
  protocols that need reproducible bytes, but only as a method you name
  (`MlDsa65Scheme::sign_deterministic`). Schemes with a floating-point mode
  (e.g. Falcon) will expose no such mode at all.
- Standardized primitives follow FIPS 203/204/205; any self-written NTT or
  Keccak-NEON must pass the same KATs.

## License

Dual-licensed under **MIT OR Apache-2.0**; both `LICENSE-MIT` and
`LICENSE-APACHE` are included. You may use this software under either license.
