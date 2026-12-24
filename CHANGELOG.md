# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **`pq-mobile-solana`, an experimental crate for Solana's ML-DSA-44 signers
  (SIMD-0759).** It derives a key, address and bump from a 32-byte wallet seed,
  builds and strictly parses v2 messages, signs them with the address as the
  ML-DSA context string, and encodes the typed signatures. Signing refuses
  bytes that are not a v2 message requiring that signer. Checked byte for byte
  against an experimental release of `@solana/kit`: 32 addresses and 5 signed
  transactions. For test networks only: the proposal is not active on mainnet
  and may still change. The core stays chain-agnostic, and the `pq-mobile-ffi`
  bindings and the AAR do not carry this crate.
- **`android/solana-demo`, an app that holds an ML-DSA-44 account on Solana's
  Edgenet.** It decodes the transfer to approve from the bytes that will be
  signed, and offers nothing it cannot explain. It reaches the crate above
  through `pq-mobile-solana-ffi`, a separate native library with its own Kotlin
  bindings, and the JNI tests replay the `@solana/kit` vectors.
- **Mobile Wallet Adapter in the Solana demo.** Other apps on the phone can ask
  the ML-DSA-44 account for a transfer, and `android/solana-demo-dapp` is one that
  does. The signer crate gains `Transaction::unsigned` and `Transaction::id` for
  it, both checked against `@solana/kit`.
- **Public key from seed for ML-DSA.** `MlDsa44Scheme::public_key` and its
  category 3 and 5 siblings, exported as `mldsa44_public_key`,
  `mldsa65_public_key` and `mldsa87_public_key`. Until now the only way to
  obtain a public key was to generate a new pair, so a wallet holding a
  backed-up seed, or one derived by a protocol's own rule, could sign with it
  but not learn its address. Checked against the 25 NIST ACVP keyGen vectors of
  each set in Rust, and the same vectors are replayed through the Kotlin and
  Swift bindings, which previously had no function that accepted a seed.
- **Every parameter set of both schemes.** ML-DSA gains category 2 and 5
  (`MlDsa44Scheme`, `MlDsa87Scheme`) alongside category 3, and ML-KEM gains
  category 1 and 5 (`MlKem512Scheme`, `MlKem1024Scheme`). No new dependency and
  no new algorithm: the wrapped RustCrypto crates already contained all six, and
  only category 3 was being exposed. Category 3 remains the default to reach for.
- The FFI surface exports each set under its own name (`mldsa44_*`,
  `mldsa87_*`, `mlkem512_*`, `mlkem1024_*`), so the `v0.1.0` names
  (`mldsa65_*`, `mlkem768_*`) are unchanged and no consumer has to be rewritten
  to gain the others. A parameter set is therefore a compile-time choice in
  every binding, not a runtime argument that could be passed wrongly.
- NIST ACVP vectors for all six sets: 25 keyGen cases each for ML-DSA-44/65/87
  and ML-KEM-512/768/1024, and 15 sigVer cases each for the three ML-DSA sets.
  The extractor was validated by regenerating the three category-3 files
  byte-for-byte identically to the committed ones.
- `tests/parameter_sets.rs`: every declared key, signature and ciphertext
  length is asserted against the backend's real output, parameter sets are
  checked to reject each other's keys, and implicit rejection is verified for
  each ML-KEM set.

- **A Cargo feature per parameter set**, so the extra sets are genuinely
  optional. Measured on `arm64-v8a`: the default build carrying all six is
  994,944 B; `--no-default-features --features mldsa-65,mlkem-768` is
  **639,488 B**, which lands 144 bytes from the 639,632-byte baseline that
  carried category 3 alone; `--features mldsa-65` alone is 517,784 B. `mldsa`
  and `mlkem` stay as umbrellas meaning every set of their scheme, so an
  existing `--features mldsa,mlkem` build is unchanged.

- `docs/results/ct-snapdragon-680-2026-12-18.txt`: raw output of two further
  constant-time sessions, including the diagnostics that the first session did
  not run.
- **Apple platform support.** Generated Swift bindings (tracked, with a CI
  drift check like the Kotlin ones), an XCFramework assembled from the Rust
  `staticlib` for `aarch64-apple-ios` plus the fused simulator slices, and a
  root `Package.swift` for SwiftPM.
- `apple/Tests/PqMobileTests`: the boundary tests for this platform, mirroring
  the Android `JniBoundaryTest` case for case, including replaying the NIST
  ACVP signature-verification vectors through the Swift bindings. They run on
  an **iOS Simulator** in CI.
- `apple/Sample`: an iOS app that self-checks, replays the ACVP vectors on
  device and times every export, reporting `ProcessInfo.thermalState` and Low
  Power Mode so throttled and cool runs cannot be confused. CI publishes it as
  an **unsigned `.ipa`**, so it can be re-signed with a free Apple ID and
  sideloaded without a paid Apple Developer membership.
- `pq-mobile-ffi` now also builds as a `staticlib`, which is what the
  XCFramework links. The Android `cdylib` is unchanged.

- **A release workflow** (`.github/workflows/release.yml`). Pushing a `v*` tag
  now builds the published artifacts itself, after checking that the tag, the
  three `crates/*/Cargo.toml` versions and `android/gradle.properties` all agree
  and that the format, lint and known-answer gates pass **on the tagged tree**,
  which a tag pointing at an untested commit would otherwise skip. Neither
  mobile artifact is packaged before the tests that cross its own FFI boundary
  have run against it: the instrumented JNI tests on an emulator for the AAR,
  the Swift tests on a simulator for the XCFramework. It attaches
  the AAR, the Maven layout, the Apple XCFramework, the unsigned sample `.ipa`,
  `SHA256SUMS` and a build-provenance attestation, takes its notes from the
  changelog section for that version, and marks the release a pre-release while
  `SECURITY.md` still lists open de-escalation rows. `workflow_dispatch` runs
  everything except the publishing step, so the workflow can be exercised
  without cutting a release. `v0.1.0` was assembled by hand.

### Changed
- `docs/REPORT.md` §5.4 now records the **measured** binary cost of each
  parameter set combination, against a baseline rebuilt from the previous
  commit on the same machine with the same toolchain.
- **The ML-KEM decapsulation timing result is withdrawn.** Two sessions on
  2026-12-18 show that the apparent ciphertext-dependent difference does not
  reproduce: the null tests stay clean and the positive control fires, but
  every comparison built from a fixed, repeated input crosses the threshold in
  one session and not the next, with byte-identical inputs. `SECURITY.md`,
  `README.md`, `docs/REPORT.md` and `docs/CONSTANT_TIME.md` now say that
  decapsulation is undecided rather than suspect, and the claim that the
  effect's sign differs between core types is withdrawn. Measured against
  `ml-kem` 0.3.7 and 0.3.8; neither is implicated.
- `SECURITY.md` gains an **External review** section. The audit status is
  unchanged and still stated plainly; what is new is that the project says it
  is independent and unfunded, that no commercial audit is planned, and on what
  terms it asks for outside review instead. `README.md`, `docs/REPORT.md` and
  `docs/SECURITY_REVIEW.md` point at it rather than implying an audit is
  pending.
- `SECURITY.md` gains **What it is suitable for today**, which scopes the
  warning instead of leaving it blanket: a comparison implementation for
  conformance checking against another ML-DSA / ML-KEM implementation,
  measuring what post-quantum cryptography costs on real phones, and
  experiments. It also records the two limits of that first use — the authority
  in such a check belongs to the NIST ACVP vectors, not to this library, and
  this library's vector coverage is key generation and signature verification
  only.
- The pre-release warning is now **falsifiable**. `SECURITY.md` gains a **When
  this warning changes** section: a five-row table of the evidence gaps that
  stand between "do not use this" and the weaker statement the upstream crates
  make, each with the condition that closes it. None of them needs funding.
- Limitations are split into **properties of the design** and **evidence not
  yet gathered**, in both `SECURITY.md` and `docs/REPORT.md`. Secret keys not
  being wiped after they leave the library, and keys living in application
  memory rather than secure hardware, are now stated as permanent consequences
  of a byte-oriented FFI surface — a 1.0 release will say the same thing — and
  no longer sit in a list that reads as pending work.
- The audit clause is now explained as an **inherited ceiling**: both wrapped
  crates state that they have never been independently audited, and a wrapper
  cannot promise more assurance than what it wraps. Quoted where it is claimed.
- Missing message-level ACVP sigGen / encapDecap coverage is recorded as a
  limitation in its own right rather than only in the technical report.
- `SECURITY.md` no longer claims there is no iOS build; it now describes the
  Apple boundary as simulator-only on an x86_64 simulator, with the
  `aarch64-apple-ios` slice compiled but never executed.

### Notes
- Apple support is **simulator-verified only**. Nothing here has run on a
  physical iPhone yet, and keys are in app memory, not the Secure Enclave.
- `Package.swift` resolves only after `apple/scripts/build-xcframework.sh` has
  produced the binary target, because that framework is a build output and is
  not committed — the same rule the Android `.so` files follow.

### Fixed
- **The unsigned iOS sample app could not be installed.** Its test vectors sat in a
  `Resources` folder at the root of the app, which made iOS report "Missing bundle
  ID". They are now in the root itself, and CI checks the layout. No release
  carried the broken build.

## [0.1.0] - 2026-12-15

First pre-release. Not audited; see `SECURITY.md` before using it.

### Added
- `pq-mobile-core` (`no_std` + `alloc`): unified `SigScheme` / `KemScheme` traits,
  `Error` (including `ContextTooLong`, `SigningFailed`, and `Rng`), and a minimal
  fallible `CryptoRng` abstraction.
- **ML-DSA-65** (FIPS 204) and **ML-KEM-768** (FIPS 203) behind the `mldsa` /
  `mlkem` feature flags, wrapping the vetted RustCrypto `ml-dsa` and `ml-kem`
  crates. Seed-based secret keys (32 B / 64 B) and ML-KEM encapsulation over the
  upstream "blessed" RNG path.
- ML-DSA signing modes made explicit: `SigScheme::sign` is the **hedged**
  variant (the FIPS 204 default), and the deterministic variant is reachable
  only as `MlDsa65Scheme::sign_deterministic` / `mldsa65_sign_deterministic`.
  Hedging is the conservative default on mobile, where deterministic lattice
  signing is the mode exposed to fault-injection attacks; reproducible bytes
  remain available for protocols that require them.
- FIPS 204 context string (`ctx`) parameter on `SigScheme::sign` /
  `sign_deterministic` / `verify`, length-checked against the 255-byte bound
  before reaching the backend (`Error::ContextTooLong` /
  `PqError::ContextTooLong`).
- Known-answer tests: LAMPS key-generation vectors plus NIST ACVP key-generation
  (25 ML-DSA + 25 ML-KEM) and ML-DSA signature-verification (3 accept / 12 reject)
  vectors.
- `pq-mobile-ffi` (UniFFI 0.29): one byte-oriented API over the core, with
  generated Kotlin bindings, fallible OS CSPRNG error mapping (`PqError::Rng`,
  no panic across FFI), and a host-side `uniffi-bindgen` CLI.
- `pq-mobile-bench`: single-thread timing harness, labelled with the compiled
  target so the same binary reports honestly on host or on an Android device.
  Reports both ML-DSA signing modes (`sign/hdg`, `sign/det`).
- Android cross-compilation producing `arm64-v8a`, `armeabi-v7a`, and `x86_64`
  shared libraries via `cargo-ndk` (NDK r26b, minSdk 21).
- Secret material is zeroized internally: the core wipes its own stack copies
  of seeds, shared secrets, and pre-drawn randomness, `pq-mobile-ffi` zeroizes
  incoming `secret_key` buffers, and the backends' `zeroize` features are
  enabled so expanded keys are cleared on drop. Secret keys handed to a caller
  as `Vec<u8>` remain the caller's to clear.
- `#![forbid(unsafe_code)]` on all three crates (there was no `unsafe`; the
  compiler now enforces it).
- Tests for the `pq-mobile-ffi` exports: round-trips, signing-mode selection,
  the `false`-versus-error contract on verification, typed errors for malformed
  input, and a check that the OS randomness source actually varies. These cover
  the functions as Rust; the JNI boundary is covered by the Android
  instrumented tests below.
- `SECURITY.md`: private vulnerability reporting, plus an explicit list of what
  is *not* established (no independent audit, constant-time only partly verified, FFI path
  tested on one phone and an emulator).
- GitHub Actions CI covering formatting, Clippy (with schemes, without
  features, `--features std`, and `pq-mobile-ffi --features cli`), tests
  (including `--features std`), a Kotlin bindings drift check, rustdoc, a
  `no_std` build for `thumbv7em-none-eabihf`, the MSRV build and test
  compilation, and the three-ABI Android cross-compile.
- Android library module (`android/`, Gradle): one AAR with the generated
  Kotlin bindings, `libpq_mobile_ffi.so` for `arm64-v8a` / `armeabi-v7a` /
  `x86_64` built from source by cargo-ndk during the Gradle build, JNA as an
  `aar` dependency, and consumer R8 rules. Publishes a Maven layout as
  `io.github.armaxlab:pq-mobile-android`.
- Instrumented tests that cross the JNI boundary: round trips and FIPS sizes,
  signing modes, `false`-versus-error on verification, typed exceptions, the
  context-length bound, implicit rejection in ML-KEM, a 4 MiB message,
  concurrent calls from 8 threads, and the NIST ACVP ML-DSA sigVer vectors.
- `android/sample`: a minimal app whose R8-minified release build self-checks
  sign, verify and KEM on launch, proving the consumer rules.
- CI job building the AAR and sample, running Android lint, and running the
  instrumented tests and the sample check on an x86_64 API 34 emulator.
- `pq-mobile-ct`: a dudect-style constant-time harness (Welch t-test with
  percentile cropping) with a positive control, null tests and fixed-vs-fixed
  diagnostics. Results from both core types of a Snapdragon 680 are in
  `docs/CONSTANT_TIME.md`, raw output in `docs/results/`.
- End-to-end JNI results on a physical phone (Snapdragon 680, arm64-v8a,
  Android 13): the 11 instrumented JNI tests and the R8-minified sample pass;
  a `--ez timing true` mode in the sample app measures each export from a
  release build. JNI adds roughly 140-440 µs a call (ML-KEM about 3x native,
  ML-DSA 1.3-2x); `docs/REPORT.md` §5.6, raw output in `docs/results/`.
- `docs/SECURITY_REVIEW.md`: an internal (not independent) review of this
  repository's code, its dependencies (`cargo audit`), and the timing results.
- `.gitattributes` normalizing line endings and marking the raw KAT vectors
  binary.

### Fixed
- Seed handling no longer leaves an unwiped array copy on the stack:
  `MlDsa65Scheme::keypair` draws straight into a `Zeroizing<B32>`, and
  `MlKem768Scheme::decapsulate` copies the seed straight into a
  `Zeroizing<[u8; 64]>`. One by-value copy into `ml-kem`'s `from_seed` remains.

### Notes
- Published as a GitHub pre-release only: the crates stay `publish = false`
  (not on crates.io) and the AAR is not on Maven Central.
- MSRV is **1.89**, set by the transitive `keccak 0.2.3` dependency rather than
  by this code. Verified by CI.
- `Cargo.lock` is committed: the workspace ships binaries, and the benchmark
  figures are only reproducible against a fixed dependency set.
- `docs/REPORT.md` §5.1-5.5 time the **Rust core as a native binary**; §5.6
  times the same operations from a release app through JNI, which is
  1.3-3.8x slower.
- The wrapped PQC crates carry upstream ACVP KATs but are **not** independently
  audited.
- `no_std` is verified by building for `thumbv7em-none-eabihf`, both bare and
  with both schemes enabled.

[Unreleased]: https://github.com/armaxlab/pq-mobile/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/armaxlab/pq-mobile/releases/tag/v0.1.0
