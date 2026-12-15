# Security policy

## Status of this library

**Do not use pq-mobile to protect anything of value yet.** It is pre-release
software: `v0.1.0` is a GitHub pre-release only, the crates are
`publish = false` (not on crates.io), and the API can still change. Two properties a cryptographic library is normally
expected to have are **not** established here:

- **The implementations are not independently audited.** The core wraps the
  RustCrypto [`ml-dsa`] and [`ml-kem`] crates. Those carry NIST ACVP
  known-answer vectors upstream, which is evidence of *functional* correctness,
  not of resistance to side-channel or fault attacks. Neither they nor this
  wrapper have had a third-party security review. An internal review of this
  repository's own code and dependencies is in
  [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md); it is not a substitute.
- **Constant-time behaviour is only partly verified.** `dudect`-style tests on
  one phone (Snapdragon 680, both core types) find no secret-dependent timing in
  ML-KEM implicit rejection or encapsulation, but ML-KEM decapsulation shows a
  10–60 ns ciphertext-dependent variation whose cause is not yet identified,
  and ML-DSA signing is variable-time by design (rejection sampling). Wall-clock
  timing only: cache and power side channels are untested. See
  [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md).

[`ml-dsa`]: https://crates.io/crates/ml-dsa
[`ml-kem`]: https://crates.io/crates/ml-kem

## Reporting a vulnerability

Please report privately, **not** through a public issue or pull request:

- Open a draft advisory through GitHub's private vulnerability reporting on this
  repository (Security → Report a vulnerability). This is the preferred route:
  it keeps the report, the discussion and the fix in one place.

Please include what you need to make the problem reproducible: affected version
or commit, target platform, and a test case if you have one. If the finding is
in one of the wrapped upstream crates rather than in this wrapper, say so — it
will need to go to the RustCrypto maintainers as well, and we will coordinate.

We will acknowledge a report and say whether we can reproduce it. Because this
is a pre-release project maintained by one person, please do not expect a
same-day response. If you plan to disclose publicly, tell us your intended
date and we will work to it rather than ask you to wait indefinitely.

## What is in scope

- Anything in this repository: the core wrappers, the KAT harness, the UniFFI
  surface, the benchmark harness, and the build configuration.
- Incorrect or misleading security claims in the documentation. A README that
  overstates what has been proven is a real defect, and we would rather hear it
  from you than from a user who trusted it.

## Known limitations you do not need to report

These are already understood and recorded; a report is welcome if you can show
the impact is worse than described, but the facts below are not news.

- **Secret keys are not wiped by this library once they leave it.** Keys are
  returned as plain `Vec<u8>` in seed form (32 B for ML-DSA-65, 64 B for
  ML-KEM-768). Internally we zeroize, on a best-effort basis, our own copies of
  seeds, shared secrets and pre-drawn randomness, incoming FFI `secret_key`
  buffers, and the backends zeroize their expanded keys on drop. Best effort:
  `ml-kem` takes the seed by value, and the compiler may copy or spill values
  where `zeroize` cannot reach them. The `Vec` handed to the
  caller, and every copy a platform binding makes of it, such as a Kotlin
  `ByteArray`, is the caller's to clear. Over the UniFFI boundary that copy is
  unavoidable today. Treat secret keys as hot memory and clear them yourself.
- **The FFI boundary is tested on one phone and an emulator.** The Android AAR
  (`android/`) is exercised end to end by instrumented tests that load the
  `.so` from an APK and cross JNI through the generated bindings (including the
  NIST ACVP sigVer vectors), and by an R8-minified sample app. Both pass on a
  Redmi Note 11 (arm64-v8a, Android 13) and, in CI, on an x86_64 Android 14
  emulator. One phone is not a device matrix, and `armeabi-v7a` has not run
  on hardware.
- **No iOS build.** Needs macOS tooling we do not have yet.
- Only the NIST category-3 parameter sets are exposed (ML-DSA-65, ML-KEM-768).
- `SigScheme::sign` is the hedged (randomized) mode, FIPS 204's default. The
  deterministic mode is reachable as `MlDsa65Scheme::sign_deterministic`; it is
  more exposed to fault-injection attacks and is offered only for protocols
  that require reproducible signature bytes.
