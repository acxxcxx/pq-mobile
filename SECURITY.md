# Security policy

## Status of this library

**Do not use pq-mobile to protect anything of value yet.** It is pre-release
software: no version has been tagged, all crates are `publish = false`, and the
API can still change. Two properties a cryptographic library is normally
expected to have are **not** established here:

- **The implementations are not independently audited.** The core wraps the
  RustCrypto [`ml-dsa`] and [`ml-kem`] crates. Those carry NIST ACVP
  known-answer vectors upstream, which is evidence of *functional* correctness,
  not of resistance to side-channel or fault attacks. Neither they nor this
  wrapper have had a third-party security review.
- **Constant-time behaviour on real hardware is unverified.** We have not yet
  run `dudect`-style testing on any ARM core. The intent is that no branch or
  memory access depends on secret data, but intent is not measurement.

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
  ML-KEM-768). Internally we zeroize our own stack copies (including shared
  secrets and pre-drawn randomness), incoming FFI `secret_key` buffers, and the
  backends zeroize their expanded keys on drop, but the `Vec` handed to the
  caller — and every copy a platform binding makes of it, such as a Kotlin
  `ByteArray` — is the caller's to clear. Over the UniFFI boundary that copy is
  unavoidable today. Treat secret keys as hot memory and clear them yourself.
- **The FFI boundary is tested on an emulator only.** The Android AAR
  (`android/`) is exercised end to end by instrumented tests that load the
  `.so` from an APK and cross JNI through the generated bindings (including the
  NIST ACVP sigVer vectors), and by an R8-minified sample app. CI runs these on
  an x86_64 Android 14 emulator. They have **not** yet run on a physical ARM
  device, and the boundary's cost is not benchmarked.
- **No iOS build.** Needs macOS tooling we do not have yet.
- Only the NIST category-3 parameter sets are exposed (ML-DSA-65, ML-KEM-768).
- `SigScheme::sign` is the hedged (randomized) mode, FIPS 204's default. The
  deterministic mode is reachable as `MlDsa65Scheme::sign_deterministic`; it is
  more exposed to fault-injection attacks and is offered only for protocols
  that require reproducible signature bytes.
