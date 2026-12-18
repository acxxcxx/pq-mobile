# pq-mobile — Technical Report

> **Status: pre-release. Not ready to protect anything of value.** The code
> works and the numbers below are measured, but the implementations are not
> independently audited, constant-time behaviour is only partly verified
> (`docs/CONSTANT_TIME.md`), and two design choices are still open (§3, §6) so
> the API may change. `v0.1.0` is a GitHub pre-release only: the crates are
> `publish = false` and the AAR is not on Maven Central. See `SECURITY.md`
> before using any of it.

## 1. Summary

pq-mobile is a small, chain-agnostic library that packages NIST post-quantum
signatures and KEM for mobile applications. The cryptography is **not**
home-grown: the core wraps the vetted RustCrypto implementations behind a single
`no_std` API, adds conformance tests against NIST vectors, and exposes the result
to mobile platforms over a UniFFI boundary (Kotlin and Swift today; Flutter
planned).

The library implements **ML-DSA-65** (FIPS 204) and **ML-KEM-768** (FIPS 203),
passes key-generation and signature-verification known-answer tests, and
cross-compiles to the three common Android ABIs.

The **Rust core** has been benchmarked on a real mid-low-range Android phone,
compiled for `aarch64-linux-android` and run as a native binary. There a
signature takes about **1.8 ms** and a verification about **0.43 ms**, which
says the arithmetic is comfortably fast on an inexpensive ARM handset.

Two things that measurement does **not** show, and which we would rather state
than let a reader assume:

- It did not go through the shipping mobile path. The benchmark links
  `pq-mobile-core` directly, so the `.so` + UniFFI + JNI boundary — including
  copying a 3309-byte signature across it — contributes nothing to these
  figures. The end-to-end cost through that boundary is measured
  separately, on the same phone, in §5.6; it is substantially higher.
- It is a single run on one phone, not a device matrix, and says nothing about
  battery or thermal behaviour.

## 2. Motivation and scope

Operating systems are beginning to expose ML-DSA natively (Android Keystore and
iOS CryptoKit on recent versions). pq-mobile does **not** try to replace those.
Its intended value is in the gaps the platform APIs leave:

- **Older OS versions** that will not get native PQC for years.
- **Schemes outside the platform APIs** (SLH-DSA, Falcon) needed by some
  protocols and chains.
- **Signature-size reduction** (Merkle Tree Ladder Mode, half-aggregation) for
  constrained links — motivated below by the size data.
- **Cross-platform / cross-chain portability** behind one small API.

Whether this gap is large enough to justify a library is one of the questions we
are putting to the community before committing further (§6).

## 3. Design decisions (and their rationale)

| Decision | Rationale | Status |
|---|---|---|
| Wrap RustCrypto `ml-dsa` / `ml-kem` rather than write crypto | Pure-Rust, `no_std`, carries upstream ACVP KATs; avoids home-grown primitives | **Under review** — formally verified stacks (libcrux / HACL\*) are the main alternative (§6-Q1) |
| Secret keys stored in **seed form** (32 B ML-DSA, 64 B d‖z ML-KEM), expanded on use | Smallest at-rest footprint; matches the FIPS key-generation definition | Adopted |
| **Hedged** ML-DSA signing by default (FIPS 204's own default); deterministic only through a separately named method | A phone is a device an attacker can hold, and deterministic lattice signing is the mode fault-injection attacks target. Hedging adds nothing to signature size and is invisible to a verifier. Protocols that genuinely need reproducible bytes keep them by asking explicitly | Adopted — the mode is never implicit; §6-Q2 is what we would still like reviewed |
| **UniFFI** FFI, one byte-oriented API | Generates Kotlin/Swift/Python bindings from one Rust surface; low maintenance | Adopted |
| `no_std` + `alloc` core | Portability to constrained targets; `std` only adds a `std::error::Error` impl | Adopted |

## 4. Conformance (known-answer tests)

On top of the upstream crates' own ACVP KATs, the repository carries an in-tree
harness:

- **LAMPS key-generation vectors** — seed → public key / encapsulation key.
- **NIST ACVP key-generation** — 25 ML-DSA-65 + 25 ML-KEM-768 cases (confirms the
  seed = d‖z key-generation path).
- **NIST ACVP ML-DSA signature-verification** — 15 cases (3 accept / 12 reject),
  exercised with the FIPS 204 context string; verdicts match NIST.

ACVP `sigGen` / `encapDecap` vectors are **not** used, because they assume an
expanded-key / injected-randomness interface, whereas this library's public API
is seed-based with blessed encapsulation; signature and ciphertext encodings are
instead exercised by round-trip tests.

## 5. Benchmarks

Single-thread micro-benchmarks, 200 iterations, 10 % warm-up, release + LTO,
reproducible from `crates/pq-mobile-bench`. **Median** is the meaningful figure.
These are indicative timings, not a certified device matrix — battery, thermal
and multi-device sweeps are later-phase work.

Each iteration signs a **different** message, and both signing modes are
measured separately. This is deliberate: ML-DSA signing is a rejection-sampling
loop whose iteration count depends on the (key, message, randomness) triple, so
timing one fixed message repeatedly samples a single draw from the cost
distribution rather than the distribution itself. An earlier run of ours made
exactly that mistake and read about 4 % optimistic on the device below.

### 5.1 Rust core on a real device

**Xiaomi Redmi Note 11 — Qualcomm Snapdragon 680 (Cortex-A73), Android 13,
arm64-v8a.** Mid-low range, representative of inexpensive handsets.

What ran on the phone is `pq-mobile-bench`, cross-compiled for
`aarch64-linux-android` and pushed over `adb` — a native binary linking
`pq-mobile-core` directly. **No Gradle, no JNI, no UniFFI**: these timings are
the scheme arithmetic on ARM, and exclude whatever the FFI boundary costs.

| scheme | op | median (µs) | mean (µs) |
|---|---|---:|---:|
| ML-DSA-65 | keygen | **581.8** | 586.2 |
| ML-DSA-65 | sign — hedged *(default)* | **1834.2** | 2256.2 |
| ML-DSA-65 | sign — deterministic *(opt-in)* | **1827.7** | 2249.5 |
| ML-DSA-65 | verify | **432.1** | 434.7 |
| ML-KEM-768 | keygen | **70.9** | 71.3 |
| ML-KEM-768 | encaps | **81.4** | 81.6 |
| ML-KEM-768 | decaps | **153.1** | 154.3 |

### 5.2 Developer host (reference)

**x86_64 Windows desktop.** Included for completeness only. Run-to-run variance
on this host is large — two consecutive runs of the same binary reported ML-DSA
key generation at 564 µs and 255 µs — so it is not a basis for precise
comparison, and the device figures above are the ones to cite.

| scheme | op | median (µs) |
|---|---|---:|
| ML-DSA-65 | keygen | 254.9 |
| ML-DSA-65 | sign — hedged / deterministic | 784.6 / 814.6 |
| ML-DSA-65 | verify | 169.4 |
| ML-KEM-768 | keygen / encaps / decaps | 36.2 / 35.9 / 68.7 |

### 5.3 Android emulator (artifact sanity check)

**AVD, android-34, x86_64 on an x86_64 host.** This run only proves the compiled
artifact executes correctly in the Android runtime (bionic, PIE, API 21 binary on
API 34). It is **not** representative of ARM performance, and it predates the
benchmark-harness correction described above, so its signing figure is a single
fixed-message draw in deterministic mode.

| scheme | op | median (µs) |
|---|---|---:|
| ML-DSA-65 | keygen / sign / verify | 348.9 / 733.3 / 358.0 |
| ML-KEM-768 | keygen / encaps / decaps | 47.6 / 47.5 / 118.5 |

### 5.4 Sizes

Keys and outputs, every parameter set. Each number is asserted against the
backend's real output in `tests/parameter_sets.rs`, not copied from the
standard:

| scheme | public key | secret key (seed) | signature / ciphertext | shared secret |
|---|---:|---:|---:|---:|
| ML-DSA-44 | 1312 B | 32 B | 2420 B | — |
| ML-DSA-65 | 1952 B | 32 B | **3309 B** | — |
| ML-DSA-87 | 2592 B | 32 B | 4627 B | — |
| ML-KEM-512 | 800 B | 64 B | 768 B | 32 B |
| ML-KEM-768 | 1184 B | 64 B | 1088 B | 32 B |
| ML-KEM-1024 | 1568 B | 64 B | 1568 B | 32 B |

The seed is 32 B for every ML-DSA set and 64 B for every ML-KEM set, and every
ML-KEM category yields a 32-byte shared secret: the security level changes the
lattice, not the KDF output.

**Binary cost of carrying all six sets.** Stripped Android shared libraries,
release, LTO, `strip = "symbols"`, NDK r26b, `minSdk 21`, both schemes and the
UniFFI scaffolding. The "category 3 only" column was rebuilt from the previous
commit on the same machine with the same toolchain, so the two columns are
comparable rather than quoted from different runs:

| ABI | category 3 only | all six sets | delta |
|---|---:|---:|---:|
| arm64-v8a | 639,632 B | 994,944 B | **+355,312 B (+55.5 %)** |
| armeabi-v7a | 379,928 B | 550,216 B | +170,288 B (+44.8 %) |
| x86_64 | 658,568 B | 966,736 B | +308,168 B (+46.8 %) |

Adding parameter sets costs code size because each set monomorphises its own
copy of the lattice arithmetic. Carried unconditionally that would pull against
this library's own reason to exist — older and smaller devices — so each
parameter set sits behind its own Cargo feature, and an application links only
the sets it calls:

| `arm64-v8a` build | bytes | vs default |
|---|---:|---:|
| default, all six sets | 994,944 | — |
| `--no-default-features --features mldsa-65,mlkem-768` | **639,488** | **−355,456** |
| `--no-default-features --features mldsa-65` | **517,784** | −477,160 |

The middle row is the one that matters: trimming to category 3 lands **144
bytes** from the 639,632-byte baseline that carried nothing else. The extra
parameter sets are therefore genuinely optional rather than nominally so, and a
caller who wants only ML-DSA-65 ends at roughly half the default library.

`mldsa` and `mlkem` remain umbrella features meaning "every parameter set of
this scheme", so an existing `--features mldsa,mlkem` build is unchanged. The
bindings committed under `crates/pq-mobile-ffi/bindings/` describe the default
build; a trimmed build exports fewer functions and needs its own regenerated
bindings.

### 5.5 Observations

- Even on a mid-low phone, ML-DSA-65 signing (~1.8 ms) and verification
  (~0.43 ms) are well within any interactive budget; ML-KEM-768 stays under
  0.16 ms throughout. This is the core's cost; what an app pays through JNI is
  in §5.6, and is still under 2.6 ms for every operation.
- **Hedging is free.** On the phone, hedged signing measured 1834.2 µs against
  1827.7 µs deterministic — a 0.4 % difference, inside the noise — and hedging
  adds nothing to signature size. That removes the performance argument for
  defaulting to deterministic signing; it does not by itself settle the security
  question in §6-Q2.
- Mean sits above median on the signing rows only. That is the rejection-sampling
  tail, not scheduler noise: every other row has mean ≈ median.
- The **size explosion** is the real cost: an ML-DSA-65 signature (3309 B) is
  about 52× an ECDSA signature (64 B). This is the direct justification for the
  planned compression work (half-aggregation, Merkle Tree Ladder Mode).

### 5.6 End to end through JNI, on the same phone

What an application pays: the release build (R8, not debuggable) of
`android/sample`, calling each export through the generated Kotlin bindings
and JNA, on the Redmi Note 11 of §5.1. Same method as the native harness (200
iterations after a 10 % warm-up, a different message per signing iteration);
the figure is the median of three runs' medians. The app cannot be pinned to
a core from `adb`, so the scheduler may use either core type. Raw output:
`docs/results/jni-timing-redmi-note-11-2026-12-15.txt`.

| scheme | op | native (§5.1, µs) | app via JNI (µs) | ratio |
|---|---|---:|---:|---:|
| ML-DSA-65 | keygen | 581.8 | **865.5** | 1.5× |
| ML-DSA-65 | sign — hedged | 1834.2 | **2567.9** | 1.4× |
| ML-DSA-65 | sign — deterministic | 1827.7 | **2349.9** | 1.3× |
| ML-DSA-65 | verify | 432.1 | **873.3** | 2.0× |
| ML-KEM-768 | keygen | 70.9 | **212.6** | 3.0× |
| ML-KEM-768 | encaps | 81.4 | **305.9** | 3.8× |
| ML-KEM-768 | decaps | 153.1 | **426.1** | 2.8× |
| — | a call that throws `PqException.BadLength` | — | **440.5** | — |

- **The boundary costs roughly 140–440 µs a call**, which triples ML-KEM and
  adds 30–100 % to ML-DSA. It grows with the number of byte arrays crossing:
  UniFFI's Kotlin path lowers each `ByteArray` through its own buffer
  allocation and release over JNA, so `verify` (four arrays in) pays most and
  `keygen` (none in) least. Everything still finishes within 2.6 ms.
- **An error is expensive.** A call rejected at once on length costs more than
  a successful ML-KEM key generation, because ART builds a stack trace for
  every Kotlin exception. Validate lengths on the Kotlin side in hot paths.
- **Measure release builds.** The same calls in the debuggable instrumented
  test APK ran 2–5× slower again (e.g. ML-KEM keygen 545 µs, decaps 1113 µs),
  because ART limits JIT for debuggable apps. Figures from a debug build say
  little about production.
- Reducing the boundary cost (fewer crossings per operation, or a direct-
  mapped / JNI-native path instead of JNA) is now on the roadmap; the
  arithmetic is no longer the bottleneck on Android.

## 6. Security considerations, limitations, open questions

Two kinds of limitation are listed here and should not be read as one. Some
are **properties of the design** that a mature release will still have; others
are **evidence not yet gathered**, and `SECURITY.md` records the conditions
under which each is considered closed.

**Inherited ceiling (will not change while this wraps RustCrypto):**

- The wrapped RustCrypto crates carry upstream ACVP KATs but are **not
  independently audited**, and neither is this wrapper. Both crates state it
  themselves — *"never been independently audited! USE AT YOUR OWN RISK!"* —
  and a wrapper cannot offer more assurance than what it wraps. This is
  independent,
  unfunded work and no commercial audit is planned; the project solicits outside
  review instead, on the terms in `SECURITY.md`. Moving this ceiling means
  either an audit of the upstream crates or a formally verified stack (Q1).

**Properties of the design (a 1.0 release will still have these):**

- **Secret keys are not wiped once they leave the library.** The core zeroizes
  its own stack copies of seed material, shared secrets, and pre-drawn
  randomness, the FFI layer zeroizes incoming `secret_key` buffers, and the
  backends zeroize their expanded keys on drop, but keys are handed to callers
  as plain `Vec<u8>`, and every copy a platform binding makes (a Kotlin
  `ByteArray`, for instance) is outside our reach. This is the cost of the
  byte-oriented FFI surface that makes the core portable, not a pending fix.
- **Keys live in application memory, not secure hardware.** No Secure Enclave,
  StrongBox, or biometric gating; an in-process library cannot provide them
  (Q3).
- No scheme outside ML-DSA and ML-KEM is offered yet. Every parameter set of
  those two is available and individually selectable at build time (§5.4).

**Evidence not yet gathered (expected to close):**
- **Constant-time behaviour is only partly validated.** A `dudect` harness
  (`pq-mobile-ct`, with a positive control and null tests) ran on both core
  types of the Snapdragon 680: ML-KEM implicit rejection and encapsulation
  show no secret-dependent timing, and ML-DSA signing is variable-time by
  design. A decapsulation difference that looked ciphertext-dependent on
  2026-12-15 did not survive two further sessions on 2026-12-18: the null
  tests stay clean while every comparison built from a fixed, repeated input
  moves across the threshold between sessions, which points at the
  measurement rather than the implementation. Decapsulation is therefore
  still not claimed to be constant-time, and the harness has not shown that
  it is not. Details and raw output in `docs/CONSTANT_TIME.md`. Whether
  whole-operation dudect can decide this on a non-isolated phone core is now
  the open question (Q5).
- **The FFI boundary is tested on one physical device and an emulator.**
  Instrumented tests in the Android AAR module load the `.so` from an APK and
  call every export through the generated Kotlin bindings and JNA: round
  trips, signing modes, typed errors, the 255-byte context bound, a 4 MiB
  message, concurrent calls, and the NIST ACVP sigVer vectors. An R8-minified
  sample app checks the consumer ProGuard rules. Both pass on the Redmi Note 11
  (arm64-v8a, Android 13) and, in CI, on an x86_64 Android 14 emulator. One
  phone is not a device matrix; `armeabi-v7a` has not run on hardware.
- **Apple platforms are simulator-verified only.** Swift bindings, an
  XCFramework built from the Rust `staticlib`, and a boundary test suite
  mirroring the Android one case for case (including the ACVP sigVer vectors)
  run in CI on an **x86_64** iOS Simulator — GitHub cannot currently allocate
  arm64 macOS runners for this repository, so the `aarch64-apple-ios` slice an
  iPhone would execute is compiled but never run. Nothing has run on a
  physical iPhone, so
  there are no Apple device timings in §5, and keys live in app memory rather
  than the Secure Enclave. CI publishes an unsigned `.ipa` of the sample app
  so a real-device run needs a phone and a free Apple ID, not a Mac.
- **Conformance covers key generation and signature verification only.** There
  are no message-level ACVP sigGen or encapDecap vectors yet, so signing and
  encapsulation outputs are not byte-compared against NIST reference values.
  Deterministic signing would make that possible; it is not done.
- The benchmark is single-thread micro-timing, not a battery / thermal /
  multi-device matrix.

**Open questions put to the PQC community:**

1. Wrap un-audited RustCrypto, or adopt a formally verified stack (libcrux /
   HACL\*) from day one? What are the practical trade-offs?
2. We default to hedged ML-DSA and make deterministic signing an explicitly
   named method. Is that the right split for a phone, and is exposing a
   deterministic mode at all defensible once a protocol asks for reproducible
   bytes?
3. Is a cross-platform app-level library still worthwhile given native OS
   ML-DSA, and where specifically?
4. Are Merkle Tree Ladder Mode and ML-DSA half-aggregation mature enough to
   build on today?
5. What is current best practice for validating constant-time behaviour across
   diverse ARM cores?

These questions are being raised before the design is locked in. This report
will be updated to reflect the outcome.

## 7. Roadmap (abridged)

Phase 1 — ML-DSA-65 + ML-KEM-768 core, KAT harness, Android FFI, real-device
numbers — is **done**. Next: SLH-DSA; signature compression (half-aggregation,
Merkle Tree Ladder Mode); battery/thermal-aware scheduling; an Apple
device run and Flutter
bindings; sample applications; a multi-device benchmark matrix.

## 8. License

Dual-licensed under **MIT OR Apache-2.0**.
