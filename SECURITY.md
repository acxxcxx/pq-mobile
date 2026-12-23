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
  wrapper have had a third-party security review. Both upstream crates say so
  themselves, in those words: *"The implementation contained in this crate has
  never been independently audited! USE AT YOUR OWN RISK!"* A wrapper cannot
  promise more assurance than what it wraps, so this is a ceiling pq-mobile
  inherits rather than a gap it can close on its own. An internal review of
  this repository's code and dependencies is in
  [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md); it is not a substitute.
  See [External review](#external-review) for how this project handles that.
- **Constant-time behaviour is only partly verified.** `dudect`-style tests on
  one phone (Snapdragon 680, both core types) find no secret-dependent timing in
  ML-KEM implicit rejection or encapsulation, and ML-DSA signing is
  variable-time by design (rejection sampling). A decapsulation difference that
  looked ciphertext-dependent did not reproduce across three sessions, so no
  verdict on decapsulation is claimed in either direction. Wall-clock timing
  only: cache and power side channels are untested. See
  [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md).

[`ml-dsa`]: https://crates.io/crates/ml-dsa
[`ml-kem`]: https://crates.io/crates/ml-kem

## What it is suitable for today

The warning above says what not to do with this library. It is worth being as
specific about the other side, because "pre-release" is not the same as
"useless", and a scope is more honest than a blanket refusal.

Reasonable today, because none of it puts anything at risk:

- **A comparison implementation for conformance checking.** Checking one
  ML-DSA-65 or ML-KEM-768 implementation against another is exactly the case
  where an unaudited library is still useful: what the check relies on is that
  this is a *different* implementation, not that it is a trusted one. A
  disagreement is a signal to investigate, not a loss. Two limits matter. The
  authority in such a check belongs to the NIST ACVP vectors rather than to
  this library, so a discrepancy should be stated against the vectors. And
  this library's own vector coverage is key generation and signature
  verification only, so it cannot speak authoritatively about signing or
  encapsulation outputs.
- **Measuring what post-quantum cryptography costs on real phones.** The
  benchmark harness and the published figures exist for this, and the numbers
  are reproducible from the repository.
- **Experiments, prototypes and learning**, including integration work meant
  to be redone before anything ships.

Not reasonable today: anything that would lose value, privacy or access if the
library turned out to be wrong. That is the sentence at the top of this file,
and it stands until the table below is cleared.

## When this warning changes

A warning no one can ever lift is not a warning, it is decoration. So the
conditions are written down, and they are checkable by anyone.

**What will not change.** The audit clause stays as long as this library wraps
the RustCrypto crates, because of the ceiling described above. It would move
only if those crates are independently audited, or if pq-mobile adopts a
formally verified stack such as libcrux or HACL\* — the trade-off is open
question 1 in [`docs/REPORT.md`](docs/REPORT.md) §6. Neither is promised here.

**What "do not use this" becomes.** The realistic target is not silence; it is
the same thing the upstream crates say: unaudited, use at your own risk. Five
things stand between here and there, and none of them needs money:

| Gap | Closed when |
|---|---|
| No Apple ARM64 code has ever been executed | the sample app runs on a physical iPhone and the figures are published |
| `armeabi-v7a` has never run on hardware | it runs on a 32-bit device, or the target is declared unsupported |
| Whole-operation `dudect` gives no reproducible verdict on decapsulation | a method that does reproduce on a phone core, or on an isolated board, decides it |
| Conformance covers only key generation and signature verification | message-level ACVP sigGen and encapDecap vectors are replayed through deterministic signing |
| The API can still change | the API is frozen for 1.0 and the crates are published |

Until every row is closed, the sentence at the top of this file stands. When
they are closed, it is replaced rather than deleted, and the specific claims
above move into the record instead of disappearing from it.

## External review

pq-mobile is independent, unfunded work by one person. There is no budget for a
commercial audit, and saying one is planned would be a promise this project
cannot keep. What it can do is keep the claims honest and make review cheap for
anyone willing to do it:

- The wrapper is small and open to inspection: 584 lines in the core, 343 in the
  FFI layer, `#![forbid(unsafe_code)]` throughout, 98 packages pinned in
  `Cargo.lock`. The KAT harness and its vectors are tracked in the repository,
  and the `dudect` harness ships with its raw output in
  [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md), including the one result
  that is unexplained.
- Review from an individual, a university group, a student project, or a vendor
  doing it as practice is as welcome here as a paid engagement, and partial
  review of one file or one claim is worth more than none.
- Design objections belong in a public issue, not the private channel: an
  argument that a decision in [`docs/REPORT.md`](docs/REPORT.md) is wrong is as
  useful as a bug, and §6 of that report lists the questions still open.
- Reviewers are credited in `CHANGELOG.md` unless they ask not to be.

Until such a review exists the statement above stands as written: the
implementations are unaudited, and this documentation will keep saying so.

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
the impact is worse than described, but the facts below are not news. They are
split deliberately: the first group describes how this library is built and
will not change with maturity, the second describes evidence that is missing
today and is expected to arrive.

### Permanent properties of the design

Not pre-release debt. These follow from the architecture, and a 1.0 release
will state them in exactly the same words.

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
  This is the contract, not a defect awaiting a fix: a byte-oriented FFI
  surface is what makes the core portable, and the cost is that lifetime
  management past the boundary belongs to the caller.
- **Keys live in application memory, not in secure hardware.** This is an
  in-process implementation. It offers nothing equivalent to the Secure
  Enclave, StrongBox, or biometric gating, and it never will; an application
  that needs keys which never enter its own address space needs a platform
  API, not this library. The boundary between the two is open question 3 in
  [`docs/REPORT.md`](docs/REPORT.md) §6.
- Only ML-DSA and ML-KEM are offered; no other post-quantum scheme is. Every
  NIST parameter set of those two is available, each behind its own build
  feature, so an application links only the sets it calls.
- `SigScheme::sign` is the hedged (randomized) mode, FIPS 204's default. The
  deterministic mode is reachable as `MlDsa65Scheme::sign_deterministic`; it is
  more exposed to fault-injection attacks and is offered only for protocols
  that require reproducible signature bytes.

### Evidence that is missing today

These are the rows of the table in [When this warning
changes](#when-this-warning-changes). They are expected to close.

- **The FFI boundary is tested on one phone and an emulator.** The Android AAR
  (`android/`) is exercised end to end by instrumented tests that load the
  `.so` from an APK and cross JNI through the generated bindings (including the
  NIST ACVP sigVer vectors), and by an R8-minified sample app. Both pass on a
  Snapdragon 680 phone (arm64-v8a, Android 13) and, in CI, on an x86_64 Android 14
  emulator. One phone is not a device matrix, and `armeabi-v7a` has not run
  on hardware.
- **The Apple boundary has not run on a physical device.** The XCFramework is
  built in CI and the Swift boundary tests, which mirror the Android ones case
  for case, pass on an iOS Simulator. That simulator is **x86_64**: the
  `aarch64-apple-ios` slice is compiled on every run but has never been
  executed. No Apple timings are published for that reason.
- **Conformance covers key generation and signature verification only.** There
  are no message-level ACVP sigGen or encapDecap known-answer tests yet, so
  signing and encapsulation outputs are not byte-compared against NIST vectors.
  Deterministic signing would make that possible; it is not done.
