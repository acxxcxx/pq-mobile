# Constant-time testing

> **Summary.** On a Snapdragon 680 phone, on both of its core types, ML-KEM-768
> implicit rejection and encapsulation show no secret-dependent timing.
> Decapsulation produced a small (10–60 ns, ≤ 0.04 %) apparently
> **ciphertext-dependent** difference — but across three sessions that result
> **does not reproduce**, and the evidence now points at the measurement rather
> than at the implementation. See [Reproducibility](#reproducibility-18-december-2026).
> ML-DSA-65 signing is variable-time by design (rejection sampling). None of
> this proves constant-time behaviour: it is statistical evidence from one
> device, wall-clock only, and it does not cover cache or power side channels.

## Method

`crates/pq-mobile-bench/src/bin/pq-mobile-ct.rs` implements the dudect method
(Reparaz, Balasch, Verbauwhede, *Dude, is my code constant time?*, DATE 2017):

- One operation, two input classes, randomly interleaved; every call timed with
  the platform monotonic clock (about 52 ns per tick on Qualcomm SoCs).
- Welch's t-test between the classes, on raw timings and cropped at ten upper
  percentiles (p50 … p99.9) to strip scheduler and interrupt tails. The largest
  `|t|` is reported with its crop and the effect size `Δ` (class 0 minus class
  1 mean, in ns) at that crop.
- `|t| > 4.5`: the classes are distinguishable. `|t| > 10`: clear difference.
- Each input is copied into the same buffer before timing, so memory placement
  does not differ between classes.
- 200,000 timed calls per test (20,000 for ML-DSA signing), after a
  calibration pass of 10 % that also sets the crop thresholds.

Three kinds of check keep the results honest:

| kind | test | expected |
|---|---|---|
| positive control | decapsulation followed by a deliberately variable-time early-exit compare (a few hundred ns) | must report a leak; if not, the harness is blind on that core |
| null tests | two classes drawn from identical distributions (random vs random) | must not report a leak; if they do, the platform gives false positives |
| fixed-vs-fixed | two different fixed inputs, both repeated | separates "this input is slower" from "repeating any input is faster" |

Reproduce on a device:

```sh
cargo ndk -t arm64-v8a build -p pq-mobile-bench --release --bin pq-mobile-ct
adb push target/aarch64-linux-android/release/pq-mobile-ct /data/local/tmp/
adb shell chmod 755 /data/local/tmp/pq-mobile-ct
adb shell taskset 80 /data/local/tmp/pq-mobile-ct all 200000   # pin to one core
adb shell taskset 80 /data/local/tmp/pq-mobile-ct diag-null 200000
```

`all` runs the main tests; the `diag-*` tests run by name (see the source).
Exit status is 1 if a non-informational test leaks and 2 if the positive control
was not detected.

## Device

Xiaomi Redmi Note 11 (2201117TY), Qualcomm Snapdragon 680 (SM6225), Android 13
(API 33). Tests were pinned to one core of each type:

- **big**: cpu7, Cortex-A73 (part `0xd09`), 2.4 GHz
- **little**: cpu3, Kryo 265 Silver (part `0x801`, Cortex-A53 class), 1.9 GHz

Raw output: [`results/ct-redmi-note-11-2026-12-15.txt`](results/ct-redmi-note-11-2026-12-15.txt).

## Results

| test | classes differ in | big `|t|` (Δ ns) | little `|t|` (Δ ns) | reading |
|---|---|---:|---:|---|
| ML-KEM decaps, valid vs invalid ct | whether implicit rejection fires | 1.72 (33) | 2.84 (−3) | no leak detected |
| ML-KEM encaps, fixed vs random `m` | secret `m` only | 4.79 (−4) | 2.77 (−2) | borderline on big, see below |
| ML-KEM encaps, fixed A vs fixed B `m` (3 pairs) | secret `m` only | 1.29 / 1.66 / 1.59 | 1.66 / 1.05 / 1.91 | no leak detected |
| ML-KEM encaps, null | nothing | 1.50 | 1.83 | clean |
| ML-KEM decaps, fixed vs random valid ct | public ct and secret `m` | **42.04 (−58)** | **12.84 (12)** | difference, unresolved |
| ML-KEM decaps, fixed A vs fixed B ct (3 pairs) | public ct and secret `m` | 1.38 / **10.67** / 2.13 | 4.62 / 1.97 / 3.67 | some inputs differ |
| ML-KEM decaps, null | nothing | 1.64 | 2.43 | clean |
| positive control | early-exit compare | 3064.83 | 1556.89 | detected, as required |
| ML-DSA sign (deterministic), fixed vs random msg | message | 225.19 | 215.77 | variable by design |

An earlier run on the big core gave 33.79 for decaps fixed-vs-random, 7.35 for
encaps fixed-vs-random, and 1.26 / 3.02 / 2.96 / 9.57 for the decaps null and
fixed-vs-fixed tests: same picture.

## Reproducibility (18 December 2026)

The table above is one session. Two more were run on 2026-12-18, three days
later, on the same phone with the thermal zone reading 37.0 °C at the start
and end of both. Two binaries were built from the same tree and differ only in
the `ml-kem` version (0.3.7, the version measured on 2026-12-15, and 0.3.8).
Raw output: [`results/ct-redmi-note-11-2026-12-18.txt`](results/ct-redmi-note-11-2026-12-18.txt).

**The controls pass throughout.** Random-vs-random null tests were clean in
all six runs that included one (`|t|` = 1.49, 1.79, 1.72, 1.57, 3.08, 2.02),
as were both encapsulation nulls (1.35, 0.79). The positive control was
detected in every run (`|t|` between 1630 and 5312). The harness is neither
blind nor trigger-happy on this platform.

**`decaps fixed-vs-random-ct` does not reproduce.** Same binary, same core:

| | 12-15 | 12-18 s1 | 12-18 s2 |
|---|---:|---:|---:|
| 0.3.7, Cortex-A73 | 42.04 | 1.58 | 10.45 |
| 0.3.8, Cortex-A73 | — | 55.45 | 36.71 |
| 0.3.7, A53 class | 12.84 | 20.00 | 26.90 |
| 0.3.8, A53 class | — | 30.69 | 10.93 |

**The decisive test.** `diag-fixfix` compares two fixed, repeated ciphertexts
built from fixed seeds, so the inputs are byte-identical between sessions. On
the Cortex-A73:

| pair | 0.3.7 s1 | 0.3.7 s2 | 0.3.8 s1 | 0.3.8 s2 |
|---|---:|---:|---:|---:|
| 1 | **28.66** | 2.59 | 6.40 | 1.92 |
| 2 | 1.93 | **19.15** | 2.75 | 6.04 |
| 3 | **12.85** | 5.25 | 2.61 | 1.08 |

Which pair crosses the threshold moves between sessions. If the time were a
function of the ciphertext value, the same pair would cross it every time.

**Reading.** Every comparison built from a *fixed, repeated* input gives a
`|t|` that varies between sessions; random-vs-random, where both classes have
the same structure, is the only comparison that is consistently clean. That is
the signature of a measurement artefact rather than of data-dependent timing:
a class fed one input over and over occupies cache and predictor state unlike
its comparison class, and how much that is worth depends on conditions this
harness does not control. `fixed-vs-fixed` does not control for it either —
alternating two fixed inputs still produces a state history unlike a random
class. The same pattern was already suspected for encapsulation below; it
applies to decapsulation too.

**This is not a finding about `ml-kem`.** Both versions behave the same way,
and the differences between them are no larger than the differences between
sessions of one version. 0.3.8 is faster on both cores (149.6 vs 156.0 µs big,
216.9 vs 252.3 µs little), which is the only clean result of the comparison.

What this does **not** show is that decapsulation is constant-time. It shows
that whole-operation dudect on a non-isolated phone core did not produce a
reproducible verdict here, in either direction.

## Reading

**Implicit rejection is clean.** Whether decapsulation accepts or rejects a
ciphertext is not visible in its timing on either core. This is the property
FO-transform timing attacks target.

**Encapsulation shows no robust dependence on the secret `m`.** The fixed-vs-
random test sits at the 4.5 threshold on the big core (4.79, then 7.35 in the
earlier run) with an effect of about 4 ns, below one clock tick, while all six
fixed-vs-fixed pairs and both null tests are clean. That pattern fits a small
benefit from repeating one exact input rather than a dependence on the value
of `m`. It is recorded as borderline, not as clean.

**Decapsulation looked ciphertext-dependent, and then did not reproduce.** The
effect was 10–60 ns on a 137–252 µs operation. Two further sessions on
2026-12-18 showed that neither the magnitude nor the affected test is stable,
so the reading below is superseded by
[Reproducibility](#reproducibility-18-december-2026). **Decapsulation is still
not claimed to be constant-time** — nothing here establishes that it is; what
changed is that nothing here establishes that it is not, either.

Two statements from the 2026-12-15 session are **withdrawn**: that the sign of
the effect differs between the cores (on 2026-12-18 every effect on the main
test was negative on both cores), and that the magnitude is a property of the
implementation.

What still holds: the two classes differ in the public ciphertext *and* in the
secret `m` it decrypts to, so a whole-operation test through the public API
could not attribute the time to either even if it were stable. Encapsulation,
which runs the same re-encryption on `m`, is clean. And the upstream source
does no division on secret data (`compress` multiplies by a precomputed
constant), which rules out the KyberSlash pattern specifically.

**ML-DSA signing is variable-time by design.** The rejection-sampling loop runs
a (key, message)-dependent number of times. FIPS 204 and the Dilithium design
treat the iteration count as harmless to reveal, because rejected candidates
are never output. A whole-operation test therefore cannot judge ML-DSA; it
needs per-iteration instrumentation upstream. The test is kept as a second,
large positive control.

## Not covered

- Cache-timing and power/EM side channels; only wall-clock timing is measured.
- Other cores and SoCs. Results from one Snapdragon 680 do not carry over to
  other microarchitectures.
- The JNI path. These tests time the Rust core as a native binary.
- ML-DSA internals below the rejection loop.
