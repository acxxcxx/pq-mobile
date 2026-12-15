//! dudect-style constant-time test for the pq-mobile schemes.
//!
//! Method (Reparaz, Balasch, Verbauwhede, "Dude, is my code constant time?",
//! DATE 2017): run one operation on inputs from two classes, randomly
//! interleaved, time every call, and apply Welch's t-test to the two timing
//! distributions, both raw and cropped at a set of upper percentiles (cropping
//! removes the scheduler/interrupt tail that otherwise hides small effects).
//! `|t| > 4.5` is the conventional threshold for "the classes are
//! distinguishable"; `|t| > 10` is a clear leak.
//!
//! What this can and cannot show: a large `|t|` is evidence of a timing
//! difference between the classes on this core. A small `|t|` after many
//! measurements is evidence of *no detectable* difference at this resolution
//! (std's monotonic clock, ~52 ns ticks on Qualcomm SoCs) and sample size. It
//! is not a proof of constant-time behaviour, and it says nothing about cache
//! or power side channels.
//!
//! Each test is chosen so that the two classes differ **only in secret data**.
//! Anything else that differs (public inputs that drive rejection sampling of
//! the public matrix, for example) would show up as a false leak.
//!
//! Usage: `pq-mobile-ct [test|all] [measurements]` (default: all, 200000).
//! Tests: kem-decaps-invalid, kem-decaps-ct, kem-encaps-m, dsa-sign-msg, control,
//! and the diagnostics diag-null, diag-fixfix-{1,2,3}, diag-encaps-null,
//! diag-encaps-fixfix-{1,2,3} (not run by `all`).
//! Exit status: 1 if a non-informational test leaks, 2 if the positive control
//! was not detected.
//! Pin to one core on Android with `taskset <mask>`.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::hint::black_box;
use std::time::Instant;

use pq_mobile_core::{CryptoRng, Error, KemScheme, MlDsa65Scheme, MlKem768Scheme, SigScheme};

/// SplitMix64. Selects classes and generates test inputs; not a CSPRNG and does
/// not need to be one here.
struct TestRng(u64);

impl TestRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl CryptoRng for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        for chunk in dest.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        Ok(())
    }
}

/// Replays fixed bytes: makes the encapsulation message `m` a chosen value.
struct FixedRng<'a>(&'a [u8]);

impl CryptoRng for FixedRng<'_> {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        for (d, s) in dest.iter_mut().zip(self.0.iter().cycle()) {
            *d = *s;
        }
        Ok(())
    }
}

/// Running mean/variance (Welford).
#[derive(Clone, Copy, Default)]
struct Moments {
    n: f64,
    mean: f64,
    m2: f64,
}

impl Moments {
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let d = x - self.mean;
        self.mean += d / self.n;
        self.m2 += d * (x - self.mean);
    }

    fn var(&self) -> f64 {
        if self.n < 2.0 {
            0.0
        } else {
            self.m2 / (self.n - 1.0)
        }
    }
}

fn welch_t(a: &Moments, b: &Moments) -> f64 {
    let se = (a.var() / a.n + b.var() / b.n).sqrt();
    if se == 0.0 {
        0.0
    } else {
        (a.mean - b.mean) / se
    }
}

/// Upper-tail crop points, as fractions of the pooled distribution.
const CROPS: [f64; 10] = [0.50, 0.70, 0.80, 0.90, 0.95, 0.97, 0.98, 0.99, 0.995, 0.999];

struct Report {
    name: &'static str,
    n: usize,
    mean_us: [f64; 2],
    max_t: f64,
    at: &'static str,
    /// Class 0 minus class 1 mean, in ns, at the crop where |t| peaked: the
    /// size of the effect, as opposed to `max_t`, its significance.
    delta_ns: f64,
}

/// Runs `n` timed calls of `op(class, i)`, after `n / 10` untimed calibration
/// calls that also set the crop thresholds. `prepare(class, i)` runs outside
/// the timed region and must leave the input in the same buffer for both
/// classes, so memory placement does not differ by class.
fn dudect<P, O>(name: &'static str, n: usize, seed: u64, mut prepare: P, mut op: O) -> Report
where
    P: FnMut(usize, usize),
    O: FnMut(),
{
    let mut rng = TestRng(seed);
    let calib = (n / 10).max(1000);

    let mut pooled = Vec::with_capacity(calib);
    for i in 0..calib {
        let class = (rng.next_u64() & 1) as usize;
        prepare(class, i);
        let t = Instant::now();
        op();
        pooled.push(t.elapsed().as_nanos() as f64);
    }
    pooled.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let thresholds: Vec<f64> = CROPS
        .iter()
        .map(|p| pooled[((pooled.len() as f64 * p) as usize).min(pooled.len() - 1)])
        .collect();

    // [0] = uncropped, [1..] = cropped at each threshold.
    let mut stats = vec![[Moments::default(); 2]; CROPS.len() + 1];
    for i in 0..n {
        let class = (rng.next_u64() & 1) as usize;
        prepare(class, i);
        let t = Instant::now();
        op();
        let dt = t.elapsed().as_nanos() as f64;
        stats[0][class].push(dt);
        for (k, th) in thresholds.iter().enumerate() {
            if dt < *th {
                stats[k + 1][class].push(dt);
            }
        }
    }

    const LABELS: [&str; 11] = [
        "raw", "p50", "p70", "p80", "p90", "p95", "p97", "p98", "p99", "p99.5", "p99.9",
    ];
    let (mut max_t, mut at, mut delta_ns) = (0.0f64, LABELS[0], 0.0f64);
    for (k, s) in stats.iter().enumerate() {
        // Skip crops too thin to give a stable estimate.
        if s[0].n < 1000.0 || s[1].n < 1000.0 {
            continue;
        }
        let t = welch_t(&s[0], &s[1]);
        if t.abs() > max_t.abs() {
            max_t = t;
            at = LABELS[k];
            delta_ns = s[0].mean - s[1].mean;
        }
    }
    Report {
        name,
        n,
        mean_us: [stats[0][0].mean / 1000.0, stats[0][1].mean / 1000.0],
        max_t,
        at,
        delta_ns,
    }
}

const POOL: usize = 1024;

/// Decapsulation, one key: class 0 = valid ciphertexts, class 1 = uniformly
/// random well-sized ciphertexts (FIPS 203 implicit rejection). The FO
/// re-encryption compare and the reject-key selection must not branch on the
/// outcome.
fn mlkem_decaps_valid_vs_invalid(n: usize) -> Report {
    let mut rng = TestRng(1);
    let (pk, sk) = MlKem768Scheme::keypair(&mut rng).unwrap();
    let valid: Vec<Vec<u8>> = (0..POOL)
        .map(|_| MlKem768Scheme::encapsulate(&mut rng, &pk).unwrap().0)
        .collect();
    let invalid: Vec<Vec<u8>> = (0..POOL)
        .map(|_| {
            let mut c = vec![0u8; MlKem768Scheme::CIPHERTEXT_LEN];
            rng.fill_bytes(&mut c).unwrap();
            c
        })
        .collect();
    let ct = RefCell::new(vec![0u8; MlKem768Scheme::CIPHERTEXT_LEN]);
    dudect(
        "mlkem768.decaps valid-vs-invalid-ct",
        n,
        11,
        |class, i| {
            let src = if class == 0 { &valid } else { &invalid };
            ct.borrow_mut().copy_from_slice(&src[i % POOL]);
        },
        || {
            black_box(
                MlKem768Scheme::decapsulate(black_box(&sk), black_box(ct.borrow().as_slice()))
                    .unwrap(),
            );
        },
    )
}

/// Decapsulation, one key: class 0 = one fixed valid ciphertext, class 1 =
/// fresh valid ciphertexts. Only the encapsulated secret `m` differs.
fn mlkem_decaps_fixed_vs_random_ct(n: usize) -> Report {
    let mut rng = TestRng(2);
    let (pk, sk) = MlKem768Scheme::keypair(&mut rng).unwrap();
    let fixed = MlKem768Scheme::encapsulate(&mut rng, &pk).unwrap().0;
    let random: Vec<Vec<u8>> = (0..POOL)
        .map(|_| MlKem768Scheme::encapsulate(&mut rng, &pk).unwrap().0)
        .collect();
    let ct = RefCell::new(vec![0u8; MlKem768Scheme::CIPHERTEXT_LEN]);
    dudect(
        "mlkem768.decaps fixed-vs-random-ct",
        n,
        12,
        |class, i| {
            let src = if class == 0 {
                &fixed
            } else {
                &random[i % POOL]
            };
            ct.borrow_mut().copy_from_slice(src);
        },
        || {
            black_box(
                MlKem768Scheme::decapsulate(black_box(&sk), black_box(ct.borrow().as_slice()))
                    .unwrap(),
            );
        },
    )
}

/// Encapsulation to one public key: class 0 = fixed message `m`, class 1 =
/// random `m`. `m` is the secret the shared key is derived from.
fn mlkem_encaps_fixed_vs_random_m(n: usize) -> Report {
    let mut rng = TestRng(3);
    let (pk, _) = MlKem768Scheme::keypair(&mut rng).unwrap();
    let fixed = [0x5Au8; 32];
    let random: Vec<[u8; 32]> = (0..POOL)
        .map(|_| {
            let mut m = [0u8; 32];
            rng.fill_bytes(&mut m).unwrap();
            m
        })
        .collect();
    let m = RefCell::new([0u8; 32]);
    dudect(
        "mlkem768.encaps fixed-vs-random-m",
        n,
        13,
        |class, i| {
            *m.borrow_mut() = if class == 0 { fixed } else { random[i % POOL] };
        },
        || {
            let m = *m.borrow();
            black_box(MlKem768Scheme::encapsulate(&mut FixedRng(&m), black_box(&pk)).unwrap());
        },
    )
}

/// Deterministic signing, one key: class 0 = one fixed message, class 1 =
/// random messages. INFORMATIONAL: the rejection-sampling loop runs a
/// message-dependent number of times, which FIPS 204 / the Dilithium design
/// allow to be observable, so a large |t| here is expected and is not by
/// itself a defect.
fn mldsa_sign_fixed_vs_random_msg(n: usize) -> Report {
    let mut rng = TestRng(4);
    let (_, sk) = MlDsa65Scheme::keypair(&mut rng).unwrap();
    let fixed = [0xA5u8; 32];
    let random: Vec<[u8; 32]> = (0..POOL)
        .map(|_| {
            let mut m = [0u8; 32];
            rng.fill_bytes(&mut m).unwrap();
            m
        })
        .collect();
    let msg = RefCell::new([0u8; 32]);
    dudect(
        "mldsa65.sign_det fixed-vs-random-msg (informational)",
        n,
        14,
        |class, i| {
            *msg.borrow_mut() = if class == 0 { fixed } else { random[i % POOL] };
        },
        || {
            let m = *msg.borrow();
            black_box(MlDsa65Scheme::sign_deterministic(black_box(&sk), &m, &[]).unwrap());
        },
    )
}

/// DIAGNOSTIC (null test): both classes are fresh valid ciphertexts, drawn
/// from two separate pools under the same key. There is nothing to
/// distinguish, so this must not report a leak; if it does, the harness or
/// the platform produces false positives at this sample size.
fn mlkem_decaps_null(n: usize) -> Report {
    let mut rng = TestRng(6);
    let (pk, sk) = MlKem768Scheme::keypair(&mut rng).unwrap();
    let pools: [Vec<Vec<u8>>; 2] = core::array::from_fn(|_| {
        (0..POOL)
            .map(|_| MlKem768Scheme::encapsulate(&mut rng, &pk).unwrap().0)
            .collect()
    });
    let ct = RefCell::new(vec![0u8; MlKem768Scheme::CIPHERTEXT_LEN]);
    dudect(
        "diag: decaps random-vs-random-ct (null)",
        n,
        16,
        |class, i| ct.borrow_mut().copy_from_slice(&pools[class][i % POOL]),
        || {
            black_box(
                MlKem768Scheme::decapsulate(black_box(&sk), black_box(ct.borrow().as_slice()))
                    .unwrap(),
            );
        },
    )
}

/// DIAGNOSTIC: two different fixed valid ciphertexts, both repeated. If
/// decapsulation time depended on the ciphertext's secret content, two fixed
/// inputs would generally differ. If `kem-decaps-ct` only reflects the
/// micro-architectural benefit of repeating one exact input, both classes
/// here get that benefit equally and should not differ.
fn mlkem_decaps_fixed_vs_fixed(n: usize, seed: u64) -> Report {
    let mut rng = TestRng(seed);
    let (pk, sk) = MlKem768Scheme::keypair(&mut rng).unwrap();
    let a = MlKem768Scheme::encapsulate(&mut rng, &pk).unwrap().0;
    let b = MlKem768Scheme::encapsulate(&mut rng, &pk).unwrap().0;
    let ct = RefCell::new(vec![0u8; MlKem768Scheme::CIPHERTEXT_LEN]);
    dudect(
        "diag: decaps fixedA-vs-fixedB-ct",
        n,
        17,
        |class, _| {
            ct.borrow_mut()
                .copy_from_slice(if class == 0 { &a } else { &b })
        },
        || {
            black_box(
                MlKem768Scheme::decapsulate(black_box(&sk), black_box(ct.borrow().as_slice()))
                    .unwrap(),
            );
        },
    )
}

/// DIAGNOSTIC: encapsulation to one key with two different fixed messages,
/// both repeated. Only the secret `m` differs between the classes.
fn mlkem_encaps_fixed_vs_fixed(n: usize, seed: u64) -> Report {
    let mut rng = TestRng(seed);
    let (pk, _) = MlKem768Scheme::keypair(&mut rng).unwrap();
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    rng.fill_bytes(&mut a).unwrap();
    rng.fill_bytes(&mut b).unwrap();
    let m = RefCell::new([0u8; 32]);
    dudect(
        "diag: encaps fixedA-vs-fixedB-m",
        n,
        18,
        |class, _| *m.borrow_mut() = if class == 0 { a } else { b },
        || {
            let m = *m.borrow();
            black_box(MlKem768Scheme::encapsulate(&mut FixedRng(&m), black_box(&pk)).unwrap());
        },
    )
}

/// DIAGNOSTIC (null test) for encapsulation: random messages in both classes.
fn mlkem_encaps_null(n: usize) -> Report {
    let mut rng = TestRng(19);
    let (pk, _) = MlKem768Scheme::keypair(&mut rng).unwrap();
    let pools: [Vec<[u8; 32]>; 2] = core::array::from_fn(|_| {
        (0..POOL)
            .map(|_| {
                let mut m = [0u8; 32];
                rng.fill_bytes(&mut m).unwrap();
                m
            })
            .collect()
    });
    let m = RefCell::new([0u8; 32]);
    dudect(
        "diag: encaps random-vs-random-m (null)",
        n,
        20,
        |class, i| *m.borrow_mut() = pools[class][i % POOL],
        || {
            let m = *m.borrow();
            black_box(MlKem768Scheme::encapsulate(&mut FixedRng(&m), black_box(&pk)).unwrap());
        },
    )
}

/// POSITIVE CONTROL, must report a leak: the same decapsulation as
/// `kem-decaps-ct`, followed by a deliberately variable-time early-exit
/// comparison of the ciphertext against a reference (class 0 equal, so the
/// loop runs to the end; class 1 differs in the first byte). The added
/// difference is a few hundred nanoseconds on a ~150 µs operation: if the
/// harness cannot see this on a given core, its "no leak detected" there
/// means little.
fn control_leaky_compare(n: usize) -> Report {
    let mut rng = TestRng(5);
    let (pk, sk) = MlKem768Scheme::keypair(&mut rng).unwrap();
    let reference = MlKem768Scheme::encapsulate(&mut rng, &pk).unwrap().0;
    let mut other = reference.clone();
    other[0] ^= 1;
    let ct = RefCell::new(vec![0u8; MlKem768Scheme::CIPHERTEXT_LEN]);
    dudect(
        "control: decaps + early-exit compare (must leak)",
        n,
        15,
        |class, _| {
            let src = if class == 0 { &reference } else { &other };
            ct.borrow_mut().copy_from_slice(src);
        },
        || {
            let c = ct.borrow();
            black_box(
                MlKem768Scheme::decapsulate(black_box(&sk), black_box(c.as_slice())).unwrap(),
            );
            let mut equal = true;
            for (a, b) in c.iter().zip(reference.iter()) {
                if black_box(*a) != black_box(*b) {
                    equal = false;
                    break;
                }
            }
            black_box(equal);
        },
    )
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let which = args.get(1).map(String::as_str).unwrap_or("all");
    let n: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(200_000);

    println!(
        "pq-mobile-ct  target={}/{}  measurements={n}  threshold |t|>4.5",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    println!(
        "{:<52} {:>8} {:>10} {:>10} {:>8} {:>6} {:>8}  verdict",
        "test", "n", "c0 µs", "c1 µs", "max|t|", "at", "Δ ns"
    );

    type Test = (&'static str, fn(usize) -> Report);
    let tests: [Test; 13] = [
        ("kem-decaps-invalid", mlkem_decaps_valid_vs_invalid),
        ("kem-decaps-ct", mlkem_decaps_fixed_vs_random_ct),
        ("kem-encaps-m", mlkem_encaps_fixed_vs_random_m),
        ("dsa-sign-msg", mldsa_sign_fixed_vs_random_msg),
        ("control", control_leaky_compare),
        ("diag-null", mlkem_decaps_null),
        ("diag-fixfix-1", |n| mlkem_decaps_fixed_vs_fixed(n, 7)),
        ("diag-fixfix-2", |n| mlkem_decaps_fixed_vs_fixed(n, 8)),
        ("diag-fixfix-3", |n| mlkem_decaps_fixed_vs_fixed(n, 9)),
        ("diag-encaps-null", mlkem_encaps_null),
        ("diag-encaps-fixfix-1", |n| {
            mlkem_encaps_fixed_vs_fixed(n, 21)
        }),
        ("diag-encaps-fixfix-2", |n| {
            mlkem_encaps_fixed_vs_fixed(n, 22)
        }),
        ("diag-encaps-fixfix-3", |n| {
            mlkem_encaps_fixed_vs_fixed(n, 23)
        }),
    ];
    let mut control_missed = false;
    let mut any_leak = false;
    for (key, f) in tests {
        let selected = if which == "all" {
            !key.starts_with("diag")
        } else {
            which == key
        };
        if !selected {
            continue;
        }
        let r = f(n);
        let informational = key.starts_with("dsa-") || key.starts_with("diag") || key == "control";
        let verdict = match r.max_t.abs() {
            t if t > 10.0 => "LEAK",
            t if t > 4.5 => "possible",
            _ => "no leak detected",
        };
        if !informational && r.max_t.abs() > 4.5 {
            any_leak = true;
        }
        if key == "control" && r.max_t.abs() <= 4.5 {
            control_missed = true;
        }
        println!(
            "{:<52} {:>8} {:>10.1} {:>10.1} {:>8.2} {:>6} {:>8.1}  {}{}",
            r.name,
            r.n,
            r.mean_us[0],
            r.mean_us[1],
            r.max_t.abs(),
            r.at,
            r.delta_ns,
            verdict,
            match key {
                "control" if r.max_t.abs() > 4.5 => " (control: detected, as it must be)",
                "control" => " (CONTROL MISSED: harness too insensitive here)",
                _ if informational => " (expected, see source)",
                _ => "",
            }
        );
    }
    if any_leak {
        std::process::exit(1);
    }
    if control_missed {
        std::process::exit(2);
    }
}
