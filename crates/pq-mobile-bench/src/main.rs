//! Timing harness for the pq-mobile schemes.
//!
//! Measures wall-clock cost of each operation and prints a table, labelled with
//! the compiled target (`arch/os`) so the same binary is honest whether run on
//! the build host or pushed to an Android device via `adb`. This is a single-
//! thread micro-benchmark, not the full mobile device matrix (battery / thermal
//! / per-device RAM) the roadmap calls for — those need real devices.
//! Numbers are indicative; run `--release` for meaningful figures, and prefer
//! the median (mean is skewed by scheduler noise, especially under emulation).

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::Instant;

use pq_mobile_core::{CryptoRng, Error, KemScheme, MlDsa65Scheme, MlKem768Scheme, SigScheme};

/// SplitMix64-based RNG. Fast and fine for benchmarking key/nonce generation;
/// NOT a production CSPRNG.
struct BenchRng(u64);

impl CryptoRng for BenchRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        for b in dest.iter_mut() {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            *b = (z & 0xff) as u8;
        }
        Ok(())
    }
}

/// Run `f` `iters` times, returning (mean_us, median_us).
fn bench<F: FnMut()>(iters: usize, mut f: F) -> (f64, f64) {
    // warm-up
    for _ in 0..(iters / 10).max(1) {
        f();
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t = Instant::now();
        f();
        samples.push(t.elapsed().as_nanos() as f64);
    }
    let mean = samples.iter().sum::<f64>() / iters as f64;
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = samples[iters / 2];
    (mean / 1000.0, median / 1000.0)
}

fn row(scheme: &str, op: &str, iters: usize, mean_us: f64, median_us: f64, bytes: usize) {
    println!("{scheme:<11} {op:<8} {iters:>5}  {mean_us:>9.1}  {median_us:>9.1}  {bytes:>6}");
}

fn main() {
    let iters = 200;
    println!(
        "pq-mobile benchmark — target {}/{} (lower is better; median preferred; build with --release)\n",
        std::env::consts::ARCH,
        std::env::consts::OS,
    );
    println!(
        "{:<11} {:<8} {:>5}  {:>9}  {:>9}  {:>6}",
        "scheme", "op", "iters", "mean(us)", "median(us)", "bytes"
    );
    println!("{}", "-".repeat(56));

    // ---- ML-DSA-65 ----
    let mut rng = BenchRng(1);
    let (mean, med) = bench(iters, || {
        let kp = MlDsa65Scheme::keypair(&mut rng).unwrap();
        black_box(kp);
    });
    row("ML-DSA-65", "keygen", iters, mean, med, 0);

    let (pk, sk) = MlDsa65Scheme::keypair(&mut rng).unwrap();
    let msg = b"pq-mobile benchmark message";
    // Both signing modes are measured: `sign` (hedged) is the default and
    // `sign_deterministic` the opt-in, so a caller can see the cost of the one
    // they pick.
    //
    // Each iteration signs a DIFFERENT message. That matters for fairness:
    // ML-DSA signing is a rejection-sampling loop whose iteration count varies
    // per (key, message, randomness). Hedged signing draws fresh randomness
    // every call and so samples that distribution, but deterministic signing
    // over one fixed message would repeat a single draw from it 200 times —
    // whatever luck that one message had, good or bad. Comparing the two that
    // way measures the message, not the mode.
    let mut counter = 0u32;
    let mut varying = *b"pq-mobile benchmark message #0000";
    let mut next_msg = move || {
        counter = counter.wrapping_add(1);
        let n = counter;
        let tail = varying.len() - 4;
        varying[tail] = b'0' + ((n / 1000) % 10) as u8;
        varying[tail + 1] = b'0' + ((n / 100) % 10) as u8;
        varying[tail + 2] = b'0' + ((n / 10) % 10) as u8;
        varying[tail + 3] = b'0' + (n % 10) as u8;
        varying
    };

    let (mean, med) = bench(iters, || {
        let m = next_msg();
        let sig = MlDsa65Scheme::sign(&mut rng, &sk, &m, &[]).unwrap();
        black_box(sig);
    });
    row(
        "ML-DSA-65",
        "sign/hdg",
        iters,
        mean,
        med,
        MlDsa65Scheme::SIGNATURE_MAX_LEN,
    );

    let (mean, med) = bench(iters, || {
        let m = next_msg();
        let sig = MlDsa65Scheme::sign_deterministic(&sk, &m, &[]).unwrap();
        black_box(sig);
    });
    row(
        "ML-DSA-65",
        "sign/det",
        iters,
        mean,
        med,
        MlDsa65Scheme::SIGNATURE_MAX_LEN,
    );

    let sig = MlDsa65Scheme::sign(&mut rng, &sk, msg, &[]).unwrap();
    let (mean, med) = bench(iters, || {
        let ok = MlDsa65Scheme::verify(&pk, msg, &[], &sig);
        black_box(ok.is_ok());
    });
    row(
        "ML-DSA-65",
        "verify",
        iters,
        mean,
        med,
        MlDsa65Scheme::PUBLIC_KEY_LEN,
    );

    // ---- ML-KEM-768 ----
    let mut rng = BenchRng(2);
    let (mean, med) = bench(iters, || {
        let kp = MlKem768Scheme::keypair(&mut rng).unwrap();
        black_box(kp);
    });
    row("ML-KEM-768", "keygen", iters, mean, med, 0);

    let (ek, dk) = MlKem768Scheme::keypair(&mut rng).unwrap();
    let (mean, med) = bench(iters, || {
        let r = MlKem768Scheme::encapsulate(&mut rng, &ek).unwrap();
        black_box(r);
    });
    row(
        "ML-KEM-768",
        "encaps",
        iters,
        mean,
        med,
        MlKem768Scheme::CIPHERTEXT_LEN,
    );

    let (ct, _ss) = MlKem768Scheme::encapsulate(&mut rng, &ek).unwrap();
    let (mean, med) = bench(iters, || {
        let ss = MlKem768Scheme::decapsulate(&dk, &ct).unwrap();
        black_box(ss);
    });
    row(
        "ML-KEM-768",
        "decaps",
        iters,
        mean,
        med,
        MlKem768Scheme::SHARED_SECRET_LEN,
    );

    println!(
        "\nsizes: ML-DSA-65 pk={} sk(seed)={} sig={}; ML-KEM-768 ek={} sk(seed)={} ct={} ss={}",
        MlDsa65Scheme::PUBLIC_KEY_LEN,
        MlDsa65Scheme::SECRET_KEY_LEN,
        MlDsa65Scheme::SIGNATURE_MAX_LEN,
        MlKem768Scheme::PUBLIC_KEY_LEN,
        MlKem768Scheme::SECRET_KEY_LEN,
        MlKem768Scheme::CIPHERTEXT_LEN,
        MlKem768Scheme::SHARED_SECRET_LEN
    );
}
