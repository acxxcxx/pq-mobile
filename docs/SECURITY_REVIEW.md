# Internal security review

> **This is not an independent audit.** It was done by the project itself, on
> its own code, and it inherits the project's blind spots. It does not review
> the wrapped `ml-kem` / `ml-dsa` implementations line by line; it relies on
> their published KATs and advisories. An independent review is what this
> library still needs before it protects anything of value. None is funded or
> scheduled; `SECURITY.md` says what the project offers a reviewer instead.

Date: 2026-12-15. Commit: the head of the branch that adds this file.

## Scope

| area | files | covered |
|---|---|---|
| core wrappers | `crates/pq-mobile-core/src/{mldsa,mlkem,rng,error}.rs` | full read |
| FFI surface | `crates/pq-mobile-ffi/src/lib.rs` | full read |
| Android packaging | `android/pq-mobile/` (Gradle, R8 rules) | full read |
| dependencies | `Cargo.lock` (98 crates) | `cargo audit` against RustSec, advisory history of the crypto crates |
| timing | ML-KEM-768, ML-DSA-65 on a Snapdragon 680 | dudect, see [`CONSTANT_TIME.md`](CONSTANT_TIME.md) |
| upstream crypto | `ml-kem` 0.3.7, `ml-dsa` 0.1.3, `module-lattice` 0.2.6 | targeted only: division on secrets, `unsafe`, advisories |

## Dependencies

`cargo audit` (cargo-audit 0.23.0, 1650 advisories): **no vulnerabilities**.
One warning:

- `basic-toml` 0.1.10 is unmaintained (RUSTSEC-2026-0374). It is reached only
  through `askama` inside `uniffi_bindgen`, a build-time code generator; it is
  not part of the shipped library logic.

Past advisories on the crypto dependencies are fixed in the versions locked:

| crate | advisory | fixed in | locked |
|---|---|---|---|
| `ml-dsa` | RUSTSEC-2025-0144, timing side channel in decomposition | ≥ 0.1.0-rc.3 | 0.1.3 |
| `keccak` | RUSTSEC-2026-0012, unsound opt-in ARMv8 assembly backend | ≥ 0.1.6 | 0.2.3 |

`ml-kem`, `ml-dsa` and `module-lattice` contain no `unsafe` code. In `ml-kem`,
every division or remainder is on a compile-time constant or in tests;
`compress` multiplies by a precomputed constant, so the KyberSlash pattern
(division of secret-dependent values) is absent.

## Findings

| id | severity | finding | status |
|---|---|---|---|
| R1 | low | Seed copies outside `Zeroizing` | partly fixed |
| R2 | open | ML-KEM decapsulation time depends slightly on the ciphertext | documented, not resolved |
| R3 | info | Secret keys and shared secrets leave as plain byte arrays | documented, by design |
| R4 | info | A panic in `FixedBufRng` would surface as `InternalException` | accepted |
| R5 | info | Build-time dependency `basic-toml` unmaintained | accepted |

**R1. Seed copies outside `Zeroizing`.** `MlDsa65Scheme::keypair` built the
backend seed with `B32::from(*seed)`, and `MlKem768Scheme::decapsulate` bound
the seed to a plain `[u8; 64]` before wrapping it; both leave an unwiped copy
on the stack. Fixed: the ML-DSA seed is now drawn directly into a
`Zeroizing<B32>`, and the ML-KEM seed is copied directly into a
`Zeroizing<[u8; 64]>`. **Remaining:** `ml-kem`'s `DecapsulationKey::from_seed`
takes the seed by value, so one copy into the backend's frame is unavoidable
without an upstream change, and the compiler may spill registers or copy
values in ways `zeroize` cannot reach. `SECURITY.md` now says "best effort"
instead of implying every copy is wiped.

**R2. Decapsulation timing — withdrawn as a finding, reopened as a method
problem.** See [`CONSTANT_TIME.md`](CONSTANT_TIME.md). The 10–60 ns variation
recorded on 2026-12-15 did not reproduce on 2026-12-18: null tests stay clean
and the positive control fires, but comparisons built from a fixed, repeated
input cross the threshold in one session and not the next on byte-identical
inputs. Implicit rejection and encapsulation remain clean. Decapsulation is
undecided in both directions, and the ambiguity that would have blocked
attribution anyway still stands: public `u` processing cannot be separated
from the product with the secret `s` through the public API. Next step is no
longer an upstream report but a measurement that reproduces — an isolated
board, or a method that does not build a class from one repeated input.

**R3. Secret outputs as byte arrays.** Keys and shared secrets cross the FFI
as `Vec<u8>` and become Kotlin `ByteArray`s that the library cannot wipe. The
README example and the sample app clear them with `fill(0)`. Unchanged; a
handle-based API that keeps secrets inside Rust would remove this, at the cost
of a larger FFI surface.

**R4. `FixedBufRng` panics on over-read.** It asserts if a backend asks for
more than the 32 pre-drawn bytes. The locked backends ask for exactly 32 (KATs
and the JNI tests exercise both paths). Release builds keep unwinding, so
UniFFI catches a panic and Kotlin receives `InternalException`, not a crash.
Accepted.

**R5.** See Dependencies.

## Checked and found sound

- FIPS 204 context length is enforced (≤ 255 bytes) on sign, deterministic
  sign and verify before the backend sees it.
- `mldsa65_verify` returns `false` only for a well-formed signature that fails;
  malformed input is a typed error. Tested in Rust and through JNI.
- ML-KEM encapsulation applies the FIPS 203 modulus check on the public key
  (`InvalidKey`); decapsulation from a seed needs no key check; a wrong-length
  ciphertext is an error, a well-sized invalid one gets implicit rejection.
- Randomness comes from `getrandom` 0.4, which on Android uses the `getrandom`
  syscall with a `/dev/urandom` fallback for old kernels (`minSdk 21`); a
  failure is `PqError.Rng`, never a panic or a weak fallback.
- No `unsafe` in the three crates (`#![forbid(unsafe_code)]`).
- The AAR's R8 rules keep JNA and the generated bindings; an R8-minified app
  passes its self-check.
