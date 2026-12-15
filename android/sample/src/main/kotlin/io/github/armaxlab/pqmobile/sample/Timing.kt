package io.github.armaxlab.pqmobile.sample

import android.os.Build
import uniffi.pq_mobile_ffi.PqException
import uniffi.pq_mobile_ffi.mldsa65Keypair
import uniffi.pq_mobile_ffi.mldsa65Sign
import uniffi.pq_mobile_ffi.mldsa65SignDeterministic
import uniffi.pq_mobile_ffi.mldsa65Verify
import uniffi.pq_mobile_ffi.mlkem768Decapsulate
import uniffi.pq_mobile_ffi.mlkem768Encapsulate
import uniffi.pq_mobile_ffi.mlkem768Keypair

/**
 * Median end-to-end timing of every export from a release (R8, non-debuggable)
 * app: what an application actually pays, JNI and JNA included. Same shape as
 * `pq-mobile-bench`: 200 iterations after a 10 % warm-up, a different message
 * per signing iteration. Started with `--ez timing true` on the launch intent.
 */
internal object Timing {
    private const val ITERS = 200
    private val empty = ByteArray(0)

    private fun medianUs(block: (Int) -> Unit): Double {
        repeat(ITERS / 10) { block(-1 - it) }
        val samples = LongArray(ITERS) { i ->
            val t = System.nanoTime()
            block(i)
            System.nanoTime() - t
        }
        samples.sort()
        return samples[ITERS / 2] / 1000.0
    }

    private fun msg(i: Int) = "message $i".toByteArray()

    fun run(): List<String> {
        val dsa = mldsa65Keypair()
        val kem = mlkem768Keypair()
        val sig = mldsa65Sign(dsa.secretKey, msg(0), empty)
        val enc = mlkem768Encapsulate(kem.publicKey)
        val tooShort = ByteArray(7)

        val rows = linkedMapOf(
            // Fails length validation in Rust at once, so this is no crypto
            // and all error path: JNA round trip, error buffer, and building
            // and throwing the Kotlin exception (ART fills in a stack trace).
            "error path (BadLength thrown)" to medianUs {
                try {
                    mlkem768Encapsulate(tooShort)
                } catch (_: PqException.BadLength) {
                }
            },
            "ML-DSA-65 keygen" to medianUs { mldsa65Keypair() },
            "ML-DSA-65 sign (hedged)" to medianUs { mldsa65Sign(dsa.secretKey, msg(it), empty) },
            "ML-DSA-65 sign (deterministic)" to medianUs { mldsa65SignDeterministic(dsa.secretKey, msg(it), empty) },
            "ML-DSA-65 verify" to medianUs { mldsa65Verify(dsa.publicKey, msg(0), empty, sig) },
            "ML-KEM-768 keygen" to medianUs { mlkem768Keypair() },
            "ML-KEM-768 encaps" to medianUs { mlkem768Encapsulate(kem.publicKey) },
            "ML-KEM-768 decaps" to medianUs { mlkem768Decapsulate(kem.secretKey, enc.ciphertext) },
        )
        dsa.secretKey.fill(0)
        kem.secretKey.fill(0)

        val device = "${Build.MANUFACTURER} ${Build.MODEL}, API ${Build.VERSION.SDK_INT}, ${Build.SUPPORTED_ABIS[0]}"
        return listOf("TIMING release app on $device, median of $ITERS (µs)") +
            rows.map { (op, us) -> "TIMING   %-32s %9.1f".format(op, us) }
    }
}
