package io.github.armaxlab.pqmobile.solanademo

import android.os.Build
import java.security.SecureRandom
import uniffi.pq_mobile_solana_ffi.deriveAccount
import uniffi.pq_mobile_solana_ffi.describeMessage
import uniffi.pq_mobile_solana_ffi.signTransaction
import uniffi.pq_mobile_solana_ffi.transferMessage

/**
 * End-to-end timing of what a wallet does, JNI included: 200 iterations after a
 * 10 % warm-up, a different message per iteration. ML-DSA signing repeats a
 * random number of times, so the 90th percentile is reported with the median.
 * Offline, with a throwaway seed. Build the release variant: a debug one is not
 * what a user runs.
 */
internal object Timing {
    private const val ITERATIONS = 200
    private const val BLOCKHASH = "11111111111111111111111111111111"

    private fun measure(name: String, block: (Int) -> Unit): String {
        repeat(ITERATIONS / 10) { block(ITERATIONS + it) }
        val samples = LongArray(ITERATIONS) { i ->
            val start = System.nanoTime()
            block(i)
            System.nanoTime() - start
        }
        samples.sort()
        val median = samples[ITERATIONS / 2] / 1e3
        val p90 = samples[ITERATIONS * 9 / 10] / 1e3
        return "TIMING   %-34s %9.1f %9.1f".format(name, median, p90)
    }

    fun run(): List<String> {
        val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val own = deriveAccount(seed).address
        val messages = List(ITERATIONS * 11 / 10) { transferMessage(own, BLOCKHASH, it.toULong() + 1u, BLOCKHASH) }
        val processor = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) Build.SOC_MODEL else Build.HARDWARE
        return listOf(
            "TIMING $processor, API ${Build.VERSION.SDK_INT}, ${Build.SUPPORTED_ABIS[0]}, " +
                "median and p90 of $ITERATIONS (µs)",
            measure("seed to address") { deriveAccount(seed) },
            measure("build transfer message") { transferMessage(own, BLOCKHASH, it.toULong() + 1u, BLOCKHASH) },
            measure("decode message for review") { describeMessage(messages[it]) },
            measure("seed and message to transaction") { signTransaction(seed, messages[it]) },
        )
    }
}
