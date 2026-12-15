package io.github.armaxlab.pqmobile.sample

import android.app.Activity
import android.os.Bundle
import android.util.Log
import android.widget.TextView
import uniffi.pq_mobile_ffi.PqException
import uniffi.pq_mobile_ffi.mldsa65Keypair
import uniffi.pq_mobile_ffi.mldsa65Sign
import uniffi.pq_mobile_ffi.mldsa65Verify
import uniffi.pq_mobile_ffi.mlkem768Decapsulate
import uniffi.pq_mobile_ffi.mlkem768Encapsulate
import uniffi.pq_mobile_ffi.mlkem768Keypair

/**
 * Signs, verifies and runs a KEM exchange once, off the main thread, and logs
 * one line tagged `PqMobileSample`: `SELF-CHECK PASS` or `SELF-CHECK FAIL`.
 * Launched with `--ez timing true`, it then logs end-to-end timings
 * (lines starting `TIMING`), see [Timing].
 */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val view = TextView(this).apply { text = "running self-check..." }
        setContentView(view)

        Thread {
            val result = try {
                selfCheck()
            } catch (e: PqException) {
                "SELF-CHECK FAIL: ${e.javaClass.simpleName}: ${e.message}"
            } catch (e: Throwable) {
                "SELF-CHECK FAIL: $e"
            }
            Log.i(TAG, result)
            runOnUiThread { view.text = result }
            if (intent.getBooleanExtra("timing", false) && result.startsWith("SELF-CHECK PASS")) {
                val lines = Timing.run()
                lines.forEach { Log.i(TAG, it) }
                runOnUiThread { view.text = (listOf(result) + lines).joinToString("\n") }
            }
        }.start()
    }

    private fun selfCheck(): String {
        val ctx = "pq-mobile-sample/v1".toByteArray()
        val msg = "hello from an R8-minified app".toByteArray()

        val sigKeys = mldsa65Keypair()
        val sig = mldsa65Sign(sigKeys.secretKey, msg, ctx)
        val ok = mldsa65Verify(sigKeys.publicKey, msg, ctx, sig)
        val forged = mldsa65Verify(sigKeys.publicKey, "other".toByteArray(), ctx, sig)

        val kemKeys = mlkem768Keypair()
        val enc = mlkem768Encapsulate(kemKeys.publicKey)
        val agreed = mlkem768Decapsulate(kemKeys.secretKey, enc.ciphertext).contentEquals(enc.sharedSecret)

        // The secret keys are plain ByteArrays now: clear them once done.
        sigKeys.secretKey.fill(0)
        kemKeys.secretKey.fill(0)

        return if (ok && !forged && agreed) {
            "SELF-CHECK PASS (sig ${sig.size} B, ct ${enc.ciphertext.size} B)"
        } else {
            "SELF-CHECK FAIL: verify=$ok forged=$forged kem=$agreed"
        }
    }

    private companion object {
        const val TAG = "PqMobileSample"
    }
}
