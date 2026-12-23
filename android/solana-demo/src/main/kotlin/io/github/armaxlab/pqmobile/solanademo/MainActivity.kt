package io.github.armaxlab.pqmobile.solanademo

import android.app.Activity
import android.os.Bundle
import android.text.InputType
import android.util.Log
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import io.github.armaxlab.pqmobile.edgenet.EdgenetRpc
import java.io.IOException
import java.util.concurrent.Executors
import uniffi.pq_mobile_solana_ffi.deriveAccount
import uniffi.pq_mobile_solana_ffi.describeMessage
import uniffi.pq_mobile_solana_ffi.signTransaction
import uniffi.pq_mobile_solana_ffi.transactionId
import uniffi.pq_mobile_solana_ffi.transferMessage

/**
 * Receives, reviews, signs and sends test SOL from an ML-DSA-44 account.
 *
 * The review dialog is filled from the message bytes that will be signed, not
 * from the form, and signing is offered only if every instruction is understood.
 *
 * Launched with `--ez timing true` it logs timings instead, see [Timing].
 */
class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val seeds by lazy { SeedStore(applicationContext) }

    private lateinit var address: TextView
    private lateinit var balance: TextView
    private lateinit var recipient: EditText
    private lateinit var amount: EditText
    private lateinit var status: TextView
    private lateinit var buttons: List<Button>

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildLayout()
        if (intent.getBooleanExtra("timing", false)) {
            run("Measuring...") {
                val lines = Timing.run()
                lines.forEach { Log.i(TAG, it) }
                show(lines.joinToString("\n"))
            }
        } else {
            run("Opening the account...") {
                val own = seeds.withSeed { deriveAccount(it) }.address
                runOnUiThread { address.text = own }
                refresh(own)
                show("Ready.")
            }
        }
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun requestTestTokens() {
        val own = address.text.toString()
        run("Asking the faucet...") {
            waitFor(EdgenetRpc.requestAirdrop(own, AIRDROP_LAMPORTS))
            refresh(own)
        }
    }

    private fun review() {
        val own = address.text.toString()
        val to = recipient.text.toString().trim()
        val lamports = parseSol(amount.text.toString().trim())
        if (lamports == null) {
            show("Enter an amount above zero with at most 9 decimals.")
            return
        }
        run("Building the transaction...") {
            val message = transferMessage(own, to, lamports, EdgenetRpc.latestBlockhash())
            val summary = summarize(describeMessage(message), own)
            runOnUiThread {
                confirm(
                    "Sign this transaction?", summary, "Sign and send",
                    onYes = { send(own, message) },
                    onNo = { show("Not signed.") },
                )
            }
            show("Waiting for your decision.")
        }
    }

    private fun send(own: String, message: ByteArray) = run("Signing...") {
        val transaction = seeds.withSeed { signTransaction(it, message) }
        val id = EdgenetRpc.hex(transactionId(message))
        show("Sending ${transaction.size} bytes...")
        try {
            EdgenetRpc.send(transaction)
        } catch (e: EdgenetRpc.Rejected) {
            throw e
        } catch (e: IOException) {
            // The node may have it all the same, so look for it instead of giving up.
            Log.w(TAG, "No answer to the transaction: ${e.message}")
        }
        waitFor(id)
        refresh(own)
    }

    /** Waits until the transaction is final. Runs on the worker. */
    private fun waitFor(id: String) {
        Log.i(TAG, "SENT $id")
        show("Sent, waiting for finality.\n$id")
        when (EdgenetRpc.waitUntilFinal(id)) {
            EdgenetRpc.Status.FINALIZED -> {
                Log.i(TAG, "FINALIZED $id")
                show("Finalized.\n$id")
            }
            EdgenetRpc.Status.FAILED -> error("The transaction failed.\n$id")
            EdgenetRpc.Status.PENDING ->
                error("Not final yet. It may still go through, so check before you retry.\n$id")
        }
    }

    private fun refresh(own: String) {
        val text = formatSol(EdgenetRpc.balance(own).toULong())
        runOnUiThread { balance.text = text }
    }

    private fun show(text: String) = runOnUiThread { status.text = text }

    /** Runs [block] on the worker with the buttons off, and reports its failure. */
    private fun run(progress: String, block: () -> Unit) {
        status.text = progress
        buttons.forEach { it.isEnabled = false }
        worker.execute {
            try {
                block()
            } catch (_: InterruptedException) {
                // The activity is going away.
            } catch (e: Exception) {
                Log.w(TAG, "FAILED: ${e.javaClass.simpleName}: ${e.message}")
                show("Failed: ${e.message ?: e.javaClass.simpleName}")
            }
            runOnUiThread { buttons.forEach { it.isEnabled = address.text.isNotEmpty() } }
        }
    }

    private fun buildLayout() {
        fun label(text: String) = TextView(this).apply { this.text = text }
        fun button(text: String, action: () -> Unit) = Button(this).apply {
            this.text = text
            setOnClickListener { action() }
        }
        address = TextView(this).apply { setTextIsSelectable(true) }
        balance = TextView(this).apply { textSize = 24f }
        recipient = EditText(this).apply {
            hint = "Recipient address"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
                InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
        }
        amount = EditText(this).apply {
            hint = "Amount in test SOL"
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_DECIMAL
        }
        status = TextView(this).apply { setTextIsSelectable(true) }
        val faucet = button("Get test SOL") { requestTestTokens() }
        val review = button("Review transfer") { review() }
        buttons = listOf(faucet, review)

        val padding = (16 * resources.displayMetrics.density).toInt()
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padding, padding, padding, padding)
            listOf(
                label("Edgenet, a Solana test network. Tokens here have no value."),
                label("\nML-DSA-44 account"), address, balance, faucet,
                label("\nSend"), recipient, amount, review, status,
            ).forEach { addView(it) }
        }
        setContentView(ScrollView(this).apply {
            fitsSystemWindows = true
            addView(column)
        })
    }

    private companion object {
        const val TAG = "PqMobileSolana"
        const val AIRDROP_LAMPORTS = 100_000_000L
    }
}
