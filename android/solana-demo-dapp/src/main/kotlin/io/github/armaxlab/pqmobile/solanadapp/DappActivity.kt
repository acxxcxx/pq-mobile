package io.github.armaxlab.pqmobile.solanadapp

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.os.Bundle
import android.util.Log
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import com.solana.mobilewalletadapter.clientlib.scenario.LocalAssociationIntentCreator
import com.solana.mobilewalletadapter.clientlib.scenario.LocalAssociationScenario
import com.solana.mobilewalletadapter.clientlib.scenario.Scenario
import com.solana.mobilewalletadapter.common.util.Base58
import io.github.armaxlab.pqmobile.edgenet.EdgenetRpc
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import uniffi.pq_mobile_solana_ffi.transactionId
import uniffi.pq_mobile_solana_ffi.transferMessage
import uniffi.pq_mobile_solana_ffi.unsignedTransaction

/**
 * Asks a wallet to approve and send one transfer, from its account to itself.
 *
 * The app only ever learns the account's address. It cannot tell an ML-DSA-44
 * account from an Ed25519 one until it sees the transaction on the network.
 */
class DappActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private var scenario: LocalAssociationScenario? = null

    private lateinit var pay: Button
    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        status = TextView(this).apply {
            text = "Needs an Edgenet wallet with test SOL in it."
            setTextIsSelectable(true)
        }
        pay = Button(this).apply {
            text = "Pay myself 0.001 test SOL"
            setOnClickListener { request() }
        }
        val padding = (16 * resources.displayMetrics.density).toInt()
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            fitsSystemWindows = true
            setPadding(padding, padding, padding, padding)
            addView(pay)
            addView(status)
        })
    }

    override fun onDestroy() {
        scenario?.close()
        worker.shutdownNow()
        super.onDestroy()
    }

    @Deprecated("The platform Activity has no newer way to learn who called")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        // The wallet is gone, so stop waiting for it.
        scenario?.close()
    }

    private fun request() {
        val session = LocalAssociationScenario(Scenario.DEFAULT_CLIENT_TIMEOUT_MS)
        val wallet = LocalAssociationIntentCreator.createAssociationIntent(null, session.port, session.session)
        try {
            // For a result, because that is what tells the wallet which app is asking.
            @Suppress("DEPRECATION")
            startActivityForResult(wallet, 0)
        } catch (_: ActivityNotFoundException) {
            status.text = "No wallet that supports Mobile Wallet Adapter is installed."
            return
        }
        scenario = session
        pay.isEnabled = false
        worker.execute {
            try {
                show(waitFor(transfer(session)))
            } catch (_: InterruptedException) {
                // The activity is going away.
            } catch (e: Exception) {
                val cause = if (e is ExecutionException) e.cause ?: e else e
                Log.w(TAG, "FAILED: ${cause.javaClass.simpleName}: ${cause.message}")
                show("Failed: ${cause.message ?: cause.javaClass.simpleName}")
            }
            runOnUiThread { pay.isEnabled = true }
        }
    }

    /** One wallet session. Returns the ID of the transaction the wallet sent. */
    private fun transfer(session: LocalAssociationScenario): String {
        try {
            val wallet = session.start().get(CONNECT_SECONDS, TimeUnit.SECONDS)
            val versions = wallet.capabilities.get().supportedTransactionVersions
            check(V2 in versions) { "This wallet does not support v2 transactions." }

            val account = wallet.authorize(null, null, "pq-mobile dApp demo", EdgenetRpc.CHAIN, null, null, null, null)
                .get().accounts.first()
            val address = Base58.encode(account.publicKey)
            val message = transferMessage(address, address, LAMPORTS, EdgenetRpc.latestBlockhash())
            val sent = wallet
                .signAndSendTransactions(arrayOf(unsignedTransaction(message)), null, null, null, null, null)
                .get().signatures.first()
            // The ID commits to the message, so this rules out any other transaction.
            val id = transactionId(message)
            check(sent.contentEquals(EdgenetRpc.lookupKey(id))) { "The wallet reported a different transaction." }
            return EdgenetRpc.hex(id)
        } finally {
            session.close()
        }
    }

    private fun waitFor(id: String): String {
        show("Sent, waiting for finality.\n$id")
        return when (EdgenetRpc.waitUntilFinal(id)) {
            EdgenetRpc.Status.FINALIZED -> "Finalized.\n$id".also { Log.i(TAG, "FINALIZED $id") }
            EdgenetRpc.Status.FAILED -> "The transaction failed.\n$id"
            EdgenetRpc.Status.PENDING -> "Not final yet. It may still go through.\n$id"
        }
    }

    private fun show(text: String) = runOnUiThread { status.text = text }

    private companion object {
        const val TAG = "PqMobileDapp"
        const val CONNECT_SECONDS = 30L
        const val LAMPORTS = 1_000_000uL
        const val V2 = 2
    }
}
