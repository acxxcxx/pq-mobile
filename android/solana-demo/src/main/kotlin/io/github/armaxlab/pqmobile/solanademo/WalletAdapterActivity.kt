package io.github.armaxlab.pqmobile.solanademo

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.util.Log
import com.solana.mobilewalletadapter.common.util.Base58
import com.solana.mobilewalletadapter.walletlib.association.AssociationUri
import com.solana.mobilewalletadapter.walletlib.association.LocalAssociationUri
import com.solana.mobilewalletadapter.walletlib.authorization.AuthIssuerConfig
import com.solana.mobilewalletadapter.walletlib.protocol.MobileWalletAdapterConfig
import com.solana.mobilewalletadapter.walletlib.scenario.AuthorizeRequest
import com.solana.mobilewalletadapter.walletlib.scenario.AuthorizedAccount
import com.solana.mobilewalletadapter.walletlib.scenario.DeauthorizedEvent
import com.solana.mobilewalletadapter.walletlib.scenario.LocalScenario
import com.solana.mobilewalletadapter.walletlib.scenario.ReauthorizeRequest
import com.solana.mobilewalletadapter.walletlib.scenario.Scenario
import com.solana.mobilewalletadapter.walletlib.scenario.SignAndSendTransactionsRequest
import com.solana.mobilewalletadapter.walletlib.scenario.SignMessagesRequest
import com.solana.mobilewalletadapter.walletlib.scenario.SignTransactionsRequest
import io.github.armaxlab.pqmobile.edgenet.EdgenetRpc
import java.io.IOException
import java.util.concurrent.Executors
import uniffi.pq_mobile_solana_ffi.deriveAccount
import uniffi.pq_mobile_solana_ffi.describeMessage
import uniffi.pq_mobile_solana_ffi.signTransaction
import uniffi.pq_mobile_solana_ffi.transactionId
import uniffi.pq_mobile_solana_ffi.transactionMessage

/**
 * Serves the account to other apps on this phone through Mobile Wallet Adapter.
 *
 * The protocol was written for Ed25519. Where it does not say what ML-DSA-44
 * needs, this wallet does the following:
 *
 * - The account's `address` is its 32-byte address, not its public key.
 * - `sign_and_send_transactions` returns the transaction ID in place of a signature,
 *   since that is what identifies a v2 transaction on the network. It is padded to
 *   the length of a signature, see [EdgenetRpc.lookupKey].
 * - `sign_messages` is always declined. No final standard defines how an ML-DSA-44
 *   account signs a message that is not a transaction.
 *
 * Every transaction needs the user's approval, whoever holds an authorization.
 * Options such as `skip_preflight` are ignored: the node always checks first.
 */
class WalletAdapterActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val seeds by lazy { SeedStore(applicationContext) }
    private var session: Session? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        serve(intent, callingPackage)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        // `callingPackage` still names whoever opened this screen first, so using it
        // here would show one app under another's name.
        serve(intent, caller = null)
    }

    override fun onDestroy() {
        session?.scenario?.close()
        session = null
        worker.shutdown()
        super.onDestroy()
    }

    private fun serve(intent: Intent, caller: String?) {
        val association = try {
            intent.data?.let { AssociationUri.parse(it) } as? LocalAssociationUri
        } catch (_: IllegalArgumentException) {
            null
        }
        if (association == null) {
            Log.w(TAG, "Not a local wallet association")
            finish()
            return
        }
        session?.scenario?.close()
        session = Session(caller).also {
            it.scenario = association.createScenario(applicationContext, CONFIG, AuthIssuerConfig("pq-mobile"), it)
            it.scenario.startAsync()
        }
    }

    /**
     * One connection from one app. [caller] is that app's package as the system
     * reports it, or `null` for a browser and for an app that did not ask for a
     * result. Callbacks arrive on the library's own thread.
     */
    private inner class Session(private val caller: String?) : LocalScenario.Callbacks {
        lateinit var scenario: Scenario

        /** Ties an authorization to the app it was given to. */
        private val scope = caller.orEmpty().encodeToByteArray()

        override fun onAuthorizeRequest(request: AuthorizeRequest) {
            if (request.chain != EdgenetRpc.CHAIN) {
                request.completeWithClusterNotSupported()
                return
            }
            val app = caller ?: "A browser, or an app that did not identify itself,"
            val name = request.identityName?.let { "\n\nIt calls itself \"$it\". That is not verified." }.orEmpty()
            ask(
                "Connect to this app?",
                "$app wants to see your address and ask you to approve transactions on Edgenet.$name",
                "Connect",
                onYes = {
                    val address = seeds.withSeed { deriveAccount(it) }.address
                    val account = AuthorizedAccount(
                        Base58.decode(address), address, "base58", "ML-DSA-44", null, arrayOf(EdgenetRpc.CHAIN), null,
                    )
                    request.completeWithAuthorize(arrayOf(account), null, scope, null)
                },
                onNo = request::completeWithDecline,
            )
        }

        override fun onReauthorizeRequest(request: ReauthorizeRequest) {
            if (request.chain == EdgenetRpc.CHAIN && request.authorizationScope.contentEquals(scope)) {
                request.completeWithReauthorize()
            } else {
                request.completeWithDecline()
            }
        }

        override fun onSignAndSendTransactionsRequest(request: SignAndSendTransactionsRequest) {
            if (!request.authorizationScope.contentEquals(scope)) {
                request.completeWithAuthorizationNotValid()
                return
            }
            // CONFIG allows one per request, and the library enforces it.
            val message: ByteArray
            val summary: String
            try {
                message = transactionMessage(request.payloads.single())
                summary = summarize(describeMessage(message), Base58.encode(request.authorizedAccounts.single().publicKey))
            } catch (e: Exception) {
                Log.w(TAG, "Refused a transaction: ${e.message}")
                request.completeWithInvalidSignatures(booleanArrayOf(false))
                return
            }
            ask(
                "Sign this transaction?",
                "Requested by ${caller ?: "an unidentified app"}.\n\n$summary",
                "Sign and send",
                onYes = {
                    val transaction = seeds.withSeed { signTransaction(it, message) }
                    try {
                        EdgenetRpc.send(transaction)
                    } catch (e: EdgenetRpc.Rejected) {
                        Log.w(TAG, "Not submitted: ${e.message}")
                        request.completeWithNotSubmitted(arrayOf<ByteArray?>(null))
                        return@ask
                    } catch (e: IOException) {
                        // The node may have it all the same. "Not submitted" would invite
                        // the app to pay twice; with the ID it can find out.
                        Log.w(TAG, "No answer to the transaction: ${e.message}")
                    }
                    request.completeWithSignatures(arrayOf(EdgenetRpc.lookupKey(transactionId(message))))
                },
                onNo = request::completeWithDecline,
            )
        }

        // An optional feature that CONFIG does not offer, so the library answers it.
        override fun onSignTransactionsRequest(request: SignTransactionsRequest) = request.completeWithDecline()

        override fun onSignMessagesRequest(request: SignMessagesRequest) = request.completeWithDecline()

        override fun onDeauthorizedEvent(event: DeauthorizedEvent) = event.complete()

        override fun onScenarioReady() = Unit

        override fun onScenarioServingClients() = Unit

        override fun onScenarioServingComplete() = scenario.close()

        override fun onScenarioComplete() = Unit

        override fun onScenarioError() = end()

        override fun onScenarioTeardownComplete() = end()

        override fun onLowPowerAndNoConnection() = end()

        /** Leaves the screen, unless another app's session has taken it over. */
        private fun end() = runOnUiThread { if (session === this) finish() }

        /** Asks the user, then runs [onYes] on the worker. Its failure is a refusal. */
        private fun ask(title: String, text: String, yes: String, onYes: () -> Unit, onNo: () -> Unit) = runOnUiThread {
            if (session !== this || isFinishing) {
                onNo()
                return@runOnUiThread
            }
            confirm(title, text, yes, onNo = onNo, onYes = {
                worker.execute {
                    try {
                        onYes()
                    } catch (e: Exception) {
                        Log.w(TAG, "FAILED: ${e.javaClass.simpleName}: ${e.message}")
                        onNo()
                    }
                }
            })
        }
    }

    private companion object {
        const val TAG = "PqMobileSolana"

        /** One transaction and one message per request, v2 only, no optional features. */
        val CONFIG = MobileWalletAdapterConfig(1, 1, arrayOf<Any>(2), 30_000L, emptyArray())
    }
}
