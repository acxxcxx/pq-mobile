package io.github.armaxlab.pqmobile.edgenet

import android.util.Base64
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import org.json.JSONArray
import org.json.JSONObject

/**
 * The few JSON-RPC calls the demo apps need, against Solana's Edgenet and nothing
 * else: the endpoint is not configurable, so the apps cannot be pointed at a
 * network where tokens have value. Blocking, so call it off the main thread.
 */
internal object EdgenetRpc {
    /**
     * The chain identifier both demo apps use. Mobile Wallet Adapter defines ones
     * for mainnet, testnet and devnet only, so this one is our own.
     */
    const val CHAIN = "solana:edgenet"

    private const val ENDPOINT = "https://edgenet.solana.com"
    private const val TIMEOUT_MS = 20_000
    private const val POLL_MS = 2_000L
    private const val POLLS = 45

    /**
     * The node refused the request. Any other [IOException] leaves open whether it
     * acted on it.
     */
    class Rejected(message: String) : IOException(message)

    enum class Status { PENDING, FINALIZED, FAILED }

    fun balance(address: String): Long =
        (call("getBalance", address) as JSONObject).getLong("value")

    fun latestBlockhash(): String =
        (call("getLatestBlockhash") as JSONObject).getJSONObject("value").getString("blockhash")

    /** Asks the faucet for test tokens. Returns the transaction ID. */
    fun requestAirdrop(address: String, lamports: Long): String =
        call("requestAirdrop", address, lamports) as String

    /** Submits a signed transaction, simulated by the node first. Returns its ID. */
    fun send(transaction: ByteArray): String =
        call(
            "sendTransaction",
            Base64.encodeToString(transaction, Base64.NO_WRAP),
            JSONObject().put("encoding", "base64"),
        ) as String

    fun status(id: String): Status {
        val value = (call("getSignatureStatuses", JSONArray().put(id)) as JSONObject)
            .getJSONArray("value")
            .optJSONObject(0)
        return when {
            value == null -> Status.PENDING
            !value.isNull("err") -> Status.FAILED
            value.optString("confirmationStatus") == "finalized" -> Status.FINALIZED
            else -> Status.PENDING
        }
    }

    /**
     * Polls until a transaction is final or has failed. [Status.PENDING] means it
     * was neither after 90 seconds, not that it never will be.
     */
    fun waitUntilFinal(id: String): Status {
        repeat(POLLS) {
            Thread.sleep(POLL_MS)
            val status = status(id)
            if (status != Status.PENDING) return status
        }
        return Status.PENDING
    }

    /**
     * A v2 transaction ID in the 64 bytes that used to hold a signature. RPC nodes
     * accept it in base58, which they do not for the bare 32 bytes, so apps that
     * encode a wallet's answer that way can still look the transaction up. The form
     * is Edgenet's today and not final.
     */
    fun lookupKey(id: ByteArray): ByteArray = id + ByteArray(32) { -1 }

    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun call(method: String, vararg params: Any): Any {
        val request = JSONObject()
            .put("jsonrpc", "2.0")
            .put("id", 1)
            .put("method", method)
            .put("params", JSONArray(params.toList()))
        val connection = URL(ENDPOINT).openConnection() as HttpURLConnection
        try {
            connection.connectTimeout = TIMEOUT_MS
            connection.readTimeout = TIMEOUT_MS
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            connection.outputStream.use { it.write(request.toString().toByteArray()) }
            if (connection.responseCode != HttpURLConnection.HTTP_OK) {
                throw IOException("Edgenet answered HTTP ${connection.responseCode}")
            }
            val response = JSONObject(connection.inputStream.use { it.readBytes() }.decodeToString())
            response.optJSONObject("error")?.let { throw Rejected("Edgenet: ${it.optString("message")}") }
            return response.get("result")
        } finally {
            connection.disconnect()
        }
    }
}
