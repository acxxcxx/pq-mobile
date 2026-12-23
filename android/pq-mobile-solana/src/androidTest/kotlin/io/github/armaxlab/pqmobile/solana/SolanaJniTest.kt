package io.github.armaxlab.pqmobile.solana

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.pq_mobile_solana_ffi.SolanaException
import uniffi.pq_mobile_solana_ffi.deriveAccount
import uniffi.pq_mobile_solana_ffi.describeMessage
import uniffi.pq_mobile_solana_ffi.signTransaction
import uniffi.pq_mobile_solana_ffi.transactionId
import uniffi.pq_mobile_solana_ffi.transactionMessage
import uniffi.pq_mobile_solana_ffi.transferMessage
import uniffi.pq_mobile_solana_ffi.unsignedTransaction

/** The JNI boundary against the `@solana/kit` vectors. */
@RunWith(AndroidJUnit4::class)
class SolanaJniTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    private fun rows(asset: String): List<List<String>> =
        instrumentation.context.assets.open(asset).bufferedReader().readLines()
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .map { it.split(" ") }

    private fun hex(text: String) = ByteArray(text.length / 2) { text.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private val addresses by lazy { rows("typed-signer-addresses.txt") }

    private fun transaction(name: String) = rows("transactions-v2.txt").single { it[0] == name }

    @Test
    fun seedsDeriveTheReferenceAddresses() {
        assertEquals(32, addresses.size)
        for (row in addresses) {
            val account = deriveAccount(hex(row[0]))
            assertEquals(row[5], account.address)
            assertEquals(row[3], account.bump.toString())
            assertEquals(1312, account.publicKey.size)
        }
    }

    @Test
    fun transferIsBuiltDescribedAndSignedLikeTheReference() {
        val reference = hex(transaction("transfer")[2])
        val own = addresses[0][5]
        val details = describeMessage(reference)
        val transfer = details.instructions.single().transfer!!
        assertEquals(own, transfer.from)
        assertEquals(1_000_000uL, transfer.lamports)
        assertArrayEquals(reference, transferMessage(own, transfer.to, transfer.lamports, details.blockhash))

        val signed = signTransaction(hex(addresses[0][0]), reference)
        assertEquals(hex(transaction("transfer")[3]).size, signed.size)
        // Message, scheme, bump and public key are fixed; the signature is hedged.
        val fixed = reference.size + 2 + 1312
        assertArrayEquals(hex(transaction("transfer")[3]).copyOf(fixed), signed.copyOf(fixed))
        assertFalse(signed.contentEquals(signTransaction(hex(addresses[0][0]), reference)))
    }

    @Test
    fun refusalsCrossTheBoundaryTyped() {
        val transfer = hex(transaction("transfer")[2])
        assertThrows(SolanaException.BadSeed::class.java) { deriveAccount(ByteArray(31)) }
        assertThrows(SolanaException.BadAddress::class.java) { transferMessage("0", "0", 1u, "0") }
        assertThrows(SolanaException.BadMessage::class.java) { describeMessage(ByteArray(0)) }
        assertThrows(SolanaException.NotASigner::class.java) { signTransaction(hex(addresses[1][0]), transfer) }
        assertThrows(SolanaException.MultipleSigners::class.java) {
            signTransaction(hex(addresses[5][0]), hex(transaction("two-ml-dsa")[2]))
        }
    }

    @Test
    fun idsAndUnsignedTransactionsMatchTheReference() {
        val ids = rows("transaction-ids-v2.txt")
        assertEquals(5, ids.size)
        for ((name, id, unsigned) in ids) {
            val message = hex(transaction(name)[2])
            assertArrayEquals(name, hex(id), transactionId(message))
            assertArrayEquals(name, hex(unsigned), unsignedTransaction(message))
            assertArrayEquals(name, message, transactionMessage(hex(unsigned)))
            assertArrayEquals(name, message, transactionMessage(hex(transaction(name)[3])))
        }
    }
}
