package io.github.armaxlab.pqmobile.solanademo

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.math.BigInteger
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.pq_mobile_solana_ffi.SolanaException
import uniffi.pq_mobile_solana_ffi.deriveAccount
import uniffi.pq_mobile_solana_ffi.describeMessage
import uniffi.pq_mobile_solana_ffi.signTransaction
import uniffi.pq_mobile_solana_ffi.transferMessage

/** The JNI boundary against the `@solana/kit` vectors, and the app's own rules. */
@RunWith(AndroidJUnit4::class)
class SolanaDemoTest {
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
    fun onlyPlainTransfersFromThisAccountAreOfferedForSigning() {
        val own = addresses[0][5]
        val summary = summarize(describeMessage(hex(transaction("transfer")[2])), own)
        assertTrue(summary, summary.contains("Send 0.001 SOL\nfrom $own\nto "))

        fun refused(name: String, account: String) = assertThrows(IllegalArgumentException::class.java) {
            summarize(describeMessage(hex(transaction(name)[2])), account)
        }
        refused("transfer", addresses[1][5])
        refused("all-config", addresses[2][5]) // a memo as well as a transfer
        refused("two-ml-dsa", addresses[5][5])
    }

    @Test
    fun amountsAreExact() {
        assertEquals(1uL, parseSol("0.000000001"))
        assertEquals(100_000_000uL, parseSol("0.1"))
        assertEquals(9_999_999_999_999_999_999uL, parseSol("9999999999.999999999"))
        for (bad in listOf("", "0", "0.0", "-1", "+1", "1e3", ".5", "1.", "1,5", "0.0000000001", "10000000000")) {
            assertNull(bad, parseSol(bad))
        }
        assertEquals("0.1 SOL", formatSol(100_000_000u))
        assertEquals("0 SOL", formatSol(0u))
        assertEquals("18446744073.709551615 SOL", formatSol(ULong.MAX_VALUE))
    }

    @Test
    fun seedIsStableAndNotStoredInTheClear() {
        val context = instrumentation.targetContext
        val file = File(context.noBackupFilesDir, "test-seed").apply { delete() }
        try {
            val first = SeedStore(context, file.name).withSeed { it.copyOf() }
            var handed = ByteArray(0)
            SeedStore(context, file.name).withSeed {
                handed = it
                assertArrayEquals(first, it)
            }
            assertTrue("wiped after use", handed.all { it == 0.toByte() })
            assertFalse(BigInteger(1, file.readBytes()).toString(16).contains(BigInteger(1, first).toString(16)))
        } finally {
            file.delete()
        }
    }
}
