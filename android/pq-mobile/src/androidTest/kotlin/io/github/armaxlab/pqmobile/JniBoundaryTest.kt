package io.github.armaxlab.pqmobile

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.pq_mobile_ffi.KeyPair
import uniffi.pq_mobile_ffi.PqException
import uniffi.pq_mobile_ffi.mldsa44Keypair
import uniffi.pq_mobile_ffi.mldsa44PublicKey
import uniffi.pq_mobile_ffi.mldsa44Sign
import uniffi.pq_mobile_ffi.mldsa44Verify
import uniffi.pq_mobile_ffi.mldsa65Keypair
import uniffi.pq_mobile_ffi.mldsa65PublicKey
import uniffi.pq_mobile_ffi.mldsa65Sign
import uniffi.pq_mobile_ffi.mldsa65SignDeterministic
import uniffi.pq_mobile_ffi.mldsa65Verify
import uniffi.pq_mobile_ffi.mldsa87Keypair
import uniffi.pq_mobile_ffi.mldsa87PublicKey
import uniffi.pq_mobile_ffi.mldsa87Sign
import uniffi.pq_mobile_ffi.mldsa87Verify
import uniffi.pq_mobile_ffi.mlkem1024Decapsulate
import uniffi.pq_mobile_ffi.mlkem1024Encapsulate
import uniffi.pq_mobile_ffi.mlkem1024Keypair
import uniffi.pq_mobile_ffi.mlkem512Decapsulate
import uniffi.pq_mobile_ffi.mlkem512Encapsulate
import uniffi.pq_mobile_ffi.mlkem512Keypair
import uniffi.pq_mobile_ffi.mlkem768Decapsulate
import uniffi.pq_mobile_ffi.mlkem768Encapsulate
import uniffi.pq_mobile_ffi.mlkem768Keypair
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Exercises the library the way an app does: generated Kotlin bindings, JNA,
 * `libpq_mobile_ffi.so` loaded from the APK, and byte arrays marshalled across
 * JNI. The Rust unit tests in `pq-mobile-ffi` cover the same functions as Rust;
 * these are the only tests that cross the boundary.
 */
@RunWith(AndroidJUnit4::class)
class JniBoundaryTest {
    private val empty = ByteArray(0)

    @Test
    fun mldsaRoundTripHasFips204Sizes() {
        val kp = mldsa65Keypair()
        assertEquals(1952, kp.publicKey.size)
        assertEquals("secret key is the 32-byte seed", 32, kp.secretKey.size)

        val msg = "across the jni boundary".toByteArray()
        val sig = mldsa65Sign(kp.secretKey, msg, empty)
        assertEquals(3309, sig.size)
        assertTrue(mldsa65Verify(kp.publicKey, msg, empty, sig))
    }

    @Test
    fun defaultSigningIsHedgedAndDeterministicReproduces() {
        val kp = mldsa65Keypair()
        val msg = "mode selection".toByteArray()
        val ctx = "app/v1".toByteArray()

        val a = mldsa65Sign(kp.secretKey, msg, ctx)
        val b = mldsa65Sign(kp.secretKey, msg, ctx)
        assertFalse("default sign must be hedged", a.contentEquals(b))

        val c = mldsa65SignDeterministic(kp.secretKey, msg, ctx)
        val d = mldsa65SignDeterministic(kp.secretKey, msg, ctx)
        assertArrayEquals("deterministic sign must reproduce its bytes", c, d)

        for (sig in listOf(a, b, c)) assertTrue(mldsa65Verify(kp.publicKey, msg, ctx, sig))
    }

    @Test
    fun wrongMessageContextOrKeyVerifiesFalseNotThrows() {
        val kp = mldsa65Keypair()
        val other = mldsa65Keypair()
        val msg = "signed".toByteArray()
        val ctx = "ctx-a".toByteArray()
        val sig = mldsa65Sign(kp.secretKey, msg, ctx)

        assertFalse(mldsa65Verify(kp.publicKey, "tampered".toByteArray(), ctx, sig))
        assertFalse(mldsa65Verify(kp.publicKey, msg, "ctx-b".toByteArray(), sig))
        assertFalse(mldsa65Verify(other.publicKey, msg, ctx, sig))
    }

    @Test
    fun contextLengthBoundIsEnforcedAcrossJni() {
        val kp = mldsa65Keypair()
        val msg = "m".toByteArray()
        val maxCtx = ByteArray(255) { it.toByte() }
        val sig = mldsa65Sign(kp.secretKey, msg, maxCtx)
        assertTrue(mldsa65Verify(kp.publicKey, msg, maxCtx, sig))

        val tooLong = ByteArray(256)
        expect<PqException.ContextTooLong> { mldsa65Sign(kp.secretKey, msg, tooLong) }
        expect<PqException.ContextTooLong> { mldsa65SignDeterministic(kp.secretKey, msg, tooLong) }
        expect<PqException.ContextTooLong> { mldsa65Verify(kp.publicKey, msg, tooLong, sig) }
    }

    @Test
    fun malformedInputSurfacesAsTypedKotlinExceptions() {
        val kp = mldsa65Keypair()
        expect<PqException.BadLength> { mldsa65Sign(ByteArray(7), empty, empty) }
        expect<PqException.BadLength> { mldsa65PublicKey(ByteArray(31)) }
        expect<PqException.BadLength> { mldsa65Verify(ByteArray(7), empty, empty, ByteArray(3309)) }
        expect<PqException.BadSignature> {
            mldsa65Verify(kp.publicKey, empty, empty, ByteArray(3309) { 0xFF.toByte() })
        }
        expect<PqException.BadLength> { mlkem768Encapsulate(ByteArray(7)) }
        expect<PqException.InvalidKey> { mlkem768Encapsulate(ByteArray(1184) { 0xFF.toByte() }) }
        expect<PqException.BadLength> { mlkem768Decapsulate(ByteArray(7), ByteArray(1088)) }
        expect<PqException.BadLength> { mlkem768Decapsulate(mlkem768Keypair().secretKey, ByteArray(7)) }
    }

    @Test
    fun mlkemAgreesOnTheSharedSecretWithFips203Sizes() {
        val kp = mlkem768Keypair()
        assertEquals(1184, kp.publicKey.size)
        assertEquals("secret key is the 64-byte seed", 64, kp.secretKey.size)

        val enc = mlkem768Encapsulate(kp.publicKey)
        assertEquals(1088, enc.ciphertext.size)
        assertEquals(32, enc.sharedSecret.size)
        assertArrayEquals(enc.sharedSecret, mlkem768Decapsulate(kp.secretKey, enc.ciphertext))
    }

    @Test
    fun tamperedCiphertextIsImplicitlyRejected() {
        // FIPS 203 decapsulation never fails on a well-sized ciphertext; it
        // returns a pseudorandom secret instead. Callers must not expect an error.
        val kp = mlkem768Keypair()
        val enc = mlkem768Encapsulate(kp.publicKey)
        val tampered = enc.ciphertext.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        val got = mlkem768Decapsulate(kp.secretKey, tampered)
        assertEquals(32, got.size)
        assertFalse(got.contentEquals(enc.sharedSecret))
    }

    @Test
    fun osRandomnessVariesOnDevice() {
        val a = mldsa65Keypair()
        val b = mldsa65Keypair()
        assertFalse(a.secretKey.contentEquals(b.secretKey))
        val k = mlkem768Keypair()
        val e1 = mlkem768Encapsulate(k.publicKey)
        val e2 = mlkem768Encapsulate(k.publicKey)
        assertFalse(e1.sharedSecret.contentEquals(e2.sharedSecret))
    }

    @Test
    fun largeMessageCrossesTheBoundaryIntact() {
        val kp = mldsa65Keypair()
        val msg = ByteArray(4 * 1024 * 1024) { (it * 31).toByte() }
        val sig = mldsa65Sign(kp.secretKey, msg, empty)
        assertTrue(mldsa65Verify(kp.publicKey, msg, empty, sig))
        msg[msg.size - 1] = (msg[msg.size - 1].toInt() xor 1).toByte()
        assertFalse(mldsa65Verify(kp.publicKey, msg, empty, sig))
    }

    @Test
    fun concurrentCallsFromManyThreadsAreIndependent() {
        val pool = Executors.newFixedThreadPool(8)
        try {
            val jobs = (0 until 32).map { i ->
                Callable {
                    val kp = mldsa65Keypair()
                    val msg = "thread $i".toByteArray()
                    val sig = mldsa65Sign(kp.secretKey, msg, empty)
                    val kem = mlkem768Keypair()
                    val enc = mlkem768Encapsulate(kem.publicKey)
                    mldsa65Verify(kp.publicKey, msg, empty, sig) &&
                        mlkem768Decapsulate(kem.secretKey, enc.ciphertext).contentEquals(enc.sharedSecret)
                }
            }
            val results = pool.invokeAll(jobs, 5, TimeUnit.MINUTES).map { it.get() }
            assertTrue(results.all { it })
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun acvpSigVerVectorsGiveTheSameVerdictThroughJni() {
        val assets = InstrumentationRegistry.getInstrumentation().context.assets
        val lines = assets.open("ml-dsa-65-sigver.txt").bufferedReader().readLines()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
        var accepted = 0
        var rejected = 0
        for ((n, line) in lines.withIndex()) {
            val f = line.split(Regex("\\s+"))
            val expect = f[0] == "1"
            // A reject vector may be well-formed (false) or malformed (typed
            // error); both are a reject. Anything else is a failure.
            val got = try {
                mldsa65Verify(unhex(f[1]), unhex(f[2]), unhex(f[3]), unhex(f[4]))
            } catch (e: PqException) {
                if (expect) throw AssertionError("vector $n: accept case threw $e", e)
                false
            }
            assertEquals("ACVP sigVer vector $n", expect, got)
            if (expect) accepted++ else rejected++
        }
        assertTrue("want accept and reject cases", accepted > 0 && rejected > 0)
    }

    /**
     * Restoring a key from its seed must land on the NIST answer on this
     * platform too: a wrong public key here means a wallet restored to an
     * address its owner cannot recognise.
     */
    @Test
    fun acvpKeyGenVectorsDeriveTheSamePublicKeyThroughJni() {
        val assets = InstrumentationRegistry.getInstrumentation().context.assets
        val sets = listOf(
            "ml-dsa-44-keygen.txt" to ::mldsa44PublicKey,
            "ml-dsa-65-keygen.txt" to ::mldsa65PublicKey,
            "ml-dsa-87-keygen.txt" to ::mldsa87PublicKey,
        )
        for ((file, publicKey) in sets) {
            val lines = assets.open(file).bufferedReader().readLines()
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
            assertTrue("$file: expected the full keyGen set", lines.size >= 25)
            for ((n, line) in lines.withIndex()) {
                val (seed, expected) = line.split(Regex("\\s+"))
                assertArrayEquals("$file vector $n", unhex(expected), publicKey(unhex(seed)))
            }
        }
    }

    /**
     * Every exported parameter set must cross JNI, not just category 3. The
     * deep behavioural checks above stay on ML-DSA-65; this is the breadth
     * check that no set was generated or wired wrongly, which a Rust-side test
     * cannot see because it never crosses the boundary.
     *
     * Sizes come from FIPS 204 and are the same numbers the Rust tests assert
     * against real output, repeated here deliberately: if a binding ever
     * marshalled the wrong set, matching lengths is the first thing to break.
     */
    @Test
    fun everyMldsaParameterSetCrossesTheBoundary() {
        data class SigSet(
            val name: String,
            val keypair: () -> KeyPair,
            val publicKey: (ByteArray) -> ByteArray,
            val sign: (ByteArray, ByteArray, ByteArray) -> ByteArray,
            val verify: (ByteArray, ByteArray, ByteArray, ByteArray) -> Boolean,
            val pkLen: Int,
            val sigLen: Int,
        )

        val sets = listOf(
            SigSet(
                "ML-DSA-44",
                ::mldsa44Keypair,
                ::mldsa44PublicKey,
                ::mldsa44Sign,
                ::mldsa44Verify,
                1312,
                2420,
            ),
            SigSet(
                "ML-DSA-65",
                ::mldsa65Keypair,
                ::mldsa65PublicKey,
                ::mldsa65Sign,
                ::mldsa65Verify,
                1952,
                3309,
            ),
            SigSet(
                "ML-DSA-87",
                ::mldsa87Keypair,
                ::mldsa87PublicKey,
                ::mldsa87Sign,
                ::mldsa87Verify,
                2592,
                4627,
            ),
        )

        for (s in sets) {
            val kp = s.keypair()
            assertEquals("${s.name} public key", s.pkLen, kp.publicKey.size)
            assertEquals("${s.name} seed", 32, kp.secretKey.size)
            assertArrayEquals("${s.name} public key from seed", kp.publicKey, s.publicKey(kp.secretKey))

            val msg = "${s.name} across jni".toByteArray()
            val sig = s.sign(kp.secretKey, msg, empty)
            assertEquals("${s.name} signature", s.sigLen, sig.size)
            assertTrue("${s.name} must verify its own signature", s.verify(kp.publicKey, msg, empty, sig))
            assertFalse(
                "${s.name} must not verify a different message",
                s.verify(kp.publicKey, "other".toByteArray(), empty, sig),
            )
        }
    }

    /**
     * Same breadth check for the KEM sets: ciphertext sizes differ per
     * category, the shared secret is 32 bytes in all of them, and
     * encapsulation and decapsulation must agree across the boundary.
     */
    @Test
    fun everyMlkemParameterSetAgreesAcrossTheBoundary() {
        data class KemSet(
            val name: String,
            val keypair: () -> KeyPair,
            val encapsulate: (ByteArray) -> uniffi.pq_mobile_ffi.Encapsulation,
            val decapsulate: (ByteArray, ByteArray) -> ByteArray,
            val pkLen: Int,
            val ctLen: Int,
        )

        val sets = listOf(
            KemSet("ML-KEM-512", ::mlkem512Keypair, ::mlkem512Encapsulate, ::mlkem512Decapsulate, 800, 768),
            KemSet("ML-KEM-768", ::mlkem768Keypair, ::mlkem768Encapsulate, ::mlkem768Decapsulate, 1184, 1088),
            KemSet(
                "ML-KEM-1024",
                ::mlkem1024Keypair,
                ::mlkem1024Encapsulate,
                ::mlkem1024Decapsulate,
                1568,
                1568,
            ),
        )

        for (s in sets) {
            val kp = s.keypair()
            assertEquals("${s.name} public key", s.pkLen, kp.publicKey.size)
            assertEquals("${s.name} seed", 64, kp.secretKey.size)

            val enc = s.encapsulate(kp.publicKey)
            assertEquals("${s.name} ciphertext", s.ctLen, enc.ciphertext.size)
            assertEquals("${s.name} shared secret", 32, enc.sharedSecret.size)
            assertArrayEquals(
                "${s.name} shared secrets must agree across the boundary",
                enc.sharedSecret,
                s.decapsulate(kp.secretKey, enc.ciphertext),
            )
        }
    }

    /**
     * A key from one parameter set must be refused by another. The sets differ
     * in key length, so this surfaces as a typed `PqException`, not as a silent
     * operation at the wrong security level.
     */
    @Test
    fun parameterSetsRefuseEachOthersKeysAcrossTheBoundary() {
        val kp = mldsa65Keypair()
        val msg = "cross set".toByteArray()
        val sig = mldsa65Sign(kp.secretKey, msg, empty)
        expect<PqException.BadLength> { mldsa44Verify(kp.publicKey, msg, empty, sig) }
        expect<PqException.BadLength> { mldsa87Verify(kp.publicKey, msg, empty, sig) }

        val kem = mlkem768Keypair()
        expect<PqException.BadLength> { mlkem512Encapsulate(kem.publicKey) }
        expect<PqException.BadLength> { mlkem1024Encapsulate(kem.publicKey) }
    }

    private fun unhex(s: String): ByteArray =
        if (s == "-") ByteArray(0) else ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private inline fun <reified E : Throwable> expect(block: () -> Unit) {
        try {
            block()
        } catch (e: Throwable) {
            if (e is E) return
            fail("expected ${E::class.java.simpleName}, got $e")
        }
        fail("expected ${E::class.java.simpleName}, nothing was thrown")
    }
}
