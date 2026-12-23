package io.github.armaxlab.pqmobile.solanademo

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Keeps the wallet seed encrypted under an AES key that never leaves the Android
 * Keystore.
 *
 * That protects the file, not the signing: the Keystore has no ML-DSA-44, so the
 * seed is decrypted into this process for each use. There is no export or
 * recovery either. Uninstalling the app loses the account, which is acceptable
 * only because it holds test tokens.
 */
internal class SeedStore(context: Context, name: String = "seed") {
    private val file = File(context.noBackupFilesDir, name)
    private val alias = "solana-demo-$name"

    /** Runs [block] with the seed, created on first use, and wipes it after. */
    @Synchronized
    fun <T> withSeed(block: (ByteArray) -> T): T {
        val seed = if (file.exists()) decrypt(file.readBytes()) else create()
        try {
            return block(seed)
        } finally {
            seed.fill(0)
        }
    }

    private fun create(): ByteArray {
        val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, newKey())
        val sealed = cipher.iv + cipher.doFinal(seed)
        // Renamed into place, so a crash cannot leave half a seed behind.
        val temporary = File(file.path + ".tmp")
        temporary.writeBytes(sealed)
        check(temporary.renameTo(file)) { "could not store the seed" }
        return seed
    }

    private fun decrypt(sealed: ByteArray): ByteArray {
        val key = KeyStore.getInstance(KEYSTORE).apply { load(null) }.getKey(alias, null) as SecretKey
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed, 0, IV_LENGTH))
        return cipher.doFinal(sealed, IV_LENGTH, sealed.size - IV_LENGTH)
    }

    private fun newKey(): SecretKey {
        val purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        val spec = KeyGenParameterSpec.Builder(alias, purposes)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            .apply { init(spec) }
            .generateKey()
    }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_LENGTH = 12
    }
}
