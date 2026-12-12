//
//  Fortress Crypt — 6-layer cascade encryption system
//  Copyright (C) 2026 Steve Watts, The Lion's Kingdom IT Solutions, LLC
//
//  This program is free software: you can redistribute it and/or modify
//  it under the terms of the GNU Affero General Public License as published
//  by the Free Software Foundation, either version 3 of the License, or
//  (at your option) any later version.
//
//  This program is distributed in the hope that it will be useful,
//  but WITHOUT ANY WARRANTY; without even the implied warranty of
//  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//  GNU Affero General Public License for more details.
//
//  You should have received a copy of the GNU Affero General Public License
//  along with this program.  If not, see <https://www.gnu.org/licenses/>.
//
//  For commercial licensing without the AGPL's copyleft obligations,
//  contact the Maintainer (see README).
//

package com.fortresscrypt.app.data

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Wraps the vault secret with an AES-256-GCM key that lives in the Android Keystore (TEE/StrongBox
 * where available). The key needs a strong biometric for every use and is destroyed by the
 * system when a new fingerprint/face is enrolled, so a newly added biometric can't open the vault.
 */
class BiometricKey(private val file: File) {

    val isEnabled: Boolean get() = file.isFile && keyStore().containsAlias(ALIAS)

    /** Cipher for enabling: creates a fresh key. Pass to BiometricPrompt, then call [store]. */
    fun cipherForEnroll(): Cipher {
        disable()
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                } else {
                    @Suppress("DEPRECATION")
                    setUserAuthenticationValidityDurationSeconds(-1)
                }
            }
            .build()
        val key = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).run {
            init(spec)
            generateKey()
        }
        return Cipher.getInstance(TRANSFORM).apply { init(Cipher.ENCRYPT_MODE, key) }
    }

    /** Encrypt the vault secret with an authenticated cipher from [cipherForEnroll]. */
    fun store(authenticatedCipher: Cipher, secret: ByteArray) {
        val ct = authenticatedCipher.doFinal(secret)
        VaultStore.atomicWrite(file, authenticatedCipher.iv + ct)
    }

    /**
     * Cipher for unlocking, or null if biometric unlock is no longer possible (key invalidated by a
     * new enrollment, or data missing). In that case biometric unlock is switched off.
     */
    fun cipherForUnlock(): Cipher? {
        return try {
            val data = file.readBytes()
            val key = keyStore().getKey(ALIAS, null) as? SecretKey ?: run { disable(); return null }
            Cipher.getInstance(TRANSFORM).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, data, 0, IV_SIZE))
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            disable(); null
        } catch (e: java.io.IOException) {
            disable(); null
        }
    }

    /** Decrypt the vault secret with an authenticated cipher from [cipherForUnlock]. Caller wipes it. */
    fun open(authenticatedCipher: Cipher): ByteArray {
        val data = file.readBytes()
        return authenticatedCipher.doFinal(data, IV_SIZE, data.size - IV_SIZE)
    }

    fun disable() {
        file.delete()
        try {
            keyStore().deleteEntry(ALIAS)
        } catch (e: java.security.GeneralSecurityException) {
            // Nothing stored, or the keystore is unavailable; either way there's no key to use.
        } catch (e: java.io.IOException) {
        }
    }

    companion object {
        private const val ALIAS = "fortress_vault_biometric_v1"
        private const val KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORM = "AES/GCM/NoPadding"
        private const val IV_SIZE = 12

        private fun keyStore() = KeyStore.getInstance(KEYSTORE).apply { load(null) }

        fun isAvailable(context: Context): Boolean =
            BiometricManager.from(context).canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
    }
}
