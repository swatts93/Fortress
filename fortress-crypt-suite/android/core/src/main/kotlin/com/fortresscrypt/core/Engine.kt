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

package com.fortresscrypt.core

import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.engines.CamelliaEngine
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.paddings.PKCS7Padding
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Double-cascade chunk encryption (SPECIFICATION §5):
 *
 *   Pass 1: Camellia-256-CBC+HMAC-SHA512 → ChaCha20-Poly1305 → AES-256-GCM  (key set 1)
 *   Pass 2: Camellia-256-CBC+HMAC-SHA512 → ChaCha20-Poly1305 → AES-256-GCM  (key set 2)
 *
 * Six authentication checks per chunk; any failure throws [FortressException.Tampered].
 */
internal object Engine {
    private const val TAG = 16
    private const val HMAC512 = 64
    private const val MIN_PAD = 256
    private const val MAX_PAD = 4096

    fun encryptChunk(plaintext: ByteArray, keys: FortressKeys, index: Long): ByteArray {
        val padLen = paddingLength(keys.padding, index)
        val padded = ByteArray(2 + padLen + plaintext.size)
        padded[0] = padLen.toByte(); padded[1] = (padLen ushr 8).toByte()
        val pad = Primitives.random(padLen)
        System.arraycopy(pad, 0, padded, 2, padLen)
        System.arraycopy(plaintext, 0, padded, 2 + padLen, plaintext.size)
        val p1 = cascadeEncrypt(padded, keys.p1Aes, keys.p1ChaCha, keys.p1Camellia, keys.p1Hmac, keys.nonceSeed, index, 1)
        padded.wipe()
        return cascadeEncrypt(p1, keys.p2Aes, keys.p2ChaCha, keys.p2Camellia, keys.p2Hmac, keys.nonceSeed, index, 2)
    }

    fun decryptChunk(ciphertext: ByteArray, keys: FortressKeys, index: Long): ByteArray {
        val p1 = cascadeDecrypt(ciphertext, keys.p2Aes, keys.p2ChaCha, keys.p2Camellia, keys.p2Hmac, keys.nonceSeed, index, 2)
        val padded = cascadeDecrypt(p1, keys.p1Aes, keys.p1ChaCha, keys.p1Camellia, keys.p1Hmac, keys.nonceSeed, index, 1)
        if (padded.size < 2) throw FortressException.Tampered("chunk $index padding")
        val padLen = padded.readLe16(0)
        if (2 + padLen > padded.size) throw FortressException.Tampered("chunk $index padding")
        return padded.copyOfRange(2 + padLen, padded.size).also { padded.wipe() }
    }

    /** Deterministic per-chunk padding length in [256, 4096] (SPECIFICATION §5.2). */
    fun paddingLength(paddingKey: ByteArray, index: Long): Int {
        val raw = Primitives.hkdfSha512(paddingKey, le64(index), "fortress-pad-len".toByteArray(), 4)
        return MIN_PAD + (raw.readLeU32(0) % (MAX_PAD - MIN_PAD + 1)).toInt()
    }

    class ChunkNonces(val aes: ByteArray, val chacha: ByteArray, val camelliaIv: ByteArray)

    fun chunkNonces(nonceSeed: ByteArray, index: Long, pass: Int): ChunkNonces {
        val ctx = le64(index) + le32(pass)
        return ChunkNonces(
            Primitives.hkdfSha512(nonceSeed, ctx, "fortress-aes-nonce".toByteArray(), 12),
            Primitives.hkdfSha512(nonceSeed, ctx, "fortress-chacha-nonce".toByteArray(), 12),
            Primitives.hkdfSha512(nonceSeed, ctx, "fortress-camellia-iv".toByteArray(), 16),
        )
    }

    private fun cascadeEncrypt(
        data: ByteArray, aes: ByteArray, chacha: ByteArray, camellia: ByteArray, hmac: ByteArray,
        nonceSeed: ByteArray, index: Long, pass: Int,
    ): ByteArray {
        val n = chunkNonces(nonceSeed, index, pass)
        val l1 = camelliaEncrypt(data, camellia, hmac, n.camelliaIv, index, pass)
        val l2 = chachaSeal(true, l1, chacha, n.chacha, index, pass)
        return aesGcm(true, l2, aes, n.aes, index, pass)
    }

    private fun cascadeDecrypt(
        data: ByteArray, aes: ByteArray, chacha: ByteArray, camellia: ByteArray, hmac: ByteArray,
        nonceSeed: ByteArray, index: Long, pass: Int,
    ): ByteArray {
        val n = chunkNonces(nonceSeed, index, pass)
        val l2 = aesGcm(false, data, aes, n.aes, index, pass)
        val l1 = chachaSeal(false, l2, chacha, n.chacha, index, pass)
        return camelliaDecrypt(l1, camellia, hmac, n.camelliaIv, index, pass)
    }

    // ── AES-256-GCM (platform provider: hardware-accelerated on Android) ──

    private fun aesGcm(encrypt: Boolean, data: ByteArray, key: ByteArray, nonce: ByteArray, index: Long, pass: Int): ByteArray {
        try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG * 8, nonce))
            return c.doFinal(data)
        } catch (e: java.security.GeneralSecurityException) {
            if (encrypt) throw e
            throw FortressException.Tampered("AES-256-GCM, chunk $index pass $pass")
        }
    }

    // ── ChaCha20-Poly1305 (Bouncy Castle, identical on every API level) ──

    private fun chachaSeal(encrypt: Boolean, data: ByteArray, key: ByteArray, nonce: ByteArray, index: Long, pass: Int): ByteArray {
        if (!encrypt && data.size < TAG) throw FortressException.Tampered("ChaCha20-Poly1305, chunk $index pass $pass")
        val c = ChaCha20Poly1305()
        c.init(encrypt, AEADParameters(KeyParameter(key), TAG * 8, nonce))
        val out = ByteArray(c.getOutputSize(data.size))
        try {
            var len = c.processBytes(data, 0, data.size, out, 0)
            len += c.doFinal(out, len)
            return if (len == out.size) out else out.copyOf(len)
        } catch (e: InvalidCipherTextException) {
            throw FortressException.Tampered("ChaCha20-Poly1305, chunk $index pass $pass")
        }
    }

    // ── Camellia-256-CBC + HMAC-SHA512 encrypt-then-MAC (Bouncy Castle) ──

    private fun camelliaAuthData(index: Long, pass: Int, iv: ByteArray, ct: ByteArray, ctLen: Int): ByteArray {
        val a = ByteArray(12 + iv.size + ctLen)
        System.arraycopy(le64(index), 0, a, 0, 8)
        System.arraycopy(le32(pass), 0, a, 8, 4)
        System.arraycopy(iv, 0, a, 12, iv.size)
        System.arraycopy(ct, 0, a, 12 + iv.size, ctLen)
        return a
    }

    private fun camelliaEncrypt(pt: ByteArray, key: ByteArray, hmacKey: ByteArray, iv: ByteArray, index: Long, pass: Int): ByteArray {
        val c = PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(CamelliaEngine()), PKCS7Padding())
        c.init(true, ParametersWithIV(KeyParameter(key), iv))
        val ct = ByteArray(c.getOutputSize(pt.size))
        var len = c.processBytes(pt, 0, pt.size, ct, 0)
        len += c.doFinal(ct, len)
        val tag = Primitives.hmacSha512(hmacKey, camelliaAuthData(index, pass, iv, ct, len))
        val out = ByteArray(len + HMAC512)
        System.arraycopy(ct, 0, out, 0, len)
        System.arraycopy(tag, 0, out, len, HMAC512)
        return out
    }

    private fun camelliaDecrypt(data: ByteArray, key: ByteArray, hmacKey: ByteArray, iv: ByteArray, index: Long, pass: Int): ByteArray {
        val ctLen = data.size - HMAC512
        if (ctLen <= 0 || ctLen % 16 != 0) throw FortressException.Tampered("Camellia, chunk $index pass $pass")
        val expected = Primitives.hmacSha512(hmacKey, camelliaAuthData(index, pass, iv, data, ctLen))
        if (!constantTimeEquals(expected, data.copyOfRange(ctLen, data.size)))
            throw FortressException.Tampered("Camellia HMAC-SHA512, chunk $index pass $pass")
        try {
            val c = PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(CamelliaEngine()), PKCS7Padding())
            c.init(false, ParametersWithIV(KeyParameter(key), iv))
            val out = ByteArray(c.getOutputSize(ctLen))
            var len = c.processBytes(data, 0, ctLen, out, 0)
            len += c.doFinal(out, len)
            return out.copyOf(len)
        } catch (e: InvalidCipherTextException) {
            throw FortressException.Tampered("Camellia padding, chunk $index pass $pass")
        }
    }
}
