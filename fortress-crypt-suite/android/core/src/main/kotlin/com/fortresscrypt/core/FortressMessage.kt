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

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.util.Base64

/**
 * Text messages as `FORTRESS:<urlsafe-base64>` tokens, byte-compatible with
 * `api.py::encrypt_message` / `decrypt_message`: one header, one chunk, one footer.
 */
object FortressMessage {
    const val PREFIX = "FORTRESS:"

    /** Messages are for pasting into chats/email; keep them small. */
    const val MAX_MESSAGE_BYTES = 1 shl 20

    fun encrypt(
        message: String, password: String, level: SecurityLevel, platform: CryptoPlatform,
        trapCodes: List<String> = emptyList(), pqPublicKey: ByteArray? = null,
    ): String {
        val msg = message.toByteArray(Charsets.UTF_8)
        try {
            return PREFIX + Base64.getUrlEncoder().encodeToString(sealBytes(msg, password, level, platform, trapCodes, pqPublicKey))
        } finally {
            msg.wipe()
        }
    }

    /**
     * Seal a small binary payload in the message container (header + one chunk + footer),
     * without the text/base64 wrapping. Used by the app to protect its vault key.
     */
    fun sealBytes(
        msg: ByteArray, password: String, level: SecurityLevel, platform: CryptoPlatform,
        trapCodes: List<String> = emptyList(), pqPublicKey: ByteArray? = null,
    ): ByteArray {
        require(password.isNotEmpty()) { "Password required" }
        require(trapCodes.size <= FormatConstants.MAX_TRAPS && trapCodes.all { it.isNotEmpty() }) { "Invalid trap codes" }
        require(msg.size <= MAX_MESSAGE_BYTES) { "Message is too long" }

        val salt = Primitives.random(KeyDerivation.SALT_SIZE)
        val nonceSeed = Primitives.random(KeyDerivation.NONCE_SEED_SIZE)
        var kemCt: ByteArray? = null
        var kemSs: ByteArray? = null
        pqPublicKey?.let { pk -> PostQuantum.encapsulate(pk).also { kemCt = it.first; kemSs = it.second } }
        val trapSalt = if (trapCodes.isNotEmpty()) Primitives.random(32) else ByteArray(32)
        val trapHashes = trapCodes.mapIndexed { i, c -> KeyDerivation.hashTrapCode(trapSalt, i, c) }

        val keys = KeyDerivation.deriveKeys(password.toByteArray(Charsets.UTF_8), salt, nonceSeed, level.params, platform, kemSs)
        try {
            val header = FortressHeader(
                mode = if (kemCt != null) FormatConstants.MODE_HYBRID else FormatConstants.MODE_PASSWORD,
                kdf = level.params, salt = salt, nonceSeed = nonceSeed,
                originalSize = msg.size.toLong(), chunkSize = msg.size + 8192,
                keyCommitment = keys.commitment, kemCiphertext = kemCt,
                trapCount = trapHashes.size, trapSalt = trapSalt, trapHashes = trapHashes,
            ).serialize()
            val out = ByteArrayOutputStream()
            out.write(header)
            out.write(Primitives.hmacSha256(keys.headerAuth, header))
            val ct = Engine.encryptChunk(msg, keys, 0)
            FortressFormat.writeChunk(out, ct)
            out.write(FooterChain(keys.footerAuth).apply { add(ct) }.digest())
            return out.toByteArray()
        } finally {
            keys.wipe(); kemSs?.wipe()
        }
    }

    /** Strip whitespace that chat apps insert and decode the token body. */
    private fun decodeToken(token: String): ByteArray {
        val t = token.filterNot { it.isWhitespace() }
        if (!t.startsWith(PREFIX)) throw FortressException.InvalidFile("not a Fortress message (should start with $PREFIX)")
        return try {
            Base64.getUrlDecoder().decode(t.substring(PREFIX.length))
        } catch (e: IllegalArgumentException) {
            throw FortressException.InvalidFile("message is damaged (bad base64)")
        }
    }

    fun looksLikeToken(text: String): Boolean = text.trimStart().startsWith(PREFIX)

    /** Header of a token without deriving keys (to know trap count / hybrid mode up front). */
    fun inspect(token: String): FortressHeader = FortressFormat.readHeader(ByteArrayInputStream(decodeToken(token))).header

    fun decrypt(
        token: String, password: String, platform: CryptoPlatform,
        trapCodes: List<String>? = null, pqSecretKey: ByteArray? = null,
    ): String {
        val body = openBytes(decodeToken(token), password, platform, trapCodes, pqSecretKey)
        return try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(body)).toString()
        } catch (e: CharacterCodingException) {
            throw FortressException.InvalidFile("message is not valid UTF-8 text")
        } finally {
            body.wipe()
        }
    }

    /** Inverse of [sealBytes]. */
    fun openBytes(
        blob: ByteArray, password: String, platform: CryptoPlatform,
        trapCodes: List<String>? = null, pqSecretKey: ByteArray? = null,
    ): ByteArray {
        require(password.isNotEmpty()) { "Password required" }
        val input = ByteArrayInputStream(blob)
        val parsed = FortressFormat.readHeader(input)
        val h = parsed.header

        var kemSs: ByteArray? = null
        if (h.isHybrid) {
            val sk = pqSecretKey ?: throw FortressException.PostQuantumKeyRequired()
            kemSs = PostQuantum.decapsulate(sk, h.kemCiphertext!!)
        }
        val keys = KeyDerivation.deriveKeys(password.toByteArray(Charsets.UTF_8), h.salt, h.nonceSeed, h.kdf, platform, kemSs)
        try {
            if (!constantTimeEquals(keys.commitment, h.keyCommitment)) throw FortressException.WrongPassword()
            if (!parsed.verify(keys.headerAuth)) throw FortressException.Tampered("header")
            // Messages can't be destroyed in place, so traps only gate access (as in the Python reference).
            if (h.trapCount > 0) {
                val codes = trapCodes ?: throw FortressException.TrapCodesRequired(h.trapCount)
                val ok = codes.size == h.trapCount &&
                    codes.withIndex().all { (i, c) -> KeyDerivation.verifyTrapCode(h.trapSalt, i, c, h.trapHashes[i]) }
                if (!ok) throw FortressException.TrapTriggered(destroyed = false)
            }
            val ct = FortressFormat.readChunk(input, h.chunkSize)
            val pt = Engine.decryptChunk(ct, keys, 0)
            val stored = FortressFormat.readFooter(input)
            if (!constantTimeEquals(stored, FooterChain(keys.footerAuth).apply { add(ct) }.digest()))
                throw FortressException.Tampered("footer chain")
            if (h.originalSize > pt.size) throw FortressException.Tampered("size mismatch")
            return pt.copyOf(h.originalSize.toInt()).also { pt.wipe() }
        } finally {
            keys.wipe(); kemSs?.wipe()
        }
    }
}
