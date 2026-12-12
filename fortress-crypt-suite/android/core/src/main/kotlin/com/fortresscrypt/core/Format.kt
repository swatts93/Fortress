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

import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream

/** Byte-exact constants from SPECIFICATION §7.1. */
object FormatConstants {
    val MAGIC = "FORTRESS".toByteArray(Charsets.US_ASCII)
    const val VERSION = 2
    const val MODE_PASSWORD = 0
    const val MODE_HYBRID = 2

    /** magic(8) + version(2) + mode(1) + argon2(12) + scrypt(12) + salt(32) + nonce(32) + size(8) + chunk(4) + commit(64) + kem_len(4) */
    const val FIXED_PREFIX_SIZE = 179
    const val SALT_OFFSET = 35L
    const val NONCE_SEED_OFFSET = 67L
    const val COMMITMENT_OFFSET = 111L

    const val HEADER_HMAC_SIZE = 32
    const val FOOTER_SIZE = 32
    const val COMMITMENT_SIZE = 64
    const val TRAP_HASH_SIZE = 32
    const val MAX_TRAPS = 5
    const val DEFAULT_CHUNK_SIZE = 1_048_576

    /** Larger chunks are refused: each chunk is held in memory several times while it passes through 6 layers. */
    const val MAX_CHUNK_SIZE = 16 * 1_048_576

    /** Upper bound on per-chunk ciphertext expansion: 2+4096 padding + 2 passes × (16 PKCS#7 + 64 HMAC + 16 + 16 tags). */
    const val MAX_CHUNK_OVERHEAD = 8192
    const val MIN_CHUNK_CIPHERTEXT = 2 * (16 + 64 + 16 + 16)
}

class FortressHeader(
    val mode: Int,
    val kdf: KdfParams,
    val salt: ByteArray,
    val nonceSeed: ByteArray,
    val originalSize: Long,
    val chunkSize: Int,
    val keyCommitment: ByteArray,
    val kemCiphertext: ByteArray?,
    val trapCount: Int = 0,
    val trapSalt: ByteArray = ByteArray(32),
    val trapHashes: List<ByteArray> = emptyList(),
    val duressEnabled: Boolean = false,
    val duressSalt: ByteArray = ByteArray(32),
    val duressNonceSeed: ByteArray = ByteArray(32),
    val duressKeyCommitment: ByteArray = ByteArray(64),
    val duressDataSize: Long = 0,
    val duressChunkCount: Long = 0,
) {
    val isHybrid: Boolean get() = mode == FormatConstants.MODE_HYBRID
    val level: SecurityLevel? get() = kdf.level

    val totalChunks: Long
        get() = if (originalSize == 0L) 0 else (originalSize + chunkSize - 1) / chunkSize

    /** Serialized header (without its trailing HMAC), byte-identical to `format.py::_serialize`. */
    fun serialize(): ByteArray {
        val out = java.io.ByteArrayOutputStream(512)
        out.write(FormatConstants.MAGIC)
        out.write(le16(FormatConstants.VERSION))
        out.write(mode)
        out.write(le32(kdf.argon2Time)); out.write(le32(kdf.argon2MemoryKiB)); out.write(le32(kdf.argon2Parallelism))
        out.write(le32(kdf.scryptN)); out.write(le32(kdf.scryptR)); out.write(le32(kdf.scryptP))
        out.write(salt); out.write(nonceSeed)
        out.write(le64(originalSize)); out.write(le32(chunkSize))
        out.write(keyCommitment)
        val kem = kemCiphertext ?: ByteArray(0)
        out.write(le32(kem.size)); out.write(kem)
        out.write(trapCount)
        out.write(trapSalt)
        trapHashes.forEach { out.write(it) }
        out.write(if (duressEnabled) 1 else 0)
        out.write(duressSalt); out.write(duressNonceSeed); out.write(duressKeyCommitment)
        out.write(le64(duressDataSize)); out.write(le32(duressChunkCount))
        return out.toByteArray()
    }
}

/** A header as read from disk: parsed fields, the exact bytes the HMAC covers, and the stored HMAC. */
class ParsedHeader(val header: FortressHeader, val raw: ByteArray, val storedHmac: ByteArray) {
    /** Byte offset where the data sections begin. */
    val length: Long get() = raw.size.toLong() + FormatConstants.HEADER_HMAC_SIZE

    fun verify(headerAuthKey: ByteArray): Boolean =
        constantTimeEquals(Primitives.hmacSha256(headerAuthKey, raw), storedHmac)
}

object FortressFormat {

    /**
     * Parse a header from [input], leaving the stream positioned at the first data byte.
     *
     * Every field is range-checked before use: the header is unauthenticated until a key is
     * derived, so a crafted file must not be able to drive allocations, KDF cost, or loop bounds.
     */
    fun readHeader(input: InputStream): ParsedHeader {
        try {
            return readHeaderUnchecked(input)
        } catch (e: EOFException) {
            throw FortressException.InvalidFile("file is truncated", e)
        }
    }

    private fun readHeaderUnchecked(input: InputStream): ParsedHeader {
        val raw = java.io.ByteArrayOutputStream(512)
        fun take(n: Int): ByteArray = input.readExactly(n).also { raw.write(it) }

        val fixed = take(FormatConstants.FIXED_PREFIX_SIZE)
        if (!fixed.copyOfRange(0, 8).contentEquals(FormatConstants.MAGIC))
            throw FortressException.InvalidFile("missing FORTRESS signature")
        val version = fixed.readLe16(8)
        if (version != FormatConstants.VERSION) throw FortressException.InvalidFile("unsupported format version $version")
        val mode = fixed[10].toInt() and 0xFF
        if (mode != FormatConstants.MODE_PASSWORD && mode != FormatConstants.MODE_HYBRID)
            throw FortressException.InvalidFile("unsupported mode $mode")

        val kdf = KdfParams(
            fixed.readLe32(11), fixed.readLe32(15), fixed.readLe32(19),
            fixed.readLe32(23), fixed.readLe32(27), fixed.readLe32(31),
        )
        if (kdf.level == null) throw FortressException.UnsupportedParameters("KDF parameters match no security level")

        val salt = fixed.copyOfRange(35, 67)
        val nonceSeed = fixed.copyOfRange(67, 99)
        val originalSize = fixed.readLe64(99)
        if (originalSize < 0) throw FortressException.InvalidFile("bad original size")
        val chunkSize = fixed.readLeU32(107)
        if (chunkSize < 1 || chunkSize > FormatConstants.MAX_CHUNK_SIZE)
            throw FortressException.UnsupportedParameters("chunk size $chunkSize is outside the supported range")
        val commitment = fixed.copyOfRange(111, 175)
        val kemLen = fixed.readLeU32(175)

        val kem: ByteArray? = when (mode) {
            FormatConstants.MODE_HYBRID -> {
                if (kemLen != PostQuantum.CIPHERTEXT_SIZE.toLong()) throw FortressException.InvalidFile("bad ML-KEM ciphertext length")
                take(kemLen.toInt())
            }
            else -> {
                if (kemLen != 0L) throw FortressException.InvalidFile("unexpected KEM ciphertext")
                null
            }
        }

        val trapCount = take(1)[0].toInt() and 0xFF
        if (trapCount > FormatConstants.MAX_TRAPS) throw FortressException.InvalidFile("too many trap codes")
        val trapSalt = take(32)
        val trapHashes = List(trapCount) { take(FormatConstants.TRAP_HASH_SIZE) }

        val duressFlag = take(1)[0].toInt() and 0xFF
        if (duressFlag > 1) throw FortressException.InvalidFile("bad duress flag")
        val duressSalt = take(32)
        val duressNonce = take(32)
        val duressCommit = take(FormatConstants.COMMITMENT_SIZE)
        val tail = take(12)
        val duressSize = tail.readLe64(0)
        val duressChunks = tail.readLeU32(8)
        if (duressFlag == 1) {
            val expected = if (duressSize == 0L) 0L else (duressSize + chunkSize - 1) / chunkSize
            if (duressSize < 0 || duressChunks != expected) throw FortressException.InvalidFile("inconsistent duress section")
        }

        val storedHmac = input.readExactly(FormatConstants.HEADER_HMAC_SIZE)
        val header = FortressHeader(
            mode, kdf, salt, nonceSeed, originalSize, chunkSize.toInt(), commitment, kem,
            trapCount, trapSalt, trapHashes,
            duressFlag == 1, duressSalt, duressNonce, duressCommit, duressSize, duressChunks,
        )
        return ParsedHeader(header, raw.toByteArray(), storedHmac)
    }

    fun writeChunk(out: OutputStream, ct: ByteArray) {
        out.write(le32(ct.size))
        out.write(ct)
    }

    /** Read one length-prefixed chunk, bounding its length by the header's chunk size. */
    fun readChunk(input: InputStream, chunkSize: Int): ByteArray {
        try {
            val len = input.readExactly(4).readLeU32(0)
            if (len < FormatConstants.MIN_CHUNK_CIPHERTEXT || len > chunkSize.toLong() + FormatConstants.MAX_CHUNK_OVERHEAD)
                throw FortressException.Tampered("chunk length")
            return input.readExactly(len.toInt())
        } catch (e: EOFException) {
            throw FortressException.Tampered("file is truncated")
        }
    }

    fun readFooter(input: InputStream): ByteArray = try {
        input.readExactly(FormatConstants.FOOTER_SIZE)
    } catch (e: EOFException) {
        throw FortressException.Tampered("missing footer")
    }
}

/** Streaming footer chain: SHA3-256("fortress-footer-chain-v2" ‖ key ‖ Σ LE32(len) ‖ ct). */
internal class FooterChain(footerAuthKey: ByteArray) {
    private val h = Sha3Stream().apply {
        update("fortress-footer-chain-v2".toByteArray())
        update(footerAuthKey)
    }

    fun add(ct: ByteArray) {
        h.update(le32(ct.size))
        h.update(ct)
    }

    fun digest(): ByteArray = h.digest()
}
