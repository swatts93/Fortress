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

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import java.io.EOFException
import java.io.InputStream
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Standard, well-vetted primitives used by the Fortress construction (SPECIFICATION §1). */
internal object Primitives {

    private val rng = SecureRandom()

    fun random(size: Int): ByteArray = ByteArray(size).also { rng.nextBytes(it) }

    fun fillRandom(buf: ByteArray) = rng.nextBytes(buf)

    /** HKDF-SHA512 (RFC 5869). */
    fun hkdfSha512(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val gen = HKDFBytesGenerator(SHA512Digest())
        gen.init(HKDFParameters(ikm, salt, info))
        val out = ByteArray(length)
        gen.generateBytes(out, 0, length)
        return out
    }

    fun hmacSha512(key: ByteArray, data: ByteArray): ByteArray = hmac("HmacSHA512", key, data)

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray = hmac("HmacSHA256", key, data)

    private fun hmac(alg: String, key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(alg)
        mac.init(SecretKeySpec(key, alg))
        return mac.doFinal(data)
    }

    fun sha3_256(vararg parts: ByteArray): ByteArray = sha3(256, parts)

    fun sha3_512(vararg parts: ByteArray): ByteArray = sha3(512, parts)

    private fun sha3(bits: Int, parts: Array<out ByteArray>): ByteArray {
        val d = SHA3Digest(bits)
        for (p in parts) d.update(p, 0, p.size)
        val out = ByteArray(d.digestSize)
        d.doFinal(out, 0)
        return out
    }

    /** PBKDF2-HMAC-SHA256 over raw bytes (used inside scrypt, RFC 7914). */
    fun pbkdf2Sha256(password: ByteArray, salt: ByteArray, iterations: Int, length: Int): ByteArray {
        val gen = PKCS5S2ParametersGenerator(SHA256Digest())
        gen.init(password, salt, iterations)
        return (gen.generateDerivedMacParameters(length * 8) as KeyParameter).key
    }
}

/** Incremental SHA3-256 (used for the streaming footer chain, §7.3). */
internal class Sha3Stream {
    private val d = SHA3Digest(256)
    fun update(b: ByteArray) = d.update(b, 0, b.size)
    fun digest(): ByteArray = ByteArray(32).also { d.doFinal(it, 0) }
}

/** Constant-time equality for tags, commitments and trap hashes. */
fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
    if (a.size != b.size) return false
    var diff = 0
    for (i in a.indices) diff = diff or (a[i].toInt() xor b[i].toInt())
    return diff == 0
}

internal fun ByteArray.wipe() = fill(0)

// ── Little-endian helpers ──────────────────────────────────────────────

internal fun le16(v: Int) = byteArrayOf(v.toByte(), (v ushr 8).toByte())

internal fun le32(v: Int) = byteArrayOf(
    v.toByte(), (v ushr 8).toByte(), (v ushr 16).toByte(), (v ushr 24).toByte()
)

internal fun le32(v: Long) = le32(v.toInt())

internal fun le64(v: Long) = ByteArray(8) { i -> (v ushr (8 * i)).toByte() }

internal fun ByteArray.readLe16(off: Int): Int =
    (this[off].toInt() and 0xFF) or ((this[off + 1].toInt() and 0xFF) shl 8)

internal fun ByteArray.readLe32(off: Int): Int =
    (this[off].toInt() and 0xFF) or
        ((this[off + 1].toInt() and 0xFF) shl 8) or
        ((this[off + 2].toInt() and 0xFF) shl 16) or
        ((this[off + 3].toInt() and 0xFF) shl 24)

internal fun ByteArray.readLeU32(off: Int): Long = readLe32(off).toLong() and 0xFFFF_FFFFL

internal fun ByteArray.readLe64(off: Int): Long {
    var v = 0L
    for (i in 7 downTo 0) v = (v shl 8) or (this[off + i].toLong() and 0xFF)
    return v
}

/** Read exactly [n] bytes or throw [EOFException]. */
internal fun InputStream.readExactly(n: Int): ByteArray {
    val buf = ByteArray(n)
    var read = 0
    while (read < n) {
        val r = read(buf, read, n - read)
        if (r < 0) throw EOFException("Unexpected end of data")
        read += r
    }
    return buf
}

/** Fill [buf] as far as possible; returns bytes read (< buf.size only at end of stream). */
internal fun InputStream.readUpTo(buf: ByteArray): Int {
    var read = 0
    while (read < buf.size) {
        val r = read(buf, read, buf.size - read)
        if (r < 0) break
        read += r
    }
    return read
}

internal fun InputStream.skipExactly(n: Long) {
    var left = n
    val scratch = ByteArray(8192)
    while (left > 0) {
        val r = read(scratch, 0, minOf(left, scratch.size.toLong()).toInt())
        if (r < 0) throw EOFException("Unexpected end of data")
        left -= r
    }
}

/** Counts bytes actually consumed by the caller (not bytes buffered underneath). */
internal class CountingInputStream(private val inner: InputStream) : InputStream() {
    var count = 0L
        private set

    override fun read(): Int = inner.read().also { if (it >= 0) count++ }
    override fun read(b: ByteArray, off: Int, len: Int): Int =
        inner.read(b, off, len).also { if (it > 0) count += it }

    override fun close() = inner.close()
}
