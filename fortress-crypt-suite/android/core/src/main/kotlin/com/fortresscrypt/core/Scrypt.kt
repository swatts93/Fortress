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

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.IntBuffer

/**
 * A block of memory outside the managed heap. scrypt's working array is 128·r·N bytes
 * (1 GiB at the `paranoid` level) — far above Android's per-app Java heap limit — so it
 * lives in memory supplied by the platform (Android: `SharedMemory`; JVM: direct buffers).
 */
class OffHeapRegion(val buffer: ByteBuffer, private val release: () -> Unit) : AutoCloseable {
    override fun close() = release()
}

fun interface OffHeapAllocator {
    /** Allocate exactly [bytes] bytes (≤ 1 GiB per call). */
    fun allocate(bytes: Int): OffHeapRegion

    companion object {
        /** Plain JVM direct buffers. Fine for desktop/JVM tests. */
        val Direct = OffHeapAllocator { bytes -> OffHeapRegion(ByteBuffer.allocateDirect(bytes)) {} }
    }
}

/**
 * scrypt (RFC 7914), written against [OffHeapAllocator] memory so the large `V` array is
 * never on the Java heap. Verified against the RFC 7914 test vectors and Bouncy Castle's
 * implementation in the unit tests.
 */
object Scrypt {

    private const val MAX_SEGMENT_BYTES = 1 shl 30

    fun derive(
        password: ByteArray, salt: ByteArray,
        n: Int, r: Int, p: Int, dkLen: Int,
        allocator: OffHeapAllocator = OffHeapAllocator.Direct,
    ): ByteArray = derive(password, salt, n, r, p, dkLen, allocator, MAX_SEGMENT_BYTES)

    /** [maxSegmentBytes] is exposed for tests that exercise the multi-segment path with small N. */
    internal fun derive(
        password: ByteArray, salt: ByteArray,
        n: Int, r: Int, p: Int, dkLen: Int,
        allocator: OffHeapAllocator, maxSegmentBytes: Int,
    ): ByteArray {
        require(n > 1 && (n and (n - 1)) == 0) { "scrypt N must be a power of two > 1" }
        require(r in 1..64 && p in 1..16) { "scrypt r/p out of range" }

        val blockBytes = 128 * r
        val blockInts = 32 * r
        val b = Primitives.pbkdf2Sha256(password, salt, 1, p * blockBytes)

        val blocksPerSegment = minOf(n, maxSegmentBytes / blockBytes)
        val segmentCount = (n + blocksPerSegment - 1) / blocksPerSegment
        val regions = ArrayList<OffHeapRegion>(segmentCount)
        val x = IntArray(blockInts)
        val y = IntArray(blockInts)
        val t = IntArray(blockInts)
        val s = IntArray(16)
        try {
            repeat(segmentCount) { regions.add(allocator.allocate(blocksPerSegment * blockBytes)) }
            val segments = regions.map { it.buffer.order(ByteOrder.nativeOrder()).asIntBuffer() }

            for (i in 0 until p) {
                val base = i * blockBytes
                for (k in 0 until blockInts) x[k] = b.readLe32(base + 4 * k)
                roMix(x, y, t, s, segments, blocksPerSegment, n, r)
                for (k in 0 until blockInts) {
                    val v = x[k]
                    b[base + 4 * k] = v.toByte()
                    b[base + 4 * k + 1] = (v ushr 8).toByte()
                    b[base + 4 * k + 2] = (v ushr 16).toByte()
                    b[base + 4 * k + 3] = (v ushr 24).toByte()
                }
            }
            return Primitives.pbkdf2Sha256(password, b, 1, dkLen)
        } finally {
            regions.forEach { runCatching { it.close() } }
            b.wipe(); x.fill(0); y.fill(0); t.fill(0); s.fill(0)
        }
    }

    private fun roMix(
        x: IntArray, y: IntArray, t: IntArray, s: IntArray,
        segments: List<IntBuffer>, blocksPerSegment: Int, n: Int, r: Int,
    ) {
        val blockInts = 32 * r
        for (i in 0 until n) {
            val seg = segments[i / blocksPerSegment]
            seg.position((i % blocksPerSegment) * blockInts)
            seg.put(x, 0, blockInts)
            blockMix(x, y, s, r)
        }
        val last = (2 * r - 1) * 16
        for (i in 0 until n) {
            val j = x[last] and (n - 1)
            val seg = segments[j / blocksPerSegment]
            seg.position((j % blocksPerSegment) * blockInts)
            seg.get(t, 0, blockInts)
            for (k in 0 until blockInts) x[k] = x[k] xor t[k]
            blockMix(x, y, s, r)
        }
    }

    /** BlockMix_{Salsa20/8, r}: result replaces [b]; [y] and [x16] are scratch. */
    private fun blockMix(b: IntArray, y: IntArray, x16: IntArray, r: Int) {
        System.arraycopy(b, (2 * r - 1) * 16, x16, 0, 16)
        for (i in 0 until 2 * r) {
            val off = i * 16
            for (k in 0 until 16) x16[k] = x16[k] xor b[off + k]
            salsa208(x16)
            val dest = if (i and 1 == 0) (i shr 1) * 16 else (r + (i shr 1)) * 16
            System.arraycopy(x16, 0, y, dest, 16)
        }
        System.arraycopy(y, 0, b, 0, 32 * r)
    }

    private fun salsa208(b: IntArray) {
        var x0 = b[0]; var x1 = b[1]; var x2 = b[2]; var x3 = b[3]
        var x4 = b[4]; var x5 = b[5]; var x6 = b[6]; var x7 = b[7]
        var x8 = b[8]; var x9 = b[9]; var x10 = b[10]; var x11 = b[11]
        var x12 = b[12]; var x13 = b[13]; var x14 = b[14]; var x15 = b[15]
        repeat(4) {
            x4 = x4 xor Integer.rotateLeft(x0 + x12, 7);  x8 = x8 xor Integer.rotateLeft(x4 + x0, 9)
            x12 = x12 xor Integer.rotateLeft(x8 + x4, 13); x0 = x0 xor Integer.rotateLeft(x12 + x8, 18)
            x9 = x9 xor Integer.rotateLeft(x5 + x1, 7);   x13 = x13 xor Integer.rotateLeft(x9 + x5, 9)
            x1 = x1 xor Integer.rotateLeft(x13 + x9, 13); x5 = x5 xor Integer.rotateLeft(x1 + x13, 18)
            x14 = x14 xor Integer.rotateLeft(x10 + x6, 7); x2 = x2 xor Integer.rotateLeft(x14 + x10, 9)
            x6 = x6 xor Integer.rotateLeft(x2 + x14, 13); x10 = x10 xor Integer.rotateLeft(x6 + x2, 18)
            x3 = x3 xor Integer.rotateLeft(x15 + x11, 7); x7 = x7 xor Integer.rotateLeft(x3 + x15, 9)
            x11 = x11 xor Integer.rotateLeft(x7 + x3, 13); x15 = x15 xor Integer.rotateLeft(x11 + x7, 18)
            x1 = x1 xor Integer.rotateLeft(x0 + x3, 7);   x2 = x2 xor Integer.rotateLeft(x1 + x0, 9)
            x3 = x3 xor Integer.rotateLeft(x2 + x1, 13);  x0 = x0 xor Integer.rotateLeft(x3 + x2, 18)
            x6 = x6 xor Integer.rotateLeft(x5 + x4, 7);   x7 = x7 xor Integer.rotateLeft(x6 + x5, 9)
            x4 = x4 xor Integer.rotateLeft(x7 + x6, 13);  x5 = x5 xor Integer.rotateLeft(x4 + x7, 18)
            x11 = x11 xor Integer.rotateLeft(x10 + x9, 7); x8 = x8 xor Integer.rotateLeft(x11 + x10, 9)
            x9 = x9 xor Integer.rotateLeft(x8 + x11, 13); x10 = x10 xor Integer.rotateLeft(x9 + x8, 18)
            x12 = x12 xor Integer.rotateLeft(x15 + x14, 7); x13 = x13 xor Integer.rotateLeft(x12 + x15, 9)
            x14 = x14 xor Integer.rotateLeft(x13 + x12, 13); x15 = x15 xor Integer.rotateLeft(x14 + x13, 18)
        }
        b[0] += x0; b[1] += x1; b[2] += x2; b[3] += x3
        b[4] += x4; b[5] += x5; b[6] += x6; b[7] += x7
        b[8] += x8; b[9] += x9; b[10] += x10; b[11] += x11
        b[12] += x12; b[13] += x13; b[14] += x14; b[15] += x15
    }
}
