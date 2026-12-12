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

package com.fortresscrypt.app.platform

import android.app.ActivityManager
import android.content.Context
import android.os.SharedMemory
import android.system.ErrnoException
import com.fortresscrypt.core.Argon2id
import com.fortresscrypt.core.CryptoPlatform
import com.fortresscrypt.core.FortressException
import com.fortresscrypt.core.OffHeapAllocator
import com.fortresscrypt.core.OffHeapRegion
import com.fortresscrypt.core.SecurityLevel
import com.lambdapioneer.argon2kt.Argon2Exception
import com.lambdapioneer.argon2kt.Argon2Kt
import com.lambdapioneer.argon2kt.Argon2Mode
import com.lambdapioneer.argon2kt.Argon2Version
import androidx.annotation.VisibleForTesting
import java.nio.ByteBuffer

/**
 * Android implementations of the memory-hard KDF hooks:
 *  - Argon2id runs in native libargon2 (memory is malloc'd outside the Java heap).
 *  - scrypt's working array lives in anonymous [SharedMemory], also outside the Java heap.
 * Without these, any level above `standard` would exceed the per-app heap limit.
 */
class AndroidCrypto(private val context: Context) {

    private val argon2 by lazy { Argon2Kt() }

    val platform: CryptoPlatform = platformForTests ?: CryptoPlatform(
        argon2 = Argon2id { password, salt, t, m, p, outLen ->
            // Use our own direct buffers so the password copy handed to native code can be zeroed afterwards.
            val pw = ByteBuffer.allocateDirect(password.size).put(password)
            val sl = ByteBuffer.allocateDirect(salt.size).put(salt)
            try {
                val result = try {
                    argon2.hash(Argon2Mode.ARGON2_ID, pw, sl, t, m, p, outLen, Argon2Version.V13)
                } catch (e: Argon2Exception) {
                    // libargon2 couldn't malloc m KiB: report it like our own memory guard does.
                    if (e.message.orEmpty().contains("MEMORY_ALLOCATION")) {
                        throw FortressException.InsufficientMemory(m * 1024L, availableBytes())
                    }
                    throw e
                }
                val raw = result.rawHash
                val out = ByteArray(raw.remaining()).also { raw.duplicate().get(it) }
                zero(raw)
                zero(result.encodedOutput)
                out
            } finally {
                zero(pw)
                zero(sl)
            }
        },
        allocator = OffHeapAllocator { bytes ->
            val shm = try {
                SharedMemory.create("fortress-kdf", bytes)
            } catch (e: ErrnoException) {
                throw FortressException.InsufficientMemory(bytes.toLong(), availableBytes())
            }
            val buf = shm.mapReadWrite()
            OffHeapRegion(buf) {
                SharedMemory.unmap(buf)
                shm.close()
            }
        },
        memoryGuard = { level -> ensureMemoryFor(level) },
    )

    private fun memoryInfo(): ActivityManager.MemoryInfo {
        val am = context.getSystemService(ActivityManager::class.java)
        return ActivityManager.MemoryInfo().also { am.getMemoryInfo(it) }
    }

    fun totalBytes(): Long = memoryInfo().totalMem
    fun availableBytes(): Long = memoryInfo().availMem

    /** Refuse to start a KDF the device can't currently hold (instead of being killed mid-way). */
    fun ensureMemoryFor(level: SecurityLevel) {
        val needed = level.peakMemoryBytes + HEADROOM
        val avail = availableBytes()
        if (needed > avail) throw FortressException.InsufficientMemory(needed, avail)
    }

    /** Levels offered for *new* encryption: peak KDF memory at most a quarter of the device's RAM. */
    fun levelsForNewFiles(): List<SecurityLevel> {
        val total = totalBytes()
        return SecurityLevel.entries.filter { it == SecurityLevel.STANDARD || it.peakMemoryBytes <= total / 4 }
    }

    /** Sensible default: `high` where the device comfortably supports it, else `standard`. */
    fun recommendedLevel(): SecurityLevel =
        if (SecurityLevel.HIGH in levelsForNewFiles()) SecurityLevel.HIGH else SecurityLevel.STANDARD

    companion object {
        /**
         * JVM tests (Robolectric) can't load libargon2's Android binaries, so they substitute the
         * pure-Java platform here. Never set by the app.
         */
        @VisibleForTesting
        @Volatile
        var platformForTests: CryptoPlatform? = null

        private const val HEADROOM = 96L * 1024 * 1024

        private fun zero(buf: ByteBuffer) {
            val b = buf.duplicate()
            b.clear()
            while (b.hasRemaining()) b.put(0)
        }
    }
}
