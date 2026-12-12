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

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

/** The six memory-hard cost parameters stored in every header (SPECIFICATION §3). */
data class KdfParams(
    val argon2Time: Int, val argon2MemoryKiB: Int, val argon2Parallelism: Int,
    val scryptN: Int, val scryptR: Int, val scryptP: Int,
) {
    /** The named level these parameters belong to, or null if they match none. */
    val level: SecurityLevel? get() = SecurityLevel.entries.firstOrNull { it.params == this }
}

/**
 * The four official presets. Values are identical to `keys.py` ARGON2_PRESETS / SCRYPT_PRESETS.
 * The two memory-hard phases run one after the other, so peak memory is the larger of the two.
 */
enum class SecurityLevel(val id: String, val params: KdfParams) {
    STANDARD("standard", KdfParams(4, 131_072, 4, 1 shl 17, 8, 1)),
    HIGH("high", KdfParams(6, 524_288, 4, 1 shl 19, 8, 1)),
    PARANOID("paranoid", KdfParams(10, 1_048_576, 8, 1 shl 20, 8, 2)),
    FORTRESS("fortress", KdfParams(14, 2_097_152, 8, 1 shl 21, 8, 2));

    /** Peak bytes needed by the KDF (max of Argon2id and scrypt working sets). */
    val peakMemoryBytes: Long
        get() = maxOf(params.argon2MemoryKiB.toLong() * 1024, 128L * params.scryptR * params.scryptN)

    /**
     * Whether a duress match wipes the real data automatically (AUDIT_FINDINGS FC-02):
     * on for paranoid/fortress, off for standard/high, unless the caller overrides it.
     */
    val autoDestroyOnDuress: Boolean get() = this == PARANOID || this == FORTRESS

    companion object {
        fun fromId(id: String): SecurityLevel? = entries.firstOrNull { it.id == id }
    }
}

/** Argon2id provider: the app uses native libargon2 (argon2kt); JVM tests use Bouncy Castle. */
fun interface Argon2id {
    fun hash(password: ByteArray, salt: ByteArray, timeCost: Int, memoryKiB: Int, parallelism: Int, outLen: Int): ByteArray

    companion object {
        val BouncyCastle = Argon2id { password, salt, t, m, p, outLen ->
            val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withIterations(t).withMemoryAsKB(m).withParallelism(p)
                .withSalt(salt).build()
            val gen = Argon2BytesGenerator()
            gen.init(params)
            ByteArray(outLen).also { gen.generateBytes(password, it) }
        }
    }
}

/** Platform hooks for the memory-hard phases. */
class CryptoPlatform(
    val argon2: Argon2id,
    val allocator: OffHeapAllocator,
    /** Called before each KDF run; throw [FortressException.InsufficientMemory] to refuse. */
    val memoryGuard: (SecurityLevel) -> Unit = {},
) {
    companion object {
        val Jvm = CryptoPlatform(Argon2id.BouncyCastle, OffHeapAllocator.Direct)
    }
}

/** The 11 sub-keys plus nonce seed and key commitment (SPECIFICATION §4, §7.2). */
class FortressKeys internal constructor(
    val p1Aes: ByteArray, val p1ChaCha: ByteArray, val p1Camellia: ByteArray, val p1Hmac: ByteArray,
    val p2Aes: ByteArray, val p2ChaCha: ByteArray, val p2Camellia: ByteArray, val p2Hmac: ByteArray,
    val headerAuth: ByteArray, val footerAuth: ByteArray, val padding: ByteArray,
    val nonceSeed: ByteArray, val commitment: ByteArray,
) {
    /** Overwrite all key material in place (ByteArrays are mutable on the JVM). */
    fun wipe() {
        listOf(p1Aes, p1ChaCha, p1Camellia, p1Hmac, p2Aes, p2ChaCha, p2Camellia, p2Hmac,
            headerAuth, footerAuth, padding).forEach { it.wipe() }
    }
}

object KeyDerivation {
    const val SALT_SIZE = 32
    const val NONCE_SEED_SIZE = 32
    private const val MASTER_SIZE = 64
    private const val SUBKEY_SIZE = 32

    private val SCRYPT_SALT_LABEL = "fortress-scrypt-salt-v2".toByteArray()

    /** Argon2id → (optional ML-KEM mix) → scrypt → XOR → HKDF-SHA512 → 11 sub-keys. */
    fun deriveKeys(
        password: ByteArray, salt: ByteArray, nonceSeed: ByteArray, params: KdfParams,
        platform: CryptoPlatform, kemSharedSecret: ByteArray? = null,
    ): FortressKeys {
        val level = params.level
            ?: throw FortressException.UnsupportedParameters("KDF parameters match no security level")
        platform.memoryGuard(level)

        var phase1 = platform.argon2.hash(
            password, salt, params.argon2Time, params.argon2MemoryKiB, params.argon2Parallelism, MASTER_SIZE
        )
        if (kemSharedSecret != null) {
            val mixed = Primitives.hkdfSha512(
                phase1 + kemSharedSecret, salt, "fortress-hybrid-pre-scrypt-v2".toByteArray(), MASTER_SIZE
            )
            phase1.wipe()
            phase1 = mixed
        }
        val scryptSalt = Primitives.sha3_256(SCRYPT_SALT_LABEL, salt)
        val phase2 = Scrypt.derive(
            phase1, scryptSalt, params.scryptN, params.scryptR, params.scryptP, MASTER_SIZE, platform.allocator
        )
        val combined = ByteArray(MASTER_SIZE) { (phase1[it].toInt() xor phase2[it].toInt()).toByte() }
        phase1.wipe(); phase2.wipe()
        val master = Primitives.hkdfSha512(combined, salt, "fortress-master-key-v2".toByteArray(), MASTER_SIZE)
        combined.wipe()

        fun sub(label: String) = Primitives.hkdfSha512(master, salt, label.toByteArray(), SUBKEY_SIZE)
        val p1a = sub("fortress-p1-aes256gcm-v2")
        val p1c = sub("fortress-p1-chacha20poly1305-v2")
        val p1m = sub("fortress-p1-camellia256cbc-v2")
        val p1h = sub("fortress-p1-hmac-sha512-v2")
        val p2a = sub("fortress-p2-aes256gcm-v2")
        val p2c = sub("fortress-p2-chacha20poly1305-v2")
        val p2m = sub("fortress-p2-camellia256cbc-v2")
        val p2h = sub("fortress-p2-hmac-sha512-v2")
        val hdr = sub("fortress-header-auth-sha256-v2")
        val ftr = sub("fortress-footer-auth-sha3-256-v2")
        val pad = sub("fortress-padding-key-v2")
        master.wipe()

        val commitment = Primitives.sha3_512(
            "fortress-key-commitment-v2".toByteArray(), p1a, p1c, p1m, p1h, p2a, p2c, p2m, p2h, hdr, ftr
        )
        return FortressKeys(p1a, p1c, p1m, p1h, p2a, p2c, p2m, p2h, hdr, ftr, pad, nonceSeed.copyOf(), commitment)
    }

    // ── Trap codes (SPECIFICATION §8.1) ────────────────────────────────

    fun hashTrapCode(trapSalt: ByteArray, index: Int, code: String): ByteArray =
        Primitives.sha3_256(trapSalt, le32(index), code.toByteArray(Charsets.UTF_8))

    fun verifyTrapCode(trapSalt: ByteArray, index: Int, code: String, expected: ByteArray): Boolean =
        constantTimeEquals(hashTrapCode(trapSalt, index, code), expected)
}
