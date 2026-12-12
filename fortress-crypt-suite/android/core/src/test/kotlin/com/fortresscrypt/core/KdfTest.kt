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

import org.bouncycastle.crypto.generators.SCrypt
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

internal fun String.hex(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()
internal fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

class ScryptTest {
    // RFC 7914 §12 test vectors (independently re-checked against Python's hashlib.scrypt).
    @Test fun rfc7914_vector1() = check("", "", 16, 1, 1,
        "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906")

    @Test fun rfc7914_vector2() = check("password", "NaCl", 1024, 8, 16,
        "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640")

    @Test fun rfc7914_vector3() = check("pleaseletmein", "SodiumChloride", 16384, 8, 1,
        "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887")

    /** N = 2^20 — the same working-set size as the `paranoid` level (1 GiB, off-heap). */
    @Test fun rfc7914_vector4_1GiB() = check("pleaseletmein", "SodiumChloride", 1048576, 8, 1,
        "2101cb9b6a511aaeaddbbe09cf70f881ec568d574a2ffd4dabe5ee9820adaa478e56fd8f4ba5d09ffa1c6d927c40f4c337304049e8a952fbcbf45c6fa77a41a4")

    private fun check(pw: String, salt: String, n: Int, r: Int, p: Int, expected: String) {
        assertEquals(expected, Scrypt.derive(pw.toByteArray(), salt.toByteArray(), n, r, p, 64).hex())
    }

    @Test fun matchesBouncyCastleAcrossParameters() {
        val rnd = Random(7)
        for ((n, r, p) in listOf(Triple(2, 1, 1), Triple(64, 2, 3), Triple(1024, 8, 2), Triple(4096, 4, 1))) {
            val pw = rnd.nextBytes(40); val salt = rnd.nextBytes(32)
            assertContentEquals(SCrypt.generate(pw, salt, n, r, p, 64), Scrypt.derive(pw, salt, n, r, p, 64), "N=$n r=$r p=$p")
        }
    }

    /** The `fortress` level needs 2 GiB, split across two 1 GiB segments; exercise that path with small segments. */
    @Test fun multiSegmentMatchesSingleSegment() {
        val pw = "seg".toByteArray(); val salt = ByteArray(32) { it.toByte() }
        val single = Scrypt.derive(pw, salt, 4096, 8, 2, 64)
        for (seg in listOf(1024, 3 * 1024, 64 * 1024)) {
            assertContentEquals(single, Scrypt.derive(pw, salt, 4096, 8, 2, 64, OffHeapAllocator.Direct, seg), "segment=$seg")
        }
    }

    @Test fun rejectsBadN() {
        assertFailsWith<IllegalArgumentException> { Scrypt.derive(ByteArray(1), ByteArray(1), 1000, 8, 1, 64) }
    }
}

/** Deterministic vectors shared with the Python audit suite (audit-package/tests/vectors/kdf_vectors.json). */
class KdfVectorTest {
    private val json = javaClass.getResource("/kdf_vectors.json")!!.readText()
    private fun field(name: String): String =
        Regex("\"$name\"\\s*:\\s*\"([0-9a-f]+)\"").find(json)?.groupValues?.get(1) ?: error("missing $name")

    private val salt = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".hex()
    private val nonceSeed = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f".hex()

    @Test fun derivedKeysCommitmentNoncesAndPaddingMatchReference() {
        val keys = KeyDerivation.deriveKeys(
            "correct horse battery staple".toByteArray(), salt, nonceSeed,
            SecurityLevel.STANDARD.params, CryptoPlatform.Jvm,
        )
        val expected = mapOf(
            "p1_aes" to keys.p1Aes, "p1_chacha" to keys.p1ChaCha, "p1_camellia" to keys.p1Camellia, "p1_hmac" to keys.p1Hmac,
            "p2_aes" to keys.p2Aes, "p2_chacha" to keys.p2ChaCha, "p2_camellia" to keys.p2Camellia, "p2_hmac" to keys.p2Hmac,
            "header_auth" to keys.headerAuth, "footer_auth" to keys.footerAuth, "padding" to keys.padding,
        )
        for ((name, actual) in expected) assertEquals(field(name), actual.hex(), name)
        assertEquals(field("key_commitment_hex"), keys.commitment.hex())

        val n0 = Engine.chunkNonces(nonceSeed, 0, 1)
        assertEquals("9fa8f0ca2cefb5d9d7a09007", n0.aes.hex())
        assertEquals("aad3a40560d87b9b415b3c9c", n0.chacha.hex())
        assertEquals("05ef6aff94edf06d3e240beb6c381c3b", n0.camelliaIv.hex())
        val n1 = Engine.chunkNonces(nonceSeed, 1, 2)
        assertEquals("c4888bc76806f49d92f64266", n1.aes.hex())
        assertEquals("4d501e0955fa518b578da5b7", n1.chacha.hex())
        assertEquals("4634b75137387429c41c6467dca53343", n1.camelliaIv.hex())

        assertEquals(listOf(765, 2695, 2349, 3307, 1782), (0L..4L).map { Engine.paddingLength(keys.padding, it) })
    }

    @Test fun trapHashesMatchReference() {
        assertEquals(field("index0_alpha"), KeyDerivation.hashTrapCode(salt, 0, "alpha").hex())
        assertEquals(field("index1_alpha"), KeyDerivation.hashTrapCode(salt, 1, "alpha").hex())
    }

    @Test fun presetsMatchPythonAndRejectCustom() {
        assertEquals(SecurityLevel.PARANOID, KdfParams(10, 1_048_576, 8, 1 shl 20, 8, 2).level)
        assertEquals(1L shl 30, SecurityLevel.PARANOID.peakMemoryBytes)
        assertEquals(2L shl 30, SecurityLevel.FORTRESS.peakMemoryBytes)
        assertFailsWith<FortressException.UnsupportedParameters> {
            KeyDerivation.deriveKeys(ByteArray(1), salt, nonceSeed, KdfParams(1, 8, 1, 2, 1, 1), CryptoPlatform.Jvm)
        }
    }
}
