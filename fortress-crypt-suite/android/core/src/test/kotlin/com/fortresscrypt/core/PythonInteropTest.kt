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

import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlin.random.Random
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Byte-level interoperability with the normative Python reference (`core-python`).
 * Runs only when FORTRESS_PYTHON points at an interpreter with `fortress` (and `pqcrypto<1`) installed.
 */
class PythonInteropTest {
    private val python: String? = System.getProperty("fortress.python")
    private val dir: File = Files.createTempDirectory("fortress-interop").toFile()
    private val platform = CryptoPlatform.Jvm

    @BeforeTest fun requirePython() = assumeTrue(python != null, "FORTRESS_PYTHON not set — skipping Python interop")
    @AfterTest fun cleanup() { dir.deleteRecursively() }

    private fun py(script: String): String {
        val f = File(dir, "s${Random.nextInt(1_000_000)}.py").apply { writeText(script.trimIndent()) }
        val err = File(dir, "stderr.txt")
        val p = ProcessBuilder(python, f.absolutePath).directory(dir).redirectError(err).start()
        val out = p.inputStream.bufferedReader(Charsets.UTF_8).readText()
        assertTrue(p.waitFor(300, TimeUnit.SECONDS), "python timed out")
        assertEquals(0, p.exitValue(), "python failed:\n$out\n${err.readText()}")
        return out.trim()
    }

    private fun ktDecrypt(file: File, password: String, opts: DecryptOptions = DecryptOptions()): Pair<ByteArray, DecryptResult> {
        val out = File(dir, "kt-out-${Random.nextInt()}")
        val r = file.inputStream().use { FortressFile.decrypt(it, out, password, opts, platform) }
        return out.readBytes() to r
    }

    @Test fun pythonFileWithTrapsAndDuress_decryptsInKotlin() {
        val real = Random(11).nextBytes(10_000)
        val decoy = "decoy contents".toByteArray()
        File(dir, "real.bin").writeBytes(real)
        File(dir, "decoy.bin").writeBytes(decoy)
        py("""
            from fortress.api import encrypt_file
            encrypt_file("real.bin", "py.fortress", password="real-pw", security_level="standard",
                         chunk_size=4096, trap_codes=["alpha", "bravo"],
                         duress_password="duress-pw", duress_data_path="decoy.bin")
        """)
        val f = File(dir, "py.fortress")
        assertContentEquals(real, ktDecrypt(f, "real-pw", DecryptOptions(trapCodes = listOf("alpha", "bravo"))).first)
        val (pt, r) = ktDecrypt(f, "duress-pw")
        assertContentEquals(decoy, pt)
        assertTrue(r.isDuress)
    }

    @Test fun kotlinFileWithTrapsAndDuress_decryptsInPython() {
        val real = Random(12).nextBytes(9_999)
        val decoy = Random(13).nextBytes(5_000)
        val f = File(dir, "kt.fortress")
        FortressFile.encrypt(
            ByteArrayInputStream(real), f, "real-pw",
            EncryptOptions(SecurityLevel.STANDARD, chunkSize = 4096, trapCodes = listOf("one", "two", "three"),
                duressPassword = "duress-pw", duressData = { ByteArrayInputStream(decoy) }),
            platform,
        )
        py("""
            from fortress.api import decrypt_file
            r = decrypt_file("kt.fortress", "real.out", password="real-pw", trap_codes=["one", "two", "three"])
            assert r["verified"] and not r["duress"], r
            r = decrypt_file("kt.fortress", "decoy.out", password="duress-pw")
            assert r["duress"] and not r["real_data_destroyed"], r
        """)
        assertContentEquals(real, File(dir, "real.out").readBytes())
        assertContentEquals(decoy, File(dir, "decoy.out").readBytes())
    }

    @Test fun kotlinTrapTriggerDestroysFileForPythonToo() {
        val f = File(dir, "trap.fortress")
        FortressFile.encrypt(ByteArrayInputStream("x".toByteArray()), f, "pw", EncryptOptions(SecurityLevel.STANDARD, trapCodes = listOf("t")), platform)
        val e = runCatching { ktDecrypt(f, "pw", DecryptOptions(trapCodes = listOf("wrong"), destructiveAccess = FortressFile.fileAccess(f))) }.exceptionOrNull()
        assertTrue(e is FortressException.TrapTriggered && e.destroyed)
        py("""
            from fortress.api import decrypt_file
            try:
                decrypt_file("trap.fortress", "o", password="pw", trap_codes=["t"])
                raise SystemExit("python decrypted a destroyed file")
            except ValueError as e:
                assert "wrong password" in str(e), e
        """)
    }

    @Test fun postQuantumHybrid_bothDirections() {
        // Python keypair + file → Kotlin.
        File(dir, "data.bin").writeBytes("pq from python".toByteArray())
        py("""
            from fortress import pq
            from fortress.api import encrypt_file
            pk, sk = pq.generate_keypair()
            pq.save_keypair(pk, sk, ".", "py")
            encrypt_file("data.bin", "pq.fortress", password="pw", security_level="standard", pq_public_key=pk)
        """)
        val sk = PostQuantum.parseKeyFile(File(dir, "py.sec.json").readText())
        assertEquals(PostQuantum.KeyType.SECRET, sk.type)
        val pk = PostQuantum.parseKeyFile(File(dir, "py.pub.json").readText())
        assertContentEquals(pk.key, PostQuantum.publicKeyFromSecret(sk.key))
        assertContentEquals("pq from python".toByteArray(), ktDecrypt(File(dir, "pq.fortress"), "pw", DecryptOptions(pqSecretKey = sk.key)).first)

        // Kotlin keypair + file → Python (key files written in the same JSON shape).
        val kp = PostQuantum.generateKeyPair()
        File(dir, "kt.pub.json").writeText(PostQuantum.encodeKeyFile(PostQuantum.KeyType.PUBLIC, kp.publicKey))
        File(dir, "kt.sec.json").writeText(PostQuantum.encodeKeyFile(PostQuantum.KeyType.SECRET, kp.secretKey))
        FortressFile.encrypt(ByteArrayInputStream("pq from kotlin".toByteArray()), File(dir, "ktpq.fortress"), "pw",
            EncryptOptions(SecurityLevel.STANDARD, pqPublicKey = kp.publicKey), platform)
        val out = py("""
            from fortress import pq
            from fortress.api import decrypt_file
            sk = pq.load_secret_key("kt.sec.json")
            pq.load_public_key("kt.pub.json")
            decrypt_file("ktpq.fortress", "ktpq.out", password="pw", pq_secret_key=sk)
            print(open("ktpq.out", "rb").read().decode())
        """)
        assertEquals("pq from kotlin", out)
    }

    @Test fun messages_bothDirections() {
        val token = py("""
            from fortress.api import encrypt_message
            print(encrypt_message("from python ✓", "pw", trap_codes=["k"]))
        """)
        assertEquals("from python ✓", FortressMessage.decrypt(token, "pw", platform, trapCodes = listOf("k")))

        File(dir, "token.txt").writeText(FortressMessage.encrypt("from kotlin ✓", "pw", SecurityLevel.STANDARD, platform))
        val out = py("""
            import sys
            from fortress.api import decrypt_message
            sys.stdout.reconfigure(encoding="utf-8")
            print(decrypt_message(open("token.txt").read().strip(), "pw"))
        """)
        assertEquals("from kotlin ✓", out)
    }
}
