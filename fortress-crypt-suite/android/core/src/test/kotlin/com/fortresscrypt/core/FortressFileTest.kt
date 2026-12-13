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
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files
import kotlin.random.Random
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class FortressFileTest {
    private val dir: File = Files.createTempDirectory("fortress-test").toFile()
    private val platform = CryptoPlatform.Jvm
    private val level = SecurityLevel.STANDARD

    @AfterTest fun cleanup() { dir.deleteRecursively() }

    private fun encrypt(data: ByteArray, password: String = "correct horse", opts: EncryptOptions = EncryptOptions(level)): File {
        val out = File(dir, "f${Random.nextInt()}.fortress")
        FortressFile.encrypt(ByteArrayInputStream(data), out, password, opts, platform)
        return out
    }

    private fun decrypt(file: File, password: String = "correct horse", opts: DecryptOptions = DecryptOptions(destructiveAccess = FortressFile.fileAccess(file))): Pair<ByteArray?, DecryptResult> {
        val out = File(dir, "out${Random.nextInt()}")
        val r = file.inputStream().use { FortressFile.decrypt(it, out, password, opts, platform) }
        return out.readBytes().also { out.delete() } to r
    }

    private fun decryptFails(file: File, password: String = "correct horse", opts: DecryptOptions = DecryptOptions(destructiveAccess = FortressFile.fileAccess(file))): FortressException {
        val out = File(dir, "out${Random.nextInt()}")
        val e = runCatching { file.inputStream().use { FortressFile.decrypt(it, out, password, opts, platform) } }.exceptionOrNull()
        assertFalse(out.exists(), "no plaintext may be left behind on failure (FC-03)")
        return e as? FortressException ?: throw AssertionError("expected FortressException, got $e", e)
    }

    @Test fun roundTripAcrossChunkBoundaries() {
        val chunk = 4096
        // One key derivation per file is slow-ish, so cover the boundary sizes in a single loop.
        for (size in listOf(0, 1, chunk - 1, chunk, chunk + 1, 3 * chunk + 17)) {
            val data = Random(size).nextBytes(size)
            val f = encrypt(data, opts = EncryptOptions(level, chunkSize = chunk))
            val h = f.inputStream().use { FortressFile.inspect(it) }
            assertEquals(size.toLong(), h.originalSize)
            assertEquals(SecurityLevel.STANDARD, h.level)
            val (pt, r) = decrypt(f)
            assertContentEquals(data, pt, "size=$size")
            assertFalse(r.isDuress)
        }
    }

    @Test fun wrongPasswordLeavesFileUntouched() {
        val f = encrypt("secret".toByteArray())
        val before = f.readBytes()
        assertTrue(decryptFails(f, "wrong") is FortressException.WrongPassword)
        assertContentEquals(before, f.readBytes())
    }

    @Test fun anyBitFlipIsDetectedAndReleasesNoPlaintext() {
        val data = Random(1).nextBytes(10_000)
        val f = encrypt(data, opts = EncryptOptions(level, chunkSize = 4096))
        val bytes = f.readBytes()
        // Header body (after KDF params), chunk length prefix, chunk body, footer.
        val positions = listOf(40, 70, 100, 400, bytes.size / 2, bytes.size - 40, bytes.size - 1)
        for (pos in positions) {
            val copy = File(dir, "flip$pos"); copy.writeBytes(bytes.copyOf().also { it[pos] = (it[pos].toInt() xor 1).toByte() })
            val e = decryptFails(copy)
            assertTrue(e is FortressException.Tampered || e is FortressException.WrongPassword || e is FortressException.InvalidFile, "pos=$pos -> $e")
        }
    }

    @Test fun truncationIsDetected() {
        val f = encrypt(Random(2).nextBytes(9000), opts = EncryptOptions(level, chunkSize = 4096))
        val bytes = f.readBytes()
        for (cut in listOf(32, 100, bytes.size - 4200)) {
            val copy = File(dir, "cut$cut"); copy.writeBytes(bytes.copyOf(bytes.size - cut))
            assertTrue(decryptFails(copy) is FortressException.Tampered)
        }
    }

    @Test fun trapCodes() {
        val data = "trap protected".toByteArray()
        val f = encrypt(data, opts = EncryptOptions(level, trapCodes = listOf("alpha", "bravo")))
        val pristine = f.readBytes()

        // Correct codes decrypt.
        assertContentEquals(data, decrypt(f, opts = DecryptOptions(trapCodes = listOf("alpha", "bravo"), destructiveAccess = FortressFile.fileAccess(f))).first)

        // Missing codes: non-destructive request for codes.
        val e = decryptFails(f, opts = DecryptOptions(destructiveAccess = FortressFile.fileAccess(f)))
        assertEquals(2, (e as FortressException.TrapCodesRequired).count)
        assertContentEquals(pristine, f.readBytes())

        // Wrong password with wrong codes: nothing happens (traps are only enforced after authentication).
        assertTrue(decryptFails(f, "nope", DecryptOptions(trapCodes = listOf("x", "y"), destructiveAccess = FortressFile.fileAccess(f))) is FortressException.WrongPassword)
        assertContentEquals(pristine, f.readBytes())

        // Wrong order destroys the file permanently.
        val t = decryptFails(f, opts = DecryptOptions(trapCodes = listOf("bravo", "alpha"), destructiveAccess = FortressFile.fileAccess(f)))
        assertTrue((t as FortressException.TrapTriggered).destroyed)
        assertTrue(decryptFails(f, opts = DecryptOptions(trapCodes = listOf("alpha", "bravo"))) is FortressException.WrongPassword)
    }

    @Test fun trapWithoutWriteAccessStillDeniesAndReportsHonestly() {
        val f = encrypt("x".toByteArray(), opts = EncryptOptions(level, trapCodes = listOf("one")))
        val pristine = f.readBytes()
        val t = decryptFails(f, opts = DecryptOptions(trapCodes = listOf("two"), destructiveAccess = null))
        assertFalse((t as FortressException.TrapTriggered).destroyed)
        assertContentEquals(pristine, f.readBytes())
    }

    /** FC-01: an attacker with write access but no password injects a trap section. */
    @Test fun forgedTrapSectionCannotDestroyFile() {
        val data = "no traps here".toByteArray()
        val f = encrypt(data)
        val parsed = f.inputStream().use { FortressFormat.readHeader(it) }
        val h = parsed.header
        val forgedSalt = ByteArray(32) { 9 }
        val forged = FortressHeader(
            h.mode, h.kdf, h.salt, h.nonceSeed, h.originalSize, h.chunkSize, h.keyCommitment, h.kemCiphertext,
            trapCount = 1, trapSalt = forgedSalt, trapHashes = listOf(KeyDerivation.hashTrapCode(forgedSalt, 0, "evil")),
        ).serialize()
        val rest = f.readBytes().copyOfRange(parsed.raw.size, f.length().toInt())
        f.writeBytes(forged + rest) // old HMAC kept: attacker can't recompute it
        val tampered = f.readBytes()

        val e = decryptFails(f, opts = DecryptOptions(trapCodes = listOf("guess"), destructiveAccess = FortressFile.fileAccess(f)))
        assertTrue(e is FortressException.Tampered, "got $e")
        assertContentEquals(tampered, f.readBytes(), "file must not be scrambled")
    }

    @Test fun duressDecoyAndLevelGatedWipe() {
        val real = Random(3).nextBytes(20_000)
        val decoy = "grocery list".toByteArray()
        val opts = EncryptOptions(level, chunkSize = 4096, duressPassword = "duress", duressData = { ByteArrayInputStream(decoy) })
        val f = encrypt(real, opts = opts)

        // Real password still works and skips the decoy.
        assertContentEquals(real, decrypt(f).first)

        // Standard level: duress returns decoy, real data left intact (FC-02 default).
        val (pt, r) = decrypt(f, "duress")
        assertContentEquals(decoy, pt)
        assertTrue(r.isDuress); assertFalse(r.realDataDestroyed)
        assertContentEquals(real, decrypt(f).first)

        // Explicit override wipes the real section; decoy still decrypts afterwards.
        val (pt2, r2) = decrypt(f, "duress", DecryptOptions(destroyRealOnDuress = true, destructiveAccess = FortressFile.fileAccess(f)))
        assertContentEquals(decoy, pt2)
        assertTrue(r2.realDataDestroyed)
        assertTrue(decryptFails(f) is FortressException.WrongPassword)
        assertContentEquals(decoy, decrypt(f, "duress").first)
    }

    @Test fun duressWithEmptyDecoy() {
        val f = encrypt("real".toByteArray(), opts = EncryptOptions(level, duressPassword = "d", duressData = { ByteArrayInputStream(ByteArray(0)) }))
        assertContentEquals(ByteArray(0), decrypt(f, "d").first)
        assertContentEquals("real".toByteArray(), decrypt(f).first)
    }

    @Test fun autoDestroyDefaultsFollowLevel() {
        assertFalse(SecurityLevel.STANDARD.autoDestroyOnDuress)
        assertFalse(SecurityLevel.HIGH.autoDestroyOnDuress)
        assertTrue(SecurityLevel.PARANOID.autoDestroyOnDuress)
        assertTrue(SecurityLevel.FORTRESS.autoDestroyOnDuress)
    }

    @Test fun headerOffsetsMatchSpecification() {
        val f = encrypt(ByteArray(10))
        val raw = f.readBytes()
        val h = f.inputStream().use { FortressFile.inspect(it) }
        assertContentEquals(h.salt, raw.copyOfRange(35, 67))
        assertContentEquals(h.nonceSeed, raw.copyOfRange(67, 99))
        assertContentEquals(h.keyCommitment, raw.copyOfRange(111, 175))
    }

    @Test fun maliciousHeaderFieldsAreRejectedBeforeKeyDerivation() {
        val good = encrypt(ByteArray(10)).readBytes()
        fun patched(off: Int, value: ByteArray) = File(dir, "bad$off").apply { writeBytes(good.copyOf().also { value.copyInto(it, off) }) }
        // Argon2 memory of 4 TiB → not a preset.
        assertTrue(decryptFails(patched(15, le32(-1))) is FortressException.UnsupportedParameters)
        // 2 GiB chunk size → refused (would drive huge allocations).
        assertTrue(decryptFails(patched(107, le32(Int.MAX_VALUE))) is FortressException.UnsupportedParameters)
        // Bad magic.
        assertTrue(decryptFails(patched(0, "NOTFORTR".toByteArray())) is FortressException.InvalidFile)
    }

    @Test fun messagesRoundTripWithTraps() {
        val token = FortressMessage.encrypt("héllo wörld ✓", "pw", level, platform, trapCodes = listOf("k1"))
        assertTrue(token.startsWith("FORTRESS:"))
        assertEquals(1, FortressMessage.inspect(token).trapCount)
        // Chat apps may wrap long tokens.
        val wrapped = token.chunked(60).joinToString("\n")
        assertEquals("héllo wörld ✓", FortressMessage.decrypt(wrapped, "pw", platform, trapCodes = listOf("k1")))
        assertTrue(runCatching { FortressMessage.decrypt(token, "pw", platform, trapCodes = listOf("k2")) }.exceptionOrNull() is FortressException.TrapTriggered)
        assertTrue(runCatching { FortressMessage.decrypt(token, "bad", platform) }.exceptionOrNull() is FortressException.WrongPassword)
    }

    @Test fun sealedBytesRoundTripAndRejectTampering() {
        // Binary payloads, as the app uses for its vault key: every byte value, including 0x00.
        val secret = ByteArray(64) { it.toByte() } + ByteArray(64) { (255 - it).toByte() }
        val blob = FortressMessage.sealBytes(secret, "master", level, platform)
        assertContentEquals(secret, FortressMessage.openBytes(blob, "master", platform))
        // Same container as a message token: the text form opens with the same password.
        assertEquals(level, FortressFormat.readHeader(blob.inputStream()).header.level)
        assertTrue(runCatching { FortressMessage.openBytes(blob, "wrong", platform) }.exceptionOrNull() is FortressException.WrongPassword)
        // Flip one bit in each region past the KDF fields: header-authenticated area, chunk, footer.
        for (pos in listOf(FormatConstants.FIXED_PREFIX_SIZE - 1, blob.size / 2, blob.size - 1)) {
            val bad = blob.copyOf().also { it[pos] = (it[pos].toInt() xor 1).toByte() }
            val e = runCatching { FortressMessage.openBytes(bad, "master", platform) }.exceptionOrNull()
            assertTrue(e is FortressException, "bit flip at $pos was not detected: $e")
        }
        // Empty payloads are allowed (round trip, not a crash).
        assertContentEquals(ByteArray(0), FortressMessage.openBytes(FortressMessage.sealBytes(ByteArray(0), "pw", level, platform), "pw", platform))
    }

    @Test fun postQuantumHybridFileAndKeyFiles() {
        val kp = PostQuantum.generateKeyPair()
        assertEquals(PostQuantum.PUBLIC_KEY_SIZE, kp.publicKey.size)
        assertEquals(PostQuantum.SECRET_KEY_SIZE, kp.secretKey.size)
        assertContentEquals(kp.publicKey, PostQuantum.publicKeyFromSecret(kp.secretKey))

        val pubFile = PostQuantum.parseKeyFile(PostQuantum.encodeKeyFile(PostQuantum.KeyType.PUBLIC, kp.publicKey))
        val secFile = PostQuantum.parseKeyFile(PostQuantum.encodeKeyFile(PostQuantum.KeyType.SECRET, kp.secretKey))
        assertContentEquals(kp.publicKey, pubFile.key)
        assertEquals(PostQuantum.KeyType.SECRET, secFile.type)

        val data = "quantum".toByteArray()
        val f = encrypt(data, opts = EncryptOptions(level, pqPublicKey = kp.publicKey))
        assertTrue(f.inputStream().use { FortressFile.inspect(it) }.isHybrid)
        assertTrue(decryptFails(f) is FortressException.PostQuantumKeyRequired)
        assertTrue(decryptFails(f, opts = DecryptOptions(pqSecretKey = PostQuantum.generateKeyPair().secretKey)) is FortressException.WrongPassword)
        assertContentEquals(data, decrypt(f, opts = DecryptOptions(pqSecretKey = kp.secretKey)).first)
    }

    @Test fun encryptRejectsUnsafeOptions() {
        assertFailsWith<IllegalArgumentException> { encrypt(ByteArray(1), opts = EncryptOptions(level, trapCodes = List(6) { "c$it" })) }
        assertFailsWith<IllegalArgumentException> { encrypt(ByteArray(1), "same", EncryptOptions(level, duressPassword = "same", duressData = { ByteArrayInputStream(ByteArray(0)) })) }
        assertFailsWith<IllegalArgumentException> { encrypt(ByteArray(1), "") }
    }

    @Test fun scrambleRealSectionTouchesOnlyRealData() {
        val f = encrypt(ByteArray(5000), opts = EncryptOptions(level, duressPassword = "d", duressData = { ByteArrayInputStream(ByteArray(3000)) }))
        val before = f.readBytes()
        val realStart = before.size - 1000L
        assertTrue(FortressFile.scrambleRealSection(FortressFile.fileAccess(f), realStart))
        val after = f.readBytes()
        assertContentEquals(before.copyOfRange(175, realStart.toInt()), after.copyOfRange(175, realStart.toInt()))
        assertFalse(before.copyOfRange(111, 175).contentEquals(after.copyOfRange(111, 175)))
        RandomAccessFile(f, "r").use { assertEquals(before.size.toLong(), it.length()) }
    }
}
