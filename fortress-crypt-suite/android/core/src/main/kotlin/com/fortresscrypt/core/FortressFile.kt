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

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.channels.SeekableByteChannel
import kotlin.coroutines.cancellation.CancellationException

/**
 * Progress stages. Decryption deliberately reports the same stages whether the real or the
 * duress password was used, so the UI cannot reveal which one it was.
 */
enum class Stage { DERIVING_KEYS, ENCRYPTING, DECRYPTING }

fun interface ProgressListener {
    fun onProgress(stage: Stage, fraction: Double)
}

/** Opens a writable, seekable view of the encrypted file for the destructive trap/duress routines. */
fun interface DestructiveAccess {
    /** Return null if the file can't be opened for writing. */
    fun open(): SeekableByteChannel?
}

class EncryptOptions(
    val level: SecurityLevel,
    val chunkSize: Int = FormatConstants.DEFAULT_CHUNK_SIZE,
    val trapCodes: List<String> = emptyList(),
    val duressPassword: String? = null,
    /** Opens the decoy content. Required when [duressPassword] is set. */
    val duressData: (() -> InputStream)? = null,
    val pqPublicKey: ByteArray? = null,
    /** Input length if known (for progress only); -1 when unknown. */
    val sizeHint: Long = -1,
)

class EncryptResult(val inputSize: Long, val outputSize: Long, val chunks: Long)

class DecryptOptions(
    val trapCodes: List<String>? = null,
    val pqSecretKey: ByteArray? = null,
    /** null = level default (FC-02): automatic for paranoid/fortress, off for standard/high. */
    val destroyRealOnDuress: Boolean? = null,
    val destructiveAccess: DestructiveAccess? = null,
)

/**
 * [isDuress] exists for tests and callers that must branch on it. An app UI must present
 * duress results exactly like normal ones.
 */
class DecryptResult(val bytesWritten: Long, val isDuress: Boolean, val realDataDestroyed: Boolean)

object FortressFile {

    /** Read and validate only the header (no key derivation). Header contents are unauthenticated. */
    fun inspect(input: InputStream): FortressHeader = FortressFormat.readHeader(input).header

    // ═════════════════════════════════════════════════════════════════
    //  ENCRYPT
    // ═════════════════════════════════════════════════════════════════

    /**
     * Encrypt [input] (streamed; its size need not be known) into [output], a local file.
     * The header is written first with placeholder sizes and patched once the stream ends.
     */
    fun encrypt(
        input: InputStream, output: File, password: String, options: EncryptOptions,
        platform: CryptoPlatform, progress: ProgressListener? = null, isCancelled: () -> Boolean = { false },
    ): EncryptResult {
        require(password.isNotEmpty()) { "Password required" }
        val chunkSize = options.chunkSize
        require(chunkSize in 1..FormatConstants.MAX_CHUNK_SIZE) { "Chunk size out of range" }
        require(options.trapCodes.size <= FormatConstants.MAX_TRAPS) { "At most ${FormatConstants.MAX_TRAPS} trap codes" }
        require(options.trapCodes.all { it.isNotEmpty() }) { "Trap codes cannot be empty" }
        val duressPassword = options.duressPassword
        if (duressPassword != null) {
            require(duressPassword.isNotEmpty()) { "Duress password cannot be empty" }
            require(duressPassword != password) { "The duress password must differ from the real password" }
            requireNotNull(options.duressData) { "A duress password requires decoy content" }
        }

        val params = options.level.params
        val salt = Primitives.random(KeyDerivation.SALT_SIZE)
        val nonceSeed = Primitives.random(KeyDerivation.NONCE_SEED_SIZE)

        var kemCt: ByteArray? = null
        var kemSs: ByteArray? = null
        options.pqPublicKey?.let { pk -> PostQuantum.encapsulate(pk).also { kemCt = it.first; kemSs = it.second } }

        val trapSalt = if (options.trapCodes.isNotEmpty()) Primitives.random(32) else ByteArray(32)
        val trapHashes = options.trapCodes.mapIndexed { i, c -> KeyDerivation.hashTrapCode(trapSalt, i, c) }

        val dSalt = if (duressPassword != null) Primitives.random(32) else ByteArray(32)
        val dNonce = if (duressPassword != null) Primitives.random(32) else ByteArray(32)

        progress?.onProgress(Stage.DERIVING_KEYS, 0.0)
        var dKeys: FortressKeys? = null
        var keys: FortressKeys? = null
        try {
            if (duressPassword != null) {
                dKeys = KeyDerivation.deriveKeys(duressPassword.toByteArray(Charsets.UTF_8), dSalt, dNonce, params, platform, kemSs)
            }
            val realKeys = KeyDerivation.deriveKeys(password.toByteArray(Charsets.UTF_8), salt, nonceSeed, params, platform, kemSs)
            keys = realKeys
            val decoyKeys = dKeys
            checkCancelled(isCancelled)

            fun header(origSize: Long, dSize: Long, dChunks: Long) = FortressHeader(
                mode = if (kemCt != null) FormatConstants.MODE_HYBRID else FormatConstants.MODE_PASSWORD,
                kdf = params, salt = salt, nonceSeed = nonceSeed,
                originalSize = origSize, chunkSize = chunkSize,
                keyCommitment = realKeys.commitment, kemCiphertext = kemCt,
                trapCount = trapHashes.size, trapSalt = trapSalt, trapHashes = trapHashes,
                duressEnabled = decoyKeys != null, duressSalt = dSalt, duressNonceSeed = dNonce,
                duressKeyCommitment = decoyKeys?.commitment ?: ByteArray(64),
                duressDataSize = dSize, duressChunkCount = dChunks,
            )

            val placeholder = header(0, 0, 0).serialize()
            var realSize = 0L
            var realChunks = 0L
            var decoySize = 0L
            var decoyChunks = 0L

            BufferedOutputStream(FileOutputStream(output), 1 shl 16).use { out ->
                out.write(placeholder)
                out.write(ByteArray(FormatConstants.HEADER_HMAC_SIZE))
                val buf = ByteArray(chunkSize)

                if (decoyKeys != null) {
                    val footer = FooterChain(decoyKeys.footerAuth)
                    options.duressData!!.invoke().use { decoy ->
                        while (true) {
                            val n = decoy.readUpTo(buf)
                            if (n == 0) break
                            val ct = Engine.encryptChunk(buf.copyOf(n), decoyKeys, decoyChunks)
                            FortressFormat.writeChunk(out, ct); footer.add(ct)
                            decoySize += n; decoyChunks++
                            if (n < chunkSize) break
                        }
                    }
                    out.write(footer.digest())
                }

                val footer = FooterChain(realKeys.footerAuth)
                val stream = BufferedInputStream(input, 1 shl 16)
                while (true) {
                    checkCancelled(isCancelled)
                    val n = stream.readUpTo(buf)
                    if (n == 0) break
                    val hint = options.sizeHint
                    progress?.onProgress(Stage.ENCRYPTING, if (hint > 0) minOf(1.0, realSize.toDouble() / hint) else 0.0)
                    val ct = Engine.encryptChunk(buf.copyOf(n), realKeys, realChunks)
                    FortressFormat.writeChunk(out, ct); footer.add(ct)
                    realSize += n; realChunks++
                    if (n < chunkSize) break
                }
                buf.wipe()
                out.write(footer.digest())
            }

            // Patch the header with the final sizes and authenticate it.
            val finalHeader = header(realSize, decoySize, decoyChunks).serialize()
            check(finalHeader.size == placeholder.size)
            RandomAccessFile(output, "rw").use { raf ->
                raf.seek(0)
                raf.write(finalHeader)
                raf.write(Primitives.hmacSha256(realKeys.headerAuth, finalHeader))
                raf.fd.sync()
            }
            progress?.onProgress(Stage.ENCRYPTING, 1.0)
            return EncryptResult(realSize, output.length(), realChunks)
        } catch (t: Throwable) {
            output.delete()
            throw t
        } finally {
            keys?.wipe(); dKeys?.wipe(); kemSs?.wipe()
        }
    }

    // ═════════════════════════════════════════════════════════════════
    //  DECRYPT
    // ═════════════════════════════════════════════════════════════════

    /**
     * Decrypt [input] into [output]. [output] exists afterwards only if every chunk tag and
     * the footer chain verified (FC-03); on any failure it is deleted.
     *
     * Order of checks mirrors `api.py::decrypt_file` (v2.0.4):
     *  1. Derive the real key set, and always the duress set when duress is configured (no timing oracle).
     *  2. Neither commitment matches → wrong password; nothing is touched.
     *  3. Real password → authenticate the header *before* trusting its trap section (FC-01),
     *     then enforce trap codes. Wrong codes destroy the header.
     *  4. Duress password → decrypt the decoy; wipe the real section only if the level default
     *     or caller override says so (FC-02).
     */
    fun decrypt(
        input: InputStream, output: File, password: String, options: DecryptOptions,
        platform: CryptoPlatform, progress: ProgressListener? = null, isCancelled: () -> Boolean = { false },
    ): DecryptResult {
        require(password.isNotEmpty()) { "Password required" }
        val counted = CountingInputStream(BufferedInputStream(input, 1 shl 16))
        val parsed = FortressFormat.readHeader(counted)
        val h = parsed.header
        val level = h.level ?: throw FortressException.UnsupportedParameters("unknown security level")

        var kemSs: ByteArray? = null
        if (h.isHybrid) {
            val sk = options.pqSecretKey ?: throw FortressException.PostQuantumKeyRequired()
            kemSs = PostQuantum.decapsulate(sk, h.kemCiphertext!!)
        }

        progress?.onProgress(Stage.DERIVING_KEYS, 0.0)
        val pw = password.toByteArray(Charsets.UTF_8)
        var realKeys: FortressKeys? = null
        var duressKeys: FortressKeys? = null
        try {
            realKeys = KeyDerivation.deriveKeys(pw, h.salt, h.nonceSeed, h.kdf, platform, kemSs)
            val isReal = constantTimeEquals(realKeys.commitment, h.keyCommitment)
            var duressMatch = false
            if (h.duressEnabled) {
                duressKeys = KeyDerivation.deriveKeys(pw, h.duressSalt, h.duressNonceSeed, h.kdf, platform, kemSs)
                duressMatch = constantTimeEquals(duressKeys.commitment, h.duressKeyCommitment)
            }
            val isDuress = !isReal && duressMatch
            if (!isReal && !isDuress) throw FortressException.WrongPassword()
            checkCancelled(isCancelled)

            if (isReal) {
                if (!parsed.verify(realKeys.headerAuth)) throw FortressException.Tampered("header")
                if (h.trapCount > 0) {
                    val codes = options.trapCodes ?: throw FortressException.TrapCodesRequired(h.trapCount)
                    val ok = codes.size == h.trapCount &&
                        codes.withIndex().all { (i, c) -> KeyDerivation.verifyTrapCode(h.trapSalt, i, c, h.trapHashes[i]) }
                    if (!ok) throw FortressException.TrapTriggered(destroyed = scrambleHeader(options.destructiveAccess))
                }
                // Skip the duress section.
                if (h.duressEnabled) {
                    for (i in 0 until h.duressChunkCount) FortressFormat.readChunk(counted, h.chunkSize)
                    FortressFormat.readFooter(counted)
                }
                val written = decryptSection(counted, output, h, realKeys, h.totalChunks, h.originalSize, progress, isCancelled)
                progress?.onProgress(Stage.DECRYPTING, 1.0)
                return DecryptResult(written, isDuress = false, realDataDestroyed = false)
            }

            // Duress path. The header can't be authenticated here (its HMAC needs the real password).
            val written = decryptSection(counted, output, h, duressKeys!!, h.duressChunkCount, h.duressDataSize, progress, isCancelled)
            val realStart = counted.count  // header + decoy chunks + decoy footer consumed so far
            val destroy = options.destroyRealOnDuress ?: level.autoDestroyOnDuress
            val destroyed = destroy && scrambleRealSection(options.destructiveAccess, realStart)
            progress?.onProgress(Stage.DECRYPTING, 1.0)
            return DecryptResult(written, isDuress = true, realDataDestroyed = destroyed)
        } finally {
            realKeys?.wipe(); duressKeys?.wipe(); kemSs?.wipe(); pw.wipe()
        }
    }

    private fun decryptSection(
        input: InputStream, output: File, h: FortressHeader, keys: FortressKeys,
        chunkCount: Long, expectedSize: Long, progress: ProgressListener?, isCancelled: () -> Boolean,
    ): Long {
        var written = 0L
        try {
            val footer = FooterChain(keys.footerAuth)
            BufferedOutputStream(FileOutputStream(output), 1 shl 16).use { out ->
                for (i in 0 until chunkCount) {
                    checkCancelled(isCancelled)
                    progress?.onProgress(Stage.DECRYPTING, if (chunkCount == 0L) 1.0 else i.toDouble() / chunkCount)
                    val ct = FortressFormat.readChunk(input, h.chunkSize)
                    footer.add(ct)
                    val pt = Engine.decryptChunk(ct, keys, i)
                    val take = minOf(pt.size.toLong(), expectedSize - written).toInt()
                    out.write(pt, 0, take)
                    written += take
                    pt.wipe()
                }
            }
            val stored = FortressFormat.readFooter(input)
            if (!constantTimeEquals(stored, footer.digest())) throw FortressException.Tampered("footer chain")
            if (written != expectedSize) throw FortressException.Tampered("size mismatch")
            return written
        } catch (t: Throwable) {
            output.delete()
            throw t
        }
    }

    // ═════════════════════════════════════════════════════════════════
    //  DESTRUCTIVE ROUTINES (SPECIFICATION §8)
    // ═════════════════════════════════════════════════════════════════

    /** Overwrite salt, nonce seed and key commitment with random bytes. Returns false if not writable. */
    internal fun scrambleHeader(access: DestructiveAccess?): Boolean {
        val ch = runCatching { access?.open() }.getOrNull() ?: return false
        ch.use {
            writeAt(it, FormatConstants.SALT_OFFSET, Primitives.random(32))
            writeAt(it, FormatConstants.NONCE_SEED_OFFSET, Primitives.random(32))
            writeAt(it, FormatConstants.COMMITMENT_OFFSET, Primitives.random(64))
            force(it)
        }
        return true
    }

    /** Overwrite the real data section [realStart, EOF) and the real key commitment. */
    internal fun scrambleRealSection(access: DestructiveAccess?, realStart: Long): Boolean {
        val ch = runCatching { access?.open() }.getOrNull() ?: return false
        ch.use {
            val end = it.size()
            val block = ByteArray(1 shl 20)
            var pos = realStart
            while (pos < end) {
                val n = minOf(block.size.toLong(), end - pos).toInt()
                Primitives.fillRandom(block)
                writeAt(it, pos, block.copyOf(n))
                pos += n
            }
            writeAt(it, FormatConstants.COMMITMENT_OFFSET, Primitives.random(64))
            force(it)
        }
        return true
    }

    private fun writeAt(ch: SeekableByteChannel, pos: Long, data: ByteArray) {
        ch.position(pos)
        val bb = ByteBuffer.wrap(data)
        while (bb.hasRemaining()) ch.write(bb)
    }

    private fun force(ch: SeekableByteChannel) {
        if (ch is java.nio.channels.FileChannel) ch.force(true)
    }

    private fun checkCancelled(isCancelled: () -> Boolean) {
        if (isCancelled()) throw CancellationException("Cancelled")
    }

    /** Convenience for local files. */
    fun fileAccess(file: File) = DestructiveAccess { RandomAccessFile(file, "rw").channel }
}
