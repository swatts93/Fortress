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

package com.fortresscrypt.app.data

import com.fortresscrypt.core.CryptoPlatform
import com.fortresscrypt.core.DecryptOptions
import com.fortresscrypt.core.EncryptOptions
import com.fortresscrypt.core.FortressException
import com.fortresscrypt.core.FortressFile
import com.fortresscrypt.core.FortressFormat
import com.fortresscrypt.core.FortressMessage
import com.fortresscrypt.core.PostQuantum
import com.fortresscrypt.core.ProgressListener
import com.fortresscrypt.core.SecurityLevel
import org.json.JSONArray
import org.json.JSONObject
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Base64
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class VaultItem(val id: String, val name: String, val size: Long, val mime: String?, val added: Long)

class StoredKey(val id: String, val label: String, val publicKey: ByteArray, val secretKey: ByteArray?, val added: Long) {
    val fingerprint: String get() = PostQuantum.fingerprint(publicKey)
    val hasSecret: Boolean get() = secretKey != null
}

/**
 * On-disk vault (app-private storage, excluded from backups):
 *
 *   vault.key   64 random bytes sealed with the master password in the Fortress container
 *               (full KDF chain + 6-layer cascade). Bytes 0..31 = index key, 32..63 = item secret.
 *   index.bin   "FTIDX1" | nonce(12) | AES-256-GCM(JSON list of items and keys)
 *   items/      one standard .fortress file per item, password = the 256-bit item secret
 *   bio.bin     the 64-byte secret wrapped by a biometric-bound Android Keystore key (optional)
 *
 * The master password only ever unseals vault.key, so changing it never touches the items.
 */
class VaultStore(private val dir: File, internal val platform: CryptoPlatform) {
    internal val keyFile = File(dir, "vault.key")
    internal val indexFile = File(dir, "index.bin")
    internal val itemsDir = File(dir, "items")
    val bioFile = File(dir, "bio.bin")

    val exists: Boolean get() = keyFile.isFile

    /** Level the master password is sealed at (read from the unauthenticated header; display only). */
    fun masterLevel(): SecurityLevel? = runCatching {
        keyFile.inputStream().use { FortressFormat.readHeader(it).header.level }
    }.getOrNull()

    fun create(password: String, level: SecurityLevel): UnlockedVault {
        check(!exists) { "A vault already exists" }
        dir.deleteRecursively()
        itemsDir.mkdirs()
        val secret = randomBytes(SECRET_SIZE)
        try {
            val sealed = FortressMessage.sealBytes(secret, password, level, platform)
            val vault = UnlockedVault(this, secret)
            vault.saveIndex()
            atomicWrite(keyFile, sealed) // written last: vault.key existing means setup completed
            return vault
        } finally {
            secret.wipe()
        }
    }

    fun unlock(password: String): UnlockedVault = withSecret(FortressMessage.openBytes(keyFile.readBytes(), password, platform))

    fun withSecret(secret: ByteArray): UnlockedVault {
        try {
            if (secret.size != SECRET_SIZE) throw FortressException.InvalidFile("vault key has the wrong size")
            return UnlockedVault(this, secret).also { it.loadIndex() }
        } finally {
            secret.wipe()
        }
    }

    /** Re-seal the vault secret under a new password. The current password is verified first. */
    fun changePassword(vault: UnlockedVault, currentPassword: String, newPassword: String, level: SecurityLevel) {
        val check = FortressMessage.openBytes(keyFile.readBytes(), currentPassword, platform)
        val matches = vault.secretEquals(check)
        check.wipe()
        if (!matches) throw FortressException.WrongPassword()
        val sealed = vault.useSecret { FortressMessage.sealBytes(it, newPassword, level, platform) }
        atomicWrite(keyFile, sealed)
    }

    /** Best-effort overwrite of the key files, then delete everything. Without vault.key the items are unreadable. */
    fun destroy() {
        listOf(keyFile, bioFile, indexFile).forEach { overwrite(it) }
        dir.deleteRecursively()
    }

    internal fun itemFile(id: String) = File(itemsDir, "$id.fortress")

    companion object {
        const val SECRET_SIZE = 64
        private val INDEX_MAGIC = "FTIDX1".toByteArray(Charsets.US_ASCII)
        private val INDEX_AAD = "fortress-android-index-v1".toByteArray(Charsets.US_ASCII)

        fun atomicWrite(target: File, data: ByteArray) {
            target.parentFile?.mkdirs()
            val tmp = File(target.parentFile, target.name + ".tmp")
            FileOutputStream(tmp).use { out ->
                out.write(data)
                out.fd.sync()
            }
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        }

        private fun overwrite(f: File) {
            if (!f.isFile) return
            try {
                RandomAccessFile(f, "rw").use { raf ->
                    raf.write(randomBytes(raf.length().toInt().coerceAtMost(1 shl 20)))
                    raf.fd.sync()
                }
            } catch (e: java.io.IOException) {
                // Best effort; the file is deleted next regardless.
            }
        }

        internal fun sealIndex(key: ByteArray, json: ByteArray): ByteArray {
            val nonce = randomBytes(12)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            c.updateAAD(INDEX_AAD)
            return INDEX_MAGIC + nonce + c.doFinal(json)
        }

        internal fun openIndex(key: ByteArray, data: ByteArray): ByteArray {
            val head = INDEX_MAGIC.size + 12
            if (data.size < head + 16 || !data.copyOfRange(0, INDEX_MAGIC.size).contentEquals(INDEX_MAGIC)) {
                throw FortressException.InvalidFile("vault index is damaged")
            }
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, data, INDEX_MAGIC.size, 12))
            c.updateAAD(INDEX_AAD)
            return try {
                c.doFinal(data, head, data.size - head)
            } catch (e: AEADBadTagException) {
                throw FortressException.Tampered("vault index")
            }
        }
    }
}

/** An open vault. Holds the decrypted secret until [close]. All methods block; call off the main thread. */
class UnlockedVault internal constructor(private val store: VaultStore, secret: ByteArray) : Closeable {
    private val secret: ByteArray = secret.copyOf()
    private val lock = Any()
    @Volatile private var closed = false

    var items: List<VaultItem> = emptyList(); private set
    var keys: List<StoredKey> = emptyList(); private set

    /** The item secret as the Fortress password string (256 random bits, base64url). */
    private val itemPassword: String
        get() = Base64.getUrlEncoder().withoutPadding().encodeToString(liveSecret().copyOfRange(32, 64))

    /** Guard against using a wiped (all-zero) secret after lock, which would silently corrupt the index. */
    private fun liveSecret(): ByteArray {
        check(!closed) { "The vault is locked" }
        return secret
    }

    internal fun <T> useSecret(block: (ByteArray) -> T): T = block(liveSecret())
    internal fun secretEquals(other: ByteArray) = com.fortresscrypt.core.constantTimeEquals(liveSecret(), other)

    /** Copy of the secret for wrapping with the biometric key. Caller must wipe it. */
    fun exportSecret(): ByteArray = liveSecret().copyOf()

    // ── index ────────────────────────────────────────────────────────

    internal fun loadIndex(): Unit = synchronized(lock) {
        if (!store.indexFile.isFile) return
        val key = liveSecret().copyOfRange(0, 32)
        val json = try { VaultStore.openIndex(key, store.indexFile.readBytes()) } finally { key.wipe() }
        try {
            val root = JSONObject(String(json, Charsets.UTF_8))
            items = root.optJSONArray("items").objects().map {
                VaultItem(it.getString("id"), it.getString("name"), it.getLong("size"), it.optStringOrNull("mime"), it.getLong("added"))
            }
            keys = root.optJSONArray("keys").objects().map {
                StoredKey(
                    it.getString("id"), it.getString("label"),
                    Base64.getDecoder().decode(it.getString("pk")),
                    it.optStringOrNull("sk")?.let { s -> Base64.getDecoder().decode(s) },
                    it.getLong("added"),
                )
            }
        } finally {
            json.wipe()
        }
    }

    internal fun saveIndex(): Unit = synchronized(lock) {
        val root = JSONObject()
            .put("v", 1)
            .put("items", JSONArray().apply {
                items.forEach {
                    put(JSONObject().put("id", it.id).put("name", it.name).put("size", it.size).put("mime", it.mime).put("added", it.added))
                }
            })
            .put("keys", JSONArray().apply {
                keys.forEach {
                    put(JSONObject().put("id", it.id).put("label", it.label)
                        .put("pk", Base64.getEncoder().encodeToString(it.publicKey))
                        .put("sk", it.secretKey?.let { s -> Base64.getEncoder().encodeToString(s) })
                        .put("added", it.added))
                }
            })
        val json = root.toString().toByteArray(Charsets.UTF_8)
        val key = liveSecret().copyOfRange(0, 32)
        try {
            VaultStore.atomicWrite(store.indexFile, VaultStore.sealIndex(key, json))
        } finally {
            key.wipe(); json.wipe()
        }
    }

    private inline fun mutate(block: () -> Unit) = synchronized(lock) {
        val oldItems = items
        val oldKeys = keys
        block()
        try {
            saveIndex()
        } catch (t: Throwable) {
            items = oldItems; keys = oldKeys
            throw t
        }
    }

    // ── items ────────────────────────────────────────────────────────

    fun addItem(
        input: InputStream, name: String, size: Long, mime: String?,
        progress: ProgressListener?, isCancelled: () -> Boolean,
    ): VaultItem {
        val id = UUID.randomUUID().toString()
        val tmp = File(store.itemsDir, "$id.tmp")
        store.itemsDir.mkdirs()
        try {
            val result = FortressFile.encrypt(
                input, tmp, itemPassword, EncryptOptions(SecurityLevel.STANDARD, sizeHint = size),
                store.platform, progress, isCancelled,
            )
            val final = store.itemFile(id)
            Files.move(tmp.toPath(), final.toPath(), StandardCopyOption.ATOMIC_MOVE)
            val item = VaultItem(id, name, result.inputSize, mime, System.currentTimeMillis())
            try {
                mutate { items = items + item }
            } catch (t: Throwable) {
                final.delete(); throw t
            }
            return item
        } finally {
            tmp.delete()
        }
    }

    fun openItem(item: VaultItem, output: File, progress: ProgressListener?, isCancelled: () -> Boolean) {
        store.itemFile(item.id).inputStream().use { input ->
            FortressFile.decrypt(input, output, itemPassword, DecryptOptions(), store.platform, progress, isCancelled)
        }
    }

    fun renameItem(item: VaultItem, newName: String) = mutate {
        items = items.map { if (it.id == item.id) VaultItem(it.id, newName, it.size, it.mime, it.added) else it }
    }

    fun deleteItem(item: VaultItem) {
        mutate { items = items.filterNot { it.id == item.id } }
        store.itemFile(item.id).delete()
    }

    // ── post-quantum keys ────────────────────────────────────────────

    fun addKey(label: String, publicKey: ByteArray, secretKey: ByteArray?): StoredKey {
        val k = StoredKey(UUID.randomUUID().toString(), label, publicKey.copyOf(), secretKey?.copyOf(), System.currentTimeMillis())
        mutate { keys = keys + k }
        return k
    }

    fun renameKey(key: StoredKey, label: String) = mutate {
        keys = keys.map { if (it.id == key.id) StoredKey(it.id, label, it.publicKey, it.secretKey, it.added) else it }
    }

    /** Attach the secret half to a key that was imported as public-only. */
    fun addSecretToKey(key: StoredKey, secretKey: ByteArray) = mutate {
        keys = keys.map { if (it.id == key.id) StoredKey(it.id, it.label, it.publicKey, secretKey.copyOf(), it.added) else it }
    }

    fun deleteKey(key: StoredKey) {
        mutate { keys = keys.filterNot { it.id == key.id } }
        key.secretKey?.wipe()
    }

    override fun close(): Unit = synchronized(lock) {
        closed = true
        secret.wipe()
        keys.forEach { it.secretKey?.wipe() }
        keys = emptyList()
        items = emptyList()
    }
}

private fun JSONArray?.objects(): List<JSONObject> =
    if (this == null) emptyList() else (0 until length()).map { getJSONObject(it) }

private fun JSONObject.optStringOrNull(name: String): String? = if (isNull(name)) null else optString(name)
