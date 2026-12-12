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

package com.fortresscrypt.app.ui

import android.app.Application
import android.net.Uri
import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.fortresscrypt.app.BuildConfig
import com.fortresscrypt.app.data.BiometricKey
import com.fortresscrypt.app.data.ContentIO
import com.fortresscrypt.app.data.DuressPolicy
import com.fortresscrypt.app.data.PickedFile
import com.fortresscrypt.app.data.Settings
import com.fortresscrypt.app.data.StoredKey
import com.fortresscrypt.app.data.UnlockedVault
import com.fortresscrypt.app.data.VaultItem
import com.fortresscrypt.app.data.VaultStore
import com.fortresscrypt.app.data.wipe
import com.fortresscrypt.app.platform.AndroidCrypto
import com.fortresscrypt.core.DecryptOptions
import com.fortresscrypt.core.EncryptOptions
import com.fortresscrypt.core.FortressException
import com.fortresscrypt.core.FortressFile
import com.fortresscrypt.core.FortressMessage
import com.fortresscrypt.core.PostQuantum
import com.fortresscrypt.core.ProgressListener
import com.fortresscrypt.core.SecurityLevel
import com.fortresscrypt.core.Stage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher

enum class Phase { SETUP, LOCKED, UNLOCKED }
enum class Tab { VAULT, FILES, MESSAGES, SETTINGS }
enum class SettingsPage { MAIN, KEYS, ABOUT }

/** A running operation, shown as a blocking progress dialog. */
class Busy(val title: String, val cancellable: Boolean) {
    val stage = MutableStateFlow<Stage?>(null)
    val fraction = MutableStateFlow(0f)
    val detail = MutableStateFlow<String?>(null)
    internal val cancelled = AtomicBoolean(false)
    fun cancel() = cancelled.set(true)
}

class Notice(val title: String, val text: String)

/** A finished file waiting to be saved, shared or opened. */
class Output(val file: File, val encrypted: Boolean) {
    val name: String get() = file.name
}

/** A .fortress file chosen for decryption, with what its (unauthenticated) header says it needs. */
class UnlockTarget(val file: PickedFile, val level: SecurityLevel?, val trapCount: Int, val hybrid: Boolean)

sealed interface Inbound {
    class View(val file: PickedFile) : Inbound
    class Files(val files: List<PickedFile>) : Inbound
    class Text(val text: String) : Inbound
}

class AppViewModel(app: Application) : AndroidViewModel(app) {
    private val ctx: Application get() = getApplication()
    private val cr get() = ctx.contentResolver

    val crypto = AndroidCrypto(app)
    private val settings = Settings(app, crypto.recommendedLevel())
    private val store = VaultStore(File(app.filesDir, "vault"), crypto.platform)
    private val bio = BiometricKey(store.bioFile)
    private var vault: UnlockedVault? = null

    val levelsForNewFiles: List<SecurityLevel> = crypto.levelsForNewFiles()
    val recommendedLevel: SecurityLevel = crypto.recommendedLevel()
    val appVersion: String = BuildConfig.VERSION_NAME

    var phase by mutableStateOf(if (store.exists) Phase.LOCKED else Phase.SETUP); private set
    var tab by mutableStateOf(Tab.VAULT)
    var settingsPage by mutableStateOf(SettingsPage.MAIN)
    var busy by mutableStateOf<Busy?>(null); private set
    var notice by mutableStateOf<Notice?>(null)
    var items by mutableStateOf<List<VaultItem>>(emptyList()); private set
    var keys by mutableStateOf<List<StoredKey>>(emptyList()); private set

    // Settings, mirrored as state so the UI recomposes.
    var defaultLevel by mutableStateOf(settings.defaultLevel.takeIf { it in levelsForNewFiles } ?: recommendedLevel); private set
    var autoLockSeconds by mutableIntStateOf(settings.autoLockSeconds); private set
    var blockScreenshots by mutableStateOf(settings.blockScreenshots); private set
    var duressPolicy by mutableStateOf(settings.duressPolicy); private set
    var biometricEnabled by mutableStateOf(bio.isEnabled); private set
    val biometricAvailable: Boolean get() = BiometricKey.isAvailable(ctx)
    var masterLevel by mutableStateOf(store.masterLevel()); private set

    // Files tab
    var lockSource by mutableStateOf<PickedFile?>(null)
    var unlockTarget by mutableStateOf<UnlockTarget?>(null)
    var output by mutableStateOf<Output?>(null)

    // Messages tab
    var messageResult by mutableStateOf<String?>(null)
    /** Text shared into the app, consumed by the Messages screen. */
    var messageInbox by mutableStateOf<String?>(null)

    // Shared files waiting for the user to choose "add to vault" or "encrypt as file".
    var shareChoice by mutableStateOf<List<PickedFile>?>(null)
    private var pendingInbound: Inbound? = null

    // Auto-lock
    private var backgroundedAt = 0L
    private var lockJob: Job? = null
    private var lockDeferred = false
    /** Set while a picker, viewer or share sheet we launched is in front of us. */
    var externalActivityInFlight = false

    init {
        // Plaintext left behind if the process was killed while unlocked.
        viewModelScope.launch(Dispatchers.IO) { ContentIO.clearCache(ctx) }
    }

    // ═════════════════════════════════════════════════════════════
    //  Operations
    // ═════════════════════════════════════════════════════════════

    private fun <T> runOp(
        title: String,
        cancellable: Boolean = false,
        errorTitle: String = "That didn't work",
        onError: (Throwable) -> Unit = {},
        work: (Busy) -> T,
        onDone: (T) -> Unit = {},
    ) {
        if (busy != null) return
        val b = Busy(title, cancellable)
        busy = b
        viewModelScope.launch {
            val result = runCatching { withContext(Dispatchers.Default) { work(b) } }
            busy = null
            refreshLists()
            result.fold(
                onSuccess = onDone,
                onFailure = { t ->
                    onError(t)
                    if (!(t is java.util.concurrent.CancellationException && b.cancelled.get())) {
                        notice = Notice(errorTitle, describeError(t))
                    }
                },
            )
            if (lockDeferred) {
                lockDeferred = false
                lock()
            }
        }
    }

    private fun listener(b: Busy) = ProgressListener { stage, f ->
        b.stage.value = stage
        b.fraction.value = f.toFloat()
    }

    private fun cancelled(b: Busy): () -> Boolean = { b.cancelled.get() }

    private fun requireVault(): UnlockedVault = vault ?: throw IllegalStateException("The vault is locked")

    private fun refreshLists() {
        vault?.let { items = it.items; keys = it.keys }
    }

    fun describeError(t: Throwable): String = when (t) {
        is FortressException.InsufficientMemory ->
            "This needs about ${mb(t.requiredBytes)} of free memory, and ${mb(t.availableBytes)} is available. " +
                "Close other apps and try again, or use a lower security level."
        is FortressException.Tampered ->
            "The data failed its integrity check. It was modified or damaged, so nothing was decrypted."
        is FortressException -> t.message ?: "Error"
        is IllegalArgumentException -> t.message ?: "Invalid input."
        is OutOfMemoryError -> "The device ran out of memory. Close other apps, or use a lower security level."
        is SecurityException -> "Fortress no longer has permission to open that file. Choose it again."
        is IOException -> "Couldn't read or write the file" + (t.message?.let { ": $it" } ?: ".")
        is IllegalStateException -> t.message ?: "Unexpected state."
        else -> "Unexpected error (${t.javaClass.simpleName})."
    }

    // ═════════════════════════════════════════════════════════════
    //  Vault lifecycle
    // ═════════════════════════════════════════════════════════════

    fun createVault(password: String, level: SecurityLevel) = runOp(
        "Creating your vault", errorTitle = "Couldn't create the vault",
        work = { b -> b.stage.value = Stage.DERIVING_KEYS; store.create(password, level) },
        onDone = { masterLevel = level; onUnlocked(it) },
    )

    fun unlock(password: String) = runOp(
        "Unlocking", errorTitle = "Couldn't unlock",
        work = { b -> b.stage.value = Stage.DERIVING_KEYS; store.unlock(password) },
        onDone = ::onUnlocked,
    )

    /** Cipher for the biometric prompt, or null (with an explanation) if biometric unlock stopped working. */
    fun biometricUnlockCipher(): Cipher? {
        val c = runCatching { bio.cipherForUnlock() }.getOrNull()
        if (c == null) {
            biometricEnabled = false
            notice = Notice(
                "Biometric unlock was turned off",
                "The biometrics on this device changed since you set it up. Unlock with your master password, then turn it back on in Settings.",
            )
        }
        return c
    }

    fun unlockWithBiometric(cipher: Cipher) = runOp(
        "Unlocking", errorTitle = "Couldn't unlock",
        work = { store.withSecret(bio.open(cipher)) },
        onDone = ::onUnlocked,
    )

    private fun onUnlocked(v: UnlockedVault) {
        vault = v
        refreshLists()
        phase = Phase.UNLOCKED
        tab = Tab.VAULT
        pendingInbound?.let { pendingInbound = null; handleInbound(it) }
    }

    fun lock() {
        if (phase != Phase.UNLOCKED) return
        if (busy != null) {
            lockDeferred = true // never wipe the key under a running operation
            return
        }
        lockJob?.cancel()
        vault?.close()
        vault = null
        items = emptyList(); keys = emptyList()
        lockSource = null; unlockTarget = null; output = null
        messageResult = null; messageInbox = null; shareChoice = null
        phase = Phase.LOCKED
        viewModelScope.launch(Dispatchers.IO) { ContentIO.clearCache(ctx) }
    }

    fun onAppBackground() {
        if (phase != Phase.UNLOCKED) return
        backgroundedAt = SystemClock.elapsedRealtime()
        val timeout = effectiveTimeoutMs()
        if (timeout == 0L) {
            lock()
        } else {
            lockJob?.cancel()
            lockJob = viewModelScope.launch { delay(timeout); lock() }
        }
    }

    fun onAppForeground() {
        lockJob?.cancel(); lockJob = null
        if (phase == Phase.UNLOCKED && backgroundedAt > 0 &&
            SystemClock.elapsedRealtime() - backgroundedAt >= effectiveTimeoutMs()
        ) lock()
        backgroundedAt = 0
        externalActivityInFlight = false
    }

    private fun effectiveTimeoutMs(): Long {
        val base = autoLockSeconds * 1000L
        return if (externalActivityInFlight) maxOf(base, EXTERNAL_GRACE_MS) else base
    }

    fun enableBiometricCipher(): Cipher? = runCatching { bio.cipherForEnroll() }
        .onFailure { notice = Notice("Biometric unlock unavailable", "This device couldn't create a biometric-protected key.") }
        .getOrNull()

    fun finishBiometricEnroll(cipher: Cipher) {
        val v = vault ?: return
        val s = v.exportSecret()
        try {
            bio.store(cipher, s)
            biometricEnabled = true
        } catch (t: Exception) {
            bio.disable()
            notice = Notice("Biometric unlock unavailable", describeError(t))
        } finally {
            s.wipe()
        }
    }

    fun disableBiometric() {
        bio.disable()
        biometricEnabled = false
    }

    fun changePassword(current: String, new: String, level: SecurityLevel) = runOp(
        "Changing master password", errorTitle = "Password not changed",
        work = { b -> b.stage.value = Stage.DERIVING_KEYS; store.changePassword(requireVault(), current, new, level) },
        onDone = {
            masterLevel = level
            notice = Notice("Master password changed", "Use the new password from now on.")
        },
    )

    fun deleteVault() {
        lockJob?.cancel()
        vault?.close(); vault = null
        bio.disable()
        store.destroy()
        settings.clear()
        ContentIO.clearCache(ctx)
        items = emptyList(); keys = emptyList()
        lockSource = null; unlockTarget = null; output = null; messageResult = null
        biometricEnabled = false
        masterLevel = null
        phase = Phase.SETUP
    }

    // ═════════════════════════════════════════════════════════════
    //  Vault items
    // ═════════════════════════════════════════════════════════════

    fun addToVault(files: List<PickedFile>) {
        shareChoice = null
        if (files.isEmpty()) return
        runOp(
            if (files.size == 1) "Adding to vault" else "Adding ${files.size} files to vault",
            cancellable = true, errorTitle = "Not everything was added",
            work = { b ->
                val v = requireVault()
                files.forEachIndexed { i, f ->
                    b.detail.value = if (files.size > 1) "${i + 1} of ${files.size}: ${f.name}" else f.name
                    ContentIO.openInput(cr, f.uri).use {
                        v.addItem(it, f.name, f.size, f.mime ?: ContentIO.mimeFor(f.name), listener(b), cancelled(b))
                    }
                }
            },
            onDone = { tab = Tab.VAULT },
        )
    }

    /** Decrypt an item into the private cache, then hand the file to [then] (open/share). */
    fun decryptItem(item: VaultItem, then: (File) -> Unit) = runOp(
        "Decrypting", cancellable = true, errorTitle = "Couldn't open the file",
        work = { b ->
            val out = ContentIO.newCacheFile(ContentIO.openDir(ctx), item.name)
            requireVault().openItem(item, out, listener(b), cancelled(b))
            out
        },
        onDone = then,
    )

    fun saveItemTo(item: VaultItem, target: Uri) = runOp(
        "Saving a copy", cancellable = true, errorTitle = "Couldn't save the file",
        work = { b ->
            val tmp = ContentIO.newCacheFile(ContentIO.openDir(ctx), item.name)
            try {
                requireVault().openItem(item, tmp, listener(b), cancelled(b))
                ContentIO.copyToUri(cr, tmp, target)
            } finally {
                tmp.parentFile?.deleteRecursively()
            }
        },
        onDone = { notice = Notice("Saved", "A decrypted copy of “${item.name}” was saved.") },
    )

    /** Re-encrypt an item under a password of the user's choice so it can leave the vault. */
    fun exportItem(item: VaultItem, password: String, level: SecurityLevel) = runOp(
        "Exporting", cancellable = true, errorTitle = "Couldn't export the file",
        work = { b ->
            val tmp = ContentIO.newCacheFile(ContentIO.openDir(ctx), item.name)
            try {
                requireVault().openItem(item, tmp, listener(b), cancelled(b))
                val out = ContentIO.newCacheFile(ContentIO.outDir(ctx), item.name + ".fortress")
                tmp.inputStream().use {
                    FortressFile.encrypt(
                        it, out, password, EncryptOptions(level, sizeHint = tmp.length()),
                        crypto.platform, listener(b), cancelled(b),
                    )
                }
                out
            } finally {
                tmp.parentFile?.deleteRecursively()
            }
        },
        onDone = { output = Output(it, encrypted = true) },
    )

    fun renameItem(item: VaultItem, name: String) = runOp(
        "Renaming", work = { requireVault().renameItem(item, ContentIO.safeName(name)) },
    )

    fun deleteItem(item: VaultItem) = runOp(
        "Deleting", work = { requireVault().deleteItem(item) },
    )

    // ═════════════════════════════════════════════════════════════
    //  Files: lock / unlock .fortress files
    // ═════════════════════════════════════════════════════════════

    fun lockFile(
        src: PickedFile, password: String, level: SecurityLevel, traps: List<String>,
        duressPassword: String?, decoy: PickedFile?, recipient: StoredKey?,
    ) = runOp(
        "Encrypting", cancellable = true, errorTitle = "Couldn't encrypt",
        work = { b ->
            b.detail.value = src.name
            val out = ContentIO.newCacheFile(ContentIO.outDir(ctx), src.name + ".fortress")
            val opts = EncryptOptions(
                level = level,
                trapCodes = traps,
                duressPassword = duressPassword,
                duressData = decoy?.let { d -> { ContentIO.openInput(cr, d.uri) } },
                pqPublicKey = recipient?.publicKey,
                sizeHint = src.size,
            )
            ContentIO.openInput(cr, src.uri).use {
                FortressFile.encrypt(it, out, password, opts, crypto.platform, listener(b), cancelled(b))
            }
            out
        },
        onDone = {
            output = Output(it, encrypted = true)
            lockSource = null
        },
    )

    fun selectForUnlock(file: PickedFile) {
        tab = Tab.FILES
        runOp(
            "Reading file", errorTitle = "Can't open this file",
            work = {
                val h = ContentIO.openInput(cr, file.uri).use { FortressFile.inspect(it) }
                UnlockTarget(file, h.level, h.trapCount, h.isHybrid)
            },
            onDone = { unlockTarget = it },
        )
    }

    fun unlockFile(target: UnlockTarget, password: String, traps: List<String>, key: StoredKey?) = runOp(
        "Decrypting", cancellable = true, errorTitle = "Couldn't decrypt",
        onError = { if (it is FortressException.TrapTriggered) unlockTarget = null },
        work = { b ->
            b.detail.value = target.file.name
            val out = ContentIO.newCacheFile(ContentIO.openDir(ctx), ContentIO.decryptedName(target.file.name))
            val opts = DecryptOptions(
                trapCodes = traps.takeIf { target.trapCount > 0 },
                pqSecretKey = key?.secretKey,
                destroyRealOnDuress = duressPolicy.override,
                destructiveAccess = ContentIO.destructiveAccess(cr, target.file.uri),
            )
            // The result (including whether a duress password was used) is deliberately not shown:
            // a duress unlock must look exactly like a normal one.
            ContentIO.openInput(cr, target.file.uri).use {
                FortressFile.decrypt(it, out, password, opts, crypto.platform, listener(b), cancelled(b))
            }
            out
        },
        onDone = {
            output = Output(it, encrypted = false)
            unlockTarget = null
        },
    )

    fun saveOutputTo(o: Output, target: Uri) = runOp(
        "Saving", errorTitle = "Couldn't save the file",
        work = { ContentIO.copyToUri(cr, o.file, target) },
        onDone = { notice = Notice("Saved", "“${o.name}” was saved.") },
    )

    fun addOutputToVault(o: Output) = runOp(
        "Adding to vault", cancellable = true, errorTitle = "Couldn't add to the vault",
        work = { b ->
            o.file.inputStream().use {
                requireVault().addItem(it, o.name, o.file.length(), ContentIO.mimeFor(o.name), listener(b), cancelled(b))
            }
        },
        onDone = {
            output = null
            o.file.parentFile?.deleteRecursively()
            tab = Tab.VAULT
        },
    )

    fun dismissOutput() {
        output?.file?.parentFile?.let { dir -> viewModelScope.launch(Dispatchers.IO) { dir.deleteRecursively() } }
        output = null
    }

    // ═════════════════════════════════════════════════════════════
    //  Messages
    // ═════════════════════════════════════════════════════════════

    fun encryptMessage(text: String, password: String, level: SecurityLevel, traps: List<String>, recipient: StoredKey?) = runOp(
        "Encrypting message", errorTitle = "Couldn't encrypt",
        work = { b -> b.stage.value = Stage.DERIVING_KEYS; FortressMessage.encrypt(text, password, level, crypto.platform, traps, recipient?.publicKey) },
        onDone = { messageResult = it },
    )

    fun decryptMessage(token: String, password: String, traps: List<String>, key: StoredKey?) = runOp(
        "Decrypting message", errorTitle = "Couldn't decrypt",
        work = { b -> b.stage.value = Stage.DERIVING_KEYS; FortressMessage.decrypt(token, password, crypto.platform, traps.ifEmpty { null }, key?.secretKey) },
        onDone = { messageResult = it },
    )

    // ═════════════════════════════════════════════════════════════
    //  Post-quantum keys
    // ═════════════════════════════════════════════════════════════

    fun generateKey(label: String) = runOp(
        "Generating key", errorTitle = "Couldn't generate a key",
        work = {
            val kp = PostQuantum.generateKeyPair()
            try {
                requireVault().addKey(label, kp.publicKey, kp.secretKey)
            } finally {
                kp.secretKey.wipe()
            }
        },
    )

    fun importKey(uri: Uri) = runOp(
        "Importing key", errorTitle = "Couldn't import the key",
        work = {
            val f = ContentIO.describe(cr, uri)
            val text = ContentIO.openInput(cr, uri).use { readLimited(it, MAX_KEY_FILE) }
            val kf = PostQuantum.parseKeyFile(String(text, Charsets.UTF_8))
            text.wipe()
            val label = f.name.removeSuffix(".json").removeSuffix(".pub").removeSuffix(".sec").ifBlank { "Imported key" }
            val v = requireVault()
            when (kf.type) {
                PostQuantum.KeyType.SECRET -> try {
                    val pk = PostQuantum.publicKeyFromSecret(kf.key)
                    val existing = v.keys.firstOrNull { it.publicKey.contentEquals(pk) }
                    when {
                        existing == null -> v.addKey(label, pk, kf.key)
                        existing.hasSecret -> throw IllegalArgumentException("This key is already in your vault.")
                        else -> v.addSecretToKey(existing, kf.key)
                    }
                } finally {
                    kf.key.wipe()
                }
                PostQuantum.KeyType.PUBLIC -> {
                    if (v.keys.any { it.publicKey.contentEquals(kf.key) }) throw IllegalArgumentException("This key is already in your vault.")
                    v.addKey(label, kf.key, null)
                }
            }
        },
    )

    fun exportKey(key: StoredKey, secret: Boolean, target: Uri) = runOp(
        "Exporting key", errorTitle = "Couldn't export the key",
        work = {
            val json = if (secret) {
                PostQuantum.encodeKeyFile(PostQuantum.KeyType.SECRET, key.secretKey ?: throw IllegalStateException("No secret key"))
            } else {
                PostQuantum.encodeKeyFile(PostQuantum.KeyType.PUBLIC, key.publicKey)
            }
            val out = cr.openOutputStream(target, "w") ?: throw IOException("Couldn't write to the chosen location")
            out.use { it.write(json.toByteArray(Charsets.UTF_8)) }
        },
        onDone = { notice = Notice("Key exported", if (secret) "Keep that file somewhere safe. Anyone with it (and the file password) can decrypt files sent to this key." else "Share this public key with people who want to send you files.") },
    )

    fun renameKey(key: StoredKey, label: String) = runOp("Renaming", work = { requireVault().renameKey(key, label.trim()) })

    fun deleteKey(key: StoredKey) = runOp("Deleting key", work = { requireVault().deleteKey(key) })

    // ═════════════════════════════════════════════════════════════
    //  Settings
    // ═════════════════════════════════════════════════════════════

    fun updateDefaultLevel(level: SecurityLevel) { settings.defaultLevel = level; defaultLevel = level }
    fun updateAutoLock(seconds: Int) { settings.autoLockSeconds = seconds; autoLockSeconds = seconds }
    fun updateBlockScreenshots(on: Boolean) { settings.blockScreenshots = on; blockScreenshots = on }
    fun updateDuressPolicy(p: DuressPolicy) { settings.duressPolicy = p; duressPolicy = p }

    // ═════════════════════════════════════════════════════════════
    //  Content shared into the app
    // ═════════════════════════════════════════════════════════════

    fun receive(inbound: Inbound) {
        if (phase == Phase.UNLOCKED) handleInbound(inbound) else pendingInbound = inbound
    }

    private fun handleInbound(i: Inbound) {
        when (i) {
            is Inbound.View -> selectForUnlock(i.file)
            is Inbound.Files -> {
                val single = i.files.singleOrNull()
                if (single != null && single.name.endsWith(".fortress", ignoreCase = true)) selectForUnlock(single)
                else shareChoice = i.files
            }
            is Inbound.Text -> {
                tab = Tab.MESSAGES
                messageResult = null
                messageInbox = i.text
            }
        }
    }

    fun encryptShared(file: PickedFile) {
        shareChoice = null
        lockSource = file
        unlockTarget = null
        tab = Tab.FILES
    }

    override fun onCleared() {
        vault?.close()
        vault = null
    }

    companion object {
        /** Opening a file in another app (or a picker) holds the auto-lock for up to this long. */
        const val EXTERNAL_GRACE_MS = 5 * 60 * 1000L
        private const val MAX_KEY_FILE = 64 * 1024

        fun mb(bytes: Long): String = "${(bytes + (1 shl 20) - 1) / (1 shl 20)} MB"

        private fun readLimited(input: InputStream, limit: Int): ByteArray {
            val buf = java.io.ByteArrayOutputStream()
            val chunk = ByteArray(8192)
            while (true) {
                val n = input.read(chunk)
                if (n < 0) break
                buf.write(chunk, 0, n)
                if (buf.size() > limit) throw IllegalArgumentException("That file is too large to be a key file.")
            }
            return buf.toByteArray()
        }
    }
}
