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

import android.content.Context
import android.content.Intent
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.fragment.app.FragmentActivity
import com.fortresscrypt.app.data.DuressPolicy
import com.fortresscrypt.app.data.StoredKey
import com.fortresscrypt.app.ui.theme.Brand
import com.fortresscrypt.core.SecurityLevel

const val SOURCE_URL = "https://code.fortresscrypt.com"
const val PRIVACY_URL = "https://code.fortresscrypt.com/privacy.html"
const val WEBSITE_URL = "https://fortresscrypt.com"

private val AUTO_LOCK_OPTIONS = listOf(0, 60, 300, 900)

private fun autoLockLabel(seconds: Int) = when (seconds) {
    0 -> "Immediately"
    60 -> "After 1 minute"
    else -> "After ${seconds / 60} minutes"
}

private enum class SettingsDialog { AUTO_LOCK, LEVEL, DURESS, PASSWORD, DELETE }

@Composable
fun SettingsScreen(vm: AppViewModel) {
    BackHandler(enabled = vm.settingsPage != SettingsPage.MAIN) { vm.settingsPage = SettingsPage.MAIN }
    when (vm.settingsPage) {
        SettingsPage.MAIN -> SettingsMain(vm)
        SettingsPage.KEYS -> KeysPage(vm)
        SettingsPage.ABOUT -> AboutPage(vm)
    }
}

@Composable
private fun SettingsMain(vm: AppViewModel) {
    val context = LocalContext.current
    var dialog by remember { mutableStateOf<SettingsDialog?>(null) }

    ScreenColumn {
        ScreenHeader("Settings")

        SettingsGroup("Unlock") {
            val available = vm.biometricAvailable
            SwitchRow(
                "Biometric unlock",
                when {
                    vm.biometricEnabled -> "On. Fingerprint or face unlocks the vault instantly."
                    available -> "Use a strong fingerprint or face unlock instead of typing the password."
                    else -> "Set up a fingerprint or face unlock in system settings first."
                },
                checked = vm.biometricEnabled, enabled = available || vm.biometricEnabled,
            ) { on ->
                if (!on) vm.disableBiometric()
                else {
                    val activity = context.findActivity() as? FragmentActivity
                    val cipher = vm.enableBiometricCipher()
                    if (activity != null && cipher != null) {
                        showBiometricPrompt(activity, "Turn on biometric unlock", cipher, onSuccess = vm::finishBiometricEnroll) {
                            vm.disableBiometric()
                            vm.notice = Notice("Biometric unlock not turned on", it)
                        }
                    }
                }
            }
            ClickRow("Auto-lock", autoLockLabel(vm.autoLockSeconds) + ". Opening a file in another app holds the timer for up to 5 minutes.") {
                dialog = SettingsDialog.AUTO_LOCK
            }
            ClickRow("Change master password", "Master key level: ${vm.masterLevel?.label ?: "unknown"}") { dialog = SettingsDialog.PASSWORD }
            ClickRow("Lock now", null) { vm.lock() }
        }

        SettingsGroup("Protection") {
            ClickRow("Default security level", "${vm.defaultLevel.label}, used when encrypting files") { dialog = SettingsDialog.LEVEL }
            ClickRow("When a duress password is used", vm.duressPolicy.label) { dialog = SettingsDialog.DURESS }
            SwitchRow(
                "Block screenshots",
                "Hides Fortress from screenshots, screen recording and the recent apps preview.",
                checked = vm.blockScreenshots,
            ) { vm.updateBlockScreenshots(it) }
            ClickRow("Post-quantum keys", "${vm.keys.size} key${if (vm.keys.size == 1) "" else "s"} · ML-KEM-1024") { vm.settingsPage = SettingsPage.KEYS }
        }

        SettingsGroup("About") {
            ClickRow("About Fortress Crypt", "Version ${vm.appVersion} · open source (AGPL-3.0)") { vm.settingsPage = SettingsPage.ABOUT }
            ClickRow("Privacy policy", "No data collected. No network access.") { openUrl(context, vm, PRIVACY_URL) }
        }

        SettingsGroup("Danger zone") {
            ClickRow("Delete vault", "Erase every file and key stored in Fortress on this device.", destructive = true) { dialog = SettingsDialog.DELETE }
        }
    }

    val close = { dialog = null }
    when (dialog) {
        SettingsDialog.AUTO_LOCK -> ChoiceDialog("Auto-lock", close) {
            OptionList(AUTO_LOCK_OPTIONS, vm.autoLockSeconds, ::autoLockLabel) { vm.updateAutoLock(it); close() }
        }
        SettingsDialog.LEVEL -> ChoiceDialog("Default security level", close) {
            LevelPicker(vm.defaultLevel, { vm.updateDefaultLevel(it); close() }, vm.levelsForNewFiles, vm.recommendedLevel)
        }
        SettingsDialog.DURESS -> ChoiceDialog("When a duress password is used", close) {
            Hint("A duress password always opens the decoy. This controls whether the real data in that file is also wiped (when Fortress can write to the file).")
            OptionList(DuressPolicy.entries, vm.duressPolicy, { it.label }) { vm.updateDuressPolicy(it); close() }
        }
        SettingsDialog.PASSWORD -> ChangePasswordDialog(vm, close)
        SettingsDialog.DELETE -> DeleteVaultDialog(vm, close)
        null -> Unit
    }
}

@Composable
private fun SettingsGroup(title: String, content: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(title.uppercase(), style = MaterialTheme.typography.labelMedium, color = Brand.Cyan, modifier = Modifier.padding(start = 4.dp))
        SectionCard { content() }
    }
}

@Composable
private fun ClickRow(title: String, subtitle: String?, destructive: Boolean = false, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 6.dp)) {
        Text(title, style = MaterialTheme.typography.bodyLarge, color = if (destructive) Brand.Red else Brand.Text)
        if (subtitle != null) Hint(subtitle)
    }
}

@Composable
private fun SwitchRow(title: String, subtitle: String, checked: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge, color = if (enabled) Brand.Text else Brand.TextSecondary)
            Hint(subtitle)
        }
        Switch(checked = checked, onCheckedChange = onChange, enabled = enabled)
    }
}

@Composable
private fun ChoiceDialog(title: String, onDismiss: () -> Unit, content: @Composable () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) { content() } },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )
}

@Composable
private fun ChangePasswordDialog(vm: AppViewModel, onDismiss: () -> Unit) {
    var current by remember { mutableStateOf("") }
    var pw by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var level by remember { mutableStateOf(vm.masterLevel?.takeIf { it in vm.levelsForNewFiles } ?: vm.recommendedLevel) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Change master password") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                PasswordField(current, { current = it }, "Current password")
                NewPasswordFields(pw, { pw = it }, confirm, { confirm = it }, label = "New password", minLength = MIN_MASTER_PASSWORD)
                Text("Key strength", style = MaterialTheme.typography.titleSmall)
                LevelPicker(level, { level = it }, vm.levelsForNewFiles, vm.recommendedLevel)
                Hint("This re-seals your vault key. Stored files keep their own random keys and aren't re-encrypted.")
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onDismiss(); vm.changePassword(current, pw, level) },
                enabled = current.isNotEmpty() && pw.length >= MIN_MASTER_PASSWORD && pw == confirm,
            ) { Text("Change") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
private fun DeleteVaultDialog(vm: AppViewModel, onDismiss: () -> Unit) {
    var typed by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Delete vault?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("This erases all ${vm.items.size} files and ${vm.keys.size} keys stored in Fortress on this device. It can't be undone. Files you saved elsewhere are not affected.")
                OutlinedTextField(typed, { typed = it }, label = { Text("Type DELETE to confirm") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            }
        },
        confirmButton = {
            TextButton(onClick = { onDismiss(); vm.deleteVault() }, enabled = typed == "DELETE") { Text("Delete everything", color = Brand.Red) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
private fun SubPageHeader(vm: AppViewModel, title: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        IconButton(onClick = { vm.settingsPage = SettingsPage.MAIN }) {
            Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back")
        }
        Text(title, style = MaterialTheme.typography.headlineSmall)
    }
}

// ── Post-quantum keys ────────────────────────────────────────────────

private enum class KeyDialog { ACTIONS, RENAME, DELETE, EXPORT_SECRET }

@Composable
private fun KeysPage(vm: AppViewModel) {
    var generate by remember { mutableStateOf(false) }
    var selected by remember { mutableStateOf<StoredKey?>(null) }
    var dialog by remember { mutableStateOf<KeyDialog?>(null) }
    var exporting by remember { mutableStateOf<Pair<StoredKey, Boolean>?>(null) }

    val importPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.importKey(uri)
    }
    val exportPicker = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        val e = exporting
        exporting = null
        if (uri != null && e != null) vm.exportKey(e.first, e.second, uri)
    }
    fun export(k: StoredKey, secret: Boolean) {
        exporting = k to secret
        exportPicker.launchExternal(vm, k.label + if (secret) ".sec.json" else ".pub.json")
    }

    ScreenColumn {
        SubPageHeader(vm, "Post-quantum keys")
        Hint("ML-KEM-1024 key pairs for hybrid encryption. Give your public key to people who send you files. Files sent to it need both the password and your secret key, which stays in the vault unless you export it.")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { generate = true }) { Text("Generate key") }
            OutlinedButton(onClick = { importPicker.launchExternal(vm, arrayOf("*/*")) }) { Text("Import key file") }
        }
        if (vm.keys.isEmpty()) Hint("No keys yet.")
        vm.keys.forEach { k ->
            SectionCard(Modifier.clickable { selected = k; dialog = KeyDialog.ACTIONS }) {
                Text(k.label, style = MaterialTheme.typography.titleSmall)
                Text(k.fingerprint, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall, color = Brand.TextSecondary)
                Hint(if (k.hasSecret) "Public + secret key · added ${formatDate(k.added)}" else "Public key only (for encrypting to someone) · added ${formatDate(k.added)}")
            }
        }
    }

    if (generate) {
        TextInputDialog("Generate key pair", "Name", "My key", "Generate", { vm.generateKey(it) }, { generate = false })
    }
    val k = selected ?: return
    val close = { dialog = null; selected = null }
    when (dialog) {
        KeyDialog.ACTIONS -> AlertDialog(
            onDismissRequest = close,
            title = { Text(k.label) },
            text = {
                Column {
                    Hint(k.fingerprint)
                    ActionRow("Export public key…") { close(); export(k, false) }
                    if (k.hasSecret) ActionRow("Export secret key…") { dialog = KeyDialog.EXPORT_SECRET }
                    ActionRow("Rename") { dialog = KeyDialog.RENAME }
                    ActionRow("Delete", destructive = true) { dialog = KeyDialog.DELETE }
                }
            },
            confirmButton = { TextButton(onClick = close) { Text("Close") } },
        )
        KeyDialog.EXPORT_SECRET -> ConfirmDialog(
            "Export secret key?",
            "The exported file is not encrypted. Anyone who gets it (and a file's password) can decrypt files sent to this key. Store it somewhere safe, like an encrypted backup.",
            "Export", onConfirm = { export(k, true); selected = null }, onDismiss = close,
        )
        KeyDialog.RENAME -> TextInputDialog("Rename key", "Name", k.label, "Rename", { vm.renameKey(k, it) }, close)
        KeyDialog.DELETE -> ConfirmDialog(
            "Delete “${k.label}”?",
            if (k.hasSecret) "Files and messages encrypted to this key can't be opened without its secret key. Export it first if you might need it."
            else "You can import it again later.",
            "Delete", destructive = true, onConfirm = { vm.deleteKey(k) }, onDismiss = close,
        )
        null -> Unit
    }
}

// ── About ────────────────────────────────────────────────────────────

@Composable
private fun AboutPage(vm: AppViewModel) {
    val context = LocalContext.current
    ScreenColumn {
        SubPageHeader(vm, "About")
        SectionCard {
            Text("Fortress Crypt ${vm.appVersion}", style = MaterialTheme.typography.titleMedium)
            Hint("Six-layer cascade encryption: Camellia-256, ChaCha20-Poly1305 and AES-256-GCM, applied twice with independent keys derived by Argon2id and scrypt, with optional ML-KEM-1024. Files are compatible with the Fortress Crypt 2.x Python library and command-line tool.")
        }
        SectionCard {
            Text("Security notice", style = MaterialTheme.typography.titleSmall)
            Hint("Fortress Crypt has not been independently audited. Internal review findings and fixes are published with the source code. Keep backups of anything you can't afford to lose.", Brand.Amber)
        }
        SectionCard {
            Text("Privacy", style = MaterialTheme.typography.titleSmall)
            Hint("No accounts, no analytics, no ads. The app has no internet permission. Files and keys stay on this device and are excluded from cloud backups.")
            TextButton(onClick = { openUrl(context, vm, PRIVACY_URL) }) { Text("Read the privacy policy") }
        }
        SectionCard {
            Text("Open source", style = MaterialTheme.typography.titleSmall)
            Hint("Copyright © 2025–2026 Steve Watts, The Lion's Kingdom IT Solutions, LLC. Free software under the GNU Affero General Public License v3.0. You can read, build and verify the code yourself.")
            TextButton(onClick = { openUrl(context, vm, SOURCE_URL) }) { Text("Source code") }
            TextButton(onClick = { openUrl(context, vm, WEBSITE_URL) }) { Text("fortresscrypt.com") }
        }
        SectionCard {
            Text("Third-party software", style = MaterialTheme.typography.titleSmall)
            Hint("Bouncy Castle (Bouncy Castle Licence, MIT-style) · Argon2Kt and the Argon2 reference implementation (MIT; CC0/Apache-2.0) · AndroidX, Jetpack Compose and Kotlin (Apache-2.0).")
        }
    }
}

fun openUrl(context: Context, vm: AppViewModel, url: String) {
    startExternal(context, vm, Intent(Intent.ACTION_VIEW, url.toUri()).addCategory(Intent.CATEGORY_BROWSABLE))
}
