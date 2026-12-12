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

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.fortresscrypt.app.data.ContentIO
import com.fortresscrypt.app.data.PickedFile
import com.fortresscrypt.app.data.StoredKey
import com.fortresscrypt.app.ui.theme.Brand
import com.fortresscrypt.core.SecurityLevel

@Composable
fun FilesScreen(vm: AppViewModel) {
    val context = LocalContext.current
    val lockPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.lockSource = ContentIO.describe(context.contentResolver, uri)
    }
    val unlockPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.selectForUnlock(ContentIO.describe(context.contentResolver, uri))
    }

    ScreenColumn {
        val target = vm.unlockTarget
        val source = vm.lockSource
        when {
            target != null -> UnlockForm(vm, target)
            source != null -> LockForm(vm, source)
            else -> {
                ScreenHeader("Files", "Seal files into .fortress containers you can store or send anywhere, or open ones you received.")
                BigAction(Icons.Outlined.Lock, "Encrypt a file", "Creates a .fortress copy protected by a password. The original is not changed.") {
                    lockPicker.launchExternal(vm, arrayOf("*/*"))
                }
                BigAction(Icons.Outlined.LockOpen, "Decrypt a .fortress file", "Opens .fortress files from this app or the Fortress Crypt command-line tool.") {
                    unlockPicker.launchExternal(vm, arrayOf("*/*"))
                }
                Hint("Tip: you can also share files to Fortress from other apps, or open .fortress attachments directly.")
            }
        }
    }
}

@Composable
private fun BigAction(icon: ImageVector, title: String, text: String, onClick: () -> Unit) {
    SectionCard(Modifier.clickable(onClick = onClick)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(icon, contentDescription = null, tint = Brand.Cyan, modifier = Modifier.size(32.dp))
            Spacer(Modifier.width(16.dp))
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Hint(text)
            }
        }
    }
}

@Composable
private fun FileHeader(title: String, file: PickedFile, onCancel: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.headlineSmall)
            Text(
                file.name + if (file.size >= 0) " · ${formatSize(file.size)}" else "",
                color = Brand.TextSecondary, maxLines = 2, overflow = TextOverflow.Ellipsis,
            )
        }
        TextButton(onClick = onCancel) { Text("Cancel") }
    }
}

@Composable
private fun LockForm(vm: AppViewModel, source: PickedFile) {
    val context = LocalContext.current
    var pw by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var level by remember { mutableStateOf(vm.defaultLevel) }
    var traps by remember { mutableStateOf(listOf<String>()) }
    var duressPw by remember { mutableStateOf("") }
    var decoy by remember { mutableStateOf<PickedFile?>(null) }
    var recipient by remember { mutableStateOf<StoredKey?>(null) }

    val decoyPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) decoy = ContentIO.describe(context.contentResolver, uri)
    }

    FileHeader("Encrypt", source) { vm.lockSource = null }
    SectionCard {
        NewPasswordFields(pw, { pw = it }, confirm, { confirm = it })
    }
    Expandable("Security level: ${level.label}", "Higher levels make password guessing slower, and take longer to open.") {
        LevelPicker(level, { level = it }, vm.levelsForNewFiles, vm.recommendedLevel)
    }
    Expandable(
        "Advanced protection",
        listOfNotNull(
            "${traps.size} trap code${if (traps.size == 1) "" else "s"}".takeIf { traps.isNotEmpty() },
            "duress password".takeIf { duressPw.isNotEmpty() },
            "post-quantum".takeIf { recipient != null },
        ).joinToString(" · ").ifEmpty { "Trap codes, duress password, post-quantum key" },
    ) {
        Text("Trap codes", style = MaterialTheme.typography.titleSmall)
        Hint("Extra codes asked for after the correct password. One wrong code permanently destroys the file, if the app opening it can write to it.")
        TrapCodesEditor(traps) { traps = it }
        Divider()
        Text("Duress password", style = MaterialTheme.typography.titleSmall)
        Hint("A second password that opens a harmless decoy file instead. At Paranoid and Fortress levels it also wipes the real contents (change this in Settings).")
        PasswordField(duressPw, { duressPw = it }, "Duress password", isError = duressPw.isNotEmpty() && duressPw == pw,
            supporting = if (duressPw.isNotEmpty() && duressPw == pw) "Must differ from the real password" else null)
        if (duressPw.isNotEmpty()) {
            OutlinedButton(onClick = { decoyPicker.launchExternal(vm, arrayOf("*/*")) }, modifier = Modifier.fillMaxWidth()) {
                Text(decoy?.let { "Decoy: ${it.name}" } ?: "Choose decoy file", maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        Divider()
        Text("Post-quantum key (ML-KEM-1024)", style = MaterialTheme.typography.titleSmall)
        Hint("Also require the recipient's secret key to decrypt, in addition to the password. Protects against future quantum computers.")
        if (vm.keys.isEmpty()) Hint("No keys yet. Add or import one in Settings → Post-quantum keys.")
        else KeyPicker(vm.keys, recipient, { recipient = it }, allowNone = true)
    }

    val duressOk = duressPw.isEmpty() || (duressPw != pw && decoy != null)
    val trapsOk = traps.all { it.isNotEmpty() }
    if (level == SecurityLevel.PARANOID || level == SecurityLevel.FORTRESS) {
        Hint("Expect this level to take a while, and to need the same memory on the device that opens the file.")
    }
    PrimaryButton("Encrypt", enabled = pw.isNotEmpty() && pw == confirm && duressOk && trapsOk) {
        vm.lockFile(source, pw, level, traps, duressPw.ifEmpty { null }, decoy?.takeIf { duressPw.isNotEmpty() }, recipient)
    }
}

@Composable
private fun UnlockForm(vm: AppViewModel, target: UnlockTarget) {
    val context = LocalContext.current
    var pw by remember(target) { mutableStateOf("") }
    var traps by remember(target) { mutableStateOf(List(target.trapCount) { "" }) }
    val secretKeys = vm.keys.filter { it.hasSecret }
    var key by remember(target) { mutableStateOf(secretKeys.singleOrNull()) }
    val importPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.importKey(uri)
    }

    FileHeader("Decrypt", target.file) { vm.unlockTarget = null }
    SectionCard {
        Hint(
            listOfNotNull(
                target.level?.let { "Security level: ${it.label}" },
                "Needs a post-quantum key".takeIf { target.hybrid },
                "${target.trapCount} trap code${if (target.trapCount == 1) "" else "s"}".takeIf { target.trapCount > 0 },
            ).joinToString(" · "),
        )
        PasswordField(pw, { pw = it }, "Password")
        if (target.trapCount > 0) {
            TrapCodesInput(target.trapCount, traps) { traps = it }
            Warning("Entering a wrong trap code permanently destroys this file.")
        }
    }
    if (target.hybrid) {
        SectionCard {
            Text("Post-quantum secret key", style = MaterialTheme.typography.titleSmall)
            if (secretKeys.isEmpty()) {
                Hint("This file was encrypted for an ML-KEM-1024 key. Import the matching secret key file (.sec.json).")
            } else {
                KeyPicker(secretKeys, key, { key = it }, allowNone = false)
            }
            OutlinedButton(onClick = { importPicker.launchExternal(vm, arrayOf("*/*")) }) { Text("Import key file") }
        }
    }
    val ready = pw.isNotEmpty() && traps.all { it.isNotEmpty() } && (!target.hybrid || key != null)
    PrimaryButton("Decrypt", enabled = ready) { vm.unlockFile(target, pw, traps, key) }
}
