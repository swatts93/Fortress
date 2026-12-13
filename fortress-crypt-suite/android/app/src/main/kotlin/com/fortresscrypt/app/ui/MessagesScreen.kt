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

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PersistableBundle
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.fortresscrypt.app.data.StoredKey
import com.fortresscrypt.app.ui.theme.Brand
import com.fortresscrypt.core.FortressHeader
import com.fortresscrypt.core.FortressMessage
import com.fortresscrypt.core.SecurityLevel

@Composable
fun MessagesScreen(vm: AppViewModel) {
    var decryptMode by remember { mutableStateOf(false) }
    var input by remember { mutableStateOf("") }

    // Text shared into the app.
    LaunchedEffect(vm.messageInbox) {
        vm.messageInbox?.let {
            input = it
            decryptMode = FortressMessage.looksLikeToken(it)
            vm.messageInbox = null
        }
    }

    ScreenColumn {
        ScreenHeader("Messages", "Encrypt text into a FORTRESS: message you can paste into any chat or email.")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            ModeButton("Encrypt", !decryptMode, Modifier.weight(1f)) { if (decryptMode) { decryptMode = false; input = ""; vm.messageResult = null } }
            ModeButton("Decrypt", decryptMode, Modifier.weight(1f)) { if (!decryptMode) { decryptMode = true; input = ""; vm.messageResult = null } }
        }
        if (decryptMode) DecryptMessage(vm, input) { input = it } else EncryptMessage(vm, input) { input = it }
    }
}

@Composable
private fun ModeButton(text: String, selected: Boolean, modifier: Modifier, onClick: () -> Unit) {
    if (selected) Button(onClick = onClick, modifier = modifier) { Text(text) }
    else OutlinedButton(onClick = onClick, modifier = modifier) { Text(text) }
}

@Composable
private fun EncryptMessage(vm: AppViewModel, text: String, onText: (String) -> Unit) {
    val context = LocalContext.current
    var pw by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var level by remember { mutableStateOf(SecurityLevel.STANDARD) }
    var traps by remember { mutableStateOf(listOf<String>()) }
    var recipient by remember { mutableStateOf<StoredKey?>(null) }

    val result = vm.messageResult
    if (result != null) {
        SectionCard {
            Text("Encrypted message", style = MaterialTheme.typography.titleSmall)
            SelectionContainer {
                Text(result.take(4000) + if (result.length > 4000) "…" else "", fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall, color = Brand.TextSecondary)
            }
            Hint("${result.length} characters. Send the password separately, never in the same chat.")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { copy(context, "Fortress message", result, sensitive = false) }) { Text("Copy") }
                OutlinedButton(onClick = {
                    val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, result)
                    startExternal(context, vm, Intent.createChooser(send, "Send encrypted message"))
                }) { Text("Share") }
                OutlinedButton(onClick = { vm.messageResult = null; onText("") }) { Text("New") }
            }
        }
        return
    }

    OutlinedTextField(
        text, onText, label = { Text("Message") },
        modifier = Modifier.fillMaxWidth().heightIn(min = 140.dp),
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
    )
    SectionCard { NewPasswordFields(pw, { pw = it }, confirm, { confirm = it }) }
    Expandable("Options", "Level: ${level.label}" + (if (traps.isNotEmpty()) " · ${traps.size} trap codes" else "") + (if (recipient != null) " · post-quantum" else "")) {
        LevelPicker(level, { level = it }, vm.levelsForNewFiles)
        Divider()
        Text("Trap codes", style = MaterialTheme.typography.titleSmall)
        Hint("Extra codes the reader must enter. A message can't be destroyed, so wrong codes only deny access.")
        TrapCodesEditor(traps) { traps = it }
        if (vm.keys.isNotEmpty()) {
            Divider()
            Text("Post-quantum key", style = MaterialTheme.typography.titleSmall)
            KeyPicker(vm.keys, recipient, { recipient = it }, allowNone = true)
        }
    }
    PrimaryButton("Encrypt message", enabled = text.isNotEmpty() && pw.isNotEmpty() && pw == confirm && traps.all { it.isNotEmpty() }) {
        vm.encryptMessage(text, pw, level, traps, recipient)
    }
}

@Composable
private fun DecryptMessage(vm: AppViewModel, token: String, onToken: (String) -> Unit) {
    val context = LocalContext.current
    var pw by remember { mutableStateOf("") }
    var traps by remember(token) { mutableStateOf(listOf<String>()) }
    val header: FortressHeader? = remember(token) {
        if (FortressMessage.looksLikeToken(token)) runCatching { FortressMessage.inspect(token) }.getOrNull() else null
    }
    val secretKeys = vm.keys.filter { it.hasSecret }
    var key by remember(token) { mutableStateOf(secretKeys.singleOrNull()) }

    val result = vm.messageResult
    if (result != null) {
        SectionCard {
            Text("Decrypted message", style = MaterialTheme.typography.titleSmall)
            SelectionContainer { Text(result) }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { copy(context, "Message", result, sensitive = true) }) { Text("Copy") }
                OutlinedButton(onClick = { vm.messageResult = null; onToken("") }) { Text("Done") }
            }
        }
        return
    }

    OutlinedTextField(
        token, onToken, label = { Text("Encrypted message (FORTRESS:…)") },
        modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp),
        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Ascii),
        isError = token.isNotBlank() && header == null,
        supportingText = if (token.isNotBlank() && header == null) { { Text("Not a valid Fortress message") } } else null,
    )
    OutlinedButton(onClick = { paste(context)?.let(onToken) }) { Text("Paste from clipboard") }
    if (header != null) {
        SectionCard {
            PasswordField(pw, { pw = it }, "Password")
            if (header.trapCount > 0) TrapCodesInput(header.trapCount, traps) { traps = it }
            if (header.isHybrid) {
                Text("Post-quantum secret key", style = MaterialTheme.typography.titleSmall)
                if (secretKeys.isEmpty()) Hint("This message needs an ML-KEM-1024 secret key. Import it in Settings → Post-quantum keys.")
                else KeyPicker(secretKeys, key, { key = it }, allowNone = false)
            }
        }
        val ready = pw.isNotEmpty() && (header.trapCount == 0 || (traps.size == header.trapCount && traps.all { it.isNotEmpty() })) &&
            (!header.isHybrid || key != null)
        PrimaryButton("Decrypt message", enabled = ready) { vm.decryptMessage(token, pw, traps, key) }
    }
}

private fun copy(context: Context, label: String, text: String, sensitive: Boolean) {
    val cm = context.getSystemService(ClipboardManager::class.java)
    val clip = ClipData.newPlainText(label, text)
    if (sensitive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
    }
    cm.setPrimaryClip(clip)
}

private fun paste(context: Context): String? {
    val cm = context.getSystemService(ClipboardManager::class.java)
    return cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString()
}
