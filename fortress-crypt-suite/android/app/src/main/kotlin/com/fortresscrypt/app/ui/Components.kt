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

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import androidx.activity.result.ActivityResultLauncher
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.TextObfuscationMode
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.foundation.text.input.setTextAndPlaceCursorAtEnd
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedSecureTextField
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import com.fortresscrypt.app.data.ContentIO
import com.fortresscrypt.app.data.StoredKey
import com.fortresscrypt.app.ui.theme.Brand
import com.fortresscrypt.core.FormatConstants
import com.fortresscrypt.core.SecurityLevel
import com.fortresscrypt.core.Stage
import java.io.File
import java.text.DateFormat
import java.util.Date
import kotlin.math.log2

// ── formatting ──────────────────────────────────────────────────────

fun formatSize(bytes: Long): String = when {
    bytes < 0 -> "unknown size"
    bytes < 1024 -> "$bytes B"
    bytes < 1024 * 1024 -> "%.1f KB".format(bytes / 1024.0)
    bytes < 1024L * 1024 * 1024 -> "%.1f MB".format(bytes / (1024.0 * 1024))
    else -> "%.2f GB".format(bytes / (1024.0 * 1024 * 1024))
}

fun formatDate(millis: Long): String = DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(millis))

val SecurityLevel.label: String get() = id.replaceFirstChar { it.uppercase() }

val SecurityLevel.blurb: String
    get() = when (this) {
        SecurityLevel.STANDARD -> "128 MB memory-hard key derivation. Fastest."
        SecurityLevel.HIGH -> "512 MB. A strong default for most files."
        SecurityLevel.PARANOID -> "1 GB. Slower. A duress password also wipes the real data."
        SecurityLevel.FORTRESS -> "2 GB. Slowest; needs a high-memory phone. Duress wipes the real data."
    }

/** Rough strength estimate from length and character variety. Only a hint. */
fun passwordStrength(pw: String): Pair<String, Color> {
    if (pw.isEmpty()) return "" to Brand.TextSecondary
    var pool = 0
    if (pw.any { it.isLowerCase() }) pool += 26
    if (pw.any { it.isUpperCase() }) pool += 26
    if (pw.any { it.isDigit() }) pool += 10
    if (pw.any { !it.isLetterOrDigit() }) pool += 33
    val bits = pw.length * log2(maxOf(pool, 2).toDouble())
    return when {
        bits < 40 -> "Weak" to Brand.Red
        bits < 60 -> "Fair" to Brand.Amber
        bits < 80 -> "Strong" to Brand.Emerald
        else -> "Very strong" to Brand.Emerald
    }
}

const val MIN_MASTER_PASSWORD = 8

// ── layout pieces ───────────────────────────────────────────────────

@Composable
fun ScreenColumn(content: @Composable ColumnScope.() -> Unit) {
    Column(
        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
        content = content,
    )
}

@Composable
fun ScreenHeader(title: String, subtitle: String? = null) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(title, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
        if (subtitle != null) Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = Brand.TextSecondary)
    }
}

@Composable
fun SectionCard(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = Brand.Card),
        border = BorderStroke(1.dp, Brand.Border),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp), content = content)
    }
}

@Composable
fun Hint(text: String, color: Color = Brand.TextSecondary) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = color)
}

@Composable
fun Warning(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = Brand.Amber)
}

@Composable
fun PrimaryButton(text: String, enabled: Boolean = true, onClick: () -> Unit) {
    Button(onClick = onClick, enabled = enabled, modifier = Modifier.fillMaxWidth().height(50.dp)) { Text(text) }
}

@Composable
fun Expandable(title: String, subtitle: String? = null, initiallyOpen: Boolean = false, content: @Composable ColumnScope.() -> Unit) {
    var open by remember { mutableStateOf(initiallyOpen) }
    SectionCard {
        Row(
            Modifier.fillMaxWidth().clickable { open = !open },
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleSmall)
                if (subtitle != null) Hint(subtitle)
            }
            Icon(if (open) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, contentDescription = if (open) "Collapse" else "Expand")
        }
        if (open) content()
    }
}

// ── inputs ──────────────────────────────────────────────────────────

@Composable
fun PasswordField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    imeAction: ImeAction = ImeAction.Next,
    onDone: () -> Unit = {},
    isError: Boolean = false,
    supporting: String? = null,
) {
    // Secure text field: masks input, blocks copy/cut and asks the keyboard not to learn it.
    val state = rememberTextFieldState(value)
    var visible by remember { mutableStateOf(false) }
    val currentOnChange by rememberUpdatedState(onValueChange)
    LaunchedEffect(state) { snapshotFlow { state.text.toString() }.collect { currentOnChange(it) } }
    LaunchedEffect(value) { if (state.text.toString() != value) state.setTextAndPlaceCursorAtEnd(value) }
    OutlinedSecureTextField(
        state = state,
        label = { Text(label) },
        textObfuscationMode = if (visible) TextObfuscationMode.Visible else TextObfuscationMode.Hidden,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false, imeAction = imeAction),
        onKeyboardAction = { performDefault ->
            if (imeAction == ImeAction.Done || imeAction == ImeAction.Go) onDone() else performDefault()
        },
        trailingIcon = {
            IconButton(onClick = { visible = !visible }) {
                Icon(
                    if (visible) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                    contentDescription = if (visible) "Hide $label" else "Show $label",
                )
            }
        },
        isError = isError,
        supportingText = supporting?.let { { Text(it) } },
        modifier = modifier.fillMaxWidth(),
    )
}

/** Password + confirmation with a strength hint. Returns nothing; read state via the callbacks. */
@Composable
fun NewPasswordFields(
    password: String, onPassword: (String) -> Unit,
    confirm: String, onConfirm: (String) -> Unit,
    label: String = "Password",
    minLength: Int = 1,
) {
    val (strength, color) = passwordStrength(password)
    PasswordField(
        password, onPassword, label,
        supporting = when {
            password.isNotEmpty() && password.length < minLength -> "At least $minLength characters"
            strength.isNotEmpty() -> "Estimated strength: $strength"
            else -> null
        },
        isError = password.isNotEmpty() && password.length < minLength,
    )
    if (strength.isNotEmpty() && password.length >= minLength) {
        LinearProgressIndicator(
            progress = { when (strength) { "Weak" -> 0.25f; "Fair" -> 0.5f; "Strong" -> 0.75f; else -> 1f } },
            color = color, trackColor = Brand.Border, modifier = Modifier.fillMaxWidth(),
        )
    }
    PasswordField(
        confirm, onConfirm, "Confirm ${label.lowercase()}",
        isError = confirm.isNotEmpty() && confirm != password,
        supporting = if (confirm.isNotEmpty() && confirm != password) "Doesn't match" else null,
        imeAction = ImeAction.Done,
    )
}

@Composable
fun LevelPicker(selected: SecurityLevel, onSelect: (SecurityLevel) -> Unit, allowed: List<SecurityLevel>, recommended: SecurityLevel? = null) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        SecurityLevel.entries.forEach { level ->
            val enabled = level in allowed
            Row(
                Modifier.fillMaxWidth()
                    .selectable(selected = level == selected, enabled = enabled, role = Role.RadioButton) { onSelect(level) }
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = level == selected, onClick = null, enabled = enabled)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        level.label + if (level == recommended) " (recommended)" else "",
                        style = MaterialTheme.typography.bodyLarge,
                        color = if (enabled) Brand.Text else Brand.TextSecondary,
                    )
                    Hint(if (enabled) level.blurb else "Needs more memory than this device has.")
                }
            }
        }
    }
}

@Composable
fun <T> OptionList(options: List<T>, selected: T, label: (T) -> String, onSelect: (T) -> Unit) {
    Column {
        options.forEach { o ->
            Row(
                Modifier.fillMaxWidth().selectable(selected = o == selected, role = Role.RadioButton) { onSelect(o) }.padding(vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = o == selected, onClick = null)
                Spacer(Modifier.width(12.dp))
                Text(label(o))
            }
        }
    }
}

/** Editable list of up to five trap codes. */
@Composable
fun TrapCodesEditor(codes: List<String>, onChange: (List<String>) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        codes.forEachIndexed { i, code ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                PasswordField(code, { v -> onChange(codes.toMutableList().also { it[i] = v }) }, "Trap code ${i + 1}", Modifier.weight(1f))
                IconButton(onClick = { onChange(codes.toMutableList().also { it.removeAt(i) }) }) {
                    Icon(Icons.Outlined.Close, contentDescription = "Remove trap code ${i + 1}")
                }
            }
        }
        if (codes.size < FormatConstants.MAX_TRAPS) {
            OutlinedButton(onClick = { onChange(codes + "") }) {
                Icon(Icons.Outlined.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(if (codes.isEmpty()) "Add a trap code" else "Add another")
            }
        }
    }
}

/** Fixed number of trap code inputs for decryption. */
@Composable
fun TrapCodesInput(count: Int, codes: List<String>, onChange: (List<String>) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        repeat(count) { i ->
            PasswordField(codes.getOrElse(i) { "" }, { v ->
                val l = MutableList(count) { codes.getOrElse(it) { "" } }
                l[i] = v
                onChange(l)
            }, "Trap code ${i + 1}")
        }
    }
}

@Composable
fun KeyPicker(keys: List<StoredKey>, selected: StoredKey?, onSelect: (StoredKey?) -> Unit, allowNone: Boolean) {
    Column {
        if (allowNone) {
            Row(
                Modifier.fillMaxWidth().selectable(selected = selected == null, role = Role.RadioButton) { onSelect(null) }.padding(vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = selected == null, onClick = null)
                Spacer(Modifier.width(12.dp))
                Text("None (password only)")
            }
        }
        keys.forEach { k ->
            Row(
                Modifier.fillMaxWidth().selectable(selected = selected?.id == k.id, role = Role.RadioButton) { onSelect(k) }.padding(vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = selected?.id == k.id, onClick = null)
                Spacer(Modifier.width(12.dp))
                Column {
                    Text(k.label)
                    Hint(k.fingerprint)
                }
            }
        }
    }
}

// ── dialogs ─────────────────────────────────────────────────────────

@Composable
fun BusyDialog(busy: Busy) {
    val stage by busy.stage.collectAsState()
    val fraction by busy.fraction.collectAsState()
    val detail by busy.detail.collectAsState()
    AlertDialog(
        onDismissRequest = {},
        properties = DialogProperties(dismissOnBackPress = false, dismissOnClickOutside = false),
        title = { Text(busy.title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                detail?.let { Text(it, style = MaterialTheme.typography.bodyMedium, maxLines = 2) }
                Text(
                    when (stage) {
                        Stage.DERIVING_KEYS -> "Deriving keys (memory-hard, takes a few seconds)…"
                        Stage.ENCRYPTING -> "Encrypting… ${(fraction * 100).toInt()}%"
                        Stage.DECRYPTING -> "Decrypting and verifying… ${(fraction * 100).toInt()}%"
                        null -> "Working…"
                    },
                    style = MaterialTheme.typography.bodySmall, color = Brand.TextSecondary,
                )
                if (stage == Stage.ENCRYPTING || stage == Stage.DECRYPTING) {
                    LinearProgressIndicator(progress = { fraction }, modifier = Modifier.fillMaxWidth(), trackColor = Brand.Border)
                } else {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), trackColor = Brand.Border)
                }
            }
        },
        confirmButton = {
            if (busy.cancellable) TextButton(onClick = { busy.cancel() }) { Text("Cancel") }
        },
    )
}

@Composable
fun NoticeDialog(notice: Notice, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(notice.title) },
        text = { Text(notice.text) },
        confirmButton = { TextButton(onClick = onDismiss) { Text("OK") } },
    )
}

@Composable
fun ConfirmDialog(
    title: String, text: String, confirmLabel: String, destructive: Boolean = false,
    onConfirm: () -> Unit, onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Text(text) },
        confirmButton = {
            TextButton(
                onClick = { onDismiss(); onConfirm() },
                colors = if (destructive) ButtonDefaults.textButtonColors(contentColor = Brand.Red) else ButtonDefaults.textButtonColors(),
            ) { Text(confirmLabel) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
fun TextInputDialog(title: String, label: String, initial: String, confirmLabel: String, onConfirm: (String) -> Unit, onDismiss: () -> Unit) {
    var value by remember { mutableStateOf(initial) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            OutlinedTextField(value, { value = it }, label = { Text(label) }, singleLine = true, modifier = Modifier.fillMaxWidth())
        },
        confirmButton = {
            TextButton(onClick = { onDismiss(); onConfirm(value.trim()) }, enabled = value.isNotBlank()) { Text(confirmLabel) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/** Choose a password and level, e.g. to export a vault item as a standalone .fortress file. */
@Composable
fun PasswordAndLevelDialog(
    title: String, intro: String, vm: AppViewModel,
    onConfirm: (String, SecurityLevel) -> Unit, onDismiss: () -> Unit,
) {
    var pw by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var level by remember { mutableStateOf(vm.defaultLevel) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Hint(intro)
                NewPasswordFields(pw, { pw = it }, confirm, { confirm = it })
                LevelPicker(level, { level = it }, vm.levelsForNewFiles, vm.recommendedLevel)
            }
        },
        confirmButton = {
            TextButton(onClick = { onDismiss(); onConfirm(pw, level) }, enabled = pw.isNotEmpty() && pw == confirm) { Text("Continue") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

// ── handing files to other apps ─────────────────────────────────────

fun Context.findActivity(): Activity? {
    var c: Context? = this
    while (c is ContextWrapper) {
        if (c is Activity) return c
        c = c.baseContext
    }
    return null
}

fun <I> ActivityResultLauncher<I>.launchExternal(vm: AppViewModel, input: I) {
    vm.externalActivityInFlight = true
    try {
        launch(input)
    } catch (e: ActivityNotFoundException) {
        vm.externalActivityInFlight = false
        vm.notice = Notice("Not available", "No app on this device can handle that.")
    }
}

fun shareFile(context: Context, vm: AppViewModel, file: File) {
    val uri = ContentIO.shareUri(context, file)
    val mime = if (file.name.endsWith(".fortress")) "application/octet-stream" else ContentIO.mimeFor(file.name)
    val send = Intent(Intent.ACTION_SEND)
        .setType(mime)
        .putExtra(Intent.EXTRA_STREAM, uri)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    send.clipData = ClipData.newRawUri(file.name, uri)
    startExternal(context, vm, Intent.createChooser(send, "Share “${file.name}”"))
}

fun viewFile(context: Context, vm: AppViewModel, file: File) {
    val uri = ContentIO.shareUri(context, file)
    val view = Intent(Intent.ACTION_VIEW)
        .setDataAndType(uri, ContentIO.mimeFor(file.name))
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    startExternal(context, vm, Intent.createChooser(view, "Open “${file.name}” with"))
}

fun startExternal(context: Context, vm: AppViewModel, intent: Intent) {
    vm.externalActivityInFlight = true
    try {
        context.startActivity(intent)
    } catch (e: ActivityNotFoundException) {
        vm.externalActivityInFlight = false
        vm.notice = Notice("Not available", "No app on this device can open this.")
    }
}

@Composable
fun Divider() = HorizontalDivider(color = Brand.Border)
