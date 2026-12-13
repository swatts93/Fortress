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
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.InsertDriveFile
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Audiotrack
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Image
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Movie
import androidx.compose.material.icons.outlined.PictureAsPdf
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.fortresscrypt.app.data.ContentIO
import com.fortresscrypt.app.data.VaultItem
import com.fortresscrypt.app.ui.theme.Brand

private fun iconFor(item: VaultItem): ImageVector {
    val mime = item.mime ?: ContentIO.mimeFor(item.name)
    return when {
        mime.startsWith("image/") -> Icons.Outlined.Image
        mime.startsWith("video/") -> Icons.Outlined.Movie
        mime.startsWith("audio/") -> Icons.Outlined.Audiotrack
        mime == "application/pdf" -> Icons.Outlined.PictureAsPdf
        mime.startsWith("text/") -> Icons.Outlined.Description
        else -> Icons.AutoMirrored.Outlined.InsertDriveFile
    }
}

private enum class ItemDialog { ACTIONS, RENAME, DELETE, EXPORT }

@Composable
fun VaultScreen(vm: AppViewModel) {
    val context = LocalContext.current
    var selected by remember { mutableStateOf<VaultItem?>(null) }
    var dialog by remember { mutableStateOf<ItemDialog?>(null) }
    var saving by remember { mutableStateOf<VaultItem?>(null) }

    val addPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isNotEmpty()) vm.addToVault(uris.map { ContentIO.describe(context.contentResolver, it) })
    }
    val savePicker = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val item = saving
        saving = null
        if (uri != null && item != null) vm.saveItemTo(item, uri)
    }

    Box(Modifier.fillMaxSize()) {
        LazyColumn(
            contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 16.dp, bottom = 96.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            item {
                ScreenHeader(
                    "Vault",
                    if (vm.items.isEmpty()) "Files you add are encrypted on this device."
                    else "${vm.items.size} file${if (vm.items.size == 1) "" else "s"} · encrypted on this device",
                )
            }
            if (vm.items.isEmpty()) {
                item {
                    Column(
                        Modifier.fillMaxWidth().padding(top = 48.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(Icons.Outlined.Lock, contentDescription = null, tint = Brand.Cyan, modifier = Modifier.size(48.dp))
                        Text("Your vault is empty", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Add photos, documents or anything else. Each file is sealed with the six-layer cascade and only opens with your master password or biometric.",
                            style = MaterialTheme.typography.bodyMedium, color = Brand.TextSecondary, textAlign = TextAlign.Center,
                        )
                    }
                }
            }
            items(vm.items.sortedByDescending { it.added }, key = { it.id }) { item ->
                SectionCard(Modifier.clickable { selected = item; dialog = ItemDialog.ACTIONS }) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(iconFor(item), contentDescription = null, tint = Brand.Cyan)
                        Spacer(Modifier.width(16.dp))
                        Column {
                            Text(item.name, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyLarge)
                            Hint("${formatSize(item.size)} · added ${formatDate(item.added)}")
                        }
                    }
                }
            }
        }
        ExtendedFloatingActionButton(
            onClick = { addPicker.launchExternal(vm, arrayOf("*/*")) },
            icon = { Icon(Icons.Outlined.Add, contentDescription = null) },
            text = { Text("Add files") },
            modifier = Modifier.align(Alignment.BottomEnd).padding(20.dp),
        )
    }

    val item = selected ?: return
    val close = { dialog = null; selected = null }
    when (dialog) {
        ItemDialog.ACTIONS -> AlertDialog(
            onDismissRequest = close,
            title = { Text(item.name, maxLines = 2, overflow = TextOverflow.Ellipsis) },
            text = {
                Column {
                    Hint("${formatSize(item.size)} · added ${formatDate(item.added)}")
                    ActionRow("Open") { close(); vm.decryptItem(item) { viewFile(context, vm, it) } }
                    ActionRow("Share decrypted copy") { close(); vm.decryptItem(item) { shareFile(context, vm, it) } }
                    ActionRow("Save decrypted copy…") { close(); saving = item; savePicker.launchExternal(vm, item.name) }
                    ActionRow("Export as .fortress file…") { dialog = ItemDialog.EXPORT }
                    ActionRow("Rename") { dialog = ItemDialog.RENAME }
                    ActionRow("Delete", destructive = true) { dialog = ItemDialog.DELETE }
                    Hint("Opening or sharing gives the other app a temporary decrypted copy. Fortress deletes it when the vault locks.")
                }
            },
            confirmButton = { TextButton(onClick = close) { Text("Close") } },
        )
        ItemDialog.RENAME -> TextInputDialog("Rename", "Name", item.name, "Rename", { vm.renameItem(item, it) }, close)
        ItemDialog.DELETE -> ConfirmDialog(
            "Delete “${item.name}”?", "It will be removed from the vault permanently.", "Delete", destructive = true,
            onConfirm = { vm.deleteItem(item) }, onDismiss = close,
        )
        ItemDialog.EXPORT -> PasswordAndLevelDialog(
            "Export as .fortress",
            "Choose a password for the exported copy. Anyone you give the file and password to can open it with Fortress Crypt on Android or the command-line tool.",
            vm, onConfirm = { pw, level -> vm.exportItem(item, pw, level) }, onDismiss = close,
        )
        null -> Unit
    }
}

@Composable
fun ActionRow(text: String, destructive: Boolean = false, onClick: () -> Unit) {
    Text(
        text,
        color = if (destructive) Brand.Red else Brand.Text,
        style = MaterialTheme.typography.bodyLarge,
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 14.dp),
    )
}
