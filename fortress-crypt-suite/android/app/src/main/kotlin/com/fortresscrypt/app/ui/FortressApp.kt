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

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Chat
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.fortresscrypt.app.data.PickedFile
import com.fortresscrypt.app.ui.theme.Brand
import com.fortresscrypt.app.ui.theme.FortressTheme

private fun Tab.icon(): ImageVector = when (this) {
    Tab.VAULT -> Icons.Outlined.Shield
    Tab.FILES -> Icons.Outlined.Folder
    Tab.MESSAGES -> Icons.AutoMirrored.Outlined.Chat
    Tab.SETTINGS -> Icons.Outlined.Settings
}

private fun Tab.title(): String = when (this) {
    Tab.VAULT -> "Vault"
    Tab.FILES -> "Files"
    Tab.MESSAGES -> "Messages"
    Tab.SETTINGS -> "Settings"
}

@Composable
fun FortressApp(vm: AppViewModel) {
    FortressTheme {
        Surface(color = MaterialTheme.colorScheme.background, modifier = Modifier.fillMaxSize()) {
            when (vm.phase) {
                Phase.SETUP -> SetupScreen(vm)
                Phase.LOCKED -> UnlockScreen(vm)
                Phase.UNLOCKED -> MainScaffold(vm)
            }
            if (vm.phase == Phase.UNLOCKED) {
                vm.output?.let { OutputDialog(vm, it) }
                vm.shareChoice?.let { ShareChoiceDialog(vm, it) }
            }
            vm.busy?.let { BusyDialog(it) }
            vm.notice?.let { NoticeDialog(it) { vm.notice = null } }
        }
    }
}

@Composable
private fun MainScaffold(vm: AppViewModel) {
    BackHandler(enabled = vm.tab != Tab.VAULT && vm.settingsPage == SettingsPage.MAIN) { vm.tab = Tab.VAULT }
    Scaffold(
        containerColor = Brand.Background,
        bottomBar = {
            NavigationBar(containerColor = Brand.Card) {
                Tab.entries.forEach { t ->
                    NavigationBarItem(
                        selected = vm.tab == t,
                        onClick = {
                            if (t == Tab.SETTINGS && vm.tab == Tab.SETTINGS) vm.settingsPage = SettingsPage.MAIN
                            vm.tab = t
                        },
                        icon = { androidx.compose.material3.Icon(t.icon(), contentDescription = null) },
                        label = { Text(t.title()) },
                        colors = NavigationBarItemDefaults.colors(indicatorColor = Brand.CardHigh, selectedIconColor = Brand.Cyan),
                    )
                }
            }
        },
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding()) {
            when (vm.tab) {
                Tab.VAULT -> VaultScreen(vm)
                Tab.FILES -> FilesScreen(vm)
                Tab.MESSAGES -> MessagesScreen(vm)
                Tab.SETTINGS -> SettingsScreen(vm)
            }
        }
    }
}

@Composable
private fun OutputDialog(vm: AppViewModel, output: Output) {
    val context = LocalContext.current
    val savePicker = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) vm.saveOutputTo(output, uri)
    }
    AlertDialog(
        onDismissRequest = {},
        title = { Text(if (output.encrypted) "Encrypted file ready" else "Decrypted and verified") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(output.name, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Hint(formatSize(output.file.length()))
                if (!output.encrypted) ActionRow("Open") { viewFile(context, vm, output.file) }
                ActionRow("Save to…") { savePicker.launchExternal(vm, output.name) }
                ActionRow("Share…") { shareFile(context, vm, output.file) }
                if (!output.encrypted) ActionRow("Add to vault") { vm.addOutputToVault(output) }
                Hint(
                    if (output.encrypted) "Send the password through a different channel than the file."
                    else "This decrypted copy is deleted when you tap Done or the vault locks.",
                )
            }
        },
        confirmButton = { TextButton(onClick = { vm.dismissOutput() }) { Text("Done") } },
    )
}

@Composable
private fun ShareChoiceDialog(vm: AppViewModel, files: List<PickedFile>) {
    AlertDialog(
        onDismissRequest = { vm.shareChoice = null },
        title = { Text(if (files.size == 1) files[0].name else "${files.size} files") },
        text = {
            Column {
                ActionRow("Add to vault") { vm.addToVault(files) }
                if (files.size == 1) ActionRow("Encrypt as a .fortress file") { vm.encryptShared(files[0]) }
            }
        },
        confirmButton = { TextButton(onClick = { vm.shareChoice = null }) { Text("Cancel") } },
    )
}
