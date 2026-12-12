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

import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.withResumed
import com.fortresscrypt.app.R
import com.fortresscrypt.app.ui.theme.Brand
import com.fortresscrypt.core.SecurityLevel
import javax.crypto.Cipher

@Composable
private fun LockLayout(content: @Composable () -> Unit) {
    Column(
        Modifier.fillMaxSize().safeDrawingPadding().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Spacer(Modifier.height(24.dp))
        Image(painterResource(R.drawable.ic_launcher_foreground), contentDescription = null, modifier = Modifier.size(120.dp))
        Text("Fortress Crypt", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
        content()
    }
}

@Composable
fun SetupScreen(vm: AppViewModel) {
    var pw by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var level by rememberSaveable { mutableStateOf(vm.recommendedLevel) }
    var acknowledged by rememberSaveable { mutableStateOf(false) }

    LockLayout {
        Text(
            "Six-layer cascade encryption for your files and messages. Everything stays on this device.",
            textAlign = TextAlign.Center, color = Brand.TextSecondary,
        )
        SectionCard {
            Text("Create a master password", style = MaterialTheme.typography.titleMedium)
            Hint("It opens your vault on this device. There's no recovery: if you forget it, the vault can't be opened by anyone, including us.")
            NewPasswordFields(pw, { pw = it }, confirm, { confirm = it }, label = "Master password", minLength = MIN_MASTER_PASSWORD)
        }
        Expandable("Key strength: ${level.label}", "How hard the password is to brute-force. Higher levels take longer to unlock.") {
            LevelPicker(level, { level = it }, vm.levelsForNewFiles, vm.recommendedLevel)
            Hint("You can turn on biometric unlock afterwards for instant access.")
        }
        SectionCard {
            androidx.compose.foundation.layout.Row(verticalAlignment = Alignment.CenterVertically) {
                androidx.compose.material3.Checkbox(checked = acknowledged, onCheckedChange = { acknowledged = it })
                Text("I understand a forgotten master password can't be reset.", style = MaterialTheme.typography.bodyMedium)
            }
        }
        PrimaryButton(
            "Create vault",
            enabled = pw.length >= MIN_MASTER_PASSWORD && pw == confirm && acknowledged,
        ) { vm.createVault(pw, level) }
        Hint("Fortress Crypt has not been independently audited. Keep backups of anything you can't afford to lose.")
    }
}

@Composable
fun UnlockScreen(vm: AppViewModel) {
    val context = LocalContext.current
    var pw by remember { mutableStateOf("") }
    val activity = context.findActivity() as? FragmentActivity

    val startBiometric: () -> Unit = {
        val cipher = vm.biometricUnlockCipher()
        if (cipher != null && activity != null) {
            showBiometricPrompt(activity, "Unlock Fortress", cipher, onSuccess = vm::unlockWithBiometric) { msg ->
                vm.notice = Notice("Biometric unlock failed", msg)
            }
        }
    }

    // Offer the biometric prompt straight away (once per lock), as soon as we're in front.
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(Unit) {
        lifecycle.withResumed {
            if (vm.biometricEnabled && vm.busy == null) startBiometric()
        }
    }

    LockLayout {
        Text("Your vault is locked.", color = Brand.TextSecondary)
        SectionCard {
            PasswordField(
                pw, { pw = it }, "Master password",
                imeAction = ImeAction.Go,
                onDone = { if (pw.isNotEmpty()) vm.unlock(pw) },
            )
            PrimaryButton("Unlock", enabled = pw.isNotEmpty()) { vm.unlock(pw) }
            if (vm.biometricEnabled) {
                OutlinedButton(onClick = startBiometric, modifier = Modifier.fillMaxWidth()) {
                    Icon(Icons.Outlined.Fingerprint, contentDescription = null)
                    Spacer(Modifier.size(8.dp))
                    Text("Use biometric")
                }
            }
        }
        vm.masterLevel?.takeIf { it != SecurityLevel.STANDARD }?.let {
            Hint("Unlocking with a password takes a few seconds at the ${it.label} level. That delay is what makes guessing slow.")
        }
    }
}

fun showBiometricPrompt(
    activity: FragmentActivity, title: String, cipher: Cipher,
    onSuccess: (Cipher) -> Unit, onError: (String) -> Unit,
) {
    val prompt = BiometricPrompt(
        activity, ContextCompat.getMainExecutor(activity),
        object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                result.cryptoObject?.cipher?.let(onSuccess)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                val userCancelled = errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                    errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
                    errorCode == BiometricPrompt.ERROR_CANCELED
                if (!userCancelled) onError(errString.toString())
            }
        },
    )
    val info = BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setNegativeButtonText("Use password")
        .setAllowedAuthenticators(BIOMETRIC_STRONG)
        .build()
    prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
}
